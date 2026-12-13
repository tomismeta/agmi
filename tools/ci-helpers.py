#!/usr/bin/env python3
"""Reusable CI verification and orchestration helpers for agmi."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

EXPECTED_CORE_TEST_TARGETS: frozenset[str] = frozenset(
    {
        "lib:agmi",
        "bin:agmi",
        "test:cli",
        "test:epoch",
        "test:formal_conformance",
        "test:health",
    }
)

FAST_CI_JOBS: tuple[str, ...] = (
    "plan",
    "rustsec",
    "debug-build",
    "core",
    "smoke",
    "formal-lean",
    "formal-kani",
    "transport-boundaries",
)

FULL_CI_JOBS: tuple[str, ...] = (
    "acceptance-fixture",
    "build-rollback-fixture",
    "release-musl",
    "crate-verify",
    "updater-verify",
    "acceptance-omp-source",
    "acceptance-omp-musl",
    "acceptance-systemd-lifecycle",
    "acceptance-systemd-managed-health",
    "acceptance-systemd-rollback",
    "acceptance-systemd-published032",
    "acceptance-systemd-seamless",
    "acceptance-systemd-managed-n-minus-one",
    "acceptance-storage-runtime",
    "acceptance-n-minus-one",
    "qualify-release",
)


def _verify_sums_lines(sums_path: pathlib.Path, expected_names: list[str]) -> None:
    raw = sums_path.read_text(encoding="utf-8")
    if not raw.endswith("\n") or raw.endswith("\n\n"):
        raise SystemExit(f"{sums_path} must terminate with a single LF")
    lines = raw[:-1].split("\n")
    names: list[str] = []
    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2 or not HEX64_RE.fullmatch(parts[0]):
            raise SystemExit(f"Malformed SHA256SUMS line: {line!r}")
        names.append(parts[1])
    if names != expected_names:
        raise SystemExit(f"Unexpected SHA256SUMS inventory: {names!r} != {expected_names!r}")


def cmd_ring_single_version(_args: argparse.Namespace) -> int:
    ring_tree = subprocess.check_output(
        ["cargo", "+1.96.0", "tree", "--locked", "-i", "ring"],
        text=True,
    )
    print(ring_tree)
    versions = sorted(set(re.findall(r"(?m)^ring v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", ring_tree)))
    if len(versions) != 1:
        raise SystemExit(f"expected single locked ring version, got {versions}")
    return 0


def cmd_run_core_tests(args: argparse.Namespace) -> int:
    artifacts_path = pathlib.Path(args.artifacts_jsonl)
    log_dir = pathlib.Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    found: dict[str, str] = {}
    with artifacts_path.open(encoding="utf-8") as fh:
        for line in fh:
            msg = json.loads(line)
            if (
                msg.get("reason") == "compiler-artifact"
                and msg.get("profile", {}).get("test")
                and msg.get("executable")
            ):
                kind = msg["target"]["kind"][0]
                name = msg["target"]["name"]
                key = f"{kind}:{name}"
                if key in found:
                    raise SystemExit(f"duplicate test executable for {key}")
                found[key] = msg["executable"]

    if set(found) != EXPECTED_CORE_TEST_TARGETS:
        raise SystemExit(
            f"test target inventory mismatch: missing={sorted(EXPECTED_CORE_TEST_TARGETS - set(found))} "
            f"extra={sorted(set(found) - EXPECTED_CORE_TEST_TARGETS)}"
        )

    env = dict(os.environ)
    env["RUST_BACKTRACE"] = "1"
    env["CARGO_MANIFEST_DIR"] = os.getcwd()

    print("=== TRANSPORT BOUNDARY UNIT TESTS ===", flush=True)
    boundary = subprocess.run(
        [found["lib:agmi"], "net::", "update::tests::redirect_allowlist"],
        env=env,
        check=False,
    )
    if boundary.returncode != 0:
        raise SystemExit(boundary.returncode)

    procs = []
    for key in sorted(EXPECTED_CORE_TEST_TARGETS):
        log_path = log_dir / f"{key.replace(':', '_')}.log"
        fh = log_path.open("wb")
        proc = subprocess.Popen(
            [found[key]],
            stdout=fh,
            stderr=subprocess.STDOUT,
            env=env,
        )
        procs.append((key, proc, fh, log_path))

    failed = []
    for key, proc, fh, log_path in procs:
        rc = proc.wait()
        fh.close()
        print(f"=== {key} (rc={rc}) ===", flush=True)
        sys.stdout.buffer.write(log_path.read_bytes())
        sys.stdout.buffer.flush()
        if rc != 0:
            failed.append((key, rc))

    if failed:
        raise SystemExit(f"failed test targets: {failed}")
    return 0


def cmd_check_crate_list(args: argparse.Namespace) -> int:
    cmd = ["cargo", "+1.96.0", "package", "--locked", "--list"]
    if args.allow_dirty:
        cmd.append("--allow-dirty")
    files = [
        line.strip()
        for line in subprocess.check_output(cmd, text=True).splitlines()
        if line.strip()
    ]
    if not files:
        raise SystemExit("cargo package --locked --list returned no files")
    for path in files:
        print(path)
    leaked = [
        p
        for p in files
        if p.startswith(("formal/", "tools/", "tests/formal_conformance"))
    ]
    if leaked:
        raise SystemExit(f"forbidden files leaked into published crate: {leaked}")
    return 0


def cmd_extract_test_bin(args: argparse.Namespace) -> int:
    exes: list[str] = []
    with pathlib.Path(args.artifacts_jsonl).open(encoding="utf-8") as fh:
        for line in fh:
            msg = json.loads(line)
            if (
                msg.get("reason") == "compiler-artifact"
                and msg.get("profile", {}).get("test") is True
                and msg.get("target", {}).get("name") == args.target_name
                and msg.get("executable")
                and (args.kind is None or args.kind in msg.get("target", {}).get("kind", []))
            ):
                exes.append(msg["executable"])
    if len(exes) != 1:
        kind_desc = f" (kind={args.kind})" if args.kind else ""
        raise SystemExit(
            f"expected exactly 1 test executable for {args.target_name}{kind_desc}, got {exes}"
        )
    print(exes[0])
    return 0


def cmd_assemble_sums(args: argparse.Namespace) -> int:
    expected = ["BUILD-INFO.txt", args.archive, args.sources, args.crate]
    _verify_sums_lines(pathlib.Path(args.sums_path), expected)
    return 0


def cmd_test_key_fingerprint(args: argparse.Namespace) -> int:
    der = pathlib.Path(args.der_path).read_bytes()
    if len(der) != 44 or der[:12] != ED25519_SPKI_PREFIX:
        raise SystemExit(f"Unexpected Ed25519 SPKI DER length/prefix: {len(der)}")
    raw = der[12:]
    print(raw.hex(), hashlib.sha256(raw).hexdigest())
    return 0


def cmd_check_qualify_sums(args: argparse.Namespace) -> int:
    assets = pathlib.Path(args.assets_dir)
    expected_entries = ["BUILD-INFO.txt", args.archive, args.sources, args.crate]
    expected_files = set(expected_entries) | {"SHA256SUMS"}

    entries = list(assets.iterdir())
    actual_files: set[str] = set()
    for p in entries:
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"Unexpected non-regular or symlink entry in assets dir: {p.name}")
        actual_files.add(p.name)
    if actual_files != expected_files:
        raise SystemExit(
            f"Unexpected assets directory files: {sorted(actual_files)} != {sorted(expected_files)}"
        )

    _verify_sums_lines(assets / "SHA256SUMS", expected_entries)
    return 0


def cmd_ci_gate(_args: argparse.Namespace) -> int:
    full = os.environ["FULL_TIER"]
    needs = json.loads(os.environ["NEEDS_JSON"])
    errors: list[str] = []
    for job in FAST_CI_JOBS:
        res = needs.get(job, {}).get("result")
        if res != "success":
            errors.append(f"fast job {job} result={res!r} (expected 'success')")
    if full == "true":
        for job in FULL_CI_JOBS:
            res = needs.get(job, {}).get("result")
            if res != "success":
                errors.append(f"full job {job} result={res!r} (expected 'success')")
    elif full == "false":
        for job in FULL_CI_JOBS:
            res = needs.get(job, {}).get("result")
            if res != "skipped":
                errors.append(
                    f"fast-tier run had unexpected full job {job} result={res!r} (expected 'skipped')"
                )
    else:
        errors.append(f"invalid plan.outputs.full={full!r}")

    if errors:
        for err in errors:
            print(f"GATE FAILURE: {err}", file=sys.stderr)
        raise SystemExit(1)

    mode = "FULL QUALIFICATION" if full == "true" else "FAST TIER"
    print(f"CI gate passed ({mode}).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CI verification helpers for agmi.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ring = sub.add_parser(
        "ring-single-version",
        help="Verify cargo +1.96.0 tree --locked -i ring resolves to a single version",
    )
    p_ring.set_defaults(func=cmd_ring_single_version)

    p_core = sub.add_parser(
        "run-core-tests",
        help="Verify exact 6 core test targets, run transport boundary unit tests, then run all 6 in parallel",
    )
    p_core.add_argument("artifacts_jsonl", help="Cargo JSON artifacts output from cargo test --no-run")
    p_core.add_argument("log_dir", help="Directory for per-target test logs")
    p_core.set_defaults(func=cmd_run_core_tests)

    p_crate = sub.add_parser(
        "check-crate-list",
        help="Verify cargo package --locked --list excludes formal/, tools/, and tests/formal_conformance*",
    )
    p_crate.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Pass --allow-dirty to cargo package --list (for uncommitted local-gates runs)",
    )
    p_crate.set_defaults(func=cmd_check_crate_list)

    p_ext = sub.add_parser(
        "extract-test-bin",
        help="Extract the exact single test binary path from Cargo JSON artifacts",
    )
    p_ext.add_argument("artifacts_jsonl", help="Cargo JSON artifacts output")
    p_ext.add_argument("target_name", help="Target name to match (e.g. agmi, formal_conformance)")
    p_ext.add_argument("--kind", default=None, help="Optional Cargo target kind (e.g. lib)")
    p_ext.set_defaults(func=cmd_extract_test_bin)

    p_asm = sub.add_parser(
        "assemble-sums",
        help="Verify exact 4-line canonical SHA256SUMS inventory for updater-verify",
    )
    p_asm.add_argument("sums_path", help="Path to assembled SHA256SUMS")
    p_asm.add_argument("archive", help="Expected musl archive filename")
    p_asm.add_argument("sources", help="Expected third-party sources archive filename")
    p_asm.add_argument("crate", help="Expected .crate filename")
    p_asm.set_defaults(func=cmd_assemble_sums)

    p_fp = sub.add_parser(
        "test-key-fingerprint",
        help="Print '<raw_32_hex> <key_id_hex>' from an Ed25519 SPKI DER public key",
    )
    p_fp.add_argument("der_path", help="Path to 44-byte Ed25519 SPKI DER public key")
    p_fp.set_defaults(func=cmd_test_key_fingerprint)

    p_qual = sub.add_parser(
        "check-qualify-sums",
        help="Verify exact 5-file directory inventory and 4-line SHA256SUMS in qualify-release",
    )
    p_qual.add_argument("assets_dir", help="Path to qualified assets directory")
    p_qual.add_argument("archive", help="Expected musl archive filename")
    p_qual.add_argument("sources", help="Expected third-party sources archive filename")
    p_qual.add_argument("crate", help="Expected .crate filename")
    p_qual.set_defaults(func=cmd_check_qualify_sums)

    p_gate = sub.add_parser(
        "ci-gate",
        help="Enforce fail-closed fast/full CI tier verdict from FULL_TIER and NEEDS_JSON env vars",
    )
    p_gate.set_defaults(func=cmd_ci_gate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
