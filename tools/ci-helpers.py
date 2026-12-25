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
DEFAULT_CI_WORKFLOW = (
    pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
)
JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?$")
FULL_TIER_IF_EXPR = "needs.plan.outputs.full == 'true'"
FULL_NON_PR_IF_EXPR = "needs.plan.outputs.full == 'true' && github.event_name != 'pull_request'"

EXPECTED_CORE_TEST_TARGETS: frozenset[str] = frozenset(
    {
        "lib:agmi",
        "bin:agmi",
        "test:cli",
        "test:epoch",
        "test:formal_conformance",
        "test:health",
        "test:spool_cli",
    }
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


def _cargo_tree_packages(target: str, edges: str | None = None) -> set[tuple[str, str]]:
    cmd = ["cargo", "+1.96.0", "tree", "--locked", "--target", target, "--prefix", "none", "--format", "{p}"]
    if edges is not None:
        cmd.extend(["--edges", edges])
    out = subprocess.check_output(cmd, text=True)
    pkgs: set[tuple[str, str]] = set()
    for line in out.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            pkgs.add((parts[0], parts[1][1:]))
    return pkgs


def cmd_crypto_single_provider(_args: argparse.Namespace) -> int:
    # Single checked all-target Cargo dependency inspection (fails closed on Cargo errors, W5-03).
    all_pkgs = _cargo_tree_packages("all")
    ring_versions = sorted(ver for name, ver in all_pkgs if name == "ring")
    if ring_versions:
        raise SystemExit(f"forbidden ring crate present in active dependency graph: {ring_versions}")
    aws_versions = sorted(ver for name, ver in all_pkgs if name == "aws-lc-rs")
    if len(aws_versions) != 1:
        raise SystemExit(f"expected single locked aws-lc-rs version across all targets, got {aws_versions}")
    print(f"Verified crypto provider policy: 0 ring crates, single aws-lc-rs v{aws_versions[0]}")
    return 0


def _spdx_id_sanitize(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "-", raw)


def _format_purl(name: str, version: str) -> str:
    from urllib.parse import quote

    return f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"


def _resolve_sbom_created(explicit: str | None, commit: str) -> str:
    from datetime import datetime, timezone

    if explicit:
        dt = datetime.fromisoformat(explicit.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    epoch_env = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_env and epoch_env.isdigit():
        return datetime.fromtimestamp(int(epoch_env), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    git_iso = subprocess.check_output(
        ["git", "show", "-s", "--format=%cI", commit], text=True
    ).strip()
    dt = datetime.fromisoformat(git_iso.replace("Z", "+00:00"))
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_generate_sbom(args: argparse.Namespace) -> int:
    import tomllib

    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        raise SystemExit(f"--commit must be a 40-char lowercase hex git SHA, got {args.commit!r}")

    cargo_toml = tomllib.loads(pathlib.Path(args.cargo_toml).read_text(encoding="utf-8"))
    cargo_lock = tomllib.loads(pathlib.Path(args.cargo_lock).read_text(encoding="utf-8"))
    pkg_meta = cargo_toml["package"]
    root_name = pkg_meta["name"]
    root_version = pkg_meta["version"]
    root_license = pkg_meta.get("license", "NOASSERTION")
    root_spdx_id = f"SPDXRef-Package-{_spdx_id_sanitize(root_name)}-{_spdx_id_sanitize(root_version)}"

    # Distinguish selected target runtime dependencies (`DEPENDS_ON`), build tools (`BUILD_TOOL_OF`),
    # and remaining locked source inventory (`CONTAINS`) so unused optional/other-OS crates never
    # appear as linked runtime dependencies of the release executable (`W5-04`).
    normal_deps = _cargo_tree_packages(args.target, edges="normal")
    build_deps = _cargo_tree_packages(args.target, edges="build") - normal_deps

    packages: list[dict[str, object]] = []
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_spdx_id,
        }
    ]

    root_pkg: dict[str, object] = {
        "SPDXID": root_spdx_id,
        "name": root_name,
        "versionInfo": root_version,
        "downloadLocation": pkg_meta.get("repository", "NOASSERTION"),
        "filesAnalyzed": False,
        "licenseConcluded": root_license,
        "licenseDeclared": root_license,
        "copyrightText": "NOASSERTION",
        "comment": f"git_commit={args.commit} target={args.target}",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _format_purl(root_name, root_version),
            }
        ],
    }
    if args.binary_sha256:
        if not HEX64_RE.fullmatch(args.binary_sha256):
            raise SystemExit(f"invalid --binary-sha256: {args.binary_sha256!r}")
        root_pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": args.binary_sha256}]
    packages.append(root_pkg)

    lock_pkgs = sorted(
        (p for p in cargo_lock.get("package", []) if "source" in p),
        key=lambda p: (p["name"], p["version"]),
    )
    created = _resolve_sbom_created(args.created, args.commit)
    ns_hasher = hashlib.sha256()
    ns_hasher.update(
        f"{root_name}\0{root_version}\0{args.commit}\0{created}\0{args.target}\0{args.binary_sha256 or ''}\n".encode()
    )
    for dep in lock_pkgs:
        name = dep["name"]
        version = dep["version"]
        key = (name, version)
        spdx_id = f"SPDXRef-Crate-{_spdx_id_sanitize(name)}-{_spdx_id_sanitize(version)}"
        entry: dict[str, object] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version,
            "downloadLocation": f"https://crates.io/crates/{name}/{version}",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": _format_purl(name, version),
                }
            ],
        }
        checksum = dep.get("checksum")
        if isinstance(checksum, str) and HEX64_RE.fullmatch(checksum):
            entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
            ns_hasher.update(f"{name}@{version}:{checksum}\n".encode())
        else:
            ns_hasher.update(f"{name}@{version}\n".encode())
        packages.append(entry)
        if key in normal_deps:
            relationships.append(
                {
                    "spdxElementId": root_spdx_id,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": spdx_id,
                }
            )
        elif key in build_deps:
            relationships.append(
                {
                    "spdxElementId": spdx_id,
                    "relationshipType": "BUILD_TOOL_OF",
                    "relatedSpdxElement": root_spdx_id,
                }
            )
        else:
            relationships.append(
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "OTHER",
                    "relatedSpdxElement": spdx_id,
                    "comment": "Locked vendored source inventory (not linked into selected release target)",
                }
            )

    doc_hash = ns_hasher.hexdigest()[:24]
    doc_namespace = f"https://github.com/tomismeta/agmi/spdx/{root_name}-{root_version}-{doc_hash}"
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{root_name}-{root_version}",
        "documentNamespace": doc_namespace,
        "creationInfo": {
            "created": created,
            "creators": ["Tool: agmi-ci-helpers"],
            "licenseListVersion": "3.25",
        },
        "packages": packages,
        "relationships": relationships,
    }
    out_path = pathlib.Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Generated SPDX 2.3 SBOM ({len(packages)} total, {len(normal_deps)} runtime, {len(build_deps)} build) at {out_path}"
    )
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
        cmd = [found[key]]
        if key == "lib:agmi":
            cmd.append("--test-threads=8")
        proc = subprocess.Popen(
            cmd,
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


def cmd_check_extracted_crate(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.extracted_dir).resolve()
    if not root.is_dir():
        raise SystemExit(f"extracted crate directory not found: {root}")
    image_re = re.compile(r"!\[[^\]]*\]\(([^)]+)\)")
    link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    broken: list[str] = []
    for doc in sorted(root.rglob("*.md")):
        text = doc.read_text(encoding="utf-8")
        # Check inline image destinations first, then replace inline image syntax so
        # enclosing linked-badge destinations like `[![alt](img)](dest)` are also checked.
        targets = [m.group(1).strip() for m in image_re.finditer(text)]
        unwrapped = image_re.sub("IMG", text)
        targets.extend(m.group(1).strip() for m in link_re.finditer(unwrapped))
        for target in targets:
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel = target.split("#", 1)[0]
            if not rel:
                continue
            resolved = (doc.parent / rel).resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                broken.append(f"{doc.relative_to(root)} -> {target} (escapes crate root)")
                continue
            if not resolved.exists():
                broken.append(f"{doc.relative_to(root)} -> {target} (missing in crate)")
    if broken:
        raise SystemExit("broken relative markdown links in extracted .crate:\n" + "\n".join(broken))

    if args.require_released_changelog:
        changelog = root / "CHANGELOG.md"
        if not changelog.is_file():
            raise SystemExit("CHANGELOG.md missing from extracted .crate")
        headings = [
            line.strip()
            for line in changelog.read_text(encoding="utf-8").splitlines()
            if line.startswith("## ")
        ]
        if not headings:
            raise SystemExit("CHANGELOG.md has no version headings")
        top = headings[0]
        if "(unreleased)" in top.lower():
            raise SystemExit(f"tag build refuses unreleased CHANGELOG.md heading: {top!r}")
        if args.version and top != f"## {args.version}":
            raise SystemExit(
                f"tag build requires top CHANGELOG.md heading '## {args.version}', got {top!r}"
            )
    print(f"Verified extracted crate docs and metadata in {root}")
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


def _strip_yaml_comment(raw: str) -> str:
    in_single = False
    in_double = False
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and raw[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or raw[i - 1].isspace()):
                return raw[:i].rstrip()
        i += 1
    return raw.rstrip()


def _unquote_yaml_scalar(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def _normalize_gha_expr(expr: str) -> str:
    val = expr.strip()
    if val.startswith("${{") and val.endswith("}}"):
        val = val[3:-2].strip()
    return " ".join(val.split())


def _parse_ci_workflow_jobs(workflow_path: pathlib.Path) -> dict[str, dict[str, object]]:
    if not workflow_path.is_file():
        raise SystemExit(f"CI workflow file not found: {workflow_path}")
    lines = workflow_path.read_text(encoding="utf-8").splitlines()

    jobs: dict[str, dict[str, object]] = {}
    seen_needs: set[str] = set()
    found_jobs = False
    in_jobs = False
    job_indent: int | None = None
    current_job: str | None = None
    prop_indent: int | None = None
    in_needs_seq = False
    needs_seq_indent: int | None = None
    block_scalar_owner_indent: int | None = None

    def _finish_needs_seq(lineno: int) -> None:
        nonlocal in_needs_seq, needs_seq_indent
        if in_needs_seq:
            assert current_job is not None
            dep_list = jobs[current_job]["needs"]
            assert isinstance(dep_list, list)
            if not dep_list:
                raise SystemExit(
                    f"empty 'needs:' block for job {current_job!r} in {workflow_path} before line {lineno}"
                )
            in_needs_seq = False
            needs_seq_indent = None

    def _add_need(job_name: str, dep: str, lineno: int) -> None:
        dep_clean = _unquote_yaml_scalar(dep)
        if not JOB_ID_RE.fullmatch(dep_clean):
            raise SystemExit(
                f"invalid job ID {dep_clean!r} in needs for {job_name!r} at {workflow_path}:{lineno}"
            )
        dep_list = jobs[job_name]["needs"]
        assert isinstance(dep_list, list)
        if dep_clean in dep_list:
            raise SystemExit(
                f"duplicate needs entry {dep_clean!r} in job {job_name!r} at {workflow_path}:{lineno}"
            )
        dep_list.append(dep_clean)

    def _maybe_start_block_scalar(content: str, indent: int) -> int | None:
        if ":" not in content:
            return None
        _, _, after = content.partition(":")
        if not YAML_BLOCK_SCALAR_RE.fullmatch(after.strip()):
            return None
        if content.startswith("- "):
            return indent + (len(content) - len(content[1:].lstrip(" ")))
        return indent

    for lineno, raw_line in enumerate(lines, start=1):
        leading_len = len(raw_line) - len(raw_line.lstrip(" \t"))
        if "\t" in raw_line[:leading_len]:
            raise SystemExit(f"tab indentation unsupported in {workflow_path}:{lineno}")

        stripped_ws = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if block_scalar_owner_indent is not None:
            if not stripped_ws or indent > block_scalar_owner_indent:
                continue
            block_scalar_owner_indent = None

        content = _strip_yaml_comment(raw_line).strip()
        if not content:
            continue

        if not in_jobs:
            if indent == 0 and content == "jobs:":
                if found_jobs:
                    raise SystemExit(
                        f"duplicate top-level 'jobs:' section in {workflow_path}:{lineno}"
                    )
                found_jobs = True
                in_jobs = True
            else:
                block_scalar_owner_indent = _maybe_start_block_scalar(content, indent)
            continue

        if indent == 0:
            _finish_needs_seq(lineno)
            in_jobs = False
            if content == "jobs:":
                raise SystemExit(f"duplicate top-level 'jobs:' section in {workflow_path}:{lineno}")
            block_scalar_owner_indent = _maybe_start_block_scalar(content, indent)
            continue

        if in_needs_seq:
            assert current_job is not None and prop_indent is not None
            if indent >= prop_indent and (content.startswith("- ") or content == "-"):
                if needs_seq_indent is None:
                    needs_seq_indent = indent
                elif indent != needs_seq_indent:
                    raise SystemExit(
                        f"inconsistent 'needs:' sequence indentation in job {current_job!r} "
                        f"at {workflow_path}:{lineno}"
                    )
                item = content[1:].strip()
                if not item:
                    raise SystemExit(
                        f"empty 'needs:' sequence item in job {current_job!r} at {workflow_path}:{lineno}"
                    )
                _add_need(current_job, item, lineno)
                continue
            _finish_needs_seq(lineno)

        if job_indent is None:
            job_indent = indent

        if indent < job_indent:
            raise SystemExit(f"unexpected indentation under 'jobs:' at {workflow_path}:{lineno}")

        if indent == job_indent:
            if not content.endswith(":"):
                raise SystemExit(
                    f"expected job mapping header '<job-id>:' at {workflow_path}:{lineno}: {content!r}"
                )
            job_name = _unquote_yaml_scalar(content[:-1])
            if not JOB_ID_RE.fullmatch(job_name):
                raise SystemExit(f"invalid job ID {job_name!r} at {workflow_path}:{lineno}")
            if job_name in jobs:
                raise SystemExit(f"duplicate job {job_name!r} at {workflow_path}:{lineno}")
            jobs[job_name] = {"if": None, "needs": []}
            current_job = job_name
            prop_indent = None
            continue

        assert current_job is not None
        if prop_indent is None:
            prop_indent = indent
        elif indent < prop_indent:
            raise SystemExit(
                f"unexpected indentation in job {current_job!r} at {workflow_path}:{lineno}"
            )

        if indent == prop_indent:
            key, sep, rest = content.partition(":")
            if not sep:
                raise SystemExit(
                    f"expected mapping key in job {current_job!r} at {workflow_path}:{lineno}: {content!r}"
                )
            key = key.strip()
            val = rest.strip()
            if key == "if":
                if jobs[current_job]["if"] is not None:
                    raise SystemExit(
                        f"duplicate 'if:' key in job {current_job!r} at {workflow_path}:{lineno}"
                    )
                if not val or YAML_BLOCK_SCALAR_RE.fullmatch(val):
                    raise SystemExit(
                        f"unsupported multi-line or empty 'if:' in job {current_job!r} "
                        f"at {workflow_path}:{lineno}"
                    )
                jobs[current_job]["if"] = _unquote_yaml_scalar(val)
            elif key == "needs":
                if current_job in seen_needs:
                    raise SystemExit(
                        f"duplicate 'needs:' key in job {current_job!r} at {workflow_path}:{lineno}"
                    )
                seen_needs.add(current_job)
                if not val:
                    in_needs_seq = True
                    needs_seq_indent = None
                elif YAML_BLOCK_SCALAR_RE.fullmatch(val):
                    raise SystemExit(
                        f"unsupported block scalar 'needs:' in job {current_job!r} "
                        f"at {workflow_path}:{lineno}"
                    )
                elif val.startswith("[") and val.endswith("]"):
                    inner = val[1:-1].strip()
                    if not inner:
                        raise SystemExit(
                            f"empty 'needs: []' in job {current_job!r} at {workflow_path}:{lineno}"
                        )
                    for part in inner.split(","):
                        _add_need(current_job, part, lineno)
                else:
                    _add_need(current_job, val, lineno)
            elif YAML_BLOCK_SCALAR_RE.fullmatch(val):
                block_scalar_owner_indent = indent
            continue

        block_scalar_owner_indent = _maybe_start_block_scalar(content, indent)

    _finish_needs_seq(len(lines) + 1)

    if not found_jobs or not jobs:
        raise SystemExit(f"no jobs found in workflow {workflow_path}")
    return jobs


REQUIRED_FAST_CI_JOBS: frozenset[str] = frozenset(
    {
        "plan",
        "rustsec",
        "debug-build",
        "core",
        "smoke",
        "formal-lean",
        "formal-kani",
        "transport-boundaries",
    }
)

REQUIRED_FULL_CI_JOBS: frozenset[str] = frozenset(
    {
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
    }
)


REQUIRED_FULL_NON_PR_CI_JOBS: frozenset[str] = frozenset({"attest-release"})


def load_ci_gate_tiers(
    workflow_path: pathlib.Path,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    jobs = _parse_ci_workflow_jobs(workflow_path)
    if "ci-gate" not in jobs:
        raise SystemExit(f"workflow {workflow_path} is missing required 'ci-gate' job")
    if "plan" not in jobs:
        raise SystemExit(f"workflow {workflow_path} is missing required 'plan' job")

    gate_if = jobs["ci-gate"]["if"]
    if not isinstance(gate_if, str) or _normalize_gha_expr(gate_if) != "always()":
        raise SystemExit(
            f"'ci-gate' in {workflow_path} must declare 'if: ${{{{ always() }}}}', got {gate_if!r}"
        )

    gate_needs = jobs["ci-gate"]["needs"]
    assert isinstance(gate_needs, list)
    if not gate_needs:
        raise SystemExit(f"'ci-gate' in {workflow_path} has empty 'needs:' list")

    defined_non_gate = set(jobs) - {"ci-gate"}
    gate_needs_set = set(gate_needs)
    missing_from_gate = sorted(defined_non_gate - gate_needs_set)
    unknown_in_gate = sorted(gate_needs_set - defined_non_gate)
    if missing_from_gate or unknown_in_gate:
        raise SystemExit(
            f"'ci-gate' needs mismatch in {workflow_path}: "
            f"omitted_jobs={missing_from_gate} unknown_needs={unknown_in_gate}"
        )

    fast_jobs: list[str] = []
    full_jobs: list[str] = []
    full_non_pr_jobs: list[str] = []
    for job_name in gate_needs:
        cond = jobs[job_name]["if"]
        if cond is None:
            fast_jobs.append(job_name)
        elif isinstance(cond, str) and _normalize_gha_expr(cond) == FULL_TIER_IF_EXPR:
            full_jobs.append(job_name)
        elif isinstance(cond, str) and _normalize_gha_expr(cond) == FULL_NON_PR_IF_EXPR:
            full_non_pr_jobs.append(job_name)
        else:
            raise SystemExit(
                f"unrecognized job-level 'if:' on {job_name!r} in {workflow_path}: {cond!r}"
            )

    fast_set = set(fast_jobs)
    full_set = set(full_jobs)
    full_non_pr_set = set(full_non_pr_jobs)
    missing_fast = sorted(REQUIRED_FAST_CI_JOBS - fast_set)
    missing_full = sorted(REQUIRED_FULL_CI_JOBS - full_set)
    missing_full_non_pr = sorted(REQUIRED_FULL_NON_PR_CI_JOBS - full_non_pr_set)
    if missing_fast or missing_full or missing_full_non_pr:
        raise SystemExit(
            f"mandatory CI tier jobs missing or demoted in {workflow_path}: "
            f"missing_fast={missing_fast} missing_full={missing_full} "
            f"missing_full_non_pr={missing_full_non_pr}"
        )

    for job_name in fast_jobs:
        job_needs = jobs[job_name]["needs"]
        assert isinstance(job_needs, list)
        bad_deps = sorted(set(job_needs) & (full_set | full_non_pr_set))
        if bad_deps:
            raise SystemExit(
                f"fast-tier job {job_name!r} in {workflow_path} depends on full-tier job(s): {bad_deps}"
            )

    for job_name in full_jobs:
        job_needs = jobs[job_name]["needs"]
        assert isinstance(job_needs, list)
        bad_deps = sorted(set(job_needs) & full_non_pr_set)
        if bad_deps:
            raise SystemExit(
                f"full-tier job {job_name!r} in {workflow_path} depends on non-PR-only job(s): {bad_deps}"
            )

    return tuple(fast_jobs), tuple(full_jobs), tuple(full_non_pr_jobs)


def cmd_ci_gate(args: argparse.Namespace) -> int:
    workflow_path = pathlib.Path(args.workflow)
    fast_jobs, full_jobs, full_non_pr_jobs = load_ci_gate_tiers(workflow_path)
    full = os.environ["FULL_TIER"]
    event_name = os.environ.get("EVENT_NAME", "").strip()
    if not event_name:
        raise SystemExit("GATE FAILURE: EVENT_NAME must be set to github.event_name")
    needs = json.loads(os.environ["NEEDS_JSON"])
    if not isinstance(needs, dict):
        raise SystemExit(f"GATE FAILURE: NEEDS_JSON must decode to a JSON object, got {type(needs).__name__}")

    errors: list[str] = []
    expected_jobs = set(fast_jobs) | set(full_jobs) | set(full_non_pr_jobs)
    actual_jobs = set(needs.keys())
    missing_needs = sorted(expected_jobs - actual_jobs)
    extra_needs = sorted(actual_jobs - expected_jobs)
    if missing_needs:
        errors.append(f"NEEDS_JSON missing expected ci-gate jobs: {missing_needs}")
    if extra_needs:
        errors.append(f"NEEDS_JSON contained unexpected jobs not in ci-gate.needs: {extra_needs}")

    def _job_result(job_name: str) -> object:
        entry = needs.get(job_name)
        return entry.get("result") if isinstance(entry, dict) else None

    for job in fast_jobs:
        res = _job_result(job)
        if res != "success":
            errors.append(f"fast job {job} result={res!r} (expected 'success')")
    if full == "true":
        for job in full_jobs:
            res = _job_result(job)
            if res != "success":
                errors.append(f"full job {job} result={res!r} (expected 'success')")
        expected_non_pr = "skipped" if event_name == "pull_request" else "success"
        for job in full_non_pr_jobs:
            res = _job_result(job)
            if res != expected_non_pr:
                errors.append(
                    f"full non-PR job {job} (event={event_name}) result={res!r} (expected {expected_non_pr!r})"
                )
    elif full == "false":
        for job in (*full_jobs, *full_non_pr_jobs):
            res = _job_result(job)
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
    print(
        f"CI gate passed ({mode}; event={event_name}; {len(fast_jobs)} fast, "
        f"{len(full_jobs)} full, {len(full_non_pr_jobs)} full-non-PR jobs)."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CI verification helpers for agmi.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_crypto = sub.add_parser(
        "crypto-single-provider",
        help="Verify zero ring crates and a single locked aws-lc-rs version",
    )
    p_crypto.set_defaults(func=cmd_crypto_single_provider)

    p_sbom = sub.add_parser(
        "generate-sbom",
        help="Generate deterministic SPDX 2.3 JSON SBOM from Cargo.toml, Cargo.lock, and target graph",
    )
    p_sbom.add_argument("--cargo-toml", default="Cargo.toml")
    p_sbom.add_argument("--cargo-lock", default="Cargo.lock")
    p_sbom.add_argument("--target", default="x86_64-unknown-linux-musl")
    p_sbom.add_argument("--commit", required=True)
    p_sbom.add_argument("--created", default=None)
    p_sbom.add_argument("--binary-sha256", default=None)
    p_sbom.add_argument("--output", required=True)
    p_sbom.set_defaults(func=cmd_generate_sbom)

    p_core = sub.add_parser(
        "run-core-tests",
        help="Verify exact 7 core test targets, run transport boundary unit tests, then run all 7 in parallel",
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

    p_ext_crate = sub.add_parser(
        "check-extracted-crate",
        help="Verify extracted .crate markdown links resolve inside archive and enforce released CHANGELOG on tags",
    )
    p_ext_crate.add_argument("extracted_dir", help="Path to extracted agmi-<version> directory")
    p_ext_crate.add_argument("--version", default=None, help="Expected package version")
    p_ext_crate.add_argument(
        "--require-released-changelog",
        action="store_true",
        help="Reject (unreleased) or mismatched top CHANGELOG.md heading",
    )
    p_ext_crate.set_defaults(func=cmd_check_extracted_crate)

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
        help="Enforce fail-closed fast/full CI tier verdict derived from .github/workflows/ci.yml",
    )
    p_gate.add_argument(
        "--workflow",
        default=str(DEFAULT_CI_WORKFLOW),
        help="Path to CI workflow YAML (default: .github/workflows/ci.yml)",
    )
    p_gate.set_defaults(func=cmd_ci_gate)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
