#!/usr/bin/env python3
"""Unit and CLI contract tests for tools/sign-release.py."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGN_TOOL = REPO_ROOT / "tools" / "sign-release.py"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

VERSION = "9.8.7"
TARGET = "x86_64-unknown-linux-musl"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
BINARY_SHA256 = "b" * 64


def raw_sign_sums_for_verify_test(assets_dir: Path, priv_path: Path, key_id: str) -> None:
    """Create a raw Ed25519 SHA256SUMS.sig directly so cmd_verify negative tests can exercise bad BUILD-INFO."""
    with tempfile.TemporaryDirectory(prefix="agmi-raw-sig-") as td:
        sig_bin = Path(td) / "sig.bin"
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(priv_path),
                "-in",
                str(assets_dir / "SHA256SUMS"),
                "-out",
                str(sig_bin),
            ],
            check=True,
            capture_output=True,
        )
        raw_sig = sig_bin.read_bytes()
    assert len(raw_sig) == 64
    envelope = f"agmi-ed25519-v1\n{key_id} {raw_sig.hex()}\n".encode("ascii")
    (assets_dir / "SHA256SUMS.sig").write_bytes(envelope)


def generate_ed25519_keypair(directory: Path, name: str) -> tuple[Path, Path, str, bytes]:
    priv = directory / f"{name}-priv.pem"
    pub = directory / f"{name}-pub.pem"
    der = directory / f"{name}-pub.der"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    os.chmod(priv, 0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(pub), "-outform", "DER", "-out", str(der)],
        check=True,
        capture_output=True,
    )
    der_bytes = der.read_bytes()
    assert len(der_bytes) == 44 and der_bytes[:12] == ED25519_SPKI_PREFIX
    raw_pub = der_bytes[12:]
    key_id = hashlib.sha256(raw_pub).hexdigest()
    return priv, pub, key_id, raw_pub


def create_valid_assets(
    assets_dir: Path,
    *,
    version: str = VERSION,
    target: str = TARGET,
    commit: str = COMMIT,
    source_dirty: str = "clean",
    bi_version: str | None = None,
    bi_target: str | None = None,
    binary_sha256: str = BINARY_SHA256,
) -> dict[str, str]:
    assets_dir.mkdir(parents=True, exist_ok=True)
    archive = f"agmi-v{version}-{target}.tar.gz"
    sources = f"agmi-{version}-third-party-sources.tar.gz"
    crate = f"agmi-{version}.crate"

    build_info = "\n".join(
        [
            "build_format=1",
            f"package_version={bi_version or version}",
            f"commit={commit}",
            f"source_dirty={source_dirty}",
            f"target={bi_target or target}",
            "profile=release",
            "journal_schema=5",
            "stop_timeout=infinity",
            "update_protocol=1",
            f"unit_agmi_service_sha256={'a' * 64}",
            f"unit_agmi_health_service_sha256={'a' * 64}",
            f"unit_agmi_health_timer_sha256={'a' * 64}",
            f"adapter_hermes_sha256={'a' * 64}",
            f"adapter_openclaw_sha256={'a' * 64}",
            f"binary_sha256={binary_sha256}",
        ]
    ).encode("ascii") + b"\n"

    payloads = [
        ("BUILD-INFO.txt", build_info),
        (archive, b"fake-tarball-payload-bytes\n"),
        (sources, b"fake-third-party-sources-bytes\n"),
        (crate, b"fake-crate-payload-bytes\n"),
    ]
    hashes: dict[str, str] = {}
    sums_lines: list[str] = []
    for name, content in payloads:
        (assets_dir / name).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        hashes[name] = digest
        sums_lines.append(f"{digest}  {name}\n")
    (assets_dir / "SHA256SUMS").write_bytes("".join(sums_lines).encode("ascii"))
    return hashes


def run_tool(*args: str, timeout: float = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SIGN_TOOL), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


class ReleaseSigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agmi-test-signing-")
        self.root = Path(self._tmp.name)
        self.keys_dir = self.root / "keys"
        self.keys_dir.mkdir(mode=0o700)
        self.k1 = generate_ed25519_keypair(self.keys_dir, "k1")
        self.k2 = generate_ed25519_keypair(self.keys_dir, "k2")
        self.k3 = generate_ed25519_keypair(self.keys_dir, "k3")
        # Order k_lo < k_hi by key ID so sorting tests are deterministic.
        ordered = sorted([self.k1, self.k2, self.k3], key=lambda item: item[2])
        self.k_lo, self.k_mid, self.k_hi = ordered

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_single_key_sign_and_verify_round_trip(self) -> None:
        assets = self.root / "single"
        create_valid_assets(assets)
        priv, pub, kid, _ = self.k_lo

        res_sign = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
            "--expected-binary-sha256", BINARY_SHA256,
        )
        self.assertEqual(res_sign.returncode, 0, res_sign.stderr)

        sig_path = assets / "SHA256SUMS.sig"
        self.assertTrue(sig_path.is_file() and not sig_path.is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(sig_path).st_mode), 0o644)
        sig_bytes = sig_path.read_bytes()
        self.assertTrue(sig_bytes.startswith(b"agmi-ed25519-v1\n"))
        self.assertEqual(len(sig_bytes), len(b"agmi-ed25519-v1\n") + 64 + 1 + 128 + 1)

        res_verify = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
            "--expected-binary-sha256", BINARY_SHA256,
        )
        self.assertEqual(res_verify.returncode, 0, res_verify.stderr)

        # Also succeeds without --expected-commit.
        res_verify_nocommit = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertEqual(res_verify_nocommit.returncode, 0, res_verify_nocommit.stderr)

    def test_dual_key_rotation_sorts_strictly_ascending_regardless_of_cli_order(self) -> None:
        priv_lo, pub_lo, kid_lo, _ = self.k_lo
        priv_hi, pub_hi, kid_hi, _ = self.k_hi

        a1 = self.root / "dual_hi_first"
        create_valid_assets(a1)
        r1 = run_tool(
            "sign",
            "--assets", str(a1),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv_hi),
            "--private-key", str(priv_lo),
            "--expect-key-id", kid_hi,
            "--expect-key-id", kid_lo,
            "--expected-commit", COMMIT,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)

        a2 = self.root / "dual_lo_first"
        create_valid_assets(a2)
        r2 = run_tool(
            "sign",
            "--assets", str(a2),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv_lo),
            "--private-key", str(priv_hi),
            "--expect-key-id", kid_lo,
            "--expect-key-id", kid_hi,
            "--expected-commit", COMMIT,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)

        # Pure Ed25519 is deterministic: both runs must emit byte-identical envelopes sorted ascending.
        sig1 = (a1 / "SHA256SUMS.sig").read_bytes()
        sig2 = (a2 / "SHA256SUMS.sig").read_bytes()
        self.assertEqual(sig1, sig2)
        rows = sig1.decode("ascii").splitlines()[1:]
        self.assertEqual(len(rows), 2)
        self.assertEqual([row.split(" ")[0] for row in rows], [kid_lo, kid_hi])

        # Verify succeeds regardless of CLI public-key order.
        v1 = run_tool(
            "verify",
            "--assets", str(a1),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub_hi),
            "--public-key", str(pub_lo),
            "--expect-key-id", kid_lo,
            "--expect-key-id", kid_hi,
            "--expected-commit", COMMIT,
        )
        self.assertEqual(v1.returncode, 0, v1.stderr)

    def test_sign_refuses_symlink_and_unsafe_private_key_permissions(self) -> None:
        assets = self.root / "bad_key"
        create_valid_assets(assets)
        priv, _, kid, _ = self.k_lo

        # Symlink private key refused.
        link_priv = self.keys_dir / "link-priv.pem"
        os.symlink(priv, link_priv)
        r_sym = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(link_priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_sym.returncode, 0)
        self.assertIn("symlink", r_sym.stderr.lower())
        self.assertFalse((assets / "SHA256SUMS.sig").exists())

        # Unsafe permissions (0o644, 0o640, 0o604) refused.
        for bad_mode in (0o644, 0o640, 0o604):
            bad_priv = self.keys_dir / f"priv-{oct(bad_mode)}.pem"
            bad_priv.write_bytes(priv.read_bytes())
            os.chmod(bad_priv, bad_mode)
            r_perm = run_tool(
                "sign",
                "--assets", str(assets),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(bad_priv),
                "--expect-key-id", kid,
                "--expected-commit", COMMIT,
            )
            self.assertNotEqual(r_perm.returncode, 0, f"mode {oct(bad_mode)} should fail")
            self.assertIn("permission", r_perm.stderr.lower())
            self.assertFalse((assets / "SHA256SUMS.sig").exists())

    def test_sign_refuses_existing_sig_file_or_dangling_symlink(self) -> None:
        priv, _, kid, _ = self.k_lo

        # Existing regular file refused without overwriting.
        assets = self.root / "existing_sig"
        create_valid_assets(assets)
        sentinel = b"do-not-overwrite\n"
        (assets / "SHA256SUMS.sig").write_bytes(sentinel)
        r_exist = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_exist.returncode, 0)
        self.assertEqual((assets / "SHA256SUMS.sig").read_bytes(), sentinel)

        # Dangling symlink at SHA256SUMS.sig also refused.
        assets2 = self.root / "dangling_sig"
        create_valid_assets(assets2)
        os.symlink(self.root / "nonexistent-target", assets2 / "SHA256SUMS.sig")
        r_dang = run_tool(
            "sign",
            "--assets", str(assets2),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_dang.returncode, 0)
        self.assertTrue((assets2 / "SHA256SUMS.sig").is_symlink())

    def test_sign_refuses_key_id_mismatch_duplicates_and_non_ed25519(self) -> None:
        assets = self.root / "key_mismatch"
        create_valid_assets(assets)
        priv_lo, _, kid_lo, _ = self.k_lo
        priv_mid, _, kid_mid, _ = self.k_mid
        priv_hi, _, kid_hi, _ = self.k_hi

        # Mismatched expected key ID.
        r_wrong = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv_lo),
            "--expect-key-id", kid_hi,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_wrong.returncode, 0)

        # Duplicate key / duplicate expected key ID.
        r_dup = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv_lo),
            "--private-key", str(priv_lo),
            "--expect-key-id", kid_lo,
            "--expect-key-id", kid_lo,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_dup.returncode, 0)

        # Three keys refused (max 2).
        r_three = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv_lo),
            "--private-key", str(priv_mid),
            "--private-key", str(priv_hi),
            "--expect-key-id", kid_lo,
            "--expect-key-id", kid_mid,
            "--expect-key-id", kid_hi,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_three.returncode, 0)

        # Non-Ed25519 (EC P-256) key refused by SPKI DER prefix check.
        ec_priv = self.keys_dir / "p256-priv.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", str(ec_priv)],
            check=True,
            capture_output=True,
        )
        os.chmod(ec_priv, 0o600)
        r_ec = run_tool(
            "sign",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(ec_priv),
            "--expect-key-id", kid_lo,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_ec.returncode, 0)
        self.assertIn("ed25519", r_ec.stderr.lower())

    def test_sign_refuses_invalid_sums_and_asset_defects(self) -> None:
        priv, _, kid, _ = self.k_lo

        # 1. Wrong line order.
        a_order = self.root / "bad_order"
        create_valid_assets(a_order)
        lines = (a_order / "SHA256SUMS").read_bytes().splitlines(keepends=True)
        (a_order / "SHA256SUMS").write_bytes(lines[1] + lines[0] + lines[2] + lines[3])
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_order), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

        # 2. Extra 5th line.
        a_extra = self.root / "bad_extra"
        create_valid_assets(a_extra)
        sums_orig = (a_extra / "SHA256SUMS").read_bytes()
        (a_extra / "SHA256SUMS").write_bytes(sums_orig + f"{'0' * 64}  extra.txt\n".encode("ascii"))
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_extra), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

        # 3. CRLF line endings.
        a_crlf = self.root / "bad_crlf"
        create_valid_assets(a_crlf)
        (a_crlf / "SHA256SUMS").write_bytes((a_crlf / "SHA256SUMS").read_bytes().replace(b"\n", b"\r\n"))
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_crlf), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

        # 4. Missing asset file.
        a_miss = self.root / "bad_missing"
        create_valid_assets(a_miss)
        (a_miss / f"agmi-{VERSION}.crate").unlink()
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_miss), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

        # 5. Asset hash mismatch.
        a_hash = self.root / "bad_hash"
        create_valid_assets(a_hash)
        (a_hash / f"agmi-{VERSION}.crate").write_bytes(b"corrupted-crate-bytes\n")
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_hash), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

        # 6. Symlink asset file refused.
        a_sym = self.root / "bad_sym_asset"
        create_valid_assets(a_sym)
        crate_file = a_sym / f"agmi-{VERSION}.crate"
        real_copy = self.root / "external.crate"
        real_copy.write_bytes(crate_file.read_bytes())
        crate_file.unlink()
        os.symlink(real_copy, crate_file)
        self.assertNotEqual(
            run_tool("sign", "--assets", str(a_sym), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )

    def test_sign_refuses_invalid_build_info_and_binary_sha256_before_signing(self) -> None:
        priv, _, kid, _ = self.k_lo
        # Use a mode-0600 non-PEM placeholder key to prove metadata checks fail BEFORE OpenSSL key derivation.
        dummy_priv = self.keys_dir / "not-a-key.pem"
        dummy_priv.write_bytes(b"not-valid-pem\n")
        os.chmod(dummy_priv, 0o600)

        # 1. Missing required --expected-commit rejected by CLI parser.
        a_missing_commit = self.root / "sign_missing_commit"
        create_valid_assets(a_missing_commit)
        r_missing = run_tool(
            "sign",
            "--assets", str(a_missing_commit),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_missing.returncode, 0)
        self.assertFalse((a_missing_commit / "SHA256SUMS.sig").exists())

        # 2. Wrong --expected-commit refused BEFORE key derivation or writing SHA256SUMS.sig.
        a_wrong_commit = self.root / "sign_wrong_commit"
        create_valid_assets(a_wrong_commit, commit="1" * 40)
        r_commit = run_tool(
            "sign",
            "--assets", str(a_wrong_commit),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(dummy_priv),
            "--expect-key-id", kid,
            "--expected-commit", "2" * 40,
        )
        self.assertNotEqual(r_commit.returncode, 0)
        self.assertIn("commit mismatch", r_commit.stderr.lower())
        self.assertFalse((a_wrong_commit / "SHA256SUMS.sig").exists())

        # 3. Wrong target in BUILD-INFO.txt refused before writing SHA256SUMS.sig.
        a_wrong_target = self.root / "sign_wrong_target"
        create_valid_assets(a_wrong_target, bi_target="aarch64-unknown-linux-musl")
        r_target = run_tool(
            "sign",
            "--assets", str(a_wrong_target),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(dummy_priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_target.returncode, 0)
        self.assertIn("target mismatch", r_target.stderr.lower())
        self.assertFalse((a_wrong_target / "SHA256SUMS.sig").exists())

        # 4. Wrong package_version in BUILD-INFO.txt refused before writing SHA256SUMS.sig.
        a_wrong_ver = self.root / "sign_wrong_version"
        create_valid_assets(a_wrong_ver, bi_version="9.8.8")
        r_ver = run_tool(
            "sign",
            "--assets", str(a_wrong_ver),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(dummy_priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_ver.returncode, 0)
        self.assertIn("package_version mismatch", r_ver.stderr.lower())
        self.assertFalse((a_wrong_ver / "SHA256SUMS.sig").exists())

        # 5. source_dirty=dirty refused before writing SHA256SUMS.sig.
        a_dirty = self.root / "sign_dirty"
        create_valid_assets(a_dirty, source_dirty="dirty")
        r_dirty = run_tool(
            "sign",
            "--assets", str(a_dirty),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(dummy_priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
        )
        self.assertNotEqual(r_dirty.returncode, 0)
        self.assertIn("source_dirty", r_dirty.stderr.lower())
        self.assertFalse((a_dirty / "SHA256SUMS.sig").exists())

        # 6. Mismatched --expected-binary-sha256 refused before key derivation or writing SHA256SUMS.sig.
        a_bin = self.root / "sign_wrong_bin_sha"
        create_valid_assets(a_bin, binary_sha256="b" * 64)
        r_bin = run_tool(
            "sign",
            "--assets", str(a_bin),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(dummy_priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
            "--expected-binary-sha256", "c" * 64,
        )
        self.assertNotEqual(r_bin.returncode, 0)
        self.assertIn("binary_sha256 mismatch", r_bin.stderr.lower())
        self.assertFalse((a_bin / "SHA256SUMS.sig").exists())

        # 7. Malformed --expected-binary-sha256 refused.
        r_bad_hex = run_tool(
            "sign",
            "--assets", str(a_bin),
            "--version", VERSION,
            "--target", TARGET,
            "--private-key", str(priv),
            "--expect-key-id", kid,
            "--expected-commit", COMMIT,
            "--expected-binary-sha256", "B" * 64,
        )
        self.assertNotEqual(r_bad_hex.returncode, 0)
        self.assertIn("expected-binary-sha256", r_bad_hex.stderr.lower())
        self.assertFalse((a_bin / "SHA256SUMS.sig").exists())

    def test_verify_rejects_tampered_sums_and_signature_byte(self) -> None:
        priv, pub, kid, _ = self.k_lo
        assets = self.root / "tamper"
        create_valid_assets(assets)
        self.assertEqual(
            run_tool("sign", "--assets", str(assets), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )
        orig_sums = (assets / "SHA256SUMS").read_bytes()
        orig_sig = (assets / "SHA256SUMS.sig").read_bytes()

        # Tamper 1 byte of SHA256SUMS (trailing newline replaced -> fails signature check).
        (assets / "SHA256SUMS").write_bytes(orig_sums + b"\n")
        r_sums = run_tool("verify", "--assets", str(assets), "--version", VERSION, "--target", TARGET, "--public-key", str(pub), "--expect-key-id", kid)
        self.assertNotEqual(r_sums.returncode, 0)
        self.assertIn("signature verification failed", r_sums.stderr.lower())

        # Restore sums, flip 1 hex nibble in signature.
        (assets / "SHA256SUMS").write_bytes(orig_sums)
        sig_text = orig_sig.decode("ascii")
        header, row = sig_text.splitlines()
        row_kid, row_sig = row.split(" ")
        flipped = ("0" if row_sig[0] != "0" else "1") + row_sig[1:]
        (assets / "SHA256SUMS.sig").write_bytes(f"{header}\n{row_kid} {flipped}\n".encode("ascii"))
        r_sig = run_tool("verify", "--assets", str(assets), "--version", VERSION, "--target", TARGET, "--public-key", str(pub), "--expect-key-id", kid)
        self.assertNotEqual(r_sig.returncode, 0)
        self.assertIn("signature verification failed", r_sig.stderr.lower())

    def test_verify_rejects_signature_grammar_defects(self) -> None:
        priv_lo, pub_lo, kid_lo, _ = self.k_lo
        priv_mid, pub_mid, kid_mid, _ = self.k_mid
        priv_hi, pub_hi, kid_hi, _ = self.k_hi

        assets = self.root / "grammar"
        create_valid_assets(assets)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(assets),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv_lo),
                "--private-key", str(priv_hi),
                "--expect-key-id", kid_lo,
                "--expect-key-id", kid_hi,
                "--expected-commit", COMMIT,
            ).returncode,
            0,
        )
        valid_dual = (assets / "SHA256SUMS.sig").read_bytes()
        lines = valid_dual.decode("ascii").splitlines()
        header, row_lo, row_hi = lines[0], lines[1], lines[2]

        # Also sign with k_mid in a separate dir to get a real 3rd row.
        a3 = self.root / "grammar_third"
        create_valid_assets(a3)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(a3),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv_mid),
                "--expect-key-id", kid_mid,
                "--expected-commit", COMMIT,
            ).returncode,
            0,
        )
        row_mid = (a3 / "SHA256SUMS.sig").read_text(encoding="ascii").splitlines()[1]

        bad_envelopes = {
            "uppercase_hex": f"{header}\n{row_lo.upper()}\n{row_hi}\n".encode("ascii"),
            "third_row": f"{header}\n{row_lo}\n{row_mid}\n{row_hi}\n".encode("ascii"),
            "duplicate_row": f"{header}\n{row_lo}\n{row_lo}\n".encode("ascii"),
            "unsorted_rows": f"{header}\n{row_hi}\n{row_lo}\n".encode("ascii"),
            "crlf": valid_dual.replace(b"\n", b"\r\n"),
            "missing_final_lf": valid_dual[:-1],
            "extra_trailing_lf": valid_dual + b"\n",
            "wrong_header": b"agmi-ed25519-v2\n" + f"{row_lo}\n{row_hi}\n".encode("ascii"),
            "empty": b"",
            "oversized": valid_dual + (b" " * 512),
        }
        for label, payload in bad_envelopes.items():
            (assets / "SHA256SUMS.sig").write_bytes(payload)
            res = run_tool(
                "verify",
                "--assets", str(assets),
                "--version", VERSION,
                "--target", TARGET,
                "--public-key", str(pub_lo),
                "--public-key", str(pub_hi),
                "--expect-key-id", kid_lo,
                "--expect-key-id", kid_hi,
            )
            self.assertNotEqual(res.returncode, 0, f"grammar defect {label} must fail")

    def test_verify_rejects_unknown_companion_and_missing_required_signer(self) -> None:
        priv_lo, pub_lo, kid_lo, _ = self.k_lo
        priv_hi, pub_hi, kid_hi, _ = self.k_hi

        # Dual-signed A+B verified against A-only -> publisher gate MUST reject unknown companion row!
        dual_assets = self.root / "unknown_companion"
        create_valid_assets(dual_assets)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(dual_assets),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv_lo),
                "--private-key", str(priv_hi),
                "--expect-key-id", kid_lo,
                "--expect-key-id", kid_hi,
                "--expected-commit", COMMIT,
            ).returncode,
            0,
        )
        r_unknown = run_tool(
            "verify",
            "--assets", str(dual_assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub_lo),
            "--expect-key-id", kid_lo,
        )
        self.assertNotEqual(r_unknown.returncode, 0)
        self.assertIn("authorized", r_unknown.stderr.lower())

        # Single-signed A verified against A+B -> MUST reject missing required signer!
        single_assets = self.root / "missing_signer"
        create_valid_assets(single_assets)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(single_assets),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv_lo),
                "--expect-key-id", kid_lo,
                "--expected-commit", COMMIT,
            ).returncode,
            0,
        )
        r_missing = run_tool(
            "verify",
            "--assets", str(single_assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub_lo),
            "--public-key", str(pub_hi),
            "--expect-key-id", kid_lo,
            "--expect-key-id", kid_hi,
        )
        self.assertNotEqual(r_missing.returncode, 0)
        self.assertIn("authorized", r_missing.stderr.lower())

    def test_verify_rejects_build_info_mismatches_and_post_sign_payload_tamper(self) -> None:
        priv, pub, kid, _ = self.k_lo

        # 1. Commit mismatch with --expected-commit.
        a_commit = self.root / "bi_commit"
        create_valid_assets(a_commit, commit="1" * 40)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(a_commit),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv),
                "--expect-key-id", kid,
                "--expected-commit", "1" * 40,
            ).returncode,
            0,
        )
        r_commit = run_tool(
            "verify",
            "--assets", str(a_commit),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            "--expected-commit", "2" * 40,
        )
        self.assertNotEqual(r_commit.returncode, 0)
        self.assertIn("commit", r_commit.stderr.lower())

        # 1b. binary_sha256 mismatch with --expected-binary-sha256 (and malformed hex).
        r_bin_sha = run_tool(
            "verify",
            "--assets", str(a_commit),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            "--expected-commit", "1" * 40,
            "--expected-binary-sha256", "c" * 64,
        )
        self.assertNotEqual(r_bin_sha.returncode, 0)
        self.assertIn("binary_sha256", r_bin_sha.stderr.lower())

        r_bin_bad = run_tool(
            "verify",
            "--assets", str(a_commit),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            "--expected-binary-sha256", "not-hex",
        )
        self.assertNotEqual(r_bin_bad.returncode, 0)
        self.assertIn("expected-binary-sha256", r_bin_bad.stderr.lower())

        # 2. BUILD-INFO package_version mismatch (signed directly because cmd_sign refuses bad BUILD-INFO).
        a_ver = self.root / "bi_ver"
        create_valid_assets(a_ver, bi_version="9.8.8")
        raw_sign_sums_for_verify_test(a_ver, priv, kid)
        r_ver = run_tool(
            "verify",
            "--assets", str(a_ver),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_ver.returncode, 0)
        self.assertIn("package_version", r_ver.stderr.lower())

        # 3. BUILD-INFO source_dirty=dirty rejected by verify.
        a_dirty = self.root / "bi_dirty"
        create_valid_assets(a_dirty, source_dirty="dirty")
        raw_sign_sums_for_verify_test(a_dirty, priv, kid)
        r_dirty = run_tool(
            "verify",
            "--assets", str(a_dirty),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_dirty.returncode, 0)
        self.assertIn("source_dirty", r_dirty.stderr.lower())

        # 3b. BUILD-INFO target mismatch rejected by verify.
        a_tgt = self.root / "bi_target"
        create_valid_assets(a_tgt, bi_target="aarch64-unknown-linux-musl")
        raw_sign_sums_for_verify_test(a_tgt, priv, kid)
        r_tgt = run_tool(
            "verify",
            "--assets", str(a_tgt),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_tgt.returncode, 0)
        self.assertIn("target", r_tgt.stderr.lower())

        # 4. Payload tampered after valid signature created.
        a_payload = self.root / "post_sign_payload"
        create_valid_assets(a_payload)
        self.assertEqual(
            run_tool("sign", "--assets", str(a_payload), "--version", VERSION, "--target", TARGET, "--private-key", str(priv), "--expect-key-id", kid, "--expected-commit", COMMIT).returncode,
            0,
        )
        # Symlink public key refused in verify.
        link_pub = self.keys_dir / "link-pub.pem"
        os.symlink(pub, link_pub)
        r_sym_pub = run_tool(
            "verify",
            "--assets", str(a_payload),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(link_pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_sym_pub.returncode, 0)
        self.assertIn("symlink", r_sym_pub.stderr.lower())

        (a_payload / f"agmi-v{VERSION}-{TARGET}.tar.gz").write_bytes(b"tampered-after-sign\n")
        r_payload = run_tool(
            "verify",
            "--assets", str(a_payload),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(r_payload.returncode, 0)
        self.assertIn("sha-256 mismatch", r_payload.stderr.lower())

    def test_verify_authenticates_signature_before_parsing_sums(self) -> None:
        _, pub, kid, _ = self.k_lo
        assets = self.root / "auth_before_parse"
        create_valid_assets(assets)
        # Corrupt BOTH SHA256SUMS (malformed) AND SHA256SUMS.sig (syntactically valid hex, invalid crypto sig).
        (assets / "SHA256SUMS").write_bytes(b"not a valid sums manifest\n")
        (assets / "SHA256SUMS.sig").write_bytes(f"agmi-ed25519-v1\n{kid} {'0' * 128}\n".encode("ascii"))
        res = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("signature verification failed", res.stderr.lower())

    def test_verify_and_sign_reject_unwritten_fifo_without_blocking(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo unavailable on this platform")
        priv, pub, kid, _ = self.k_lo
        assets = self.root / "fifo_verify"
        create_valid_assets(assets)
        self.assertEqual(
            run_tool(
                "sign",
                "--assets", str(assets),
                "--version", VERSION,
                "--target", TARGET,
                "--private-key", str(priv),
                "--expect-key-id", kid,
                "--expected-commit", COMMIT,
            ).returncode,
            0,
        )

        # Unwritten FIFO supplied in place of --public-key must fail immediately without blocking.
        fifo_pub = self.keys_dir / "pub.fifo"
        os.mkfifo(fifo_pub, 0o600)
        res_pub = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(fifo_pub),
            "--expect-key-id", kid,
            timeout=5,
        )
        self.assertNotEqual(res_pub.returncode, 0)
        self.assertIn("non-regular", res_pub.stderr.lower())

        # Unwritten FIFO supplied in place of a release asset must also fail immediately without blocking.
        crate_path = assets / f"agmi-{VERSION}.crate"
        crate_path.unlink()
        os.mkfifo(crate_path, 0o600)
        res_asset = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            timeout=5,
        )
        self.assertNotEqual(res_asset.returncode, 0)
        self.assertIn("non-regular", res_asset.stderr.lower())

        # Unwritten FIFO supplied in place of SHA256SUMS.sig must also fail immediately without blocking.
        sig_path = assets / "SHA256SUMS.sig"
        sig_path.unlink()
        os.mkfifo(sig_path, 0o600)
        res_sig = run_tool(
            "verify",
            "--assets", str(assets),
            "--version", VERSION,
            "--target", TARGET,
            "--public-key", str(pub),
            "--expect-key-id", kid,
            timeout=5,
        )
        self.assertNotEqual(res_sig.returncode, 0)
        self.assertIn("non-regular", res_sig.stderr.lower())


if __name__ == "__main__":
    unittest.main()
