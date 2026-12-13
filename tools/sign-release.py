#!/usr/bin/env python3
"""Offline RFC 8032 Ed25519 release signing and publisher verification for agmi."""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SUMS_MAX_BYTES = 65_536
BUILD_INFO_MAX_BYTES = 65_536
PUBKEY_PEM_MAX_BYTES = 8_192
SIG_MIN_BYTES = 1
SIG_MAX_BYTES = 512

ENVELOPE_HEADER = b"agmi-ed25519-v1\n"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ED25519_SPKI_LEN = 44
ED25519_SIG_LEN = 64

VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
OPENSSL_VER_RE = re.compile(r"^OpenSSL\s+(\d+)\.(\d+)\.")

O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class SigningError(RuntimeError):
    """Fail-closed release signing or verification error."""


def require_openssl_v3_plus() -> str:
    try:
        proc = subprocess.run(
            ["openssl", "version"],
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=15,
        )
    except OSError as exc:
        raise SigningError(f"failed to execute openssl: {exc}") from exc
    if proc.returncode != 0:
        raise SigningError(f"openssl version failed (rc={proc.returncode}): {proc.stderr.strip()}")
    version_line = proc.stdout.strip()
    match = OPENSSL_VER_RE.match(version_line)
    if not match:
        raise SigningError(f"unsupported OpenSSL implementation or version: {version_line!r}")
    major = int(match.group(1))
    if major < 3:
        raise SigningError(f"OpenSSL major version >= 3 required, got {version_line!r}")
    return version_line


def validate_version_and_target(version: str, target: str) -> None:
    if not VERSION_RE.fullmatch(version):
        raise SigningError(f"invalid canonical release version {version!r}")
    if not TARGET_RE.fullmatch(target) or target in (".", "..") or ".." in target:
        raise SigningError(f"invalid release target {target!r}")


def validate_expected_key_ids(key_ids: list[str], key_count: int) -> list[str]:
    if not (1 <= key_count <= 2):
        raise SigningError(f"expected 1 or 2 keys, got {key_count}")
    if len(key_ids) != key_count:
        raise SigningError(
            f"--expect-key-id count ({len(key_ids)}) must match key count ({key_count})"
        )
    for kid in key_ids:
        if not HEX64_RE.fullmatch(kid):
            raise SigningError(f"invalid --expect-key-id (expected 64 lowercase hex): {kid!r}")
    if len(set(key_ids)) != len(key_ids):
        raise SigningError("duplicate --expect-key-id supplied")
    return key_ids


def expected_asset_names(version: str, target: str) -> list[str]:
    return [
        "BUILD-INFO.txt",
        f"agmi-v{version}-{target}.tar.gz",
        f"agmi-{version}-third-party-sources.tar.gz",
        f"agmi-{version}.crate",
    ]


def validate_assets_dir(assets_dir: Path) -> Path:
    try:
        st = os.lstat(assets_dir)
    except OSError as exc:
        raise SigningError(f"assets directory inaccessible ({assets_dir}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SigningError(f"assets path must be a non-symlink directory: {assets_dir}")
    return assets_dir


def open_regular_nofollow(path: Path, label: str) -> tuple[int, os.stat_result]:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SigningError(f"refusing symlink for {label}: {path}") from exc
        raise SigningError(f"cannot open {label} ({path}): {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SigningError(f"refusing non-regular file for {label}: {path}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def read_regular_bytes(
    path: Path, max_bytes: int, min_bytes: int, label: str
) -> tuple[bytes, os.stat_result]:
    fd, st_before = open_regular_nofollow(path, label)
    chunks: list[bytes] = []
    total = 0
    try:
        with os.fdopen(fd, "rb", closefd=True) as fh:
            while True:
                chunk = fh.read(min(65_536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SigningError(f"{label} exceeds maximum size of {max_bytes} bytes")
                chunks.append(chunk)
            st_after = os.fstat(fh.fileno())
    except SigningError:
        raise
    except OSError as exc:
        raise SigningError(f"failed reading {label} ({path}): {exc}") from exc
    data = b"".join(chunks)
    if len(data) < min_bytes:
        raise SigningError(f"{label} is smaller than minimum size of {min_bytes} bytes")
    if (
        st_before.st_dev != st_after.st_dev
        or st_before.st_ino != st_after.st_ino
        or st_after.st_size != len(data)
    ):
        raise SigningError(f"{label} changed while being read: {path}")
    return data, st_after


def hash_regular_file(path: Path, label: str) -> tuple[str, os.stat_result]:
    fd, st_before = open_regular_nofollow(path, label)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "rb", closefd=True) as fh:
            while True:
                chunk = fh.read(65_536)
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
            st_after = os.fstat(fh.fileno())
    except SigningError:
        raise
    except OSError as exc:
        raise SigningError(f"failed hashing {label} ({path}): {exc}") from exc
    if (
        st_before.st_dev != st_after.st_dev
        or st_before.st_ino != st_after.st_ino
        or st_after.st_size != total
    ):
        raise SigningError(f"{label} changed while being hashed: {path}")
    return digest.hexdigest(), st_after


def validate_private_key(path: Path) -> os.stat_result:
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise SigningError(f"private key inaccessible ({path}): {exc}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise SigningError(f"refusing symlink private key: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise SigningError(f"refusing non-regular private key: {path}")
    if lst.st_uid != os.geteuid():
        raise SigningError(f"refusing private key not owned by current user: {path}")
    if (lst.st_mode & 0o077) != 0:
        raise SigningError(
            f"refusing unsafe permissions {oct(stat.S_IMODE(lst.st_mode))} on private key {path} "
            "(group/world access must be zero)"
        )
    fd, fst = open_regular_nofollow(path, "private key")
    os.close(fd)
    if (
        fst.st_dev != lst.st_dev
        or fst.st_ino != lst.st_ino
        or fst.st_uid != lst.st_uid
        or stat.S_IMODE(fst.st_mode) != stat.S_IMODE(lst.st_mode)
    ):
        raise SigningError(f"private key changed during validation: {path}")
    return fst


def write_private_file(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | O_CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_signature_exclusively(sig_path: Path, envelope: bytes) -> None:
    try:
        fd = os.open(
            str(sig_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | O_CLOEXEC,
            0o600,
        )
    except FileExistsError as exc:
        raise SigningError(f"refusing to overwrite existing signature file: {sig_path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SigningError(f"refusing symlink at signature path: {sig_path}") from exc
        raise SigningError(f"failed creating signature file ({sig_path}): {exc}") from exc
    try:
        view = memoryview(envelope)
        written = 0
        while written < len(envelope):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(sig_path)
        except OSError:
            pass
        raise
    os.close(fd)
    fsync_dir(sig_path.parent)


def spki_der_to_key_id_and_pem(der: bytes, source_label: str) -> tuple[str, str]:
    if len(der) != ED25519_SPKI_LEN or der[: len(ED25519_SPKI_PREFIX)] != ED25519_SPKI_PREFIX:
        raise SigningError(
            f"{source_label} is not a raw RFC 8032 Ed25519 SPKI key "
            f"(got {len(der)} DER bytes)"
        )
    raw_pubkey = der[len(ED25519_SPKI_PREFIX) :]
    key_id = hashlib.sha256(raw_pubkey).hexdigest()
    b64 = base64.encodebytes(der).decode("ascii")
    pem = f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n"
    return key_id, pem


def derive_public_from_private(priv_path: Path, work_dir: Path, idx: int) -> tuple[str, Path]:
    der_path = work_dir / f"pub-{idx}.der"
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-outform", "DER", "-out", str(der_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        shell=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SigningError(f"openssl pkey failed for {priv_path} (rc={proc.returncode}): {err}")
    der, _ = read_regular_bytes(der_path, 4096, 1, "derived public DER")
    key_id, pem = spki_der_to_key_id_and_pem(der, f"private key {priv_path}")
    pem_path = work_dir / f"pub-{idx}.pem"
    write_private_file(pem_path, pem.encode("ascii"))
    return key_id, pem_path


def load_public_key_pem(pub_path: Path, work_dir: Path, idx: int) -> tuple[str, Path]:
    raw_pem, _ = read_regular_bytes(pub_path, PUBKEY_PEM_MAX_BYTES, 1, f"public key {pub_path}")
    in_pem = work_dir / f"in-pub-{idx}.pem"
    der_path = work_dir / f"in-pub-{idx}.der"
    write_private_file(in_pem, raw_pem)
    proc = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(in_pem), "-outform", "DER", "-out", str(der_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        shell=False,
        timeout=15,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SigningError(f"invalid public key {pub_path} (rc={proc.returncode}): {err}")
    der, _ = read_regular_bytes(der_path, 4096, 1, "public key DER")
    key_id, canonical_pem = spki_der_to_key_id_and_pem(der, f"public key {pub_path}")
    canon_pem_path = work_dir / f"canon-pub-{idx}.pem"
    write_private_file(canon_pem_path, canonical_pem.encode("ascii"))
    return key_id, canon_pem_path


def parse_sums(sums_bytes: bytes, version: str, target: str) -> dict[str, str]:
    if not (1 <= len(sums_bytes) <= SUMS_MAX_BYTES):
        raise SigningError(f"SHA256SUMS size {len(sums_bytes)} out of bounds (1..={SUMS_MAX_BYTES})")
    if b"\x00" in sums_bytes or b"\r" in sums_bytes or any(b >= 0x80 for b in sums_bytes):
        raise SigningError("SHA256SUMS must be pure ASCII with LF line endings and no NUL/CR/BOM")
    if not sums_bytes.endswith(b"\n") or sums_bytes.endswith(b"\n\n"):
        raise SigningError("SHA256SUMS must terminate with exactly one LF")
    lines = sums_bytes[:-1].split(b"\n")
    expected = expected_asset_names(version, target)
    if len(lines) != len(expected):
        raise SigningError(f"SHA256SUMS must contain exact 4 lines, got {len(lines)}")
    parsed: dict[str, str] = {}
    for idx, (raw_line, exp_name) in enumerate(zip(lines, expected), start=1):
        line = raw_line.decode("ascii")
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise SigningError(f"malformed SHA256SUMS line {idx}: missing two-space separator")
        digest, name = parts
        if not HEX64_RE.fullmatch(digest):
            raise SigningError(f"malformed SHA256SUMS digest on line {idx}")
        if name != exp_name:
            raise SigningError(
                f"SHA256SUMS line {idx} filename mismatch: expected {exp_name!r}, got {name!r}"
            )
        parsed[name] = digest
    return parsed


def parse_sig_envelope(sig_bytes: bytes) -> list[tuple[str, bytes]]:
    if not (SIG_MIN_BYTES <= len(sig_bytes) <= SIG_MAX_BYTES):
        raise SigningError(
            f"SHA256SUMS.sig size {len(sig_bytes)} out of bounds ({SIG_MIN_BYTES}..={SIG_MAX_BYTES})"
        )
    if b"\x00" in sig_bytes or b"\r" in sig_bytes or any(b >= 0x80 for b in sig_bytes):
        raise SigningError("SHA256SUMS.sig must be pure ASCII with LF line endings and no NUL/CR/BOM")
    if not sig_bytes.startswith(ENVELOPE_HEADER):
        raise SigningError("SHA256SUMS.sig missing required agmi-ed25519-v1 header")
    if not sig_bytes.endswith(b"\n"):
        raise SigningError("SHA256SUMS.sig missing final LF")
    body = sig_bytes[len(ENVELOPE_HEADER) : -1]
    if not body:
        raise SigningError("SHA256SUMS.sig contains no signature rows")
    raw_rows = body.split(b"\n")
    if not (1 <= len(raw_rows) <= 2):
        raise SigningError(f"SHA256SUMS.sig must have 1 or 2 rows, got {len(raw_rows)}")
    rows: list[tuple[str, bytes]] = []
    prev_kid: bytes | None = None
    for idx, row in enumerate(raw_rows, start=1):
        if len(row) != 64 + 1 + 128 or row[64:65] != b" ":
            raise SigningError(f"malformed SHA256SUMS.sig row {idx}")
        kid_bytes = row[:64]
        sig_hex_bytes = row[65:]
        kid = kid_bytes.decode("ascii")
        sig_hex = sig_hex_bytes.decode("ascii")
        if not HEX64_RE.fullmatch(kid) or not HEX128_RE.fullmatch(sig_hex):
            raise SigningError(f"non-canonical hex in SHA256SUMS.sig row {idx}")
        if prev_kid is not None and not (prev_kid < kid_bytes):
            raise SigningError("SHA256SUMS.sig rows must be strictly ascending by key ID with no duplicates")
        prev_kid = kid_bytes
        rows.append((kid, bytes.fromhex(sig_hex)))
    return rows


def verify_raw_signature(pub_pem: Path, snapshot: Path, sig_file: Path, key_id: str) -> None:
    proc = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(pub_pem),
            "-in",
            str(snapshot),
            "-sigfile",
            str(sig_file),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        shell=False,
        timeout=15,
    )
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 or "Signature Verified Successfully" not in out:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SigningError(
            f"Ed25519 signature verification failed for key {key_id}: rc={proc.returncode} out={out!r} err={err!r}"
        )


def verify_payload_hashes(assets_dir: Path, sums_map: dict[str, str]) -> dict[str, os.stat_result]:
    stats: dict[str, os.stat_result] = {}
    for name, expected_hex in sums_map.items():
        actual_hex, st = hash_regular_file(assets_dir / name, name)
        if actual_hex != expected_hex:
            raise SigningError(
                f"SHA-256 mismatch for {name}: expected {expected_hex}, got {actual_hex}"
            )
        stats[name] = st
    return stats


def verify_build_info(
    assets_dir: Path,
    expected_sha: str,
    version: str,
    target: str,
    expected_commit: str | None,
) -> dict[str, str]:
    raw, _ = read_regular_bytes(assets_dir / "BUILD-INFO.txt", BUILD_INFO_MAX_BYTES, 1, "BUILD-INFO.txt")
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise SigningError("BUILD-INFO.txt changed after checksum verification")
    if b"\x00" in raw or b"\r" in raw:
        raise SigningError("BUILD-INFO.txt contains NUL or CR bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SigningError(f"BUILD-INFO.txt is not valid UTF-8: {exc}") from exc
    if not text.endswith("\n"):
        raise SigningError("BUILD-INFO.txt missing trailing LF")
    fields: dict[str, str] = {}
    for idx, line in enumerate(text[:-1].split("\n"), start=1):
        if "=" not in line:
            raise SigningError(f"malformed BUILD-INFO.txt line {idx}")
        key, value = line.split("=", 1)
        if not key or not value:
            raise SigningError(f"empty key or value in BUILD-INFO.txt line {idx}")
        if key in fields:
            raise SigningError(f"duplicate key {key!r} in BUILD-INFO.txt")
        fields[key] = value
    if fields.get("package_version") != version:
        raise SigningError(
            f"BUILD-INFO.txt package_version mismatch: expected {version!r}, got {fields.get('package_version')!r}"
        )
    if fields.get("target") != target:
        raise SigningError(
            f"BUILD-INFO.txt target mismatch: expected {target!r}, got {fields.get('target')!r}"
        )
    if fields.get("source_dirty") != "clean":
        raise SigningError(
            f"BUILD-INFO.txt source_dirty must be 'clean', got {fields.get('source_dirty')!r}"
        )
    commit = fields.get("commit")
    if commit is not None and not HEX40_RE.fullmatch(commit):
        raise SigningError(f"BUILD-INFO.txt commit is not 40 lowercase hex: {commit!r}")
    if expected_commit is not None:
        if not HEX40_RE.fullmatch(expected_commit):
            raise SigningError(f"invalid --expected-commit (expected 40 lowercase hex): {expected_commit!r}")
        if commit != expected_commit:
            raise SigningError(
                f"BUILD-INFO.txt commit mismatch: expected {expected_commit!r}, got {commit!r}"
            )
    return fields


def verify_expected_binary_sha256(
    fields: dict[str, str], expected_binary_sha256: str | None
) -> None:
    if expected_binary_sha256 is None:
        return
    if not HEX64_RE.fullmatch(expected_binary_sha256):
        raise SigningError(
            f"invalid --expected-binary-sha256 (expected 64 lowercase hex): {expected_binary_sha256!r}"
        )
    actual = fields.get("binary_sha256")
    if actual != expected_binary_sha256:
        raise SigningError(
            f"BUILD-INFO.txt binary_sha256 mismatch: expected {expected_binary_sha256!r}, got {actual!r}"
        )


def cmd_sign(args: argparse.Namespace) -> int:
    os.umask(0o077)
    require_openssl_v3_plus()
    validate_version_and_target(args.version, args.target)
    priv_paths = [Path(p) for p in args.private_key]
    expect_ids = validate_expected_key_ids(args.expect_key_id, len(priv_paths))
    if not HEX40_RE.fullmatch(args.expected_commit):
        raise SigningError(
            f"invalid --expected-commit (expected 40 lowercase hex): {args.expected_commit!r}"
        )
    if args.expected_binary_sha256 is not None and not HEX64_RE.fullmatch(
        args.expected_binary_sha256
    ):
        raise SigningError(
            f"invalid --expected-binary-sha256 (expected 64 lowercase hex): {args.expected_binary_sha256!r}"
        )
    assets_dir = validate_assets_dir(Path(args.assets))

    sig_path = assets_dir / "SHA256SUMS.sig"
    try:
        os.lstat(sig_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SigningError(f"cannot inspect signature target {sig_path}: {exc}") from exc
    else:
        raise SigningError(f"refusing to overwrite existing signature file: {sig_path}")

    priv_stats: list[os.stat_result] = []
    seen_inodes: set[tuple[int, int]] = set()
    for priv in priv_paths:
        st = validate_private_key(priv)
        ident = (st.st_dev, st.st_ino)
        if ident in seen_inodes:
            raise SigningError(f"duplicate private key supplied: {priv}")
        seen_inodes.add(ident)
        priv_stats.append(st)

    sums_path = assets_dir / "SHA256SUMS"
    sums_bytes, sums_stat_before = read_regular_bytes(sums_path, SUMS_MAX_BYTES, 1, "SHA256SUMS")
    sums_map = parse_sums(sums_bytes, args.version, args.target)
    verify_payload_hashes(assets_dir, sums_map)
    fields = verify_build_info(
        assets_dir,
        sums_map["BUILD-INFO.txt"],
        args.version,
        args.target,
        args.expected_commit,
    )
    verify_expected_binary_sha256(fields, args.expected_binary_sha256)

    with tempfile.TemporaryDirectory(prefix="agmi-sign-") as td:
        work_dir = Path(td)
        os.chmod(work_dir, 0o700)
        snapshot = work_dir / "SHA256SUMS.snapshot"
        write_private_file(snapshot, sums_bytes)

        derived: list[tuple[Path, os.stat_result, str, Path]] = []
        derived_ids: set[str] = set()
        for idx, (priv, st) in enumerate(zip(priv_paths, priv_stats)):
            kid, pub_pem = derive_public_from_private(priv, work_dir, idx)
            if kid in derived_ids:
                raise SigningError(f"duplicate Ed25519 key ID derived: {kid}")
            derived_ids.add(kid)
            derived.append((priv, st, kid, pub_pem))

        if derived_ids != set(expect_ids):
            raise SigningError(
                f"derived key IDs {sorted(derived_ids)} do not match --expect-key-id {sorted(expect_ids)}"
            )

        signed_rows: list[tuple[str, bytes]] = []
        for idx, (priv, st_orig, kid, pub_pem) in enumerate(derived):
            st_now = validate_private_key(priv)
            if st_now.st_dev != st_orig.st_dev or st_now.st_ino != st_orig.st_ino:
                raise SigningError(f"private key replaced during signing: {priv}")
            tmp_sig = work_dir / f"sig-{idx}.bin"
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(priv),
                    "-in",
                    str(snapshot),
                    "-out",
                    str(tmp_sig),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                shell=False,
            )
            if proc.returncode != 0:
                err = proc.stderr.decode("utf-8", errors="replace").strip()
                raise SigningError(f"openssl pkeyutl -sign failed (rc={proc.returncode}): {err}")
            raw_sig, _ = read_regular_bytes(tmp_sig, ED25519_SIG_LEN, ED25519_SIG_LEN, "raw signature")
            if len(raw_sig) != ED25519_SIG_LEN:
                raise SigningError(f"expected {ED25519_SIG_LEN}-byte Ed25519 signature, got {len(raw_sig)}")
            verify_raw_signature(pub_pem, snapshot, tmp_sig, kid)
            signed_rows.append((kid, raw_sig))

        # Confirm SHA256SUMS and all 4 payload files did not change during signing.
        sums_after, sums_stat_after = read_regular_bytes(sums_path, SUMS_MAX_BYTES, 1, "SHA256SUMS")
        if (
            sums_after != sums_bytes
            or sums_stat_after.st_dev != sums_stat_before.st_dev
            or sums_stat_after.st_ino != sums_stat_before.st_ino
        ):
            raise SigningError("SHA256SUMS changed during signing; refusing to publish signature")
        verify_payload_hashes(assets_dir, sums_map)

    signed_rows.sort(key=lambda item: item[0].encode("ascii"))
    envelope = ENVELOPE_HEADER + b"".join(
        f"{kid} {raw_sig.hex()}\n".encode("ascii") for kid, raw_sig in signed_rows
    )
    parse_sig_envelope(envelope)
    write_signature_exclusively(sig_path, envelope)
    sums_sha = hashlib.sha256(sums_bytes).hexdigest()
    print(
        f"Signed {sig_path} (version={args.version} target={args.target} "
        f"sums_sha256={sums_sha} keys={','.join(kid for kid, _ in signed_rows)})"
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    require_openssl_v3_plus()
    validate_version_and_target(args.version, args.target)
    pub_paths = [Path(p) for p in args.public_key]
    expect_ids = validate_expected_key_ids(args.expect_key_id, len(pub_paths))
    if args.expected_commit is not None and not HEX40_RE.fullmatch(args.expected_commit):
        raise SigningError(
            f"invalid --expected-commit (expected 40 lowercase hex): {args.expected_commit!r}"
        )
    if args.expected_binary_sha256 is not None and not HEX64_RE.fullmatch(
        args.expected_binary_sha256
    ):
        raise SigningError(
            f"invalid --expected-binary-sha256 (expected 64 lowercase hex): {args.expected_binary_sha256!r}"
        )
    assets_dir = validate_assets_dir(Path(args.assets))

    sig_bytes, _ = read_regular_bytes(
        assets_dir / "SHA256SUMS.sig", SIG_MAX_BYTES, SIG_MIN_BYTES, "SHA256SUMS.sig"
    )
    sums_bytes, _ = read_regular_bytes(
        assets_dir / "SHA256SUMS", SUMS_MAX_BYTES, 1, "SHA256SUMS"
    )

    # Parse strict signature grammar FIRST before interpreting SHA256SUMS or any payload.
    sig_rows = parse_sig_envelope(sig_bytes)

    with tempfile.TemporaryDirectory(prefix="agmi-verify-") as td:
        work_dir = Path(td)
        os.chmod(work_dir, 0o700)

        pub_by_kid: dict[str, Path] = {}
        for idx, pub_path in enumerate(pub_paths):
            kid, canon_pem = load_public_key_pem(pub_path, work_dir, idx)
            if kid in pub_by_kid:
                raise SigningError(f"duplicate public key ID supplied: {kid}")
            pub_by_kid[kid] = canon_pem

        if set(pub_by_kid.keys()) != set(expect_ids):
            raise SigningError(
                f"supplied public key IDs {sorted(pub_by_kid.keys())} do not match "
                f"--expect-key-id {sorted(expect_ids)}"
            )

        sig_kids = [kid for kid, _ in sig_rows]
        expected_sorted = sorted(expect_ids)
        if sig_kids != expected_sorted:
            raise SigningError(
                f"SHA256SUMS.sig signer set {sig_kids} does not exactly match authorized "
                f"signer set {expected_sorted}"
            )

        snapshot = work_dir / "SHA256SUMS.snapshot"
        write_private_file(snapshot, sums_bytes)
        for idx, (kid, raw_sig) in enumerate(sig_rows):
            sig_file = work_dir / f"sig-{idx}.bin"
            write_private_file(sig_file, raw_sig)
            verify_raw_signature(pub_by_kid[kid], snapshot, sig_file, kid)

    # Only after every authorized Ed25519 signature verifies over raw SHA256SUMS bytes:
    sums_map = parse_sums(sums_bytes, args.version, args.target)
    verify_payload_hashes(assets_dir, sums_map)
    fields = verify_build_info(
        assets_dir,
        sums_map["BUILD-INFO.txt"],
        args.version,
        args.target,
        args.expected_commit,
    )
    verify_expected_binary_sha256(fields, args.expected_binary_sha256)
    sums_sha = hashlib.sha256(sums_bytes).hexdigest()
    print(
        f"Verified {assets_dir / 'SHA256SUMS.sig'} (version={args.version} target={args.target} "
        f"sums_sha256={sums_sha} keys={','.join(sig_kids)})"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline RFC 8032 Ed25519 release signing and verification for agmi."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign", help="Sign verified 4-entry SHA256SUMS into detached SHA256SUMS.sig")
    p_sign.add_argument("--assets", required=True, help="Directory containing SHA256SUMS and 4 release assets")
    p_sign.add_argument("--version", required=True, help="Canonical release version X.Y.Z (without leading v)")
    p_sign.add_argument("--target", required=True, help="Target triple (e.g. x86_64-unknown-linux-musl)")
    p_sign.add_argument("--private-key", action="append", required=True, help="Path to Ed25519 private key PEM (1 or 2)")
    p_sign.add_argument("--expect-key-id", action="append", required=True, help="Expected 64-lowerhex key ID (1 or 2)")
    p_sign.add_argument("--expected-commit", required=True, help="Expected 40-lowerhex git commit in BUILD-INFO.txt")
    p_sign.add_argument("--expected-binary-sha256", default=None, help="Optional expected 64-lowerhex binary_sha256 in BUILD-INFO.txt")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify SHA256SUMS.sig, SHA256SUMS, all 4 payloads, and BUILD-INFO.txt")
    p_verify.add_argument("--assets", required=True, help="Directory containing SHA256SUMS.sig, SHA256SUMS, and 4 release assets")
    p_verify.add_argument("--version", required=True, help="Canonical release version X.Y.Z (without leading v)")
    p_verify.add_argument("--target", required=True, help="Target triple (e.g. x86_64-unknown-linux-musl)")
    p_verify.add_argument("--public-key", action="append", required=True, help="Path to Ed25519 public key PEM (1 or 2)")
    p_verify.add_argument("--expect-key-id", action="append", required=True, help="Expected 64-lowerhex key ID (1 or 2)")
    p_verify.add_argument("--expected-commit", default=None, help="Optional expected 40-lowerhex git commit in BUILD-INFO.txt")
    p_verify.add_argument("--expected-binary-sha256", default=None, help="Optional expected 64-lowerhex binary_sha256 in BUILD-INFO.txt")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SigningError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
