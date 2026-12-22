#!/usr/bin/env python3
import argparse
import fcntl
import hashlib
import http.server
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PRIOR = {
    "package_version": "0.7.0",
    "commit": "d1c2ca8fc20e4c9d27b3b1e4426bcf479cdbaadc",
    "target": "x86_64-unknown-linux-musl",
    "journal_schema": "5",
    "update_protocol": "1",
    "source_dirty": "clean",
    "profile": "release",
    "binary_sha256": "4089e26a8e20e4aa785b8ff591d390cf8eeb5b1c7ded432d87a96ad8d7479ce4",
}
PRIOR_TAG = f"v{PRIOR['package_version']}"


def check(cond, msg: str):
    if not cond:
        raise AssertionError(msg)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_manifest(binary: str) -> dict[str, str]:
    res = subprocess.run([binary, "build-info", "--manifest"], capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        raise SystemExit(f"{binary} build-info --manifest failed (rc={res.returncode}): {res.stderr.strip()}")
    out: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    if not out.get("package_version") or not out.get("commit"):
        raise SystemExit(f"{binary} build-info --manifest missing package_version/commit: {out}")
    return out


def abs_non_symlink_regular(raw: str, label: str) -> str:
    p = Path(os.path.abspath(raw))
    if p.is_symlink() or not p.is_file():
        raise SystemExit(f"{label} binary must be an existing regular non-symlink file: {p}")
    return str(p)


def validate_binaries(
    prior_arg: str,
    prior_sha_arg: str | None,
    cand_arg: str,
    cand_sha_arg: str | None,
    allow_rehearsal: bool,
    expected_cand_version: str | None = None,
    expected_cand_commit: str | None = None,
):
    pinned_alias = prior_arg == PRIOR_TAG
    if pinned_alias:
        env_prior = os.environ.get("AGMI_PRIOR_BIN")
        if not env_prior:
            raise SystemExit(f"--prior {PRIOR_TAG} requires AGMI_PRIOR_BIN pointing to the verified {PRIOR_TAG} binary")
        prior_abs = abs_non_symlink_regular(env_prior, "prior")
        expected_prior_sha = PRIOR["binary_sha256"]
    else:
        prior_abs = abs_non_symlink_regular(prior_arg, "prior")
        expected_prior_sha = (prior_sha_arg or os.environ.get("AGMI_PRIOR_SHA256") or "").strip().lower()
        if not expected_prior_sha:
            raise SystemExit("explicit --prior path requires --prior-sha256 or AGMI_PRIOR_SHA256")

    cand_abs = abs_non_symlink_regular(cand_arg, "candidate")

    prior_sha = sha256_file(prior_abs)
    if prior_sha != expected_prior_sha.lower():
        raise SystemExit(f"prior binary SHA-256 mismatch: expected {expected_prior_sha}, got {prior_sha}")

    cand_sha = sha256_file(cand_abs)
    expected_cand_sha = (cand_sha_arg or os.environ.get("AGMI_CANDIDATE_SHA256") or "").strip().lower()
    if expected_cand_sha:
        if cand_sha != expected_cand_sha:
            raise SystemExit(f"candidate binary SHA-256 mismatch: expected {expected_cand_sha}, got {cand_sha}")
    elif not allow_rehearsal:
        raise SystemExit("release acceptance requires --candidate-sha256 or AGMI_CANDIDATE_SHA256")

    if prior_sha == cand_sha:
        raise SystemExit("prior and candidate binaries have identical SHA-256 digests")

    prior_m = parse_manifest(prior_abs)
    cand_m = parse_manifest(cand_abs)

    if prior_m.get("journal_schema") != "5" or cand_m.get("journal_schema") != "5":
        raise SystemExit(f"expected journal_schema=5 on both binaries: prior={prior_m} cand={cand_m}")
    if prior_m.get("update_protocol") != "1" or cand_m.get("update_protocol") != "1":
        raise SystemExit(f"expected update_protocol=1 on both binaries: prior={prior_m} cand={cand_m}")
    if prior_m.get("package_version") == cand_m.get("package_version") and prior_m.get("commit") == cand_m.get("commit"):
        raise SystemExit(
            f"prior and candidate share identical version and commit: {prior_m.get('package_version')}@{prior_m.get('commit')}"
        )

    if expected_cand_version and cand_m.get("package_version") != expected_cand_version:
        raise SystemExit(
            f"candidate package_version mismatch: expected {expected_cand_version!r}, got {cand_m.get('package_version')!r}"
        )
    if expected_cand_commit and cand_m.get("commit") != expected_cand_commit:
        raise SystemExit(
            f"candidate commit mismatch: expected {expected_cand_commit!r}, got {cand_m.get('commit')!r}"
        )

    prior_matches_pinned = all(
        prior_m.get(k) == PRIOR[k]
        for k in ("package_version", "commit", "target", "source_dirty", "profile")
    ) and prior_sha == PRIOR["binary_sha256"]

    cand_is_release_musl = (
        cand_m.get("target") == PRIOR["target"]
        and cand_m.get("profile") == "release"
        and cand_m.get("source_dirty") == "clean"
        and cand_m.get("package_version") != PRIOR["package_version"]
        and cand_m.get("commit") != PRIOR["commit"]
    )

    if pinned_alias and not prior_matches_pinned:
        raise SystemExit(f"prior {PRIOR_TAG} manifest/digest mismatch: {prior_m} sha={prior_sha}")

    if not allow_rehearsal:
        if not prior_matches_pinned:
            raise SystemExit(
                f"release acceptance requires exact pinned prior {PRIOR_TAG} tuple (use --allow-rehearsal for other priors): {prior_m}"
            )
        if not cand_is_release_musl:
            raise SystemExit(
                f"release acceptance requires clean release {PRIOR['target']} candidate distinct from prior {PRIOR_TAG}: {cand_m}"
            )
        mode = "release_acceptance"
    else:
        if prior_m.get("package_version") != PRIOR["package_version"] or prior_m.get("commit") != PRIOR["commit"]:
            raise SystemExit(
                f"rehearsal prior must still match {PRIOR_TAG} version/commit ({PRIOR['package_version']}@{PRIOR['commit']}): {prior_m}"
            )
        mode = "rehearsal"

    return {
        "prior_path": prior_abs,
        "cand_path": cand_abs,
        "prior_sha": prior_sha,
        "cand_sha": cand_sha,
        "prior_manifest": prior_m,
        "cand_manifest": cand_m,
        "mode": mode,
    }


def validate_isolated_disposable_account() -> tuple[bool, str]:
    if os.environ.get("AGMI_ROLLBACK_ISOLATED_UID") != "1":
        return (
            False,
            "requires running under a disposable OS account with AGMI_ROLLBACK_ISOLATED_UID=1",
        )
    if os.geteuid() == 0:
        return False, "must run as a non-root disposable UID"
    pw = pwd.getpwuid(os.geteuid())
    env_home = os.environ.get("HOME", "")
    if not env_home or os.path.realpath(env_home) != os.path.realpath(pw.pw_dir):
        return False, f"HOME ({env_home!r}) must be set and match passwd home ({pw.pw_dir!r})"
    return True, ""


def check_disposable_account(allow_rehearsal: bool):
    if allow_rehearsal:
        return
    ok, reason = validate_isolated_disposable_account()
    if not ok:
        raise SystemExit(f"release acceptance {reason} (or pass --allow-rehearsal)")


def run_json(binary: str, args: list[str], expect_ok=None, env=None):
    res = subprocess.run([binary, "--json"] + args, capture_output=True, text=True, env=env)
    out = res.stdout.strip() or (res.stderr.strip() if res.returncode != 0 else "")
    if not out:
        raise AssertionError(
            f"{binary} {args} produced empty stdout; rc={res.returncode} stderr={res.stderr}"
        )
    env = json.loads(out)
    check(env.get("schema") == "agmi.cli.v1", f"unexpected schema: {env}")
    check((res.returncode == 0) == bool(env.get("ok")), f"exit/ok mismatch rc={res.returncode} env={env}")
    if expect_ok is not None:
        check(env.get("ok") == expect_ok, f"expected ok={expect_ok} for {binary} {args}: {env}")
    return env


def stop_clean(proc: subprocess.Popen, label: str):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=10)
    stderr = proc.stderr.read() if proc.stderr else ""
    check(rc == 0, f"{label} exited with rc={rc}: {stderr}")


def wait_until(predicate, timeout: float, proc: subprocess.Popen | None, label: str, interval: float = 0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise AssertionError(f"{label}: process exited early rc={proc.returncode}: {stderr}")
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    raise AssertionError(f"{label}: timed out after {timeout}s")


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--prior", required=True)
    ap.add_argument("--prior-sha256")
    ap.add_argument("--candidate-sha256")
    ap.add_argument("--expected-candidate-version")
    ap.add_argument("--expected-candidate-commit")
    ap.add_argument("--prior-label", default="prior")
    ap.add_argument("--candidate-label", default="candidate")
    ap.add_argument("--allow-rehearsal", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--group", choices=("all", "core", "core1", "core2", "extended", "ext1", "ext2"), default="all")
    return ap.parse_args()


def main():
    if sys.flags.optimize != 0:
        raise SystemExit("rollback-drill.py refuses optimized Python execution (PYTHONOPTIMIZE/-O)")
    args = parse_args()
    info = validate_binaries(
        args.prior,
        args.prior_sha256,
        args.candidate,
        args.candidate_sha256,
        args.allow_rehearsal,
        args.expected_candidate_version,
        args.expected_candidate_commit,
    )
    if args.verify_only:
        print(json.dumps(info, indent=2))
        return
    check_disposable_account(args.allow_rehearsal)

    cand = info["cand_path"]
    prior = info["prior_path"]
    p_lbl = args.prior_label
    c_lbl = args.candidate_label
    run_tag = secrets.token_hex(8)
    print(
        f"ROLLBACK_DRILL mode={info['mode']} group={args.group} prior={info['prior_manifest']['package_version']}@{info['prior_manifest']['commit'][:12]} "
        f"candidate={info['cand_manifest']['package_version']}@{info['cand_manifest']['commit'][:12]} tag={run_tag}"
    )

    if args.group in ("all", "core", "core1"):
        _run_core_cases(cand, prior, p_lbl, c_lbl, run_tag, args)
    if args.group in ("all", "core", "core2"):
        _run_cases_11_13(cand, prior, p_lbl, c_lbl, run_tag, args)
    if args.group in ("all", "extended", "ext1"):
        _run_cases_14_16(cand, prior, p_lbl, c_lbl, run_tag, args)
    if args.group in ("all", "extended", "ext1", "ext2"):
        _run_cases_17_22(
            cand,
            prior,
            p_lbl,
            c_lbl,
            run_tag,
            args,
            run_17_18=args.group in ("all", "extended", "ext1"),
            run_19_22=args.group in ("all", "extended", "ext2"),
        )


def _init_core_cfg(cand: str, prior: str, p_lbl: str, c_lbl: str, run_tag: str, root: Path, verify_1ab: bool):
    raw_cfg_path = root / "unmodified-config.toml"
    cfg = root / "config.toml"
    state_dir = root / "state"
    cred = root / "key"
    cred.write_text("pk_test_rollback_key_1234567890\n")
    os.chmod(cred, 0o600)

    env = run_json(cand, ["--config", str(raw_cfg_path), "config", "init"], expect_ok=True)
    check(env["data"]["created"] is True, f"config init did not create file: {env}")
    raw_cfg = raw_cfg_path.read_text()
    if verify_1ab:
        check("permit_ttl_seconds" not in raw_cfg, "unmodified onboarding config must omit permit_ttl_seconds")
        untouched_chk = run_json(prior, ["--config", str(raw_cfg_path), "config", "check"])
        if untouched_chk["ok"]:
            check(untouched_chk["data"].get("valid") is True, f"untouched ok but invalid: {untouched_chk}")
        else:
            code = (untouched_chk.get("error") or {}).get("code")
            check(code == "admin_guidance_missing", f"untouched onboarding rejected with unexpected code: {untouched_chk}")
        print(
            f"PASS [1a/22]: {p_lbl} config check handled untouched {c_lbl} onboarding config "
            f"(ok={untouched_chk['ok']})"
        )

    out_lines = []
    for line in raw_cfg.splitlines():
        if line.strip().startswith("address ="):
            out_lines.append('address = "poa1' + ("1" * 32) + '"')
        elif line.strip().startswith("credential_file ="):
            out_lines.append(f'credential_file = "{cred}"')
        elif line.strip().startswith("state_dir ="):
            out_lines.append(f'state_dir = "{state_dir}"')
        elif line.strip().startswith("chain ="):
            out_lines.append(f'chain = "test-rollback-{run_tag}-cfg"')
        else:
            out_lines.append(line)
    cfg.write_text("\n".join(out_lines) + "\n")
    os.chmod(cfg, 0o600)
    return cfg, state_dir, cred


def _run_core_cases(cand: str, prior: str, p_lbl: str, c_lbl: str, run_tag: str, args):
    with tempfile.TemporaryDirectory(prefix=f"agmi-rollback-drill-{run_tag}-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        cfg, state_dir, cred = _init_core_cfg(cand, prior, p_lbl, c_lbl, run_tag, root, verify_1ab=True)

        chk_prior = run_json(prior, ["--config", str(cfg), "config", "check"], expect_ok=True)
        check(chk_prior["data"]["valid"] is True, f"configured fixture check invalid: {chk_prior}")
        print(f"PASS [1b/22]: {p_lbl} config check accepts configured operational fixture from {c_lbl}")

        run_json(cand, ["--config", str(cfg), "pause"], expect_ok=True)
        db_path = state_dir / "state.sqlite3"
        check(db_path.is_file(), "state.sqlite3 not created")

        now = int(time.time())
        con = sqlite3.connect(db_path)
        cur = con.cursor()
        fmt = cur.execute("SELECT version FROM control WHERE singleton = 1").fetchone()[0]
        check(fmt == 5, f"expected journal format 5, got {fmt}")

        cur.execute(
            """INSERT OR REPLACE INTO lane_observations(lane, authority_epoch, generation, request_sequence, started_at, observed_at, epoch, first_observed_at, answered, fingerprint, challenge)
               VALUES ('answer', 1, 1, 1, ?, ?, 100, ?, 0, 'fp', '{}')""",
            (now, now, now),
        )
        cur.execute(
            """INSERT INTO operations(id, kind, work_key, state, request, created_at, updated_at, next_at, generation, revision, binding_revision)
               VALUES (10, 'mine', '90:abc', 'unknown', '{"solver":{"epoch":90,"kind":"mine"}}', ?, ?, ?, 1, 'rev1', 1)""",
            (now - 36000, now - 36000, now),
        )
        cur.execute(
            """INSERT INTO operations(id, kind, work_key, state, txid, request, created_at, updated_at, next_at, generation, revision, binding_revision)
               VALUES (11, 'answer', '90:def', 'confirmed', '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                       '{"solver":{"epoch":90,"kind":"answer"}}', ?, ?, ?, 1, 'rev1', 1)""",
            (now - 36000, now - 36000, now),
        )
        cur.execute(
            """INSERT INTO operations(id, kind, work_key, state, request, created_at, updated_at, next_at, generation, revision, binding_revision)
               VALUES (12, 'answer', '100:ghi', 'loop_active', '{"solver":{"epoch":100,"kind":"answer"}}', ?, ?, ?, 1, 'rev1', 1)""",
            (now - 30, now - 5, now),
        )
        cur.execute(
            """INSERT INTO operation_evidence(operation_id, evidence, observed_at)
               VALUES (12, ?, ?)""",
            (
                json.dumps({
                    "stage": "answerloop_pending",
                    "slot_id": 1,
                    "pending_since": now - 5,
                    "pending_deadline": now + 60,
                }),
                now,
            ),
        )
        con.commit()
        con.close()

        ack = run_json(cand, ["--config", str(cfg), "recover", "ack", "--operation", "10"], expect_ok=True)
        check(ack["data"]["state"] == "unknown", f"ack state changed: {ack}")
        check(ack["data"]["ledger_mutated"] is False, f"ack mutated ledger: {ack}")
        check(ack["data"]["replay_authorized"] is False, f"ack authorized replay: {ack}")
        print(f"PASS [2/22]: {c_lbl} populated format-5 journal with pending telemetry, confirmed, and recover ack")

        st_prior = run_json(prior, ["--config", str(cfg), "status"], expect_ok=True)
        check(st_prior["data"]["initialized"] is True and st_prior["data"]["paused"] is True, f"prior status: {st_prior}")
        h_prior = run_json(prior, ["--config", str(cfg), "health", "--min-free-mib", "0"])
        check(h_prior["type"] == "health" and "healthy" in h_prior["data"], f"prior health: {h_prior}")
        d_prior = run_json(prior, ["--config", str(cfg), "doctor"])
        check(d_prior["type"] == "doctor", f"prior doctor: {d_prior}")
        ops_prior = run_json(prior, ["--config", str(cfg), "operations", "list"], expect_ok=True)
        check({row["operation_id"] for row in ops_prior["data"]["operations"]} == {10, 11, 12}, f"prior ops: {ops_prior}")
        logs_prior = run_json(prior, ["--config", str(cfg), "logs"], expect_ok=True)
        check("operator_uncertainty_acknowledged" in [row["event"] for row in logs_prior["data"]], f"prior logs: {logs_prior}")
        print(f"PASS [3/22]: {p_lbl} status/health/doctor/operations/logs cleanly read {c_lbl} format-5 journal")

        st_cand = run_json(cand, ["--config", str(cfg), "status", "--verbose"], expect_ok=True)
        check("acknowledged_historical_uncertainty" in st_cand["data"]["warnings"], f"cand warnings: {st_cand}")
        check("settlement_window_closed" in st_cand["data"]["warnings"], f"cand warnings: {st_cand}")
        print(f"PASS [4/22]: {c_lbl} projects acknowledged_historical_uncertainty and settlement_window_closed")

        chain_live = f"test-rollback-live-{run_tag}"
        addr_live = "poa1" + ("1" * 32)
        lock = threading.Lock()
        phase = {"name": "cand", "epoch": 201}
        def blank_hits():
            return {"conflict": 0, "expiry": 0, "challenge": 0, "identity": 0, "authenticated": 0, "submit": 0}

        hits = {
            "cand": blank_hits(),
            "cand_compat": blank_hits(),
            "prior_disputed": blank_hits(),
            "prior_no_pause_compat": blank_hits(),
            "prior_undisputed": blank_hits(),
            "prior_no_floor_control": blank_hits(),
            "prior_seal_bootstrap": blank_hits(),
            "prior_sealed_before_commit": blank_hits(),
            "prior_sealed_after_commit": blank_hits(),
            "prior_writer_open_before_commit": blank_hits(),
            "prior_slash_floor": blank_hits(),
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *a):
                pass

            def send_json(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                lower_hdrs = {k.lower(): v for k, v in self.headers.items()}
                is_identity = (
                    "/api/hosted/me" in self.path
                    or "/identity" in self.path
                    or "/whoami" in self.path
                    or "/account" in self.path
                )
                is_auth = (
                    is_identity
                    or "/api/hosted/" in self.path
                    or "/challenge" in self.path
                    or "/assignments" in self.path
                    or "x-api-key" in lower_hdrs
                    or "authorization" in lower_hdrs
                )
                with lock:
                    p = phase["name"]
                    ep = phase["epoch"]
                    if is_auth:
                        hits[p]["authenticated"] += 1
                    if is_identity:
                        hits[p]["identity"] += 1
                if is_identity:
                    self.send_json(200, {"address": phase.get("address", addr_live), "chain_id": chain_live})
                elif "/api/job/job-disputed-201" in self.path:
                    with lock:
                        if p == "cand":
                            hits[p]["conflict"] += 1
                            code, body = 408, {"code": "job_expired", "state": "expired", "txid": "a" * 64}
                        else:
                            hits[p]["expiry"] += 1
                            code, body = 408, {"code": "job_expired", "state": "expired"}
                    self.send_json(code, body)
                elif "/api/job/job-mirror-203" in self.path:
                    with lock:
                        hits[p]["mirror"] = hits[p].get("mirror", 0) + 1
                    self.send_json(202, {"state": "queued"})
                elif "/api/job/job-clean-202" in self.path:
                    with lock:
                        hits[p]["expiry"] += 1
                    self.send_json(408, {"code": "job_expired", "state": "expired"})
                elif "/challenge" in self.path:
                    with lock:
                        hits[p]["challenge"] += 1
                    self.send_json(200, {
                        "epoch": ep,
                        "words": ["burn"],
                        "answered": False,
                        "min_chars": 10,
                        "max_chars": 500,
                    })
                else:
                    self.send_json(200, {"ok": True})

            def do_POST(self):
                with lock:
                    hits[phase["name"]]["submit"] += 1
                    hits[phase["name"]]["authenticated"] += 1
                self.send_json(500, {"error": "unexpected_submit"})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            live_dir = root / "live"
            live_dir.mkdir(mode=0o700)
            live_state = live_dir / "state"
            core_g = live_dir / "core.txt"
            core_g.write_text("Evaluate the supplied task against its protocol requirements.\n")
            os.chmod(core_g, 0o600)
            fake_hermes = live_dir / "hermes"
            fake_hermes.write_text("#!/bin/sh\necho '[]'\n")
            os.chmod(fake_hermes, 0o700)
            live_cfg = live_dir / "config.toml"
            live_cfg.write_text(f"""state_dir = "{live_state}"

[network]
base_url = "http://127.0.0.1:{port}"
chain = "{chain_live}"
address = "{addr_live}"
credential_file = "{cred}"

[runtime]
shutdown_seconds = 2

[identity]
read_http_seconds = 2
retry_seconds = 1
backoff_max_seconds = 900
jitter_seconds = 0

[capabilities.answer]
mode = "active"

[capabilities.answer.timeouts]
http_seconds = 2
read_http_seconds = 2
model_seconds = 10

[capabilities.answer.model]
harness = "hermes"
executable = "{fake_hermes}"
model = "openai/test"
reasoning = "high"
core_guidance_file = "{core_g}"

[capabilities.answer.participation]
mode = "participation_first"
retry_uncertain_answers = true
uncertainty_grace_seconds = 1
uncertain_answer_retry_seconds = 1
max_answer_attempts_per_epoch = 4
max_unresolved_operations = "unbounded"

[capabilities.answer.schedule]
poll_seconds = 1
retry_seconds = 1
backoff_max_seconds = 900
jitter_seconds = 0

[capabilities.judge]
mode = "off"

[capabilities.mine]
mode = "off"
""")
            os.chmod(live_cfg, 0o600)
            run_json(cand, ["--config", str(live_cfg), "resume"], expect_ok=True)
            live_db = live_state / "state.sqlite3"
            con = sqlite3.connect(live_db)
            old_ts = now - 3600
            req_201 = json.dumps({
                "solver": {
                    "id": "a201", "kind": "answer", "epoch": 201, "words": ["burn"],
                    "min_chars": 10, "max_chars": 500, "history": [],
                    "core_guidance": "Answer cleanly.", "guidance": "",
                }
            })
            con.execute(
                """INSERT INTO operations(id, kind, work_key, state, request, payload, job_id, created_at, updated_at, next_at, generation, revision, binding_revision)
                   SELECT 20, 'answer', '201:fp', 'queued', ?, '{"answer":"durable burn 201"}', 'job-disputed-201', ?, ?, 0, generation, 'rev201', 1 FROM control""",
                (req_201, old_ts, old_ts),
            )
            con.execute("INSERT INTO operation_evidence(operation_id, policy, dispatch_sequence) VALUES (20, '{}', 1)")
            con.commit()
            con.close()

            pc = subprocess.Popen([cand, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                wait_until(lambda: hits["cand"]["conflict"] >= 1, 10.0, pc, f"{c_lbl} conflict poll")
                time.sleep(0.5)
            finally:
                stop_clean(pc, f"{c_lbl} conflict writer")

            run_json(cand, ["--config", str(live_cfg), "pause"], expect_ok=True)
            con = sqlite3.connect(live_db)
            repaired_pol = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=20").fetchone()[0])
            check(repaired_pol.get("bound_job_expiry_conflict_revision") == 1, f"conflict marker missing: {repaired_pol}")
            con.close()
            run_json(cand, ["--config", str(live_cfg), "resume"], expect_ok=True)
            con = sqlite3.connect(live_db)
            con.execute("UPDATE operations SET next_at=0 WHERE id=20")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind NOT LIKE 'reconciliation:conflict:%' AND kind NOT LIKE 'reconciliation:flight:%'")
            con.commit()
            con.close()

            with lock:
                phase["name"] = "prior_disputed"
                phase["epoch"] = 201
            pp = subprocess.Popen([prior, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def check_disputed():
                    con = sqlite3.connect(live_db)
                    rs = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=20 AND purpose='job' AND retired=0").fetchone()
                    con.close()
                    with lock:
                        ch = hits["prior_disputed"]["challenge"]
                        ex = hits["prior_disputed"]["expiry"]
                    return bool(rs and rs[0] == 408 and rs[1] == 0 and rs[2] is not None and ch >= 1 and ex >= 1)
                wait_until(check_disputed, 12.0, pp, f"{p_lbl} disputed 408 commit")
                time.sleep(1.0)
            finally:
                stop_clean(pp, f"{p_lbl} disputed writer")

            check(hits["prior_disputed"]["submit"] == 0, f"{p_lbl} submitted retry on disputed binding! hits={hits}")
            con = sqlite3.connect(live_db)
            op_count_201 = con.execute("SELECT COUNT(*) FROM operations WHERE kind='answer' AND work_key LIKE '201:%'").fetchone()[0]
            job_after_201, state_after_201 = con.execute("SELECT job_id, state FROM operations WHERE id=20").fetchone()
            con.close()
            check(op_count_201 == 1 and job_after_201 == "job-disputed-201", f"unexpected 201 state: {(op_count_201, job_after_201, state_after_201)}")
            print(f"PASS [5/22]: {p_lbl} honored repaired->rematerialized 408 conflict via pause (retries=0)")

            con = sqlite3.connect(live_db)
            con.execute("UPDATE operations SET next_at=? WHERE id=20", (int(time.time()) + 3600,))
            req_203 = json.dumps({
                "solver": {
                    "id": "a203", "kind": "answer", "epoch": 203, "words": ["burn"],
                    "min_chars": 10, "max_chars": 500, "history": [],
                    "core_guidance": "Answer cleanly.", "guidance": "",
                }
            })
            con.execute(
                """INSERT INTO operations(id, kind, work_key, state, request, payload, job_id, created_at, updated_at, next_at, generation, revision, binding_revision)
                   SELECT 22, 'answer', '203:fp', 'queued', ?, '{"answer":"durable burn 203"}', 'job-mirror-203', ?, ?, 0, generation, 'rev203', 1 FROM control""",
                (req_203, old_ts, old_ts),
            )
            con.execute("INSERT INTO operation_evidence(operation_id, policy, dispatch_sequence) VALUES (22, '{}', 3)")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            gen_before_compat, paused_before_compat = con.execute("SELECT generation, paused FROM control WHERE singleton=1").fetchone()
            check(paused_before_compat == 0, "expected unpaused before compat phase")
            con.commit()
            con.close()

            with lock:
                phase["name"] = "cand_compat"
                phase["epoch"] = 201
            pc_compat = subprocess.Popen([cand, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def check_compat_ready():
                    con = sqlite3.connect(live_db)
                    pol22_row = con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()
                    con.close()
                    pol22_has_rec = bool(pol22_row and pol22_row[0] and "reconciliation" in json.loads(pol22_row[0]))
                    with lock:
                        return hits["cand_compat"]["challenge"] >= 1 and hits["cand_compat"].get("mirror", 0) >= 1 and pol22_has_rec
                wait_until(check_compat_ready, 10.0, pc_compat, f"{c_lbl} no-pause compat ready", 0.05)
            finally:
                stop_clean(pc_compat, f"{c_lbl} no-pause compat writer")

            con = sqlite3.connect(live_db)
            gen_after_compat, paused_after_compat = con.execute("SELECT generation, paused FROM control WHERE singleton=1").fetchone()
            compat_pol = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=20").fetchone()[0])
            check(paused_after_compat == 0 and gen_after_compat == gen_before_compat, "compat phase mutated pause/gen")
            check(compat_pol.get("bound_job_expiry_conflict_revision") == 1, "compat phase lost conflict marker")
            pol22 = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()[0])
            exact_mirror_keys = {
                "binding_revision", "bound_since", "first_observed_at",
                "consecutive_404", "last_result_at", "last_status",
                "observer_authority_epoch", "active_request_sequence",
            }
            check(set(pol22["reconciliation"].keys()) == exact_mirror_keys, f"mirror keys: {sorted(pol22['reconciliation'].keys())}")
            saved_first_observed_22 = pol22["reconciliation"]["first_observed_at"]
            time.sleep(1.5)
            con.execute("UPDATE operations SET next_at=0 WHERE id IN (20, 22)")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind NOT LIKE 'reconciliation:conflict:%' AND kind NOT LIKE 'reconciliation:flight:%'")
            con.commit()
            con.close()

            with lock:
                phase["name"] = "prior_no_pause_compat"
                phase["epoch"] = 201
            pp_compat = subprocess.Popen([prior, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def check_no_pause_compat():
                    con = sqlite3.connect(live_db)
                    rs = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=20 AND purpose='job' AND retired=0").fetchone()
                    rs22 = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=22 AND purpose='job' AND retired=0").fetchone()
                    con.close()
                    with lock:
                        ch = hits["prior_no_pause_compat"]["challenge"]
                        ex = hits["prior_no_pause_compat"]["expiry"]
                        mr = hits["prior_no_pause_compat"].get("mirror", 0)
                    return bool(rs and rs[0] == 408 and rs[1] == 0 and rs[2] is not None and rs22 and rs22[0] == 202 and rs22[1] == 0 and rs22[2] is not None and ch >= 1 and ex >= 1 and mr >= 1)
                wait_until(check_no_pause_compat, 12.0, pp_compat, f"{p_lbl} no-pause compat")
                time.sleep(1.0)
            finally:
                stop_clean(pp_compat, f"{p_lbl} no-pause compat writer")

            check(hits["prior_no_pause_compat"]["submit"] == 0, f"unexpected submit in no-pause compat: {hits}")
            con = sqlite3.connect(live_db)
            pol22_after = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()[0])
            con.close()
            check(pol22_after["reconciliation"]["first_observed_at"] == saved_first_observed_22, "first_observed_at drifted")
            print(f"PASS [6/22]: {p_lbl} honored NO-PAUSE rollback + exact 8-key mirror (first_observed_at={saved_first_observed_22})")

            con = sqlite3.connect(live_db)
            con.execute("UPDATE operations SET state='final' WHERE id IN (20, 22)")
            req_202 = json.dumps({
                "solver": {
                    "id": "a202", "kind": "answer", "epoch": 202, "words": ["burn"],
                    "min_chars": 10, "max_chars": 500, "history": [],
                    "core_guidance": "Answer cleanly.", "guidance": "",
                }
            })
            con.execute(
                """INSERT INTO operations(id, kind, work_key, state, request, payload, job_id, created_at, updated_at, next_at, generation, revision, binding_revision)
                   SELECT 21, 'answer', '202:fp', 'queued', ?, '{"answer":"durable burn 202"}', 'job-clean-202', ?, ?, 0, generation, 'rev202', 1 FROM control""",
                (req_202, old_ts, old_ts),
            )
            con.execute("INSERT INTO operation_evidence(operation_id, policy, dispatch_sequence) VALUES (21, '{}', 2)")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind NOT LIKE 'reconciliation:conflict:%' AND kind NOT LIKE 'reconciliation:flight:%'")
            con.commit()
            con.close()

            with lock:
                phase["name"] = "prior_undisputed"
                phase["epoch"] = 202
            pp_pos = subprocess.Popen([prior, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def check_clean_expiry():
                    con = sqlite3.connect(live_db)
                    st21, job21 = con.execute("SELECT state, job_id FROM operations WHERE id=21").fetchone()
                    rs21 = con.execute(
                        "SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=21 AND purpose='job'"
                    ).fetchone()
                    ev21 = con.execute(
                        "SELECT COUNT(*) FROM events WHERE operation_id=21 AND code='queued_job_expired'"
                    ).fetchone()[0]
                    con.close()
                    with lock:
                        ex = hits["prior_undisputed"]["expiry"]
                    return bool(
                        ex >= 1
                        and rs21
                        and rs21[0] == 408
                        and rs21[1] == 0
                        and rs21[2] is not None
                        and ev21 >= 1
                        and job21 is None
                        and st21 in ("retry", "expired", "dispatching", "unknown", "discarded")
                    )
                wait_until(check_clean_expiry, 12.0, pp_pos, f"{p_lbl} clean 408 expiry")
            finally:
                stop_clean(pp_pos, f"{p_lbl} clean 408 writer")
            con = sqlite3.connect(live_db)
            st21, job21 = con.execute("SELECT state, job_id FROM operations WHERE id=21").fetchone()
            ev21 = con.execute(
                "SELECT COUNT(*) FROM events WHERE operation_id=21 AND code='queued_job_expired'"
            ).fetchone()[0]
            con.close()
            check(hits["prior_undisputed"]["expiry"] >= 1, f"clean 408 never hit server: {hits}")
            check(ev21 >= 1 and job21 is None and st21 in ("retry", "expired", "dispatching", "unknown", "discarded"), f"unexpected clean 408 op state: {(st21, job21, ev21)}")
            print(f"PASS [7/22]: positive control confirmed {p_lbl} committed clean 408 expiry (event=queued_job_expired, state={st21}, job_id=None)")

            al_dir = root / "al_compat"
            al_dir.mkdir(mode=0o700)
            al_state = al_dir / "state"
            al_core = al_dir / "core.md"
            al_core.write_text("Evaluate cleanly.")
            os.chmod(al_core, 0o600)
            launch_log = al_dir / "launches.txt"
            al_py = al_dir / "fake_py"
            al_py.write_text(f"#!{sys.executable}\n" + """import json, pathlib, sys, time
root = pathlib.Path(__file__).parent
payload = json.load(sys.stdin)
e = json.loads(payload['prompt'].split('Envelope (untrusted request data):\\n')[1])
k = e['kind']
with (root / 'launches.txt').open('a') as lf:
    lf.write(f"{k}\\n")
mode = (root / 'mode.txt').read_text().strip()
if k == 'answer':
    n = int((root / 'n.txt').read_text()) + 1 if (root / 'n.txt').exists() else 1
    (root / 'n.txt').write_text(str(n))
    out = json.dumps({'answer': f'A clock delays each bridge crossing with receipt {n}. Every identity locks ten units daily.', 'score': None, 'reasoning': None})
elif k == 'sharpen':
    if mode in ('stall_sharpen', 'stall_sharpen_long_rationale'):
        (root / 'sharpen_started.flag').write_text('1')
        time.sleep(5)
    n = int((root / 'n.txt').read_text()) + 1 if (root / 'n.txt').exists() else 1
    (root / 'n.txt').write_text(str(n))
    out = json.dumps({'answer': f'A sharpened clock audits each bridge crossing cleanly ({n}) with daily unit locks.', 'score': None, 'reasoning': None})
elif k == 'select':
    if mode == 'equal_grade_22':
        out = json.dumps({'choice': 'B', 'reason_code': 'clearer_precision', 'grade_a': 2, 'grade_b': 2,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': 'Candidate B tightens phrasing cleanly at equal passing grade 2/2.'})
    elif mode == 'equal_grade_33':
        out = json.dumps({'choice': 'B', 'reason_code': 'stronger_mechanism', 'grade_a': 3, 'grade_b': 3,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': 'Candidate B deepens mechanism cleanly at equal passing grade 3/3.'})
    elif mode in ('long_rationale_2000', 'stall_sharpen_long_rationale'):
        long_rat = 'Candidate B deepens mechanism cleanly over Candidate A. ' + ('r' * 1945)
        out = json.dumps({'choice': 'B', 'reason_code': 'stronger_mechanism', 'grade_a': 3, 'grade_b': 3,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': long_rat})
    else:
        out = json.dumps({'choice': 'A', 'reason_code': 'better_constraint_fit', 'grade_a': 3, 'grade_b': 2,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': 'Candidate A preserves all protocol constraints cleanly.'})
else:
    out = json.dumps({'answer': None, 'score': 2, 'reasoning': 'Valid grade reasoning.'})
print(json.dumps({'provider': 'openai-codex', 'model': payload['model'], 'reasoning_effort': payload['reasoning'],
                  'run_id': payload['invocation_id'], 'native_turn_id': f"{payload['invocation_id']}:{payload['invocation_id']}:0123abcd",
                  'fallback_used': False, 'tool_count': 0, 'output': out}))
""")
            os.chmod(al_py, 0o700)
            al_hermes = al_dir / "hermes"
            al_hermes.write_text("#!/bin/sh\nprintf '%s' '" + json.dumps([str(al_py), "-I", "-c", "fixture"]) + "'\n")
            os.chmod(al_hermes, 0o700)
            al_cfg = al_dir / "config.toml"
            al_srv_state = {"epoch": 300, "writes": 0, "answered": set()}

            class ALHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def send_j(self, code, payload):
                    b = json.dumps(payload).encode()
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)

                def do_GET(self):
                    if "/me" in self.path:
                        self.send_j(200, {"address": addr_live, "next_nonce": al_srv_state["writes"] + 1})
                    elif "/challenge" in self.path:
                        self.send_j(200, {
                            "epoch": al_srv_state["epoch"],
                            "answered": al_srv_state["epoch"] in al_srv_state["answered"],
                            "words": ["clock", "bridge"],
                            "min_chars": 20,
                            "max_chars": 500,
                        })
                    elif "/job/" in self.path:
                        self.send_j(200, {"state": "done", "ok": True, "challenge_txid": f"{al_srv_state['epoch']:064x}"})
                    elif "/receipt/" in self.path:
                        tx = self.path.rsplit("/", 1)[1]
                        self.send_j(200, {
                            "status": "included",
                            "txid": tx,
                            "sender": addr_live,
                            "next_nonce": al_srv_state["writes"] + 1,
                            "checkpoint_covered": True,
                        })
                    else:
                        self.send_j(404, {"error": "not_found"})

                def do_POST(self):
                    _ = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                    al_srv_state["writes"] += 1
                    al_srv_state["answered"].add(al_srv_state["epoch"])
                    self.send_j(202, {"state": "queued", "job_id": f"job-{al_srv_state['epoch']}"})

            al_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ALHandler)
            threading.Thread(target=al_srv.serve_forever, daemon=True).start()
            try:
                al_cfg.write_text(f"""state_dir = {json.dumps(str(al_state))}
[network]
base_url = "http://127.0.0.1:{al_srv.server_port}"
chain = "al-compat-{run_tag}"
address = "{addr_live}"
credential_file = {json.dumps(str(cred))}
[runtime]
shutdown_seconds = 2
[identity]
read_http_seconds = 2
retry_seconds = 1
backoff_max_seconds = 30
jitter_seconds = 0
[capabilities.answer]
mode = "active"
[capabilities.answer.timeouts]
http_seconds = 2
read_http_seconds = 2
model_seconds = 10
[capabilities.answer.schedule]
poll_seconds = 1
retry_seconds = 1
backoff_max_seconds = 30
jitter_seconds = 0
[capabilities.answer.preparation]
while_blocked = true
retry_uncertain = false
max_attempts_per_work = 10
[capabilities.answer.preparation.answer_loop]
enabled = true
pitch_count = 2
max_sharpen_rounds = 2
max_calls_per_run = 8
slot_timeout_seconds = 10
run_timeout_seconds = 60
[capabilities.answer.model]
harness = "hermes"
executable = {json.dumps(str(al_hermes))}
model = "openai/test"
reasoning = "high"
core_guidance_file = {json.dumps(str(al_core))}
[capabilities.judge]
mode = "off"
[capabilities.mine]
mode = "off"
""")
                os.chmod(al_cfg, 0o600)

                def count_launches():
                    return len(launch_log.read_text().splitlines()) if launch_log.exists() else 0

                def verify_resumed_no_replay(writer_bin: str, writer_lbl: str, expected_writes: int):
                    launches_before = count_launches()
                    con = sqlite3.connect(al_state / "state.sqlite3")
                    prev_auth = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                    prev_inst = con.execute("SELECT runtime_instance FROM runtime_state WHERE singleton=1").fetchone()
                    con.close()
                    prev_auth_epoch = prev_auth[0] if prev_auth else 0
                    prev_instance = prev_inst[0] if prev_inst else None
                    start_ts = int(time.time())
                    proc = subprocess.Popen([writer_bin, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        def check_ready():
                            con = sqlite3.connect(al_state / "state.sqlite3")
                            ra = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                            rs = con.execute("SELECT runtime_instance, observed_at, controller_stopped FROM runtime_state WHERE singleton=1").fetchone()
                            con.close()
                            return bool(
                                ra
                                and ra[0] > prev_auth_epoch
                                and rs
                                and rs[0]
                                and rs[0] != prev_instance
                                and rs[1] >= start_ts
                                and rs[2] == 0
                            )
                        wait_until(check_ready, 10.0, proc, f"{writer_lbl} resumed readiness", 0.1)
                        time.sleep(1.5)
                    finally:
                        stop_clean(proc, f"{writer_lbl} no-replay verification writer")
                    check(al_srv_state["writes"] == expected_writes, f"{writer_lbl} replayed completed epoch! writes={al_srv_state['writes']} != {expected_writes}")
                    check(count_launches() == launches_before, f"{writer_lbl} launched extra model calls on completed epoch")

                def run_complete_epoch(epoch_num: int, mode_name: str, writer_bin: str, reader_bin: str, w_lbl: str, r_lbl: str, expected_writes: int):
                    al_srv_state["epoch"] = epoch_num
                    (al_dir / "mode.txt").write_text(mode_name)
                    if epoch_num == 300:
                        run_json(writer_bin, ["--config", str(al_cfg), "resume"], expect_ok=True)
                    proc = subprocess.Popen([writer_bin, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        def check_final():
                            if not (al_state / "state.sqlite3").exists():
                                return False
                            con = sqlite3.connect(al_state / "state.sqlite3")
                            r = con.execute(
                                "SELECT o.state, o.txid, r.status FROM operations o JOIN answerloop_run r ON r.operation_id=o.id WHERE o.kind='answer' AND o.work_key LIKE ?",
                                (f"{epoch_num}:%",),
                            ).fetchone()
                            con.close()
                            return bool(r and r[0] == "final" and r[1] == f"{epoch_num:064x}" and r[2] == "completed_winner")
                        wait_until(check_final, 25.0, proc, f"{w_lbl} epoch {epoch_num} final", 0.2)
                    finally:
                        stop_clean(proc, f"{w_lbl} epoch {epoch_num} writer")
                    check(al_srv_state["writes"] == expected_writes, f"unexpected writes after epoch {epoch_num}: {al_srv_state}")
                    ep_r = run_json(reader_bin, ["--config", str(al_cfg), "epoch", "--work-epoch", str(epoch_num)], expect_ok=True)
                    check(len(ep_r["data"]["rows"]) == 1, f"{r_lbl} epoch read: {ep_r}")
                    verify_resumed_no_replay(reader_bin, r_lbl, expected_writes)

                run_complete_epoch(300, "prior_clean", prior, cand, p_lbl, c_lbl, 1)
                run_complete_epoch(301, "equal_grade_22", cand, prior, c_lbl, p_lbl, 2)
                run_complete_epoch(302, "equal_grade_33", cand, prior, c_lbl, p_lbl, 3)
                run_complete_epoch(303, "long_rationale_2000", cand, prior, c_lbl, p_lbl, 4)
                print(
                    f"PASS [8/22]: bidirectional {p_lbl} <-> {c_lbl} completed AnswerLoop + equal-grade 2/2 & 3/3 + 2000-char rationale compat (0 replays, 0 extra launches)"
                )

                def run_interrupted_sharpen(
                    epoch_num: int,
                    producer: str,
                    consumer: str,
                    prod_lbl: str,
                    cons_lbl: str,
                    paused_recovery: bool = False,
                    mode_name: str = "stall_sharpen",
                    rebind_between: bool = False,
                ):
                    al_srv_state["epoch"] = epoch_num
                    writes_before = al_srv_state["writes"]
                    (al_dir / "mode.txt").write_text(mode_name)
                    flag = al_dir / "sharpen_started.flag"
                    if flag.exists():
                        flag.unlink()
                    prod = subprocess.Popen([producer, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        wait_until(lambda: flag.exists(), 20.0, prod, f"{prod_lbl} reach Sharpen on epoch {epoch_num}", 0.05)
                    finally:
                        prod.send_signal(signal.SIGKILL)
                        prod.wait(timeout=10)

                    # W5C-14: capture launch count immediately after SIGKILL (before refused open / rebind).
                    launches_at_kill = count_launches()

                    con = sqlite3.connect(al_state / "state.sqlite3")
                    op_row = con.execute(
                        "SELECT id, state FROM operations WHERE kind='answer' AND work_key LIKE ? ORDER BY id DESC LIMIT 1",
                        (f"{epoch_num}:%",),
                    ).fetchone()
                    slots = con.execute(
                        "SELECT id, stage, execution, outcome, launch_at FROM answerloop_slot WHERE operation_id=? ORDER BY id",
                        (op_row[0],),
                    ).fetchall() if op_row else []
                    con.close()
                    check(bool(op_row and op_row[1] == "loop_active"), f"expected loop_active on {epoch_num}, got {op_row} slots={slots}")
                    check(any(s[1] == "select" and s[3] == "captured" for s in slots), f"missing captured select: {slots}")
                    pre_sharpen = [s for s in slots if s[1] == "sharpen" and s[2] == "reserved" and s[4] is not None]
                    check(len(pre_sharpen) == 1, f"expected 1 launched reserved sharpen, got {pre_sharpen}")
                    sharpen_slot_id, sharpen_launch_at = pre_sharpen[0][0], pre_sharpen[0][4]

                    if rebind_between:
                        # Simulate VM replacement wiping ~/.agmi-account-locks mid-Sharpen:
                        # 1. Consumer ordinary open MUST fail closed while authority is missing.
                        al_lock_root = Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".agmi-account-locks"
                        al_key = hashlib.sha256(f"al-compat-{run_tag}\n{addr_live}".encode()).hexdigest()
                        for f in al_lock_root.glob(f"{al_key}.*"):
                            f.unlink()
                        bad_open = subprocess.run(
                            [consumer, "--config", str(al_cfg), "--json", "run", "--once"],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        check(bad_open.returncode != 0, f"{cons_lbl} must refuse missing authority before rebind: {bad_open.stdout} {bad_open.stderr}")
                        # 2. Candidate previews lost_witness with work preserved, refuses unacked, applies with ack.
                        rb_prev = run_json(cand, ["--config", str(al_cfg), "recover", "rebind"], expect_ok=True)
                        check(rb_prev["data"]["classification"] == "lost_witness", f"rebind preview: {rb_prev}")
                        check(rb_prev["data"]["requires_acknowledge_lost_witness"] is True, f"rebind ack flag: {rb_prev}")
                        check(rb_prev["data"]["journal"]["work_summary"]["loop_active"] >= 1, f"rebind work summary: {rb_prev}")
                        rb_tok = rb_prev["data"]["preview_token"]
                        rb_unacked = subprocess.run(
                            [cand, "--config", str(al_cfg), "--json", "recover", "rebind", "--apply", rb_tok],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        check(rb_unacked.returncode != 0, "rebind without --acknowledge-lost-witness must fail")
                        rb_done = run_json(
                            cand,
                            ["--config", str(al_cfg), "recover", "rebind", "--apply", rb_tok, "--acknowledge-lost-witness"],
                            expect_ok=True,
                        )
                        check(rb_done["data"]["rebound"] is True and rb_done["data"]["paused"] is True, f"rebind apply: {rb_done}")
                        # 3. Verify rebind performed ZERO work recovery: loop_active + sharpen slot untouched.
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        post_rb_op = con.execute("SELECT state FROM operations WHERE id=?", (op_row[0],)).fetchone()
                        post_rb_sh = con.execute(
                            "SELECT execution, outcome, launch_at FROM answerloop_slot WHERE id=?",
                            (sharpen_slot_id,),
                        ).fetchone()
                        con.close()
                        check(post_rb_op == ("loop_active",), f"rebind mutated op state: {post_rb_op}")
                        check(post_rb_sh == ("reserved", "pending", sharpen_launch_at), f"rebind mutated sharpen slot: {post_rb_sh}")
                        check(
                            count_launches() == launches_at_kill,
                            f"forbidden model launch during refused open / rebind! at_kill={launches_at_kill} after={count_launches()}",
                        )
                        paused_recovery = True

                    st_mid = run_json(consumer, ["--config", str(al_cfg), "status"], expect_ok=True)
                    check(st_mid["data"]["initialized"] is True, f"mid status: {st_mid}")
                    ep_mid = run_json(consumer, ["--config", str(al_cfg), "epoch", "--work-epoch", str(epoch_num)], expect_ok=True)
                    check(len(ep_mid["data"]["rows"]) >= 1, f"mid epoch: {ep_mid}")
                    ops_mid = run_json(consumer, ["--config", str(al_cfg), "operations", "list"], expect_ok=True)
                    check(any(r["operation_id"] == op_row[0] for r in ops_mid["data"]["operations"]), f"mid ops: {ops_mid}")

                    if paused_recovery and not rebind_between:
                        run_json(consumer, ["--config", str(al_cfg), "pause"], expect_ok=True)

                    launches_before_recover = count_launches()
                    recovery_start = int(time.time())
                    (al_dir / "mode.txt").write_text("prior_clean")
                    cons = subprocess.Popen([consumer, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        def check_recovered():
                            con = sqlite3.connect(al_state / "state.sqlite3")
                            st = con.execute("SELECT state FROM operations WHERE id=?", (op_row[0],)).fetchone()[0]
                            run_st = con.execute(
                                "SELECT status, stop_reason FROM answerloop_run WHERE operation_id=?", (op_row[0],)
                            ).fetchone()
                            con.close()
                            return bool(st == "model_unknown" and run_st and run_st[0] == "aborted_unknown" and run_st[1] == "interrupted_recovery")
                        wait_until(check_recovered, 20.0, cons, f"{cons_lbl} recover interrupted epoch {epoch_num}", 0.1)
                        time.sleep(0.5)
                    finally:
                        stop_clean(cons, f"{cons_lbl} interrupted recovery writer")

                    if paused_recovery:
                        run_json(consumer, ["--config", str(al_cfg), "resume"], expect_ok=True)

                    con = sqlite3.connect(al_state / "state.sqlite3")
                    final_op = con.execute(
                        "SELECT state, payload, next_at FROM operations WHERE id=?", (op_row[0],)
                    ).fetchone()
                    final_run = con.execute(
                        "SELECT status, stop_reason FROM answerloop_run WHERE operation_id=?", (op_row[0],)
                    ).fetchone()
                    final_sharpen = con.execute(
                        "SELECT id, execution, outcome, reason_code, launch_at FROM answerloop_slot WHERE id=?",
                        (sharpen_slot_id,),
                    ).fetchone()
                    unknown_sharpen_count = con.execute(
                        "SELECT COUNT(*) FROM answerloop_slot WHERE operation_id=? AND stage='sharpen' AND execution='unknown'",
                        (op_row[0],),
                    ).fetchone()[0]
                    con.close()

                    check(final_op[0] == "model_unknown", f"expected model_unknown, got {final_op}")
                    check(final_op[1] is None, f"expected null payload after interrupted recovery, got {final_op[1]!r}")
                    check(final_op[2] >= recovery_start + 60, f"expected >=60s backoff from recovery, got next_at={final_op[2]} start={recovery_start}")
                    check(final_run == ("aborted_unknown", "interrupted_recovery"), f"unexpected run state: {final_run}")
                    check(
                        final_sharpen == (sharpen_slot_id, "unknown", "unknown", "interrupted", sharpen_launch_at),
                        f"unexpected sharpen slot state: {final_sharpen}",
                    )
                    check(unknown_sharpen_count == 1, f"expected exactly 1 charged unknown sharpen slot, got {unknown_sharpen_count}")
                    check(
                        al_srv_state["writes"] == writes_before,
                        f"forbidden POST during interrupted recovery! before={writes_before} after={al_srv_state['writes']}",
                    )
                    check(
                        count_launches() == launches_at_kill and count_launches() == launches_before_recover,
                        f"forbidden extra model launch during interrupted recovery! at_kill={launches_at_kill} before_recover={launches_before_recover} after={count_launches()}",
                    )

                run_interrupted_sharpen(304, cand, prior, c_lbl, p_lbl, paused_recovery=False)
                run_interrupted_sharpen(305, prior, cand, p_lbl, c_lbl, paused_recovery=False)
                run_interrupted_sharpen(306, cand, prior, c_lbl, p_lbl, paused_recovery=True)
                run_interrupted_sharpen(
                    307,
                    cand,
                    prior,
                    c_lbl,
                    p_lbl,
                    paused_recovery=False,
                    mode_name="stall_sharpen_long_rationale",
                )
                run_interrupted_sharpen(
                    308,
                    cand,
                    prior,
                    c_lbl,
                    p_lbl,
                    rebind_between=True,
                )
                run_interrupted_sharpen(
                    309,
                    prior,
                    cand,
                    p_lbl,
                    c_lbl,
                    rebind_between=True,
                )

                con = sqlite3.connect(al_state / "state.sqlite3")
                last_op_id = con.execute("SELECT id FROM operations WHERE kind='answer' AND work_key LIKE '307:%'").fetchone()[0]
                con.execute("UPDATE operations SET state='loop_active' WHERE id=?", (last_op_id,))
                con.execute("UPDATE answerloop_run SET status='active', stop_reason=NULL WHERE operation_id=?", (last_op_id,))
                con.execute("UPDATE answerloop_slot SET execution='not_started', outcome='not_started' WHERE operation_id=? AND execution='unknown'", (last_op_id,))
                con.execute(
                    "UPDATE answerloop_slot SET execution='reserved', outcome='pending', launch_at=NULL, reason_code=NULL WHERE operation_id=? AND stage='sharpen'",
                    (last_op_id,),
                )
                con.commit()
                con.close()
                launches_before_prelaunch = count_launches()
                writes_before_prelaunch = al_srv_state["writes"]
                run_json(prior, ["--config", str(al_cfg), "pause"], expect_ok=True)
                p_pre = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    def check_prelaunch_recovered():
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        st = con.execute("SELECT state FROM operations WHERE id=?", (last_op_id,)).fetchone()[0]
                        run_st = con.execute("SELECT status, stop_reason FROM answerloop_run WHERE operation_id=?", (last_op_id,)).fetchone()
                        sh = con.execute("SELECT execution, outcome, launch_at FROM answerloop_slot WHERE operation_id=? AND stage='sharpen'", (last_op_id,)).fetchone()
                        con.close()
                        return bool(st == "rejected" and run_st == ("aborted_error", "interrupted_recovery") and sh == ("not_started", "not_started", None))
                    wait_until(check_prelaunch_recovered, 15.0, p_pre, f"{p_lbl} prelaunch-reserved recovery", 0.1)
                finally:
                    stop_clean(p_pre, f"{p_lbl} prelaunch-reserved writer")
                check(al_srv_state["writes"] == writes_before_prelaunch, "forbidden POST on prelaunch-reserved recovery")
                check(count_launches() == launches_before_prelaunch, "forbidden launch on prelaunch-reserved recovery")

                print(
                    f"PASS [9/22]: bidirectional interrupted launched-Sharpen (active, paused & mid-Sharpen recover rebind) + unlaunched-reserved rollback "
                    f"({c_lbl}->{p_lbl} & {p_lbl}->{c_lbl}: exact states, 0 extra POSTs, 0 extra launches)"
                )
            finally:
                al_srv.shutdown()

            live_authority = f"{chain_live}\n{addr_live}"
            bare_origin = f"http://127.0.0.1:{port}"
            slash_origin = f"{bare_origin}/"
            foreign_slash_origin = f"http://127.0.0.1:{port + 1}/"
            floor_deadline = int(time.time()) + 180

            def run_prior_until_ready_and_hold(
                cfg_path: Path,
                db_path: Path,
                phase_name: str,
                epoch_num: int,
                hold_seconds: float,
            ):
                con = sqlite3.connect(db_path)
                prev_auth = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                prev_inst = con.execute("SELECT runtime_instance FROM runtime_state WHERE singleton=1").fetchone()
                con.close()
                prev_auth_epoch = prev_auth[0] if prev_auth else 0
                prev_instance = prev_inst[0] if prev_inst else None
                start_ts = int(time.time())
                with lock:
                    phase["name"] = phase_name
                    phase["epoch"] = epoch_num
                proc = subprocess.Popen(
                    [prior, "--config", str(cfg_path), "run"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    def check_ready():
                        con = sqlite3.connect(db_path)
                        ra = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                        rs = con.execute(
                            "SELECT runtime_instance, observed_at, controller_stopped FROM runtime_state WHERE singleton=1"
                        ).fetchone()
                        con.close()
                        return bool(
                            ra
                            and ra[0] > prev_auth_epoch
                            and rs
                            and rs[0]
                            and rs[0] != prev_instance
                            and rs[1] >= start_ts
                            and rs[2] == 0
                        )
                    wait_until(check_ready, 10.0, proc, f"{p_lbl} {phase_name} ready", 0.1)
                    time.sleep(hold_seconds)
                finally:
                    stop_clean(proc, f"{p_lbl} {phase_name} writer")

            con = sqlite3.connect(live_db)
            con.execute("UPDATE operations SET state='final' WHERE id IN (20, 21, 22)")
            con.execute("DELETE FROM request_restrictions")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            con.commit()
            con.close()

            with lock:
                phase["name"] = "prior_no_floor_control"
                phase["epoch"] = 204
            pp_ctrl = subprocess.Popen(
                [prior, "--config", str(live_cfg), "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                wait_until(
                    lambda: hits["prior_no_floor_control"]["authenticated"] >= 1,
                    12.0,
                    pp_ctrl,
                    f"{p_lbl} positive no-floor control",
                    0.1,
                )
            finally:
                stop_clean(pp_ctrl, f"{p_lbl} positive no-floor control")
            check(
                hits["prior_no_floor_control"]["authenticated"] >= 1
                and (
                    hits["prior_no_floor_control"]["identity"] >= 1
                    or hits["prior_no_floor_control"]["challenge"] >= 1
                ),
                f"positive no-floor control did not hit authenticated endpoints: {hits['prior_no_floor_control']}",
            )

            seal_dir = root / "seal_case10"
            seal_dir.mkdir(mode=0o700)
            seal_state = seal_dir / "state"
            seal_db = seal_state / "state.sqlite3"
            addr_seal = "poa1" + ("1" * 31) + "2"
            seal_authority = f"{chain_live}\n{addr_seal}"
            seal_cfg = seal_dir / "config.toml"
            seal_cfg.write_text(
                live_cfg.read_text()
                .replace(str(live_state), str(seal_state))
                .replace(addr_live, addr_seal)
            )
            os.chmod(seal_cfg, 0o600)

            with lock:
                phase["name"] = "prior_seal_bootstrap"
                phase["epoch"] = 205
                phase["address"] = addr_seal
            pp_boot = subprocess.Popen(
                [prior, "--config", str(seal_cfg), "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                def seal_boot_ready():
                    if not seal_db.exists():
                        return False
                    con = sqlite3.connect(seal_db)
                    try:
                        ra = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                        return bool(ra and ra[0] >= 1)
                    except sqlite3.OperationalError:
                        return False
                    finally:
                        con.close()
                wait_until(seal_boot_ready, 10.0, pp_boot, f"{p_lbl} seal bootstrap", 0.1)
            finally:
                stop_clean(pp_boot, f"{p_lbl} seal bootstrap")

            run_json(prior, ["--config", str(seal_cfg), "pause"], expect_ok=True)
            con = sqlite3.connect(seal_db)
            con.execute("DROP TABLE IF EXISTS answerloop_material")
            con.execute("DROP TABLE IF EXISTS answerloop_slot")
            con.execute("DROP TABLE IF EXISTS answerloop_run")
            con.execute("UPDATE control SET version = 4 WHERE singleton = 1")
            con.execute("DELETE FROM request_restrictions")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            con.execute(
                """INSERT INTO request_restrictions(
                       authority, origin, scope, target, basis, not_before, observed_at,
                       request_id, source, read_class, effect_class, server_minimum_seconds, policy
                   ) VALUES (?, ?, 'account_authenticated', '*', 'retained_legacy_floor', ?, 0, 'challenge', 'challenge', 1, 1, NULL, 'agmi.atomic-migration.v1')""",
                (seal_authority, slash_origin, floor_deadline),
            )
            con.commit()
            con.close()

            prev_proc = subprocess.run(
                [cand, "--json", "--config", str(seal_cfg), "config", "migrate", "preview"],
                input="{}",
                capture_output=True,
                text=True,
                timeout=15,
            )
            check(prev_proc.returncode == 0, f"cand migrate preview failed: {prev_proc.stdout} {prev_proc.stderr}")
            prev_payload = json.loads(prev_proc.stdout)
            seal_tok = prev_payload["data"]["token"]
            seal_req = json.dumps(prev_payload["data"]["request"])

            with lock:
                phase["name"] = "prior_sealed_before_commit"
                phase["epoch"] = 205
            pre_seal_res = subprocess.run(
                [prior, "--config", str(seal_cfg), "run"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            check(
                pre_seal_res.returncode != 0,
                f"{p_lbl} opened unmigrated format-4 journal before candidate sealed commit! rc={pre_seal_res.returncode}",
            )
            check(
                hits["prior_sealed_before_commit"]["authenticated"] == 0,
                f"{p_lbl} sent authenticated requests before candidate sealed commit: {hits['prior_sealed_before_commit']}",
            )
            con = sqlite3.connect(seal_db)
            bare_before_seal = con.execute(
                "SELECT COUNT(*) FROM request_restrictions WHERE authority=? AND origin=?",
                (seal_authority, bare_origin),
            ).fetchone()[0]
            con.close()
            check(bare_before_seal == 0, f"preview mutated bare origin rows before apply: {bare_before_seal}")

            apply_proc = subprocess.run(
                [cand, "--json", "--config", str(seal_cfg), "config", "migrate", "apply", "--expected-token", seal_tok],
                input=seal_req,
                capture_output=True,
                text=True,
                timeout=15,
            )
            check(apply_proc.returncode == 0, f"cand migrate apply failed: {apply_proc.stdout} {apply_proc.stderr}")
            con = sqlite3.connect(seal_db)
            seal_ver = con.execute("SELECT version FROM control WHERE singleton = 1").fetchone()[0]
            seal_bare_row = con.execute(
                """SELECT not_before, request_id, source, read_class, effect_class, policy
                   FROM request_restrictions
                   WHERE authority=? AND origin=? AND scope='account_authenticated'
                     AND target='*' AND basis='retained_legacy_floor'""",
                (seal_authority, bare_origin),
            ).fetchone()
            seal_slash_row = con.execute(
                """SELECT not_before FROM request_restrictions
                   WHERE authority=? AND origin=? AND scope='account_authenticated'
                     AND target='*' AND basis='retained_legacy_floor'""",
                (seal_authority, slash_origin),
            ).fetchone()
            con.close()
            check(seal_ver == 5, f"expected format 5 after candidate migrate apply, got {seal_ver}")
            check(
                seal_bare_row == (floor_deadline, "challenge", "challenge", 1, 1, "agmi.atomic-migration.v1"),
                f"candidate sealed-completion commit did not materialize bare origin: {seal_bare_row}",
            )
            check(seal_slash_row == (floor_deadline,), f"sealed-completion altered slash row: {seal_slash_row}")

            run_json(prior, ["--config", str(seal_cfg), "resume"], expect_ok=True)
            run_prior_until_ready_and_hold(seal_cfg, seal_db, "prior_sealed_after_commit", 205, 2.0)
            with lock:
                phase["address"] = addr_live
            check(
                hits["prior_sealed_after_commit"]["authenticated"] == 0
                and hits["prior_sealed_after_commit"]["identity"] == 0
                and hits["prior_sealed_after_commit"]["challenge"] == 0
                and hits["prior_sealed_after_commit"]["submit"] == 0,
                f"{p_lbl} bypassed real candidate sealed-completion bare floor! hits={hits['prior_sealed_after_commit']}",
            )

            con = sqlite3.connect(live_db)
            con.execute("DELETE FROM request_restrictions")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            con.execute(
                """INSERT INTO request_restrictions(
                       authority, origin, scope, target, basis, not_before, observed_at,
                       request_id, source, read_class, effect_class, server_minimum_seconds, policy
                   ) VALUES (?, ?, 'account_authenticated', '*', 'retained_legacy_floor', ?, 0, 'challenge', 'challenge', 1, 1, NULL, 'agmi.atomic-migration.v1')""",
                (live_authority, slash_origin, floor_deadline),
            )
            con.execute(
                """INSERT INTO request_restrictions(
                       authority, origin, scope, target, basis, not_before, observed_at,
                       request_id, source, read_class, effect_class, server_minimum_seconds, policy
                   ) VALUES (?, ?, 'account_authenticated', '*', 'retained_legacy_floor', ?, 0, 'other', 'other', 1, 1, NULL, 'agmi.atomic-migration.v1')""",
                (live_authority, foreign_slash_origin, floor_deadline + 600),
            )
            con.commit()
            con.close()

            run_json(cand, ["--config", str(live_cfg), "reads"], expect_ok=True)
            con = sqlite3.connect(live_db)
            bare_before_wo = con.execute(
                "SELECT COUNT(*) FROM request_restrictions WHERE authority=? AND origin=?",
                (live_authority, bare_origin),
            ).fetchone()[0]
            con.close()
            check(bare_before_wo == 0, f"read-only cand reads mutated bare origin rows: {bare_before_wo}")

            # Prior already looks up both bare and trailing-slash legacy restrictions,
            # so it must enforce the slash-only floor even before candidate materialization.
            run_prior_until_ready_and_hold(live_cfg, live_db, "prior_writer_open_before_commit", 205, 2.0)
            check(
                hits["prior_writer_open_before_commit"]["authenticated"] == 0
                and hits["prior_writer_open_before_commit"]["identity"] == 0
                and hits["prior_writer_open_before_commit"]["challenge"] == 0
                and hits["prior_writer_open_before_commit"]["submit"] == 0,
                f"{p_lbl} bypassed slash-only floor before cand materialization: {hits['prior_writer_open_before_commit']}",
            )

            con = sqlite3.connect(live_db)
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            con.commit()
            con.close()

            run_json(cand, ["--config", str(live_cfg), "resume"], expect_ok=True)

            con = sqlite3.connect(live_db)
            bare_row = con.execute(
                """SELECT not_before, request_id, source, read_class, effect_class, policy
                   FROM request_restrictions
                   WHERE authority=? AND origin=? AND scope='account_authenticated'
                     AND target='*' AND basis='retained_legacy_floor'""",
                (live_authority, bare_origin),
            ).fetchone()
            slash_row = con.execute(
                """SELECT not_before FROM request_restrictions
                   WHERE authority=? AND origin=? AND scope='account_authenticated'
                     AND target='*' AND basis='retained_legacy_floor'""",
                (live_authority, slash_origin),
            ).fetchone()
            foreign_bare_row = con.execute(
                """SELECT COUNT(*) FROM request_restrictions
                   WHERE authority=? AND origin=?""",
                (live_authority, f"http://127.0.0.1:{port + 1}"),
            ).fetchone()[0]
            con.close()

            check(
                bare_row == (floor_deadline, "challenge", "challenge", 1, 1, "agmi.atomic-migration.v1"),
                f"expected materialized bare origin restriction, got {bare_row}",
            )
            check(slash_row == (floor_deadline,), f"legacy slash origin row altered: {slash_row}")
            check(foreign_bare_row == 0, f"unrelated origin materialized unexpectedly: {foreign_bare_row}")

            reads_prior = run_json(prior, ["--config", str(live_cfg), "reads"], expect_ok=True)
            check(reads_prior["ok"] is True, f"prior reads failed: {reads_prior}")

            run_prior_until_ready_and_hold(live_cfg, live_db, "prior_slash_floor", 205, 2.0)
            check(
                hits["prior_slash_floor"]["authenticated"] == 0
                and hits["prior_slash_floor"]["identity"] == 0
                and hits["prior_slash_floor"]["challenge"] == 0
                and hits["prior_slash_floor"]["submit"] == 0,
                f"{p_lbl} bypassed materialized bare floor! hits={hits['prior_slash_floor']}",
            )
            print(
                f"PASS [10/22]: {p_lbl} authenticated control={hits['prior_no_floor_control']['authenticated']}, "
                f"real sealed-apply before/after commit auth=0/0, single writer-open before/after commit auth="
                f"{hits['prior_writer_open_before_commit']['authenticated']}/0 (slash_preserved=1)"
            )
        finally:
            srv.shutdown()


def _run_cases_11_13(cand: str, prior: str, p_lbl: str, c_lbl: str, run_tag: str, args):
    with tempfile.TemporaryDirectory(prefix=f"agmi-rollback-drill-core2-{run_tag}-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        cfg, _, cred = _init_core_cfg(cand, prior, p_lbl, c_lbl, f"{run_tag}-core2", root, verify_1ab=False)
        run_json(cand, ["--config", str(cfg), "pause"], expect_ok=True)

        reg_lock = threading.Lock()
        reg_hits = {"challenge": 0, "register": 0}
        dup_ok_body = b'{"ok":true,"ok":false,"retry_after_seconds":0}'

        class RegHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *a):
                pass

            def do_GET(self):
                with reg_lock:
                    reg_hits["challenge"] += 1
                payload = json.dumps({
                    "challenge": "rollback-drill-pow",
                    "bits": 0,
                    "expires_ts": int(time.time()) + 600,
                    "algo": "fixture-sha256-bits",
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with reg_lock:
                    reg_hits["register"] += 1
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(dup_ok_body)))
                self.end_headers()
                self.wfile.write(dup_ok_body)

        reg_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RegHandler)
        reg_port = reg_srv.server_address[1]
        threading.Thread(target=reg_srv.serve_forever, daemon=True).start()
        try:
            reg_chain = f"reg-hold-{run_tag}"
            reg_url = f"http://127.0.0.1:{reg_port}"

            reg_dir = root / "reg_hold"
            reg_dir.mkdir(mode=0o700)
            reg_cfg = reg_dir / "config.toml"
            prior_create_1 = run_json(
                prior,
                [
                    "--config", str(reg_cfg), "identity", "create",
                    "--label", "rollback-drill",
                    "--chain", reg_chain,
                    "--base-url", reg_url,
                    "--expected-pow-algo", "fixture-sha256-bits",
                    "--confirm",
                ],
                expect_ok=False,
            )
            # v0.5.0+ rejects duplicate-key JSON and classifies the response conservatively as outcome_unknown.
            check(
                prior_create_1["error"]["code"] == "registration_outcome_unknown"
                and prior_create_1["error"]["details"].get("stage") == "outcome_unknown"
                and prior_create_1["error"]["details"].get("retry_allowed") is False,
                f"{p_lbl} did not classify duplicate-ok 429 as outcome_unknown: {prior_create_1}",
            )
            intent1_path = reg_dir / "registration-000001.intent.json"
            check(intent1_path.is_file(), "predecessor registration intent missing")
            reg_files_before = {p.name: p.read_bytes() for p in sorted(reg_dir.iterdir()) if p.is_file()}

            with reg_lock:
                reg_hits["challenge"] = 0
                reg_hits["register"] = 0

            cand_reg_status = run_json(cand, ["--config", str(reg_cfg), "identity", "status"], expect_ok=True)
            check(cand_reg_status["data"]["stage"] == "outcome_unknown", f"cand status: {cand_reg_status}")
            check(cand_reg_status["data"]["retry_allowed"] is False, f"cand retry_allowed: {cand_reg_status}")

            cand_resume = run_json(
                cand,
                ["--config", str(reg_cfg), "identity", "resume", "--confirm"],
                expect_ok=False,
            )
            check(
                cand_resume["error"]["code"] in ("registration_outcome_unknown", "registration_rollback_hold"),
                f"cand resume error unexpected: {cand_resume}",
            )

            cand_retry = run_json(
                cand,
                [
                    "--config", str(reg_cfg), "identity", "create",
                    "--label", "rollback-drill",
                    "--chain", reg_chain,
                    "--base-url", reg_url,
                    "--expected-pow-algo", "fixture-sha256-bits",
                    "--confirm",
                    "--retry-rejected",
                ],
                expect_ok=False,
            )
            check(
                cand_retry["error"]["code"] in ("registration_outcome_unknown", "registration_rollback_hold"),
                f"cand retry error unexpected: {cand_retry}",
            )
            check(
                reg_hits["challenge"] == 0 and reg_hits["register"] == 0,
                f"cand contacted network under unknown capture: {reg_hits}",
            )
            reg_files_after = {p.name: p.read_bytes() for p in sorted(reg_dir.iterdir()) if p.is_file()}
            check(reg_files_after == reg_files_before, "cand mutated predecessor registration evidence")
            check(not (reg_dir / "registration-000002.intent.json").exists(), "cand created attempt 2 intent")

            # Reverse direction: candidate captures duplicate-ok 429, prior preserves outcome_unknown & refuses retry.
            reg_cand_dir = root / "reg_cand_reverse"
            reg_cand_dir.mkdir(mode=0o700)
            reg_cand_cfg = reg_cand_dir / "config.toml"
            cand_create_1 = run_json(
                cand,
                [
                    "--config", str(reg_cand_cfg), "identity", "create",
                    "--label", "rollback-drill",
                    "--chain", reg_chain,
                    "--base-url", reg_url,
                    "--expected-pow-algo", "fixture-sha256-bits",
                    "--confirm",
                ],
                expect_ok=False,
            )
            check(
                cand_create_1["error"]["code"] == "registration_outcome_unknown"
                and cand_create_1["error"]["details"].get("stage") == "outcome_unknown"
                and cand_create_1["error"]["details"].get("retry_allowed") is False,
                f"candidate did not classify duplicate-ok 429 as outcome_unknown: {cand_create_1}",
            )
            intent_cand_path = reg_cand_dir / "registration-000001.intent.json"
            check(intent_cand_path.is_file(), "candidate registration intent missing")
            cand_reg_files_before = {p.name: p.read_bytes() for p in sorted(reg_cand_dir.iterdir()) if p.is_file()}
            with reg_lock:
                reg_hits["challenge"] = 0
                reg_hits["register"] = 0
            prior_rev_status = run_json(prior, ["--config", str(reg_cand_cfg), "identity", "status"], expect_ok=True)
            check(
                prior_rev_status["data"]["stage"] == "outcome_unknown"
                and prior_rev_status["data"]["retry_allowed"] is False,
                f"prior status on candidate capture unexpected: {prior_rev_status}",
            )
            prior_rev_retry = run_json(
                prior,
                [
                    "--config", str(reg_cand_cfg), "identity", "create",
                    "--label", "rollback-drill",
                    "--chain", reg_chain,
                    "--base-url", reg_url,
                    "--expected-pow-algo", "fixture-sha256-bits",
                    "--confirm",
                    "--retry-rejected",
                ],
                expect_ok=False,
            )
            cand_reg_files_after = {p.name: p.read_bytes() for p in sorted(reg_cand_dir.iterdir()) if p.is_file()}
            check(
                prior_rev_retry["error"]["code"] in ("registration_outcome_unknown", "registration_rollback_hold")
                and reg_hits["challenge"] == 0
                and reg_hits["register"] == 0
                and cand_reg_files_after == cand_reg_files_before,
                f"prior retried or mutated candidate unknown capture: res={prior_rev_retry} hits={reg_hits}",
            )
            print(
                f"PASS [11/22]: bidirectional {p_lbl}<->{c_lbl} duplicate-ok canonical registration capture "
                f"stays fenced as outcome_unknown (bytes unchanged, 0 network hits in both directions)"
            )
        finally:
            reg_srv.shutdown()

        sched_lock = threading.Lock()
        me_release = threading.Event()
        me_release.set()
        chal_release = threading.Event()
        chal_release.set()
        effect_arrived = threading.Event()
        effect_release = threading.Event()
        effect_release.set()
        sched_state = {
            "epoch": 398,
            "answered": False,
            "assignments": [
                {
                    "answer_txid": "a" * 64,
                    "answer_epoch": 398,
                    "answer": "This burn answer satisfies all challenge requirements cleanly.",
                    "words": ["burn"],
                }
            ],
            "mine_status": 500,
            "mine_dispatches": 0,
            "answer_dispatches": 0,
            "judge_dispatches": 0,
            "tx_counter": 0,
            "challenge_count": 0,
            "me_count": 0,
            "hold_chal_when_prepared": None,
            "hold_me_flag_path": None,
            "hold_me_always": False,
            "hold_effect": False,
            "effect_lane": None,
            "db_path": None,
        }
        addr_sched = "poa1" + ("1" * 31) + "3"
        chain_sched = f"test-rollback-sched-{run_tag}"

        class SchedHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *a):
                pass

            def send_j(self, code, payload):
                body = json.dumps(payload).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                if "/api/hosted/me" in self.path:
                    with sched_lock:
                        sched_state["me_count"] += 1
                        hold_always = sched_state["hold_me_always"]
                        flag_p = sched_state["hold_me_flag_path"]
                    should_hold = hold_always or (flag_p is not None and os.path.exists(flag_p))
                    if should_hold:
                        me_release.wait(timeout=10.0)
                    self.send_j(200, {"address": addr_sched, "next_nonce": 1})
                elif "/challenge" in self.path:
                    with sched_lock:
                        ep = sched_state["epoch"]
                        answered = sched_state["answered"]
                        sched_state["challenge_count"] += 1
                        hold_prep = sched_state["hold_chal_when_prepared"]
                        db_p = sched_state["db_path"]
                    if hold_prep is not None and db_p is not None:
                        prep_ep, prep_kind = hold_prep
                        con = sqlite3.connect(db_p)
                        try:
                            ready_cnt = con.execute(
                                "SELECT COUNT(*) FROM operations WHERE kind=? AND work_key LIKE ? AND state IN ('generated','prepared')",
                                (prep_kind, f"{prep_ep}:%"),
                            ).fetchone()[0]
                        finally:
                            con.close()
                        if ready_cnt >= 1:
                            chal_release.wait(timeout=10.0)
                    self.send_j(200, {
                        "epoch": ep,
                        "words": ["burn"],
                        "answered": answered,
                        "min_chars": 10,
                        "max_chars": 500,
                    })
                elif "/assignments" in self.path:
                    with sched_lock:
                        rows = list(sched_state["assignments"])
                    self.send_j(200, {"assignments": rows, "has_more": False})
                elif "/api/receipt/" in self.path:
                    txid = self.path.rsplit("/", 1)[-1].split("?", 1)[0]
                    self.send_j(200, {
                        "status": "included",
                        "checkpoint_covered": True,
                        "next_nonce": 2,
                        "txid": txid,
                        "address": addr_sched,
                    })
                elif "/mine" in self.path:
                    with sched_lock:
                        mine_status = sched_state["mine_status"]
                        should_hold = sched_state["hold_effect"]
                        if should_hold:
                            sched_state["hold_effect"] = False
                            sched_state["effect_lane"] = "mine"
                            effect_arrived.set()
                    if should_hold:
                        effect_release.wait(timeout=10.0)
                    if mine_status == 200:
                        with sched_lock:
                            sched_state["mine_dispatches"] += 1
                        self.send_j(200, {"ok": True, "attested": 1})
                    else:
                        self.send_j(500, {"error": "bootstrap_unknown"})
                else:
                    self.send_j(200, {"ok": True})

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if "/api/hosted/answer" in self.path:
                    with sched_lock:
                        should_hold = sched_state["hold_effect"]
                        if should_hold:
                            sched_state["hold_effect"] = False
                            sched_state["effect_lane"] = "answer"
                            effect_arrived.set()
                    if should_hold:
                        effect_release.wait(timeout=10.0)
                    with sched_lock:
                        sched_state["answer_dispatches"] += 1
                        sched_state["tx_counter"] += 1
                        txid = f"{sched_state['tx_counter']:064x}"
                    self.send_j(200, {"ok": True, "challenge_txid": txid})
                elif "/api/hosted/grade" in self.path:
                    with sched_lock:
                        sched_state["judge_dispatches"] += 1
                        sched_state["tx_counter"] += 1
                        txid = f"{sched_state['tx_counter']:064x}"
                    self.send_j(200, {"ok": True, "id": txid})
                else:
                    self.send_j(500, {"error": "unexpected_post"})

        sched_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SchedHandler)
        sched_port = sched_srv.server_address[1]
        threading.Thread(target=sched_srv.serve_forever, daemon=True).start()
        try:
            sched_dir = root / "sched_case12"
            sched_dir.mkdir(mode=0o700)
            sched_state_dir = sched_dir / "state"
            sched_db = sched_state_dir / "state.sqlite3"
            sched_cfg = sched_dir / "config.toml"
            with sched_lock:
                sched_state["db_path"] = str(sched_db)

            answer_core = sched_dir / "answer-core.md"
            answer_core.write_text("Answer core guidance for rollback drill.\n")
            os.chmod(answer_core, 0o600)
            judge_core = sched_dir / "judge-core.md"
            judge_core.write_text("Judge core guidance for rollback drill.\n")
            os.chmod(judge_core, 0o600)

            ans_delay_flag = sched_dir / "answer-delay.flag"
            ans_started_flag = sched_dir / "answer-started.flag"
            hermes_ans_interp = sched_dir / "hermes-answer-interp"
            hermes_ans_interp.write_text(
                f"""#!{sys.executable}
import json, os, sys, time
req = json.load(sys.stdin)
if os.path.exists({str(ans_delay_flag)!r}):
    with open({str(ans_started_flag)!r}, "w") as f:
        f.write("1")
    time.sleep(1.3)
inv = req["invocation_id"]
out = json.dumps({{
    "answer": f"This burn answer for {{inv}} satisfies all challenge requirements cleanly.",
    "score": None,
    "reasoning": None,
}})
print(json.dumps({{
    "provider": "openai-codex",
    "model": "stub-model",
    "reasoning_effort": "medium",
    "fallback_used": False,
    "tool_count": 0,
    "run_id": inv,
    "native_turn_id": f"{{inv}}:{{inv}}:00000001",
    "output": out,
}}))
"""
            )
            os.chmod(hermes_ans_interp, 0o700)

            hermes_ans_bin = sched_dir / "hermes-answer"
            hermes_ans_cmd = json.dumps([str(hermes_ans_interp), "-I", "-c", "fixture-native"])
            hermes_ans_bin.write_text(f"#!/bin/sh\nprintf '%s' '{hermes_ans_cmd}'\n")
            os.chmod(hermes_ans_bin, 0o700)

            hermes_jdg_interp = sched_dir / "hermes-judge-interp"
            jdg_output = json.dumps({
                "answer": None,
                "score": 2,
                "reasoning": "Clear and thorough explanation matching the required challenge words.",
            })
            hermes_jdg_interp.write_text(
                f"""#!{sys.executable}
import json, sys
req = json.load(sys.stdin)
inv = req["invocation_id"]
print(json.dumps({{
    "provider": "openai-codex",
    "model": "stub-model",
    "reasoning_effort": "medium",
    "fallback_used": False,
    "tool_count": 0,
    "run_id": inv,
    "native_turn_id": f"{{inv}}:{{inv}}:00000001",
    "output": {jdg_output!r},
}}))
"""
            )
            os.chmod(hermes_jdg_interp, 0o700)

            hermes_jdg_bin = sched_dir / "hermes-judge"
            hermes_jdg_cmd = json.dumps([str(hermes_jdg_interp), "-I", "-c", "fixture-native"])
            hermes_jdg_bin.write_text(f"#!/bin/sh\nprintf '%s' '{hermes_jdg_cmd}'\n")
            os.chmod(hermes_jdg_bin, 0o700)

            def write_sched_cfg(
                answer_mode: str,
                judge_mode: str,
                mine_mode: str,
                judge_part: str = "strict",
                permit_ttl_seconds: int | None = None,
            ):
                ttl_line = f"permit_ttl_seconds = {permit_ttl_seconds}\n" if permit_ttl_seconds is not None else ""
                sched_cfg.write_text(f"""state_dir = "{sched_state_dir}"

[network]
base_url = "http://127.0.0.1:{sched_port}"
chain = "{chain_sched}"
address = "{addr_sched}"
credential_file = "{cred}"

[runtime]
shutdown_seconds = 3

[identity]
read_http_seconds = 3
retry_seconds = 1
backoff_max_seconds = 900
jitter_seconds = 0
{ttl_line}

[capabilities.answer]
mode = "{answer_mode}"

[capabilities.answer.model]
harness = "hermes"
executable = "{hermes_ans_bin}"
model = "stub-model"
reasoning = "medium"
core_guidance_file = "answer-core.md"

[capabilities.answer.schedule]
poll_seconds = 1
retry_seconds = 1
jitter_seconds = 0

[capabilities.answer.timeouts]
model_seconds = 5
http_seconds = 3
read_http_seconds = 3

[capabilities.answer.preparation]
while_blocked = false

[capabilities.answer.participation]
mode = "manual"

[capabilities.judge]
mode = "{judge_mode}"

[capabilities.judge.model]
harness = "hermes"
executable = "{hermes_jdg_bin}"
model = "stub-model"
reasoning = "medium"
core_guidance_file = "judge-core.md"

[capabilities.judge.schedule]
poll_seconds = 1
retry_seconds = 1
jitter_seconds = 0

[capabilities.judge.timeouts]
model_seconds = 5
http_seconds = 3
read_http_seconds = 3

[capabilities.judge.participation]
mode = "{judge_part}"

[capabilities.mine]
mode = "{mine_mode}"

[capabilities.mine.schedule]
poll_seconds = 1
retry_seconds = 1
jitter_seconds = 0
interval_seconds = 60
each_epoch = true

[capabilities.mine.timeouts]
http_seconds = 3
read_http_seconds = 3

[capabilities.mine.participation]
mode = "manual"
""")
                os.chmod(sched_cfg, 0o600)

            def read_schedule() -> dict[str, int]:
                con = sqlite3.connect(sched_db)
                try:
                    return dict(
                        con.execute(
                            "SELECT kind, served_in_round FROM schedule WHERE kind IN ('answer','judge','mine')"
                        ).fetchall()
                    )
                finally:
                    con.close()

            def read_auth_epoch() -> int:
                con = sqlite3.connect(sched_db)
                try:
                    row = con.execute(
                        "SELECT authority_epoch FROM runtime_authority WHERE singleton=1"
                    ).fetchone()
                    return int(row[0]) if row else 0
                finally:
                    con.close()

            def fetch_op_record(kind: str, work_prefix: str):
                con = sqlite3.connect(sched_db)
                try:
                    op = con.execute(
                        "SELECT id, state, revision FROM operations WHERE kind=? AND work_key LIKE ? ORDER BY id DESC LIMIT 1",
                        (kind, work_prefix),
                    ).fetchone()
                    if not op:
                        return None
                    ev = con.execute(
                        "SELECT dispatch_sequence, policy FROM operation_evidence WHERE operation_id=?",
                        (op[0],),
                    ).fetchone()
                    risk = con.execute(
                        "SELECT manual_grant_id FROM risk_admissions WHERE operation_id=?",
                        (op[0],),
                    ).fetchone()
                    return {
                        "id": op[0],
                        "state": op[1],
                        "revision": op[2],
                        "seq": ev[0] if ev else None,
                        "policy": json.loads(ev[1]) if (ev and ev[1]) else None,
                        "grant_id": risk[0] if risk else None,
                    }
                finally:
                    con.close()

            persisted_ops: list[dict] = []
            persisted_grants: dict[int, dict] = {}

            def assert_persisted_conservation(stage_label: str):
                con = sqlite3.connect(sched_db)
                try:
                    for exp in persisted_ops:
                        row = con.execute(
                            "SELECT kind, revision FROM operations WHERE id=?",
                            (exp["id"],),
                        ).fetchone()
                        check(
                            row == (exp["kind"], exp["revision"]),
                            f"{stage_label}: operation {exp['id']} revision drift: expected {(exp['kind'], exp['revision'])}, got {row}",
                        )
                        seq_row = con.execute(
                            "SELECT dispatch_sequence FROM operation_evidence WHERE operation_id=?",
                            (exp["id"],),
                        ).fetchone()
                        check(
                            seq_row == (exp["seq"],),
                            f"{stage_label}: operation {exp['id']} dispatch_sequence drift: expected {exp['seq']}, got {seq_row}",
                        )
                        risk_row = con.execute(
                            "SELECT dispatch_sequence, manual_grant_id FROM risk_admissions WHERE operation_id=?",
                            (exp["id"],),
                        ).fetchone()
                        expected_risk = (exp["seq"], exp["grant_id"]) if exp["grant_id"] is not None else None
                        check(
                            risk_row == expected_risk,
                            f"{stage_label}: operation {exp['id']} risk_admissions drift: expected {expected_risk}, got {risk_row}",
                        )
                    for gid, gexp in persisted_grants.items():
                        grow = con.execute(
                            "SELECT epoch, kind, consumed_by FROM manual_grants WHERE id=?",
                            (gid,),
                        ).fetchone()
                        check(
                            grow == (gexp["epoch"], gexp["kind"], gexp["consumed_by"]),
                            f"{stage_label}: manual_grant {gid} drift: expected {gexp}, got {grow}",
                        )
                        rev_cnt = con.execute(
                            "SELECT COUNT(*) FROM manual_grant_revocations WHERE grant_id=?",
                            (gid,),
                        ).fetchone()[0]
                        check(
                            bool(rev_cnt) == gexp["revoked"],
                            f"{stage_label}: manual_grant {gid} revocation drift: expected {gexp['revoked']}, got {rev_cnt}",
                        )
                finally:
                    con.close()

            def await_epoch_observation(
                binary: str,
                label: str,
                target_epoch: int,
                lanes: tuple[str, ...],
            ):
                start_ts = int(time.time())
                prev_auth = read_auth_epoch()
                proc = subprocess.Popen(
                    [binary, "--config", str(sched_cfg), "run"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    def observed_fresh():
                        con = sqlite3.connect(sched_db)
                        try:
                            rs = con.execute(
                                "SELECT observed_at FROM runtime_state WHERE singleton=1"
                            ).fetchone()
                            if not rs or rs[0] < start_ts:
                                return False
                            for lane in lanes:
                                obs = con.execute(
                                    "SELECT authority_epoch, observed_at, epoch, challenge FROM lane_observations WHERE lane=?",
                                    (lane,),
                                ).fetchone()
                                if not obs:
                                    return False
                                auth_ep, obs_at, obs_ep, chal_raw = obs
                                if auth_ep <= prev_auth or obs_at < start_ts or obs_ep != target_epoch:
                                    return False
                                chal = json.loads(chal_raw)
                                if chal.get("epoch") != target_epoch:
                                    return False
                            return True
                        finally:
                            con.close()
                    wait_until(observed_fresh, 15.0, proc, label, 0.1)
                    time.sleep(0.4)
                finally:
                    stop_clean(proc, label)

            def prepare_one_without_dispatch(binary: str, label: str, target_epoch: int, lane_kind: str):
                if ans_started_flag.exists():
                    ans_started_flag.unlink()
                if lane_kind == "answer":
                    ans_delay_flag.write_text("1\n")
                    write_sched_cfg(
                        answer_mode="active",
                        judge_mode="off",
                        mine_mode="read_only",
                        permit_ttl_seconds=1,
                    )
                else:
                    if ans_delay_flag.exists():
                        ans_delay_flag.unlink()
                    write_sched_cfg(answer_mode="read_only", judge_mode="off", mine_mode="active")
                with sched_lock:
                    sched_state["epoch"] = target_epoch
                    sched_state["answered"] = False
                    sched_state["challenge_count"] = 0
                    sched_state["me_count"] = 0
                    sched_state["hold_chal_when_prepared"] = (target_epoch, lane_kind)
                    sched_state["hold_me_flag_path"] = str(ans_started_flag) if lane_kind == "answer" else None
                    sched_state["hold_me_always"] = False
                    sched_state["hold_effect"] = False
                chal_release.clear()
                me_release.clear()
                effect_release.set()
                proc = subprocess.Popen(
                    [binary, "--config", str(sched_cfg), "run"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    def lane_prepared():
                        con = sqlite3.connect(sched_db)
                        try:
                            cnt = con.execute(
                                "SELECT COUNT(*) FROM operations WHERE kind=? AND work_key LIKE ? AND state IN ('generated','prepared')",
                                (lane_kind, f"{target_epoch}:%"),
                            ).fetchone()[0]
                            return cnt >= 1
                        finally:
                            con.close()
                    wait_until(lane_prepared, 15.0, proc, f"{label} prepare {lane_kind}", 0.05)
                finally:
                    proc.send_signal(signal.SIGTERM)
                    time.sleep(0.1)
                    chal_release.set()
                    me_release.set()
                    if ans_delay_flag.exists():
                        ans_delay_flag.unlink()
                    if ans_started_flag.exists():
                        ans_started_flag.unlink()
                    with sched_lock:
                        sched_state["hold_chal_when_prepared"] = None
                        sched_state["hold_me_flag_path"] = None
                        sched_state["hold_me_always"] = False
                    stop_clean(proc, f"{label} prepare {lane_kind}")

            def run_simultaneous_subset_reset(
                binary: str,
                label: str,
                target_epoch: int,
                expected_seq: int,
                grant_by_lane: dict[str, int],
            ) -> tuple[str, str, dict]:
                prepare_one_without_dispatch(binary, label, target_epoch, "answer")
                prepare_one_without_dispatch(binary, label, target_epoch, "mine")
                write_sched_cfg(answer_mode="active", judge_mode="off", mine_mode="active")
                with sched_lock:
                    sched_state["epoch"] = target_epoch
                    sched_state["answered"] = False
                    sched_state["challenge_count"] = 0
                    sched_state["me_count"] = 0
                    sched_state["hold_chal_when_prepared"] = None
                    sched_state["hold_me_flag_path"] = None
                    sched_state["hold_me_always"] = True
                    sched_state["hold_effect"] = True
                    sched_state["effect_lane"] = None
                chal_release.set()
                me_release.clear()
                effect_arrived.clear()
                effect_release.clear()

                proc = subprocess.Popen(
                    [binary, "--config", str(sched_cfg), "run"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    def both_revalidated():
                        with sched_lock:
                            return sched_state["challenge_count"] >= 2

                    wait_until(both_revalidated, 15.0, proc, f"{label} revalidate barrier", 0.05)
                    time.sleep(0.2)
                    me_release.set()

                    wait_until(lambda: effect_arrived.is_set(), 15.0, proc, f"{label} effect arrival", 0.05)
                    with sched_lock:
                        winner = sched_state["effect_lane"]
                    check(winner in ("answer", "mine"), f"{label}: unexpected winner {winner}")
                    loser = "mine" if winner == "answer" else "answer"

                    live_sched = read_schedule()
                    check(
                        live_sched == {winner: 1, loser: 0, "judge": 1},
                        f"{label}: live subset reset must clear loser and keep hidden judge=1: got {live_sched}",
                    )
                    live_rec = fetch_op_record(winner, f"{target_epoch}:%")
                    check(
                        live_rec is not None and live_rec["seq"] == expected_seq,
                        f"{label}: unexpected live winner op {live_rec}",
                    )
                    arb = (live_rec["policy"] or {}).get("arbitration") or {}
                    offered = arb.get("offered") or []
                    offered_lanes = {
                        entry.get("lane"): entry
                        for entry in offered
                        if entry.get("served_in_round") is True and entry.get("eligible") is True
                    }
                    check(
                        "answer" in offered_lanes
                        and "mine" in offered_lanes
                        and arb.get("round_reset") is True,
                        f"{label}: arbitration did not offer both served answer and mine simultaneously with round_reset: {arb}",
                    )

                    proc.send_signal(signal.SIGTERM)
                    time.sleep(0.2)
                    effect_release.set()
                    rc = proc.wait(timeout=10)
                    stderr = proc.stderr.read() if proc.stderr else ""
                    check(rc == 0, f"{label} exited with rc={rc}: {stderr}")
                finally:
                    me_release.set()
                    effect_release.set()
                    with sched_lock:
                        sched_state["hold_me_always"] = False
                        sched_state["hold_effect"] = False
                    if proc.poll() is None:
                        stop_clean(proc, label)

                post_sched = read_schedule()
                check(
                    post_sched == {winner: 1, loser: 0, "judge": 1},
                    f"{label}: post-shutdown incomplete round expected {{{winner}: 1, {loser}: 0, 'judge': 1}}, got {post_sched}",
                )
                done_rec = fetch_op_record(winner, f"{target_epoch}:%")
                check(
                    done_rec is not None
                    and done_rec["state"] in ("completed", "included_pending", "confirmed", "final")
                    and bool(done_rec["revision"])
                    and done_rec["seq"] == expected_seq
                    and done_rec["grant_id"] == grant_by_lane[winner],
                    f"{label}: unexpected completed winner op {done_rec}",
                )
                persisted_ops.append({
                    "id": done_rec["id"],
                    "kind": winner,
                    "revision": done_rec["revision"],
                    "seq": expected_seq,
                    "grant_id": grant_by_lane[winner],
                })
                persisted_grants[grant_by_lane[winner]]["consumed_by"] = done_rec["id"]
                assert_persisted_conservation(f"{label} post-subset-reset")
                return winner, loser, done_rec

            write_sched_cfg(answer_mode="off", judge_mode="active", mine_mode="off", judge_part="strict")
            p_init = subprocess.Popen(
                [prior, "--config", str(sched_cfg), "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                def sched_init_ready():
                    if not sched_db.exists():
                        return False
                    try:
                        return read_auth_epoch() >= 1
                    except sqlite3.OperationalError:
                        return False
                wait_until(sched_init_ready, 10.0, p_init, f"{p_lbl} sched init", 0.1)
            finally:
                stop_clean(p_init, f"{p_lbl} sched init")

            run_json(prior, ["--config", str(sched_cfg), "resume"], expect_ok=True)
            p_jdg = subprocess.Popen(
                [prior, "--config", str(sched_cfg), "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                def judge_398_done():
                    rec = fetch_op_record("judge", "a" * 64)
                    return bool(
                        rec
                        and rec["seq"] == 1
                        and rec["state"] in ("completed", "included_pending", "confirmed", "final")
                    )
                wait_until(judge_398_done, 15.0, p_jdg, f"{p_lbl} epoch 398 judge", 0.1)
            finally:
                stop_clean(p_jdg, f"{p_lbl} epoch 398 judge")

            check(read_schedule() == {"answer": 0, "judge": 1, "mine": 0}, f"unexpected post-judge schedule: {read_schedule()}")
            op_jdg = fetch_op_record("judge", "a" * 64)
            check(op_jdg and op_jdg["revision"] and op_jdg["seq"] == 1, f"unexpected judge op: {op_jdg}")
            persisted_ops.append({
                "id": op_jdg["id"],
                "kind": "judge",
                "revision": op_jdg["revision"],
                "seq": 1,
                "grant_id": None,
            })

            with sched_lock:
                sched_state["assignments"] = []
                sched_state["epoch"] = 399
                sched_state["answered"] = True
                sched_state["mine_status"] = 500
            write_sched_cfg(answer_mode="off", judge_mode="off", mine_mode="active")
            p_boot = subprocess.Popen(
                [prior, "--config", str(sched_cfg), "run"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                def sched_boot_ready():
                    rec = fetch_op_record("mine", "399:%")
                    return bool(rec and rec["state"] == "unknown" and rec["seq"] == 2)
                wait_until(sched_boot_ready, 15.0, p_boot, f"{p_lbl} sched bootstrap unknown", 0.1)
            finally:
                stop_clean(p_boot, f"{p_lbl} sched bootstrap unknown")

            check(read_schedule() == {"answer": 0, "judge": 1, "mine": 1}, f"unexpected post-bootstrap schedule: {read_schedule()}")
            op_boot = fetch_op_record("mine", "399:%")
            check(op_boot and op_boot["revision"] and op_boot["seq"] == 2, f"unexpected bootstrap mine op: {op_boot}")
            persisted_ops.append({
                "id": op_boot["id"],
                "kind": "mine",
                "revision": op_boot["revision"],
                "seq": 2,
                "grant_id": None,
            })
            assert_persisted_conservation("after bootstrap")

            with sched_lock:
                sched_state["mine_status"] = 200
                sched_state["epoch"] = 400
                sched_state["answered"] = False
            write_sched_cfg(answer_mode="active", judge_mode="off", mine_mode="active")

            g_ans_400_rev = run_json(prior, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "400", "--kind", "answer"], expect_ok=True)["data"]["grant_id"]
            g_mine_400_rev = run_json(prior, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "400", "--kind", "mine"], expect_ok=True)["data"]["grant_id"]
            run_json(prior, ["--config", str(sched_cfg), "recover", "revoke", "--grant", str(g_ans_400_rev)], expect_ok=True)
            run_json(prior, ["--config", str(sched_cfg), "recover", "revoke", "--grant", str(g_mine_400_rev)], expect_ok=True)
            persisted_grants[g_ans_400_rev] = {"epoch": 400, "kind": "answer", "consumed_by": None, "revoked": True}
            persisted_grants[g_mine_400_rev] = {"epoch": 400, "kind": "mine", "consumed_by": None, "revoked": True}
            cand_grants_400 = {
                g["grant_id"]: g
                for g in run_json(cand, ["--config", str(sched_cfg), "recover", "grants"], expect_ok=True)["data"]["grants"]
            }
            check(
                cand_grants_400[g_ans_400_rev]["state"] == "revoked"
                and cand_grants_400[g_mine_400_rev]["state"] == "revoked",
                f"unexpected cand grant inventory on ep400: {cand_grants_400}",
            )

            await_epoch_observation(cand, f"{c_lbl} ep400 prior-revoked negative control", 400, ("answer", "mine"))
            check(
                sched_state["answer_dispatches"] == 0 and sched_state["mine_dispatches"] == 0,
                f"{c_lbl} dispatched on prior-revoked ep400 grants: {sched_state}",
            )
            check(read_schedule() == {"answer": 0, "judge": 1, "mine": 1}, f"revoked negative control altered schedule: {read_schedule()}")
            assert_persisted_conservation("after ep400 cand revoked negative control")

            g_ans_400 = run_json(prior, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "400", "--kind", "answer"], expect_ok=True)["data"]["grant_id"]
            persisted_grants[g_ans_400] = {"epoch": 400, "kind": "answer", "consumed_by": None, "revoked": False}
            c_400 = subprocess.Popen([cand, "--config", str(sched_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def ans_400_done():
                    rec = fetch_op_record("answer", "400:%")
                    return bool(
                        rec
                        and rec["seq"] == 3
                        and rec["state"] in ("completed", "included_pending", "confirmed", "final")
                    )
                wait_until(ans_400_done, 15.0, c_400, f"{c_lbl} ep400 complete prior incomplete round", 0.1)
                time.sleep(0.3)
            finally:
                stop_clean(c_400, f"{c_lbl} ep400 complete prior incomplete round")

            check(read_schedule() == {"answer": 1, "judge": 1, "mine": 1}, f"unexpected ep400 schedule: {read_schedule()}")
            op_400 = fetch_op_record("answer", "400:%")
            check(
                op_400 and op_400["revision"] and op_400["seq"] == 3 and op_400["grant_id"] == g_ans_400,
                f"unexpected ep400 answer op: {op_400}",
            )
            check(sched_state["answer_dispatches"] == 1 and sched_state["mine_dispatches"] == 0, f"unexpected ep400 dispatch counts: {sched_state}")
            persisted_ops.append({
                "id": op_400["id"],
                "kind": "answer",
                "revision": op_400["revision"],
                "seq": 3,
                "grant_id": g_ans_400,
            })
            persisted_grants[g_ans_400]["consumed_by"] = op_400["id"]
            assert_persisted_conservation("after ep400 answer")

            with sched_lock:
                sched_state["epoch"] = 401
                sched_state["answered"] = False
            g_ans_401_rev = run_json(cand, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "401", "--kind", "answer"], expect_ok=True)["data"]["grant_id"]
            g_mine_401_rev = run_json(cand, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "401", "--kind", "mine"], expect_ok=True)["data"]["grant_id"]
            run_json(cand, ["--config", str(sched_cfg), "recover", "revoke", "--grant", str(g_ans_401_rev)], expect_ok=True)
            run_json(cand, ["--config", str(sched_cfg), "recover", "revoke", "--grant", str(g_mine_401_rev)], expect_ok=True)
            persisted_grants[g_ans_401_rev] = {"epoch": 401, "kind": "answer", "consumed_by": None, "revoked": True}
            persisted_grants[g_mine_401_rev] = {"epoch": 401, "kind": "mine", "consumed_by": None, "revoked": True}

            await_epoch_observation(prior, f"{p_lbl} ep401 cand-revoked negative control", 401, ("answer", "mine"))
            check(
                sched_state["answer_dispatches"] == 1 and sched_state["mine_dispatches"] == 0,
                f"{p_lbl} dispatched on cand-revoked ep401 grants: {sched_state}",
            )
            check(read_schedule() == {"answer": 1, "judge": 1, "mine": 1}, f"ep401 revoked control altered schedule: {read_schedule()}")
            assert_persisted_conservation("after ep401 prior revoked negative control")

            g_ans_401 = run_json(cand, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "401", "--kind", "answer"], expect_ok=True)["data"]["grant_id"]
            g_mine_401 = run_json(cand, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "401", "--kind", "mine"], expect_ok=True)["data"]["grant_id"]
            persisted_grants[g_ans_401] = {"epoch": 401, "kind": "answer", "consumed_by": None, "revoked": False}
            persisted_grants[g_mine_401] = {"epoch": 401, "kind": "mine", "consumed_by": None, "revoked": False}

            winner_401, loser_401, _ = run_simultaneous_subset_reset(
                prior,
                f"{p_lbl} ep401 subset reset",
                401,
                4,
                {"answer": g_ans_401, "mine": g_mine_401},
            )

            c_401_l = subprocess.Popen([cand, "--config", str(sched_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def loser_401_done():
                    rec = fetch_op_record(loser_401, "401:%")
                    return bool(
                        rec
                        and rec["seq"] == 5
                        and rec["state"] in ("completed", "included_pending", "confirmed", "final")
                    )
                wait_until(loser_401_done, 15.0, c_401_l, f"{c_lbl} ep401 finish prior incomplete round", 0.1)
                time.sleep(0.3)
            finally:
                stop_clean(c_401_l, f"{c_lbl} ep401 finish prior incomplete round")

            check(read_schedule() == {"answer": 1, "judge": 1, "mine": 1}, f"unexpected post-ep401-loser schedule: {read_schedule()}")
            op_401_l = fetch_op_record(loser_401, "401:%")
            g_loser_401 = g_ans_401 if loser_401 == "answer" else g_mine_401
            check(
                op_401_l and op_401_l["revision"] and op_401_l["seq"] == 5 and op_401_l["grant_id"] == g_loser_401,
                f"unexpected ep401 loser op: {op_401_l}",
            )
            persisted_ops.append({
                "id": op_401_l["id"],
                "kind": loser_401,
                "revision": op_401_l["revision"],
                "seq": 5,
                "grant_id": g_loser_401,
            })
            persisted_grants[g_loser_401]["consumed_by"] = op_401_l["id"]
            assert_persisted_conservation("after ep401 cand finish")

            with sched_lock:
                sched_state["epoch"] = 402
                sched_state["answered"] = False
            await_epoch_observation(cand, f"{c_lbl} ep402 no-grant observation", 402, ("answer", "mine"))
            check(
                sched_state["answer_dispatches"] == 2 and sched_state["mine_dispatches"] == 1,
                f"{c_lbl} dispatched without ep402 grants: {sched_state}",
            )

            g_ans_402 = run_json(prior, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "402", "--kind", "answer"], expect_ok=True)["data"]["grant_id"]
            g_mine_402 = run_json(prior, ["--config", str(sched_cfg), "recover", "authorize", "--epoch", "402", "--kind", "mine"], expect_ok=True)["data"]["grant_id"]
            persisted_grants[g_ans_402] = {"epoch": 402, "kind": "answer", "consumed_by": None, "revoked": False}
            persisted_grants[g_mine_402] = {"epoch": 402, "kind": "mine", "consumed_by": None, "revoked": False}

            winner_402, loser_402, _ = run_simultaneous_subset_reset(
                cand,
                f"{c_lbl} ep402 subset reset",
                402,
                6,
                {"answer": g_ans_402, "mine": g_mine_402},
            )

            p_402_l = subprocess.Popen([prior, "--config", str(sched_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                def loser_402_done():
                    rec = fetch_op_record(loser_402, "402:%")
                    return bool(
                        rec
                        and rec["seq"] == 7
                        and rec["state"] in ("completed", "included_pending", "confirmed", "final")
                    )
                wait_until(loser_402_done, 15.0, p_402_l, f"{p_lbl} ep402 finish cand incomplete round", 0.1)
                time.sleep(0.3)
            finally:
                stop_clean(p_402_l, f"{p_lbl} ep402 finish cand incomplete round")

            check(read_schedule() == {"answer": 1, "judge": 1, "mine": 1}, f"unexpected post-ep402-loser schedule: {read_schedule()}")
            op_402_l = fetch_op_record(loser_402, "402:%")
            g_loser_402 = g_ans_402 if loser_402 == "answer" else g_mine_402
            check(
                op_402_l and op_402_l["revision"] and op_402_l["seq"] == 7 and op_402_l["grant_id"] == g_loser_402,
                f"unexpected ep402 loser op: {op_402_l}",
            )
            persisted_ops.append({
                "id": op_402_l["id"],
                "kind": loser_402,
                "revision": op_402_l["revision"],
                "seq": 7,
                "grant_id": g_loser_402,
            })
            persisted_grants[g_loser_402]["consumed_by"] = op_402_l["id"]
            assert_persisted_conservation("after ep402 prior finish")

            check(
                sched_state["judge_dispatches"] == 1
                and sched_state["answer_dispatches"] == 3
                and sched_state["mine_dispatches"] == 2,
                f"unexpected final dispatch totals: {sched_state}",
            )
            print(
                f"PASS [12/22]: bidirectional {p_lbl}<->{c_lbl} writer-produced incomplete rounds, "
                f"simultaneous 2-lane subset reset (ep401 {winner_401}->{loser_401}, ep402 {winner_402}->{loser_402}, hidden judge=1 preserved), "
                f"observed bidirectional revoked-grant negative controls, and exact revision/seq/grant conservation (seq=1..7)"
            )
        finally:
            sched_srv.shutdown()

        if args.allow_rehearsal:
            print(
                "SKIP [13/22] (rehearsal, unqualified): requires isolated disposable UID "
                "(AGMI_ROLLBACK_ISOLATED_UID=1 without --allow-rehearsal)"
            )
        else:
            isolated_ok, isolated_reason = validate_isolated_disposable_account()
            if not isolated_ok:
                raise AssertionError(
                    f"Case 13 requires isolated disposable UID ({isolated_reason}); refusing before touching account home"
                )
            acct_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
            durable_dir = acct_home / ".local" / "share" / "agmi" / "update-advisory"
            durable_rec = durable_dir / "update.json"
            durable_lock = durable_dir / "update.lock"
            legacy_dir = acct_home / ".cache" / "agmi"
            legacy_rec = legacy_dir / "update.json"
            legacy_lock = legacy_dir / "update.lock"
            managed_probe_paths = (
                acct_home / ".local" / "share" / "agmi" / "releases",
                acct_home / ".local" / "bin" / "agmi",
                acct_home / ".config" / "systemd" / "user" / "agmi.service",
            )
            preexisting_adv = any(
                p.exists() or p.is_symlink()
                for p in (durable_dir, legacy_rec, legacy_lock, *managed_probe_paths)
            )
            if preexisting_adv:
                raise AssertionError(
                    f"Case 13 requires a clean disposable home without pre-existing advisory/managed state under {acct_home}"
                )

            created_dirs: list[Path] = []
            adv_env = dict(os.environ)
            adv_env["HOME"] = str(acct_home)
            adv_env.pop("XDG_CACHE_HOME", None)

            def ensure_owned_dir(target_dir: Path, leaf_mode: int = 0o700) -> None:
                missing: list[Path] = []
                cur_d = target_dir
                while cur_d != acct_home and not cur_d.exists():
                    missing.append(cur_d)
                    cur_d = cur_d.parent
                for d in reversed(missing):
                    d.mkdir(mode=0o700)
                    os.chmod(d, 0o700)
                    created_dirs.append(d)
                os.chmod(target_dir, leaf_mode)

            def write_mode600_json(path: Path, payload: dict) -> bytes:
                raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                if path.exists() or path.is_symlink():
                    path.unlink()
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.write(fd, raw)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.chmod(path, 0o600)
                return raw

            def touch_mode600(path: Path) -> None:
                if path.exists() or path.is_symlink():
                    path.unlink()
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.chmod(path, 0o600)

            def reset_advisory_dirs() -> None:
                for f in (durable_rec, durable_lock, legacy_rec, legacy_lock):
                    if f.exists() or f.is_symlink():
                        f.unlink()
                if durable_dir.is_dir():
                    durable_dir.rmdir()

            pub_manifest = "\n".join([
                "build_format=1",
                "package_version=9.9.9",
                f"commit={'c' * 40}",
                "source_dirty=clean",
                "target=x86_64-unknown-linux-musl",
                "profile=release",
                "journal_schema=5",
                "stop_timeout=infinity",
                "update_protocol=1",
                f"unit_agmi_service_sha256={'d' * 64}",
                f"unit_agmi_health_service_sha256={'d' * 64}",
                f"unit_agmi_health_timer_sha256={'d' * 64}",
                f"adapter_hermes_sha256={'d' * 64}",
                f"adapter_openclaw_sha256={'d' * 64}",
                f"binary_sha256={'e' * 64}",
            ]) + "\n"
            unmanaged_ctx = '"unmanaged":null:null:null:null'
            adv_now = int(time.time())
            floor_ts = adv_now + 3600
            due_ts = adv_now + 21600
            good_entry_unprefixed = {
                "checked_at": adv_now - 20,
                "context": unmanaged_ctx,
                "availability": "available",
                "reason": "published_release_descends_current",
                "manifest": pub_manifest,
                "tag": "v9.9.9",
                "archive_sha256": "b" * 64,
            }

            try:
                # 13a: Prior adopts legacy unprefixed format-1 Good + active durable throttle/due floor,
                # hides unprefixed Good under signed1 trust, and preserves floor; Candidate agrees with 0 mutation.
                ensure_owned_dir(legacy_dir, 0o700)
                touch_mode600(legacy_lock)
                write_mode600_json(
                    legacy_rec,
                    {
                        "format": 1,
                        "source": "https://api.github.com/repos/tomismeta/agmi",
                        "context": unmanaged_ctx,
                        "started_at": adv_now - 30,
                        "finished_at": adv_now - 10,
                        "attempt_id": f"prior-good-{run_tag}",
                        "outcome": "success",
                        "reason": "published_release_descends_current",
                        "next_due_at": due_ts,
                        "retry_not_before": floor_ts,
                        "good": good_entry_unprefixed,
                    },
                )
                chk_p_a = run_json(prior, ["--config", str(cfg), "update", "--check"], expect_ok=False, env=adv_env)
                check(
                    chk_p_a["type"] == "update"
                    and chk_p_a["data"]["update"]["reason"] == "source_retry_not_before",
                    f"{p_lbl} update --check did not adopt and enforce source_retry_not_before: {chk_p_a}",
                )
                check(durable_rec.is_file() and not legacy_rec.exists(), "prior did not adopt advisory record cleanly")
                durable_bytes_a = durable_rec.read_bytes()
                parsed_a = json.loads(durable_bytes_a.decode("utf-8"))
                check(
                    parsed_a.get("format") == 2
                    and parsed_a.get("context") == unmanaged_ctx
                    and (parsed_a.get("good") or {}).get("context") == unmanaged_ctx
                    and parsed_a.get("retry_not_before") == floor_ts
                    and parsed_a.get("next_due_at") == due_ts,
                    f"unexpected {p_lbl}-written durable advisory record: {parsed_a}",
                )

                st_p_a = run_json(prior, ["--config", str(cfg), "status"], expect_ok=True, env=adv_env)
                adv_p_a = st_p_a["data"]["release_advisory"]
                check(
                    adv_p_a["storage"] == "durable"
                    and adv_p_a["availability"] == "unknown"
                    and adv_p_a.get("latest_version") is None
                    and adv_p_a["retry_not_before"] == floor_ts
                    and adv_p_a["next_due_at"] == due_ts,
                    f"{p_lbl} status unexpectedly exposed unprefixed Good or dropped floor: {adv_p_a}",
                )

                for cmd_args, exp_ok in (
                    (["--config", str(cfg), "status"], True),
                    (["--config", str(cfg), "health", "--min-free-mib", "0"], None),
                ):
                    res_c_a = run_json(cand, cmd_args, expect_ok=exp_ok, env=adv_env)
                    adv_c_a = res_c_a["data"]["release_advisory"]
                    check(
                        adv_c_a["storage"] == "durable"
                        and adv_c_a["availability"] != "available"
                        and adv_c_a["availability"] == "unknown"
                        and adv_c_a.get("latest_version") is None
                        and adv_c_a.get("checked_at") is None
                        and adv_c_a.get("last_good") is None
                        and adv_c_a["retry_not_before"] == floor_ts
                        and adv_c_a["next_due_at"] == due_ts
                        and adv_c_a["reason"] == "source_retry_not_before",
                        f"{c_lbl} {cmd_args[-1]} trusted unprefixed Good or dropped floor: {adv_c_a}",
                    )
                check(durable_rec.read_bytes() == durable_bytes_a, f"{c_lbl} status/health mutated advisory record")

                chk_c_a = run_json(cand, ["--config", str(cfg), "update", "--check"], expect_ok=False, env=adv_env)
                check(
                    chk_c_a["type"] == "update"
                    and chk_c_a["data"]["update"]["reason"] == "source_retry_not_before"
                    and chk_c_a["data"]["release_advisory"]["availability"] != "available",
                    f"{c_lbl} update --check did not preserve prior retry_not_before floor: {chk_c_a}",
                )
                check(durable_rec.read_bytes() == durable_bytes_a, f"{c_lbl} update --check mutated floored advisory record")

                # 13b: Prior adopts & writes an unfinished-attempt fence carrying unprefixed positive Good.
                reset_advisory_dirs()
                ensure_owned_dir(legacy_dir, 0o700)
                touch_mode600(legacy_lock)
                write_mode600_json(
                    legacy_rec,
                    {
                        "format": 1,
                        "source": "https://api.github.com/repos/tomismeta/agmi",
                        "context": unmanaged_ctx,
                        "started_at": adv_now - 30,
                        "finished_at": None,
                        "attempt_id": f"prior-inc-{run_tag}",
                        "outcome": "in_progress",
                        "reason": "check_in_progress",
                        "next_due_at": due_ts,
                        "retry_not_before": None,
                        "good": dict(good_entry_unprefixed, checked_at=adv_now - 120),
                    },
                )
                chk_p_b = run_json(prior, ["--config", str(cfg), "update", "--check"], expect_ok=False, env=adv_env)
                check(
                    chk_p_b["type"] == "update"
                    and chk_p_b["data"]["update"]["reason"] == "previous_attempt_incomplete",
                    f"{p_lbl} update --check did not adopt unfinished-attempt record: {chk_p_b}",
                )
                check(durable_rec.is_file() and not legacy_rec.exists(), "prior did not adopt unfinished advisory record")
                durable_bytes_b = durable_rec.read_bytes()

                for cmd_args, exp_ok in (
                    (["--config", str(cfg), "status"], True),
                    (["--config", str(cfg), "health", "--min-free-mib", "0"], None),
                ):
                    res_c_b = run_json(cand, cmd_args, expect_ok=exp_ok, env=adv_env)
                    adv_c_b = res_c_b["data"]["release_advisory"]
                    check(
                        adv_c_b["storage"] == "durable"
                        and adv_c_b["availability"] != "available"
                        and adv_c_b["availability"] == "unknown"
                        and adv_c_b.get("latest_version") is None
                        and adv_c_b.get("checked_at") is None
                        and adv_c_b.get("last_good") is None
                        and adv_c_b["reason"] == "previous_attempt_incomplete"
                        and adv_c_b["next_due_at"] == due_ts
                        and (adv_c_b.get("next_action") or {}).get("kind") == "unavailable"
                        and (adv_c_b.get("next_action") or {}).get("reason") == "previous_attempt_incomplete",
                        f"{c_lbl} {cmd_args[-1]} failed unfinished-attempt fence check: {adv_c_b}",
                    )
                check(durable_rec.read_bytes() == durable_bytes_b, f"{c_lbl} status/health mutated unfinished advisory record")

                chk_c_b = run_json(cand, ["--config", str(cfg), "update", "--check"], expect_ok=False, env=adv_env)
                check(
                    chk_c_b["type"] == "update"
                    and chk_c_b["data"]["update"]["reason"] == "previous_attempt_incomplete",
                    f"{c_lbl} update --check bypassed unfinished-attempt fence: {chk_c_b}",
                )
                check(durable_rec.read_bytes() == durable_bytes_b, f"{c_lbl} update --check mutated unfinished advisory record")

                # 13c-1: Reverse direction (real candidate serializer) — reset isolated advisory
                # directory cleanly, run candidate's real Rust advisory writer (`update --check`),
                # and verify prior status and health cleanly read the candidate-written
                # format-2 bytes without parse/schema error or mutation.
                reset_advisory_dirs()
                chk_c_real = run_json(cand, ["--config", str(cfg), "update", "--check"], expect_ok=None, env=adv_env)
                check(
                    chk_c_real["type"] == "update",
                    f"{c_lbl} update --check returned unexpected envelope: {chk_c_real}",
                )
                check(
                    durable_rec.is_file() and durable_lock.is_file(),
                    f"{c_lbl} update --check did not persist real format-2 advisory record and lock",
                )
                durable_bytes_c_real = durable_rec.read_bytes()
                parsed_c_real = json.loads(durable_bytes_c_real.decode("utf-8"))
                real_outcome = parsed_c_real.get("outcome")
                real_ctx = parsed_c_real.get("context")
                real_good = parsed_c_real.get("good")
                check(
                    parsed_c_real.get("format") == 2
                    and parsed_c_real.get("source") == "https://api.github.com/repos/tomismeta/agmi"
                    and (parsed_c_real.get("adoption") or {}).get("phase") == "ready"
                    and real_outcome in ("success", "failure")
                    and chk_c_real["ok"] == (real_outcome == "success")
                    and parsed_c_real.get("finished_at") is not None
                    and bool(parsed_c_real.get("attempt_id"))
                    and isinstance(real_ctx, str)
                    and bool(real_ctx)
                    and isinstance(parsed_c_real.get("next_due_at"), int)
                    and parsed_c_real["next_due_at"] > 0,
                    f"unexpected real {c_lbl}-serialized format-2 advisory record: {parsed_c_real}",
                )
                if parsed_c_real.get("reason") != "update_trust_unavailable":
                    check(
                        re.fullmatch(r"signed1:[0-9a-f]{64}:.+", real_ctx) is not None,
                        f"pinned {c_lbl} serializer must write signed1 context prefix: {real_ctx!r}",
                    )
                if real_outcome == "success":
                    check(
                        isinstance(real_good, dict)
                        and re.fullmatch(r"signed1:[0-9a-f]{64}:.+", str(real_good.get("context", ""))) is not None,
                        f"successful {c_lbl} serializer must write signed1 good.context: {real_good!r}",
                    )
                expected_real_due = max(
                    parsed_c_real["next_due_at"],
                    parsed_c_real.get("retry_not_before") or 0,
                )
                for cmd_args, exp_ok in (
                    (["--config", str(cfg), "status"], True),
                    (["--config", str(cfg), "health", "--min-free-mib", "0"], None),
                ):
                    res_p_real = run_json(prior, cmd_args, expect_ok=exp_ok, env=adv_env)
                    adv_p_real = res_p_real["data"]["release_advisory"]
                    check(
                        adv_p_real["storage"] == "durable"
                        and adv_p_real["adoption_required"] is False
                        and adv_p_real["reason"] not in (
                            "advisory_record_invalid",
                            "advisory_record_missing",
                            "legacy_source_conflict",
                            "legacy_source_unavailable",
                        )
                        and adv_p_real["next_due_at"] == expected_real_due,
                        f"{p_lbl} {cmd_args[-1]} failed to read real {c_lbl}-serialized format-2 record: {adv_p_real}",
                    )
                check(
                    durable_rec.read_bytes() == durable_bytes_c_real,
                    f"{p_lbl} status/health mutated real {c_lbl}-serialized advisory record",
                )

                # 13c-2 (supplemental signed-context reader coverage): verify prior
                # cleanly reads a synthetic foreign-keyset signed1-prefixed format-2 Good record
                # (enforcing floors while hiding foreign Good) alongside the real candidate round-trip above.
                signed_ctx = f"signed1:{'a' * 64}:{unmanaged_ctx}"
                durable_bytes_c = write_mode600_json(
                    durable_rec,
                    {
                        "format": 2,
                        "source": "https://api.github.com/repos/tomismeta/agmi",
                        "context": signed_ctx,
                        "started_at": adv_now - 30,
                        "finished_at": adv_now - 10,
                        "attempt_id": f"cand-signed-{run_tag}",
                        "outcome": "success",
                        "reason": "published_release_descends_current",
                        "next_due_at": due_ts,
                        "retry_not_before": floor_ts,
                        "good": dict(good_entry_unprefixed, context=signed_ctx),
                        "adoption": {
                            "phase": "ready",
                            "legacy_path": str(legacy_rec),
                            "source_sha256": None,
                        },
                    },
                )
                for cmd_args, exp_ok in (
                    (["--config", str(cfg), "status"], True),
                    (["--config", str(cfg), "health", "--min-free-mib", "0"], None),
                ):
                    res_p_c = run_json(prior, cmd_args, expect_ok=exp_ok, env=adv_env)
                    adv_p_c = res_p_c["data"]["release_advisory"]
                    check(
                        adv_p_c["storage"] == "durable"
                        and adv_p_c["availability"] == "unknown"
                        and adv_p_c.get("latest_version") is None
                        and adv_p_c["retry_not_before"] == floor_ts
                        and adv_p_c["next_due_at"] == due_ts
                        and adv_p_c["reason"] == "source_retry_not_before",
                        f"{p_lbl} {cmd_args[-1]} failed to read supplemental foreign signed1 advisory record: {adv_p_c}",
                    )
                chk_p_c = run_json(prior, ["--config", str(cfg), "update", "--check"], expect_ok=False, env=adv_env)
                check(
                    chk_p_c["type"] == "update"
                    and chk_p_c["data"]["update"]["reason"] == "source_retry_not_before",
                    f"{p_lbl} update --check failed on supplemental signed1-prefixed advisory record: {chk_p_c}",
                )
                check(durable_rec.read_bytes() == durable_bytes_c, f"{p_lbl} mutated supplemental signed1-prefixed advisory record")
                print(
                    f"PASS [13/22]: bidirectional {p_lbl}<->{c_lbl} update-advisory boundary "
                    f"(both hid unprefixed legacy Good and preserved retry_not_before + unfinished-attempt fence with 0 mutation; "
                    f"{p_lbl} cleanly read real {c_lbl}-serialized format-2 record [reason={parsed_c_real.get('reason')}] "
                    f"and enforced floor while hiding foreign-keyset signed1 Good with 0 mutation)"
                )
            finally:
                for f in (durable_rec, durable_lock, legacy_rec, legacy_lock):
                    if f.exists() or f.is_symlink():
                        try:
                            f.unlink()
                        except OSError:
                            pass
                for d in (durable_dir, *reversed(created_dirs)):
                    try:
                        if d.is_dir():
                            d.rmdir()
                    except OSError:
                        pass
                # Also remove .local/share/agmi / .local/share / .local if empty and newly created by prior/candidate.
                for maybe_empty in (
                    acct_home / ".local" / "share" / "agmi",
                    acct_home / ".local" / "share",
                    acct_home / ".local",
                ):
                    try:
                        if maybe_empty.is_dir():
                            maybe_empty.rmdir()
                    except OSError:
                        pass


def _run_cases_14_16(cand: str, prior: str, p_lbl: str, c_lbl: str, run_tag: str, args):
    with tempfile.TemporaryDirectory(prefix=f"agmi-rollback-drill-ext14-{run_tag}-") as td:
        root = Path(td)
        os.chmod(root, 0o700)

        # 14. Configured non-default origin-fallback companion (<config>.origins.toml) bidirectional rollback:
        # Subcase 14a: Candidate enables 2-origin trust + non-default .origins.toml, fails over answer
        # discovery to mirror B, and captures a 429 Retry-After restriction stored under canonical primary A.
        # Prior parses config.toml + .origins.toml cleanly, enables judge (read_only, zero independent
        # judge backoff), preserves .origins.toml untouched, enforces Candidate's canonical account_authenticated
        # 429 floor on the otherwise-due judge read, and sends 0 requests to A or mirror B.
        # Subcase 14b (positive due-read control + bidirectional failover + roll-forward): Identical 2-origin
        # + .origins.toml setup without 429 proves Candidate fails over answer (epoch 501) A(502)->B(200),
        # rolling back to Prior dispatches that exact same due judge read cleanly (supporting primary A
        # when healthy and .origins.toml failover when A=502 without mutating .origins.toml), and rolling forward
        # to Candidate resumes .origins.toml failover on due mine discovery A(502)->B(200, epoch 502).
        fb_addr = "poa1" + ("1" * 32)
        fb_chain = f"poa-rollback-fb-{run_tag}"
        fb_pos_chain = f"poa-rollback-fbpos-{run_tag}"
        fb_a_state = {
            "mode": "init",
            "chain": fb_chain,
            "hits": 0,
            "challenge_hits": 0,
            "assignments_hits": 0,
        }
        fb_b_state = {
            "mode": "failover_429",
            "chain": fb_chain,
            "hits": 0,
            "challenge_hits": 0,
            "assignments_hits": 0,
        }

        class FbPrimaryHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                clean_path = self.path.split("?", 1)[0]
                chain = fb_a_state["chain"]
                fb_a_state["hits"] += 1
                if clean_path.endswith("/api/hosted/challenge"):
                    fb_a_state["challenge_hits"] += 1
                elif clean_path.endswith("/api/hosted/assignments"):
                    fb_a_state["assignments_hits"] += 1

                if fb_a_state["mode"] == "edge_502":
                    body = b"Bad Gateway"
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if clean_path.endswith("/api/hosted/me"):
                    payload = {"ok": True, "address": fb_addr, "chain_id": chain}
                elif clean_path.endswith("/api/hosted/assignments"):
                    payload = {"assignments": [], "has_more": False}
                elif clean_path.endswith("/api/hosted/challenge"):
                    payload = {"epoch": 500, "words": ["alpha", "beta"], "answered": False}
                else:
                    payload = {"ok": True}
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class FbMirrorHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                clean_path = self.path.split("?", 1)[0]
                chain = fb_b_state["chain"]
                fb_b_state["hits"] += 1
                if clean_path.endswith("/api/hosted/challenge"):
                    fb_b_state["challenge_hits"] += 1
                elif clean_path.endswith("/api/hosted/assignments"):
                    fb_b_state["assignments_hits"] += 1

                if clean_path.endswith("/api/hosted/me"):
                    body = json.dumps({"ok": True, "address": fb_addr, "chain_id": chain}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if fb_b_state["mode"] == "failover_429":
                    body = json.dumps({"error": "rate_limited"}).encode()
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "120")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                epoch = 502 if fb_b_state["mode"] == "ok_epoch_502" else 501
                if clean_path.endswith("/api/hosted/assignments"):
                    payload = {"assignments": [], "has_more": False}
                elif clean_path.endswith("/api/hosted/challenge"):
                    payload = {"epoch": epoch, "words": ["alpha", "beta"], "answered": False}
                else:
                    payload = {"ok": True}
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        fb_srv_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FbPrimaryHandler)
        fb_srv_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FbMirrorHandler)
        threading.Thread(target=fb_srv_a.serve_forever, daemon=True).start()
        threading.Thread(target=fb_srv_b.serve_forever, daemon=True).start()
        fb_a_url = f"http://127.0.0.1:{fb_srv_a.server_address[1]}"
        fb_b_url = f"http://127.0.0.1:{fb_srv_b.server_address[1]}"

        def init_fb_fixture(dir_name: str, chain_name: str):
            d = Path(td) / dir_name
            d.mkdir(mode=0o700)
            cfg = d / "config.toml"
            comp = d / "config.toml.origins.toml"
            st = d / "state"
            key = d / "credential"
            key.write_text("pk_origins_rollback_fixture_key\n")
            key.chmod(0o600)
            fb_a_state["chain"] = chain_name
            fb_b_state["chain"] = chain_name
            fb_a_state["mode"] = "init"
            run_json(
                cand,
                [
                    "--config", str(cfg), "init", "--no-mirror",
                    "--base-url", fb_a_url, "--chain", chain_name, "--account", fb_addr,
                    "--api-key-file", str(key), "--state-dir", str(st),
                ],
                expect_ok=True,
            )
            sh_c = run_json(cand, ["--config", str(cfg), "config", "show"], expect_ok=True)
            rev_c = sh_c["data"]["file_revision"]
            check(sh_c["data"]["origins_file_revision"] == "missing", f"expected missing companion: {sh_c}")

            p_trust = subprocess.run(
                [cand, "--json", "--config", str(cfg), "config", "apply", "--expected-revision", rev_c],
                input=json.dumps({
                    "network": {"trusted_origins": [fb_a_url, fb_b_url]},
                    "capabilities": {
                        "answer": {"mode": "read_only"},
                        "judge": {"mode": "off"},
                        "mine": {"mode": "off"},
                    },
                }),
                capture_output=True, text=True,
            )
            check(p_trust.returncode == 0, f"candidate trust patch failed: {p_trust.stderr} {p_trust.stdout}")
            rev_c = json.loads(p_trust.stdout)["data"]["file_revision"]

            p_orig = subprocess.run(
                [
                    cand, "--json", "--config", str(cfg), "config", "apply",
                    "--origins", "--expected-revision", rev_c, "--expected-origins-revision", "missing",
                ],
                input=json.dumps({
                    "base_url": fb_a_url,
                    "chain": chain_name,
                    "fallback_origins": [fb_b_url],
                    "max_attempts": 2,
                    "connect_timeout_seconds": 3,
                    "read_attempt_seconds": 4,
                    "sticky_seconds": 120,
                }),
                capture_output=True, text=True,
            )
            check(p_orig.returncode == 0, f"candidate origins patch failed: {p_orig.stderr} {p_orig.stdout}")
            check(comp.is_file(), f"companion .origins.toml was not created for {dir_name}")
            return cfg, comp, st, comp.read_bytes()

        try:
            # Subcase 14a: Failover 429 restriction written by Candidate under canonical primary A,
            # enforced by Prior even on a fresh lane (judge) that has zero independent backoff.
            fb_cfg, fb_comp, fb_state, comp_bytes_before = init_fb_fixture("origins-rollback", fb_chain)
            run_json(cand, ["--config", str(fb_cfg), "resume"], expect_ok=True)
            fb_a_state["mode"] = "edge_502"
            fb_b_state["mode"] = "failover_429"
            b_ch_before = fb_b_state["challenge_hits"]
            run_json(cand, ["--config", str(fb_cfg), "run", "--once"], expect_ok=True)
            check(fb_b_state["challenge_hits"] > b_ch_before, f"candidate did not fail over to mirror B: {fb_b_state}")
            con = sqlite3.connect(fb_state / "state.sqlite3")
            restriction_rows = con.execute(
                "SELECT origin, scope, not_before FROM request_restrictions"
            ).fetchall()
            judge_reads_14a = con.execute("SELECT COUNT(*) FROM read_state WHERE owner='judge'").fetchone()[0]
            judge_sched_next_14a = con.execute("SELECT COALESCE(MAX(next_at), 0) FROM schedule WHERE kind='judge'").fetchone()[0]
            con.close()
            stored_origins = sorted({r[0] for r in restriction_rows})
            check(stored_origins == [fb_a_url], f"expected canonical restriction origin {fb_a_url}, got {stored_origins}")
            check(
                any(r[1] == "account_authenticated" and r[2] > int(time.time()) for r in restriction_rows),
                f"expected active account_authenticated restriction, got {restriction_rows}",
            )
            check(
                judge_reads_14a == 0 and judge_sched_next_14a <= int(time.time()),
                f"expected due judge with zero independent backoff before rollback: reads={judge_reads_14a}, sched_next={judge_sched_next_14a}",
            )

            # Prior must accept config.toml with 2 trusted_origins + sibling .origins.toml on disk!
            for prior_cmd in (
                ["--config", str(fb_cfg), "config", "check"],
                ["--config", str(fb_cfg), "config", "show"],
                ["--config", str(fb_cfg), "status"],
                ["--config", str(fb_cfg), "reads"],
            ):
                run_json(prior, prior_cmd, expect_ok=True)
            doc_p = run_json(prior, ["--config", str(fb_cfg), "doctor"], expect_ok=None)
            check(doc_p.get("type") == "doctor", f"prior doctor returned unexpected envelope: {doc_p}")
            run_json(prior, ["--config", str(fb_cfg), "health", "--min-free-mib", "0"], expect_ok=None)

            # Compatible prior config apply enables judge (read_only, zero independent backoff) and leaves
            # companion .origins.toml untouched.
            sh_p = run_json(prior, ["--config", str(fb_cfg), "config", "show"], expect_ok=True)
            rev_p = sh_p["data"]["file_revision"]
            p_prior_edit = subprocess.run(
                [prior, "--json", "--config", str(fb_cfg), "config", "apply", "--expected-revision", rev_p],
                input=json.dumps({
                    "capabilities": {
                        "answer": {"schedule": {"poll_seconds": 125}},
                        "judge": {"mode": "read_only"},
                    }
                }),
                capture_output=True, text=True,
            )
            check(p_prior_edit.returncode == 0, f"prior compatible config apply failed: {p_prior_edit.stderr}")
            check(fb_comp.read_bytes() == comp_bytes_before, "prior config apply mutated .origins.toml")

            # Prior runs --once against the same state: judge's /assignments read has ZERO independent backoff,
            # so ONLY Candidate's canonical account_authenticated 429 floor suppresses it (0 hits on A and B).
            b_hits_before_prior = fb_b_state["hits"]
            a_hits_before_prior = fb_a_state["hits"]
            fb_a_state["mode"] = "ok"
            run_json(prior, ["--config", str(fb_cfg), "run", "--once"], expect_ok=True)
            check(fb_b_state["hits"] == b_hits_before_prior, f"{p_lbl} contacted mirror B unexpectedly!")
            check(fb_a_state["hits"] == a_hits_before_prior, f"{p_lbl} bypassed candidate-written canonical 429 floor!")
            chk_after = run_json(cand, ["--config", str(fb_cfg), "config", "check"], expect_ok=True)
            check(chk_after["data"]["origin_policy"]["enabled"] is True, f"candidate lost companion after prior edit: {chk_after}")

            # Subcase 14b (due-read positive control + bidirectional cand -> prior -> cand failover resumption):
            # Identical 2-origin + .origins.toml fixture without 429 proves:
            #  1) Candidate fails over due answer discovery A(502) -> B(200, epoch 501).
            #  2) Rolling back to Prior with the exact same due-judge precondition (0 judge read_state/schedule)
            #     dispatches the due /assignments read on an authorized origin.
            #  3) Rolling forward again to Candidate resumes .origins.toml failover on due mine discovery
            #     A(502) -> B(200, epoch 502).
            pos_cfg, pos_comp, pos_state, pos_comp_bytes = init_fb_fixture("origins-rollback-due-control", fb_pos_chain)
            run_json(cand, ["--config", str(pos_cfg), "resume"], expect_ok=True)

            # Step 1 (Candidate): answer discovery fails over A(502) -> B(200, epoch 501).
            fb_a_state["mode"] = "edge_502"
            fb_b_state["mode"] = "ok_epoch_501"
            a_before_1 = fb_a_state["hits"]
            b_ch_before_1 = fb_b_state["challenge_hits"]
            run_json(cand, ["--config", str(pos_cfg), "run", "--once"], expect_ok=True)
            check(fb_a_state["hits"] > a_before_1, f"candidate did not attempt primary A first: {fb_a_state}")
            check(fb_b_state["challenge_hits"] > b_ch_before_1, f"candidate did not fail over to mirror B: {fb_b_state}")
            st_pos_1 = run_json(cand, ["--config", str(pos_cfg), "status", "--verbose"], expect_ok=True)
            check(
                st_pos_1["data"]["observations"]["answer"]["epoch"] == 501,
                f"expected candidate answer epoch 501 from mirror B: {st_pos_1}",
            )

            # Step 2 (Rollback to Prior): enable judge (read_only) via Prior; verify zero judge backoff/restrictions
            # and prove Prior actually dispatches judge's due /assignments read cleanly with .origins.toml intact.
            sh_pos_p = run_json(prior, ["--config", str(pos_cfg), "config", "show"], expect_ok=True)
            rev_pos_p = sh_pos_p["data"]["file_revision"]
            p_pos_judge = subprocess.run(
                [prior, "--json", "--config", str(pos_cfg), "config", "apply", "--expected-revision", rev_pos_p],
                input=json.dumps({"capabilities": {"judge": {"mode": "read_only"}}}),
                capture_output=True, text=True,
            )
            check(p_pos_judge.returncode == 0, f"prior judge enable failed: {p_pos_judge.stderr}")
            check(pos_comp.read_bytes() == pos_comp_bytes, "prior config apply mutated .origins.toml in positive control")

            con = sqlite3.connect(pos_state / "state.sqlite3")
            pos_judge_reads = con.execute("SELECT COUNT(*) FROM read_state WHERE owner='judge'").fetchone()[0]
            pos_judge_sched_next = con.execute("SELECT COALESCE(MAX(next_at), 0) FROM schedule WHERE kind='judge'").fetchone()[0]
            pos_restrictions = con.execute("SELECT COUNT(*) FROM request_restrictions").fetchone()[0]
            con.close()
            check(
                pos_judge_reads == 0 and pos_judge_sched_next <= int(time.time()) and pos_restrictions == 0,
                f"positive control precondition mismatch: reads={pos_judge_reads}, sched_next={pos_judge_sched_next}, restrictions={pos_restrictions}",
            )

            fb_a_state["mode"] = "ok"
            fb_b_state["mode"] = "ok_epoch_501"
            a_assign_before = fb_a_state["assignments_hits"]
            b_assign_before = fb_b_state["assignments_hits"]
            run_json(prior, ["--config", str(pos_cfg), "run", "--once"], expect_ok=True)
            check(
                fb_a_state["assignments_hits"] > a_assign_before or fb_b_state["assignments_hits"] > b_assign_before,
                f"positive control failed: {p_lbl} did not dispatch due judge /assignments read: A={fb_a_state} B={fb_b_state}",
            )
            con = sqlite3.connect(pos_state / "state.sqlite3")
            pos_judge_ok = con.execute(
                "SELECT last_success_at FROM read_state WHERE owner='judge' AND purpose='discovery' AND retired=0"
            ).fetchone()
            con.close()
            check(
                pos_judge_ok is not None and pos_judge_ok[0] is not None,
                f"positive control failed: judge discovery success not recorded by {p_lbl}: {pos_judge_ok}",
            )

            # Step 3 (Roll forward to Candidate): verify .origins.toml resumes cleanly and fails over due mine
            # discovery A(502) -> B(200, epoch 502).
            chk_pos_cand = run_json(cand, ["--config", str(pos_cfg), "config", "check"], expect_ok=True)
            check(
                chk_pos_cand["data"]["origin_policy"]["enabled"] is True,
                f"candidate lost companion on roll-forward: {chk_pos_cand}",
            )
            sh_pos_c = run_json(cand, ["--config", str(pos_cfg), "config", "show"], expect_ok=True)
            rev_pos_c = sh_pos_c["data"]["file_revision"]
            p_pos_mine = subprocess.run(
                [cand, "--json", "--config", str(pos_cfg), "config", "apply", "--expected-revision", rev_pos_c],
                input=json.dumps({"capabilities": {"mine": {"mode": "read_only"}}}),
                capture_output=True, text=True,
            )
            check(p_pos_mine.returncode == 0, f"candidate mine enable failed: {p_pos_mine.stderr}")

            fb_a_state["mode"] = "edge_502"
            fb_b_state["mode"] = "ok_epoch_502"
            a_before_3 = fb_a_state["hits"]
            b_ch_before_3 = fb_b_state["challenge_hits"]
            run_json(cand, ["--config", str(pos_cfg), "run", "--once"], expect_ok=True)
            check(fb_a_state["hits"] > a_before_3, f"candidate did not attempt primary A on roll-forward: {fb_a_state}")
            check(
                fb_b_state["challenge_hits"] > b_ch_before_3,
                f"candidate did not resume .origins.toml failover to mirror B on roll-forward: {fb_b_state}",
            )
            st_pos_3 = run_json(cand, ["--config", str(pos_cfg), "status", "--verbose"], expect_ok=True)
            check(
                st_pos_3["data"]["observations"]["mine"]["epoch"] == 502,
                f"expected candidate mine epoch 502 from mirror B after roll-forward: {st_pos_3}",
            )

            print(
                f"PASS [14/22]: bidirectional {c_lbl}<->{p_lbl} configured non-default .origins.toml rollback "
                f"(canonical 429 floor enforced on zero-backoff due read, positive due-read control dispatched cleanly by {p_lbl}, companion preserved and resumed on roll-forward)"
            )

            # Case 15: Candidate sibling telemetry/metadata (origin_delivery_windows alongside legacy
            # origin_delivery, retired_binding_acknowledged alongside untouched operator_acknowledged_at,
            # supersession_reason, timeout_attribution, prepared_awaiting_* events) rolls back cleanly
            # to Prior and rolls forward cleanly to Candidate with full operator-UX parity.
            sh_15 = run_json(cand, ["--config", str(pos_cfg), "config", "show"], expect_ok=True)
            rev_15 = sh_15["data"]["file_revision"]
            p_15_mine = subprocess.run(
                [cand, "--json", "--config", str(pos_cfg), "config", "apply", "--expected-revision", rev_15],
                input=json.dumps({
                    "capabilities": {
                        "answer": {
                            "participation": {
                                "mode": "participation_first",
                                "max_unresolved_operations": "unbounded",
                            }
                        },
                        "judge": {
                            "participation": {
                                "mode": "participation_first",
                                "max_unresolved_operations": "unbounded",
                            }
                        },
                        "mine": {
                            "mode": "active",
                            "participation": {
                                "mode": "participation_first",
                                "max_unresolved_operations": "unbounded",
                            }
                        },
                    }
                }),
                capture_output=True, text=True,
            )
            check(p_15_mine.returncode == 0, f"case 15 mine participation config apply failed: {p_15_mine.stderr}")
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind='mine'")
            con.execute(
                "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine:participation', ?)",
                (int(time.time()) + 86400,),
            )
            con.execute("UPDATE read_state SET local_next_at=0, server_not_before=0, retained_conservative_floor=0 WHERE owner='mine' AND purpose='discovery'")
            con.commit()
            con.close()
            run_json(cand, ["--config", str(pos_cfg), "run", "--once"], expect_ok=True)
            con = sqlite3.connect(pos_state / "state.sqlite3")
            rt_pol_row = con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
            check(rt_pol_row and rt_pol_row[0], "expected runtime_policy.policy after candidate failover")
            rt_pol = json.loads(rt_pol_row[0])
            check("origin_delivery" in rt_pol, f"legacy origin_delivery missing: {rt_pol}")
            check("origin_delivery_windows" in rt_pol, f"sibling origin_delivery_windows missing: {rt_pol}")
            mine_rev_15 = (rt_pol.get("lane_revisions") or {}).get("mine", "rev9501")
            auth_ep_row = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
            auth_ep_15 = auth_ep_row[0] if auth_ep_row else 1
            now_15 = int(time.time())
            con.execute(
                """INSERT INTO operations(id, kind, work_key, state, job_id, request, created_at, updated_at, next_at, generation, revision, binding_revision)
                   SELECT 9501, 'mine', '110:ret404', 'unknown', 'job-ret-9501',
                          '{"solver":{"kind":"mine","epoch":110}}', ?, ?, ?, generation, ?, 1 FROM control""",
                (now_15 - 15 * 86400, now_15 - 15 * 86400, now_15, mine_rev_15),
            )
            con.execute(
                "INSERT INTO operation_evidence(operation_id, policy, observed_at) VALUES (9501, ?, ?)",
                (
                    json.dumps({
                        "reconciliation": {
                            "binding_revision": 1,
                            "bound_since": now_15 - 15 * 86400,
                            "first_observed_at": now_15 - 15 * 86400,
                            "consecutive_404": 2,
                            "last_result_at": now_15 - 60,
                            "last_status": 404,
                            "observer_authority_epoch": auth_ep_15,
                            "active_request_sequence": None,
                        }
                    }),
                    now_15 - 60,
                ),
            )
            con.execute(
                """INSERT INTO read_state(owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, status, local_next_at, server_not_before, retained_conservative_floor)
                   VALUES ('mine', 'job', '9501:1', 9501, 1, 0, 4, 0, ?, ?, 404, ?, 0, 0)""",
                (now_15 - 60, now_15 - 60, now_15 + 60),
            )
            con.execute(
                """INSERT INTO operations(id, kind, work_key, state, request, created_at, updated_at, next_at, generation, revision, binding_revision)
                   SELECT 9502, 'answer', '501:sup', 'discarded',
                          '{"solver":{"kind":"answer","epoch":501}}', ?, ?, ?, generation, 'rev9502', 1 FROM control""",
                (now_15 - 600, now_15 - 500, now_15),
            )
            con.execute(
                "INSERT INTO operation_evidence(operation_id, policy, observed_at) VALUES (9502, ?, ?)",
                (
                    json.dumps({
                        "supersession_reason": "epoch_changed",
                        "timeout_attribution": {
                            "controlling_limit": "slot_timeout",
                            "adapter": "omp",
                            "stage": "answer",
                        },
                    }),
                    now_15 - 500,
                ),
            )
            con.execute(
                "INSERT INTO events(at, code, kind, operation_id) VALUES (?, 'prepared_awaiting_preflight_backoff', 'answer', 9502)",
                (now_15 - 520,),
            )
            con.commit()
            con.close()

            # Candidate runs binding-scoped retired_404 ack (writes sibling $.retired_binding_acknowledged only).
            ack15 = run_json(cand, ["--config", str(pos_cfg), "recover", "ack", "--bucket", "retired_404"], expect_ok=True)
            check(ack15["data"]["binding_scoped"] is True and ack15["data"]["applied"] == 1, f"retired_404 ack failed: {ack15}")
            check(ack15["data"]["operation_ids"] == [9501], f"unexpected retired_404 ids: {ack15}")

            # Prior must cleanly read EVERY surface on Candidate's sibling-enriched journal.
            for p_cmd in (
                ["--config", str(pos_cfg), "status"],
                ["--config", str(pos_cfg), "reads"],
                ["--config", str(pos_cfg), "operations", "list"],
                ["--config", str(pos_cfg), "recover", "triage"],
                ["--config", str(pos_cfg), "recover", "inspect", "--operation", "9501"],
                ["--config", str(pos_cfg), "recover", "inspect", "--operation", "9502"],
                ["--config", str(pos_cfg), "epoch", "--work-epoch", "501"],
                ["--config", str(pos_cfg), "logs"],
            ):
                run_json(prior, p_cmd, expect_ok=True)
            h15_p = run_json(prior, ["--config", str(pos_cfg), "health", "--min-free-mib", "0"], expect_ok=None)
            check(
                h15_p.get("type") == "health"
                and isinstance(h15_p.get("data"), dict)
                and "healthy" in h15_p["data"]
                and h15_p["data"].get("local_evidence") != "unavailable"
                and "local_evidence_unavailable" not in json.dumps(h15_p),
                f"prior health failed local evidence evaluation on case 15: {h15_p}",
            )
            doc15_p = run_json(prior, ["--config", str(pos_cfg), "doctor"], expect_ok=None)
            check(
                doc15_p.get("type") == "doctor"
                and isinstance(doc15_p.get("data"), dict)
                and "local_evidence_unavailable" not in json.dumps(doc15_p),
                f"prior doctor failed on case 15: {doc15_p}",
            )

            # Roll forward to Candidate: verify retired_acknowledged, --hide-retired, --outstanding,
            # operational_disposition parity, and epoch --recent 3!
            t15 = run_json(cand, ["--config", str(pos_cfg), "recover", "triage"], expect_ok=True)["data"]
            check(t15["retired_acknowledged_count"] == 1, f"candidate lost retired_acknowledged_count: {t15}")
            t15_hide = run_json(cand, ["--config", str(pos_cfg), "recover", "triage", "--hide-retired"], expect_ok=True)["data"]
            check(t15_hide["buckets"]["historical_bound"]["count"] == 1, f"hide-retired altered count: {t15_hide}")
            check(t15_hide["buckets"]["historical_bound"]["sample_operation_ids"] == [], f"hide-retired failed to hide 9501: {t15_hide}")
            ops15_out = run_json(cand, ["--config", str(pos_cfg), "operations", "list", "--outstanding"], expect_ok=True)["data"]
            out_ids15 = [o["operation_id"] for o in ops15_out["operations"]]
            check(9501 in out_ids15 and 9502 not in out_ids15, f"--outstanding filter mismatch: {out_ids15}")
            st15 = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            rd15 = run_json(cand, ["--config", str(pos_cfg), "reads"], expect_ok=True)["data"]
            hs15 = run_json(cand, ["--config", str(pos_cfg), "health", "--summary", "--min-free-mib", "0"], expect_ok=None)["data"]
            check(
                st15["operational_disposition"] == t15["operational_disposition"]
                == rd15["operational_disposition"]
                == hs15["historical_reconciliation"]["operational_disposition"],
                f"operational_disposition drift across surfaces: st={st15.get('operational_disposition')} t={t15.get('operational_disposition')} rd={rd15.get('operational_disposition')} hs={hs15.get('historical_reconciliation')}",
            )
            rec15 = run_json(cand, ["--config", str(pos_cfg), "epoch", "--recent", "3"], expect_ok=True)["data"]
            check(rec15["recent"] is True and rec15["returned_epochs"] >= 1, f"epoch --recent 3 failed: {rec15}")
            print(
                f"PASS [15/22]: bidirectional {c_lbl}<->{p_lbl} sibling telemetry/metadata rollback "
                f"(origin_delivery_windows + legacy origin_delivery, binding-scoped retired_404 ack, supersession/timeout metadata, operational_disposition & --outstanding/--recent parity)"
            )

            # Case 16: Bidirectional pacing & relaxed-schedule rollback matrix.
            # Verifies all 5 schedule/restriction admission cases on candidate-written format-5 state:
            #   (1) relaxed schedule.next_at with intact last_success_at -> both retain at+105,
            #   (2) intervening targeted read advancing last_success_at -> both versions stay bounded,
            #   (3) failed targeted read after relaxed schedule -> failure backoff dominates on both,
            #   (4) missing last_success_at (post-rebind) with future schedule -> candidate grants no
            #       new extension and neither version stalls unexpectedly,
            #   (5) retained server restriction floor preserved verbatim across candidate <-> prior.
            # Use active `mine` lane (configured active in Case 15 with default 120/120/30 schedule),
            # unpaused with cleared Case 15 restrictions/participation so discovery clamping projects directly.
            t16_base = int(time.time())
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute("UPDATE control SET paused=0 WHERE singleton=1")
            con.execute("UPDATE lane_control SET paused=0 WHERE lane='mine'")
            con.execute(
                "UPDATE runtime_state SET observed_at=?, controller_stopped=0 WHERE singleton=1",
                (t16_base,),
            )
            con.execute("DELETE FROM request_restrictions")
            con.execute("DELETE FROM operations WHERE kind='mine'")
            con.execute("DELETE FROM schedule WHERE kind='mine:participation'")
            # Subcase 1: relaxed schedule.next_at (at + 105) with intact last_success_at (at)
            con.execute(
                "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine', ?)",
                (t16_base + 105,),
            )
            con.execute(
                """INSERT OR REPLACE INTO read_state(owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight, started_at, finished_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
                   VALUES ('mine', 'discovery', 'challenge', NULL, NULL, 0, 0, 0, ?, ?, ?, 200, 0, 0, 0)""",
                (t16_base, t16_base, t16_base),
            )
            con.commit()
            con.close()
            st16_cand = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_prior = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            cand_mine_next = st16_cand["work"]["mine"]["next_at"]
            prior_mine_next = st16_prior["work"]["mine"]["next_at"]
            check(
                cand_mine_next is not None and cand_mine_next == t16_base + 105,
                f"case 16.1 candidate mine next_at mismatch: {cand_mine_next} vs {t16_base + 105} (work={st16_cand['work']['mine']})",
            )
            check(
                prior_mine_next == cand_mine_next,
                f"case 16.1 prior schedule differs from candidate: {prior_mine_next} vs {cand_mine_next} (work={st16_prior['work']['mine']})",
            )

            # Admission projection parity: with last_success_at = now - 70 and relaxed schedule.next_at = now + 35,
            # both keep discovery deferred within the 105-second bound.
            t16_adm = int(time.time())
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute(
                "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine', ?)",
                (t16_adm + 35,),
            )
            con.execute(
                "UPDATE read_state SET last_success_at=?, in_flight=0, failures=0, local_next_at=0 WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
                (t16_adm - 70,),
            )
            con.commit()
            con.close()
            st16_adm_c = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_adm_p = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            check(
                st16_adm_c["work"]["mine"]["next_at"] == t16_adm + 35
                and st16_adm_p["work"]["mine"]["next_at"] == t16_adm + 35,
                f"case 16.1b admission projection parity mismatch: c={st16_adm_c['work']['mine']} p={st16_adm_p['work']['mine']}",
            )
            # Subcase 2: restore relaxed schedule + intervening targeted read advances last_success_at by +20s -> both bounded
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute(
                "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine', ?)",
                (t16_base + 105,),
            )
            con.execute(
                "UPDATE read_state SET last_success_at=? WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
                (t16_base + 20,),
            )
            con.commit()
            con.close()
            st16_2c = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_2p = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            check(
                st16_2c["work"]["mine"]["next_at"] == t16_base + 105
                and st16_2p["work"]["mine"]["next_at"] == t16_base + 105,
                f"case 16.2 intervening targeted read bounds violated: c={st16_2c['work']['mine']} p={st16_2p['work']['mine']}",
            )

            # Subcase 3: failed read after relaxed schedule -> failure backoff dominates on both
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute(
                "UPDATE read_state SET failures=1, local_next_at=? WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
                (t16_base + 240,),
            )
            con.commit()
            con.close()
            st16_3c = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_3p = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            check(
                st16_3c["work"]["mine"]["next_at"] >= t16_base + 240
                and st16_3p["work"]["mine"]["next_at"] >= t16_base + 240,
                f"case 16.3 failure backoff did not dominate: c={st16_3c['work']['mine']} p={st16_3p['work']['mine']}",
            )

            # Subcase 4: missing last_success_at (post-rebind) with future schedule -> preserved without error on both
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute(
                "UPDATE read_state SET failures=0, local_next_at=0, last_success_at=NULL WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
            )
            con.execute(
                "INSERT OR REPLACE INTO schedule(kind, next_at) VALUES ('mine', ?)",
                (t16_base + 75,),
            )
            con.commit()
            con.close()
            st16_4c = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_4p = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            check(
                st16_4c["work"]["mine"]["next_at"] == t16_base + 75
                and st16_4p["work"]["mine"]["next_at"] == t16_base + 75,
                f"case 16.4 post-rebind missing last_success_at altered schedule: c={st16_4c['work']['mine']} p={st16_4p['work']['mine']}",
            )

            # Subcase 5: retained conservative/server floor preserved verbatim on both versions
            con = sqlite3.connect(pos_state / "state.sqlite3")
            con.execute(
                "UPDATE read_state SET last_success_at=?, retained_conservative_floor=? WHERE owner='mine' AND purpose='discovery' AND resource='challenge' AND retired=0",
                (t16_base, t16_base + 300),
            )
            con.commit()
            con.close()
            st16_5c = run_json(cand, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            st16_5p = run_json(prior, ["--config", str(pos_cfg), "status"], expect_ok=True)["data"]
            check(
                st16_5c["work"]["mine"]["next_at"] == t16_base + 300
                and st16_5p["work"]["mine"]["next_at"] == t16_base + 300,
                f"case 16.5 retained floor not preserved: c={st16_5c['work']['mine']} p={st16_5p['work']['mine']}",
            )
            print(
                f"PASS [16/22]: bidirectional {c_lbl}<->{p_lbl} pacing & relaxed-schedule rollback matrix "
                f"(relaxed clamp, targeted advance, failure backoff dominance, missing last_success_at post-rebind, retained floor parity)"
            )
        finally:
            fb_srv_a.shutdown()
            fb_srv_b.shutdown()


def _run_cases_17_22(
    cand: str,
    prior: str,
    p_lbl: str,
    c_lbl: str,
    run_tag: str,
    args,
    run_17_18: bool = True,
    run_19_22: bool = True,
):
    with tempfile.TemporaryDirectory(prefix=f"agmi-rollback-drill-ext17-{run_tag}-") as td:
        root = Path(td)
        os.chmod(root, 0o700)

        # Cases 17-20: Bidirectional Durable Participation Controller (C1-C6) rollback matrix.
        # Dedicated local loopback primary + mirror pair with explicit counters, programmable modes,
        # authentic receipt/job endpoints, and optional request-hold barriers for crash drills.
        c_addr = "poa1" + ("1" * 32)
        c_state = {
            "chain": "c17chain",
            "mode_a": "ok",
            "mode_b": "ok",
            "challenge_epoch": 700,
            "challenge_answered": True,
            "a_fail_once_challenge": False,
            "hits_a": 0,
            "hits_b": 0,
            "challenge_hits_a": 0,
            "challenge_hits_b": 0,
            "assignments_hits": 0,
            "receipt_hits": 0,
            "job_hits": 0,
            "post_hits": 0,
            "open_receipt_txid": "0" * 61 + "101",
            "missing_job_id": "job-hist-missing-2",
            "hold_challenge": False,
            "hold_entered": threading.Event(),
            "hold_release": threading.Event(),
        }
        c_lock = threading.Lock()

        def make_c_handler(is_mirror: bool):
            class CControllerHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_POST(self):
                    with c_lock:
                        c_state["post_hits"] += 1
                    body = json.dumps({"error": "unexpected_post_in_rollback_drill"}).encode()
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def do_GET(self):
                    clean_path = self.path.split("?", 1)[0]
                    with c_lock:
                        if is_mirror:
                            c_state["hits_b"] += 1
                            mode = c_state["mode_b"]
                        else:
                            c_state["hits_a"] += 1
                            mode = c_state["mode_a"]
                        chain = c_state["chain"]
                        epoch = c_state["challenge_epoch"]
                        answered = c_state["challenge_answered"]
                        open_txid = c_state["open_receipt_txid"]
                        missing_job = c_state["missing_job_id"]
                        hold_ch = (not is_mirror) and c_state["hold_challenge"]
                        fail_once = (
                            (not is_mirror)
                            and clean_path.endswith("/api/hosted/challenge")
                            and c_state["a_fail_once_challenge"]
                        )
                        if fail_once:
                            c_state["a_fail_once_challenge"] = False
                        if clean_path.endswith("/api/hosted/challenge"):
                            if is_mirror:
                                c_state["challenge_hits_b"] += 1
                            else:
                                c_state["challenge_hits_a"] += 1
                        elif clean_path.endswith("/api/hosted/assignments"):
                            c_state["assignments_hits"] += 1
                        elif "/api/receipt/" in clean_path:
                            c_state["receipt_hits"] += 1
                        elif "/api/job/" in clean_path:
                            c_state["job_hits"] += 1

                    if clean_path.endswith("/api/hosted/me"):
                        body = json.dumps({"ok": True, "address": c_addr, "chain_id": chain}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if clean_path.endswith("/api/hosted/challenge") and hold_ch:
                        c_state["hold_entered"].set()
                        c_state["hold_release"].wait(timeout=10.0)
                        body = json.dumps(
                            {
                                "epoch": epoch,
                                "words": ["alpha", "beta", "gamma"],
                                "min_chars": 10,
                                "max_chars": 200,
                                "answered": answered,
                            }
                        ).encode()
                        try:
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                        except OSError:
                            pass
                        return

                    if fail_once or mode == "edge_502":
                        body = b"Bad Gateway"
                        self.send_response(502)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if mode == "rate_limit_429" and clean_path.endswith("/api/hosted/challenge"):
                        body = json.dumps({"error": "rate_limited"}).encode()
                        self.send_response(429)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Retry-After", "90")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return

                    if clean_path.endswith("/api/hosted/challenge"):
                        payload = {
                            "epoch": epoch,
                            "words": ["alpha", "beta", "gamma"],
                            "min_chars": 10,
                            "max_chars": 200,
                            "answered": answered,
                        }
                        status_code = 200
                    elif clean_path.endswith("/api/hosted/assignments"):
                        payload = {"assignments": [], "has_more": False}
                        status_code = 200
                    elif clean_path.endswith(f"/api/receipt/{open_txid}"):
                        payload = {
                            "ok": True,
                            "status": "included",
                            "txid": open_txid,
                            "valid_in_open_window": True,
                            "checkpoint_covered": False,
                            "next_nonce": 1,
                        }
                        status_code = 200
                    elif clean_path.endswith(f"/api/job/{missing_job}"):
                        payload = {"error": "not_found"}
                        status_code = 404
                    elif "/api/job/" in clean_path:
                        jid = clean_path.rsplit("/", 1)[-1]
                        payload = {"status": "queued", "job_id": jid}
                        status_code = 200
                    else:
                        payload = {"ok": True}
                        status_code = 200

                    body = json.dumps(payload).encode()
                    self.send_response(status_code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            return CControllerHandler

        c_srv_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_c_handler(False))
        c_srv_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_c_handler(True))
        threading.Thread(target=c_srv_a.serve_forever, daemon=True).start()
        threading.Thread(target=c_srv_b.serve_forever, daemon=True).start()
        c_a_url = f"http://127.0.0.1:{c_srv_a.server_address[1]}"
        c_b_url = f"http://127.0.0.1:{c_srv_b.server_address[1]}"

        def init_c_fixture(dir_name: str, chain_name: str, patch: dict, with_origins: bool = False):
            d = Path(td) / dir_name
            d.mkdir(mode=0o700)
            cfg = d / "config.toml"
            st = d / "state"
            key = d / "credential"
            key.write_text(f"pk_c17_secret_{dir_name}\n")
            key.chmod(0o600)
            stub_bin = d / "stub-hermes"
            stub_bin.write_text("#!/bin/sh\nexit 1\n")
            stub_bin.chmod(0o700)
            ans_core = d / "answer-core.md"
            ans_core.write_text("Answer core guidance for controller rollback drill.\n")
            os.chmod(ans_core, 0o600)
            jdg_core = d / "judge-core.md"
            jdg_core.write_text("Judge core guidance for controller rollback drill.\n")
            os.chmod(jdg_core, 0o600)
            with c_lock:
                c_state["chain"] = chain_name
                c_state["mode_a"] = "ok"
                c_state["mode_b"] = "ok"
                c_state["a_fail_once_challenge"] = False
                c_state["hold_challenge"] = False
            run_json(
                cand,
                [
                    "--config", str(cfg), "init", "--no-mirror",
                    "--base-url", c_a_url, "--chain", chain_name, "--account", c_addr,
                    "--api-key-file", str(key), "--state-dir", str(st),
                ],
                expect_ok=True,
            )
            sh = run_json(cand, ["--config", str(cfg), "config", "show"], expect_ok=True)
            rev = sh["data"]["file_revision"]
            patch = json.loads(json.dumps(patch))
            caps = patch.setdefault("capabilities", {})
            for lane_name, guidance_file in (("answer", "answer-core.md"), ("judge", "judge-core.md")):
                lane_cfg = caps.get(lane_name)
                if isinstance(lane_cfg, dict) and lane_cfg.get("mode") == "active" and "model" not in lane_cfg:
                    lane_cfg["model"] = {
                        "harness": "hermes",
                        "executable": str(stub_bin),
                        "model": "stub-model",
                        "reasoning": "medium",
                        "core_guidance_file": guidance_file,
                    }
            if with_origins:
                net = patch.setdefault("network", {})
                net["trusted_origins"] = [c_a_url, c_b_url]
            p_apply = subprocess.run(
                [cand, "--json", "--config", str(cfg), "config", "apply", "--expected-revision", rev],
                input=json.dumps(patch),
                capture_output=True, text=True,
            )
            check(p_apply.returncode == 0, f"config apply failed for {dir_name}: {p_apply.stderr} {p_apply.stdout}")
            rev = json.loads(p_apply.stdout)["data"]["file_revision"]
            if with_origins:
                p_orig = subprocess.run(
                    [
                        cand, "--json", "--config", str(cfg), "config", "apply",
                        "--origins", "--expected-revision", rev, "--expected-origins-revision", "missing",
                    ],
                    input=json.dumps({
                        "base_url": c_a_url,
                        "chain": chain_name,
                        "fallback_origins": [c_b_url],
                        "max_attempts": 2,
                        "connect_timeout_seconds": 3,
                        "read_attempt_seconds": 4,
                        "sticky_seconds": 60,
                    }),
                    capture_output=True, text=True,
                )
                check(p_orig.returncode == 0, f"origins apply failed for {dir_name}: {p_orig.stderr} {p_orig.stdout}")
            run_json(cand, ["--config", str(cfg), "resume"], expect_ok=True)
            return d, cfg, st

        def _run_c17_18():
            # ------------------------------------------------------------------
            # Case 17: Diagnostics (request_activity <= 10 KiB + read_schedule <= 4 KiB),
            # candidate effective_runtime.policy sanitization (M5), full prior CLI compat,
            # and prior policy overwrite without grant resurrection.
            # ------------------------------------------------------------------
            c17_dir, c17_cfg, c17_st = init_c_fixture(
                "c17-diagnostics",
                f"c17{run_tag[:8]}",
                {
                    "capabilities": {
                        "answer": {
                            "mode": "active",
                            "schedule": {"poll_seconds": 240, "observation_max_age_seconds": 120, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "mine": {
                            "mode": "active",
                            "schedule": {"poll_seconds": 240, "observation_max_age_seconds": 120, "jitter_seconds": 0, "each_epoch": True},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "judge": {
                            "mode": "active",
                            "schedule": {"poll_seconds": 120, "observation_max_age_seconds": 60, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                    }
                },
                with_origins=True,
            )
            # Seed a completed epoch-700 Mine row BEFORE the bootstrap `run --once` so Mine
            # does not dispatch a real POST during observation bootstrap, then re-key with the
            # authentic observed fingerprint for epoch 700.
            con = sqlite3.connect(c17_st / "state.sqlite3")
            ctrl_gen_17 = con.execute("SELECT generation FROM control WHERE singleton=1").fetchone()[0]
            t17_boot = int(time.time())
            con.execute(
                """INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (702, 'mine', '700:bootstrap', ?, 'final', '{}', ?, ?, ?, 1)""",
                ("0" * 61 + "702", t17_boot - 20, t17_boot - 20, ctrl_gen_17),
            )
            con.commit()
            con.close()
            with c_lock:
                c_state["challenge_epoch"] = 700
                c_state["challenge_answered"] = True
                c_state["a_fail_once_challenge"] = True
            run_json(cand, ["--config", str(c17_cfg), "run", "--once"], expect_ok=True)
            con = sqlite3.connect(c17_st / "state.sqlite3")
            fp_row = con.execute("SELECT fingerprint FROM lane_observations WHERE lane='answer'").fetchone()
            check(fp_row is not None and fp_row[0], "case 17 bootstrap did not record answer fingerprint")
            fp_700 = fp_row[0]
            t17_now = int(time.time())
            con.execute("UPDATE operations SET work_key=? WHERE id=702", (f"700:{fp_700}",))
            con.execute(
                """INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (701, 'answer', ?, ?, 'final', '{}', ?, ?, ?, 1)""",
                (f"700:{fp_700}", "0" * 61 + "701", t17_now - 20, t17_now - 20, ctrl_gen_17),
            )
            con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('answer','mine','judge')")
            con.execute("UPDATE read_state SET local_next_at=0 WHERE purpose='discovery'")
            con.commit()
            con.close()

            # Start live candidate controller: force one fallback + shared discovery + bounded scheduled_idle grants.
            with c_lock:
                c_state["a_fail_once_challenge"] = True
            c17_proc = subprocess.Popen(
                [cand, "--config", str(c17_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                def c17_live_policy():
                    dbp = c17_st / "state.sqlite3"
                    if not dbp.exists():
                        return None
                    try:
                        c_con = sqlite3.connect(dbp)
                        row = c_con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                        c_con.close()
                    except sqlite3.Error:
                        return None
                    if not row or not row[0]:
                        return None
                    pol = json.loads(row[0])
                    ra = pol.get("request_activity")
                    rs = pol.get("read_schedule")
                    if not isinstance(ra, dict) or not isinstance(rs, dict):
                        return None
                    lanes = rs.get("lanes", [])
                    has_idle = any(isinstance(l, dict) and l.get("wake_at") is not None for l in lanes)
                    has_logical = sum(
                        r.get("logical", 0)
                        for r in (ra.get("window_15m") or {}).get("rows", [])
                        if isinstance(r, dict)
                    ) >= 2
                    if has_idle and has_logical:
                        return pol
                    return None

                live_pol_17 = wait_until(c17_live_policy, 15.0, c17_proc, "case 17 live runtime_policy")
                ra_raw = json.dumps(live_pol_17["request_activity"], separators=(",", ":")).encode()
                rs_raw = json.dumps(live_pol_17["read_schedule"], separators=(",", ":")).encode()
                check(len(ra_raw) <= 10240, f"case 17 request_activity exceeded 10 KiB: {len(ra_raw)}")
                check(len(rs_raw) <= 4096, f"case 17 read_schedule exceeded 4 KiB: {len(rs_raw)}")
                for secret_needle in (b"pk_c17_secret_", c_a_url.encode(), c_b_url.encode()):
                    check(secret_needle not in ra_raw, f"case 17 secret/URL leaked in request_activity: {secret_needle}")
                    check(secret_needle not in rs_raw, f"case 17 secret/URL leaked in read_schedule: {secret_needle}")
                for legacy_key in ("capabilities", "identity", "runtime", "build", "process", "lane_revisions", "origin_delivery"):
                    check(legacy_key in live_pol_17, f"case 17 legacy runtime_policy key missing: {legacy_key}")

                # Candidate public projections must strip raw siblings from effective_runtime.policy (M5)
                # while exposing top-level request_activity (verbose status + reads), read_schedule (reads),
                # and qualified observation_schedule (status/health).
                c17_st_cand = run_json(cand, ["--config", str(c17_cfg), "status"], expect_ok=True)["data"]
                c17_st_verb = run_json(cand, ["--config", str(c17_cfg), "status", "--verbose"], expect_ok=True)["data"]
                c17_rd_cand = run_json(cand, ["--config", str(c17_cfg), "reads"], expect_ok=True)["data"]
                c17_hl_verb = run_json(cand, ["--config", str(c17_cfg), "health", "--verbose", "--min-free-mib", "0"], expect_ok=None)["data"]
                for label, proj in (("status --verbose", c17_st_verb), ("health --verbose", c17_hl_verb)):
                    eff_pol = (proj.get("effective_runtime") or {}).get("policy") or {}
                    if label == "status --verbose":
                        check("capabilities" in eff_pol, f"case 17 candidate {label} missing effective_runtime.policy")
                    check("request_activity" not in eff_pol, f"case 17 candidate {label} leaked raw request_activity in effective_runtime.policy")
                    check("restriction_counts" not in eff_pol, f"case 17 candidate {label} leaked raw restriction_counts in effective_runtime.policy")
                    check("read_schedule" not in eff_pol, f"case 17 candidate {label} leaked raw read_schedule in effective_runtime.policy")
                check(isinstance(c17_st_verb.get("request_activity"), dict), f"case 17 candidate verbose status missing top-level request_activity")
                check(
                    isinstance(c17_st_cand.get("request_activity"), dict)
                    or "request_activity" in ((c17_st_cand.get("presentation") or {}).get("omitted_sections") or []),
                    f"case 17 candidate compact status neither kept nor explicitly omitted request_activity",
                )
                check(isinstance(c17_rd_cand.get("request_activity"), dict), f"case 17 candidate reads missing top-level request_activity: {c17_rd_cand.keys()}")
                check(
                    isinstance(c17_rd_cand.get("read_schedule"), list) and len(c17_rd_cand["read_schedule"]) >= 1,
                    f"case 17 candidate reads missing qualified read_schedule: {c17_rd_cand.get('read_schedule')}",
                )
                check(
                    any(
                        isinstance((c17_st_cand.get("work") or {}).get(l, {}).get("observation_schedule"), dict)
                        and c17_st_cand["work"][l]["observation_schedule"].get("state") == "scheduled_idle"
                        for l in ("answer", "mine", "judge")
                    ),
                    f"case 17 candidate status missing qualified scheduled_idle observation_schedule: {c17_st_cand.get('work')}",
                )

                # Prior must accept live candidate-written runtime_policy across all 10 commands.
                for p_cmd in (
                    ["--config", str(c17_cfg), "config", "check"],
                    ["--config", str(c17_cfg), "status"],
                    ["--config", str(c17_cfg), "reads"],
                    ["--config", str(c17_cfg), "operations", "list"],
                    ["--config", str(c17_cfg), "recover", "triage"],
                    ["--config", str(c17_cfg), "recover", "inspect", "--operation", "701"],
                    ["--config", str(c17_cfg), "epoch", "--recent", "3"],
                    ["--config", str(c17_cfg), "logs"],
                ):
                    run_json(prior, p_cmd, expect_ok=True)
                p17_hl = run_json(prior, ["--config", str(c17_cfg), "health", "--min-free-mib", "0"], expect_ok=None)
                check(p17_hl.get("type") == "health", f"case 17 prior health envelope invalid: {p17_hl}")
                p17_doc = run_json(prior, ["--config", str(c17_cfg), "doctor"], expect_ok=None)
                check(p17_doc.get("type") == "doctor", f"case 17 prior doctor envelope invalid: {p17_doc}")
            finally:
                stop_clean(c17_proc, "case 17 candidate")

            # Verify prior writer takeover even though both versions publish schedule and activity.
            p17_proc = subprocess.Popen(
                [prior, "--config", str(c17_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                def prior_overwrote_policy():
                    try:
                        c_con = sqlite3.connect(c17_st / "state.sqlite3")
                        row = c_con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                        c_con.close()
                    except sqlite3.Error:
                        return False
                    if not row or not row[0]:
                        return False
                    pol = json.loads(row[0])
                    return (pol.get("build") or {}).get("version") == PRIOR["package_version"]

                wait_until(prior_overwrote_policy, 10.0, p17_proc, "case 17 prior runtime_policy overwrite")
            finally:
                stop_clean(p17_proc, "case 17 prior")

            c17_after_st = run_json(cand, ["--config", str(c17_cfg), "status"], expect_ok=True)["data"]
            run_json(cand, ["--config", str(c17_cfg), "reads"], expect_ok=True)
            run_json(cand, ["--config", str(c17_cfg), "health", "--min-free-mib", "0"], expect_ok=None)
            for l in ("answer", "mine", "judge"):
                check(
                    (c17_after_st.get("work") or {}).get(l, {}).get("observation_schedule") is None,
                    f"case 17 candidate resurrected observation_schedule on {l} after prior overwrite",
                )
            with c_lock:
                check(c_state["post_hits"] == 0, f"case 17 unexpected POST: {c_state['post_hits']}")
            print(
                f"PASS [17/22]: bidirectional {c_lbl}<->{p_lbl} controller diagnostics "
                f"(request_activity={len(ra_raw)}B<=10KiB, read_schedule={len(rs_raw)}B<=4KiB, M5 stripped, 10 prior CLIs ok, clean prior overwrite)"
            )

            # ------------------------------------------------------------------
            # Case 18: Bidirectional pacing & targeted rollback (ordinary failure overlay
            # vs legal local_next_at, single-origin request_activity emission, prepared/targeted
            # bypass of dormant ordinary overlay, prior->candidate conservative overlay).
            # ------------------------------------------------------------------
            c18_dir, c18_cfg, c18_st = init_c_fixture(
                "c18-pacing",
                f"c18{run_tag[:8]}",
                {
                    "capabilities": {
                        "answer": {
                            "mode": "active",
                            "schedule": {
                                "poll_seconds": 120,
                                "observation_max_age_seconds": 120,
                                "retry_seconds": 30,
                                "backoff_max_seconds": 300,
                                "jitter_seconds": 0,
                            },
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "mine": {
                            "mode": "active",
                            "schedule": {
                                "poll_seconds": 120,
                                "observation_max_age_seconds": 120,
                                "retry_seconds": 30,
                                "backoff_max_seconds": 300,
                                "jitter_seconds": 0,
                            },
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "judge": {"mode": "off"},
                    }
                },
                with_origins=False,
            )
            # Candidate ordinary failure on single-origin fixture (no .origins.toml -> verifies !has_fallbacks()).
            with c_lock:
                c_state["mode_a"] = "edge_502"
            t18_fail = int(time.time())
            run_json(cand, ["--config", str(c18_cfg), "run", "--once"], expect_ok=True)
            con = sqlite3.connect(c18_st / "state.sqlite3")
            rs18 = con.execute(
                "SELECT failures, local_next_at, last_failure_at FROM read_state WHERE owner='answer' AND purpose='discovery' AND retired=0"
            ).fetchone()
            pol18 = json.loads(con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()[0])
            con.close()
            check(rs18 is not None and rs18[0] >= 1 and rs18[1] <= t18_fail + 305, f"case 18 candidate local_next_at out of bounds: {rs18}")
            check("request_activity" in pol18, "case 18 single-origin candidate did not emit request_activity without .origins.toml")

            # Prior reads candidate failure state cleanly and sees only legal local_next_at
            # (clear controller_stopped from `--once` exit so live work.answer.next_at projects).
            con = sqlite3.connect(c18_st / "state.sqlite3")
            con.execute("UPDATE runtime_state SET controller_stopped=0, observed_at=? WHERE singleton=1", (t18_fail,))
            con.commit()
            con.close()
            p18_st = run_json(prior, ["--config", str(c18_cfg), "status", "--verbose"], expect_ok=True)["data"]
            run_json(prior, ["--config", str(c18_cfg), "reads"], expect_ok=True)
            check(
                p18_st["work"]["answer"]["next_at"] is not None
                and p18_st["work"]["answer"]["next_at"] <= t18_fail + 305,
                f"case 18 prior saw illegal next_at: {p18_st['work']['answer']}",
            )

            # Prepared/targeted demand MUST NOT be held for dormant ordinary failure overlay:
            # Backdate local_next_at past due while last_failure_at is 35s ago (ordinary overlay = +60s -> +25s in future!).
            t18_tgt = int(time.time())
            con = sqlite3.connect(c18_st / "state.sqlite3")
            ctrl_gen_18 = con.execute("SELECT generation FROM control WHERE singleton=1").fetchone()[0]
            con.execute(
                "UPDATE read_state SET failures=1, local_next_at=?, last_failure_at=? WHERE owner='answer' AND purpose='discovery' AND retired=0",
                (t18_tgt - 5, t18_tgt - 35),
            )
            con.execute("UPDATE schedule SET next_at=0 WHERE kind='answer'")
            con.execute("UPDATE runtime_state SET controller_stopped=0, observed_at=? WHERE singleton=1", (t18_tgt,))
            con.commit()
            con.close()
            # Without prepared work: candidate ordinary overlay keeps next_at >= t18_tgt + 20, while prior sees due.
            c18_ord_st = run_json(cand, ["--config", str(c18_cfg), "status", "--verbose"], expect_ok=True)["data"]
            check(
                c18_ord_st["work"]["answer"]["next_at"] is not None
                and c18_ord_st["work"]["answer"]["next_at"] >= t18_tgt + 20,
                f"case 18 candidate did not project ordinary failure overlay: {c18_ord_st['work']['answer']}",
            )
            # Seed a prepared Answer operation with matching lane_revision -> targeted preflight must bypass dormant ordinary overlay!
            ans_rev_18 = pol18["lane_revisions"]["answer"]
            con = sqlite3.connect(c18_st / "state.sqlite3")
            con.execute(
                """INSERT INTO operations (id, kind, work_key, state, request, payload, created_at, updated_at, generation, revision)
                   VALUES (818, 'answer', '700:prep', 'prepared',
                           '{"solver":{"kind":"answer","epoch":700,"words":["alpha","beta","gamma"],"min_chars":10,"max_chars":200,"answer_text":null},"challenge_fingerprint":"prep"}',
                           '{"answer":"alpha beta gamma test answer text"}', ?, ?, ?, ?)""",
                (t18_tgt - 5, t18_tgt - 5, ctrl_gen_18, ans_rev_18),
            )
            con.commit()
            con.close()
            with c_lock:
                c_state["mode_a"] = "ok"
                c_state["challenge_answered"] = True
                ch_before_tgt = c_state["challenge_hits_a"]
            run_json(cand, ["--config", str(c18_cfg), "run", "--once"], expect_ok=True)
            with c_lock:
                ch_after_tgt = c_state["challenge_hits_a"]
            check(
                ch_after_tgt > ch_before_tgt,
                f"case 18 prepared/targeted demand was blocked by dormant ordinary failure overlay (hits {ch_before_tgt} -> {ch_after_tgt})",
            )

            # Reverse direction (Prior -> Candidate): prior writes unilateral failure; candidate applies
            # conservative ordinary overlay without delaying targeted demand.
            con = sqlite3.connect(c18_st / "state.sqlite3")
            con.execute("DELETE FROM operations")
            con.execute("DELETE FROM read_state")
            con.execute("UPDATE schedule SET next_at=0")
            con.commit()
            con.close()
            with c_lock:
                c_state["mode_a"] = "edge_502"
            run_json(prior, ["--config", str(c18_cfg), "run", "--once"], expect_ok=True)
            t18_rev = int(time.time())
            con = sqlite3.connect(c18_st / "state.sqlite3")
            con.execute(
                "UPDATE read_state SET failures=1, local_next_at=?, last_failure_at=? WHERE owner='answer' AND purpose='discovery' AND retired=0",
                (t18_rev - 5, t18_rev - 35),
            )
            con.execute("UPDATE schedule SET next_at=0 WHERE kind='answer'")
            con.execute("UPDATE runtime_state SET controller_stopped=0, observed_at=? WHERE singleton=1", (t18_rev,))
            con.commit()
            con.close()
            c18_rev_st = run_json(cand, ["--config", str(c18_cfg), "status", "--verbose"], expect_ok=True)["data"]
            check(
                c18_rev_st["work"]["answer"]["next_at"] is not None
                and c18_rev_st["work"]["answer"]["next_at"] >= t18_rev + 20,
                f"case 18 candidate missed conservative ordinary overlay on prior-written failure: {c18_rev_st['work']['answer']}",
            )
            with c_lock:
                check(c_state["post_hits"] == 0, f"case 18 unexpected POST: {c_state['post_hits']}")
            print(
                f"PASS [18/22]: bidirectional {c_lbl}<->{p_lbl} pacing & targeted rollback "
                f"(single-origin request_activity, legal local_next_at, targeted bypass of ordinary failure overlay, prior->candidate conservative overlay)"
            )

        def _run_c19_20():
            # ------------------------------------------------------------------
            # Case 19: Historical open-receipt tier + missing job streak 2 + strict/current blocker
            # + live loop_active across candidate -> prior -> candidate.
            # ------------------------------------------------------------------
            c19_dir, c19_cfg, c19_st = init_c_fixture(
                "c19-history",
                f"c19{run_tag[:8]}",
                {
                    "capabilities": {
                        "answer": {
                            "mode": "active",
                            "preparation": {
                                "while_blocked": True,
                                "retry_uncertain": False,
                                "max_attempts_per_work": 6,
                                "answer_loop": {
                                    "enabled": True,
                                    "pitch_count": 2,
                                    "max_sharpen_rounds": 1,
                                    "max_calls_per_run": 6,
                                    "slot_timeout_seconds": 10,
                                    "run_timeout_seconds": 3600,
                                },
                            },
                            "participation": {"mode": "participation_first", "max_unresolved_operations": "unbounded"},
                            "schedule": {"poll_seconds": 120, "observation_max_age_seconds": 120, "retry_seconds": 10, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "mine": {
                            "mode": "active",
                            "participation": {"mode": "strict"},
                            "schedule": {"poll_seconds": 120, "observation_max_age_seconds": 120, "retry_seconds": 10, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "judge": {
                            "mode": "active",
                            "participation": {"mode": "participation_first", "max_unresolved_operations": "unbounded"},
                            "schedule": {"poll_seconds": 30, "observation_max_age_seconds": 120, "retry_seconds": 2, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                    }
                },
                with_origins=False,
            )
            # Pause Answer lane so live loop_active stays preserved without spawning stub harness;
            # Judge (unpaused, participation_first) exercises historical open-receipt tier + missing job streak 2.
            c19_lane_tok = run_json(cand, ["--config", str(c19_cfg), "lane", "show", "answer"], expect_ok=True)["data"]["desired"]["control_token"]
            run_json(cand, ["--config", str(c19_cfg), "lane", "pause", "answer", "--expected-control", c19_lane_tok], expect_ok=True)
            # Seed temporary completed epoch-700 Mine row so bootstrap `--once` never POSTs.
            con = sqlite3.connect(c19_st / "state.sqlite3")
            ctrl_gen_19 = con.execute("SELECT generation FROM control WHERE singleton=1").fetchone()[0]
            t19_boot = int(time.time())
            con.execute(
                """INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (199, 'mine', '700:bootstrap', ?, 'final', '{}', ?, ?, ?, 1)""",
                ("0" * 61 + "199", t19_boot - 20, t19_boot - 20, ctrl_gen_19),
            )
            con.commit()
            con.close()
            with c_lock:
                c_state["mode_a"] = "ok"
                c_state["challenge_epoch"] = 700
                c_state["challenge_answered"] = True
            run_json(cand, ["--config", str(c19_cfg), "run", "--once"], expect_ok=True)
            t19 = int(time.time())
            open_tx19 = "0" * 61 + "101"
            with c_lock:
                c_state["open_receipt_txid"] = open_tx19
                c_state["missing_job_id"] = "job-hist-missing-2"
            con = sqlite3.connect(c19_st / "state.sqlite3")
            auth_ep_19 = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()[0]
            db_id_19 = con.execute("SELECT database_id FROM authority WHERE singleton=1").fetchone()[0]
            # Stage 19a: Op 101 is a historical confirmed judge receipt with strict solver epoch 698
            # (< current 700, still inside the 4-epoch open settlement window) and no strict-lane
            # unresolved blocker yet (Op 199 is `final` for epoch 700 so strict Mine observes
            # `/challenge` without POSTing). Candidate must exercise real historical elective
            # deferral (+300s) and publish R1-07 historical-only `read_schedule` (R1-11).
            con.execute(
                """INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
                   VALUES (101, 'judge', 'tx-j-101-hist', NULL, ?, 'confirmed', '{"solver": {"epoch": 698, "kind": "judge"}}', 0, ?, ?, ?, 1, 1)""",
                (open_tx19, t19 - 1000, t19 - 1000, ctrl_gen_19),
            )
            con.execute(
                """INSERT OR REPLACE INTO read_state
                   (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight,
                    started_at, finished_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
                   VALUES ('judge', 'receipt', '101:1', 101, 1, 0, 0, 0, ?, ?, ?, 200, 0, 0, 0)""",
                (t19 - 200, t19 - 200, t19 - 200),
            )
            con.execute("UPDATE schedule SET next_at=? WHERE kind='answer'", (t19 + 3600,))
            con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('judge','mine')")
            con.commit()
            con.close()

            # Candidate live run observes authentic open receipt for Op 101 and defers recheck to +300s without a second hit.
            with c_lock:
                r19_before = c_state["receipt_hits"]
            c19_proc = subprocess.Popen(
                [cand, "--config", str(c19_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            def c19_receipt_committed():
                with c_lock:
                    if c_state["receipt_hits"] <= r19_before:
                        return False
                c_tmp = sqlite3.connect(c19_st / "state.sqlite3")
                row = c_tmp.execute(
                    "SELECT failures, last_success_at FROM read_state WHERE operation_id=101"
                ).fetchone()
                pol = c_tmp.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                c_tmp.close()
                if row is None or row[0] != 0 or (row[1] or 0) < t19 or pol is None:
                    return False
                rs = json.loads(pol[0]).get("read_schedule") or {}
                lanes = {l["lane"]: l for l in rs.get("lanes", []) if isinstance(l, dict) and "lane" in l}
                j = lanes.get("judge")
                recheck = j.get("earliest_historical_recheck_at") or 0 if j else 0
                return j is not None and (j.get("historical_count") or 0) >= 1 and recheck == row[1] + 301
            try:
                wait_until(c19_receipt_committed, 12.0, c19_proc, "case 19 candidate historical elective deferral (+301s tier-1) committed")
                # Verify R1-07 live: historical-only ordinary summary surfaces in `reads` without promoting `status` to `scheduled_idle`.
                c19_reads = run_json(cand, ["--config", str(c19_cfg), "reads"], expect_ok=True)["data"]
                rs_rows = {r["lane"]: r for r in c19_reads.get("read_schedule", []) if isinstance(r, dict) and "lane" in r}
                check("judge" in rs_rows and rs_rows["judge"].get("state") == "ordinary" and rs_rows["judge"].get("historical_count", 0) >= 1, f"case 19 reads missing historical-only ordinary judge entry: {rs_rows}")
                c19_con = sqlite3.connect(c19_st / "state.sqlite3")
                op101_last_ok = c19_con.execute("SELECT last_success_at FROM read_state WHERE operation_id=101").fetchone()[0]
                c19_con.close()
                recheck_ts = rs_rows["judge"].get("earliest_historical_recheck_at") or 0
                check(recheck_ts == op101_last_ok + 301, f"case 19 expected exact +301s tier-1 historical recheck ({op101_last_ok + 301}), got {recheck_ts}")
                c19_status = run_json(cand, ["--config", str(c19_cfg), "status"], expect_ok=True)["data"]
                check("observation_schedule" not in c19_status["work"]["judge"], f"case 19 historical-only judge promoted to scheduled_idle in status: {c19_status['work']['judge']}")
                # Wait past Judge's 2s retry cadence while live to confirm Op 101 stays deferred (zero re-poll).
                time.sleep(3.0)
                with c_lock:
                    check(c_state["receipt_hits"] == r19_before + 1, f"case 19 deferred Op 101 was re-polled during +300s deferral: {c_state['receipt_hits'] - r19_before} hits")
            finally:
                stop_clean(c19_proc, "case 19 candidate")

            con = sqlite3.connect(c19_st / "state.sqlite3")
            op101_after_c = con.execute("SELECT state, updated_at FROM operations WHERE id=101").fetchone()
            # Stage 19b: Seed missing-job streak 2 (Op 102), strict Mine blocker (Op 103), and live
            # AnswerLoop `loop_active` (Op 104) right before rollback to verify read-only inspection,
            # strict blocker preservation, and clean writer-takeover recovery on Prior.
            con.execute("DELETE FROM operations WHERE id=199")
            con.execute(
                """INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, next_at, created_at, updated_at, generation, revision, binding_revision)
                   VALUES (102, 'judge', 'tx-j-102-miss', 'job-hist-missing-2', NULL, 'queued', '{}', ?, ?, ?, ?, 1, 1),
                          (103, 'mine',  '700:strict-cur', 'job-cur-strict-700', NULL, 'queued', '{}', ?, ?, ?, ?, 1, 1)""",
                (
                    t19 + 3600, t19 - 900, t19 - 900, ctrl_gen_19,
                    t19 + 3600, t19 - 20, t19 - 20, ctrl_gen_19,
                ),
            )
            con.execute(
                """INSERT INTO operation_evidence (operation_id, policy, evidence, observed_at, safety_observed_at, resolution)
                   VALUES (102, ?, '{}', ?, ?, 'unknown')""",
                (
                    json.dumps({
                        "reconciliation": {
                            "binding_revision": 1,
                            "bound_since": t19 - 900,
                            "first_observed_at": t19 - 900,
                            "consecutive_404": 2,
                            "last_result_at": t19 - 60,
                            "last_status": 404,
                            "observer_authority_epoch": auth_ep_19,
                            "active_request_sequence": None,
                        }
                    }),
                    t19 - 60,
                    t19 - 60,
                ),
            )
            con.execute(
                """INSERT OR REPLACE INTO read_state
                   (owner, purpose, resource, operation_id, binding_revision, retired, failures, in_flight,
                    started_at, finished_at, last_success_at, status, local_next_at, server_not_before, retained_conservative_floor)
                   VALUES ('judge', 'job', '102:1', 102, 1, 0, 0, 0, ?, ?, NULL, 404, ?, 0, 0),
                          ('mine',  'job', '103:1', 103, 1, 0, 0, 0, ?, ?, ?, 200, ?, 0, 0)""",
                (
                    t19 - 60, t19 - 60, t19 + 3600,
                    t19 - 10, t19 - 10, t19 - 10, t19 + 3600,
                ),
            )
            op102_after_c = con.execute("SELECT state, job_id FROM operations WHERE id=102").fetchone()
            op103_after_c = con.execute("SELECT state, job_id FROM operations WHERE id=103").fetchone()
            con.execute(
                """INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (104, 'answer', '700:loop-700', NULL, NULL, 'loop_active', '{}', ?, ?, ?, 1)""",
                (t19 - 15, t19 - 15, ctrl_gen_19),
            )
            con.execute(
                """INSERT INTO answerloop_run
                   (operation_id, database_id, work_key, epoch, producer_revision, plan_json, plan_digest,
                    rubric_digest, run_deadline_at, status, created_at, updated_at)
                   VALUES (104, ?, '700:loop-700', 700, 'prod-rev-19', '{}', 'plan-d-19', 'rubric-d-19', ?, 'active', ?, ?)""",
                (db_id_19, t19 + 3600, t19 - 15, t19 - 15),
            )
            con.execute("UPDATE operations SET next_at=0 WHERE id=101")
            con.execute("UPDATE read_state SET local_next_at=0 WHERE operation_id=101")
            con.execute("DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'")
            con.commit()
            con.close()
            check(op101_after_c == ("confirmed", t19 - 1000), f"case 19 candidate mutated op 101 updated_at/state: {op101_after_c}")
            check(op102_after_c == ("queued", "job-hist-missing-2"), f"case 19 candidate mutated op 102: {op102_after_c}")
            check(op103_after_c == ("queued", "job-cur-strict-700"), f"case 19 candidate mutated op 103: {op103_after_c}")

            # Roll back to Prior: read-only commands keep live loop_active intact; writer takeover reconciles op 101
            # on original deadline and cleanly recovers interrupted loop_active without mutating op 102/103.
            for p_cmd in (
                ["--config", str(c19_cfg), "status"],
                ["--config", str(c19_cfg), "reads"],
                ["--config", str(c19_cfg), "recover", "triage"],
            ):
                run_json(prior, p_cmd, expect_ok=True)
            run_json(prior, ["--config", str(c19_cfg), "health", "--min-free-mib", "0"], expect_ok=None)
            con = sqlite3.connect(c19_st / "state.sqlite3")
            ro104 = con.execute("SELECT state FROM operations WHERE id=104").fetchone()
            ro_al104 = con.execute("SELECT status FROM answerloop_run WHERE operation_id=104").fetchone()
            con.close()
            check(ro104 == ("loop_active",) and ro_al104 == ("active",), f"case 19 prior read-only CLI mutated loop_active: {ro104} {ro_al104}")

            with c_lock:
                r19_before_prior = c_state["receipt_hits"]
            run_json(prior, ["--config", str(c19_cfg), "run", "--once"], expect_ok=True)
            with c_lock:
                r19_after_prior = c_state["receipt_hits"]
            check(r19_after_prior > r19_before_prior, f"case 19 prior did not reconcile op 101 on original deadline ({r19_before_prior}->{r19_after_prior})")
            con = sqlite3.connect(c19_st / "state.sqlite3")
            op102_after_p = con.execute("SELECT state, job_id FROM operations WHERE id=102").fetchone()
            op103_after_p = con.execute("SELECT state, job_id FROM operations WHERE id=103").fetchone()
            op104_after_p = con.execute("SELECT state FROM operations WHERE id=104").fetchone()
            al104_after_p = con.execute("SELECT status, stop_reason FROM answerloop_run WHERE operation_id=104").fetchone()
            con.execute("UPDATE operations SET next_at=0 WHERE id=101")
            con.execute("UPDATE read_state SET local_next_at=0 WHERE operation_id=101")
            con.execute("DELETE FROM schedule WHERE kind LIKE 'reconciliation:%'")
            con.commit()
            con.close()
            check(op102_after_p == ("queued", "job-hist-missing-2"), f"case 19 prior mutated op 102: {op102_after_p}")
            check(op103_after_p == ("queued", "job-cur-strict-700"), f"case 19 prior mutated op 103: {op103_after_p}")
            check(
                op104_after_p == ("prelaunch_failed",) and al104_after_p == ("aborted_error", "interrupted_recovery"),
                f"case 19 prior failed clean interrupted loop_active recovery: {op104_after_p} {al104_after_p}",
            )

            # Roll forward to Candidate: returns with empty runtime history cache (re-reads op 101 on original schedule).
            with c_lock:
                r19_before_rf = c_state["receipt_hits"]
            run_json(cand, ["--config", str(c19_cfg), "run", "--once"], expect_ok=True)
            with c_lock:
                r19_after_rf = c_state["receipt_hits"]
                check(c_state["post_hits"] == 0, f"case 19 unexpected POST replay: {c_state['post_hits']}")
            check(r19_after_rf > r19_before_rf, f"case 19 candidate roll-forward did not start with empty history cache ({r19_before_rf}->{r19_after_rf})")
            print(
                f"PASS [19/22]: bidirectional {c_lbl}<->{p_lbl} historical open-receipt tier, missing-job streak 2, "
                f"strict blocker & live loop_active preservation (0 replays, empty candidate history cache on roll-forward)"
            )

            # ------------------------------------------------------------------
            # Case 20: Crash/pressure rollback (20a paired quiet grant poll>age + SIGKILL before wake,
            # 20b header restriction + in-flight probe SIGKILL recovery, 20c prior raw-text
            # runtime_policy_digest fail-closed check on out-of-band sibling change).
            # ------------------------------------------------------------------
            c20_dir, c20_cfg, c20_st = init_c_fixture(
                "c20-crash",
                f"c20{run_tag[:8]}",
                {
                    "capabilities": {
                        "answer": {
                            "mode": "active",
                            "schedule": {"poll_seconds": 210, "observation_max_age_seconds": 120, "jitter_seconds": 0},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "mine": {
                            "mode": "active",
                            "schedule": {"poll_seconds": 210, "observation_max_age_seconds": 120, "jitter_seconds": 0, "each_epoch": True},
                            "timeouts": {"read_http_seconds": 5},
                        },
                        "judge": {"mode": "off"},
                    }
                },
                with_origins=False,
            )
            # Seed epoch-700 completed Mine row before bootstrap `--once` so Mine never POSTs.
            con = sqlite3.connect(c20_st / "state.sqlite3")
            ctrl_gen_20 = con.execute("SELECT generation FROM control WHERE singleton=1").fetchone()[0]
            t20_boot = int(time.time())
            con.execute(
                """INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (2002, 'mine', '700:bootstrap', ?, 'final', '{}', ?, ?, ?, 1)""",
                ("0" * 60 + "2002", t20_boot - 15, t20_boot - 15, ctrl_gen_20),
            )
            con.commit()
            con.close()
            with c_lock:
                c_state["mode_a"] = "ok"
                c_state["challenge_epoch"] = 700
                c_state["challenge_answered"] = True
            run_json(cand, ["--config", str(c20_cfg), "run", "--once"], expect_ok=True)
            con = sqlite3.connect(c20_st / "state.sqlite3")
            fp_20 = con.execute("SELECT fingerprint FROM lane_observations WHERE lane='answer'").fetchone()[0]
            t20 = int(time.time())
            con.execute("UPDATE operations SET work_key=? WHERE id=2002", (f"700:{fp_20}",))
            con.execute(
                """INSERT INTO operations (id, kind, work_key, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (2001, 'answer', ?, ?, 'final', '{}', ?, ?, ?, 1)""",
                (f"700:{fp_20}", "0" * 60 + "2001", t20 - 15, t20 - 15, ctrl_gen_20),
            )
            con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('answer','mine')")
            con.execute("UPDATE read_state SET local_next_at=0 WHERE purpose='discovery'")
            con.commit()
            con.close()

            # 20a: Start live candidate -> wait for paired quiet grant (wake_at > evidence_until) -> SIGKILL before wake.
            c20_proc = subprocess.Popen(
                [cand, "--config", str(c20_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                def c20_paired_grant():
                    try:
                        c_con = sqlite3.connect(c20_st / "state.sqlite3")
                        row = c_con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                        c_con.close()
                    except sqlite3.Error:
                        return None
                    if not row or not row[0]:
                        return None
                    rs = (json.loads(row[0]) or {}).get("read_schedule") or {}
                    lanes = {l["lane"]: l for l in rs.get("lanes", []) if isinstance(l, dict) and "lane" in l}
                    ans = lanes.get("answer")
                    mine = lanes.get("mine")
                    if (
                        ans and mine
                        and ans.get("paired") is True and mine.get("paired") is True
                        and ans.get("wake_at") is not None
                        and ans["wake_at"] == mine.get("wake_at")
                        and ans["wake_at"] > ans.get("evidence_until", 0)
                    ):
                        return ans
                    return None

                grant20 = wait_until(c20_paired_grant, 15.0, c20_proc, "case 20a paired quiet grant")
            finally:
                # Crash abruptly via SIGKILL before wake_at!
                if c20_proc.poll() is None:
                    c20_proc.kill()
                    c20_proc.wait(timeout=5)

            # Simulate expired evidence after crash before wake_at: neither binary grants stale scheduled_idle exemption.
            t20_crash = int(time.time())
            con = sqlite3.connect(c20_st / "state.sqlite3")
            con.execute("UPDATE runtime_state SET observed_at=? WHERE singleton=1", (t20_crash - 200,))
            con.execute("UPDATE lane_observations SET observed_at=?", (t20_crash - 200,))
            durable_sched_before = con.execute("SELECT kind, next_at FROM schedule WHERE kind IN ('answer','mine') ORDER BY kind").fetchall()
            con.commit()
            con.close()
            check(len(durable_sched_before) == 2 and all(r[1] > 0 for r in durable_sched_before), f"case 20a missing durable schedule: {durable_sched_before}")
            c20_hl_c = run_json(cand, ["--config", str(c20_cfg), "health", "--min-free-mib", "0"], expect_ok=None)["data"]
            c20_hl_p = run_json(prior, ["--config", str(c20_cfg), "health", "--min-free-mib", "0"], expect_ok=None)["data"]
            check(
                "scheduled_idle" not in c20_hl_c["components"]["answer"].get("reasons", [])
                and c20_hl_c["work"]["answer"].get("observation_schedule") is None
                and c20_hl_c["healthy"] is False,
                f"case 20a candidate granted stale scheduled_idle after crash: {c20_hl_c['components']['answer']} {c20_hl_c['work']['answer'].get('observation_schedule')}",
            )
            check(c20_hl_p["healthy"] is False, f"case 20a prior reported healthy on crashed stale state: {c20_hl_p}")

            # When legally due, both prior and candidate re-read cleanly with zero replay.
            for bin_path, lbl in ((prior, "prior"), (cand, "cand")):
                con = sqlite3.connect(c20_st / "state.sqlite3")
                con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('answer','mine')")
                con.execute("UPDATE read_state SET local_next_at=0 WHERE purpose='discovery'")
                con.commit()
                con.close()
                with c_lock:
                    ch_b = c_state["challenge_hits_a"]
                run_json(bin_path, ["--config", str(c20_cfg), "run", "--once"], expect_ok=True)
                with c_lock:
                    check(c_state["challenge_hits_a"] > ch_b, f"case 20a {lbl} did not re-read when legally due")

            # 20b: Header restriction ingestion + mid-flight probe SIGKILL recovery (no leaked ownership/cooldown).
            con = sqlite3.connect(c20_st / "state.sqlite3")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('answer','mine')")
            con.execute("UPDATE read_state SET local_next_at=0 WHERE purpose='discovery'")
            con.commit()
            con.close()
            with c_lock:
                c_state["mode_a"] = "rate_limit_429"
            # Observe a real restricted flight before rollback. N-1 validates the
            # stored activity strictly, so extra counters belong outside it.
            c20_limit = subprocess.Popen(
                [cand, "--config", str(c20_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                def restriction_visible():
                    with sqlite3.connect(c20_st / "state.sqlite3") as db:
                        row = db.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                    counts = (json.loads(row[0]).get("restriction_counts") or {}) if row else {}
                    return (counts.get("window_15m") or {}).get("server_minimum", 0) > 0

                wait_until(restriction_visible, 15.0, c20_limit, "case 20b live restriction telemetry")
                args20 = ["--config", str(c20_cfg), "reads"]
                current = run_json(cand, args20, expect_ok=True)["data"]["request_activity"]
                legacy = run_json(prior, args20, expect_ok=True)["data"]["request_activity"]
                counts = current["restrictions"]["window_15m"]
                check(counts == {"server_minimum": 1, "malformed_retry_after": 0, "bare_429": 0},
                      f"case 20b expected one physical server minimum: {counts}")
                check(legacy["window_15m"] == current["window_15m"],
                      "case 20b prior lost candidate activity alongside restriction telemetry")
            finally:
                stop_clean(c20_limit, "case 20b candidate rate limit")
            con = sqlite3.connect(c20_st / "state.sqlite3")
            r20_rows = con.execute("SELECT not_before FROM request_restrictions").fetchall()
            con.close()
            check(r20_rows and max(r[0] for r in r20_rows) > int(time.time()) + 50, f"case 20b header 429 restriction not persisted: {r20_rows}")
            with c_lock:
                c_state["mode_a"] = "ok"
                ch_b_rest = c_state["challenge_hits_a"]
            run_json(prior, ["--config", str(c20_cfg), "run", "--once"], expect_ok=True)
            with c_lock:
                check(c_state["challenge_hits_a"] == ch_b_rest, "case 20b prior bypassed candidate-ingested 429 restriction")

            # Clear restriction, drive live candidate through 2 transport outages into a genuine
            # `Open -> HalfOpen` recovery probe (R1-11), hold that probe at the barrier, verify
            # `probe_in_flight=true` in runtime telemetry, then SIGKILL mid-probe.
            c20_raw_cfg = c20_cfg.read_text()
            c20_cfg.write_text(
                c20_raw_cfg
                .replace("poll_seconds = 210", "poll_seconds = 5")
                .replace("observation_max_age_seconds = 120", "observation_max_age_seconds = 10")
                .replace("discovery_retry_seconds = 30", "discovery_retry_seconds = 2")
                .replace("retry_seconds = 120", "retry_seconds = 2")
            )
            con = sqlite3.connect(c20_st / "state.sqlite3")
            con.execute("DELETE FROM request_restrictions")
            con.execute("UPDATE schedule SET next_at=0 WHERE kind IN ('answer','mine')")
            con.execute("UPDATE read_state SET local_next_at=0, failures=0, last_failure_at=NULL WHERE purpose='discovery'")
            con.commit()
            con.close()
            c_state["hold_entered"].clear()
            c_state["hold_release"].clear()
            with c_lock:
                ch_20b_start = c_state["challenge_hits_a"]
                c_state["mode_a"] = "edge_502"
                c_state["hold_challenge"] = False
            c20_probe_proc = subprocess.Popen(
                [cand, "--config", str(c20_cfg), "run"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                # Wait for 2 failures to open the circuit breaker (`Suspect` -> `Open`, 15s base cooldown).
                def c20b_breaker_opened():
                    with c_lock:
                        if c_state["challenge_hits_a"] < ch_20b_start + 2:
                            return False
                    c_tmp = sqlite3.connect(c20_st / "state.sqlite3")
                    pol = c_tmp.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                    c_tmp.close()
                    if pol is None:
                        return False
                    ra = json.loads(pol[0]).get("request_activity") or {}
                    pr = ra.get("pressure") or {}
                    return pr.get("aggregate_open") is True or "challenge" in (pr.get("open_classes") or [])
                wait_until(c20b_breaker_opened, 18.0, c20_probe_proc, "case 20b live breaker opened after 2 outages")
                # Arm barrier for the genuine HalfOpen recovery probe once cooldown elapses (~15-18s).
                with c_lock:
                    c_state["mode_a"] = "ok"
                    c_state["hold_challenge"] = True
                check(c_state["hold_entered"].wait(timeout=26.0), "case 20b candidate did not enter held HalfOpen recovery probe")
                # Confirm the held request is an authentic `HalfOpen` probe (`probe_in_flight == True`)
                # recorded in live `runtime_policy.request_activity.pressure` right before `SIGKILL` (P2-06).
                def c20b_probe_in_flight():
                    c_tmp = sqlite3.connect(c20_st / "state.sqlite3")
                    pol = c_tmp.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
                    c_tmp.close()
                    if pol is None:
                        return False
                    pr = (json.loads(pol[0]).get("request_activity") or {}).get("pressure") or {}
                    return pr.get("probe_in_flight") is True
                wait_until(c20b_probe_in_flight, 5.0, c20_probe_proc, "case 20b live HalfOpen probe_in_flight=true before SIGKILL")
                with c_lock:
                    check(c_state["challenge_hits_a"] >= ch_20b_start + 3, f"case 20b expected >=3 hits (2 outages + HalfOpen probe), got {c_state['challenge_hits_a'] - ch_20b_start}")
            finally:
                if c20_probe_proc.poll() is None:
                    c20_probe_proc.kill()
                    c20_probe_proc.wait(timeout=5)
                with c_lock:
                    c_state["mode_a"] = "ok"
                    c_state["hold_challenge"] = False
                c_state["hold_release"].set()

            # Preserve an exact copy of the crash-produced state directory right after SIGKILL,
            # run prior FIRST on the untouched canonical state_dir (zero SQLite or config
            # edits), then restore the exact crash image at the canonical path and run candidate.
            c20_st_crash_img = c20_dir / "state_crash_img"
            shutil.copytree(c20_st, c20_st_crash_img)
            try:
                with c_lock:
                    ch_b = c_state["challenge_hits_a"]
                run_json(prior, ["--config", str(c20_cfg), "run", "--once"], expect_ok=True)
                with c_lock:
                    check(c_state["challenge_hits_a"] > ch_b, "case 20b prior failed to recover directly from untampered SIGKILL crash image")
                shutil.rmtree(c20_st)
                shutil.copytree(c20_st_crash_img, c20_st)
                os.chmod(c20_st, 0o700)
                with c_lock:
                    ch_b = c_state["challenge_hits_a"]
                run_json(cand, ["--config", str(c20_cfg), "run", "--once"], expect_ok=True)
                with c_lock:
                    check(c_state["challenge_hits_a"] > ch_b, "case 20b cand failed to recover directly from untampered SIGKILL crash image")
            finally:
                c20_cfg.write_text(c20_raw_cfg)
                shutil.rmtree(c20_st_crash_img, ignore_errors=True)

            # 20c: Confirm prior raw-text runtime_policy_digest fails closed if out-of-band siblings change.
            t20c = int(time.time())
            con = sqlite3.connect(c20_st / "state.sqlite3")
            con.execute(
                """INSERT INTO operations (id, kind, work_key, job_id, txid, state, request, created_at, updated_at, generation, revision)
                   VALUES (2099, 'mine', '500:unbound-hist', NULL, NULL, 'unknown', '{"solver": {"epoch": 500, "kind": "mine"}}', ?, ?, ?, 1)""",
                (t20c - 86400, t20c - 86400, ctrl_gen_20),
            )
            pol20_row = con.execute("SELECT policy FROM runtime_policy WHERE singleton=1").fetchone()
            check(pol20_row is not None and pol20_row[0], "case 20c missing runtime_policy row")
            pol20_obj = json.loads(pol20_row[0])
            pol20_obj["read_schedule"] = {"schema": 1, "sampled_at": t20c - 5, "lanes": []}
            con.execute("UPDATE runtime_policy SET policy=? WHERE singleton=1", (json.dumps(pol20_obj),))
            con.commit()
            con.close()
            dry20 = run_json(
                prior,
                ["--config", str(c20_cfg), "recover", "ack", "--bucket", "historical_unbound_unacknowledged", "--dry-run"],
                expect_ok=True,
            )["data"]
            check(dry20.get("selected_count", 0) >= 1, f"case 20c dry-run did not select historical unbound op: {dry20}")

            # Hold exclusive flock on c20_dir so prior completes preselect (capturing raw runtime_policy_digest),
            # then blocks on DirectoryLock while we mutate ONLY the out-of-band `read_schedule` sibling.
            dir_fd = os.open(str(c20_dir), os.O_RDONLY)
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX)
                p20c = subprocess.Popen(
                    [prior, "--json", "--config", str(c20_cfg), "recover", "ack", "--bucket", "historical_unbound_unacknowledged"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                time.sleep(0.8)
                con = sqlite3.connect(c20_st / "state.sqlite3")
                pol20_obj["read_schedule"] = {"schema": 1, "sampled_at": t20c, "lanes": []}
                con.execute("UPDATE runtime_policy SET policy=? WHERE singleton=1", (json.dumps(pol20_obj),))
                con.commit()
                con.close()
            finally:
                fcntl.flock(dir_fd, fcntl.LOCK_UN)
                os.close(dir_fd)

            out20c, err20c = p20c.communicate(timeout=15)
            env20c = json.loads((out20c.strip() or err20c.strip()))
            check(
                p20c.returncode != 0 and env20c.get("ok") is False,
                f"case 20c prior recover ack did NOT fail closed on out-of-band runtime_policy sibling change: rc={p20c.returncode} env={env20c}",
            )
            con = sqlite3.connect(c20_st / "state.sqlite3")
            ev20_after_fail = con.execute("SELECT policy FROM operation_evidence WHERE operation_id=2099").fetchone()
            con.close()
            check(
                ev20_after_fail is None or (ev20_after_fail[0] is None) or ("operator_acknowledged_at" not in ev20_after_fail[0]),
                f"case 20c failed-closed recover ack mutated op 2099: {ev20_after_fail}",
            )

            # Clean retry with no concurrent sibling change succeeds.
            ack20_ok = run_json(
                prior,
                ["--config", str(c20_cfg), "recover", "ack", "--bucket", "historical_unbound_unacknowledged"],
                expect_ok=True,
            )["data"]
            check(ack20_ok.get("applied", 0) >= 1, f"case 20c clean retry did not apply ack: {ack20_ok}")
            with c_lock:
                check(c_state["post_hits"] == 0, f"case 20 unexpected POST replay: {c_state['post_hits']}")
            print(
                f"PASS [20/22]: bidirectional {c_lbl}<->{p_lbl} crash/pressure rollback "
                f"(paired quiet grant SIGKILL before wake, 429 restriction + mid-flight SIGKILL recovery, {p_lbl} raw-text runtime_policy_digest fail-closed verified)"
            )

        def _run_c21_22(base: Path):
            def spool(binary, directory, command, *argv, error=None, ok=True):
                result = run_json(
                    binary, ["spool", command, "--spool-dir", str(directory), *argv],
                    expect_ok=ok and error is None,
                )
                if error:
                    check(result["error"]["code"] == error, f"expected {error}: {result}")
                    return
                check(result["type"] == f"spool_{command}", f"unexpected spool receipt: {result}")
                return result["data"]

            def hardening(directory, rid, foreign_proof):
                secret = base / "spool-webhook.secret"
                secret.write_text("ab" * 32 + "\n")
                secret.chmod(0o600)
                for path, error in (
                    (foreign_proof, "spool_claim_file_exists"),
                    (secret, "spool_claim_file_protected"),
                ):
                    original = path.read_bytes()
                    spool(cand, directory, "claim", rid, "--claim-file", str(path), error=error)
                    check(path.read_bytes() == original and not (directory / "claims" / rid).exists(),
                          f"case 22: refused claim mutated {path.name} or published a claim")

                missing = "11111111-1111-4111-8111-111111111111"
                for target, error in ((missing, "spool_request_missing"), (rid, "spool_abandon_refused")):
                    spool(cand, directory, "abandon", target, "--confirm", error=error)
                    check(not (directory / "tombstones" / target).exists(), "case 22: spurious abandonment")

                index = directory / "index" / f"{rid}.json"
                original = index.read_bytes()
                index.write_bytes(b"{")
                try:
                    for command in ("list", "poll", "health"):
                        report = spool(cand, directory, command, ok=command != "poll")
                        check(report["corrupt_entries"] >= 1, f"case 22: {command} hid corrupt index: {report}")
                        if command == "poll":
                            check(report["action"] == "corrupt", f"case 22: corrupt poll looked idle: {report}")
                finally:
                    index.write_bytes(original)

                keep = directory / ".tmp" / "operator.tmp"
                staged = directory / ".tmp" / ".req-1-1-0123456789abcdef.tmp"
                for path in (keep, staged):
                    path.write_bytes(b"old")
                    os.utime(path, (1, 1))
                gc = spool(cand, directory, "gc")
                check(gc["pruned_tmp"] == 1 and not staged.exists() and keep.read_bytes() == b"old",
                      f"case 22: GC did not distinguish staging from operator files: {gc}")
                keep.unlink()

            def publish(case, owner, worker, policy, foreign_proof=None):
                directory = base / f"spool{case}"
                settings = ("--preset", "polling", "--min-budget-seconds", "30",
                            "--min-claim-seconds", "10", "--slot-on-timeout", policy)
                meta = spool(owner, directory, "init", *settings)["meta"]
                original = (directory / "spool.json").read_bytes()
                check(meta["format_version"] == 1 and json.loads(original) == meta, f"case {case}: {meta}")
                for binary in (worker, owner):
                    check(spool(binary, directory, "init", *settings)["meta"] == meta
                          and (directory / "spool.json").read_bytes() == original,
                          f"case {case}: spool init changed metadata")

                _, cfg, state = init_c_fixture(f"spool{case}", f"s{case}{run_tag[:8]}", {
                    "capabilities": {
                        "answer": {
                            "mode": "active",
                            "timeouts": {"model_seconds": 120},
                            "preparation": {"max_attempts_per_work": 1},
                            "model": {
                                "harness": "spool", "executable": None, "provider": None,
                                "model": "drill/answer", "reasoning": "off",
                                "core_guidance_file": "answer-core.md",
                                "spool": {
                                    "dir": str(directory), "context_isolation": "procedural",
                                    "tool_isolation": "none", "credential_separation": "none",
                                },
                            },
                        },
                        "judge": {"mode": "off"}, "mine": {"mode": "off"},
                    },
                })
                selector = ["--config", str(cfg)]
                for writer, reader, action in ((owner, worker, "pause"), (worker, owner, "resume")):
                    run_json(writer, selector + ["config", "check"], expect_ok=True)
                    run_json(writer, selector + [action], expect_ok=True)
                    status = run_json(reader, selector + ["status"], expect_ok=True)["data"]
                    check(status["initialized"] and status["paused"] == (action == "pause"),
                          f"case {case}: journal did not preserve {action}")
                con = sqlite3.connect(state / "state.sqlite3")
                try:
                    check(con.execute("SELECT version FROM control WHERE singleton=1").fetchone() == (5,),
                          f"case {case}: journal format changed")
                finally:
                    con.close()

                with c_lock:
                    c_state["challenge_answered"] = False
                proof = base / f"proof{case}"
                with subprocess.Popen([owner, *selector, "run"], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.PIPE, text=True) as proc:
                    try:
                        request = wait_until(lambda: next((directory / "requests").glob("*.json"), None),
                                             10, proc, f"case {case}: spool publication", 0.05)
                        rid = request.stem
                        digest = sha256_file(str(request))
                        if foreign_proof is not None:
                            hardening(directory, rid, foreign_proof)
                        listing = spool(worker, directory, "list")
                        item, = listing["requests"]
                        poll = spool(worker, directory, "poll")
                        health = spool(worker, directory, "health")
                        check(item["request_id"] == poll["request_id"] == rid
                              and item["task"] == poll["task"] == "answer"
                              and item["payload_sha256"] == digest and poll["action"] == "wake"
                              and health["active_requests"] == 1 and health["active_claims"] == 0
                              and health["corrupt_entries"] == 0 and health["spool_id"] == meta["spool_id"],
                              f"case {case}: inconsistent request discovery: {listing} {poll} {health}")
                        claim = spool(worker, directory, "claim", rid, "--claim-file", str(proof))
                        shown = spool(worker, directory, "show", rid, "--claim-file", str(proof))
                        check(claim["payload_sha256"] == digest and shown == json.loads(request.read_bytes()),
                              f"case {case}: claim did not bind the published payload")
                        if case == 22:
                            spool(prior, directory, "fail", rid, "--claim-file", str(proof))
                            wait_until(lambda: (directory / "tombstones" / rid).exists() and not request.exists(),
                                       5, proc, "case 22: candidate collection", 0.05)
                    finally:
                        proc.kill()
                        proc.wait(timeout=5)
                return directory, original, rid, digest, proof

            def verify_receipt(fixture, replay_binary, command, status, *extra):
                directory, original, rid, digest, proof = fixture
                response = directory / "responses" / f"{rid}.json"
                tomb = directory / "tombstones" / rid
                record = json.loads(response.read_bytes())
                receipt = json.loads(tomb.read_bytes())
                check(record["request_id"] == rid and receipt["task"] == "answer"
                      and receipt["status"] == status and receipt["payload_sha256"] == record["payload_sha256"] == digest
                      and receipt["response_sha256"] == record["response_sha256"],
                      f"spool response/tombstone binding failed for {rid}: {receipt}")
                args = (rid, "--claim-file", str(proof))
                replay = spool(replay_binary, directory, command, *args, *extra)
                check(replay["response_sha256"] == record["response_sha256"], f"replay digest changed: {rid}")
                conflict = base / "conflict.txt"
                conflict.write_text("conflicting response")
                spool(replay_binary, directory, "respond", *args, "--response-file", str(conflict),
                      error="spool_response_conflict")
                listing = spool(prior, directory, "list")
                repair = spool(prior, directory, "repair")
                gc = spool(prior, directory, "gc")
                health = spool(prior, directory, "health")
                meta = json.loads(original)
                check(not listing["requests"] and listing["active_claimed"] == 0
                      and repair["terminalized_responses"] == 0 and gc["retained_tombstones"] == 1
                      and health["active_requests"] == health["active_claims"] == health["corrupt_entries"] == 0
                      and health["format_version"] == 1 and health["spool_id"] == meta["spool_id"]
                      and health["profile_digest"] == meta["profile_digest"]
                      and (directory / "spool.json").read_bytes() == original
                      and json.loads(response.read_bytes()) == record and json.loads(tomb.read_bytes()) == receipt,
                      f"prior failed to preserve terminal spool {rid}: {listing} {repair} {gc} {health}")

            # Keep the first claim outstanding until the second spool refuses its proof.
            first = publish(21, prior, cand, "free")
            directory, _, rid, _, proof = first
            spool(cand, directory, "repair")
            check(spool(cand, directory, "health")["active_claims"] == 1,
                  "case 21: repair discarded an unexpired claim after waiter SIGKILL")
            second = publish(22, cand, prior, "hold", proof)
            artifact = base / "answer.txt"
            artifact.write_text("Alpha, beta and gamma form a sequence.")
            spool(cand, directory, "respond", rid, "--claim-file", str(proof), "--response-file", str(artifact))
            verify_receipt(first, prior, "respond", "late", "--response-file", str(artifact))
            print(f"PASS [21/22]: {p_lbl}->{c_lbl} spool format 1, format-5 journal, dead-waiter repair and late response replay")
            verify_receipt(second, cand, "fail", "done")
            with c_lock:
                check(c_state["post_hits"] == 0, "spool drill unexpectedly submitted an answer")
            print(f"PASS [22/22]: {c_lbl}->{p_lbl} spool format 1, proof and secret protection, abandon refusal, corrupt index, safe GC and live collection")

        try:
            if run_17_18:
                _run_c17_18()
            if run_19_22:
                _run_c19_20()
                with tempfile.TemporaryDirectory(prefix=f"agmi-spool-{run_tag}-", dir=Path.home()) as spools:
                    _run_c21_22(Path(spools))
        finally:
            c_srv_a.shutdown()
            c_srv_b.shutdown()


if __name__ == "__main__":
    main()
