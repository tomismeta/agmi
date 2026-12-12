#!/usr/bin/env python3
import argparse
import hashlib
import http.server
import json
import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PRIOR_V044 = {
    "package_version": "0.4.4",
    "commit": "af2119289a794b130df20dcf2b9d4731d6fd23c9",
    "target": "x86_64-unknown-linux-musl",
    "journal_schema": "5",
    "update_protocol": "1",
    "source_dirty": "clean",
    "binary_sha256": "a92035f7c2aafb2f6f8609915db9897765eb8637d56afcca84a8dd9f4bc75c68",
}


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


def validate_binaries(
    prior_arg: str,
    prior_sha_arg: str | None,
    cand_arg: str,
    cand_sha_arg: str | None,
    allow_rehearsal: bool,
):
    pinned_alias = prior_arg == "v0.4.4"
    if pinned_alias:
        env_prior = os.environ.get("AGMI_PRIOR_BIN")
        if not env_prior:
            raise SystemExit("--prior v0.4.4 requires AGMI_PRIOR_BIN pointing to the verified v0.4.4 binary")
        prior_path = Path(env_prior)
        expected_prior_sha = PRIOR_V044["binary_sha256"]
    else:
        prior_path = Path(prior_arg)
        expected_prior_sha = (prior_sha_arg or os.environ.get("AGMI_PRIOR_SHA256") or "").strip().lower()
        if not expected_prior_sha:
            raise SystemExit("explicit --prior path requires --prior-sha256 or AGMI_PRIOR_SHA256")

    cand_path = Path(cand_arg)
    for label, p in (("prior", prior_path), ("candidate", cand_path)):
        if not p.is_file() or p.is_symlink():
            raise SystemExit(f"{label} binary must be an existing regular non-symlink file: {p}")

    prior_sha = sha256_file(str(prior_path))
    if prior_sha != expected_prior_sha.lower():
        raise SystemExit(f"prior binary SHA-256 mismatch: expected {expected_prior_sha}, got {prior_sha}")

    cand_sha = sha256_file(str(cand_path))
    if cand_sha_arg and cand_sha != cand_sha_arg.lower():
        raise SystemExit(f"candidate binary SHA-256 mismatch: expected {cand_sha_arg}, got {cand_sha}")

    if prior_sha == cand_sha:
        raise SystemExit("prior and candidate binaries have identical SHA-256 digests")

    prior_m = parse_manifest(str(prior_path))
    cand_m = parse_manifest(str(cand_path))

    if prior_m.get("journal_schema") != "5" or cand_m.get("journal_schema") != "5":
        raise SystemExit(f"expected journal_schema=5 on both binaries: prior={prior_m} cand={cand_m}")
    if prior_m.get("update_protocol") != "1" or cand_m.get("update_protocol") != "1":
        raise SystemExit(f"expected update_protocol=1 on both binaries: prior={prior_m} cand={cand_m}")
    if prior_m.get("package_version") == cand_m.get("package_version") and prior_m.get("commit") == cand_m.get("commit"):
        raise SystemExit(
            f"prior and candidate share identical version and commit: {prior_m.get('package_version')}@{prior_m.get('commit')}"
        )

    rehearsal = False
    if pinned_alias:
        for field in ("package_version", "commit", "target", "source_dirty"):
            if prior_m.get(field) != PRIOR_V044[field]:
                raise SystemExit(
                    f"prior v0.4.4 manifest mismatch on {field}: expected {PRIOR_V044[field]!r}, got {prior_m.get(field)!r}"
                )
    else:
        if prior_m.get("profile") != "release" or prior_m.get("source_dirty") != "clean":
            if not allow_rehearsal:
                raise SystemExit(
                    f"non-release/dirty prior binary requires --allow-rehearsal (profile={prior_m.get('profile')}, source_dirty={prior_m.get('source_dirty')})"
                )
            rehearsal = True
        if prior_m.get("target") != PRIOR_V044["target"]:
            if not allow_rehearsal:
                raise SystemExit(
                    f"non-Linux-musl prior target {prior_m.get('target')!r} requires --allow-rehearsal"
                )
            rehearsal = True

    return {
        "prior_path": str(prior_path),
        "cand_path": str(cand_path),
        "prior_sha": prior_sha,
        "cand_sha": cand_sha,
        "prior_manifest": prior_m,
        "cand_manifest": cand_m,
        "mode": "rehearsal" if rehearsal else "release_acceptance",
    }


def run_json(binary: str, args: list[str], expect_ok=None):
    res = subprocess.run([binary, "--json"] + args, capture_output=True, text=True)
    out = res.stdout.strip()
    if not out:
        raise AssertionError(
            f"{binary} {args} produced empty stdout; rc={res.returncode} stderr={res.stderr}"
        )
    env = json.loads(out)
    assert env.get("schema") == "agmi.cli.v1", f"unexpected schema: {env}"
    if expect_ok is not None:
        assert env.get("ok") == expect_ok, f"expected ok={expect_ok} for {binary} {args}: {env}"
    return env


def stop_clean(proc: subprocess.Popen, label: str):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=10)
    stderr = proc.stderr.read() if proc.stderr else ""
    assert rc == 0, f"{label} exited with rc={rc}: {stderr}"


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
    ap.add_argument("--prior-label", default="prior")
    ap.add_argument("--candidate-label", default="candidate")
    ap.add_argument("--allow-rehearsal", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    return ap.parse_args()


def main():
    args = parse_args()
    info = validate_binaries(
        args.prior,
        args.prior_sha256,
        args.candidate,
        args.candidate_sha256,
        args.allow_rehearsal,
    )
    if args.verify_only:
        print(json.dumps(info, indent=2))
        return

    cand = info["cand_path"]
    prior = info["prior_path"]
    p_lbl = args.prior_label
    c_lbl = args.candidate_label
    run_tag = secrets.token_hex(8)
    print(
        f"ROLLBACK_DRILL mode={info['mode']} prior={info['prior_manifest']['package_version']}@{info['prior_manifest']['commit'][:12]} "
        f"candidate={info['cand_manifest']['package_version']}@{info['cand_manifest']['commit'][:12]} tag={run_tag}"
    )

    with tempfile.TemporaryDirectory(prefix=f"agmi-rollback-drill-{run_tag}-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        raw_cfg_path = root / "unmodified-config.toml"
        cfg = root / "config.toml"
        state_dir = root / "state"
        cred = root / "key"
        cred.write_text("pk_test_rollback_key_1234567890\n")
        os.chmod(cred, 0o600)

        env = run_json(cand, ["--config", str(raw_cfg_path), "config", "init"], expect_ok=True)
        assert env["data"]["created"] is True
        raw_cfg = raw_cfg_path.read_text()
        assert "permit_ttl_seconds" not in raw_cfg
        untouched_chk = run_json(prior, ["--config", str(raw_cfg_path), "config", "check"])
        assert untouched_chk["schema"] == "agmi.cli.v1"
        if untouched_chk["ok"]:
            assert untouched_chk["data"].get("valid") is True
        else:
            code = (untouched_chk.get("error") or {}).get("code")
            assert code in ("config_invalid", "admin_guidance_missing", "config_missing"), untouched_chk
        print(
            f"PASS [1a/9]: {p_lbl} config check handled untouched {c_lbl} onboarding config "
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

        chk_prior = run_json(prior, ["--config", str(cfg), "config", "check"], expect_ok=True)
        assert chk_prior["data"]["valid"] is True
        print(f"PASS [1b/9]: {p_lbl} config check accepts configured operational fixture from {c_lbl}")

        run_json(cand, ["--config", str(cfg), "pause"], expect_ok=True)
        db_path = state_dir / "state.sqlite3"
        assert db_path.is_file()

        now = int(time.time())
        con = sqlite3.connect(db_path)
        cur = con.cursor()
        fmt = cur.execute("SELECT version FROM control WHERE singleton = 1").fetchone()[0]
        assert fmt == 5, f"expected journal format 5, got {fmt}"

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
        assert ack["data"]["state"] == "unknown"
        assert ack["data"]["ledger_mutated"] is False
        assert ack["data"]["replay_authorized"] is False
        print(f"PASS [2/9]: {c_lbl} populated format-5 journal with pending telemetry, confirmed, and recover ack")

        st_prior = run_json(prior, ["--config", str(cfg), "status"], expect_ok=True)
        assert st_prior["data"]["initialized"] is True and st_prior["data"]["paused"] is True
        h_prior = run_json(prior, ["--config", str(cfg), "health", "--min-free-mib", "0"])
        assert h_prior["type"] == "health" and "healthy" in h_prior["data"]
        d_prior = run_json(prior, ["--config", str(cfg), "doctor"])
        assert d_prior["type"] == "doctor"
        ops_prior = run_json(prior, ["--config", str(cfg), "operations", "list"], expect_ok=True)
        assert {row["operation_id"] for row in ops_prior["data"]["operations"]} == {10, 11, 12}
        logs_prior = run_json(prior, ["--config", str(cfg), "logs"], expect_ok=True)
        assert "operator_uncertainty_acknowledged" in [row["event"] for row in logs_prior["data"]]
        print(f"PASS [3/9]: {p_lbl} status/health/doctor/operations/logs cleanly read {c_lbl} format-5 journal")

        st_cand = run_json(cand, ["--config", str(cfg), "status", "--verbose"], expect_ok=True)
        assert "acknowledged_historical_uncertainty" in st_cand["data"]["warnings"]
        assert "settlement_window_closed" in st_cand["data"]["warnings"]
        print(f"PASS [4/9]: {c_lbl} projects acknowledged_historical_uncertainty and settlement_window_closed")

        chain_live = f"test-rollback-live-{run_tag}"
        addr_live = "poa1" + ("1" * 32)
        lock = threading.Lock()
        phase = {"name": "cand", "epoch": 201}
        hits = {
            "cand": {"conflict": 0, "expiry": 0, "challenge": 0, "submit": 0},
            "cand_compat": {"conflict": 0, "expiry": 0, "challenge": 0, "submit": 0},
            "prior_disputed": {"conflict": 0, "expiry": 0, "challenge": 0, "submit": 0},
            "prior_no_pause_compat": {"conflict": 0, "expiry": 0, "challenge": 0, "submit": 0},
            "prior_undisputed": {"conflict": 0, "expiry": 0, "challenge": 0, "submit": 0},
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
                with lock:
                    p = phase["name"]
                    ep = phase["epoch"]
                if "/identity" in self.path or "/whoami" in self.path or "/account" in self.path:
                    self.send_json(200, {"address": addr_live, "chain_id": chain_live})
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
            assert repaired_pol.get("bound_job_expiry_conflict_revision") == 1, f"conflict marker missing: {repaired_pol}"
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

            assert hits["prior_disputed"]["submit"] == 0, f"{p_lbl} submitted retry on disputed binding! hits={hits}"
            con = sqlite3.connect(live_db)
            op_count_201 = con.execute("SELECT COUNT(*) FROM operations WHERE kind='answer' AND work_key LIKE '201:%'").fetchone()[0]
            job_after_201, state_after_201 = con.execute("SELECT job_id, state FROM operations WHERE id=20").fetchone()
            con.close()
            assert op_count_201 == 1 and job_after_201 == "job-disputed-201", (op_count_201, job_after_201, state_after_201)
            print(f"PASS [5/9]: {p_lbl} honored repaired->rematerialized 408 conflict via pause (retries=0)")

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
            assert paused_before_compat == 0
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
            assert paused_after_compat == 0 and gen_after_compat == gen_before_compat
            assert compat_pol.get("bound_job_expiry_conflict_revision") == 1
            pol22 = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()[0])
            exact_mirror_keys = {
                "binding_revision", "bound_since", "first_observed_at",
                "consecutive_404", "last_result_at", "last_status",
                "observer_authority_epoch", "active_request_sequence",
            }
            assert set(pol22["reconciliation"].keys()) == exact_mirror_keys, sorted(pol22["reconciliation"].keys())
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

            assert hits["prior_no_pause_compat"]["submit"] == 0
            con = sqlite3.connect(live_db)
            pol22_after = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()[0])
            con.close()
            assert pol22_after["reconciliation"]["first_observed_at"] == saved_first_observed_22
            print(f"PASS [6/9]: {p_lbl} honored NO-PAUSE rollback + exact 8-key mirror (first_observed_at={saved_first_observed_22})")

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
                    con.close()
                    return st21 == "expired" or job21 is None
                wait_until(check_clean_expiry, 12.0, pp_pos, f"{p_lbl} clean 408 expiry")
            finally:
                stop_clean(pp_pos, f"{p_lbl} clean 408 writer")
            print(f"PASS [7/9]: positive control confirmed {p_lbl} processes clean 408 expiry")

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
    if mode == 'stall_sharpen':
        (root / 'sharpen_started.flag').write_text('1')
        time.sleep(5)
    n = int((root / 'n.txt').read_text()) + 1 if (root / 'n.txt').exists() else 1
    (root / 'n.txt').write_text(str(n))
    out = json.dumps({'answer': f'A sharpened clock audits each bridge crossing cleanly ({n}) with daily unit locks.', 'score': None, 'reasoning': None})
elif k == 'select':
    if mode == 'cand_new':
        sc = int((root / 'sc.txt').read_text()) + 1 if (root / 'sc.txt').exists() else 1
        (root / 'sc.txt').write_text(str(sc))
        if sc == 1:
            out = 'Candidate A is clearly better than Candidate B.'
        else:
            out = json.dumps({'choice': 'A', 'reason_code': 'better_constraint_fit', 'grade_a': 3, 'grade_b': 2,
                              'preserves_rules_a': True, 'preserves_rules_b': True,
                              'rationale': 'Candidate A preserves all constraints cleanly.'})
    elif mode == 'equal_grade_22':
        out = json.dumps({'choice': 'B', 'reason_code': 'clearer_precision', 'grade_a': 2, 'grade_b': 2,
                          'preserves_rules_a': True, 'preserves_rules_b': True,
                          'rationale': 'Candidate B tightens phrasing cleanly at equal passing grade.'})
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
max_sharpen_rounds = 1
max_calls_per_run = 6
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

                (al_dir / "mode.txt").write_text("prior_clean")
                run_json(prior, ["--config", str(al_cfg), "resume"], expect_ok=True)
                p = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    def check_ep300():
                        if not (al_state / "state.sqlite3").exists():
                            return False
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        r = con.execute("SELECT state, txid FROM operations WHERE kind='answer' AND work_key LIKE '300:%'").fetchone()
                        con.close()
                        return bool(r and r[0] == "final" and r[1])
                    wait_until(check_ep300, 20.0, p, f"{p_lbl} epoch 300 final", 0.2)
                finally:
                    stop_clean(p, f"{p_lbl} epoch 300 writer")
                assert al_srv_state["writes"] == 1
                ep_c = run_json(cand, ["--config", str(al_cfg), "epoch", "--work-epoch", "300"], expect_ok=True)
                assert len(ep_c["data"]["rows"]) == 1, ep_c
                st_c = run_json(cand, ["--config", str(al_cfg), "status"], expect_ok=True)
                assert st_c["data"]["initialized"] is True

                al_srv_state["epoch"] = 301
                (al_dir / "mode.txt").write_text("equal_grade_22")
                p2 = subprocess.Popen([cand, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    def check_ep301():
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        r = con.execute("SELECT state, txid FROM operations WHERE kind='answer' AND work_key LIKE '301:%'").fetchone()
                        con.close()
                        return bool(r and r[0] == "final" and r[1])
                    wait_until(check_ep301, 20.0, p2, f"{c_lbl} epoch 301 final", 0.2)
                finally:
                    stop_clean(p2, f"{c_lbl} epoch 301 writer")
                assert al_srv_state["writes"] == 2, al_srv_state
                ep_p = run_json(prior, ["--config", str(al_cfg), "epoch", "--work-epoch", "301"], expect_ok=True)
                assert len(ep_p["data"]["rows"]) == 1, ep_p

                launches_before_p3 = count_launches()
                con = sqlite3.connect(al_state / "state.sqlite3")
                prev_auth = con.execute("SELECT authority_epoch FROM runtime_authority WHERE singleton=1").fetchone()
                prev_inst = con.execute("SELECT runtime_instance FROM runtime_state WHERE singleton=1").fetchone()
                con.close()
                prev_auth_epoch = prev_auth[0] if prev_auth else 0
                prev_instance = prev_inst[0] if prev_inst else None
                p3_start = int(time.time())
                p3 = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    def check_p3_ready():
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
                            and rs[1] >= p3_start
                            and rs[2] == 0
                        )
                    wait_until(check_p3_ready, 10.0, p3, f"{p_lbl} resumed readiness", 0.1)
                    time.sleep(1.5)
                finally:
                    stop_clean(p3, f"{p_lbl} no-replay verification writer")
                assert al_srv_state["writes"] == 2, f"{p_lbl} replayed completed epoch 301! writes={al_srv_state['writes']}"
                assert count_launches() == launches_before_p3, f"{p_lbl} launched extra model calls on completed epoch 301"
                print(f"PASS [8/9]: bidirectional {p_lbl} <-> {c_lbl} completed AnswerLoop + equal-grade 2/2 compat (0 replays, 0 extra launches)")

                def run_interrupted_sharpen(epoch_num: int, producer: str, consumer: str, prod_lbl: str, cons_lbl: str):
                    al_srv_state["epoch"] = epoch_num
                    writes_before = al_srv_state["writes"]
                    (al_dir / "mode.txt").write_text("stall_sharpen")
                    flag = al_dir / "sharpen_started.flag"
                    if flag.exists():
                        flag.unlink()
                    prod = subprocess.Popen([producer, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        wait_until(lambda: flag.exists(), 20.0, prod, f"{prod_lbl} reach Sharpen on epoch {epoch_num}", 0.05)
                    finally:
                        prod.send_signal(signal.SIGKILL)
                        prod.wait(timeout=10)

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
                    assert op_row and op_row[1] == "loop_active", f"expected loop_active on {epoch_num}, got {op_row} slots={slots}"
                    assert any(s[1] == "select" and s[3] == "captured" for s in slots), slots
                    assert any(s[1] == "sharpen" and s[2] == "reserved" and s[4] is not None for s in slots), slots

                    st_mid = run_json(consumer, ["--config", str(al_cfg), "status"], expect_ok=True)
                    assert st_mid["data"]["initialized"] is True
                    ep_mid = run_json(consumer, ["--config", str(al_cfg), "epoch", "--work-epoch", str(epoch_num)], expect_ok=True)
                    assert len(ep_mid["data"]["rows"]) >= 1, ep_mid
                    ops_mid = run_json(consumer, ["--config", str(al_cfg), "operations", "list"], expect_ok=True)
                    assert any(r["operation_id"] == op_row[0] for r in ops_mid["data"]["operations"])

                    launches_before_recover = count_launches()
                    recovery_start = int(time.time())
                    (al_dir / "mode.txt").write_text("prior_clean")
                    cons = subprocess.Popen([consumer, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        def check_recovered():
                            con = sqlite3.connect(al_state / "state.sqlite3")
                            st = con.execute("SELECT state FROM operations WHERE id=?", (op_row[0],)).fetchone()[0]
                            run_st = con.execute(
                                "SELECT status FROM answerloop_run WHERE operation_id=?", (op_row[0],)
                            ).fetchone()[0]
                            con.close()
                            return st == "model_unknown" and run_st == "aborted_unknown"
                        wait_until(check_recovered, 20.0, cons, f"{cons_lbl} recover interrupted epoch {epoch_num}", 0.1)
                        time.sleep(0.5)
                    finally:
                        stop_clean(cons, f"{cons_lbl} interrupted recovery writer")

                    con = sqlite3.connect(al_state / "state.sqlite3")
                    final_op = con.execute(
                        "SELECT state, payload, next_at FROM operations WHERE id=?", (op_row[0],)
                    ).fetchone()
                    final_run = con.execute(
                        "SELECT status, stop_reason FROM answerloop_run WHERE operation_id=?", (op_row[0],)
                    ).fetchone()
                    final_sharpen = con.execute(
                        "SELECT execution, outcome, launch_at FROM answerloop_slot WHERE operation_id=? AND stage='sharpen' ORDER BY id DESC LIMIT 1",
                        (op_row[0],),
                    ).fetchone()
                    con.close()

                    assert final_op[0] == "model_unknown", f"expected model_unknown, got {final_op}"
                    assert final_op[1] is None, f"expected null payload after interrupted recovery, got {final_op[1]!r}"
                    assert final_op[2] >= recovery_start + 55, f"expected >=60s backoff from recovery, got next_at={final_op[2]} start={recovery_start}"
                    assert final_run[0] == "aborted_unknown", f"expected run aborted_unknown, got {final_run}"
                    assert final_sharpen[0] == "unknown" and final_sharpen[2] is not None, f"expected launched unknown sharpen slot, got {final_sharpen}"
                    assert al_srv_state["writes"] == writes_before, (
                        f"forbidden POST during interrupted recovery! before={writes_before} after={al_srv_state['writes']}"
                    )
                    assert count_launches() == launches_before_recover, (
                        f"forbidden extra model launch during interrupted recovery! before={launches_before_recover} after={count_launches()}"
                    )

                run_interrupted_sharpen(302, cand, prior, c_lbl, p_lbl)
                run_interrupted_sharpen(303, prior, cand, p_lbl, c_lbl)
                print(
                    f"PASS [9/9]: bidirectional interrupted launched-Sharpen rollback "
                    f"({c_lbl}->{p_lbl} & {p_lbl}->{c_lbl}: model_unknown, aborted_unknown, 0 extra POSTs, 0 extra launches)"
                )
            finally:
                al_srv.shutdown()
        finally:
            srv.shutdown()


if __name__ == "__main__":
    main()
