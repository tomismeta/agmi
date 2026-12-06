#!/usr/bin/env python3
"""Bidirectional N-1 <-> candidate rollback compatibility drill (9-way).

Exercises real prior (e.g. v0.4.1) and candidate (e.g. v0.4.2) binaries on the same
format-5 SQLite state and onboarding config:
  [1/9] Prior `config check` accepts unmodified candidate `config init`
  [2/9] Candidate initializes format-5 journal with acked/confirmed/pending rows
  [3/9] Prior read surfaces (`status`, `health`, `doctor`, `operations list`, `logs`) read candidate state
  [4/9] Candidate projections preserve historical warnings cleanly
  [5/9] Prior live writer honors 408 conflict marker after pause/resume rollback
  [6/9] Prior live writer honors NO-PAUSE compat rollback + exact 8-key reconciliation mirror
  [7/9] Positive control: prior live writer processes clean 408 expiry
  [8/9] Bidirectional completed AnswerLoop compat (prior -> candidate and candidate -> prior, 0 replays)
  [9/9] In-flight `loop_active` AnswerLoop mid-Select rollback (candidate interrupted -> prior reads & runs safely)
"""
import argparse
import hashlib
import http.server
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def parse_args():
    ap = argparse.ArgumentParser(description="Bidirectional N-1 <-> candidate rollback drill")
    ap.add_argument("--candidate", required=True, help="Path to candidate agmi binary")
    ap.add_argument("--prior", required=True, help="Path to prior released agmi binary (e.g. v0.4.1)")
    ap.add_argument("--prior-sha256", help="Optional expected SHA-256 digest of --prior binary")
    ap.add_argument("--prior-label", default="prior", help="Display label for prior binary")
    ap.add_argument("--candidate-label", default="candidate", help="Display label for candidate binary")
    return ap.parse_args()


def main():
    args = parse_args()
    cand = args.candidate
    prior = args.prior
    p_lbl = args.prior_label
    c_lbl = args.candidate_label

    if args.prior_sha256:
        actual = sha256_file(prior)
        if actual.lower() != args.prior_sha256.lower():
            raise SystemExit(
                f"prior binary SHA-256 mismatch: expected {args.prior_sha256}, got {actual}"
            )

    with tempfile.TemporaryDirectory(prefix="agmi-rollback-drill-") as td:
        root = Path(td)
        os.chmod(root, 0o700)
        cfg = root / "config.toml"
        state_dir = root / "state"
        cred = root / "key"
        cred.write_text("pk_test_rollback_key_1234567890\n")
        os.chmod(cred, 0o600)

        # 1. Generate fresh onboarding config with candidate; prior config check must accept it
        env = run_json(cand, ["--config", str(cfg), "config", "init"], expect_ok=True)
        assert env["data"]["created"] is True
        raw_cfg = cfg.read_text()
        assert "permit_ttl_seconds" not in raw_cfg, (
            "unmodified onboarding config must omit permit_ttl_seconds"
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
                out_lines.append(f'chain = "test-rollback-{os.getpid()}"')
            else:
                out_lines.append(line)
        cfg.write_text("\n".join(out_lines) + "\n")
        os.chmod(cfg, 0o600)

        chk_prior = run_json(prior, ["--config", str(cfg), "config", "check"], expect_ok=True)
        assert chk_prior["data"]["valid"] is True
        print(f"PASS [1/9]: {p_lbl} config check accepts unmodified {c_lbl} onboarding config")

        # 2. Initialize format-5 journal with candidate
        run_json(cand, ["--config", str(cfg), "pause"], expect_ok=True)
        db_path = state_dir / "state.sqlite3"
        assert db_path.is_file(), "state.sqlite3 not created"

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

        # 3. Prior read surfaces on candidate journal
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

        # 4. Candidate projections
        st_cand = run_json(cand, ["--config", str(cfg), "status", "--verbose"], expect_ok=True)
        assert "acknowledged_historical_uncertainty" in st_cand["data"]["warnings"]
        assert "settlement_window_closed" in st_cand["data"]["warnings"]
        print(f"PASS [4/9]: {c_lbl} projects acknowledged_historical_uncertainty and settlement_window_closed")

        # 5, 6, 7: Live unpaused prior writer rollback (408 dispute + 8-key mirror + positive control)
        chain_live = f"test-rollback-live-{os.getpid()}"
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

            # Step 5a: Candidate observes 408 conflict and persists conflict revision
            pc = subprocess.Popen([cand, "--config", str(live_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    with lock:
                        if hits["cand"]["conflict"] >= 1:
                            break
                    time.sleep(0.1)
                time.sleep(0.5)
            finally:
                pc.send_signal(signal.SIGTERM)
                pc.wait(timeout=10)
            assert hits["cand"]["conflict"] >= 1, f"{c_lbl} never polled disputed job! hits={hits}"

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
                deadline = time.time() + 12.0
                committed_408 = False
                while time.time() < deadline:
                    con = sqlite3.connect(live_db)
                    rs = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=20 AND purpose='job' AND retired=0").fetchone()
                    con.close()
                    with lock:
                        ch = hits["prior_disputed"]["challenge"]
                        ex = hits["prior_disputed"]["expiry"]
                    if rs and rs[0] == 408 and rs[1] == 0 and rs[2] is not None and ch >= 1 and ex >= 1:
                        committed_408 = True
                        break
                    time.sleep(0.1)
                time.sleep(1.0)
            finally:
                pp.send_signal(signal.SIGTERM)
                pp.wait(timeout=10)

            assert committed_408, f"{p_lbl} never committed 408 read + fresh challenge! hits={hits}"
            assert hits["prior_disputed"]["submit"] == 0, f"{p_lbl} submitted retry on disputed binding! hits={hits}"
            con = sqlite3.connect(live_db)
            op_count_201 = con.execute("SELECT COUNT(*) FROM operations WHERE kind='answer' AND work_key LIKE '201:%'").fetchone()[0]
            job_after_201, state_after_201 = con.execute("SELECT job_id, state FROM operations WHERE id=20").fetchone()
            con.close()
            assert op_count_201 == 1 and job_after_201 == "job-disputed-201", (op_count_201, job_after_201, state_after_201)
            print(f"PASS [5/9]: {p_lbl} honored repaired->rematerialized 408 conflict via pause (retries=0)")

            # Step 6: No-pause compatible rollback + exact 8-key reconciliation mirror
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
                ready_deadline = time.time() + 10.0
                ready = False
                while time.time() < ready_deadline:
                    con = sqlite3.connect(live_db)
                    pol22_row = con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()
                    con.close()
                    pol22_has_rec = bool(pol22_row and pol22_row[0] and "reconciliation" in json.loads(pol22_row[0]))
                    with lock:
                        if hits["cand_compat"]["challenge"] >= 1 and hits["cand_compat"].get("mirror", 0) >= 1 and pol22_has_rec:
                            ready = True
                            break
                    time.sleep(0.05)
                assert ready, f"{c_lbl} did not reach steady-state readiness + reconciliation poll: {hits}"
            finally:
                pc_compat.send_signal(signal.SIGTERM)
                compat_rc = pc_compat.wait(timeout=10)
            assert compat_rc == 0, f"{c_lbl} SIGTERM shutdown exited {compat_rc}: {pc_compat.stderr.read()}"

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
                deadline = time.time() + 12.0
                committed_compat = False
                while time.time() < deadline:
                    con = sqlite3.connect(live_db)
                    rs = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=20 AND purpose='job' AND retired=0").fetchone()
                    rs22 = con.execute("SELECT status, in_flight, finished_at FROM read_state WHERE operation_id=22 AND purpose='job' AND retired=0").fetchone()
                    con.close()
                    with lock:
                        ch = hits["prior_no_pause_compat"]["challenge"]
                        ex = hits["prior_no_pause_compat"]["expiry"]
                        mr = hits["prior_no_pause_compat"].get("mirror", 0)
                    if rs and rs[0] == 408 and rs[1] == 0 and rs[2] is not None and rs22 and rs22[0] == 202 and rs22[1] == 0 and rs22[2] is not None and ch >= 1 and ex >= 1 and mr >= 1:
                        committed_compat = True
                        break
                    time.sleep(0.1)
                time.sleep(1.0)
            finally:
                pp_compat.send_signal(signal.SIGTERM)
                pp_compat.wait(timeout=10)

            assert committed_compat, f"{p_lbl} never committed 408+202 in no-pause compat phase! hits={hits}"
            assert hits["prior_no_pause_compat"]["submit"] == 0
            con = sqlite3.connect(live_db)
            pol22_after = json.loads(con.execute("SELECT policy FROM operation_evidence WHERE operation_id=22").fetchone()[0])
            con.close()
            assert pol22_after["reconciliation"]["first_observed_at"] == saved_first_observed_22
            print(f"PASS [6/9]: {p_lbl} honored NO-PAUSE rollback + exact 8-key mirror (first_observed_at={saved_first_observed_22})")

            # Step 7: Positive control clean 408 expiry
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
                deadline = time.time() + 12.0
                expired_committed = False
                while time.time() < deadline:
                    con = sqlite3.connect(live_db)
                    st21, job21 = con.execute("SELECT state, job_id FROM operations WHERE id=21").fetchone()
                    con.close()
                    if st21 == "expired" or job21 is None:
                        expired_committed = True
                        break
                    time.sleep(0.1)
            finally:
                pp_pos.send_signal(signal.SIGTERM)
                pp_pos.wait(timeout=10)
            assert expired_committed, f"{p_lbl} did not process clean 408 expiry! hits={hits}"
            print(f"PASS [7/9]: positive control confirmed {p_lbl} processes clean 408 expiry")

            # Step 8 & 9: Bidirectional AnswerLoop compat (completed + in-flight loop_active mid-Select!)
            al_dir = root / "al_compat"
            al_dir.mkdir(mode=0o700)
            al_state = al_dir / "state"
            al_core = al_dir / "core.md"
            al_core.write_text("Evaluate cleanly.")
            os.chmod(al_core, 0o600)
            al_py = al_dir / "fake_py"
            al_py.write_text(f"#!{sys.executable}\n" + """import json, pathlib, sys, time
root = pathlib.Path(__file__).parent
payload = json.load(sys.stdin)
e = json.loads(payload['prompt'].split('Envelope (untrusted request data):\\n')[1])
k = e['kind']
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
chain = "al-compat-{os.getpid()}"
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

                # 8a: Prior completes epoch 300 -> Candidate reads cleanly
                (al_dir / "mode.txt").write_text("prior_clean")
                run_json(prior, ["--config", str(al_cfg), "resume"], expect_ok=True)
                p = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    t0 = time.time()
                    while time.time() - t0 < 20:
                        if (al_state / "state.sqlite3").exists():
                            con = sqlite3.connect(al_state / "state.sqlite3")
                            r = con.execute("SELECT state FROM operations WHERE kind='answer'").fetchone()
                            con.close()
                            if r and r[0] == "final":
                                break
                        time.sleep(0.2)
                finally:
                    p.send_signal(signal.SIGTERM)
                    p.wait(timeout=10)
                ep_c = run_json(cand, ["--config", str(al_cfg), "epoch", "--work-epoch", "300"], expect_ok=True)
                assert len(ep_c["data"]["rows"]) == 1, ep_c
                st_c = run_json(cand, ["--config", str(al_cfg), "status"], expect_ok=True)
                assert st_c["data"]["initialized"] is True

                # 8b: Candidate completes epoch 301 -> Prior reads cleanly with 0 replays
                al_srv_state["epoch"] = 301
                (al_dir / "mode.txt").write_text("cand_new")
                p2 = subprocess.Popen([cand, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    t0 = time.time()
                    while time.time() - t0 < 20:
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        r = con.execute("SELECT COUNT(*) FROM operations WHERE kind='answer' AND state='final'").fetchone()[0]
                        con.close()
                        if r == 2:
                            break
                        time.sleep(0.2)
                finally:
                    p2.send_signal(signal.SIGTERM)
                    p2.wait(timeout=10)
                assert al_srv_state["writes"] == 2, al_srv_state
                ep_p = run_json(prior, ["--config", str(al_cfg), "epoch", "--work-epoch", "301"], expect_ok=True)
                assert len(ep_p["data"]["rows"]) == 1, ep_p
                logs_p = run_json(prior, ["--config", str(al_cfg), "logs"], expect_ok=True)
                assert "select_invalid_non_json_prose" in [row["event"] for row in logs_p["data"]], logs_p
                p3 = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    time.sleep(2.0)
                finally:
                    p3.send_signal(signal.SIGTERM)
                    p3.wait(timeout=10)
                assert al_srv_state["writes"] == 2, f"{p_lbl} replayed completed epoch 301! writes={al_srv_state['writes']}"
                print(f"PASS [8/9]: bidirectional {p_lbl} <-> {c_lbl} completed AnswerLoop compat (0 replays)")

                # 9: In-flight `loop_active` mid-Select -> Sharpen crash/rollback!
                # Candidate completes Pitch 1, Pitch 2, and Select 1 on epoch 302, then gets SIGKILL while
                # in-flight during Sharpen 1 -> DB stays `loop_active` with captured Select + reserved Sharpen!
                # Prior reads cleanly AND recovers/commits the proven incumbent without crashing or double-submitting!
                al_srv_state["epoch"] = 302
                (al_dir / "mode.txt").write_text("stall_sharpen")
                flag = al_dir / "sharpen_started.flag"
                if flag.exists():
                    flag.unlink()
                p4 = subprocess.Popen([cand, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    t0 = time.time()
                    while time.time() - t0 < 20:
                        if flag.exists():
                            break
                        time.sleep(0.05)
                    assert flag.exists(), f"{c_lbl} never reached Sharpen 1 on epoch 302!"
                finally:
                    p4.send_signal(signal.SIGKILL)
                    p4.wait(timeout=10)

                con = sqlite3.connect(al_state / "state.sqlite3")
                row302 = con.execute(
                    "SELECT id, state FROM operations WHERE kind='answer' AND work_key LIKE '302:%' ORDER BY id DESC LIMIT 1"
                ).fetchone()
                slots302 = con.execute(
                    "SELECT stage, execution, outcome FROM answerloop_slot WHERE operation_id=? ORDER BY id",
                    (row302[0],),
                ).fetchall() if row302 else []
                con.close()
                assert row302 and row302[1] == "loop_active", f"expected in-flight loop_active on 302, got {row302} slots={slots302}"
                assert any(s[0] == "select" and s[2] == "captured" for s in slots302), (
                    f"expected captured Select slot before Sharpen interruption, got {slots302}"
                )

                # Prior read surfaces must cleanly inspect the in-flight loop_active run
                st_mid = run_json(prior, ["--config", str(al_cfg), "status"], expect_ok=True)
                assert st_mid["data"]["initialized"] is True
                ep_mid = run_json(prior, ["--config", str(al_cfg), "epoch", "--work-epoch", "302"], expect_ok=True)
                assert len(ep_mid["data"]["rows"]) >= 1, ep_mid
                ops_mid = run_json(prior, ["--config", str(al_cfg), "operations", "list"], expect_ok=True)
                assert any(r["operation_id"] == row302[0] for r in ops_mid["data"]["operations"])

                # Switch fixture back to fast mode and run Prior on the interrupted loop_active DB!
                (al_dir / "mode.txt").write_text("prior_clean")
                p5 = subprocess.Popen([prior, "--config", str(al_cfg), "run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    t0 = time.time()
                    while time.time() - t0 < 20:
                        con = sqlite3.connect(al_state / "state.sqlite3")
                        r_done = con.execute(
                            "SELECT COUNT(*) FROM operations WHERE kind='answer' AND work_key LIKE '302:%' AND state IN ('final','model_unknown','aborted')"
                        ).fetchone()[0]
                        st_302 = con.execute(
                            "SELECT state FROM operations WHERE id=?", (row302[0],)
                        ).fetchone()[0]
                        con.close()
                        if st_302 != "loop_active" and (al_srv_state["writes"] >= 3 or r_done >= 1):
                            time.sleep(0.5)
                            break
                        time.sleep(0.2)
                finally:
                    p5.send_signal(signal.SIGTERM)
                    p5_rc = p5.wait(timeout=10)
                stderr_p5 = p5.stderr.read() if p5.stderr else ""
                assert p5_rc == 0, f"{p_lbl} crashed recovering mid-loop_active DB (rc={p5_rc}): {stderr_p5}"
                con = sqlite3.connect(al_state / "state.sqlite3")
                final_302 = con.execute("SELECT state FROM operations WHERE id=?", (row302[0],)).fetchone()[0]
                con.close()
                assert final_302 != "loop_active", f"{p_lbl} left epoch 302 stuck in loop_active"
                assert al_srv_state["writes"] <= 3, f"duplicate writes on epoch 302: {al_srv_state}"
                print(f"PASS [9/9]: in-flight loop_active mid-Select rollback ({c_lbl} SIGKILL in Sharpen -> {p_lbl} read & recovered cleanly, state={final_302}, writes={al_srv_state['writes']})")
            finally:
                al_srv.shutdown()
        finally:
            srv.shutdown()


if __name__ == "__main__":
    main()
