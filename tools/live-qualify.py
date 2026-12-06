#!/usr/bin/env python3
"""Pre-release live qualification runner (operator-authorized, outside CI).

Runs read-only operator UX checks plus preview-then-confirmed offline
`agmi simulate answer` runs against pinned historical operations on a live host
(Hermes or OMP). "Offline" means submits_to_minepoa=false and
mutates_production_journal=false; --confirm still performs real model provider
calls up to --max-total-calls.

Default mode (no --confirm) performs zero model calls and prints the exact plan.
"""
import argparse
import collections
import hashlib
import json
import os
import pathlib
import subprocess
import sys


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(argv, timeout=60, env=None):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, check=False)


def parse_json_envelope(proc, label):
    try:
        payload = json.loads(proc.stdout)
    except Exception as exc:
        raise RuntimeError(f"{label} returned non-JSON stdout (rc={proc.returncode}): {proc.stderr[:300]}") from exc
    return payload


def sample_worker_pids():
    """Return set of own-UID PIDs matching agmi-spawned Hermes/OMP invocation workers."""
    if not sys.platform.startswith("linux"):
        return set()
    my_uid = os.geteuid()
    pids = set()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        p = pathlib.Path("/proc") / name
        try:
            if p.stat().st_uid != my_uid:
                continue
            cmd = (p / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if "Embedded by agmi" in cmd or "auth-gateway stdio" in cmd:
            pids.add(int(name))
    return pids


def sample_daemon_state(state_dir=None):
    """Read-only systemd + /proc + WAL sample of the live agmi.service daemon (if present)."""
    env = dict(os.environ)
    if sys.platform.startswith("linux") and hasattr(os, "getuid"):
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    try:
        proc = run_cmd(
            ["systemctl", "--user", "show", "agmi.service",
             "-p", "ActiveState,MainPID,NRestarts,MemoryCurrent"],
            timeout=10,
            env=env,
        )
    except FileNotFoundError:
        return None
    if proc.returncode != 0:
        return None
    kv = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v
    if kv.get("ActiveState") != "active":
        return None
    pid = int(kv.get("MainPID", "0") or "0")
    rss_kib = None
    fd_count = None
    if pid > 0 and pathlib.Path(f"/proc/{pid}/status").exists():
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kib = int(parts[1])
    if pid > 0 and pathlib.Path(f"/proc/{pid}/fd").is_dir():
        try:
            fd_count = len(list(pathlib.Path(f"/proc/{pid}/fd").iterdir()))
        except OSError:
            fd_count = None
    wal_bytes = None
    if state_dir:
        wal_path = pathlib.Path(state_dir) / "state.sqlite3-wal"
        if wal_path.exists():
            try:
                wal_bytes = wal_path.stat().st_size
            except OSError:
                wal_bytes = None
    return {
        "pid": pid,
        "n_restarts": int(kv.get("NRestarts", "0") or "0"),
        "memory_current_bytes": int(kv["MemoryCurrent"]) if kv.get("MemoryCurrent", "").isdigit() else None,
        "rss_kib": rss_kib,
        "fd_count": fd_count,
        "wal_bytes": wal_bytes,
    }


def check_select_hard_gates(entry, label, failures):
    decision = entry.get("decision")
    reason = entry.get("reason_code")
    order = entry.get("presentation_order")
    verdict = entry.get("rubric_verdict") or entry
    preserves_a = verdict.get("preserves_rules_a")
    preserves_b = verdict.get("preserves_rules_b")
    if decision == "promote_challenger" and reason == "challenger_regression":
        failures.append(f"{label}: contradictory promote_challenger + challenger_regression")
    if decision == "promote_challenger" and order in ("incumbent_first", "challenger_first"):
        chal_preserves = preserves_b if order == "incumbent_first" else preserves_a
        if chal_preserves is False:
            failures.append(f"{label}: promoted rule-ineligible challenger (order={order})")
    if entry.get("preferred") == "simulated_winner" and order in ("incumbent_first", "challenger_first"):
        sim_preserves = preserves_b if order == "incumbent_first" else preserves_a
        if sim_preserves is False:
            failures.append(f"{label}: comparison preferred rule-ineligible simulated_winner")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agmi", type=pathlib.Path,
                        default=pathlib.Path.home() / ".local/bin/agmi")
    parser.add_argument("--config", type=pathlib.Path, default=None)
    parser.add_argument("--operations", type=int, nargs="+", required=True,
                        help="Pinned historical operation IDs to simulate")
    parser.add_argument("--start-from", choices=("fresh", "submitted"), default="fresh")
    parser.add_argument("--max-total-calls", type=int, default=24,
                        help="Hard cap on summed planned calls across all requested operations")
    parser.add_argument("--min-select-samples", type=int, default=60,
                        help="Minimum executed Select samples required before declaring rate_gate=pass")
    parser.add_argument("--max-rss-delta-mib", type=float, default=16.0,
                        help="Maximum allowed live daemon idle RSS increase across qualification")
    parser.add_argument("--expected-sha256", default=None,
                        help="Optional expected SHA-256 digest of the candidate agmi binary")
    parser.add_argument("--confirm", action="store_true",
                        help="Authorize real offline model provider calls (never submits to MinePOA)")
    args = parser.parse_args()

    agmi_bin = args.agmi.resolve(strict=True)
    actual_sha = sha256_file(agmi_bin)
    if args.expected_sha256 and actual_sha != args.expected_sha256.lower():
        sys.exit(f"FAIL binary digest mismatch: got {actual_sha}, expected {args.expected_sha256}")

    base = [str(agmi_bin)]
    if args.config is not None:
        base += ["--config", str(args.config)]

    hard_failures = []

    # 1. Read-only operator UX & Linux /proc surface checks (zero model calls).
    # Managed `releases` and `commands` do not accept `--config`.
    plain = [str(agmi_bin)]
    rel_list = parse_json_envelope(run_cmd(plain + ["--json", "releases", "list"]), "releases list")
    if sys.platform.startswith("linux") and rel_list.get("data", {}).get("process_scan_verified") is not True:
        hard_failures.append(f"releases list process_scan_verified={rel_list.get('data', {}).get('process_scan_verified')}")
    rel_dry = run_cmd(plain + ["--json", "releases", "prune", "--dry-run"])
    if sys.platform.startswith("linux") and rel_dry.returncode != 0:
        hard_failures.append(f"releases prune --dry-run failed on Linux (rc={rel_dry.returncode}): {rel_dry.stderr.strip()}")

    cmds_human = run_cmd(plain + ["commands"])
    if cmds_human.returncode != 0 or "{" in cmds_human.stdout:
        hard_failures.append("human `agmi commands` failed or emitted raw JSON")
    cmds_json = run_cmd(plain + ["--json", "commands"])
    if cmds_json.returncode != 0 or not parse_json_envelope(cmds_json, "commands")["data"].get("commands"):
        hard_failures.append("machine `agmi --json commands` failed")

    bare_epoch = run_cmd(base + ["--json", "epoch"])
    if bare_epoch.returncode != 0:
        hard_failures.append(f"bare `agmi epoch` failed (rc={bare_epoch.returncode})")

    # 2. Preview every requested operation and enforce call budget before any spend.
    previews = []
    planned_total = 0
    for op_id in args.operations:
        proc = run_cmd(
            base + ["--json", "simulate", "answer", "--operation", str(op_id),
                    "--start-from", args.start_from],
            timeout=30,
        )
        env = parse_json_envelope(proc, f"simulate preview op #{op_id}")
        if proc.returncode != 0 or not env.get("ok"):
            hard_failures.append(f"preview op #{op_id} failed: {env}")
            continue
        data = env["data"]
        calls = int(data.get("planned_max_calls") or 0)
        planned_total += calls
        previews.append({"operation_id": op_id, "planned_max_calls": calls})

    if planned_total > args.max_total_calls:
        hard_failures.append(f"planned_total_calls={planned_total} exceeds --max-total-calls={args.max_total_calls}")

    if not args.confirm:
        summary = {
            "mode": "preview",
            "binary": str(agmi_bin),
            "sha256": actual_sha,
            "previews": previews,
            "planned_total_calls": planned_total,
            "hard_failures": hard_failures,
        }
        print(json.dumps(summary, indent=2))
        sys.exit(1 if hard_failures else 0)

    if hard_failures:
        print(json.dumps({"mode": "aborted_before_confirm", "hard_failures": hard_failures}, indent=2))
        sys.exit(1)

    # 3. Confirmed offline simulations with daemon resource & worker-cleanup bracketing.
    state_dir = None
    sp_proc = run_cmd(base + ["config", "state-path"], timeout=10)
    if sp_proc.returncode == 0 and sp_proc.stdout.strip():
        state_dir = sp_proc.stdout.strip()
    daemon_before = sample_daemon_state(state_dir)
    workers_before = sample_worker_pids()
    select_executed = 0
    select_invalid = 0
    select_unknown = 0
    select_failure_counts = collections.Counter()
    runs = []

    for op_id in args.operations:
        proc = run_cmd(
            base + ["--json", "simulate", "answer", "--operation", str(op_id),
                    "--start-from", args.start_from, "--confirm"],
            timeout=1800,
        )
        env = parse_json_envelope(proc, f"simulate confirm op #{op_id}")
        data = env.get("data") or {}
        report_path = data.get("report_path")
        full_report = data
        if report_path and pathlib.Path(report_path).is_file():
            full_report = json.loads(pathlib.Path(report_path).read_text())
        else:
            hard_failures.append(f"op #{op_id}: missing private report file at report_path={report_path!r}")
        if full_report.get("submits_to_minepoa") is not False:
            hard_failures.append(f"op #{op_id}: submits_to_minepoa was not false")
        if full_report.get("mutates_production_journal") is not False:
            hard_failures.append(f"op #{op_id}: mutates_production_journal was not false")

        saw_unknown = False
        for slot in full_report.get("slots") or []:
            if saw_unknown:
                hard_failures.append(f"op #{op_id}: slot #{slot.get('slot_id')} ran after unknown slot")
            if slot.get("execution") == "unknown":
                saw_unknown = True
            if slot.get("stage") == "select":
                if slot.get("execution") in ("completed", "unknown"):
                    select_executed += 1
                if slot.get("outcome") == "invalid":
                    select_invalid += 1
                    select_failure_counts[slot.get("select_failure") or "unspecified"] += 1
                elif slot.get("outcome") == "unknown":
                    select_unknown += 1
                check_select_hard_gates(slot, f"op #{op_id} slot #{slot.get('slot_id')}", hard_failures)

        cmp_data = full_report.get("simulated_local_comparison")
        if isinstance(cmp_data, dict):
            basis = cmp_data.get("basis")
            if saw_unknown:
                if basis != "skipped_after_unknown_slot":
                    hard_failures.append(f"op #{op_id}: comparison ran after unknown slot (basis={basis})")
            elif basis not in ("identical_to_historical_baseline", "skipped_run_deadline_reached", "skipped_after_unknown_slot"):
                if cmp_data.get("execution") != "not_started":
                    select_executed += 1
                if cmp_data.get("execution") == "unknown":
                    select_unknown += 1
                elif cmp_data.get("preferred") == "undecided" and cmp_data.get("reason_code") == "artifact_select_invalid":
                    select_invalid += 1
                    select_failure_counts[cmp_data.get("select_failure") or "unspecified"] += 1
                check_select_hard_gates(cmp_data, f"op #{op_id} comparison", hard_failures)

        runs.append({
            "operation_id": op_id,
            "rc": proc.returncode,
            "run_id": data.get("run_id"),
            "stop_reason": data.get("stop_reason"),
            "calls_used": data.get("calls_used"),
            "duration_seconds": data.get("duration_seconds"),
            "execution_disposition": data.get("execution_disposition"),
            "winner_naturalness": data.get("winner_naturalness"),
        })

    daemon_after = sample_daemon_state(state_dir)
    surviving_workers = sorted(sample_worker_pids() - workers_before)
    if surviving_workers:
        hard_failures.append(f"surviving simulation worker PIDs after cleanup: {surviving_workers}")
    if daemon_before and daemon_after:
        if daemon_after["pid"] != daemon_before["pid"]:
            hard_failures.append(f"live daemon PID changed ({daemon_before['pid']} -> {daemon_after['pid']})")
        if daemon_after["n_restarts"] != daemon_before["n_restarts"]:
            hard_failures.append(f"live daemon restarted ({daemon_before['n_restarts']} -> {daemon_after['n_restarts']})")
        if daemon_before["rss_kib"] and daemon_after["rss_kib"]:
            delta_mib = (daemon_after["rss_kib"] - daemon_before["rss_kib"]) / 1024.0
            if delta_mib > args.max_rss_delta_mib:
                hard_failures.append(f"live daemon RSS grew by {delta_mib:.1f} MiB (limit {args.max_rss_delta_mib} MiB)")

    if select_executed < args.min_select_samples:
        rate_gate = "insufficient_evidence"
    elif select_invalid == 0 and select_unknown == 0:
        rate_gate = "pass"
    else:
        rate_gate = "fail"

    report = {
        "mode": "confirmed",
        "binary": str(agmi_bin),
        "sha256": actual_sha,
        "runs": runs,
        "select_telemetry": {
            "executed": select_executed,
            "invalid": select_invalid,
            "unknown": select_unknown,
            "failure_details": dict(select_failure_counts),
            "min_samples_required": args.min_select_samples,
            "rate_gate": rate_gate,
        },
        "daemon_before": daemon_before,
        "daemon_after": daemon_after,
        "hard_failures": hard_failures,
    }
    print(json.dumps(report, indent=2))
    sys.exit(1 if hard_failures or rate_gate == "fail" else 0)


if __name__ == "__main__":
    main()
