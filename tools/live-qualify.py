#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys

OFFICIAL_MIN_SELECT_SAMPLES = 60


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
    if not isinstance(payload, dict) or payload.get("schema") != "agmi.cli.v1":
        raise RuntimeError(f"{label} returned non-agmi.cli.v1 envelope: {payload!r}")
    return payload


def sample_worker_pids():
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


def sample_daemon_state(state_dir=None, expected_bin: pathlib.Path | None = None):
    env = dict(os.environ)
    if sys.platform.startswith("linux") and hasattr(os, "getuid"):
        env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    try:
        proc = run_cmd(
            [
                "systemctl",
                "--user",
                "show",
                "agmi.service",
                "-p",
                "ActiveState,SubState,MainPID,NRestarts,MemoryCurrent,InvocationID,ExecMainStartTimestampMonotonic",
            ],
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
    if pid <= 0:
        return None
    rss_kib = None
    fd_count = None
    exe_path = None
    exe_matches = None
    if sys.platform.startswith("linux"):
        status_path = pathlib.Path(f"/proc/{pid}/status")
        if status_path.exists():
            try:
                for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            rss_kib = int(parts[1])
            except OSError:
                rss_kib = None
        fd_dir = pathlib.Path(f"/proc/{pid}/fd")
        if fd_dir.is_dir():
            try:
                fd_count = len(list(fd_dir.iterdir()))
            except OSError:
                fd_count = None
        exe_link = pathlib.Path(f"/proc/{pid}/exe")
        try:
            exe_resolved = exe_link.resolve(strict=True)
            exe_path = str(exe_resolved)
            if expected_bin is not None:
                exe_matches = exe_resolved == expected_bin.resolve(strict=True)
        except OSError:
            exe_path = None
            exe_matches = False if expected_bin is not None else None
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
        "sub_state": kv.get("SubState"),
        "invocation_id": kv.get("InvocationID") or None,
        "start_monotonic": kv.get("ExecMainStartTimestampMonotonic") or None,
        "n_restarts": int(kv["NRestarts"]) if kv.get("NRestarts", "").isdigit() else None,
        "memory_current_bytes": int(kv["MemoryCurrent"]) if kv.get("MemoryCurrent", "").isdigit() else None,
        "rss_kib": rss_kib,
        "fd_count": fd_count,
        "exe_path": exe_path,
        "exe_matches_candidate": exe_matches,
        "wal_bytes": wal_bytes,
    }


def open_verified_private_report(report_path: str):
    p = pathlib.Path(report_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"report is not a regular file: {report_path}")
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise RuntimeError(f"report owner uid={st.st_uid} does not match current uid={os.geteuid()}")
        if (st.st_mode & 0o777) != 0o600:
            raise RuntimeError(f"report mode {oct(st.st_mode & 0o777)} is not 0o600")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read()
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise RuntimeError("report payload is not a JSON object")
        return data, st.st_ino
    finally:
        if fd >= 0:
            os.close(fd)


def route_key_for_select(entry, requested_route):
    harness = None
    if isinstance(requested_route, dict):
        h = requested_route.get("harness")
        if isinstance(h, str) and h.strip():
            harness = h.strip()
    obs = entry.get("observed_route")
    if not isinstance(obs, dict):
        return None
    provider = obs.get("provider")
    model = obs.get("model")
    reasoning = obs.get("reasoning_effort") or obs.get("reasoning")
    if not (
        harness
        and isinstance(provider, str)
        and provider.strip()
        and isinstance(model, str)
        and model.strip()
        and isinstance(reasoning, str)
        and reasoning.strip()
    ):
        return None
    return f"{harness}:{provider.strip()}/{model.strip()}@{reasoning.strip()}"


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


def validate_daemon_brackets(daemon_before, daemon_after, max_rss_delta_mib, unmanaged, failures):
    if unmanaged:
        return "unassessed"
    if not daemon_before or not daemon_after:
        failures.append(
            f"managed daemon evidence missing (before={bool(daemon_before)}, after={bool(daemon_after)})"
        )
        return "fail"
    if daemon_before.get("exe_matches_candidate") is False or daemon_after.get("exe_matches_candidate") is False:
        failures.append("live daemon executable does not match candidate binary")
    if daemon_after["pid"] != daemon_before["pid"]:
        failures.append(f"live daemon PID changed ({daemon_before['pid']} -> {daemon_after['pid']})")
    if (
        daemon_before.get("invocation_id") != daemon_after.get("invocation_id")
        or daemon_before.get("start_monotonic") != daemon_after.get("start_monotonic")
    ):
        failures.append("live daemon invocation continuity changed across qualification")
    if daemon_before.get("n_restarts") is None or daemon_after.get("n_restarts") is None:
        failures.append("live daemon NRestarts counter unavailable")
    elif daemon_after["n_restarts"] != daemon_before["n_restarts"] or daemon_after["n_restarts"] != 0:
        failures.append(
            f"live daemon restarted ({daemon_before['n_restarts']} -> {daemon_after['n_restarts']})"
        )
    if daemon_before.get("rss_kib") is None or daemon_after.get("rss_kib") is None:
        failures.append("live daemon VmRSS counter unavailable")
    else:
        delta_mib = (daemon_after["rss_kib"] - daemon_before["rss_kib"]) / 1024.0
        if delta_mib > max_rss_delta_mib:
            failures.append(f"live daemon RSS grew by {delta_mib:.1f} MiB (limit {max_rss_delta_mib} MiB)")
    return "fail" if failures else "pass"


def evaluate_route_telemetry(route_stats, unattributed_stats, min_samples):
    required = max(min_samples, OFFICIAL_MIN_SELECT_SAMPLES)
    if unattributed_stats["executed"] > 0 or unattributed_stats["invalid"] > 0 or unattributed_stats["unknown"] > 0:
        return "fail", required
    if not route_stats:
        return "insufficient_evidence", required
    any_insufficient = False
    for stats in route_stats.values():
        if stats["invalid"] > 0 or stats["unknown"] > 0:
            return "fail", required
        if stats["executed"] < required:
            any_insufficient = True
    return ("insufficient_evidence" if any_insufficient else "pass"), required


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agmi", type=pathlib.Path, default=pathlib.Path.home() / ".local/bin/agmi")
    parser.add_argument("--config", type=pathlib.Path, default=None)
    parser.add_argument("--operations", type=int, nargs="+", required=True)
    parser.add_argument("--start-from", choices=("fresh", "submitted"), default="fresh")
    parser.add_argument("--max-total-calls", type=int, default=24)
    parser.add_argument("--min-select-samples", type=int, default=OFFICIAL_MIN_SELECT_SAMPLES)
    parser.add_argument("--max-rss-delta-mib", type=float, default=16.0)
    parser.add_argument("--expected-sha256", default=None)
    parser.add_argument("--unmanaged", action="store_true")
    parser.add_argument("--confirm", action="store_true")
    args = parser.parse_args()

    if args.max_total_calls < 1:
        sys.exit("FAIL --max-total-calls must be >= 1")
    if args.min_select_samples < OFFICIAL_MIN_SELECT_SAMPLES:
        sys.exit(f"FAIL --min-select-samples must be >= {OFFICIAL_MIN_SELECT_SAMPLES} for official evidence")

    agmi_bin = args.agmi.resolve(strict=True)
    actual_sha = sha256_file(agmi_bin)
    if args.expected_sha256 and actual_sha != args.expected_sha256.lower():
        sys.exit(f"FAIL binary digest mismatch: got {actual_sha}, expected {args.expected_sha256}")

    base = [str(agmi_bin)]
    if args.config is not None:
        base += ["--config", str(args.config)]

    hard_failures = []

    plain = [str(agmi_bin)]
    rel_list = parse_json_envelope(run_cmd(plain + ["--json", "releases", "list"]), "releases list")
    if sys.platform.startswith("linux") and not args.unmanaged:
        if rel_list.get("data", {}).get("process_scan_verified") is not True:
            hard_failures.append(f"releases list process_scan_verified={rel_list.get('data', {}).get('process_scan_verified')}")
        rel_dry = run_cmd(plain + ["--json", "releases", "prune", "--dry-run"])
        if rel_dry.returncode != 0:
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

    previews = []
    planned_total = 0
    for op_id in args.operations:
        proc = run_cmd(
            base + ["--json", "simulate", "answer", "--operation", str(op_id), "--start-from", args.start_from],
            timeout=30,
        )
        env = parse_json_envelope(proc, f"simulate preview op #{op_id}")
        if proc.returncode != 0 or not env.get("ok"):
            hard_failures.append(f"preview op #{op_id} failed: {env}")
            continue
        data = env["data"]
        calls = int(data.get("planned_max_calls") or 0)
        if calls < 1:
            hard_failures.append(f"preview op #{op_id} returned invalid planned_max_calls={calls}")
            continue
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

    confirm_sha = sha256_file(agmi_bin)
    if confirm_sha != actual_sha:
        sys.exit(f"FAIL binary digest changed before confirm: {actual_sha} -> {confirm_sha}")

    state_dir = None
    sp_proc = run_cmd(base + ["config", "state-path"], timeout=10)
    if sp_proc.returncode == 0 and sp_proc.stdout.strip():
        state_dir = sp_proc.stdout.strip()
    daemon_before = sample_daemon_state(state_dir, agmi_bin)
    workers_before = sample_worker_pids()

    route_stats = collections.defaultdict(lambda: {"executed": 0, "invalid": 0, "unknown": 0, "failure_details": collections.Counter()})
    unattributed = {"executed": 0, "invalid": 0, "unknown": 0, "failure_details": collections.Counter()}
    runs = []

    for preview in previews:
        op_id = preview["operation_id"]
        op_cap = preview["planned_max_calls"]
        proc = run_cmd(
            base
            + [
                "--json",
                "simulate",
                "answer",
                "--operation",
                str(op_id),
                "--start-from",
                args.start_from,
                "--max-total-calls",
                str(op_cap),
                "--confirm",
            ],
            timeout=1800,
        )
        try:
            env = parse_json_envelope(proc, f"simulate confirm op #{op_id}")
        except RuntimeError as exc:
            hard_failures.append(str(exc))
            break
        data = env.get("data") if isinstance(env.get("data"), dict) else {}
        op_failed = False
        if proc.returncode != 0:
            hard_failures.append(f"op #{op_id}: nonzero exit rc={proc.returncode}")
            op_failed = True
        if env.get("ok") is not True:
            hard_failures.append(f"op #{op_id}: envelope ok={env.get('ok')!r}")
            op_failed = True
        if data.get("confirmed") is not True:
            hard_failures.append(f"op #{op_id}: confirmed={data.get('confirmed')!r}")
            op_failed = True
        if data.get("execution_disposition") != "completed":
            hard_failures.append(f"op #{op_id}: execution_disposition={data.get('execution_disposition')!r}")
            op_failed = True
        if data.get("failure_stage") is not None:
            hard_failures.append(f"op #{op_id}: failure_stage={data.get('failure_stage')!r}")
            op_failed = True
        for flag in ("report_published", "report_path_verified", "report_durability_confirmed"):
            if data.get(flag) is not True:
                hard_failures.append(f"op #{op_id}: {flag}={data.get(flag)!r}")
                op_failed = True
        if data.get("approved_max_total_calls") != op_cap:
            hard_failures.append(
                f"op #{op_id}: approved_max_total_calls={data.get('approved_max_total_calls')!r} != {op_cap}"
            )
            op_failed = True

        report_path = data.get("report_path")
        full_report = None
        if isinstance(report_path, str) and report_path:
            try:
                full_report, _inode = open_verified_private_report(report_path)
            except Exception as exc:
                hard_failures.append(f"op #{op_id}: private report verification failed: {exc}")
                op_failed = True
        else:
            hard_failures.append(f"op #{op_id}: missing report_path={report_path!r}")
            op_failed = True

        if full_report is not None:
            if full_report.get("submits_to_minepoa") is not False:
                hard_failures.append(f"op #{op_id}: submits_to_minepoa was not false")
                op_failed = True
            if full_report.get("mutates_production_journal") is not False:
                hard_failures.append(f"op #{op_id}: mutates_production_journal was not false")
                op_failed = True
            for field in (
                "operation_id",
                "run_id",
                "start_from",
                "stop_reason",
                "calls_used",
                "execution_disposition",
                "approved_max_total_calls",
            ):
                if full_report.get(field) != data.get(field):
                    hard_failures.append(
                        f"op #{op_id}: stdout/report mismatch on {field}: {data.get(field)!r} != {full_report.get(field)!r}"
                    )
                    op_failed = True
            if full_report.get("operation_id") != op_id:
                hard_failures.append(f"op #{op_id}: report operation_id={full_report.get('operation_id')!r}")
                op_failed = True
            if int(full_report.get("calls_used") or 0) > op_cap:
                hard_failures.append(f"op #{op_id}: calls_used={full_report.get('calls_used')} exceeded cap {op_cap}")
                op_failed = True

            select_requested = (data.get("stage_routes") or {}).get("select")
            saw_unknown = False
            for slot in full_report.get("slots") or []:
                if saw_unknown:
                    hard_failures.append(f"op #{op_id}: slot #{slot.get('slot_id')} ran after unknown slot")
                    op_failed = True
                if slot.get("execution") == "unknown":
                    saw_unknown = True
                if slot.get("stage") == "select":
                    slot_req = slot.get("requested_route") or select_requested
                    rk = route_key_for_select(slot, slot_req)
                    bucket = route_stats[rk] if rk is not None else unattributed
                    if slot.get("execution") in ("completed", "unknown"):
                        bucket["executed"] += 1
                    if slot.get("outcome") == "invalid":
                        bucket["invalid"] += 1
                        bucket["failure_details"][slot.get("select_failure") or "unspecified"] += 1
                    elif slot.get("outcome") == "unknown":
                        bucket["unknown"] += 1
                    check_select_hard_gates(slot, f"op #{op_id} slot #{slot.get('slot_id')}", hard_failures)

            cmp_data = full_report.get("simulated_local_comparison")
            if isinstance(cmp_data, dict):
                basis = cmp_data.get("basis")
                if saw_unknown:
                    if basis != "skipped_after_unknown_slot":
                        hard_failures.append(f"op #{op_id}: comparison ran after unknown slot (basis={basis})")
                        op_failed = True
                elif basis not in (
                    "identical_to_historical_baseline",
                    "skipped_run_deadline_reached",
                    "skipped_after_unknown_slot",
                ):
                    if cmp_data.get("execution") != "not_started":
                        cmp_req = cmp_data.get("requested_route") or select_requested
                        rk = route_key_for_select(cmp_data, cmp_req)
                        bucket = route_stats[rk] if rk is not None else unattributed
                        bucket["executed"] += 1
                        if cmp_data.get("execution") == "unknown":
                            bucket["unknown"] += 1
                        elif (
                            cmp_data.get("preferred") == "undecided"
                            and cmp_data.get("reason_code") == "artifact_select_invalid"
                        ):
                            bucket["invalid"] += 1
                            bucket["failure_details"][cmp_data.get("select_failure") or "unspecified"] += 1
                    check_select_hard_gates(cmp_data, f"op #{op_id} comparison", hard_failures)

        runs.append(
            {
                "operation_id": op_id,
                "rc": proc.returncode,
                "run_id": data.get("run_id"),
                "stop_reason": data.get("stop_reason"),
                "approved_max_total_calls": op_cap,
                "calls_used": data.get("calls_used"),
                "duration_seconds": data.get("duration_seconds"),
                "execution_disposition": data.get("execution_disposition"),
                "winner_naturalness": data.get("winner_naturalness"),
            }
        )
        if op_failed:
            break

    daemon_after = sample_daemon_state(state_dir, agmi_bin)
    surviving_workers = sorted(sample_worker_pids() - workers_before)
    if surviving_workers:
        hard_failures.append(f"surviving simulation worker PIDs after cleanup: {surviving_workers}")

    daemon_gate = validate_daemon_brackets(
        daemon_before, daemon_after, args.max_rss_delta_mib, args.unmanaged, hard_failures
    )
    rate_gate, min_required = evaluate_route_telemetry(route_stats, unattributed, args.min_select_samples)

    total_executed = sum(v["executed"] for v in route_stats.values()) + unattributed["executed"]
    total_invalid = sum(v["invalid"] for v in route_stats.values()) + unattributed["invalid"]
    total_unknown = sum(v["unknown"] for v in route_stats.values()) + unattributed["unknown"]
    routes_out = {
        k: {
            "executed": v["executed"],
            "invalid": v["invalid"],
            "unknown": v["unknown"],
            "failure_details": dict(v["failure_details"]),
            "route_gate": (
                "fail"
                if v["invalid"] > 0 or v["unknown"] > 0
                else ("insufficient_evidence" if v["executed"] < min_required else "pass")
            ),
        }
        for k, v in sorted(route_stats.items())
    }
    unattributed_out = {
        "executed": unattributed["executed"],
        "invalid": unattributed["invalid"],
        "unknown": unattributed["unknown"],
        "failure_details": dict(unattributed["failure_details"]),
    }

    report = {
        "mode": "confirmed",
        "binary": str(agmi_bin),
        "sha256": confirm_sha,
        "runs": runs,
        "select_telemetry": {
            "executed": total_executed,
            "invalid": total_invalid,
            "unknown": total_unknown,
            "min_samples_required_per_route": min_required,
            "routes": routes_out,
            "unattributed": unattributed_out,
            "rate_gate": rate_gate,
        },
        "daemon_gate": daemon_gate,
        "daemon_before": daemon_before,
        "daemon_after": daemon_after,
        "hard_failures": hard_failures,
    }
    print(json.dumps(report, indent=2))
    sys.exit(1 if hard_failures or rate_gate == "fail" else 0)


if __name__ == "__main__":
    main()
