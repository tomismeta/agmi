#!/usr/bin/env python3
"""Run non-Docker agmi black-box Python smoke suites concurrently with balanced LPT sharding."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time


REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Suite:
    name: str
    script: str
    args: tuple[str, ...] = ()
    needs_binary: bool = True
    linux_only: bool = False


STATIC_SUITES: tuple[Suite, ...] = (
    Suite("recovery:cold-restart", "tests/recovery_smoke.py"),
    Suite("recovery:bound-job", "tests/recovery_smoke.py", ("--bound-job",)),
    Suite("recovery:stalled-judge", "tests/recovery_smoke.py", ("--stalled-judge",)),
    Suite(
        "recovery:hermes-bound-job",
        "tests/recovery_smoke.py",
        ("--harness", "hermes", "--bound-job"),
    ),
    Suite("recovery:slow-inventory", "tests/recovery_smoke.py", ("--slow-inventory",)),
    Suite("recovery:bad-identity", "tests/recovery_smoke.py", ("--bad-identity",)),
    Suite("recovery:unanchored", "tests/recovery_smoke.py", ("--unanchored",)),
    Suite("runtime-reliability", "tests/runtime_reliability_smoke.py"),
    Suite("admin", "tests/admin_smoke.py"),
    Suite("stale-seed", "tests/stale_seed_smoke.py"),
    Suite("lifecycle", "tests/lifecycle_smoke.py"),
    Suite("installer", "tests/installer_smoke.py", linux_only=True),
    Suite("writer-continuity", "tests/writer_continuity_smoke.py"),
    Suite("registration", "tests/registration_smoke.py"),
    Suite("endpoints", "tests/endpoints_smoke.py"),
)

# Multi-scenario suites whose authoritative scenario registries are discovered dynamically
# via `--list-scenarios` so newly added scenarios can never be silently omitted.
SCENARIO_SUITES: tuple[tuple[str, str], ...] = (
    ("participation", "tests/participation_smoke.py"),
    ("work-first", "tests/work_first_smoke.py"),
    ("queued-polling", "tests/queued_polling_smoke.py"),
    ("continuity", "tests/continuity_smoke.py"),
)

NATIVE_BRIDGE_SUITE = Suite(
    "native-bridge", "tests/native_bridge_smoke.py", needs_binary=False
)

# Checked-in measured duration weights (seconds) used for deterministic LPT shard balancing.
# Unknown/newly-added suites receive DEFAULT_WEIGHT so they are always scheduled.
DEFAULT_WEIGHT: float = 15.0
SUITE_WEIGHTS: dict[str, float] = {
    "continuity:accepted_linked_continuity": 69.0,
    "runtime-reliability": 55.0,
    "endpoints": 42.0,
    "registration": 42.0,
    "lifecycle": 39.0,
    "participation:mine_epoch": 31.0,
    "stale-seed": 29.0,
    "participation:manual": 29.0,
    "queued-polling:nested_disputed_expiry": 29.0,
    "queued-polling:contradictory_expiry": 29.0,
    "participation:rollover": 28.0,
    "work-first:independent_caps": 26.0,
    "queued-polling:transient_job_loss": 21.0,
    "participation:fences": 20.0,
    "installer": 20.0,
    "participation:retry": 16.0,
    "participation:local_retry": 15.0,
    "participation:retry_after": 14.0,
    "work-first:partial_inventory_malformed": 14.0,
    "work-first:partial_inventory_active": 14.0,
    "work-first:partial_inventory_read_only": 14.0,
    "work-first:challenge_stalled_body_floor": 14.0,
    "continuity:historical_continuity": 14.0,
    "participation:mine_retry_floor": 13.0,
    "work-first:challenge_retry_floor": 13.0,
    "work-first:stalled_assignments": 13.0,
    "participation:inclusion": 13.0,
    "work-first:mine_unanswered": 12.0,
    "writer-continuity": 12.0,
    "queued-polling:retained_floor": 11.0,
    "queued-polling:fast_polling": 11.0,
    "queued-polling:retry_age": 11.0,
    "queued-polling:independent_scope": 11.0,
    "work-first:pause_fence": 11.0,
    "continuity:identity_rollover": 10.0,
    "recovery:stalled-judge": 10.0,
    "participation:changed_epoch": 9.0,
    "work-first:stalled_job": 9.0,
    "work-first:recovery_active_policy": 9.0,
    "queued-polling:slow_bad_jobs": 9.0,
    "continuity:accepted_linked_unlinked_and_floor": 8.0,
    "participation:slow_read": 8.0,
    "queued-polling:due_backlog": 8.0,
    "work-first:lane_pause_isolation": 8.0,
    "work-first:stalled_receipt": 7.0,
    "recovery:cold-restart": 7.0,
    "work-first:restart_draft": 7.0,
    "recovery:unanchored": 6.0,
    "queued-polling:risk_health": 5.0,
    "native-bridge": 4.0,
    "participation:final": 4.0,
    "admin": 4.0,
    "recovery:hermes-bound-job": 3.0,
    "work-first:read_only_assessment": 3.0,
    "work-first:read_only_abstention": 3.0,
    "recovery:bound-job": 3.0,
    "recovery:bad-identity": 3.0,
    "continuity:targeted_judgment": 3.0,
    "work-first:reads_timeout": 2.0,
    "recovery:slow-inventory": 1.0,
    "queued-polling:policy_administration": 1.0,
}


def suite_weight(suite: Suite) -> float:
    if suite.name in SUITE_WEIGHTS:
        return SUITE_WEIGHTS[suite.name]
    if suite.name.startswith("work-first:reads_"):
        return 1.0
    return DEFAULT_WEIGHT


def discover_scenario_suites() -> list[Suite]:
    expanded: list[Suite] = []
    for prefix, script in SCENARIO_SUITES:
        script_path = REPO_ROOT / script
        proc = subprocess.run(
            [sys.executable, "-B", str(script_path), "--list-scenarios"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to list scenarios from {script} (rc={proc.returncode}): {proc.stderr.strip()}"
            )
        names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not names or len(names) != len(set(names)):
            raise RuntimeError(f"Invalid or duplicate scenario inventory from {script}: {names}")
        for name in names:
            expanded.append(Suite(f"{prefix}:{name}", script, ("--scenario", name)))
    return expanded


def all_suites(include_native_bridge: bool) -> list[Suite]:
    suites = list(STATIC_SUITES) + discover_scenario_suites()
    if include_native_bridge:
        suites.insert(0, NATIVE_BRIDGE_SUITE)
    names = [s.name for s in suites]
    if len(names) != len(set(names)):
        raise RuntimeError(f"Duplicate smoke suite names discovered: {names}")
    return suites


def parse_shard(spec: str) -> tuple[int, int]:
    parts = spec.split("/")
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(f"invalid shard '{spec}', expected K/N")
    try:
        index = int(parts[0])
        total = int(parts[1])
    except ValueError as err:
        raise argparse.ArgumentTypeError(f"invalid shard '{spec}': {err}") from err
    if total < 1 or index < 1 or index > total:
        raise argparse.ArgumentTypeError(
            f"invalid shard '{spec}', require 1 <= K <= N"
        )
    return index, total


def partition_shards(suites: list[Suite], total: int) -> list[list[Suite]]:
    """Deterministic LPT bin-packing across N shards with exact-cover self-check."""
    ordered = sorted(suites, key=lambda s: (-suite_weight(s), s.name))
    shards: list[list[Suite]] = [[] for _ in range(total)]
    loads: list[float] = [0.0 for _ in range(total)]
    for suite in ordered:
        best = min(range(total), key=lambda idx: (loads[idx], len(shards[idx]), idx))
        shards[best].append(suite)
        loads[best] += suite_weight(suite)
    # Exact-cover invariant: shards must be pairwise disjoint and cover every authoritative item.
    assigned = [s.name for shard in shards for s in shard]
    expected = [s.name for s in suites]
    assert len(assigned) == len(expected) and set(assigned) == set(expected), (
        f"shard partition mismatch: {len(assigned)} != {len(expected)}"
    )
    return shards


def plan_digest(shards: list[list[Suite]]) -> str:
    payload = "\n---\n".join("\n".join(s.name for s in shard) for shard in shards)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def select_suites(
    suites: list[Suite], shard: tuple[int, int] | None, substring: str | None
) -> tuple[list[Suite], str | None]:
    selected = suites
    if substring:
        needle = substring.lower()
        selected = [s for s in selected if needle in s.name.lower() or needle in s.script.lower()]
    if shard is not None:
        index, total = shard
        shards = partition_shards(selected, total)
        return shards[index - 1], plan_digest(shards)
    return sorted(selected, key=lambda s: (-suite_weight(s), s.name)), None


class _RollingTail:
    """Fixed-capacity rolling tail buffer updated live on every read (zero temp files)."""

    __slots__ = ("_chunks", "_total", "_max_bytes")

    def __init__(self, max_bytes: int) -> None:
        from collections import deque

        self._chunks: deque[bytes] = deque()
        self._total = 0
        self._max_bytes = max(0, max_bytes)

    def push(self, data: bytes) -> None:
        if not data or self._max_bytes == 0:
            return
        if len(data) >= self._max_bytes:
            self._chunks.clear()
            self._chunks.append(data[-self._max_bytes :])
            self._total = self._max_bytes
            return
        self._chunks.append(data)
        self._total += len(data)
        while self._total > self._max_bytes and self._chunks:
            overflow = self._total - self._max_bytes
            head = self._chunks[0]
            if len(head) <= overflow:
                self._chunks.popleft()
                self._total -= len(head)
            else:
                self._chunks[0] = head[overflow:]
                self._total -= overflow
                break

    def text(self) -> str:
        return b"".join(self._chunks).decode("utf-8", "replace")


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    import signal

    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def run_command_bounded(
    cmd: list[str], cwd: Path, timeout_seconds: int, max_bytes: int = 16384
) -> tuple[int, float, str, str]:
    """Run a command in its own process group with thread-free non-blocking selector capture."""
    import selectors

    started = time.monotonic()
    deadline = started + timeout_seconds
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert proc.stdout is not None and proc.stderr is not None
    out_ring = _RollingTail(max_bytes)
    err_ring = _RollingTail(max_bytes)
    selector = selectors.DefaultSelector()
    timed_out = False
    rc: int | None = None
    post_exit_deadline: float | None = None

    try:
        for stream, ring in ((proc.stdout, out_ring), (proc.stderr, err_ring)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, ring)

        while True:
            now = time.monotonic()
            if rc is None:
                rc = proc.poll()
                if rc is not None:
                    post_exit_deadline = min(deadline, now + 2.0)

            active_map = selector.get_map()
            if not active_map and rc is not None:
                break

            limit = post_exit_deadline if post_exit_deadline is not None else deadline
            if now >= limit:
                if rc is None:
                    timed_out = True
                    _kill_process_group(proc)
                    rc = 124
                else:
                    # Child exited, but an inherited grandchild held a pipe open past grace window.
                    _kill_process_group(proc)
                break

            wait_slice = min(0.05, max(0.005, limit - now))
            if active_map:
                for key, _ in selector.select(timeout=wait_slice):
                    stream = key.fileobj
                    ring: _RollingTail = key.data
                    fd = stream.fileno()
                    while time.monotonic() < limit:
                        try:
                            chunk = os.read(fd, 4096)
                        except BlockingIOError:
                            break
                        except OSError:
                            chunk = b""
                        if not chunk:
                            selector.unregister(stream)
                            try:
                                stream.close()
                            except OSError:
                                pass
                            break
                        ring.push(chunk)
            else:
                time.sleep(wait_slice)
    finally:
        for key in list(selector.get_map().values()):
            selector.unregister(key.fileobj)
        selector.close()
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _kill_process_group(proc)

    elapsed = time.monotonic() - started
    out_text = out_ring.text()
    err_text = err_ring.text()
    if timed_out:
        err_text = f"TIMEOUT after {timeout_seconds}s\n{err_text}"[-max_bytes:]
    return (124 if rc is None else rc), elapsed, out_text, err_text


def run_suite(
    suite: Suite, binary: Path | None, timeout_seconds: int
) -> tuple[Suite, int, float, str, str]:
    cmd = [sys.executable, "-B", "-u", str(REPO_ROOT / suite.script)]
    if suite.needs_binary:
        assert binary is not None
        cmd.append(str(binary))
    cmd.extend(suite.args)
    rc, elapsed, out_text, err_text = run_command_bounded(cmd, REPO_ROOT, timeout_seconds)
    return suite, rc, elapsed, out_text, err_text


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run non-Docker agmi black-box Python smoke suites in parallel."
    )
    parser.add_argument(
        "binary",
        nargs="?",
        default=str(REPO_ROOT / "target/debug/agmi"),
        help="Path to the agmi binary (default: target/debug/agmi)",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 4, 8),
        help="Maximum concurrent smoke suites (default: min(cpus, 8))",
    )
    parser.add_argument(
        "--shard",
        type=parse_shard,
        default=None,
        help="Run shard K/N (1-indexed), e.g. --shard 1/4",
    )
    parser.add_argument(
        "--filter",
        default=None,
        help="Only run suites whose name or script contains this substring",
    )
    parser.add_argument(
        "--include-native-bridge",
        action="store_true",
        help="Include tests/native_bridge_smoke.py in the run",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-suite timeout in seconds (default: 600)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List selected suites and exit",
    )
    args = parser.parse_args()

    suites = all_suites(args.include_native_bridge)
    selected, digest = select_suites(suites, args.shard, args.filter)
    skipped_linux: list[Suite] = []
    if sys.platform != "linux" and not args.list:
        skipped_linux = [s for s in selected if s.linux_only]
        selected = [s for s in selected if not s.linux_only]
    if args.list:
        for suite in selected:
            extra = f" {' '.join(suite.args)}" if suite.args else ""
            print(f"{suite.name}\t{suite_weight(suite):.1f}\t{suite.script}{extra}")
        return 0

    if not selected and not skipped_linux:
        print("No smoke suites matched selection.", file=sys.stderr)
        return 1

    binary: Path | None = None
    if any(s.needs_binary for s in selected):
        binary = Path(args.binary).resolve()
        if not binary.is_file():
            print(f"agmi binary not found: {binary}", file=sys.stderr)
            return 2

    jobs = max(1, min(args.jobs, len(selected))) if selected else 1
    wall_start = time.monotonic()
    plan_info = f" (plan={digest})" if digest else ""
    print(
        f"Running {len(selected)} smoke suite(s) with {jobs} worker(s){plan_info}...",
        flush=True,
    )
    for suite in skipped_linux:
        print(f"  SKIP  {suite.name:<44} (linux-only)", flush=True)

    failures: list[tuple[Suite, int, float, str, str]] = []
    passed = 0
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        future_map = {
            pool.submit(run_suite, suite, binary, args.timeout): suite for suite in selected
        }
        for fut in as_completed(future_map):
            suite, rc, elapsed, out, err = fut.result()
            if rc == 0:
                passed += 1
                print(f"  PASS  {suite.name:<44} {elapsed:6.1f}s", flush=True)
            else:
                failures.append((suite, rc, elapsed, out, err))
                print(f"  FAIL  {suite.name:<44} {elapsed:6.1f}s (exit {rc})", flush=True)

    wall_elapsed = time.monotonic() - wall_start
    print(
        f"Summary: {passed}/{len(selected)} passed, {len(failures)} failed in {wall_elapsed:.1f}s",
        flush=True,
    )

    for suite, rc, elapsed, out, err in failures:
        print(f"\n=== FAILURE: {suite.name} ({suite.script} {' '.join(suite.args)}) rc={rc} ===", file=sys.stderr)
        if out:
            print("--- stdout ---", file=sys.stderr)
            print(out[-8000:], file=sys.stderr)
        if err:
            print("--- stderr ---", file=sys.stderr)
            print(err[-8000:], file=sys.stderr)

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
