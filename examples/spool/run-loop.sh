#!/usr/bin/env bash
# Minimal single-writer supervision loop for non-systemd Linux containers.
# Supports either AGMI_ROOT=<dir> (default $HOME/agmi) OR AGMI_CONFIG=<path> (mutually exclusive).
# Start detached: setsid nohup env AGMI_ROOT="$AGMI_ROOT" "$AGMI_ROOT/bin/run-loop.sh" </dev/null >/dev/null 2>&1 &
# Stop cleanly:   AGMI_ROOT="$AGMI_ROOT" "$AGMI_ROOT/bin/run-loop.sh" stop
set -u
umask 077

if [ -n "${AGMI_CONFIG:-}" ] && [ -n "${AGMI_ROOT:-}" ]; then
  echo "Set AGMI_ROOT or AGMI_CONFIG, not both." >&2
  exit 2
fi

if [ -n "${AGMI_CONFIG:-}" ]; then
  CTRL_DIR="$(dirname "$AGMI_CONFIG")"
  RUN_ARGS=(--config "$AGMI_CONFIG" run)
  DEFAULT_BIN=""
else
  AGMI_ROOT="${AGMI_ROOT:-$HOME/agmi}"
  CTRL_DIR="$AGMI_ROOT"
  RUN_ARGS=(--root "$AGMI_ROOT" run)
  DEFAULT_BIN="$AGMI_ROOT/bin/agmi"
fi

if [ -n "${AGMI_BIN:-}" ]; then
  BIN="$AGMI_BIN"
  [ -x "$BIN" ] || { echo "AGMI_BIN is not executable: $BIN" >&2; exit 2; }
elif [ -n "$DEFAULT_BIN" ] && [ -x "$DEFAULT_BIN" ]; then
  BIN="$DEFAULT_BIN"
else
  BIN="$(command -v agmi 2>/dev/null || true)"
  [ -n "$BIN" ] && [ -x "$BIN" ] || { echo "agmi binary not found; set AGMI_BIN" >&2; exit 2; }
fi

mkdir -m 0700 -p "$CTRL_DIR" || exit 1
SCRIPT_NAME="$(basename "$0")"
LOCKFILE="$CTRL_DIR/.run-loop.lock"
PIDFILE="$CTRL_DIR/.run-loop.pid"
STOPFILE="$CTRL_DIR/.run-loop.stop"
LOGFILE="$CTRL_DIR/run-loop.log"

is_loop_pid() {
  local pid="$1" lock_real fd_real
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
  lock_real="$(readlink -f "$LOCKFILE" 2>/dev/null || true)"
  fd_real="$(readlink -f "/proc/$pid/fd/9" 2>/dev/null || true)"
  [ -n "$lock_real" ] && [ "$fd_real" = "$lock_real" ] || return 1
  [ -r "/proc/$pid/cmdline" ] && tr '\0' ' ' < "/proc/$pid/cmdline" | grep -Fq "$SCRIPT_NAME"
}

if [ "${1:-}" = "stop" ]; then
  touch "$STOPFILE" || exit 1
  if [ ! -e "$LOCKFILE" ] || (exec 8>>"$LOCKFILE" && flock -n 8); then
    rm -f "$PIDFILE"
    exit 0
  fi
  loop_pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  if ! is_loop_pid "$loop_pid"; then
    echo "run-loop lock is held but PID could not be verified ($PIDFILE)" >&2
    exit 1
  fi
  kill -TERM "$loop_pid" 2>/dev/null || true
  for _ in $(seq 1 45); do
    if (exec 8>>"$LOCKFILE" && flock -n 8); then
      exit 0
    fi
    sleep 1
  done
  echo "timed out waiting for agmi run-loop (pid $loop_pid) to stop" >&2
  exit 1
fi

exec 9>>"$LOCKFILE" || exit 1
flock -n 9 || { echo "agmi run-loop already running" >&2; exit 1; }
rm -f "$STOPFILE" || exit 1
printf '%s\n' "$$" > "$PIDFILE" || exit 1

child=""
stopping=0
on_stop() {
  stopping=1
  touch "$STOPFILE" 2>/dev/null || true
  if [ -n "$child" ] && kill -0 "$child" 2>/dev/null; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
}
trap on_stop TERM INT

delay=5
while [ "$stopping" -eq 0 ] && [ ! -f "$STOPFILE" ]; do
  start="$(date +%s)"
  "$BIN" "${RUN_ARGS[@]}" >> "$LOGFILE" 2>&1 &
  child=$!
  if [ "$stopping" -eq 1 ] || [ -f "$STOPFILE" ]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
    child=""
    break
  fi
  wait "$child"
  rc=$?
  child=""
  ran=$(( $(date +%s) - start ))
  printf '%s agmi exited rc=%s after %ss\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$rc" "$ran" >> "$LOGFILE"
  [ "$stopping" -eq 1 ] || [ -f "$STOPFILE" ] && break
  [ "$ran" -ge 600 ] && delay=5
  sleep "$delay" &
  child=$!
  if [ "$stopping" -eq 1 ] || [ -f "$STOPFILE" ]; then
    kill -TERM "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
    child=""
    break
  fi
  wait "$child" || true
  child=""
  delay=$(( delay * 2 ))
  [ "$delay" -gt 300 ] && delay=300
done

rm -f "$PIDFILE"
