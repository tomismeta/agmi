#!/usr/bin/env bash
# Run one or more commands inside an isolated, network-disabled systemd Docker fixture container.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: tools/run-systemd-fixture.sh \
  --name NAME \
  --image IMAGE_ID \
  --binary PATH \
  [--mount HOST:/CONTAINER:ro ...] \
  [--wait-user-systemd] \
  [--as-fixture-user] \
  [--timeout SECS] \
  -- CMD [ARGS...] [--then CMD2 [ARGS...]]
EOF
}

name=""
image="${FIXTURE_IMAGE_ID:-}"
binary=""
wait_user_systemd=0
as_fixture_user=0
timeout_secs=""
extra_mounts=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)
      [[ $# -ge 2 ]] || { echo "ERROR: --name requires a value" >&2; exit 2; }
      name="$2"
      shift 2
      ;;
    --image)
      [[ $# -ge 2 ]] || { echo "ERROR: --image requires a value" >&2; exit 2; }
      image="$2"
      shift 2
      ;;
    --binary)
      [[ $# -ge 2 ]] || { echo "ERROR: --binary requires a value" >&2; exit 2; }
      binary="$2"
      shift 2
      ;;
    --mount)
      [[ $# -ge 2 ]] || { echo "ERROR: --mount requires HOST:/CONTAINER:ro" >&2; exit 2; }
      extra_mounts+=("$2")
      shift 2
      ;;
    --wait-user-systemd)
      wait_user_systemd=1
      shift
      ;;
    --as-fixture-user)
      as_fixture_user=1
      shift
      ;;
    --timeout)
      [[ $# -ge 2 ]] || { echo "ERROR: --timeout requires positive integer seconds" >&2; exit 2; }
      timeout_secs="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

[[ -n "$name" ]] || { echo "ERROR: --name is required" >&2; exit 2; }
[[ -n "$image" ]] || { echo "ERROR: --image (or FIXTURE_IMAGE_ID) is required" >&2; exit 2; }
[[ -n "$binary" ]] || { echo "ERROR: --binary is required" >&2; exit 2; }
[[ -f "$binary" && ! -L "$binary" ]] || { echo "ERROR: --binary must be a regular file: $binary" >&2; exit 2; }

if [[ -n "$timeout_secs" && ! "$timeout_secs" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: --timeout must be a positive integer: $timeout_secs" >&2
  exit 2
fi

if (( ${#extra_mounts[@]} > 0 )); then
  for mount_spec in "${extra_mounts[@]}"; do
    case "$mount_spec" in
      *:/*:ro)
        host_path="${mount_spec%%:*}"
        remainder="${mount_spec#*:}"
        container_path="${remainder%:ro}"
        if [[ -z "$host_path" || "$container_path" != /* || "$container_path" == *:* || ! -e "$host_path" ]]; then
          echo "ERROR: invalid --mount spec (expected HOST:/CONTAINER:ro with existing host path): $mount_spec" >&2
          exit 2
        fi
        ;;
      *)
        echo "ERROR: --mount must be read-only HOST:/CONTAINER:ro: $mount_spec" >&2
        exit 2
        ;;
    esac
  done
fi

if (( $# == 0 )); then
  echo "ERROR: missing container command after --" >&2
  usage
  exit 2
fi

slice_len=0
for arg in "$@"; do
  if [[ "$arg" == "--then" ]]; then
    if (( slice_len == 0 )); then
      echo "ERROR: empty command before --then" >&2
      exit 2
    fi
    slice_len=0
  else
    slice_len=$((slice_len + 1))
  fi
done
if (( slice_len == 0 )); then
  echo "ERROR: trailing --then without command" >&2
  exit 2
fi

trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker_args=(
  run -d
  --name "$name"
  --pull=never
  --privileged
  --cgroupns=private
  --network=none
  --tmpfs /run
  --tmpfs /run/lock
  --tmpfs /tmp:exec,mode=1777
  -v "$PWD:/src:ro"
  -v "$binary:/input/agmi:ro"
)
if (( ${#extra_mounts[@]} > 0 )); then
  for mount_spec in "${extra_mounts[@]}"; do
    docker_args+=(-v "$mount_spec")
  done
fi
docker_args+=("$image")

docker "${docker_args[@]}"

if (( wait_user_systemd == 1 )); then
  timeout 60 docker exec "$name" sh -c \
    'until systemctl start user@17321.service; do sleep 1; done'
fi

run_in_container() {
  local exec_cmd=()
  if [[ -n "$timeout_secs" ]]; then
    exec_cmd+=(timeout "$timeout_secs")
  fi
  exec_cmd+=(docker exec "$name")
  if (( as_fixture_user == 1 )); then
    exec_cmd+=(
      runuser -u agmi-systemd-fixture -- env
      HOME=/home/agmi-systemd-fixture
      XDG_RUNTIME_DIR=/run/user/17321
      DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/17321/bus
    )
  fi
  exec_cmd+=("$@")
  "${exec_cmd[@]}"
}

current_cmd=()
for arg in "$@"; do
  if [[ "$arg" == "--then" ]]; then
    run_in_container "${current_cmd[@]}"
    current_cmd=()
  else
    current_cmd+=("$arg")
  fi
done
run_in_container "${current_cmd[@]}"
