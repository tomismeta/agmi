#!/usr/bin/env bash
# Fetch and cryptographically verify pinned release fixtures for CI acceptance jobs.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  tools/fetch-release-fixture.sh v0.3.2
  tools/fetch-release-fixture.sh v0.4.4
  tools/fetch-release-fixture.sh v0.7.0
  tools/fetch-release-fixture.sh v0.7.1
  tools/fetch-release-fixture.sh v0.8.0
  tools/fetch-release-fixture.sh v0.5.1
  tools/fetch-release-fixture.sh v0.5.0
  tools/fetch-release-fixture.sh omp <version> <sha256>
EOF
}

fetch_https() {
  local url="$1"
  local dest="$2"
  curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    "$url" --output "$dest"
}

verify_sha256() {
  local expected="$1"
  local path="$2"
  printf '%s  %s\n' "$expected" "$path" | sha256sum --strict --check
}

if (( $# < 1 )); then
  usage
  exit 2
fi

case "$1" in
  v0.3.2)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    v032_dir="$RUNNER_TEMP/agmi-v032"
    rm -rf "$v032_dir"
    mkdir -p "$v032_dir"
    tarball="$v032_dir/agmi-v0.3.2.tar.gz"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.3.2/agmi-v0.3.2-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "7256b1546a809edd3e429250b49d17af1df4ed8b428b83f4a1215fdbf57c326d" "$tarball"
    tar -xzf "$tarball" -C "$v032_dir" agmi
    test -f "$v032_dir/agmi" && test ! -L "$v032_dir/agmi"
    chmod 0755 "$v032_dir/agmi"
    v032_sha="$(sha256sum "$v032_dir/agmi" | cut -d ' ' -f 1)"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_V032_BINARY=%s\nAGMI_V032_SHA256=%s\n' "$v032_dir/agmi" "$v032_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.4.4)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    v044_dir="$RUNNER_TEMP/agmi-v044"
    rm -rf "$v044_dir"
    mkdir -p "$v044_dir"
    build_info="$v044_dir/BUILD-INFO.txt"
    tarball="$v044_dir/agmi-v0.4.4.tar.gz"
    binary_sha="a92035f7c2aafb2f6f8609915db9897765eb8637d56afcca84a8dd9f4bc75c68"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.4.4/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "be226d617f130ab4e58511d1e2de216b8f80941413c061198a1ad8839603d41d" "$build_info"
    grep -Fx "package_version=0.4.4" "$build_info"
    grep -Fx "commit=af2119289a794b130df20dcf2b9d4731d6fd23c9" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.4.4/agmi-v0.4.4-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "45c29c9d7878a222a4833cb5e86fc9d890ccf65fc106153b21e9c505592a467a" "$tarball"
    tar -xzf "$tarball" -C "$v044_dir"
    v044_bin="$(find "$v044_dir" -type f -name agmi | head -n 1)"
    test -n "$v044_bin" && test -f "$v044_bin" && test ! -L "$v044_bin"
    verify_sha256 "$binary_sha" "$v044_bin"
    chmod 0755 "$v044_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_V044_BINARY=%s\nAGMI_V044_SHA256=%s\n' "$v044_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.5.1)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    v051_dir="$RUNNER_TEMP/agmi-v051"
    rm -rf "$v051_dir"
    mkdir -p "$v051_dir"
    build_info="$v051_dir/BUILD-INFO.txt"
    tarball="$v051_dir/agmi-v0.5.1.tar.gz"
    binary_sha="56703dbf5e8198eb6bb8b24ad2ccff799dccfe88e502241b234f408bb9cb1025"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.5.1/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "d8b05a0287bf789743dc34ee88e9290a766baa5160c115b6a99029ec157aed03" "$build_info"
    grep -Fx "package_version=0.5.1" "$build_info"
    grep -Fx "commit=62fd1f1acb8523a275ce51043ebf5688d9a43bef" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.5.1/agmi-v0.5.1-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "d256feab3ae96befb388c82324908d76aea3262996853c93b50814ce82af1c10" "$tarball"
    tar -xzf "$tarball" -C "$v051_dir"
    v051_bin="$(find "$v051_dir" -type f -name agmi | head -n 1)"
    test -n "$v051_bin" && test -f "$v051_bin" && test ! -L "$v051_bin"
    verify_sha256 "$binary_sha" "$v051_bin"
    chmod 0755 "$v051_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_V051_BINARY=%s\nAGMI_V051_SHA256=%s\n' "$v051_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.5.0)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    v050_dir="$RUNNER_TEMP/agmi-v050"
    rm -rf "$v050_dir"
    mkdir -p "$v050_dir"
    build_info="$v050_dir/BUILD-INFO.txt"
    tarball="$v050_dir/agmi-v0.5.0.tar.gz"
    binary_sha="6877f5bdf88658d739dc149ea509ed91e759497e51cd2c34d3e72abf7da79e94"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.5.0/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "ea174a55fd1c8450cd4233265ec8686fbd676663b1750cf05f213b9c148b747a" "$build_info"
    grep -Fx "package_version=0.5.0" "$build_info"
    grep -Fx "commit=4b6cd729bfbae1df44370c85afd42c1899e21263" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.5.0/agmi-v0.5.0-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "d918d362f17f311d301b6ca4d0c577c65c63dfa3aa1eb81af21de8a319d53e64" "$tarball"
    tar -xzf "$tarball" -C "$v050_dir"
    v050_bin="$(find "$v050_dir" -type f -name agmi | head -n 1)"
    test -n "$v050_bin" && test -f "$v050_bin" && test ! -L "$v050_bin"
    verify_sha256 "$binary_sha" "$v050_bin"
    chmod 0755 "$v050_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_V050_BINARY=%s\nAGMI_V050_SHA256=%s\n' "$v050_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.7.0)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    prior_dir="$RUNNER_TEMP/agmi-v070"
    rm -rf "$prior_dir"
    mkdir -p "$prior_dir"
    build_info="$prior_dir/BUILD-INFO.txt"
    tarball="$prior_dir/agmi-v0.7.0.tar.gz"
    binary_sha="4089e26a8e20e4aa785b8ff591d390cf8eeb5b1c7ded432d87a96ad8d7479ce4"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.7.0/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "50cd09dab25fd0c89a4623be5bd46803a6c70216e5093558b5b557822ce891ed" "$build_info"
    grep -Fx "package_version=0.7.0" "$build_info"
    grep -Fx "commit=d1c2ca8fc20e4c9d27b3b1e4426bcf479cdbaadc" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.7.0/agmi-v0.7.0-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "289a63b0684fe613692706f60b677e3aba6bfc2163af3e79bdfb486bd228ee79" "$tarball"
    tar -xzf "$tarball" -C "$prior_dir" agmi
    prior_bin="$prior_dir/agmi"
    test -f "$prior_bin" && test ! -L "$prior_bin"
    verify_sha256 "$binary_sha" "$prior_bin"
    chmod 0755 "$prior_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_PRIOR_BIN=%s\nAGMI_PRIOR_SHA256=%s\n' "$prior_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.7.1)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    prior_dir="$RUNNER_TEMP/agmi-v071"
    rm -rf "$prior_dir"
    mkdir -p "$prior_dir"
    build_info="$prior_dir/BUILD-INFO.txt"
    tarball="$prior_dir/agmi-v0.7.1.tar.gz"
    binary_sha="338314fbb33c7b628917899008c0c15fcd869aa2a9c5e4370c1b6a987b19eee2"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.7.1/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "50a727470bd829a3f02c223811fab3d2361f8b530f6e96fb899021688c05a896" "$build_info"
    grep -Fx "package_version=0.7.1" "$build_info"
    grep -Fx "commit=9a6492e7d73eff93dd814cc36a0eb69bee10d2c1" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.7.1/agmi-v0.7.1-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "17c95ae865cdb87d6fbe8c836b3d712b1b66262d7d9ed2ad2a860a0631fe82b3" "$tarball"
    tar -xzf "$tarball" -C "$prior_dir" agmi
    prior_bin="$prior_dir/agmi"
    test -f "$prior_bin" && test ! -L "$prior_bin"
    verify_sha256 "$binary_sha" "$prior_bin"
    chmod 0755 "$prior_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_PRIOR_BIN=%s\nAGMI_PRIOR_SHA256=%s\n' "$prior_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  v0.8.0)
    (( $# == 1 )) || { usage; exit 2; }
    : "${RUNNER_TEMP:?RUNNER_TEMP must be set}"
    prior_dir="$RUNNER_TEMP/agmi-v080"
    rm -rf "$prior_dir"
    mkdir -p "$prior_dir"
    build_info="$prior_dir/BUILD-INFO.txt"
    tarball="$prior_dir/agmi-v0.8.0.tar.gz"
    binary_sha="cd0fcc5cda6e35bed71e64c0c02672bc78fe5d89bfd24d2ecdc4320bfb4fd448"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.8.0/BUILD-INFO.txt" \
      "$build_info"
    verify_sha256 "578c1c46b0bc9698958a35551fa0714f91a19a348e99ab99a64bc1c73c82389c" "$build_info"
    grep -Fx "package_version=0.8.0" "$build_info"
    grep -Fx "commit=53724394794c183fd77817245ab99ea00c0a9bc8" "$build_info"
    grep -Fx "binary_sha256=$binary_sha" "$build_info"
    fetch_https \
      "https://github.com/tomismeta/agmi/releases/download/v0.8.0/agmi-v0.8.0-x86_64-unknown-linux-musl.tar.gz" \
      "$tarball"
    verify_sha256 "855e5042abbc2469e6775c4e35de3e68fc3ed6178ea412de71b08921aab297d3" "$tarball"
    tar -xzf "$tarball" -C "$prior_dir" agmi
    prior_bin="$prior_dir/agmi"
    test -f "$prior_bin" && test ! -L "$prior_bin"
    verify_sha256 "$binary_sha" "$prior_bin"
    chmod 0755 "$prior_bin"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
      printf 'AGMI_PRIOR_BIN=%s\nAGMI_PRIOR_SHA256=%s\n' "$prior_bin" "$binary_sha" >> "$GITHUB_ENV"
    fi
    ;;
  omp)
    (( $# == 3 )) || { usage; exit 2; }
    version="$2"
    sha256="$3"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "ERROR: invalid omp version: $version" >&2; exit 2; }
    [[ "$sha256" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: invalid omp sha256: $sha256" >&2; exit 2; }
    : "${HOME:?HOME must be set}"
    omp_dir="$HOME/.agmi-ci-omp"
    install -d -m 0700 "$omp_dir"
    output="$omp_dir/omp-$version"
    fetch_https \
      "https://github.com/can1357/oh-my-pi/releases/download/v$version/omp-linux-x64" \
      "$output"
    verify_sha256 "$sha256" "$output"
    chmod 0755 "$output"
    ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    echo "ERROR: unknown fixture target: $1" >&2
    usage
    exit 2
    ;;
esac
