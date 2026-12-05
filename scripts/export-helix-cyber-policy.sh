#!/usr/bin/env bash
# Compile bpf/djinn.bpf.c and emit a Helix Cyber `shirudo.shield` JSON policy
# ready for signed fleet deployment via cyberd (requires cyberd with sk_lookup
# and custom map pinning support).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SHIELD_ID="${SHIELD_ID:-djinn}"
SSH_PORT="${SSH_PORT:-22}"
TRIPWIRE_PORT="${TRIPWIRE_PORT:-2375}"
MODE="${MODE:-enforce}"
OUT_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)
      OUT_FILE="$2"
      shift 2
      ;;
    --shield-id)
      SHIELD_ID="$2"
      shift 2
      ;;
    --ssh-port)
      SSH_PORT="$2"
      shift 2
      ;;
    --tripwire-port)
      TRIPWIRE_PORT="$2"
      shift 2
      ;;
    --mode)
      MODE="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: ./scripts/export-helix-cyber-policy.sh [options]

Compiles bpf/djinn.bpf.c to a CO-RE ELF object and emits a Helix Cyber
`shirudo.shield` JSON spec with SHA-256 integrity digest and `.rodata` defaults.

Options:
  -o, --output <file>       Write JSON to <file> instead of stdout
  --shield-id <id>          Shield ID (default: djinn; maps pin under /sys/fs/bpf/cyberd/custom/<id>/maps)
  --ssh-port <port>         Default SSH port in .rodata (default: 22)
  --tripwire-port <port>    Default canary port in .rodata, 0 disables (default: 2375)
  --mode <enforce|observe>  Policy mode (default: enforce)
USAGE
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
OBJ_PATH="$TMP_DIR/djinn.bpf.o"

compile_local() {
  local arch_inc="/usr/include/$(uname -m)-linux-gnu"
  local inc_flags=()
  if [[ -d "$arch_inc" ]]; then
    inc_flags+=("-I${arch_inc}")
  fi
  clang -O2 -g -target bpf -Wall -Werror \
    "${inc_flags[@]}" \
    -c "$ROOT_DIR/bpf/djinn.bpf.c" -o "$OBJ_PATH"
}

compile_docker() {
  local cid=""
  docker build --target builder -t djinn-bpf-builder -q "$ROOT_DIR" >/dev/null
  cid="$(docker create djinn-bpf-builder)"
  trap 'docker rm -f "$cid" >/dev/null 2>&1 || true; rm -rf "$TMP_DIR"' EXIT
  docker cp "${cid}:/djinn.bpf.o" "$OBJ_PATH"
  docker rm -f "$cid" >/dev/null
  trap 'rm -rf "$TMP_DIR"' EXIT
}

if command -v clang >/dev/null 2>&1 && [[ -f /usr/include/bpf/bpf_helpers.h ]]; then
  compile_local
elif command -v docker >/dev/null 2>&1; then
  echo "[export] local clang/libbpf-dev not found; compiling djinn.bpf.o via Docker..." >&2
  compile_docker
else
  echo "error: need either clang + libbpf-dev or docker to compile bpf/djinn.bpf.c" >&2
  exit 1
fi

SHA256="$(sha256sum "$OBJ_PATH" | awk '{print $1}')"
B64="$(base64 -w 0 "$OBJ_PATH" 2>/dev/null || base64 "$OBJ_PATH" | tr -d '\n')"

JSON="$(cat <<EOF
{
  "shield_id": "${SHIELD_ID}",
  "package": "openssh-server",
  "mode": "${MODE}",
  "target": "stock_ebpf",
  "hook": "sk_lookup",
  "min_kernel": "5.9",
  "ebpf_object_base64": "${B64}",
  "ebpf_object_sha256": "${SHA256}",
  "rodata": {
    "default_ssh_port": ${SSH_PORT},
    "default_tripwire_port": ${TRIPWIRE_PORT}
  }
}
EOF
)"

if [[ -n "$OUT_FILE" ]]; then
  printf '%s\n' "$JSON" > "$OUT_FILE"
  echo "[export] wrote Helix Cyber shirudo.shield policy -> $OUT_FILE (sha256=$SHA256)" >&2
  echo "[export] once deployed by cyberd, run: djinn microverse --map-dir /sys/fs/bpf/cyberd/custom/${SHIELD_ID}/maps" >&2
else
  printf '%s\n' "$JSON"
fi
