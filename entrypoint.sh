#!/usr/bin/env bash
set -euo pipefail

# Mount bpffs if not already mounted (so `djinn trap/untrap/list` can open pinned maps).
if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
  mount -t bpf bpffs /sys/fs/bpf || true
fi

# Start the real OpenSSH daemon on port 22, completely untouched.
/usr/sbin/sshd -E /var/log/real-sshd.log

echo "[entrypoint] real sshd listening on :22 (log: /var/log/real-sshd.log)"
exec /usr/local/bin/djinn run \
  --bpf /usr/local/lib/djinn/djinn.bpf.o \
  --listen "${DJINN_LISTEN:-127.13.37.1:2222}" \
  --ssh-port "${DJINN_SSH_PORT:-22}" \
  --tripwire-port "${DJINN_TRIPWIRE_PORT:-2375}" \
  --hostname "${DJINN_FAKE_HOSTNAME:-prod-gpu-01}"
