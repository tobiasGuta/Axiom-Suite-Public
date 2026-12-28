#!/usr/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
case "${1:-}" in
  preflight|qualify) ;;
  *) echo "Usage: $0 {preflight|qualify}" >&2; exit 64 ;;
esac
exec /usr/bin/systemd-run --user --scope --quiet \
  -p CPUQuota=200% \
  -p MemoryMax=1G \
  -p MemorySwapMax=0 \
  -p TasksMax=192 \
  -p RuntimeMaxSec=120s \
  -p TimeoutStopSec=2s \
  -p KillMode=control-group \
  /usr/bin/timeout -k 2s 105s /usr/bin/python3 -IB contain.py "$1"
