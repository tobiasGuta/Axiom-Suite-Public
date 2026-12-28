#!/usr/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
if [[ "$PWD" == */Axiom-Suite-Canonical-UI-01F/lab ]]; then
    dest=../../Axiom-Suite-Evidence/AX-CANONICAL-UI-01F/operation
    for file in launch.sh desktop.sh restrictions.py contain.py supervisor.py fixture.py; do
        cmp "$file" "$dest/$file"
    done
    cd "$dest"
fi
case "$1" in
 preflight|qualify) ;;
 *) exit 64;;
esac
# The systemd user manager is consulted only by the outer supervisor.
exec /usr/bin/systemd-run --user --scope --quiet -p CPUQuota=200% -p MemoryMax=1G -p MemorySwapMax=0 -p TasksMax=192 -p RuntimeMaxSec=120s -p TimeoutStopSec=2s -p KillMode=control-group /usr/bin/timeout -k 2s 105s /usr/bin/python3 -IB contain.py "$1"
