#!/usr/bin/bash
set -euo pipefail
umask 077
chmod 700 /run/private
test ! -e /mnt && test ! -e /etc/resolv.conf
test "$(grep -c : /proc/net/dev)" = 1
test "$(wc -l </proc/net/route)" = 1
# No host bus. Only the private display server needs a session bus.
exec dbus-run-session -- mutter --headless --virtual-monitor 1920x1080 --wayland --wayland-display lab-wl -- /usr/bin/python3 -IB /lab/supervisor.py "$1"
