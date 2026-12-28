#!/usr/bin/env bash
# Launch Axiom Suite.
#
# Interface scale is worked out automatically from your screen, so this normally
# needs no configuration: whatever you pick from the app's view menu is remembered
# and overrides the detected value from then on.
#
# To force a scale for one launch:
#   ./run.sh 2                   (pass the scale as an argument)
#   OPENSUITE_SCALE=1.5 ./run.sh (or via environment variable)
#
# CLI flags and JVM overrides:
#   -D* properties (e.g. -Duser.home=/tmp/... -Dopensuite.port=18080) and
#   OPENSUITE_JAVA_OPTS / JAVA_OPTS are forwarded before -jar.
#   Application flags (--inert, --debug, --print-scale) and .osuite project
#   paths are forwarded after -jar.
#
# Set SCALE below if you want a fixed scale on every launch. Leaving it empty
# is recommended: it lets your choice in the settings work.
SCALE=""

set -u
DIR="$(cd "$(dirname "$0")" && pwd)"

# Prefer the pinned portable JDK (fetch-jdk.sh) when present, so the app runs
# on the same runtime the release and AppImage use. Falls back to a system JDK
# if jdk/ is absent. Without this, run.sh fails with "java: not found" on a
# machine that has no system Java even though fetch-jdk.sh installed one.
if [ -x "$DIR/jdk/bin/java" ]; then
    export JAVA_HOME="$DIR/jdk"
    export PATH="$DIR/jdk/bin:$PATH"
fi

# Java's X11 toolkit assumes a reparenting window manager. Under the tiling
# and wlroots-family compositors below, Swing windows paint blank white unless
# this hint is set. Set it only when the caller has not set it themselves; it
# is harmless where it is not needed.
if [ -z "${_JAVA_AWT_WM_NONREPARENTING+x}" ]; then
  for d in $(printf '%s' "${XDG_CURRENT_DESKTOP:-}" | tr ':' ' ' | tr '[:upper:]' '[:lower:]'); do
    case "$d" in
      sway|i3|hyprland|river|dwl|bspwm|labwc|niri|wayfire|awesome|xmonad|qtile)
        export _JAVA_AWT_WM_NONREPARENTING=1; break ;;
    esac
  done
fi

# Route JVM -D* properties before -jar, preserve optional numeric scale, and
# forward remaining application flags (--inert, --debug, --print-scale, .osuite
# project paths) after -jar.
JVM_PROPS=()
APP_ARGS=()
SCALE_OVERRIDE=""
PASSTHROUGH=false
for arg in "$@"; do
    if [ "$PASSTHROUGH" = false ] && [ "$arg" = "--" ]; then
        PASSTHROUGH=true
        APP_ARGS+=("$arg")
    elif [ "$PASSTHROUGH" = false ] && [[ "$arg" == -D?* ]]; then
        JVM_PROPS+=("$arg")
    elif [ "$PASSTHROUGH" = false ] && [ -z "$SCALE_OVERRIDE" ] && [ "${#APP_ARGS[@]}" -eq 0 ] && [[ "$arg" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        SCALE_OVERRIDE="$arg"
    else
        APP_ARGS+=("$arg")
    fi
done
if [ -n "$SCALE_OVERRIDE" ]; then SCALE="$SCALE_OVERRIDE"; fi
SCALE="${OPENSUITE_SCALE:-$SCALE}"

ENV_JAVA_OPTS=()
if [ -n "${JAVA_OPTS:-}" ]; then
    # shellcheck disable=SC2206
    ENV_JAVA_OPTS+=($JAVA_OPTS)
fi
if [ -n "${OPENSUITE_JAVA_OPTS:-}" ]; then
    # shellcheck disable=SC2206
    ENV_JAVA_OPTS+=($OPENSUITE_JAVA_OPTS)
fi

ARGS=()
if [[ -n "$SCALE" ]]; then
    # Setting the real HiDPI property here means the first JVM already has the
    # right scale, so the app does not have to relaunch itself to apply it.
    ARGS+=("-Dsun.java2d.uiScale=$SCALE" "-Dopensuite.scaled=$SCALE")
fi

# Size the max heap as a share of the machine's RAM rather than a fixed cap, so
# the app scales with the host. 50% leaves room for the scan engine and the
# testing browser, which run as their own processes outside this JVM.
if [ ! -f "$DIR/dist/opensuite.jar" ]; then
    echo "dist/opensuite.jar not found. Build it first:  ./build.sh" >&2
    exit 1
fi
# Settings > Suite > Performance > Maximum memory usage: a custom limit is left
# in this file as a number of megabytes. Without it, half of system memory.
MEM_HOME="${HOME:-}"
for prop in ${ENV_JAVA_OPTS[@]+"${ENV_JAVA_OPTS[@]}"} ${JVM_PROPS[@]+"${JVM_PROPS[@]}"}; do
    case "$prop" in
        -Duser.home=*) MEM_HOME="${prop#-Duser.home=}" ;;
    esac
done
MEMORY=(-XX:MaxRAMPercentage=50)
if [ -n "$MEM_HOME" ] && [ -r "$MEM_HOME/.opensuite/memory-mb" ]; then
    MB="$(tr -cd '0-9' < "$MEM_HOME/.opensuite/memory-mb" | cut -c1-7)"
    if [ -n "$MB" ] && [ "$MB" -ge 256 ]; then MEMORY=("-Xmx${MB}m"); fi
fi
# glibc's allocator only; macOS ignores it.
[ "$(uname -s)" = "Linux" ] && export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"
# Compact object headers (JDK 24+) cut the heap a traffic history takes by
# roughly a tenth. Enable on the pinned JDK or any system JDK that accepts it.
EXTRA=()
if [ -x "$DIR/jdk/bin/java" ] || java -XX:+UseCompactObjectHeaders -version >/dev/null 2>&1; then
    EXTRA+=(-XX:+UseCompactObjectHeaders)
fi
# ${a[@]+"${a[@]}"}: an empty array is "unbound" under set -u in bash 3.2,
# which is /bin/bash on macOS (what "env bash" finds without Homebrew on PATH).
exec java "${MEMORY[@]}" ${EXTRA[@]+"${EXTRA[@]}"} -XX:+UseG1GC -Xms64m -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:G1PeriodicGCInterval=15000 ${ARGS[@]+"${ARGS[@]}"} ${ENV_JAVA_OPTS[@]+"${ENV_JAVA_OPTS[@]}"} ${JVM_PROPS[@]+"${JVM_PROPS[@]}"} -jar "$DIR/dist/opensuite.jar" ${APP_ARGS[@]+"${APP_ARGS[@]}"}
