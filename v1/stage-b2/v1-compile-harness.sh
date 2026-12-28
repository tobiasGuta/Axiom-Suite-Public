#!/usr/bin/env bash
set -euo pipefail

# Compiles the separate Stage B-2 qualification controller out-of-tree against
# a compiled v1-runtime directory without polluting v1-runtime.

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUNTIME_DIR="${1:?Usage: $0 <v1-runtime-dir> <harness-out-dir>}"
HARNESS_OUT="${2:?Usage: $0 <v1-runtime-dir> <harness-out-dir>}"
JAVAC="/usr/lib/jvm/java-25-openjdk/bin/javac"
JDEPS="/usr/lib/jvm/java-25-openjdk/bin/jdeps"
PINS_FILE="$ROOT/v1/lib-pins.sha256"

if [ -L "$JAVAC" ] || [ ! -x "$JAVAC" ] || [ -L "$JDEPS" ] || [ ! -x "$JDEPS" ]; then
  echo "ERROR: Pinned non-symlink JDK 25 javac/jdeps missing" >&2
  exit 1
fi
if [ ! -d "$RUNTIME_DIR" ] || [ -L "$RUNTIME_DIR" ]; then
  echo "ERROR: Invalid v1-runtime directory: $RUNTIME_DIR" >&2
  exit 1
fi
if [ -L "$HARNESS_OUT" ]; then
  echo "ERROR: Refusing symlink HARNESS_OUT: $HARNESS_OUT" >&2
  exit 1
fi

cd "$ROOT"
sha256sum -c --strict "$PINS_FILE"

CP="$RUNTIME_DIR:lib/bcpkix-jdk18on-1.87.jar:lib/bcprov-jdk18on-1.87.jar:lib/bcutil-jdk18on-1.87.jar:lib/dec-0.1.2.jar"
EMPTY_SRC="$(mktemp -d -t ax-v1-b2-harness-empty-XXXXXX)"
trap 'rm -rf "$EMPTY_SRC"' EXIT

rm -rf "$HARNESS_OUT"
mkdir -p "$HARNESS_OUT"
chmod 700 "$HARNESS_OUT"

"$JAVAC" -J-Xmx512m -encoding UTF-8 -proc:none \
  -classpath "$CP" \
  -sourcepath "$EMPTY_SRC" \
  -d "$HARNESS_OUT" \
  v1/stage-b2/harness/opensuite/v1/V1StageB2Controls.java

missing="$("$JDEPS" --multi-release 25 --missing-deps -cp "$CP" "$HARNESS_OUT")"
if [ -n "$missing" ]; then
  echo "ERROR: B2_HARNESS_MISSING_DEPS:" >&2
  echo "$missing" >&2
  exit 1
fi
echo "B2_HARNESS_COMPILE_OK"
