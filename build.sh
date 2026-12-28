#!/usr/bin/env bash
# Build Axiom Suite into dist/opensuite.jar.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
source tools/verify-libraries.sh
# Prefer the pinned portable JDK (fetch-jdk.sh) when present, so the dev build
# matches the toolchain the release and AppImage use. Falls back to the system
# JDK if jdk/ is absent.
if [ -x "$DIR/jdk/bin/javac" ]; then
    export JAVA_HOME="$DIR/jdk"
    export PATH="$DIR/jdk/bin:$PATH"
fi
# Start from an empty build/ so nothing left by an earlier build or by the
# AppImage packaging (its runtime and staging directories live under build/)
# is packed into the jar.
rm -rf build && mkdir -p build dist
# Java's class path is joined with ";" on Windows (Git Bash there) and ":" elsewhere.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) S=';' ;; *) S=':' ;; esac
echo "Compiling..."
SRCS=(); while IFS= read -r f; do SRCS+=("$f"); done < <(find src -name '*.java')
LIB_CP="$(IFS="$S"; echo "${PINNED_JARS[*]}")"
javac -d build -cp "${LIB_CP}${S}build" "${SRCS[@]}"
echo "Copying resources..."
mkdir -p build/opensuite/ui/icons
cp icon/opensuite.svg build/opensuite/ui/icons/
cp src/opensuite/proxy/start.html build/opensuite/proxy/
cp resources/axiom-handbook.html build/opensuite/
cp -R resources/diagrams build/opensuite/
cp src/opensuite/ui/icons/*.png build/opensuite/ui/icons/ 2>/dev/null || true
mkdir -p build/opensuite/intruder/sqli
cp src/opensuite/intruder/sqli/*.txt build/opensuite/intruder/sqli/
mkdir -p build/opensuite/analysis/declarative/defaults
cp src/opensuite/analysis/declarative/defaults/*.json build/opensuite/analysis/declarative/defaults/
echo "Unpacking libraries into the jar..."
cd build
for j in "${PINNED_JARS[@]}"; do jar xf "../$j"; done
rm -rf META-INF/*.SF META-INF/*.DSA META-INF/*.RSA 2>/dev/null || true
cd ..
bash tools/package-notices.sh
MANIFEST="$(mktemp)"
trap 'rm -f "$MANIFEST"' EXIT
echo "Main-Class: opensuite.ui.Main" > "$MANIFEST"
jar cfm dist/opensuite.jar "$MANIFEST" -C build .
echo "Built dist/opensuite.jar ($(du -h dist/opensuite.jar | cut -f1))"
