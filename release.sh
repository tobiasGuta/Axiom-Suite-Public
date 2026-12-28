#!/usr/bin/env bash
# Build a self-contained, timestamped release jar for Linux.
#
#
# The build is identified by a UTC timestamp (YYYYMMDD-HHMMSS) used for both the
# filename and the jar's Implementation-Version, which the app shows in its title.
#
# The testing browser is NOT embedded (it is ~680 MB); it is offered as an
# optional in-app download the first time the user opens a browser.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
source tools/verify-libraries.sh

# Prefer the pinned portable JDK (fetch-jdk.sh) so the release bytecode matches
# the runtime the AppImage bundles. Falls back to the system JDK if jdk/ is absent.
if [ -x "$DIR/jdk/bin/javac" ]; then
    export JAVA_HOME="$DIR/jdk"
    export PATH="$DIR/jdk/bin:$PATH"
fi

# OPENSUITE_BUILD names the build instead, so a package made later for a
# published release (the macOS app) carries that release's own identifier.
TS="${OPENSUITE_BUILD:-$(date -u +%Y%m%d-%H%M%S)}"
[[ "$TS" =~ ^[0-9]{8}-[0-9]{6}$ ]] || { echo "OPENSUITE_BUILD must look like 20261019-085441, not $TS" >&2; exit 1; }
echo "Release build $TS (UTC)"

# Start from an empty build/ so nothing left by an earlier build or by the
# AppImage packaging (its runtime and staging directories live under build/)
# is packed into the release jar.
rm -rf build
mkdir -p build dist

# Java's class path is joined with ";" on Windows (Git Bash there) and ":" elsewhere.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) S=';' ;; *) S=':' ;; esac
echo "Compiling..."
# As build.sh does: an array, so a path with a space in it is not split.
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

echo "Unpacking vendored jars..."
( cd build && for j in "${PINNED_JARS[@]}"; do jar xf "../$j"; done
  rm -rf META-INF/*.SF META-INF/*.DSA META-INF/*.RSA 2>/dev/null || true )

bash tools/package-notices.sh
printf 'Main-Class: opensuite.ui.Main\nImplementation-Version: %s\n' "$TS" > dist/.manifest.txt
OUT="dist/opensuite_${TS}.jar"
# Keep the three newest and drop the rest.
ls -t dist/opensuite_*.jar 2>/dev/null | tail -n +3 | while read -r old; do rm -f "$old"; done
jar cfm "$OUT" dist/.manifest.txt -C build .
rm -f dist/.manifest.txt

echo
echo "Built $OUT ($(du -h "$OUT" | cut -f1))"
echo "Run it with:  java -jar $OUT"
