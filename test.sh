#!/usr/bin/env bash
# Compile and run the test suite.
#
# Tests live under tests/ rather than src/ so they are never packed into the
# shipped jar. They compile against the compiled application classes in build/.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
source tools/verify-libraries.sh

# Prefer the pinned portable JDK (fetch-jdk.sh) when present, so the tests run
# against the same toolchain the release and AppImage use. Falls back to a
# system JDK if jdk/ is absent. Without this, test.sh fails with
# "javac: command not found" on a machine with no system Java even though
# fetch-jdk.sh installed one (build.sh already does this).
if [ -x "$DIR/jdk/bin/javac" ]; then
    export JAVA_HOME="$DIR/jdk"
    export PATH="$DIR/jdk/bin:$PATH"
fi

# Java's class path is joined with ";" on Windows (Git Bash there) and ":" elsewhere.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) S=';' ;; *) S=':' ;; esac
LIB_CP="$(IFS="$S"; echo "${PINNED_JARS[*]}")"
echo "Compiling application..."
# Start from an empty build/ like build.sh does, so classes left by a deleted
# source or by the AppImage packaging cannot leak onto the test classpath.
rm -rf build && mkdir -p build
APP_SRCS=(); while IFS= read -r f; do APP_SRCS+=("$f"); done < <(find src -name '*.java')
javac -nowarn -d build -cp "${LIB_CP}${S}build" "${APP_SRCS[@]}"
# The SQL injection lists are data files beside their classes.
mkdir -p build/opensuite/intruder/sqli
cp src/opensuite/intruder/sqli/*.txt build/opensuite/intruder/sqli/
mkdir -p build/opensuite/analysis/declarative/defaults
cp src/opensuite/analysis/declarative/defaults/*.json build/opensuite/analysis/declarative/defaults/
mkdir -p build/opensuite/ui/icons
cp icon/opensuite.svg build/opensuite/ui/icons/
cp src/opensuite/proxy/start.html build/opensuite/proxy/
cp resources/axiom-handbook.html build/opensuite/
cp -R resources/diagrams build/opensuite/
cp src/opensuite/ui/icons/*.png build/opensuite/ui/icons/ 2>/dev/null || true

echo "Compiling out-of-tree V1 Stage B harness controllers..."
rm -rf build-tests && mkdir -p build-tests/classes build-tests/v1-harness
javac -nowarn -d build-tests/v1-harness -cp "${LIB_CP}${S}build" \
    v1/stage-b1/harness/opensuite/v1/V1StageB1Controls.java \
    v1/stage-b2/harness/opensuite/v1/V1StageB2Controls.java

echo "Compiling tests..."
TEST_SRCS=(); while IFS= read -r f; do TEST_SRCS+=("$f"); done < <(find tests -name '*.java')
javac -nowarn -d build-tests/classes -cp "${LIB_CP}${S}build${S}build-tests/v1-harness" "${TEST_SRCS[@]}"

# Settings persist to java.util.prefs. The tests get a preferences root of
# their own, thrown away afterwards, so nothing a test sets can reach the
# preferences of the person running them. They are held in memory
# (testkit/MemoryPreferences): macOS keeps preferences in a plist of its own,
# which a preferences root folder would not move.
ORIG_HOME="${HOME:-}"
if [ -z "${XAUTHORITY:-}" ] && [ -n "$ORIG_HOME" ] && [ -f "$ORIG_HOME/.Xauthority" ]; then
    export XAUTHORITY="$ORIG_HOME/.Xauthority"
fi
PREFS="$(mktemp -d)"
# On macOS the default temporary directory starts at /var, a symlink.
# Give the certificate tests the physical path of this disposable directory.
PREFS="$(cd "$PREFS" && pwd -P)"
trap 'rm -rf "$PREFS"' EXIT
TEST_HOME="$PREFS/home"
mkdir -p "$PREFS/tmp" "$TEST_HOME/.config" "$TEST_HOME/.local/share" "$TEST_HOME/.java/.userPrefs"
chmod 700 "$PREFS" "$TEST_HOME"
export HOME="$TEST_HOME"
export XDG_CONFIG_HOME="$TEST_HOME/.config"
export XDG_DATA_HOME="$TEST_HOME/.local/share"

JAVA_PREFS="$PREFS"
JAVA_TEST_HOME="$TEST_HOME"
# Git Bash on Windows: Java is handed the folder's Windows name.
if command -v cygpath >/dev/null 2>&1; then
    JAVA_PREFS="$(cygpath -m "$PREFS")"
    JAVA_TEST_HOME="$(cygpath -m "$TEST_HOME")"
fi

COMMON_OPTS=(
    "-Djava.io.tmpdir=$JAVA_PREFS/tmp"
    "-Duser.home=$JAVA_TEST_HOME"
    "-Djava.util.prefs.userRoot=$JAVA_TEST_HOME/.java/.userPrefs"
    "-Dopensuite.test.inMemorySettings=true"
    "-Djava.util.prefs.PreferencesFactory=opensuite.testkit.MemoryPreferences"
)
TEST_CP="${LIB_CP}${S}build${S}build-tests/classes"
V1_CP="${LIB_CP}${S}build${S}build-tests/v1-harness${S}build-tests/classes"

echo "=== Phase 1: Core RunTests ==="
# Sizes follow the desktop font. The tests pin the smallest size, so that a
# measured width means the same on every machine.
run_core_tests() {
    java -Dopensuite.fontSize=11 "${COMMON_OPTS[@]}" -cp "$TEST_CP" RunTests "$@"
}
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        # Start the deadline-sensitive analysis tests and the runtime Java
        # compiler in fresh JVMs, isolated from the desktop suite's workers,
        # retained heap and preferences. Keep all normal time and memory limits.
        core_status=0
        run_core_tests --analysis || core_status=$?
        run_core_tests --desktop || core_status=$?
        run_core_tests --extensions || core_status=$?
        if ((core_status)); then exit "$core_status"; fi
        ;;
    *) run_core_tests ;;
esac

echo
echo "=== Phase 2: Canonical UI & HexView suites (8 suites) ==="
CANONICAL_SUITES=(
    opensuite.ui.CanonicalBoundaryTest
    opensuite.ui.CanonicalDashboardTest
    opensuite.ui.CanonicalProxyTargetTest
    opensuite.ui.CanonicalRepeaterTest
    opensuite.ui.CanonicalShellSettingsTest
    opensuite.ui.CanonicalVisualDefectsTest
    opensuite.ui.CanonicalVisualDefects01ETest
    opensuite.ui.HexViewRenderTest
)
for cls in "${CANONICAL_SUITES[@]}"; do
    echo "--- $cls ---"
    java -Dopensuite.fontSize=11 "${COMMON_OPTS[@]}" -cp "$TEST_CP" "$cls"
done

echo
echo "=== Phase 3: V1 Hardened suites (10 suites + 2 isolated seal checks) ==="
# V1 suites run without -Dopensuite.fontSize so fresh-profile Slate Teal 13px/15px
# defaults and irreversible static permanent-lock tests execute in clean JVMs.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        echo "Windows uses offline V1 fixtures and NTFS ACLs. Unix approval files require POSIX permissions." ;;
    Darwin*)
        echo "macOS runs POSIX lab tests. Fedora Secret Service must refuse access, and the Linux Mesa manifest check is omitted." ;;
esac
# RV-07 hashes this executable for a mock invocation. The bundled JDK can
# reside in a directory V1 deliberately refuses to trust.
TEST_SHELL="$BASH"
if command -v cygpath >/dev/null 2>&1; then
    TEST_SHELL="$(cygpath -am "${BASH%.exe}.exe")"
fi
V1_RUNS=(
    "opensuite.v1.V1HardeningSecurityTest"
    "opensuite.v1.V1TransportSecurityTest"
    "opensuite.v1.V1TransportSecurityTest --test-permanent-lock"
    "opensuite.v1.V1DirectReviewCorrectionsTest"
    "opensuite.v1.V1DirectReviewCorrectionsTest --test-sealed-gate"
    "opensuite.v1.V1PreOperationalCorrectionsTest"
    "opensuite.v1.V1QualificationClosureTest"
    "opensuite.v1.V1HandoffHarnessTest"
    "opensuite.v1.V1StageB2TlsTest"
    "opensuite.v1.V1StageB2UiAndStateTest"
    "opensuite.v1.V1ListenerFailureTest"
    "opensuite.v1.V1MainStartupTest"
)
for entry in "${V1_RUNS[@]}"; do
    echo "--- $entry ---"
    # shellcheck disable=SC2086
    java "${COMMON_OPTS[@]}" "-Dopensuite.test.shell=$TEST_SHELL" -cp "$V1_CP" $entry
done

echo
echo "=== Phase 4: Stage B1/B2 Python offline tests ==="
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        echo "Skipping Linux Stage B1/B2 Python offline tests on Windows."
        ;;
    *)
        if ! command -v python3 >/dev/null 2>&1; then
            echo "ERROR: python3 is required to run Stage B1/B2 offline tests." >&2
            exit 1
        fi
        python3 -m unittest discover -s v1/stage-b1 -p 'test_*.py'
        python3 -m unittest discover -s v1/stage-b2 -p 'test_*.py'
        ;;
esac
