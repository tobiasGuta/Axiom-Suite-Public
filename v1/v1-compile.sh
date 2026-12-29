#!/usr/bin/env bash
set -euo pipefail

# Self-enforcing closed-world V1 Desktop runtime compilation and verification (Stage A).
# Must run with zero external network access and pinned JDK 25 tools.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${1:-/tmp/v1-runtime}"
JAVAC="/usr/lib/jvm/java-25-openjdk/bin/javac"
JDEPS="/usr/lib/jvm/java-25-openjdk/bin/jdeps"
PINS_FILE="$ROOT/v1/lib-pins.sha256"
PROHIBITED_FILE="$ROOT/v1/prohibited-classes.txt"

if [ -L "$JAVAC" ] || [ ! -x "$JAVAC" ] || [ -L "$JDEPS" ] || [ ! -x "$JDEPS" ]; then
  echo "ERROR: Pinned non-symlink JDK 25 javac/jdeps missing" >&2
  exit 1
fi
if [ ! -f "$PINS_FILE" ] || [ ! -f "$PROHIBITED_FILE" ]; then
  echo "ERROR: Missing v1/lib-pins.sha256 or v1/prohibited-classes.txt" >&2
  exit 1
fi
if [ -z "${OUT_DIR:-}" ]; then
  echo "ERROR: OUT_DIR must not be empty" >&2
  exit 1
fi
if [ -L "$OUT_DIR" ]; then
  echo "ERROR: Refusing symlink OUT_DIR: $OUT_DIR" >&2
  exit 1
fi

# Validate OUT_DIR cannot wipe /, /tmp, /home, /mnt, $ROOT, ancestors, sibling workspaces, or unmarked non-empty dirs
python3 - "$ROOT" "$OUT_DIR" <<'PY'
import os, sys

root = os.path.realpath(sys.argv[1])
raw_out = sys.argv[2]

if not raw_out or raw_out.strip() != raw_out:
    sys.exit("ERROR: Invalid OUT_DIR whitespace")

# Check for symlink along any existing parent component of raw_out
abs_out = os.path.abspath(raw_out)
cur = "/"
for part in abs_out.strip("/").split("/"):
    if not part:
        continue
    cur = os.path.join(cur, part)
    if os.path.islink(cur):
        sys.exit(f"ERROR: Refusing symlink component in OUT_DIR path: {cur}")

# Protect ancestors and sibling checkouts regardless of the local mount point.
if abs_out in {"/", "/tmp", "/home", "/mnt", root} or root.startswith(abs_out + "/"):
    sys.exit(f"ERROR: Refusing protected or ancestor OUT_DIR: {abs_out}")
parts = abs_out.split("/")
workspace = any(name == "Axiom-Suite" or name.startswith("Axiom-Suite-")
                for name in parts if name != "Axiom-Suite-Evidence")
if abs_out.startswith(root + "/") or workspace or parts[-1] == "Axiom-Suite-Evidence":
    sys.exit(f"ERROR: Refusing workspace OUT_DIR: {abs_out}")
if os.path.exists(abs_out):
    if not os.path.isdir(abs_out):
        sys.exit(f"ERROR: OUT_DIR exists and is not a directory: {abs_out}")
    st = os.stat(abs_out)
    if st.st_uid != os.getuid():
        sys.exit(f"ERROR: OUT_DIR is not owned by current user: {abs_out}")
    entries = os.listdir(abs_out)
    if entries and ".ax-v1-runtime-dir" not in entries:
        sys.exit(f"ERROR: Refusing to clean non-empty directory without .ax-v1-runtime-dir sentinel: {abs_out}")
PY

cd "$ROOT"

# 1. Enforce exact 4-JAR allowlist in lib/ (no wildcards, no unreviewed JARs)
mapfile -t FOUND_JARS < <(LC_ALL=C find lib -maxdepth 1 -type f | sort)
EXPECTED_JARS=(
  "lib/bcpkix-jdk18on-1.87.jar"
  "lib/bcprov-jdk18on-1.87.jar"
  "lib/bcutil-jdk18on-1.87.jar"
  "lib/dec-0.1.2.jar"
)
if [ "${#FOUND_JARS[@]}" -ne "${#EXPECTED_JARS[@]}" ]; then
  echo "ERROR: Unexpected lib/ contents: ${FOUND_JARS[*]}" >&2
  exit 1
fi
for i in "${!EXPECTED_JARS[@]}"; do
  if [ "${FOUND_JARS[$i]}" != "${EXPECTED_JARS[$i]}" ]; then
    echo "ERROR: lib/ mismatch: got ${FOUND_JARS[$i]}, expected ${EXPECTED_JARS[$i]}" >&2
    exit 1
  fi
done
sha256sum -c --strict "$PINS_FILE"

CP="lib/bcpkix-jdk18on-1.87.jar:lib/bcprov-jdk18on-1.87.jar:lib/bcutil-jdk18on-1.87.jar:lib/dec-0.1.2.jar"

EMPTY_SRC="$(mktemp -d -t ax-v1-empty-XXXXXX)"
chmod 700 "$EMPTY_SRC"
cleanup() {
  rm -rf "$EMPTY_SRC"
}
trap cleanup EXIT

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
printf 'AX-V1-TRANSPORT-01 closed-world runtime output\n' > "$OUT_DIR/.ax-v1-runtime-dir"

"$JAVAC" -J-Xmx1g -encoding UTF-8 -proc:none \
  -classpath "$CP" \
  -sourcepath "$EMPTY_SRC" \
  -d "$OUT_DIR" \
  src/opensuite/core/{Bytes,Classifications,DeadlineText,Http2Client,HttpClient,HttpMessage,HttpMode,HttpService,Issue,MessageTab,NetworkConfig,Os,Param,PlatformAuth,PrivateFiles,RequestWriter,ResourceBudgets,SessionHook,Settings,StartGate,StoredScope,UpstreamProxy,UpstreamProxyManager,Urls}.java \
  v1/src/opensuite/core/{Debug,ExtensionHooks,Scope,SettingsListeners}.java \
  src/opensuite/session/{Cookie,CookieJar}.java \
  src/opensuite/engine/{FedoraSecretService,SecretBackend}.java \
  v1/src/opensuite/proxy/NativeCaSecrets.java src/opensuite/proxy/{CertificateAuthority,ProxyListener}.java \
  src/opensuite/ui/api/*.java \
  src/opensuite/ui/{Advisory,AppIcon,Coalescer,ContentsTableModel,Convert,CurrentLine,DashboardView,EditorKeys,EditorPair,EmptyState,FileChooser,FilterSettingsDialog,Glyphs,GutterMenuItem,HexView,HistoryMenu,HttpClipboard,HttpEditor,HttpRecordTableModel,LayoutIcons,LineGutter,NumberSorter,OptionsPage,OutOfScopeBanner,PrettyPrint,PreviewPreferences,ProxyHistoryView,ProxyView,RepeaterTabView,RepeaterView,RowSelection,RowTree,ScalePreference,Sections,SettingsWindow,SideDock,SidePanel,SiteIcons,SiteTreeData,SmallSwitch,SplitButton,TabStrip,TableColumnMenu,TargetSiteMapView,TargetView,Theme,ThemeManager,ThemeProfile,TitleBar,ToolIcons,Ui,Untrusted,VerticalTab,WindowSnap,WorkbenchShell,WorkbenchView,WorkspaceLayout}.java \
  src/opensuite/ui/theme/*.java \
  src/opensuite/ui/settings/{AccentPicker,AppearancePage,CheckTable,EditorOptions,SettingsPage,SidePanelSettings}.java \
  src/opensuite/v1/*.java

# 2. Enforce zero missing dependencies (never suppress exit code)
missing="$("$JDEPS" --multi-release 25 --missing-deps -cp "$CP" "$OUT_DIR")"
if [ -n "$missing" ]; then
  echo "ERROR: MISSING_DEPS:" >&2
  echo "$missing" >&2
  exit 1
fi
echo "JDEPS_ZERO_MISSING_DEPS"

# 3. Enforce complete 43-class prohibited inventory (class presence & static jdeps references + ServiceLoader)
absent=0
present=0
while IFS= read -r cls; do
  [ -z "$cls" ] && continue
  rel="${cls//./\/}.class"
  inner_glob="$OUT_DIR/${cls//./\/}\$*.class"
  if [ -e "$OUT_DIR/$rel" ] || compgen -G "$inner_glob" >/dev/null; then
    echo "ERROR: PROHIBITED_CLASS_PRESENT $cls" >&2
    present=$((present + 1))
  else
    absent=$((absent + 1))
  fi
done < "$PROHIBITED_FILE"

echo "PROHIBITED_ABSENT=$absent PRESENT=$present"
if [ "$present" -ne 0 ] || [ "$absent" -ne 43 ]; then
  echo "ERROR: Prohibited class inventory check failed (absent=$absent present=$present)" >&2
  exit 1
fi

deps_verbose="$("$JDEPS" --multi-release 25 -verbose:class -cp "$CP" "$OUT_DIR")"
while IFS= read -r cls; do
  [ -z "$cls" ] && continue
  if printf '%s\n' "$deps_verbose" | grep -qE -- "-> ${cls//./\\.}(\$| )"; then
    echo "ERROR: Static jdeps reference to prohibited class: $cls" >&2
    exit 1
  fi
done < "$PROHIBITED_FILE"

if printf '%s\n' "$deps_verbose" | grep -q "java.util.ServiceLoader"; then
  echo "ERROR: Unexpected java.util.ServiceLoader reference in V1 runtime" >&2
  exit 1
fi

echo "JDEPS_STATIC_AND_SERVICELOADER_CHECK_OK"
echo "V1_CLOSED_WORLD_BUILD_OK"
