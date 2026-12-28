# Maintaining Axiom Suite V1

Developer and maintainer notes for building, testing, profiling, and verifying Axiom Suite V1 from a clean checkout of [`tobiasGuta/Axiom-Suite-Public`](https://github.com/tobiasGuta/Axiom-Suite-Public). For contribution workflow and V1 boundaries, see [CONTRIBUTING.md](CONTRIBUTING.md); for runtime dependencies and SHA-256 pins, see [DEPENDENCIES.md](DEPENDENCIES.md) and [CREDITS.md](CREDITS.md).

See [release preparation](PUBLICATION.md) for the source archive, licensing, privacy checks and publication gates.

## Prerequisites

- **OpenJDK 25** (`java` and `javac` on `PATH`, or a portable JDK placed under `jdk/`).
- **Python 3** (for Phase 4 offline Stage B1/B2 verification tests in `./test.sh`).
- **Bash / standard POSIX utilities** (`sha256sum`, `mktemp`, `zip`/`unzip` as needed by scripts).

## Build and Run

```sh
# Clean-build dist/opensuite.jar from src/ and pinned lib/*.jar
./build.sh

# Launch Axiom Suite desktop workbench (auto HiDPI detection)
./run.sh

# Launch variants
./run.sh --no-splash                 # skip frameless startup splash
./run.sh --inert                     # prevent proxy listener startup until enabled
./run.sh --debug                     # log verbose diagnostics to ~/.opensuite/logs/
./run.sh 1.5 path/to/project.osuite  # override scale factor and open project
```

`./build.sh` cleans `build/`, compiles `src/**/*.java` against `lib/*`, copies icons (`src/opensuite/ui/icons/*.png`), SQLi lists (`src/opensuite/intruder/sqli/*.txt`), and bundled passive rule JSON files (`src/opensuite/analysis/declarative/defaults/*.json`), unpacks the 4 JARs from `lib/` (stripping jar signatures), and packages `dist/opensuite.jar` with `Main-Class: opensuite.ui.Main`.

### Desktop Integration

```sh
# Install hicolor icons + ~/.local/share/applications/opensuite.desktop
./install-desktop.sh

# Install system-wide under /usr/share (requires elevated privileges)
./install-desktop.sh --system
```

Running `./build.sh` first allows `./install-desktop.sh` to invoke `opensuite.ui.AppIcon` and install rasterized PNG icons (`16x16` through `256x256`) alongside `icon/opensuite.svg`.

## 4-Phase Test Suite (`./test.sh`)

```sh
./test.sh
```

`./test.sh` compiles test harnesses out-of-tree and runs four verification phases:

1. **Phase 1 (`RunTests`):** Core, proxy, passive and declarative JSON rule packs, JS endpoint mining, passive detection precision, context classification, dashboard inventory, evidence rendering, review workspace and Repeater recovery, and Wave 1, 2, 4, 5, and 6 regression suites, target scope, UI stability, and layout performance unit/integration suites (244 suites / 1,359 cases).
2. **Phase 2 (Canonical UI &amp; HexView):** Canonical appearance, settings dialog, and hex editor suites (8 suites / 36 cases).
3. **Phase 3 (V1 Hardened + Seal Checks):** Closed-world V1 custody, consent gate, admission, and sealing invariants (12 runs / 68 cases).
4. **Phase 4 (Stage B1/B2 Python Offline Qualification):** Offline transport, TLS, and boundary verification scripts (81 tests across Stage B1 and Stage B2).

A passing run still prints intentional `ERROR` lines to standard error from negative test cases (corrupt settings, disallowed `.osuite` serialized classes, thread interruption checks). A failure is indicated by a `FAIL` line and a non-zero exit code.

## V1 Closed-World Compile Gate

`src/opensuite/v1/` enforces a strict closed-world compile boundary prohibiting legacy/unwanted workbench coupling (`PROHIBITED_ABSENT=43`, `PRESENT=0`). Always compile into a temporary output directory and remove it afterward:

```sh
V1_OUT="$(mktemp -d /tmp/v1-compile-XXXXXX)"
./v1/v1-compile.sh "$V1_OUT"
rm -rf "$V1_OUT"
```

Expected output ends with:
- `PROHIBITED_ABSENT=43 PRESENT=0`
- `V1_CLOSED_WORLD_BUILD_OK`

Check pinned library digests whenever inspecting or updating dependencies:

```sh
sha256sum -c v1/lib-pins.sha256
```

## JDK 25 JFR Profiling Workflow

Use Java Flight Recorder via `OPENSUITE_JAVA_OPTS` in `./run.sh` to profile EDT click/scroll latency or heap allocation on real captures without modifying code:

```sh
OPENSUITE_JAVA_OPTS="-XX:StartFlightRecording=filename=/tmp/axiom-ui-latency.jfr,settings=profile,dumponexit=true" \
  ./run.sh --no-splash path/to/capture.osuite
```

Inspect hotspots after closing the workbench using OpenJDK 25's `jfr` tool:

```sh
jfr summary /tmp/axiom-ui-latency.jfr
jfr view hot-methods /tmp/axiom-ui-latency.jfr
jfr print --events jdk.ExecutionSample,jdk.ObjectAllocationSample /tmp/axiom-ui-latency.jfr | head -n 120
```

Look specifically for `AWT-EventQueue` stack frames during history selection switches, `FastStyledDocument` styling, `CoalescingHighlighter` damage passes, and `Target` / `Proxy` table model updates.

## Architecture Notes

- **9 top-level tools:** `Bootstrap.registerTools` and `SuiteFrame.installTab` expose `Dashboard`, `Target`, `Proxy`, `Intruder`, `Repeater`, `Decoder`, `Comparer`, `Logger`, and `Extensions`.
- **Launcher &amp; compositor handling (`run.sh`):** Sets `_JAVA_AWT_WM_NONREPARENTING=1` automatically on tiling/wlroots compositors (`sway`, `i3`, `hyprland`, `river`, `dwl`, `bspwm`, `labwc`, `niri`, `wayfire`, `awesome`, `xmonad`, `qtile`), prefers `jdk/` if present, enables `-XX:+UseCompactObjectHeaders` when supported by the JVM, and reads optional `~/.opensuite/memory-mb`.
- **Detached styling &amp; background formatting (`HttpEditor`, `PrettyPrint`, `Advisory`):** Large (>64 KiB) read-only `Pretty` views build formatted text and detached `FastStyledDocument` instances on a latest-wins worker keyed by a generation token before installing on the EDT; `CoalescingHighlighter` coalesces range damages to avoid redundant `FlowView` relayouts.
- **CA &amp; local data (`~/.opensuite/`):** CA custody uses `~/.opensuite/ca/ca-v1.p12` (`0600` owner permissions via `PrivateFiles`) backed by OS Secret Service keyring or safe ephemeral session fallback. Custom and override declarative passive rules live under `~/.opensuite/rules/*.json`. Disk-backed HTTP and WebSocket captures spill under `~/.opensuite/traffic` and `~/.opensuite/ws-traffic`. Extensions are listed in `~/.opensuite/extensions.tsv`.

## Documentation site

Use relative Markdown links between guide pages. The site layout expands the links for the website and handbook. The source is in `docs/docs/`. The sidebar uses the numeric `nav_order` in each guide. Set `nav_title` when the page heading is too long for the sidebar. Historical decisions in `docs/ADR-*.md` stay in the repository and carry `published: false`. Keep proposals separate from shipped behaviour.

From the repository root, use Ruby 3.3 with Jekyll 4.4.1 and Python 3. Regenerate the tracked index after editing a page. The checker expects a site built with the base path in `docs/_config.yml`.

```sh
python3 tools/build-search-index.py
python3 tools/build-search-index.py --check
jekyll build --source docs --destination _site
python3 tools/check-site.py --source docs --site _site --baseurl /Axiom-Suite-Public
python3 tools/build-handbook.py --site _site
```

The Swing reader uses the PNG copies in `resources/diagrams`. The diagram renderer generates these alongside the SVGs. To refresh just the PNGs from existing SVGs, run `node tools/render-docs-diagrams.cjs --png-only` with the same environment. Include the generated images with diagram changes.

After updating the guide, run `cp dist/axiom-handbook.html resources/axiom-handbook.html` and commit the generated copy. The desktop and proxy read this resource from the JAR, even without a running website. CI compares it with a fresh render.

Open `dist/axiom-handbook.html` for a single-file copy with embedded diagrams and Mermaid source. The browser's Find command works offline. For the full site, run `jekyll serve --source docs` and use the printed address with `/Axiom-Suite-Public/docs/`. Check a narrow window, dark mode and a search for an edited term. The single-file export uses the built sidebar, article wrapper and diagram include. Recheck it when those templates change.

### Editing the diagrams

Change the `.mmd` files in `docs/assets/diagrams/`. Render and commit each matching SVG so the website can display it without a JavaScript diagram library. The optional renderer uses Node, a local Chrome or Chromium executable and temporary npm dependencies. This example uses Chrome on Linux.

```sh
DIAGRAM_TOOLS="$(mktemp -d)"
npm install --prefix "$DIAGRAM_TOOLS" --ignore-scripts --no-audit --no-fund mermaid@11.12.0 playwright-core@1.59.1
NODE_PATH="$DIAGRAM_TOOLS/node_modules" CHROME="$(command -v google-chrome)" node tools/render-docs-diagrams.cjs
```

The renderer uses local files with the browser offline. Fonts and browser versions can affect dimensions. Inspect the rendered labels and arrows before publishing. Use `_includes/diagram.html` with an ID, descriptive alt text and a caption. Rebuild the site and the handbook after rendering.

## Optional / Legacy Upstream Helper Scripts

The repository root retains legacy helper scripts inherited from upstream (`fetch-jdk.sh`, `fetch-browser.sh`, `package-appimage.sh`, `package-macos.sh`, `package-windows.sh`, `release.sh`, `publish.sh`) alongside optional integration hooks in `tools/versions`. **None of these are needed to build, run, or verify Axiom Suite V1** - the supported V1 build and execution path is `./build.sh`, `./run.sh`, `./install-desktop.sh`, `./test.sh`, and `./v1/v1-compile.sh`.
