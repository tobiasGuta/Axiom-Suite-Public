# Maintaining Axiom Suite V1

Developer and maintainer notes for building, testing, profiling, and verifying Axiom Suite V1 from a clean checkout of [`tobiasGuta/Axiom-Suite-Public`](https://github.com/tobiasGuta/Axiom-Suite-Public). For contribution workflow and V1 boundaries, see [CONTRIBUTING.md](CONTRIBUTING.md); for runtime dependencies and SHA-256 pins, see [DEPENDENCIES.md](DEPENDENCIES.md) and [CREDITS.md](CREDITS.md).

See [release preparation](PUBLICATION.md) for the source archive, licensing, privacy checks and publication gates.

## Prerequisites

- **OpenJDK 25** (`java` and `javac` on `PATH`, or a portable JDK placed under `jdk/`).
- **Python 3** for the offline tests on Linux and macOS. The full Linux lab check also needs the Mesa EGL vendor manifest.
- **Bash** and standard utilities, including `mktemp` and either `sha256sum` or `shasum`. Use Git Bash on Windows.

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

Run the desktop tests with a display. Use `xvfb-run -a ./test.sh` on a headless Linux host. The script builds the test harnesses outside the application JAR.

1. **Core** runs `RunTests` for the workbench, storage, HTTP handling and review workflows.
2. **Canonical UI and HexView** checks layout, appearance and editor behavior.
3. **V1** exercises the restricted runtime and runs the two permanent seal checks in separate JVMs.
4. **Offline Python** checks the Stage B1 and B2 lab harnesses on Linux and macOS.

Check the [platform matrix](docs/docs/verify.md#what-runs-on-each-platform) before comparing totals. Windows uses NTFS access controls and offline grants for tests that need a session. Linux runs every lab check. The production approval file still requires Unix ownership and mode checks.

A passing run still prints intentional `ERROR` lines to standard error from negative test cases (corrupt settings, disallowed `.osuite` serialized classes, thread interruption checks). A failure is indicated by a `FAIL` line and a non-zero exit code.

### Confirm CA persistence on Windows and macOS

Use a disposable runner with a signed-in user. This opt-in check writes one test credential to Windows Credential Manager or macOS Keychain. It leaves browser and system trust settings alone. The regular test suite uses an in-memory backend.

Run in Bash from the repository root (Git Bash on Windows).

```bash
./fetch-jdk.sh
./build.sh
./jdk/bin/javac -cp dist/opensuite.jar -d build-smoke tools/NativeCaSmoke.java
sep=:
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) sep=';' ;; esac
RUNNER_TEMPORARY_CA_TEST=true ./jdk/bin/java -cp "dist/opensuite.jar${sep}build-smoke" opensuite.proxy.NativeCaSmoke
```

Look for three passes. A fresh JVM must reopen the original CA, another must reopen the rotated CA, and cleanup must remove the credential and temporary files. A session-only CA fails this check. Discard the runner after the test, especially if the process was interrupted.

## V1 Closed-World Compile Gate

On Linux, `./v1/v1-compile.sh` checks `src/opensuite/v1/` for a strict closed-world compile boundary prohibiting legacy/unwanted workbench coupling (`PROHIBITED_ABSENT=43`, `PRESENT=0`). Always compile into a temporary output directory and remove it afterward:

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
bash tools/verify-libraries.sh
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
- **CA &amp; local data (`~/.opensuite/`):** CA custody uses `~/.opensuite/ca/ca-v1.p12` (`0600` owner permissions via `PrivateFiles`) backed by Secret Service, macOS Keychain or Windows Credential Manager with a temporary session fallback. Custom and override declarative passive rules live under `~/.opensuite/rules/*.json`. Disk-backed HTTP and WebSocket captures spill under `~/.opensuite/traffic` and `~/.opensuite/ws-traffic`. Extensions are listed in `~/.opensuite/extensions.tsv`.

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

### Verify a native desktop package

Build on the target architecture in a clean checkout. Use a disposable VM or CI runner. The smoke tests write to the current user's preferences, enable a keyless loopback REST service, and stop test processes. They need a desktop session, outbound HTTPS to `example.com` and free loopback ports 1337, 8080 and 8765.

Run `./fetch-jdk.sh` and `./fetch-browser.sh` first. Skip the browser download on ARM64 Linux, where the browser and driver come from the system. The smoke test there covers the AppImage and proxy only.

Set `OPENSUITE_BUILD` to the tag for the build, for example `export OPENSUITE_BUILD=v1.0.0-beta.3`. The desktop reports the full tag from the JAR manifest. Native launchers use its numeric portion. Without a tag the scripts use a UTC timestamp. Run the package command in Bash, including Git Bash on Windows.

| Platform | Build | Verify the resulting file |
|---|---|---|
| Linux | `./package-appimage.sh` | `xvfb-run -a tools/smoke-test-linux.sh` |
| Apple Silicon | `./package-macos.sh` | `tools/smoke-test-macos.sh dist/opensuite-macos-arm64.dmg` |
| Intel Mac | `./package-macos.sh` | `tools/smoke-test-macos.sh dist/opensuite-macos-x64.dmg` |
| Windows x64 | `./package-windows.sh` | In PowerShell, run `./tools/smoke-test-windows.ps1 dist/opensuite-windows-x64.zip` |

The Mac check mounts the disk image read-only, copies the app, detaches the volume, then verifies the signature and CPU architecture. Windows extracts the ZIP first. Linux uses AppImage extraction mode. Each test starts the app and checks HTTP, HTTPS, history and the response when automatic scans are unavailable.

The Windows ZIP is unsigned. The Mac app uses ad hoc signing. Test downloaded files on clean machines separately for SmartScreen and Gatekeeper. These checks do not cover notarization, full browser automation or a FUSE mount. Packaging alone does not publish a release. The legacy `publish.sh` flow expects timestamp tags.
