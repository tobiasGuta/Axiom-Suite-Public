---
layout: default
title: "Verification"
description: "Check the desktop on Linux, macOS and Windows and verify the separate V1 build on Linux."
nav_order: 14
---

# Verification

Run these checks from the repository root. They answer three different questions. Do the local libraries match the pins? Does the desktop behave as expected in the tests? Does the restricted V1 build stay inside its dependency boundary?

{% include diagram.html id="build-pipeline" alt="The source tree feeds three independent commands for packaging, tests and restricted compilation." caption="Run the desktop build and test script one at a time. Both recreate the build directory." %}

## Check the inputs

```sh
git status -sb
git log -1 --oneline
bash tools/verify-libraries.sh
```

The script uses `sha256sum` or `shasum` and exits silently on success. The four entries cover `bcpkix`, `bcprov` and `bcutil` 1.87 and Brotli `dec` 0.1.2. A match compares the files with the pins in the same checkout. It does not authenticate a downloaded application or identify uncommitted edits.

## Compile the restricted source set

```sh
V1_OUT="$(mktemp -d /tmp/v1-compile-XXXXXX)"
./v1/v1-compile.sh "$V1_OUT"
```

The restricted gate expects Linux JDK 25 tools in /usr/lib/jvm/java-25-openjdk/bin. Use a fresh temporary directory. Check for `JDEPS_ZERO_MISSING_DEPS`, `PROHIBITED_ABSENT=43 PRESENT=0`, `JDEPS_STATIC_AND_SERVICELOADER_CHECK_OK` and `V1_CLOSED_WORLD_BUILD_OK`. This command does not package the desktop.

## Test and package the desktop

```sh
./test.sh && ./build.sh
jar tf dist/opensuite.jar | grep 'analysis/declarative/defaults/.*json'
```

Run the scripts in Bash with JDK 25 and a graphical session. Use Git Bash on Windows. On a Linux machine without a desktop, run `xvfb-run -a ./test.sh`. Both build and test recreate `build/`, so let one finish before starting the other.

### What runs on each platform

Every desktop runs the core tests, the Swing and HexView suites, and the portable V1 tests. These cover project recovery, request handling, the browser installer, layout, consent, cancellation and cleanup. The remaining checks depend on the host.

| Host | Extra checks and prerequisites |
|---|---|
| Linux | Runs the full V1 suite, including POSIX approval files and the mocked Fedora Secret Service helper. Both offline Python suites run. Install Python 3 and Mesa EGL. The display check expects `/usr/share/glvnd/egl_vendor.d/50_mesa.json`. |
| macOS | Runs the POSIX approval tests, checks that the Linux credential helper refuses access and runs both offline Python suites. The display test checks the configured Mesa path without requiring that Linux file on disk. |
| Windows | Tests access control lists on NTFS. The log identifies checks that need POSIX permissions. The other V1 tests use offline fixtures and verify that the Linux credential helper refuses access. The Unix Python suites are skipped. |

Use Linux for the full lab check and the separate restricted build. An offline fixture cannot authorize a live session. Desktop CI builds a JAR and exercises the tests. It does not install a native application or verify signing.

Read the phase summaries and the exit code. Tests that deliberately submit invalid input can log errors during a passing run. The case count varies by platform. Check that the JAR includes `exposures.json`, `hunt-params.json`, `secrets.json` and `stack-traces.json`.

## Check a packaged build for noise

Run `java -cp dist/opensuite.jar tests/PassiveQualityCheck.java` from the project root. The check loads the bundled Pentest profile without reading your rule library. Nine synthetic messages cover ordinary pages, similar field names, repeated fields and expected Inventory entries. The expected result is five exact Inventory highlights and zero Review rows. These fixtures are separate from the four phases above.

## Check the ACheck guide against the JAR

Run `java -cp dist/opensuite.jar tests/ACheckGuideCheck.java` from the project root after building. This reads the JSON definitions and HTTP messages directly from the [ACheck guide](acheck.md). It checks the positive and negative cases, highlighted bytes, masked excerpts, all four parameter modes and the chapter bundled with the app. It uses local samples and installs no rules.

## Check the workflows by hand

In a disposable project with synthetic messages, select the second occurrence of a repeated word. Save it, reopen the project and check that the same occurrence is marked. Attach a screenshot, make a reduced copy and verify the attachment is absent from that copy. Open a named Repeater snapshot in a fresh tab and check the old draft is unchanged.

For a UI stall, record a short local profile. Treat the recording as potentially sensitive.

```sh
OPENSUITE_JAVA_OPTS="-XX:StartFlightRecording=filename=axiom-ui.jfr,settings=profile,dumponexit=true" ./run.sh --inert
jfr summary axiom-ui.jfr
```

The [maintenance guide](../../MAINTAINING.md) covers site checks, diagram generation and profiling.
