---
layout: default
title: "Verification"
description: "Check dependency digests, run all four test phases and verify the separate V1 build."
nav_order: 14
---

# Verification

Run these checks from the repository root. They answer three different questions. Do the local libraries match the pins? Does the desktop behave as expected in the tests? Does the restricted V1 build stay inside its dependency boundary?

{% include diagram.html id="build-pipeline" alt="The source tree feeds three independent commands for packaging, tests and restricted compilation." caption="Run the desktop build and test script one at a time. Both recreate the build directory." %}

## Check the inputs

```sh
git status -sb
git log -1 --oneline
sha256sum -c v1/lib-pins.sha256
```

The four entries cover `bcpkix`, `bcprov` and `bcutil` 1.87 and Brotli `dec` 0.1.2. A match compares the files with the pins in the same checkout. It does not authenticate a downloaded application or identify uncommitted edits.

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

Tests require a display. On Linux, a virtual display such as `xvfb-run -a ./test.sh` can isolate the appearance checks from desktop font scaling. The script recreates `build/` and `build-tests/`. Use the process exit code and phase summaries to judge the run. Several tests deliberately generate malformed data and log expected errors.

| Phase | Reference run | What it checks |
|---|---|---|
| Core | 244 suites, 1,359 cases | HTTP, rules, scope, storage, project recovery, evidence, review, Repeater and UI performance |
| Canonical UI and HexView | 8 suites, 36 cases | Layout, interactions and byte views |
| Hardened V1 and seal | 12 runs, 68 cases | Restricted runtime, consent, transport and isolated seal checks |
| Offline Python | 9 + 72 cases | Stage B1 and B2 qualification |

The reference run totals **1,544 checks**. Counts change as tests are added. A green run does not measure false positives on your application. Check that the JAR includes `exposures.json`, `hunt-params.json`, `secrets.json` and `stack-traces.json`.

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
