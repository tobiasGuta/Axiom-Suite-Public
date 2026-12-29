---
layout: default
title: "Install and troubleshoot"
description: "Build from a checkout with JDK 25, start the desktop and diagnose common launch problems."
nav_title: Installation
nav_order: 13
---

# Install and troubleshoot

## Run the standalone JAR

Install JDK 25 and download `axiom-suite-v1.0.0-beta.3.jar` and `SHA256SUMS` from the [beta.3 release](https://github.com/tobiasGuta/Axiom-Suite-Public/releases/tag/v1.0.0-beta.3). Check the JAR against its SHA-256 entry. From the download folder, run the same command on Windows, macOS or Linux.

```sh
java -jar axiom-suite-v1.0.0-beta.3.jar --inert
```

This keeps automatic proxy listeners off at startup. Omit `--inert` to use your saved listener settings.

## Build from source

The source build commands use Bash from the repository root. You need a graphical desktop and a full **JDK 25** with `java` and `javac`. The desktop build verifies the contents of the lib directory against the pinned checksums. Keep additional archives outside that directory. Install sha256sum or shasum for this check. The scripts prefer an existing portable JDK in `jdk/`. Otherwise they use the programs on your path. Python 3 is used by the test and documentation tools.

For the release sources, unpack `axiom-source.tar.gz` and enter the `axiom` folder. For a Git checkout, run `git clone https://github.com/tobiasGuta/Axiom-Suite-Public.git` and enter `Axiom-Suite-Public`. Use `git checkout v1.0.0-beta.3` for this release.

```sh
java -version
javac -version
sha256sum -c v1/lib-pins.sha256
./build.sh
./run.sh --inert
```

Expect four successful library checks and a new `dist/opensuite.jar`. On systems with `shasum` instead of `sha256sum`, use `shasum -a 256 -c v1/lib-pins.sha256`. If a check fails, stop and verify the checkout. The desktop build packages the dependencies and JSON resources. The passive audit requires no external scanner installation.

For a Linux menu entry, run `./install-desktop.sh` after building. The user install uses `~/.local/share` and points to this checkout's launcher. The optional `--system` variant installs under the system data directory and needs appropriate permissions.

## Keeping the same proxy certificate

For an external browser, check **CA custody** under **Proxy listeners** before installing the certificate. Use the same OS account and data directory on each launch. Linux needs an unlocked Secret Service and `/usr/bin/secret-tool`. The 64-bit desktop uses Keychain on macOS and Credential Manager on Windows. If the status says **session CA**, the certificate is temporary. See [Security and trust](security.md) before changing browser trust.

## Launch options

| Command | Effect |
|---|---|
| `./run.sh` | Start with the configured listener policy |
| `./run.sh --inert` | Suppress automatic proxy listener startup |
| `./run.sh --no-splash` | Skip the splash window |
| `./run.sh --print-scale` | Print the interface scale and exit |
| `./run.sh 1.5` | Use 150% scale for this launch |
| `./run.sh --inert "path/to/example.osuite"` | Open a project path directly. A missing path can create a new project. |
| `./run.sh -Dopensuite.port=18080` | Override the initial default port. Check the listener list for saved configuration. |
| `./run.sh --debug` | Enable detailed local diagnostics |

The launcher also accepts `OPENSUITE_SCALE`, `OPENSUITE_JAVA_OPTS` and `JAVA_OPTS`. A JVM property belongs before `-jar` if you start Java directly.

## When something goes wrong

| Symptom | Check first |
|---|---|
| JAR missing or old UI | Build from the checkout your launcher uses. `./test.sh` compiles classes but does not package the desktop JAR. |
| Unsupported class version | Compare the runtime and compiler, including `jdk/bin` if present. |
| Blank Swing window on a tiling desktop | Start with `./run.sh`. It supplies the non-reparenting hint on supported compositors. Check `_JAVA_AWT_WM_NONREPARENTING` if launching directly. |
| Wrong scale or unreadable text | Check **User interface > Display** and **Appearance**, then test a single launch with a numeric scale. |
| No traffic | Check the actual listener address, port conflict, Intercept queue, client proxy settings and history filters. |
| HTTPS stopped working after restart | Check the active CA fingerprint and the event log. Close other Axiom instances, unlock the OS credential store and restart. |

Inspect **Event log** first. Uncaught exceptions can also appear in `~/.opensuite/logs/errors.log` without debug mode. Check logs for sensitive information before sharing. Continue with [Getting started](getting-started.md).
