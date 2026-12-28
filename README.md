<p align="center">
  <img src="src/opensuite/ui/icons/axiom-splash.png" alt="Axiom Suite V1" width="680">
</p>

<h1 align="center">Axiom Suite V1</h1>

<p align="center">
  A Java desktop workbench for HTTP and WebSocket traffic, passive review and local project evidence.
</p>

---

## About this project

Axiom Suite is an independent fork of [Open Suite](https://github.com/open-web-security/open-suite),
created by open-web-security and its [contributors](CONTRIBUTORS.md).

I started changing Open Suite for my own testing sessions. I wanted to keep
the request that led to an observation, see the matching evidence and decide
which items belonged in a report. Those changes grew into Axiom Suite.

I maintain this version as [@tobiasGuta](https://github.com/tobiasGuta).
The original project does not sponsor or endorse this fork.
Use [Issues](https://github.com/tobiasGuta/Axiom-Suite-Public/issues) for ordinary bugs and suggestions.
For a suspected security problem, [report it privately](SECURITY.md#report-a-security-problem-privately).

**Modified 2026-12-28** under the [GNU AGPL v3.0](LICENSE).
See [what changed](CHANGES.md), [credits](CREDITS.md) and
[third-party notices](THIRD-PARTY-NOTICES.md).

## Public beta

Use the same standalone JAR on Windows, macOS and Linux. Install **JDK 25** and back up any existing project before opening it.

1. Download `axiom-suite-v1.0.0-beta.2.jar` and `SHA256SUMS` from the [beta.2 release](https://github.com/tobiasGuta/Axiom-Suite-Public/releases/tag/v1.0.0-beta.2).
2. Check the JAR's SHA-256 against the matching entry in `SHA256SUMS`.
3. Open a terminal in the download folder and run the following command.

```sh
java -jar axiom-suite-v1.0.0-beta.2.jar --inert
```

The `--inert` flag keeps automatic proxy listeners off at startup. Omit it to use your configured listener policy.

For a source build, download `axiom-source.tar.gz` from the same release. It includes matching sources for the four Java libraries. See [changes](CHANGES.md) and [verification](docs/docs/verify.md).

## Start here

Use [Getting started](docs/docs/getting-started.md) to follow one exchange through the desktop. To inspect a saved project, run `./run.sh --inert` and choose **Open data only** for an unfamiliar file. You can read traffic and issues without applying its tool settings.

The built-in audit reads eligible new HTTP exchanges. A clean install enables 25 of 30 rules. **Inventory** has its own count, so a task can show zero issues and still hold observations worth keeping.

[![How the passive audit groups results](docs/assets/diagrams/passive-audit.svg)](docs/assets/diagrams/passive-audit.mmd)

| Question | Guide |
|---|---|
| What do the tabs and settings do? | [Workbench tools](docs/docs/tools.md) and [Repeater](docs/docs/repeater.md) |
| Did the engine see the exchange? | [Audit workflow and counters](docs/docs/passive-rules.md) |
| How do I write and test my own check? | [ACheck guide and examples](docs/docs/acheck.md) |
| Which rule produced this? | [Rule catalogue](docs/docs/rule-catalogue.md) and [local JSON](docs/docs/custom-rules.md) |
| How do I keep a highlight or share a report? | [Review workspace](docs/docs/review.md) and [project files](docs/docs/projects.md) |
| What can be missed? | [Limits and open work](docs/docs/limits.md) |
| Where is it implemented? | [Architecture](docs/docs/architecture.md) and [maintenance](MAINTAINING.md) |

Open **Handbook** beside **Extensions** to read the full guide inside Axiom. To generate a standalone copy, build the [documentation site](MAINTAINING.md#documentation-site). Run `python3 tools/build-handbook.py --site _site` after the site build to produce `dist/axiom-handbook.html`. It contains the diagrams and their Mermaid source.

## Build, run and verify

Requires OpenJDK 25 on `PATH` (or a pinned portable JDK in `jdk/`).

```sh
# Build dist/opensuite.jar
./build.sh

# Launch Axiom Suite (auto HiDPI detection)
./run.sh

# Optional launch flags and JVM properties
./run.sh --no-splash                 # skip startup splash window
./run.sh --inert                     # start with proxy listener activation suppressed
./run.sh --debug                     # write full debug logs under ~/.opensuite/logs/
./run.sh 1.5 path/to/project.osuite  # force 1.5x UI scale and open a project
./run.sh -Dopensuite.port=18080      # override initial listener port preference

# Install desktop menu entry &amp; hicolor SVG/PNG icons (~/.local/share or --system)
./install-desktop.sh
```

Run the desktop tests in Bash with a graphical session. Use Git Bash on Windows. The [verification guide](docs/docs/verify.md) lists the platform-specific checks and prerequisites. Linux runs the complete lab suite and the separate V1 compile gate.

```sh
# Desktop and supported lab checks
./test.sh

# Linux only. Verify the V1 compile boundary in a temporary directory.
V1_OUT="$(mktemp -d /tmp/v1-check-XXXXXX)"
./v1/v1-compile.sh "$V1_OUT"
rm -rf "$V1_OUT"
```

To check the dependency JARs without building, run the same verifier the build uses.

```sh
bash tools/verify-libraries.sh
```

## Repository Documentation

- [SECURITY.md](SECURITY.md) - certificate custody, listener startup and project trust
- [DEPENDENCIES.md](DEPENDENCIES.md) - OpenJDK 25 requirement, 4 pinned JARs in `lib/`, and optional legacy helper scripts
- [MAINTAINING.md](MAINTAINING.md) - Local build, 4-phase tests, V1 compile gate, desktop install, and JDK 25 JFR profiling
- [ROADMAP.md](ROADMAP.md) - Completed V1 milestones and post-V1 / V2 direction
- [CONTRACT.md](CONTRACT.md) - `SuiteContext`, `ToolModule`, UI component helpers, and extension lifecycle and trust
- [CONTRIBUTING.md](CONTRIBUTING.md) - Contribution workflow, V1 boundaries, and style conventions
- [docs/docs/passive-rules.md](docs/docs/passive-rules.md) - scope, coverage and grouping
- [docs/ADR-001-UNIFIED-RUNTIME.md](docs/ADR-001-UNIFIED-RUNTIME.md) - Architecture decision record locking the unified runtime
- [CREDITS.md](CREDITS.md) &amp; [CONTRIBUTORS.md](CONTRIBUTORS.md) - Upstream Open Suite attribution and contributor history

## License and attribution

You may copy, modify and redistribute Axiom Suite under the
[GNU Affero General Public License v3.0](LICENSE). It comes without warranty.
The original authors retain their rights in Open Suite. See the
[project history](CHANGES.md) and [library notices](THIRD-PARTY-NOTICES.md).

Use the application only on systems and traffic you have permission to test.
Follow the [security policy](SECURITY.md) when reporting a problem.
