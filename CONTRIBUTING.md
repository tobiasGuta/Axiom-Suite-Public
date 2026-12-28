# Contributing to Axiom Suite V1

Please send changes for this fork to [Axiom Suite](https://github.com/tobiasGuta/Axiom-Suite-Public).
Contributions to the application are distributed under the [GNU AGPL v3.0](LICENSE).
Use synthetic examples in tests and screenshots. For sensitive reports, read
[SECURITY.md](SECURITY.md) before opening an issue.

## Development Workflow

1. Create a focused feature or fix branch from the current default branch:

   ```sh
   git checkout -b fix/my-change
   ```

2. Build, launch, and verify locally:

   ```sh
   ./build.sh
   ./run.sh --no-splash
   ```

3. Run the checks for your platform. Use Linux for the full lab suite and the V1 compile gate. See the [verification guide](docs/docs/verify.md#what-runs-on-each-platform) for prerequisites.

   ```sh
   # Verify lib/ dependency pins
   bash tools/verify-libraries.sh

   # Run the desktop suite and supported offline checks
   ./test.sh

   # Linux only. Verify the closed-world V1 compilation boundary.
   V1_OUT="$(mktemp -d /tmp/v1-compile-XXXXXX)" && ./v1/v1-compile.sh "$V1_OUT" && rm -rf "$V1_OUT"
   ```

Expected `./v1/v1-compile.sh` output ends with `PROHIBITED_ABSENT=43 PRESENT=0` and `V1_CLOSED_WORLD_BUILD_OK`.

Tests live under `tests/` (never bundled into `dist/opensuite.jar`). Any behavior change, bug fix, or performance improvement should add deterministic regression tests registered in `tests/RunTests.java`. Note that `./test.sh` intentionally triggers negative error paths (bad settings, invalid `.osuite` classes, interrupted scripts) that print `ERROR` lines on stderr; only `FAIL` lines or a non-zero exit code indicate test failures.

## V1 Architectural Boundaries

- **Closed-World `src/opensuite/v1/` Guardrail:** Do not introduce desktop-workbench, engine, or UI toolkit imports into `src/opensuite/v1/`, and never weaken `V1CertificateCustody`, `V1ConsentGate`, `V1TlsRoutePolicy`, or `V1TransportAdmission` invariants without explicit security review and updated Stage B1/B2 tests.
- **Minimal Dependencies (`lib/`):** Keep `lib/` restricted to the 4 SHA-256-pinned JARs (`bcprov`, `bcpkix`, `bcutil` 1.87 and `dec` 0.1.2) unless a new dependency is audited, pinned in `v1/lib-pins.sha256` and `tools/versions`, and attributed in `DEPENDENCIES.md` and `CREDITS.md`.
- **9-Tool Workbench Layout:** `Bootstrap.registerTools` and `SuiteFrame.installTab` expose `Dashboard`, `Target`, `Proxy`, `Intruder`, `Repeater`, `Decoder`, `Comparer`, `Logger`, and `Extensions`. Tools communicate solely through `SuiteContext`, never directly with each other (see [CONTRACT.md](CONTRACT.md)).
- **EDT Performance Hygiene:** Keep parsing, link extraction (`LinkFinder`), passive security checks (`PassiveEngine`), large (`>64 KiB`) pretty-print styling, and network I/O off the AWT Event Dispatch Thread. When rendering large styled text in `HttpEditor`, build `FastStyledDocument` detached before attaching views/listeners so zero live layout or undo churn occurs on the EDT.

## How the Source Is Organized

Source lives under `src/opensuite/`:
- `core` - `SuiteContext`, `MessageStore`, `WebSocketStore`, `Scope`, `ScopeJson`, `HttpMessage`, `HttpClient`, `PrivateFiles`, settings, and task/issue models.
- `analysis` - Native passive analysis API (`opensuite.analysis.api`), `PassiveEngine`, `DefaultPassiveRules`, and 19 built-in rule implementations across 4 rule packs.
- `proxy` - HTTP/1.1 &amp; HTTP/2 ALPN MITM proxy (`ProxyServer`, `Http2ProxyCodec`), `CertificateAuthority`, `ProxyTool`, and traffic intercept/history views.
- `v1` - Closed-world V1 custody, consent gate, admission control, TLS route policy, and `v1-compile.sh` boundary components.
- `ui` - `Main`, `Bootstrap`, `SuiteFrame`, `SplashWindow`, `Theme` / `ThemeProfile` (including `dracula-nocturne`), `HttpEditor`, `PrettyPrint`, `Advisory`, `Ui`, and `UiScale`.
- Tool &amp; runtime packages - `dashboard`, `target`, `intruder`, `repeater`, `decoder`, `comparer`, `logger`, `extensions`, `websocket`, `session`, `ui.settings`.

See [CONTRACT.md](CONTRACT.md) for the complete `ToolModule`, `SuiteContext`, `HttpMessage`, and `Ui` reference.

## House Style &amp; Licensing

- Prefer clear, straightforward Java over clever abstractions; preserve existing unrelated comments and docstrings.
- Use plain ASCII hyphens (`-`) rather than em dashes or en dashes in prose and comments.
- Keep Swing forms aligned using `Ui.form(...)` and `Ui.filterBar(...)`, and size button rows uniformly with `Ui.sameSize(...)`.
- Preserve GNU AGPL v3.0 license headers/notices and upstream attribution in `LICENSE`, `CREDITS.md`, and `CONTRIBUTORS.md`.
