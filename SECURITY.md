# Security policy

Use Axiom Suite only on traffic and applications you own or have permission to test. When opening an unfamiliar project, start with `./run.sh --inert` and choose **Open data only**. These controls address separate risks.

## Desktop and V1 boundaries

### 1. Local certificate authority

Keep the CA private key and project recordings out of support tickets. The public certificate is available through the proxy. A client that trusts this CA can accept certificates signed with its private key.

`CertificateAuthority` uses `V1CertificateCustody` with Linux Secret Service, macOS Keychain or Windows Credential Manager when available. The protected file is `~/.opensuite/ca/ca-v1.p12` with owner-only permissions on POSIX systems. On an open failure the desktop uses a temporary CA and preserves the existing file and credential. Check the event log and active certificate before configuring trust. See [CA storage and migration](docs/docs/security.md).

### 2. Desktop listener startup

The desktop defers automatic listener activation while the normal project chooser is open. `Main` calls `ProxyTool.activateAfterConsent` when showing the main window. Supplying a project path can skip that chooser and show the window before the file trust decision. The automatic listener path checks `V1ListenerPolicy`. The default address is `127.0.0.1:8080`.

Use `./run.sh --inert` to suppress automatic proxy listener startup. This leaves manual actions and extensions available. **Open data only** is a separate choice that skips the file's settings, saved scope, tasks and tool state. See [Security and trust](docs/docs/security.md).

### 3. Closed-World V1 Boundary (`src/opensuite/v1/`)
- Within the restricted V1 runtime, `V1TlsRoutePolicy` and `V1TransportAdmission` enforce immutable target `Scope` snapshots, strict scope revision verification on outbound requests, fail-closed gate checks, and validated redirect targets.
- `./v1/v1-compile.sh` compiles `src/opensuite/v1/` and verifies zero linkage to excluded workbench/engine surfaces (`PROHIBITED_ABSENT=43`, `PRESENT=0`), plus checks `v1/lib-pins.sha256` digests.

### 4. Local data and sharing
- The native passive worker reads existing messages locally. Other actions, including proxy forwarding, sending requests and running extensions, can make network connections.
- Project files and their backups can include full traffic, local review notes, screenshots and drafts. A filtered copy is not a sanitised report. See [what is retained](docs/docs/projects.md) and [report options](docs/docs/review.md).
- **Bounded project deserialization:** Opening `.osuite` files filters serialized classes through a strict allowlist (`ProjectObjectFilter`).
- **Disk spill for captures:** Large HTTP bodies and WebSocket frame payloads stream to `~/.opensuite/traffic/` and `~/.opensuite/ws-traffic/` rather than accumulating unboundedly on the Java heap.
- **Local paths:** Application preferences live in Java user preferences (`opensuite.v1`), while CA keys, scripts, extension registry (`extensions.tsv`), and debug logs (`logs/errors.log`, `--debug` session logs) live under `~/.opensuite/`.

## Report a security problem privately

For a suspected security problem in Axiom Suite itself, sign in to GitHub,
open [Security advisories](https://github.com/tobiasGuta/Axiom-Suite-Public/security/advisories)
and choose **Report a vulnerability**. Keep the details out of public issues
and pull requests. Findings about a site you tested belong with its owner.

If the button is missing, wait for a private channel before sending details.
If you can access Issues, you can ask for a contact method with just this
question, "How can I reach the maintainer privately about a security concern?"

Include the build or commit, OS, JDK, affected component and a minimal synthetic
example. Explain what you expected and what happened. Leave out live traffic,
project files, certificates, private keys, access tokens and real customer data.
Review screenshots and diagnostics before sending them.
