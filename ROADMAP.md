# Axiom Suite Roadmap

Axiom Suite is an independent fork of [Open Suite](https://github.com/open-web-security/open-suite) under the [GNU AGPL v3.0](LICENSE).

## Available in the development checkout

- Nine main tabs, HTTP/1.1 and HTTP/2 proxy handling, WebSocket history and project scope import and export.
- Native passive review with 18 Java rules and 12 bundled JSON rules. The default profile enables 25. Inventory has separate counts. Rule statistics include decisions, duplicates, timing and allocation samples.
- A review workspace for bookmarks, private notes, tags, a queue, exchange attachments and PNG screenshots. The report wizard can preview locations and selected details.
- Repeater tab search, favorites, notes, named snapshots, retained history and local response comparison.
- A Java 25 desktop with a separately checked V1 dependency boundary. See [architecture](docs/docs/architecture.md) and [verification](docs/docs/verify.md).

## Suggested next improvements

The [limits and open work guide](docs/docs/limits.md) connects each gap with an acceptance check. The immediate priorities are explaining skipped exchanges, recording the rule configuration used for a project, showing sample sizes beside percentages, and making it easier to see what a report or reduced copy will contain.

## Post-V1 &amp; V2 Direction

These are longer-term proposals. They have no scheduled release.

### Planned Signal Engine Phases (Not Yet Implemented)
- **Target Intelligence and Observed Wordlist (`TargetAnalysis` / `AnalysisWindow`):** Summarize observed technology headers, security header posture (HSTS, CSP, framing, cookie flags), auth mechanisms, and a deduplicated wordlist of path segments, parameter names, and JSON keys collected passively from captured traffic inside **Analyse target**, with copy and export controls.
- **Content Discovery Baseline Calibration (`ContentDiscovery` / `DiscoveryWindow`):** Calibrate against fallback responses (such as SPAs returning HTTP 200 for unknown routes) before scanning, add backoff on HTTP 429 and 503 responses, allow a configurable User-Agent, and add right-click Send to Repeater and Copy URL on discovered paths.
- **Scope-Gated Verification Helpers:** Explicitly user-triggered, scope-checked verification actions from right-click menus (logged to `MessageStore` and bound to `projectEpoch`) for checking CORS allowlist behavior, redirect validation, response anomaly handling, and access-control consistency, paired with a differential result view and Repeater handoff.

### Passive &amp; Inspection Coverage
- Expand passive checks further (WebSocket message passive checks and additional custom JSON rule packs).
- Deepen HTTP/2 frame and header-compression inspection views inside Proxy History, Repeater, and Logger.
- Wire remaining `Settings` quality-of-life preferences (default editor charset selection, noise-header hiding in message editors, custom editor font overrides, and per-project task autostart).

### Extension &amp; Script Ergonomics
- Allow invoking saved extension utility transforms cleanly from Repeater and Logger context actions while honoring the isolated `ExtensionLoader` thread and `.osuite` serialization allowlist.
- **Axiom AT (Proposed / Not Yet Implemented):** Approval-gated active investigation sidecar and thin Unix-socket Java bridge specified in [docs/ADR-002-AXIOM-AT.md](docs/ADR-002-AXIOM-AT.md).

### Workbench &amp; Packaging Polish
- Optional post-V1 UI polish: capture fresh Dracula Nocturne reference screenshots for documentation, refine automated visual-regression coverage, and optionally explore modern single-binary `jpackage` / container wrappers for standalone desktop distribution.
- Optional mobile testing module (self-contained emulator proxy/CA helper) if mobile intercept workflows become a priority later.
