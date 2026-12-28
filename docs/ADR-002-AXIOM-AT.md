---
layout: default
title: ADR-002-AXIOM-AT
published: false
search-exclude: true
---

# ADR-002: Axiom AT — Approval-Gated Active Investigation Sidecar

- **Status:** Proposed (Documentation Only — Not Yet Implemented)
- **Date:** 2026-12-23

## Scope & Non-Goals

This ADR specifies a future, opt-in **Axiom AT** component (`Proposed / Future`) for personal-use web security testing inside Axiom Suite. Every AT class, IPC schema, MCP tool, database file, and UI workflow described below is **Proposed / Future** and does not exist in the codebase today.

- **Scope:** Personal-use, human-triggered, approval-gated investigation assistant running as an out-of-process sidecar paired with a thin Java bridge inside the unified Axiom Suite desktop runtime (`docs/ADR-001-UNIFIED-RUNTIME.md`).
- **Inert by default:** Zero background startup, zero unsolicited network calls, and zero telemetry (`SECURITY.md`).
- **Closed-world preservation:** Zero changes to `src/opensuite/v1/`, `v1/prohibited-classes.txt`, `v1/lib-pins.sha256`, or the exact 4-JAR `lib/` allowlist (`bcpkix-jdk18on-1.87.jar`, `bcprov-jdk18on-1.87.jar`, `bcutil-jdk18on-1.87.jar`, `dec-0.1.2.jar`) enforced by `v1/v1-compile.sh` (`PROHIBITED_ABSENT=43 PRESENT=0`).
- **Non-Goals:** Autonomous unattended scanning, silent credential sharing across browser profiles, embedding AI/JSON/SQLite third-party JARs inside `dist/opensuite.jar`, or enabling AT inside the strict V1 closed-world slice (`V1Main`, `V1WorkbenchWindow`, `V1OperationalEntryPoint`).

## Context & Architectural Decision

### Why Out-of-Process Sidecar + Thin Java Bridge

Embedding an LLM/agentic investigation subsystem directly into `src/opensuite/` would introduce third-party dependencies (LLM SDKs, JSON serializers, MCP protocol libraries, SQLite drivers) into `lib/`, which would break the exact 4-JAR allowlist in `v1/v1-compile.sh` and `v1/lib-pins.sha256`, expand the attack surface of the desktop JVM that holds `CertificateAuthority` / `V1CertificateCustody` key material, and bloat `ProjectObjectFilter.SNAPSHOT_ALLOWED` with agent state classes that have no place inside `.osuite` project snapshots.

Likewise, Axiom AT will **not** be built by expanding `opensuite.core.RestApi`:

- `RestApi` uses hand-rolled/regex JSON parsing rather than a strict framed RPC protocol.
- `RestApi` spawns an unbounded platform thread per inbound TCP connection (`new Thread(() -> serve(c))`).
- `RestApi` is read-only for history and `/v0.1/history` omits raw request and response bodies.
- `RestApi` is disabled by default and unconditionally refused in strict V1 mode (`V1ListenerPolicy.rejectInheritedBroadeningSettings`).

### Decision

Adopt a **two-layer architecture**:

1. **Thin Java Bridge (`Proposed / Future`)** inside Axiom Suite's desktop JVM with **zero new `lib/` dependencies**, excluded from the `src/opensuite/v1/` closed-world compile set.
2. **Out-of-Process AT Daemon (`Proposed / Future`)** written in Python, exposing typed MCP tools and storing investigation state in a sidecar SQLite database (`<project>.osuite.at.db`).

### Core Invariant

> **The AT sidecar analyzes, plans, and proposes; Axiom Suite's Java core deterministically enforces scope, credentials, execution leases, wire traffic, and UI approval.**

## Canonical Workflow: Human-Triggered, Approval-Gated Investigator

The canonical loop below uses a SQL-error investigation as the primary walkthrough. The same 5-step pattern generalizes to XSS, SSRF, authZ/IDOR, and business-logic leads.

1. **Manual Handoff:**
   The user right-clicks a captured request in Proxy HTTP history or Repeater and selects **`Send to Axiom AT`** with a natural-language prompt (for example: *"I found a SQL error here, investigate whether it is injectable"*). The bridge hands over the exact `LogEntry` and `HttpService` context (`Proposed / Future`).

2. **Tier 0 Zero-Packet Investigation (Read-Only):**
   Without transmitting any network packets, AT fingerprints the observed error, queries Axiom Suite's local `MessageStore` and `opensuite.target.SiteMap` for clean baseline `200 OK` responses to the same endpoint, inspects parameter reflection and parsing behavior, and filters out obvious false positives.

3. **Concrete Approval Card (Human Gate):**
   AT proposes a structured **`ProbePlan`** (`Proposed / Future`) rendered in an Approval Card showing:
   - Hypothesis and supporting Tier 0 observations.
   - Exact byte/line request diffs for each proposed probe (e.g., baseline replay, single-quote syntax check, balanced quote recovery, and boolean pair).
   - Hard execution bounds (`allowed_hosts`, `allowed_path_prefixes`, `allowed_methods`, `max_requests`, `rate_limit_rps`, and read-only payload constraint).

   The user chooses exactly one action:
   - **Approve Plan** — authorize the bounded probe plan as a single lease.
   - **Step 1-by-1** — approve each probe individually before dispatch.
   - **Send Probes to Repeater Instead** — push probe drafts to Repeater via `SuiteContext.sendTo("repeater", ...)` with zero AT network sending.
   - **Deny** — abort and record the denial in the sidecar audit log.

4. **Lease-Enforced Execution:**
   Upon approval, the Java bridge mints an **`AtExecutionLease`** (`Proposed / Future`) bound to `runId`, `SuiteContext.projectEpoch()`, target scope, allowed methods, rate limit, expiry, and `max_requests`. Every probe flows strictly through:

   `SuiteContext.authorizeScan(...)` -> `Scope` -> `HttpClient` -> `MessageStore`

   Each resulting `LogEntry` is tagged with `[at:<runId>]` via `LogEntry.setNotes(...)` and assigned a distinct highlight color via `LogEntry.setHighlight(...)` so AT-generated requests never blend invisibly with manual traffic or named `BrowserProfiles` (`ProxyServer.ProfileProxyEndpoint`) traffic.

5. **Differential Verification, Abstention & Escalation Gate:**
   AT compares each wire response (and its `ResourceBudgets.FramingDisposition`) against the clean baseline and classifies the outcome as `CONFIRMED`, `INCONCLUSIVE`, `WAF_BLOCKED`, or `REFUTED`.
   - `CONFIRMED` outcomes must attach immutable `opensuite.analysis.api.EvidenceRef` pointers referencing real `LogEntry` IDs (`exchangeId`) before offering **Create Finding**, **Open PoC in Repeater**, or **Draft ACheck** (`Proposed / Future`).
   - Any follow-up escalation (for example, proof-of-impact extraction beyond the approved read-only probes) requires a **new** explicit Approval Card and a **new** `AtExecutionLease`.

```mermaid
flowchart LR
  U["User Right-Click<br/>Send to Axiom AT"] --> T0["Tier 0 Read-Only<br/>MessageStore + SiteMap"]
  T0 --> AC{"Approval Card<br/>(Human Gate)"}
  AC -->|Approve / Step| L["Java Mints<br/>AtExecutionLease"]
  AC -->|Send to Repeater| R["SuiteContext.sendTo<br/>('repeater', ...)"]
  AC -->|Deny| END["Logged & Stopped"]
  L --> EX["authorizeScan -> Scope<br/>-> HttpClient -> MessageStore<br/>[at:<runId>]"]
  EX --> V["Differential Verification<br/>CONFIRMED / INCONCLUSIVE /<br/>WAF_BLOCKED / REFUTED"]
  V -->|Confirmed + EvidenceRef| OUT["Create Finding / PoC /<br/>Draft ACheck"]
  V -->|Escalate| AC
```

## Two-Layer System Architecture & Axiom Suite Integration Map

### Layer 1 — Thin Java Bridge (`Proposed / Future`)

Lives in a new desktop-only package (for example `src/opensuite/at/`), excluded from `v1/v1-compile.sh`, adding **zero** JARs to `lib/`.

- **Local IPC Transport:** JDK 25 Unix domain sockets (`java.net.StandardProtocolFamily.UNIX`) bound at `~/.opensuite/run/at-<pid>.sock` with owner-only `0600` POSIX permissions created through `opensuite.core.PrivateFiles`. No TCP listener is opened.
- **Per-Session Authentication:** A freshly generated random session secret is passed to the spawned daemon over `stdin` (matching the secret-passing pattern used by `opensuite.engine.ZapEngine`), never via command-line arguments or environment variables.
- **Workbench & Lifecycle Hooks:**
  - `SuiteContext.registerSink("axiom at", ...)` (following the lowercase `ToolModule` sink-key convention in `CONTRACT.md`; UI menu label `"Send to Axiom AT"`).
  - `ExtensionHooks.MenuItemsProvider` for context-menu prompts in Proxy HTTP history, Site Map, and Repeater.
  - `SuiteContext.sendTo("repeater", ...)` (`RepeaterTool` registers the `"repeater"` sink at `src/opensuite/repeater/RepeaterTool.java:83`) for zero-send handoff and PoC inspection.
  - `SuiteContext.registerWorker(SuiteContext.ProjectWorker)` so `.osuite` close/switch deterministically revokes active leases and cancels in-flight AT work via `SuiteContext.revokeProjectAuthority()` and `SuiteContext.cancelAndAwaitWorkers(...)`.
  - `SuiteContext.authorizeScan(...)` checking `restoring()`, `isTransitionBlocked()`, `projectEpoch()`, `Scope`, and the `DROP_OUT_OF_SCOPE` gate before every leased send.
  - `opensuite.analysis.api.Finding` + `opensuite.analysis.api.EvidenceRef` bridging (via `SuiteContext.addPassiveFinding(...)` or a dedicated active-finding bridge in `Proposed / Future` work).

### Layer 2 — Out-of-Process AT Daemon (`Proposed / Future`)

Python daemon using MCP and SQLite, kept **inert by default** and spawned on demand with a parent-exit lifeline watchdog (analogous to `ZapEngine.WATCHDOG`).

- **Typed MCP Tool Surface:**

| Tier | MCP Tool (`Proposed / Future`) | Purpose |
|---|---|---|
| Read (Tier 0) | `get_scope` | Return current `Scope` rules and revision |
| Read (Tier 0) | `list_history` | Query `MessageStore` metadata with filters and pagination |
| Read (Tier 0) | `get_exchange` | Retrieve full raw request/response bodies and framing status |
| Read (Tier 0) | `get_sitemap` | Read `opensuite.target.SiteMap` tree and endpoints |
| Read (Tier 0) | `list_findings` | List `Finding` and `Issue` entries for the active project |
| Read (Tier 0) | `list_websockets` | Query `WebSocketStore` metadata and frame payloads |
| Propose (Safe) | `create_repeater_tab` | Draft a request in Repeater via `sendTo("repeater", ...)` |
| Propose (Safe) | `propose_probe_plan` | Submit a `ProbePlan` to render the human Approval Card |
| Propose (Safe) | `draft_acheck` | Propose a declarative human-reviewed check (`Proposed / Future`) |
| Propose (Safe) | `submit_draft_finding` | Propose a finding backed by verified `EvidenceRef` links |
| Execute (Lease-Gated) | `send_leased_request` | Dispatch one request under an active Java-enforced `AtExecutionLease` |

- **Sidecar Persistence:** `<project>.osuite.at.db` (SQLite, owner-only permissions) stores chat transcripts, hypotheses, lease audit logs, denials, and token usage. `.osuite` (`ProjectStore`) format and `ProjectObjectFilter.SNAPSHOT_ALLOWED` remain untouched.
- **Model Backends & Egress Control:** Supports pluggable local inference backends (Ollama / vLLM for zero-egress engagements) and opt-in cloud LLM backends gated by explicit per-project consent. Default secret redaction masks `Authorization`, `Cookie`, `Set-Cookie`, bearer tokens, and API keys (aligned with `EvidenceRef.redactSnippet`) before any prompt leaves the host, unless the user explicitly unredacts specific fields for that session.

## Draft Protocol & Data Schemas (`Proposed / Future`)

All schemas below are draft specifications (`Proposed / Future`).

### 1. `stdin` Auth Handshake & Unix-Socket JSON-RPC 2.0 Framing

On spawn, Axiom Suite writes one newline-delimited JSON handshake frame to the daemon's `stdin` (then keeps the pipe open as a lifeline):

```json
{
  "protocol": "axiom-at-ipc/1",
  "socket_path": "/home/user/.opensuite/run/at-12345.sock",
  "session_secret": "<256-bit-base64url-nonce>",
  "project_epoch": 3,
  "sidecar_db": "/path/to/target.osuite.at.db"
}
```

Subsequent messages over the `0600` Unix domain socket use newline-delimited (or 4-byte length-prefixed) JSON-RPC 2.0 carrying `session_secret` in the connection-open `at.auth` handshake (or per-request `meta.auth` envelope):

```json
{
  "jsonrpc": "2.0",
  "id": "req-0007",
  "method": "at.send_leased_request",
  "params": {
    "lease_id": "lease-8f3c2a1b",
    "probe_id": "probe-02",
    "raw_request_b64": "R0VUIC9hcGkvaXRlbXM/aWQ9MScgSFRUUC8xLjENCkhvc3Q6IGV4YW1wbGUubG9jYWwNCg0K"
  },
  "meta": {
    "session_secret": "<256-bit-base64url-nonce>",
    "project_epoch": 3
  }
}
```

```json
{
  "jsonrpc": "2.0",
  "id": "req-0007",
  "result": {
    "exchange_id": 412,
    "status_code": 500,
    "framing_disposition": "COMPLETE",
    "requests_remaining": 4,
    "tagged_note": "[at:run-20261223-01]"
  }
}
```

### 2. `AtExecutionLease` (`Proposed / Future`)

```json
{
  "lease_id": "lease-8f3c2a1b",
  "run_id": "run-20261223-01",
  "project_epoch": 3,
  "allowed_hosts": ["example.local"],
  "allowed_path_prefixes": ["/api/items"],
  "allowed_methods": ["GET"],
  "max_requests": 6,
  "requests_used": 2,
  "rate_limit_rps": 1.0,
  "expires_at_epoch_ms": 1798083416000,
  "read_only_only": true
}
```

### 3. `ProbePlan` — Approval Card Payload (`Proposed / Future`)

```json
{
  "plan_id": "plan-01",
  "run_id": "run-20261223-01",
  "hypothesis": "Query parameter 'id' may be concatenated into a SQL statement causing a syntax error on unmatched quote.",
  "requested_bounds": {
    "allowed_hosts": ["example.local"],
    "allowed_path_prefixes": ["/api/items"],
    "allowed_methods": ["GET"],
    "max_requests": 4,
    "rate_limit_rps": 1.0,
    "read_only_only": true
  },
  "probes": [
    {
      "probe_id": "probe-01",
      "label": "Baseline replay",
      "diff_summary": "Unmodified copy of exchange #401 (id=1)"
    },
    {
      "probe_id": "probe-02",
      "label": "Single-quote syntax check",
      "diff_summary": "id=1 -> id=1'"
    },
    {
      "probe_id": "probe-03",
      "label": "Balanced quote recovery",
      "diff_summary": "id=1 -> id=1''"
    },
    {
      "probe_id": "probe-04",
      "label": "Boolean pair (true/false check)",
      "diff_summary": "id=1 -> id=1' AND '1'='1"
    }
  ]
}
```

### 4. `VerificationResult` (`Proposed / Future`)

```json
{
  "run_id": "run-20261223-01",
  "status": "CONFIRMED",
  "confidence": "FIRM",
  "summary": "Unmatched quote triggered a deterministic SQL syntax error (500); balanced quote and true-condition probe matched baseline (200).",
  "evidence_refs": [
    {
      "exchange_id": 411,
      "section": "RESPONSE_BODY",
      "start_offset": -1,
      "end_offset": -1,
      "start_line": -1,
      "end_line": -1,
      "snippet": "HTTP 200 baseline"
    },
    {
      "exchange_id": 412,
      "section": "RESPONSE_BODY",
      "start_offset": 120,
      "end_offset": 168,
      "start_line": 4,
      "end_line": 4,
      "snippet": "syntax error at or near \"'\""
    }
  ],
  "recommended_actions": [
    "CREATE_FINDING",
    "OPEN_POC_IN_REPEATER",
    "DRAFT_ACHECK"
  ]
}
```

## Security Model, Prompt-Injection Defenses & Containment

- **Untrusted Traffic Invariant:** Every byte of HTTP requests, headers, bodies, WebSocket frames, and `SiteMap` labels is treated as untrusted data. Even under complete prompt injection of the LLM inside the AT sidecar, the blast radius is deterministically bounded by Axiom Suite's Java core:
  - `Scope` and `SuiteContext.authorizeScan(...)` reject out-of-scope, restoring, or transition-blocked requests.
  - `projectEpoch` invalidates stale plans and leases immediately on `.osuite` close or switch.
  - `AtExecutionLease` hard-caps hosts, path prefixes, HTTP methods, `max_requests`, `rate_limit_rps`, expiry, and `read_only_only` semantics; the daemon holds no direct network-sending authority.
  - Escalation beyond the approved probe set always requires a fresh human Approval Card (Tier-2 gate).
- **Cross-Account / Multi-Profile Isolation:** Testing IDOR/BOLA using credentials from a second named `BrowserProfiles` session requires explicit user selection of that profile inside the Approval Card. AT can never silently read cookies, `Authorization` headers, or storage from another profile.
- **Zero Impact on CA & Project Integrity:** The AT daemon never touches `~/.opensuite/ca/ca-v1.p12`, `V1CertificateCustody`, or `.osuite` serialization (`ProjectObjectFilter.SNAPSHOT_ALLOWED`).
- **OS-Level Sidecar Containment (Future):** Phase 4 models daemon confinement on `v1/stage-b2/` (`contain.py`, `restrictions.py` Landlock ABI v4 + seccomp-BPF syscall/socket filters, and `launch.sh` `systemd-run --user --scope` cgroup quotas) so the Python sidecar can reach only its Unix socket, `<project>.osuite.at.db`, and explicitly consented model endpoints.

## Phased Delivery Roadmap & Falsification / Evaluation Gates

| Phase | Deliverable (`Proposed / Future`) | Exit Gate |
|---|---|---|
| **Phase 0** | ADR & draft protocol spec (`docs/ADR-002-AXIOM-AT.md`) | Docs checks pass; `src/`, `lib/`, `v1/` untouched |
| **Phase 1** | Read-only Java Unix-socket bridge + Python MCP server (Tier-0 passive explanation, auth-flow mapping, triage) | Zero outbound target traffic; read tools return exact raw bytes; secret redaction verified |
| **Phase 2** | `Send to Axiom AT` UI sink, Approval Card, `AtExecutionLease` enforcement, Repeater handoff, `[at:<runId>]` tagging | Zero unapproved sends; hard bounds enforced under fault/adversarial tests; instant revoke on project switch |
| **Phase 3** | Differential neuro-symbolic verification, abstention calibration, `Finding`/`EvidenceRef` bridging, human-reviewed declarative **ACheck** drafting | Confirmed findings carry valid `EvidenceRef` links; `INCONCLUSIVE`/`WAF_BLOCKED`/`REFUTED` abstain cleanly |
| **Phase 4** | Multi-account `BrowserProfiles`/CDP workflows and Landlock/seccomp sidecar containment | Cross-profile opt-in enforced in UI; `v1/stage-b2/`-style containment blocks unauthorized syscalls/sockets |

### Verification & Falsification Gates

Before advancing any implementation phase past Phase 0:

- **Offline benchmark & adversarial suite:** Validate precision/false-positive rate, abstention calibration, lease/policy compliance, and prompt-injection resilience against local lab targets (such as OWASP Juice Shop) and AgentDojo- / InjecAgent-style adversarial HTTP response fixtures.
- **Repository regression gates:** Keep `./test.sh` and `./v1/v1-compile.sh` (`PROHIBITED_ABSENT=43 PRESENT=0`) green at every phase, and verify `v1/lib-pins.sha256` remains unchanged.
