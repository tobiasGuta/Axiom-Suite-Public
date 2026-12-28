---
layout: default
title: ADR-001-UNIFIED-RUNTIME
published: false
search-exclude: true
---

# ADR-001: Unified Daily-Driver Runtime Convergence

- **Status:** Accepted (Milestones 1–4 Complete)
- **Date:** 2026-12-21

## Context

The Axiom Suite source tree contains two execution surfaces:

1. **The full daily-driver workbench** (`opensuite.ui.Main`, `ProxyServer`, `Http2ProxyCodec`, `PassiveEngine`, `ProjectStore`, `StateIO`, `Scope`, `InterceptQueue`, and the full desktop tool suite including Intruder, Decoder, Comparer, Logger, Extensions, optional Scanner/ZAP engine, and Embedded Browser).
2. **The closed-world `v1/` lab slice** (`V1Main`, `V1WorkbenchWindow`, `V1OperationalEntryPoint`, `V1BoundedExchangeStore`, and `v1/stage-b{1,2}/`), which enforces a 12-record bounded history and single-origin synthetic lab transport under strict `jdeps` and 43-class exclusion gates.

Expanding the 12-record `v1/` closed-world lab slice into a second parallel desktop application would split engineering effort, duplicate UI/lifecycle wiring, and strip away core daily-driver capabilities. At the same time, the `v1/` track produced hardened security and lifecycle primitives that belong in the primary desktop application.

## Decision

Axiom Suite converges onto **one daily-driver runtime** anchored by `opensuite.ui.Main`, `ProxyServer`, `Http2ProxyCodec`, `PassiveEngine`, `ProjectStore`, `StateIO`, `Scope`, `InterceptQueue`, and the full desktop tool suite.

- We **will not** expand the 12-record `v1/` closed-world lab slice (`V1Main`, `V1WorkbenchWindow`, `V1OperationalEntryPoint`) into a parallel daily-driver desktop app.
- The existing `lab/`, `v1/stage-b{1,2}/`, and `./v1/v1-compile.sh` qualification artifacts remain preserved as a verified closed-world reference and regression boundary (`PROHIBITED_ABSENT=43 PRESENT=0`).
- `./test.sh` is the single repository verification entry point, compiling out-of-tree Stage B harness classes cleanly and running all 4 phases: `RunTests`, the 8 Canonical UI / HexView suites, the `opensuite.v1.*` suites, and the Stage B1/B2 Python offline tests.

## Retained `src/opensuite/v1/` Primitives for Transplant

The following hardened `v1/` primitives are retained for selective transplant into the unified daily-driver runtime:

- **CA & Secret Custody (`V1CertificateCustody`, `V1DisposableSecretBackend`, `V1TlsTrustPolicy`):** Explicit CA lifecycle custody, secret-backed keystore protection without hardcoded keystore passwords, and pinned/strict upstream TLS trust validation.
- **Consent & Lifecycle Gating (`V1ConsentGate`, `V1ListenerPolicy`, `V1TlsRoutePolicy`):** Explicit staged consent/authorization epochs, fail-closed teardown cleanup registration, and strict-by-default listener/TLS posture invariants.
- **Bounded Resource Accounting (`V1ResourceAccountant`):** Tracked worker pools, queue depths, buffer reservations, and verified zero-leak shutdown checks.
- **Canonical Presentation & Appearance (`WorkbenchShell`, `opensuite.ui.api`, `V1DefaultAppearance`):** Capability-gated UI host contracts and the Slate Teal 13px application / 15px HTTP editor default typography.

Lab-only wrappers (`V1BoundedExchangeStore` 12-record cap, `V1OperationalGrant` `/gate/approval` fixture gating, `V1RestrictedHttpCodec` / `V1RestrictedHttpTransport` single-origin synthetic lab transport) remain scoped to `v1/` qualification and are not imposed on the daily-driver workbench.

## Milestones 1–4 Delivery Record

- **Milestone 1 (Complete): Build/Test Recovery & Unified Architecture Lock**
  - Recovered `./test.sh` compilation (out-of-tree Stage B harness classpath) and wired all orphaned Canonical UI, HexView, V1, and Stage B1/B2 Python offline suites.
  - Fixed Chrome 157 plaintext Client Hints handling while preserving cookie/referer/origin privacy invariants (the Response -> Render subsystem was subsequently purged).
  - Fixed the `V1Main` double-seal launch crash (`SecurityException`) with regression coverage, and locked this architecture in `docs/ADR-001-UNIFIED-RUNTIME.md`.
- **Milestone 2 (Complete): Core Custody, Consent & Proxy/Project Hardening**
  - Transplanted `V1CertificateCustody` into `CertificateAuthority`, `CertificateActions`, and `ListenersPanel` (OS Secret Service keyring protection when available, explicit CA export/import/rotation, and `http://axiom/cert` with `http://opensuite/cert` compatibility alias).
  - Enforced consent-gated proxy listener startup (`ProxyTool.deferListenerStartupUntilConsent` / `activateAfterConsent`) and `--inert` zero-listener startup (`-Dopensuite.proxy.inert=true`), verified by live HTTPS MITM qualification (`LiveHttpsMitmQualificationTest`).
- **Milestone 3 (Complete — 3a & 3b): Native Passive Analysis Engine, 19 Built-In Rules & `.osuite` Findings Persistence**
  - **M3a:** Froze `opensuite.analysis.api` (`PassiveRule`, `PassiveRuleRegistry`, `PassiveContext`, `Finding`, `EvidenceRef`, `FindingSeverity`, `FindingConfidence`, `TriageState`, `ProvenanceSource`), implemented the bounded zero-ZAP `PassiveEngine` wired into `SuiteContext` / `DashboardTool`, and added `.osuite` findings persistence in `StateIO` and `ProjectObjectFilter`.
  - **M3b:** Delivered 19 built-in native passive security rules (`MissingHstsRule` plus 18 rules across `HeaderAndCookieRulePack`, `CorsAndCsrfRulePack`, `SecretsAndAuthRulePack`, and `DisclosureAndCacheRulePack`) with secret masking and idle-race fixes in `PassiveEngine`.
- **Milestone 4 (Complete — 4a & 4b): HTTP/2 ALPN MITM (`OT-PROXY-H2`), UI Polish, Rebrand & Packaging**
  - **M4a (`OT-PROXY-H2`):** Implemented server-side TLS ALPN negotiation (`["h2", "http/1.1"]`) and full HTTP/2 stream/HPACK MITM relay in `ProxyServer` and `Http2ProxyCodec`, removing `OT-PROXY-H2` from `Unbuilt.java` with `ProxyHttp2Test` qualification.
  - **M4b:** Completed unified workbench UI polish, Axiom Suite rebranding across UI and docs, CLI/JVM property pass-through hardening in `run.sh`, and documentation convergence (`README.md`, `ROADMAP.md`, `docs/ADR-001-UNIFIED-RUNTIME.md`).

## Remaining P2 Post-V1 Items (27 items in `src/opensuite/ui/Unbuilt.java`)

With `OT-PROXY-H2` completed in Milestone 4a, 27 unbuilt/post-V1 P2 items remain tracked in `src/opensuite/ui/Unbuilt.java` and `ROADMAP.md`:

- **Extensions (1):** `OT-EXT-SCRIPTS` (running saved scripts from the tools).
- **Android Device (6):** `OT-ANDROID-CT`, `OT-ANDROID-TAB`, `OT-ANDROID-LIBRARY`, `OT-ANDROID-PROXY`, `OT-ANDROID-FRIDA`, `OT-ANDROID-SHELL`.
- **Settings (4):** `OT-SETTINGS-CHARSET`, `OT-SETTINGS-HIDE-HEADERS`, `OT-SETTINGS-EDITOR-FONT`, `OT-SETTINGS-AUTOSTART`.
- **Custom Scan Configuration (16):** `OT-SCAN-CRAWL-STRATEGY`, `OT-SCAN-CRAWL-TIMEOUTS`, `OT-SCAN-POINTS-ARRAY`, `OT-SCAN-POINTS-LIMIT`, `OT-SCAN-CHECKS`, `OT-SCAN-AUDIT-TIMEOUTS`, `OT-SCAN-POINTS-NESTED`, `OT-SCAN-LOGIN`, `OT-SCAN-DISCOVERY-LIMITS`, `OT-SCAN-POINTS-NAME`, `OT-SCAN-AUDIT-STRATEGY`, `OT-SCAN-POINTS-FREQUENT`, `OT-SCAN-POINTS-RELOCATE`, `OT-SCAN-BROWSER`, `OT-SCAN-CLICKS`, `OT-SCAN-JAVASCRIPT`.
