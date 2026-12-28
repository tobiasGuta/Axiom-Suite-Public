---
layout: default
title: "Architecture"
description: "How the desktop starts, where an exchange travels and how evidence and project snapshots are stored."
nav_order: 12
---

# Architecture

The desktop runs in one Java 25 JVM. Swing owns the window and its event dispatch thread. Network handling, passive analysis and much of the formatting work happen elsewhere. The names below are relative to `src/opensuite/`.

{% include diagram.html id="components" alt="The desktop, tool tabs and shared context connect the message stores, passive worker and review data to the project file." caption="SuiteContext holds the shared session. Tool registration and the number of visible tabs are different things." %}

## Startup and tool registration

`ui/Main.java` prepares the UI, diagnostics and project selection. `ui/Bootstrap.java` registers the tool modules with `ui/SuiteFrame.java`. Nine built-in tabs appear in the main strip. `scanner/ScannerTool.java` contributes settings without a separate Scanner tab. Additional actions are registered as destinations for context menus. Extensions can contribute their own UI.

`core/SuiteContext.java` holds stores, settings, scope, tasks, issues and the passive engine reference. A destination registered with the context can accept a copy of a message. For example, opening a draft in Repeater is separate from sending it. Some features reuse a tool directly, such as Repeater's local comparison window.

{% include diagram.html id="runtime-integration" alt="Listener startup can be suppressed. Otherwise startup policy determines whether an eligible listener can bind." caption="The ordinary project chooser defers listener activation until the main window opens. A project path supplied at launch takes a different route." %}

In the desktop startup path, `Main` calls `ProxyTool.activateAfterConsent` as the main window opens. A project path on the command line can skip the initial chooser and open the window before the file is loaded. Use `--inert` if startup listeners must stay off. [Security and trust](security.md) explains the distinction between listener startup and project trust.

## From the wire to the window

{% include diagram.html id="context-data-flow" alt="HTTP entries feed history views, site map and audit. WebSocket frames have a separate store." caption="Each consumer has its own admission rules. A history view is not a list of everything the audit processed." %}

| Source | Responsibility |
|---|---|
| `proxy/ProxyServer.java` and `Http2ProxyCodec` | Listener traffic, HTTP relay and HTTP/2 stream handling |
| `core/LogEntry.java` | Exchange identity, current messages, available originals and the effective content version |
| `MessageStore` and `WebSocketStore` | Recorded HTTP entries and WebSocket data, with disk storage for payloads |
| `target/TargetTool.java` and `LinkFinder` | Site map updates and bounded extraction from captured text |
| `analysis/PassiveEngine.java` | Admission, a bounded queue, worker preparation, eligibility checks and publication |
| `analysis/DefaultPassiveRules.java` | Java registration, bundled JSON, local overrides and reload |
| `analysis/AnalysisStats.java` | Counters for the current engine session and per-rule measurements |
| `core/SuiteContext.java` and `core/Issue.java` | Grouping, triage, review edits and snapshots |

The [passive audit diagram](passive-rules.md) follows the worker in detail. The queue contains references and estimates. The worker checks the project epoch and exchange version before using data that may have changed while waiting. Callback failures are isolated from the issue update. A partial pass can still leave an earlier issue visible.

## Evidence and persistence

`analysis/api/Finding.java` carries an observation and `EvidenceRef` describes its source. An `Issue` is the record the user reviews. The two records share a passive key. The context updates them under a lock and restores their triage together. A manual issue has its own identity, so two records with the same title can remain distinct.

`ui/ManualIssue.java` and `ui/ReviewWorkspace.java` handle manual records and private attachments. `ui/HttpEditor.java` maps a selection to stored bytes. `report/Report.java` chooses reportable records and renders HTML or XML. That path differs from `ui/StateIO.java`, which saves project snapshots and selected history. See the [project storage diagram](projects.md#saving-a-copy).

The project reader uses `core/ProjectObjectFilter.java` to bound object graphs and allowed types. Saving a full project, making a reduced copy and restoring in data-only mode are separate operations. A successful read does not imply all tool state has been applied.

## The V1 build boundary

`v1/v1-compile.sh` compiles a restricted source set and checks dependencies, services and excluded classes. This is a build-time property of that source set. The full desktop JAR includes the tools and extension loader. Run both the [desktop tests and the V1 gate](verify.md) after a change that crosses shared interfaces.
