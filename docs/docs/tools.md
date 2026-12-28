---
layout: default
title: "Workbench tools"
description: "What each tab shows, what it stores and which actions can change traffic."
nav_order: 3
---

# Workbench tools

Use the table to decide where to look. Two views can show different row counts for the same session because their inputs and filters differ.

| Tab | What to look for |
|---|---|
| Dashboard | Task progress, audit coverage, issue kinds and recent events |
| Target | Sites, paths, scope rules and links that may never have been requested |
| Proxy | Traffic that passed through a listener, including intercepted messages |
| Intruder | A separate task configuration and its result rows |
| Repeater | Individual HTTP drafts, previous exchanges and WebSocket tabs |
| Decoder | A sequence of local data transformations |
| Comparer | A word or byte comparison between two saved inputs |
| Logger | Records across tools, with their source labels |
| Extensions | Installed code, reload choices and extension diagnostics |

## Dashboard

Select a task card before reading **Summary**, **Issues** or its logs. The capture switch applies to that task. Pausing the live audit leaves Proxy logging and the live crawl independent. **All issues** gives you a project view when a task filter is too narrow.

The severity badges exclude Inventory. Open the separate **Inventory** filter for contextual observations. When comparing sessions, check the profile, scope and [coverage counters](passive-rules.md) first.

## Target

**Site map** groups recorded requests by service and path. A path can also come from text in a captured page or script. The passive crawl adds references without visiting them. If **Hide not found items** is selected, unrequested entries can disappear from view. A path on the map does not prove it exists on the server.

Target's link extraction has its own queue. For JavaScript it accepts up to 2 MiB of input, including compressed input, allows up to 4 MiB of gzip output and examines up to 2 MiB of decoded text. It can recognise literal paths and some template strings. Runtime assembly, unsupported encoding and larger bundles can leave gaps. This work is separate from the JavaScript rule in Inventory.

Use the scope controls to review included and excluded hosts, ports, protocols and paths. The site padlock is a shortcut. Inspect the resulting rules if only part of a site is in scope. Import and export use the `target.scope` JSON structure. Check the enabled rules after import. A scope file does not contain traffic, notes or a browser configuration.

## Proxy

- **Intercept** holds a message for a decision. Forwarding can change what reaches the other side. Dropping a message ends that exchange. Turning interception off does not shut down the listener.
- **HTTP history** separates the request and response. Check the edited indicator, source and status before comparing what the client saw with a stored original. Filters affect the table. The logging setting determines what gets recorded.
- **WebSockets history** contains frames after a protocol upgrade. A frame is different from the HTTP handshake. The passive HTTP audit excludes both upgrade responses and frames.
- **Match and replace** can change traffic while it passes through Proxy. Review enabled transformations when two copies differ.
- **Proxy settings** contains listener and certificate controls. [Security and trust](security.md) explains how startup consent differs from the Intercept switch.

## Message editors

Select **Pretty** for formatted data, **Raw** for the stored message and **Hex** for bytes. Available views depend on the editor and message. Pretty formatting can change whitespace. The HTTP/2 editor shows a readable message. It does not display the individual frames that carried it.

The Inspector groups parsed attributes, headers, cookies and parameters. The editor search counts text matches. An evidence highlight comes from a saved range. If a repeated word is selected in the wrong place, check the exact occurrence in Raw. Use **Record an issue** to [save or attach it](review.md).

## Repeater and Intruder

**Repeater** holds a draft and its history. Opening a copy and comparing saved responses are local actions. **Send** performs network I/O. See [Repeater](repeater.md) for notes, snapshots and recovery.

**Intruder** has its own request template, positions, value sets, processing options and results table. Starting a task can send many requests. Check the intended scope and traffic limits before running any active task. A difference between result rows can come from timing, session state or ordinary changes to a page. Intruder rows are outside the native passive audit's input list.

**Reading Intruder results.** The footer counts completed items before the capture and view filters. A baseline counts once. Retries belong to the same item. Elapsed time includes pauses. The rate uses active time, and the estimate stays blank while paused or when the total is only an upper bound.

**Timing.** First byte measures the interval from a request write to the first response byte when the transport exposes both events. The JDK HTTP/2 client leaves that field blank. Headers measures time from JDK dispatch to decoded response headers, including connection setup. Protocol shows the actual response version, including an HTTP/1.1 fallback. Both fields describe the final hop and can survive a body timeout. Completed sums time in HTTP calls across attempts, excluding queue and retry waits. All three durations use milliseconds.

**Memory.** Stored counts the request and response bytes retained in the table. Heap covers the whole application, including history. These figures overlap. Intruder still prepares combinations up front. The preparation estimate and each temporary generator list have a ceiling of one sixteenth of maximum heap or 64 MiB, whichever is smaller. A runtime input file may use up to a quarter of that ceiling. Intruder rejects oversized input before dispatch.

**Result limits.** Each run has a cumulative results budget of one eighth of maximum heap or 256 MiB, whichever is smaller. The estimate includes history messages and extracted values before filtering. If a result would cross the limit, Intruder stops the run and keeps the earlier rows. Saved files have a separate import check using the same ceiling. These estimates cannot guarantee total JVM memory usage, especially with several windows or large responses in flight.

**Pool limits.** Intruder runs that select the same pool share its concurrency limit and minimum spacing between attempts. Incremental delays grow across the pool. Intruder uses the fixed minimum for pools configured with random variations. When automatic throttling matches a final response status, active Intruder runs in the pool pause for review. Requests already in flight can finish. Each paused run needs a manual resume.

**Saved results.** The summary for a reopened file covers the rows in that file. Axiom reads both earlier file versions and leaves missing measurements blank. The new format preserves header time and protocol. Older Axiom builds cannot open it.

## Decoder and Comparer

**Decoder** keeps successive transformations visible. Check the input and output at each stage, especially when switching between text and bytes. Encoding a value changes its representation and leaves the underlying information recoverable.

**Comparer** keeps a list of inputs. Select one on each side. Word comparison makes text changes easier to read. Byte comparison also shows changes in whitespace or encoding. The colour key distinguishes modified, removed and added content. A changing timestamp can account for a difference even when the page looks the same.

## Logger and Extensions

Use **Logger** to check which tool produced a recorded exchange. Clear its own filters before comparing it with Proxy history. A record from another tool need not have passed through Proxy.

**Extensions > Installed** lists registered JARs. Check paths, reload settings and errors if a contribution is missing. Extensions and scripts run with the user's permissions. Thread and queue limits help keep the desktop responsive. They provide no isolation from the user's data. See [Security and trust](security.md) before loading code.

## Settings by task

| Where | What belongs here |
|---|---|
| Tools | Proxy, Intruder, Repeater, Comparer, Browser and Scanner preferences. The Scanner page holds the passive profile and statistics. |
| Project | Scope, tasks, automatic backup and logging. Under Logging, check Project file contents for the response body limit. |
| Sessions | Session rules, cookies and macros. Review this configuration if an outgoing request differs from the draft. Session actions can send traffic. |
| Network | Connections, DNS, TLS and HTTP. Timeouts, platform authentication and routing can change how a recorded request behaves. |
| User interface | Side panel, message editor, hotkeys, display and appearance |
| Suite | Performance, temporary files, startup and shutdown preferences. The source build disables automatic updates. The manual check opens a releases page. |
| Extensions | Core extension settings. Installed JARs have a separate management tab. |

Some tools live in context menus. Find references, comments or scripts shows information from recorded content. Comparing site maps uses saved or observed data. Content discovery and actions that run a session macro can generate new traffic. Check the action and scope before proceeding. These tools have a different lifecycle from the passive audit.

## Everyday controls

The gear opens shared settings. Check interface scale and theme there if the editor is hard to read. **Dracula Nocturne** is an available theme. A highlighted destination tab can indicate new work even when the current tab keeps focus. Selecting the destination clears the attention cue. It is unrelated to issue severity.
