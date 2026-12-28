---
layout: default
title: "How the passive audit works"
description: "What enters the audit, how the engine handles scope and limits, and how to read the Dashboard counters."
nav_title: How the audit works
nav_order: 4
---

# How the passive audit works

The native audit reads exchanges that the workbench has already recorded. It makes no follow-up requests. Its output describes the traffic it saw. A page the client never visited may be absent, and a single observation rarely tells you how a server would behave in another situation.

On **Dashboard**, the live audit card controls analysis. **Live passive crawl** updates the site map from observed links. You can pause them independently. A route on the map may have no response at all.

{% include diagram.html id="passive-audit" alt="Eligible HTTP entries go through the queue, worker and rules. The engine groups matching results before updating coverage." caption="Follow one new exchange. A single exchange can produce several results, including a mixture of new and repeated observations." %}

## What enters the queue

The engine listens for new HTTP log entries tagged `proxy`, `repeater` or `discovery`. Both request and response must be present. It ignores status 101 upgrades, WebSocket frames and other tool tags. The live task's name alone does not describe every input. Restoring a history or changing a rule does not schedule a retrospective scan.

The engine checks scope before reading bodies. An empty scope means **no enabled include rules**, even if you have exclusions.

| Target Scope | Only analyze defined Target Scope | Eligible traffic |
|---|---|---|
| Empty | Off, the default | All otherwise eligible traffic except exclusions |
| Empty | On | None |
| Enabled includes | Either | Matching traffic after exclusions |
| Invalid rules | Either | Passive collection is refused |

This setting controls passive review. Logging, display filters and permission to send a request are separate decisions.

## What the worker reads

1. The logging thread checks metadata and queues a reference. The default queue holds up to **512** entries with a **32 MiB** estimated byte budget. A full queue drops new work. The engine logs warnings at intervals. There is no automatic retry.
2. One worker verifies the project, exchange version, service, path and scope. It reads the current request and prefers the server's original response when Proxy retained one before editing. That explains why a highlight can differ from the response delivered to the browser.
3. The worker prepares up to **4 MiB per body**. It tries to decode content-encoded responses. If decoding fails, it falls back to bounded stored bytes. An unreadable body may therefore yield no text matches. Response types classified as binary keep their headers. Rules that need a body are omitted.
4. The enabled rules run under a shared **1.5 second** budget that starts when work begins, after queuing. It covers preparation, checks and publication. The deadline is cooperative. A slow call can overrun it, but late results are discarded. Earlier published observations can remain.
5. Before publishing, the worker checks eligibility again. Editing an exchange, changing scope, switching projects or pausing the audit can stop remaining work. A result with the wrong exchange ID is discarded. An unusable range is left unmarked.

An individual rule can read less than the prepared snapshot. For example, a JSON response-body rule reads up to **256 KiB**. Its regex budget is up to **50 ms** and **2 million character reads**, bounded by the time left. See [limits by stage](limits.md).

## Why counts differ

The audit counts work on exchanges. The Issues table counts grouped records. A single exchange might produce three observations, while ten exchanges might update the same row.

| Counter | How to read it |
|---|---|
| Accepted | Work admitted to the queue. Entries rejected before admission never reach this count. |
| All rules ran | At least one rule ran and the pass finished within its limits without a recorded omission or failure. Individual rules can still use shorter windows. |
| Partial | At least one rule started and the pass was incomplete. Examples include an omitted body check on a binary response and a rule reaching its own time or character-read limit. |
| Skipped | Work reached the worker but no rule started. An edit before preparation can cause this. |
| Dropped | The queue refused the entry. It was never accepted. |
| Timed out | An incomplete pass exceeded the exchange deadline. A rule can reach its own limit earlier and appear under **Limited** in rule statistics. This can overlap partial or skipped work. |

Pending work and cancellation can also affect totals. Avoid adding every counter together. **All rules ran** cannot establish that every byte or every page was examined.

The dashboard shows extra rows when content coverage differs from execution. **Limited / omitted / undecoded** counts exchanges where a snapshot or text window was shortened, a binary response body was left out, or an encoded response could not be decoded. These counts can overlap. **Changed since review** counts edits noticed on recently admitted records. Axiom does not automatically review a newer version of the same record. **No rules enabled** counts exchanges processed with an empty rule selection.

## How observations become issues

**Findings** carry concrete evidence for review. **Leads** record a possibility. **Inventory** holds context such as field names or client identifiers. **Hygiene** holds optional configuration observations. **Review** groups findings, leads and hygiene. Inventory has its own filter and count. A rule marked **Mixed** can produce different kinds in the same response.

The grouping key starts with the rule ID, scheme, host, port and title. **Origin** groups across a site. **Path** adds the path. **Parameter** also adds the field name, matched without regard to case. Some rules add a discriminator such as a message section. Repeats fold into one row with up to **100** stored locations. **100+** means the list was capped. A more severe observation can replace the primary evidence. At equal severity and confidence, a repeat can supply an exact highlight if its bytes fit in the saved copy and the previous range did not. Axiom keeps the triage decision and updates the message and coordinates together.

An example is a field called `url` in a timing report. The highlight tells you which field the rule read. It says nothing about whether the server fetches the URL. The field belongs in Inventory. If the same report arrives repeatedly, a duplicate count may rise while the table stays the same size.

## When the list is empty

1. Confirm there is a recorded request **and** a response, and that the live audit was capturing when the entry arrived.
2. Check the source, response status, Target Scope and exclusions. Clear the Issues search and filters. Look in **Inventory**.
3. Check the profile and enabled rule count. Review **Summary** and the event log for partial work, drops and timeouts.
4. Open **Settings > Tools > Scanner > Native passive > Rule statistics**. Compare calls, omissions, errors and late calls. A rule with calls and no new rows may simply have seen repeats.

For interpreting percentages and changing profiles, see the [rule catalogue](rule-catalogue.md). For missing highlights, see [review and reports](review.md).
