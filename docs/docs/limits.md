---
layout: default
title: "Limits and open work"
description: "Where the desktop loses context, why the counters differ and which improvements remain proposals."
nav_order: 11
---

# Limits and open work

Use this page when a result looks incomplete. The limits apply at different points. A larger project file does not make an individual rule read more of a response.

## What can be missed today

| Stage | Current behaviour | Consequence |
|---|---|---|
| Capture | Only recorded traffic reaches the store. A display filter hides rows without deleting them. | History, Logger and Dashboard can disagree. |
| Audit input | Eligible new HTTP exchanges from three source tags. Both sides are required. Upgrade responses and frames are excluded. | An imported file, a WebSocket conversation or an unvisited route may never enter the audit. |
| Queue | Default 512 waiting items and a 32 MiB estimate. Recent exchange IDs are tracked up to 10,000. | Under load, the engine can drop work. The byte estimate is not a heap limit. |
| Worker | One worker. A cooperative 1.5 second budget per exchange. Binary responses omit body-dependent rules. | A partial exchange can still have valid earlier results. |
| Body preparation | Up to 4 MiB per body. Decoding can fail. | Late content may be missing or available only as encoded bytes. |
| Script processing | The JavaScript rule uses up to 2 MiB of script or 256 KiB of HTML for inline scripts. The site map uses a separate extraction path. | A route can appear on the map without an Inventory row. Dynamic paths may be absent from both. |
| JSON rules | 256 KiB body window. A parameter rule can emit five matches. JSON indexing keeps up to 64 scalar members. | A later field may be absent. Repeated context filtering can also hide legitimate business fields. |
| Grouping | Up to 100 exact locations per issue. A higher severity can change the representative exchange. | A row count is neither an occurrence count nor a complete history. |
| Passive evidence | Each attached primary body is capped at 64 KiB. Live lookup requires the original version. | Coordinates can outlive the bytes they point to. |
| Review and recovery | Private attachments, drafts and history have separate storage rules. | A reduced copy or data-only open can lack material you saw in the original session. |

The [audit guide](passive-rules.md) explains what the counters measure. [Review and reports](review.md) and [Repeater](repeater.md) list their own size and retention limits.

## What a match means

An exact highlight establishes where the input matched. It cannot tell you whether the application trusted it. A public identifier can be intentional, an embedded token can belong to page instrumentation, and a cached response can contain identical public data for everyone. Keep observations separate from conclusions in your notes.

A missing match is also ambiguous. The value may be absent, beyond a size limit, encoded, skipped by a rule or already grouped into another record. Check the original exchange and session counters before marking something as missed.

## Improvements worth making next

These are proposals. They are not available controls.

| Priority | Gap | A useful acceptance check |
|---|---|---|
| 1 | Session totals cannot explain exactly why a particular row was skipped. | A local entry shows whether it was excluded, dropped, truncated or completed, without copying the body into a log. |
| 2 | A project can outlive the local rules that classified its traffic. | A saved analysis summary can identify the profile, rule versions and limits used at the time. |
| 3 | Review percentages can be misleading with very few decisions. | Each percentage displays its sample size and separates saved decisions from the current session. |
| 4 | Preview omits some fields that can appear in an exported file. | A final summary lists included sections and warns about raw material for each output format. |
| 5 | Copy settings can remove private work that matters for handover. | Before writing, show counts of omitted notes, attachments and drafts, with an option to go back. |

A useful regression set includes a small plain response, a compressed one, a repeated string, a filtered project copy and a changed exchange. Use synthetic data so that reviewers can share failures safely.
