---
layout: default
title: "Review and reports"
description: "Attach exchanges and screenshots, organise observations and check what leaves the project."
nav_order: 7
---

# Review and reports

You can save useful evidence without declaring an issue. For example, if a response contains an unfamiliar identifier, bookmark the exchange and write down what you still need to establish. That keeps it out of the severity totals while you work.

{% include diagram.html id="review" alt="The workspace saves notes and attachments in the full project. A separate finding can enter report selection." caption="A private review and a report have different audiences. Creating a finding leaves the source record in place." %}

## Record the right passage

1. Open the request or response. Select the passage in **Raw** if it appears more than once. Stay within the header section or the body for a primary highlight.
2. Right-click **Record an issue**. Choose **Bookmark exchange** for a private record, **Create a new issue** for a manual finding, or **Add to existing issue** for another piece of evidence. The Proxy history and Target menus can also attach whole exchanges.
3. In the attachment picker, check the host and path as well as the title. Two issues can have the same title. Enter a description that will still make sense later, such as “Response after changing the display language”.
4. Open **Project > Review workspace**. Select the row and open **Notes and evidence > Evidence**. Inspect **Original exchange** and the additional item separately.

A highlight is a pointer. Attaching a selection keeps the full underlying exchange, including nearby cookies and other data. If the dialog says **Whole exchange**, the editor could not map a selection reliably. Cancel and reselect in Raw when exact coordinates matter.

## Organise the work

Search matches titles, hosts, paths, comments, tags, notes and attachment descriptions. It skips message bodies and image content. **Review queue**, **Bookmarks** and **With attachments** narrow the list. Queue membership is independent of the issue's triage state.

Double-click a record to edit notes, tags and flags. **Evidence** lets you view, describe or remove an attachment and add a PNG. **Activity** shows recent workspace changes. Choose **OK** to keep the edits. If another change made the dialog stale, reopen the record before editing again.

| Per review | Limit |
|---|---|
| Notes and tags | 32,768 and 1,024 characters respectively |
| Attachment description | 2,048 characters |
| Single exchange or PNG | 8 MiB total for that item |
| PNG dimensions | Up to 12 million pixels |
| Attachments | Up to 100 items and 32 MiB combined |
| Activity | Most recent 100 entries |

An activity list is a working history. It has no tamper protection. Keep original evidence separately when you need a formal record.

## Decide what a result means

- **Open** means a decision is pending.
- **Confirmed** means a reviewer accepts the finding.
- **False positive** records a rejected observation.
- **Suppressed** sets a record aside without calling it incorrect.

Right-click the issue and open **Triage**. In the workspace, **Create finding** opens a separate manual finding from a lead or inventory record. It carries the exchange, usable selection and private review material forward. Give the finding its own title, impact, severity and confidence. Confirm it separately when appropriate. Marking a lead confirmed alone does not change its kind.

## When the highlight is missing

Passive evidence uses a section and a byte interval. The start is included and the end is excluded. The interval `[5, 11)` covers six bytes. For a body match the offsets start at the body. A decoded response can have different coordinates from the compressed bytes on the wire.

The issue retains up to **64 KiB per body** from the passive snapshot. A later match may still be available through the same version of the history entry. Look for **Inspect originating exchange**. A changed, deleted or cropped source can leave a location without a usable highlight. Searching for the first similar word can point at the wrong occurrence.

## Share a report

Right-click the selected issues and choose **Report selected issue** or **Report selected issues**. Pick HTML for reading or XML for structured data. Select the detail sections, then choose the request and response settings independently.

| Message setting | What can leave the project |
|---|---|
| None | No message bytes for that side. Other selected issue fields remain. |
| Evidence location only | The section and coordinates when available. This is the default. |
| Raw extract around evidence | Raw bytes around a retained range on that side. If the range is missing, stale or cropped away, the extract is omitted. Surrounding bytes may be sensitive. |
| Full raw message | The stored message, subject to any export limit. The stored copy may already be shorter than the original. |

The wizard starts with confirmed findings. Check the issue types, category boxes and selected count. Open findings, leads, inventory, hygiene and dismissed issues have separate controls. Standalone exchange bookmarks stay out even if you select Inventory.

HTML and XML use the same byte window. Limits apply before escaping or Base64 encoding. If a limit cuts through the selected range, HTML leaves the clipped text unmarked.

**Preview evidence** shows the title, redacted path, location, selected detail and raw byte counts one issue at a time. Check the start offset for each side. An omitted extract is labelled. It does not show raw extracts or every field in the finished report. Review titles, paths, free text and the exported file itself. Base64 is reversible. The wizard excludes private workspace notes, tags and attachments. A full project contains them.

For sharing a project file, check [what Save copy retains](projects.md).
