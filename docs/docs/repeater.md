---
layout: default
title: "Repeater"
description: "Find tabs, save a draft without losing earlier work, compare responses and recover a closed tab."
nav_order: 8
---

# Repeater

Think of the open editor as a draft. The response beside it may belong to an earlier version of the request. Changing a header, a body or the destination does not produce another response.

{% include diagram.html id="repeater" alt="A draft can be saved with a matching response or as a request alone. Saved entries can open in a new tab or supply responses for a local comparison." caption="Use a copy when you want to preserve what is currently in the editor." %}

## Find the right tab

Open **Repeater > Find tab**. Search by title, group, host or note text. The list includes collapsed groups. Favorites sort first and **Favorites only** narrows the results. Select an entry to bring it into view.

The **edited since send** label compares the current request and destination with the latest retained send. It can appear when you navigate to an older entry. It says nothing about whether the project has been saved. Use meaningful tab names and groups when several requests share a host.

## Keep a point in time

1. In an HTTP tab, open **Notes and snapshots** from the Repeater menu or tab context menu.
2. Write a note about the version you want to keep. Mark the **tab** as a favorite if you expect to return to it.
3. Choose **Save snapshot**. The draft needs a target and a name of up to 120 characters.
4. When the displayed response matches the retained request, destination and response, the snapshot can include both sides. With no response, it keeps the request. If the two sides cannot be paired, the dialog asks before saving just the request.
5. Choose **OK** to save notes, favorites and snapshot changes. Choose **Open in new tab** on an entry to inspect a copy without replacing your draft. A copy you have already opened stays open if you cancel the dialog.

## Compare two responses

Select two entries with responses in **Notes and snapshots**, then choose **Compare responses**. The same list contains named snapshots and retained history. The numbers in the comparison refer to those list positions. Comparison is local. It uses a word diff and accepts **2 MiB combined**. For a byte comparison, use the main Comparer tab.

If the button stays disabled, check that you selected exactly two entries and that each has a response. A request-only draft cannot supply a response.

## Recovery and limits

| Feature | What survives |
|---|---|
| Previous and next | Up to 12 history entries per HTTP tab by default. A new send from an older point can replace forward history. |
| Full project | Current drafts, notes, favorites, named snapshots, group state and recent history. The history saved across tabs shares a 16 MiB budget. |
| Named snapshots | Up to 50 per HTTP tab within a separate 16 MiB budget per tab. |
| Reopen closed tab | Up to 20 recent entries during this session. Closed HTTP data shares 16 MiB. Older entries, or a single oversized tab, can fall out. The list clears on project changes. |

Use **Trust and open** for a trusted project when you need saved tool state. A data-only import omits tool state. [Filtered copies and response body limits](projects.md) also change recovery. WebSocket tabs have separate frame handling. The HTTP notes, named snapshots and response comparison described here apply to HTTP tabs.
