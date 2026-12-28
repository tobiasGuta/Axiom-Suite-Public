---
layout: default
title: "Project files"
description: "What a full project, filtered copy, response cap, backup and data-only open actually retain."
nav_order: 9
---

# Project files

A `.osuite` file is a working copy of a session. It can hold original traffic, cookies, issue evidence, screenshots, drafts and settings. Treat it as sensitive even when every issue on the Dashboard is marked informational.

## Opening a file

Use **Project > Import project file**. Save the current session first. An import replaces the active workspace.

| Choice | What happens |
|---|---|
| Open data only | Uses a temporary copy. Restores traffic, issues and passive observations. It skips the file's operational settings, saved scope, session configuration, tasks and tool state. |
| Trust and open | Can apply validated project settings, session state and scope, restore saved tool state and bring back tasks. Check task pause settings and listener status. |
| Cancel | Leaves the current workspace alone. |

Data-only mode limits what gets applied. The messages can still contain sensitive content. It also explains why a file can show issue evidence without bringing back Repeater tabs.

## Saving a copy

**Project > Save copy** writes a separate file. Choose a different destination from the active project. A second name that points to the same file is also refused. Review the scope checkbox, history tools and task choices. The project response body limit also applies. Selecting every history tool leaves the tool filter inactive.

**When you filter scope or history tools**, the copy leaves out the cookie jar, macros, session rules, saved scope, project settings, task cards, private reviews, bookmarks and all saved tool state. Scoped backups use the same policy. Recheck the scope when you open one of these files. Keep a separate full project for recovery.

{% include diagram.html id="project-storage" alt="Scope or tool filters keep eligible traffic and issues. A body limit keeps HTTP drafts but removes private review data." caption="A body limit alone preserves more state than a scope or history filter." %}

| Choice | Consequence |
|---|---|
| Full save, no body cap | Retains review notes, tags, activity, bookmarks, attachments and saved Repeater state within the tool limits. |
| Scope filter | Excludes out-of-scope history and issues. Filters stored locations and checks original pre-edit messages. |
| Tool filter | Restricts HTTP history by tool tag. It does not restrict every issue or WebSocket frame by tool. |
| Maximum response body size above zero | Shortens oversized response bodies in copies, including stored originals. Omits private review data and standalone bookmarks. Without a scope or tool filter, keeps current HTTP drafts but omits tab notes, history, snapshots and oversized Repeater responses. |
| Exclude task cards | Leaves saved task cards out. This alone does not filter messages or private reviews. |

**A body limit affects ordinary project saves too.** Under **Settings > Project > Logging > Project file contents**, `0` means no response body cap. If you need the notes and screenshots, keep an uncapped full project and reopen a copy to check it before retiring the original. A body limit cannot recover bytes that were already discarded.

A filtered project can still contain request bodies, headers, in-scope credentials, WebSocket frames and details entered by hand. A limit on response size cannot scrub those fields. For a document you plan to circulate, [review the report options](review.md#share-a-report).

## Autosave and recovery

A file-backed project can append traffic as it arrives and save changes to the rest of the session in snapshots. A temporary session has no bound project file. Check **Project > Project size** if the file grows unexpectedly. A new snapshot can leave older data in the same file until compaction. Deleting a row is not a secure erase.

**Settings > Project > Automatic backup** controls periodic copies beside a saved project, with `.bak` appended. A scoped backup inherits the scope restrictions above. Depending on your settings, a clean exit can remove the backup. For long-term retention, keep a separate verified copy. If recovery is necessary, duplicate the backup before opening it and check the event log for skipped records.

## What lives outside the file

| Location | Contents |
|---|---|
| `~/.opensuite/ca/` | Local certificate material when persistent custody is available |
| `~/.opensuite/rules/` | Local JSON rules and signature overrides |
| `~/.opensuite/traffic/` and `ws-traffic/` | Disk-backed HTTP and WebSocket storage |
| `~/.opensuite/extensions.tsv` | Installed extension paths and reload preferences |
| `~/.opensuite/logs/` | Error and debug logs |
| `~/.opensuite/memory-mb` and `recent-projects.tsv` | Optional heap setting and recent file list |
| Java user preferences, `opensuite.v1` | User settings including interface preferences |

Moving a project to another machine does not move the local CA, installed code or rule files. Record your build revision and local rule settings separately when reproducibility matters.
