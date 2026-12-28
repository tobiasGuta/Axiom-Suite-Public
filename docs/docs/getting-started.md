---
layout: default
title: "Getting started"
description: "Open a project, check the listener and follow one exchange through the desktop."
nav_order: 2
---

# Getting started

Start with a saved project if you have one. You can learn the review workflow without sending any traffic. For a first build, see [Install and troubleshoot](install.md).

## Read the handbook offline

Open the **Handbook** tab beside **Extensions** or choose **Help > Axiom Suite documentation**.
Select a chapter on the left. Press **Ctrl+F** (**Cmd+F** on macOS) to find text in the current chapter.
Press **Enter** for the next match or **Shift+Enter** for the previous one.
Switch tools and return to the tab to pick up where you left off.

Axiom reads the handbook from the application, even with listeners off.
In the built-in browser, choose **Open the handbook** on the
start page or visit `http://axiom/docs/` through the Axiom proxy. Both
versions include the diagrams. External project links still need network access.

If the start page shows an older design after rebuilding, save your project,
restart Axiom Suite and refresh `http://axiom/`. The running proxy serves the
page from the JAR it loaded at startup.

## Open a saved project

1. Run `./run.sh --inert` to suppress automatic listener startup. Choose **Project > Import project file**.
2. Choose **Open data only** to inspect a temporary copy. Choose **Trust and open** only when you trust the file and want its settings, tasks and tool state. Opening a project replaces the current workspace, so save anything you need first.
3. Find an exchange under **Proxy > HTTP history** or **Logger**. Select a row to see its request and response. Start in **Pretty** for readability and check **Raw** for the stored message.
4. In the editor, select a short passage. Right-click and choose **Record an issue > Bookmark exchange**. Give it a name you will recognise tomorrow. Open **Project > Review workspace** and choose **Bookmarks** to find it again.

A temporary session needs a saved copy if you want to keep your edits. Check the [save options](projects.md) before closing the window.

## Check a live capture

Use a dedicated browser profile and an application you have permission to test. Keep unrelated accounts and personal browsing out of that profile.

1. Start the desktop with `./run.sh`. Check **Proxy > Proxy settings** for the actual listener address and status. A fresh configuration uses `127.0.0.1:8080`. Consent and a successful bind are separate steps.
2. Configure the test client to use that listener. For HTTPS, [check the certificate in the test profile](security.md). If a page appears to hang, look in **Proxy > Intercept** for a request waiting for a decision.
3. Set the project scope in **Target**. If an empty scope should stop the audit, turn on **Only analyze defined Target Scope** under **Settings > Tools > Scanner > Native passive** before collecting traffic.
4. Open a page in the test application. Find its method, host, path and response status in **HTTP history**. Clear the search and check history filters if it is missing. Check the logging banner too. A display filter can hide a stored request, while disabled logging can leave nothing to display.
5. Open **Dashboard** and select the live audit. Check **Summary**, then **Issues**. Look at **Inventory** separately. The live crawl and live audit have independent capture switches.

## Read the result

Suppose a page loads, the audit finishes, the severity counters all say zero and **Inventory** shows six items. That is consistent. The six rows are observations you can inspect. Their count stays separate from issues that need review. If both lists are empty, [check audit coverage](passive-rules.md#when-the-list-is-empty) before drawing a conclusion.

When you finish a session, restore the browser's proxy settings. Remove any temporary trust you added when it is no longer needed.
