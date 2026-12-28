---
layout: default
title: "Frequently asked questions"
description: "Short answers about missing rows, old projects, local tools and sensitive data."
nav_title: FAQ
nav_order: 16
---

# Frequently asked questions

## The audit finished. Why are all severity counters zero?

Open **Issues > Inventory**. Inventory has a separate count. If it is empty too, check **Accepted exchanges**, **All rules ran**, partial work and drops. [Follow the audit checks](passive-rules.md#when-the-list-is-empty).

## Why is a route on Target missing from history?

The passive crawl can read a reference from a page or script without visiting it. A history entry requires a recorded exchange. Check filters in both views. [How Target works](tools.md#target).

## Why do I see a key but no high-severity issue?

A browser-facing identifier may be expected in a public response. Its presence cannot establish permissions or misuse. The [classification table](rule-catalogue.md#why-some-keys-appear-in-inventory) explains where different observations go.

## What does the coloured highlight prove?

It marks the saved evidence location. A match in the name of a JSON field says only that the field was present. It does not establish what the application did with it. [How to check the original](review.md#when-the-highlight-is-missing).

## Why did I get one row after seeing the same thing on several pages?

Some checks group results across an origin. Others group by path or field. Check the stored locations and the duplicate count. [Grouping rules](passive-rules.md#how-observations-become-issues).

## I saved my work. Why are my tabs missing?

A data-only open skips tool state. A filtered copy drops Repeater state. A response limit can remove notes and snapshots even if the draft is present. Check the original project and [save options](projects.md#saving-a-copy).

## Can I share the project instead of a report?

Only with someone who should receive the recording. A project can include credentials and private evidence. For a summary, start with [the report wizard](review.md#share-a-report). Review the generated document before sharing it.

## Do I need ZAP or a bundled browser?

No. The native audit runs in the desktop. The old ZAP integration, external audit jobs and add-on marketplace are gone. A browser or another client is useful for collecting live traffic. Existing recordings can be read without one.

## Where are extensions and custom rules configured?

Open **Settings > Tools > Scanner > Native passive > ACheck** for a single `.acheck` file. Choose **Import**, test both cases and review the changes before installing. The [ACheck guide](acheck.md) includes complete examples.

JARs belong under **Extensions > Installed**. A local passive rule is a JSON file under `~/.opensuite/rules/`. Use **Reload rules** in Scanner settings for JSON. See [custom rules](custom-rules.md) and [extension trust](security.md#extensions-and-scripts).

## Which documentation matches my installation?

This handbook describes the current development checkout. An older build may have different rule IDs, totals and menus. Compare your source revision, local changes and build date before treating a difference as a defect. See [Verification](verify.md).
