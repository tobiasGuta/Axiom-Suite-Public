---
layout: default
title: "Where Axiom Suite comes from"
nav_title: Project origins
nav_order: 17
description: "The original Open Suite project, what changed in Axiom Suite and where to find source and credits."
---

# Where Axiom Suite comes from

[Open Suite](https://github.com/open-web-security/open-suite) gave this project
its starting point. Its maintainers and contributors built the desktop,
intercepting proxy, message editors and many of the tools you use here.

I started changing Open Suite for my own testing sessions. I wanted to see
what a passive check had actually matched, keep observations out of the
issue count and decide for myself what belonged in a report.

That work became Axiom Suite. I maintain this version independently as
[@tobiasGuta](https://github.com/tobiasGuta). The Open Suite team has no
responsibility for these changes.

## What changed in V1

The desktop runs the [passive checks](passive-rules.md)
locally. It no longer uses ZAP. A highlighted match shows where the observation
came from. The [review workspace](review.md) keeps notes
and attachments separate from the findings you select for a report.

The Java package names, some filenames and the local data directory still
use `opensuite`. Back up existing projects before trying a different build.
See [updating and uninstalling](update-uninstall.md).

## Source and credit

Axiom Suite is distributed under the [GNU AGPL v3.0](../../LICENSE)
without warranty. For a released build, use the source for that release.
The default branch may have moved on.

- [Axiom Suite source](https://github.com/tobiasGuta/Axiom-Suite-Public) and [dated changes](../../CHANGES.md)
- [Open Suite contributors](../../CONTRIBUTORS.md)
- [Library notices](../../THIRD-PARTY-NOTICES.md)
- [Report an Axiom Suite issue](https://github.com/tobiasGuta/Axiom-Suite-Public/issues) or [read the security policy](../../SECURITY.md)
