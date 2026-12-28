---
layout: default
title: "Security and trust"
description: "What startup, project trust, certificate storage and extension loading control."
nav_order: 10
---

# Security and trust

Use a dedicated test profile and only collect traffic you have permission to review. Scope rules help organise work. They cannot grant permission or guarantee that unrelated data was never captured.

## Four different switches

| Control | What it changes |
|---|---|
| Listener status | Whether Proxy accepts connections on that address |
| Intercept | Whether Proxy holds matching messages for a decision |
| Logging and history filters | Whether entries are recorded and which recorded rows are visible |
| Live audit | Whether new eligible entries enter passive review |

`./run.sh --inert` suppresses listener startup. It does not disable every network-capable feature, prevent an extension from running code or replace the project trust choice. Check the listener list before routing a client. A loopback listener can still be reached by other local processes.

## The local certificate

When Proxy handles HTTPS, the test client needs to recognise the certificate authority used for that session. With the test client already routed through Proxy, the local pages `http://axiom/cert/der` and `http://axiom/cert/pem` provide the public certificate. The `opensuite` hostname remains an alias. Check that you reached the local proxy and verify the certificate identity before trusting it. Limit trust to the test profile. Remove it when finished.

On systems with an available Secret Service backend the application can protect a persistent store at `~/.opensuite/ca/ca-v1.p12`. When custody is unavailable it can fall back to a session CA. An existing protected store can remain on disk even when the active certificate is temporary. Older installations also have a legacy migration path. Check the current status before assuming last session's certificate still applies.

Keep private keys and the keystore out of tickets, project exchanges and shared archives. A public certificate and a private signing key serve very different purposes.

## Project trust

Choose **Open data only** for unfamiliar projects. It opens a temporary copy and skips operational state. **Trust and open** can restore network settings and tasks. Review saved scope, task status and session settings before continuing. The project reader restricts classes and object sizes. Those checks cannot establish who created the project or whether its contents are appropriate to share.

## Extensions and scripts

An installed JAR runs inside the desktop JVM. Scripts can run with the permissions of the current user. Install only code you trust. Review automatic reload choices before opening sensitive data. Thread timeouts and queue bounds manage responsiveness. They are not a permission boundary.

## Sharing diagnostics

Prefer a small synthetic example. Review screenshots, logs, file paths, headers, query strings, cookies, notes and raw message options. The evidence preview covers a subset of the report. A project copy can retain more than a report. See [project files](projects.md) for the exact differences.

Report a suspected defect privately with the build revision, OS, JDK, affected component and a sanitised reproduction. The repository's [security policy](../../SECURITY.md) covers the reporting process.
