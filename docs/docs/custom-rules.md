---
layout: default
title: "Custom rule files"
description: "Write and test AChecks, manage installed rules, and review JSON overrides and evidence."
nav_order: 6
---

# Custom rule files

A project can carry saved results from another machine without carrying the files that produced them. Local JSON lives in `~/.opensuite/rules/`. Use **Settings > Tools > Scanner > Native passive > Reload rules** after a change. Check warnings and the Source column. Reload affects future exchanges. It leaves saved evidence and triage alone.

## Write an ACheck

For a definition you can edit and test inside Axiom, start with the [ACheck guide and examples](acheck.md). An ACheck file wraps one rule with a schema version and a revision. Use **Import** in the editor to open it. The examples and default values below are for ordinary JSON rule files.

## File types and precedence

| File | Wrapper | Replacement key |
|---|---|---|
| `secrets.json` | `{"secrets": [...]}` | `kind` identifies the signature. Include `credentialType` when replacing it to retain its [classification](rule-catalogue.md#why-some-keys-appear-in-inventory). |
| `stack-traces.json` | `{"signatures": [...]}` | `family` identifies the diagnostic signature. |
| Other `.json` files | One object or `{"rules": [...]}` | `id` can replace a bundled JSON rule. Java rule IDs are reserved. |

The loader starts from bundled defaults. It considers ordinary rule files in filename order, up to 64 files, 512 KiB per file, 2 MiB combined and 200 user rules. Signature files have separate limits of 200 user entries per pack and 512 KiB per file. Installed AChecks count towards the ordinary limits. ACheck IDs cannot replace bundled IDs. Unknown rule fields, duplicate user IDs and malformed JSON block a reload. Correct the files and review the changes again.

On first use, Axiom reads existing JSON files and keeps a valid set in `~/.opensuite/rules/.approved-rules`. This local file stores the current and previous definitions. Use **Reload rules** after editing a JSON file. Restarting uses the approved copy. Copying a loose `.acheck` file into the directory does not install it. Use **Import** in the editor.

## Example for a local fixture

This example records a harmless build marker in a test response. The Inventory row means only that the marker appeared. It uses a separate ID so it leaves bundled rules alone.

```json
{
  "id": "LOCAL-BUILD-HEADER",
  "name": "Build label present",
  "kind": "INVENTORY",
  "target": "RESPONSE_HEADER",
  "regex": "(?im)^X-Build-Label: +sample$",
  "dedupeScope": "ORIGIN",
  "redact": true
}
```

## Field reference

| Field | Required | Allowed values / notes |
|---|---|---|
| `id` | Yes | Unique rule ID matching `^[A-Za-z0-9._-]{1,128}$`, for example `CUSTOM-DEBUG-001`. |
| `name` | Yes | Display name shown in the rule table and issue list. |
| `kind` | No | `FINDING` (default), `LEAD`, `INVENTORY`, or `HYGIENE`. Inventory is informational and confidence is capped at Firm. |
| `category` | No | Free-text group label, defaults to `General`. |
| `severity` | No | `HIGH`, `MEDIUM`, `LOW` (default), or `INFO` (`INFORMATION` also accepted). |
| `confidence` | No | `CERTAIN`, `FIRM` (default), or `TENTATIVE`. |
| `dedupeScope` | No | `ORIGIN`, `PATH` (default), or `PARAMETER`. |
| `matchType` | No | `REGEX` (default) or `PARAM_NAME`. |
| `target` | No | `RESPONSE_BODY` (default), `RESPONSE_HEADER`, `REQUEST_HEADER`, `REQUEST_PATH`, or `REQUEST_URL`. |
| `regex` | For `REGEX` | Java regular expression. Use `(?im)` when matching individual header lines. |
| `excludeRegex` | No | Skip the match if this regex also matches the inspected text. |
| `paramNames` | For `PARAM_NAME` | Array of parameter names (matched case-insensitively). Required unless `paramValueRegex` is set. |
| `paramValueRegex` | No | Optional regex tested against parameter values. |
| `skipRepeatedContext` | No | Suppress repeated contextual labels for JSON name-only rules. Defaults to false. The five bundled name-only parameter rules enable it. |
| `parameterMode` | No | [Name and value combinations](acheck.md#parameter-modes). Leave out `requireValueMatch` when using this option. |
| `requireValueMatch` | No | When true, the value regex must match. By default either the name or the value can match. |
| `validator` | No | Optional additional document check after a regex hit. Supported values are `schema`, `specification`, `gitHead`, `assignment`, `links` and `directory`. |
| `statusCodes` | No | Array of HTTP status codes to inspect, for example `[200, 201]`. |
| `contentTypes` | No | Array of lowercase `Content-Type` substrings to allow. |
| `redact` | No | Boolean (`false` by default). Masks matched text as `[REDACTED]` in snippets. |
| `fixedPrefix` | No | Optional literal prefix kept visible when redacting or pre-filtering. |
| `skipStatic` | No | Boolean (`false` by default). Ignores image, font, style, media, PDF, and zip paths. |
| `evidenceLabel` | No | Optional short structural label stored as evidence instead of raw matched response-body text (applies to both `redact: false` and `redact: true`). |
| `detail` | No | Issue detail text. |
| `remediation` | No | Remediation text shown in the advisory view. |
| `testHint` | No | Manual check guidance shown in the advisory view. |


## Matching and evidence

A response-body regex sees up to 256 KiB of non-binary text. **evidenceLabel** takes precedence over the response-body snippet for either value of **redact**. With redaction enabled, the normal fallback is a replacement token. A single-line environment assignment may keep the key if only the value matched. Multi-line matches use the replacement. The location still describes the original match. This treatment applies to derived evidence. The captured message can still contain the value.

Parameter rules keep at most five matches per rule per exchange. Query fields and JSON fields are evaluated separately. The JSON index holds up to 64 scalar members. Duplicate keys, malformed documents, excessive nesting or bodies over 256 KiB can leave the index empty. A name-only lead or inventory match is **Information / Tentative**.

With `skipRepeatedContext`, sibling objects can share a string label but have different measurements. A name-only rule can skip that repeated label. Repeated business data can have the same shape. Value-based rules and separate array items are handled independently.

If a rule appears to be missing, check its ID, the file size, the load warnings and the active profile. Then check [which exchanges were eligible](passive-rules.md).
