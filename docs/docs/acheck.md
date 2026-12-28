---
layout: default
title: "Writing and testing AChecks"
description: "Create a passive check in Axiom Suite. Try complete .acheck definitions with sample messages, learn the JSON fields and fix unexpected matches."
nav_title: ACheck guide
nav_order: 5.5
---

# Writing and testing AChecks

An ACheck is a saved question about one HTTP exchange. For example, “Did this response include a build label?” Axiom evaluates a local copy of the request and response. Running a test sends no traffic and adds nothing to the project’s Issues list.

Open **Settings > Tools > Scanner > Native passive**. Click **ACheck** at the bottom right, beside **Roll back**. In the editor, **Format** opens a short reference and **Guide** opens this chapter in a separate Axiom window. Close the guide to return to your draft.

[First check](acheck.md#your-first-check) · [Worked examples](acheck.md#worked-examples) · [Parameter modes](acheck.md#parameter-modes) · [Field reference](acheck.md#field-reference) · [Install and share](acheck.md#install-and-share) · [Troubleshooting](acheck.md#troubleshooting)

## Your first check

The editor opens with two examples and a definition. Leave the definition alone for the first run.

1. Click **Run tests** or press **Ctrl+Enter**. You should see **2 of 2 tests passed**.
2. In **Should match**, select **Response**. The body contains `Build label: sample`. The highlight covers only `Build label`. The masked excerpt reads `[REDACTED]`.
3. Switch to **Should not match**. Its response says `Welcome`. Zero matches is a pass here.
4. Change `Welcome` to `Build label: draft` and run the tests again. The negative case now fails. **Install** stays disabled because the rule also matches the draft.
5. In the definition, change `"regex": "Build label"` to `"regex": "Build label: sample"`. Run the tests again. Both cases should pass, and the highlight should now include the value.

This last edit makes sense if you only care about one particular label. If every build label matters, keep the original expression and choose a negative example with no label. **New** resets the definition. Check the messages in both cases when you switch definitions.

Here is the starter file. You can paste a complete JSON block into **Definition** or save it as a UTF-8 file with the extension `.acheck` and click **Import**.

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-BUILD-LABEL",
    "name": "Build label",
    "kind": "INVENTORY",
    "target": "RESPONSE_BODY",
    "regex": "Build label",
    "redact": true
  }
}
```

### Reading the test result

**Should match** expects at least one match. **Should not match** expects zero. Both cases must finish. A time limit, a decoding failure or an incomplete text window can prevent a pass. Editing the definition, origin or either message clears both results.

The result shows the match count, elapsed time, message section, severity and confidence. The byte positions start at zero in the full message. The last number displayed is the last highlighted byte. **Next match** steps through multiple matching fields. A highlight shows which bytes matched. You still decide what the match means.

### Using a recorded exchange

Select the case you want to replace, click **Load exchange** and enter the exchange number from HTTP history. Axiom copies the origin, request and response into that case. Passive scope applies. When available, the copy uses the original server response before proxy edits. A dropped or truncated capture cannot be loaded.

The editor displays raw bytes as Latin-1. Each message must fit within 4 MiB and both boxes must contain text. The **Origin** field takes a scheme, host and optional port, such as `https://example.invalid:8443`. Put the path and query in the request line. Editing the Host header alone does not change the origin used to construct a URL.

**Keep real samples private.** A loaded message may contain cookies or personal data. Test cases stay in the editor and disappear when it closes. Export saves the definition, including literals you put in expressions, names and notes. Review the file before sharing it.

## Worked examples

Each block below is a complete file. Use **New** and paste the block into **Definition**. The following pair of messages is a starting point for either case. Keep the blank line between headers and body. Set both origins to `https://example.invalid`. Change the indicated part in each example and leave the rest the same.

**Request**

```http
GET /gallery?palette=blue HTTP/1.1
Host: example.invalid
X-View: compact

```

**Response**

```http
HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
X-Edition: 42

Build label: sample
```

### Response body with filters

Say a help page quotes the same label as a release page. This check ignores any inspected body containing `Example only`. It also requires a 200 response and a Content-Type containing `text/plain`.

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-RELEASE-NOTE",
    "name": "Build label in release notes",
    "kind": "INVENTORY",
    "category": "Release notes",
    "target": "RESPONSE_BODY",
    "regex": "(?m)^Build label: [a-z]+$",
    "excludeRegex": "Example only",
    "statusCodes": [200],
    "contentTypes": ["text/plain"],
    "skipStatic": true,
    "redact": true
  }
}
```

**Should match** uses the sample response. **Should not match** adds `Example only` on a new line beneath the label. The exclusion applies to the whole inspected section, even when the excluded words appear far from the match.

### Response header with a number

This check records a numeric edition header once per origin. It also shows where to put the optional text a reviewer sees.

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-EDITION",
    "name": "Numeric edition header",
    "kind": "INVENTORY",
    "severity": "INFO",
    "confidence": "FIRM",
    "dedupeScope": "ORIGIN",
    "target": "RESPONSE_HEADER",
    "regex": "(?im)^X-Edition:[ \\t]*\\d+$",
    "detail": "The response carries a numeric edition label.",
    "testHint": "Compare the edition with the release notes.",
    "redact": true
  }
}
```

**Should match** keeps `X-Edition: 42`. **Should not match** changes it to `X-Edition: preview`. The match includes the header name and its value.

JSON and Java regular expressions each interpret backslashes. Write `\\d` inside a JSON string to give the expression engine `\d`. The flags `(?i)` and `(?m)` enable case-insensitive and multiline matching. With multiline enabled, `^` and `$` mark line boundaries. Axiom searches for a match within the section, so use anchors when a whole line or value matters.

### Request header

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-VIEW",
    "name": "Compact view requested",
    "kind": "INVENTORY",
    "target": "REQUEST_HEADER",
    "regex": "(?im)^X-View:[ \\t]*compact$",
    "redact": true
  }
}
```

**Should match** keeps `X-View: compact`. **Should not match** changes it to `X-View: expanded`. Putting that header in the response has no effect on this check.

### Request path

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-GALLERY-PATH",
    "name": "Gallery page",
    "kind": "INVENTORY",
    "target": "REQUEST_PATH",
    "regex": "^/gallery$",
    "redact": true
  }
}
```

**Should match** uses `/gallery?palette=blue`. **Should not match** uses `/gallery/archive?palette=blue`. Only the path participates, so changing the query alone cannot make the first case fail.

### Request URL

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-GALLERY-QUERY",
    "name": "Gallery with blue palette",
    "kind": "INVENTORY",
    "target": "REQUEST_URL",
    "regex": "/gallery\\?palette=blue$",
    "redact": true
  }
}
```

**Should match** uses `/gallery?palette=blue`. **Should not match** uses `/gallery?palette=green`. The expression checks a literal query layout. If order or URL encoding can vary, use a parameter check.

Axiom constructs the URL from the origin, path and query. A match on the origin alone may have no corresponding bytes in the request line. Axiom reports the missing highlight and lowers the rating to Information / Tentative.

## Parameter modes

This rule looks for a field called `palette` with a value of `blue`. Replace the definition and edit each case’s request line. The response can stay as it was.

```json
{
  "schemaVersion": 1,
  "revision": 1,
  "rule": {
    "id": "LOCAL-PALETTE",
    "name": "Blue palette selected",
    "kind": "INVENTORY",
    "matchType": "PARAM_NAME",
    "parameterMode": "BOTH",
    "paramNames": ["palette"],
    "paramValueRegex": "^blue$",
    "dedupeScope": "PARAMETER",
    "redact": true
  }
}
```

**Should match** uses `/gallery?palette=blue`. **Should not match** uses `/gallery?palette=green&note=blue`. In the second case, one field has the right name and another has the right value. **BOTH** requires them on the same field.

Try changing only `parameterMode`. The table shows whether each individual field matches.

| Mode | `palette=blue` | `palette=green` | `note=blue` | `note=green` |
|---|---|---|---|---|
| `NAME` | Yes | Yes | No | No |
| `VALUE` | Yes | No | Yes | No |
| `EITHER` | Yes | Yes | Yes | No |
| `BOTH` | Yes | No | No | No |

- **NAME** needs `paramNames`. Omit `paramValueRegex` when you only want names.
- **VALUE** needs `paramValueRegex`. The name does not restrict matches.
- **EITHER** and **BOTH** require both settings.

The editor highlights the **field name**, even if only the value matched. This keeps values out of the excerpt. Name comparison ignores case. A value expression is case-sensitive unless you supply a flag, and the rule skips empty values during value matching.

For a Lead or Inventory rule, a name alone gives **Information / Tentative**. With `EITHER`, a matching name ends the comparison immediately. Use `BOTH` when the value matters to the conclusion.

### Try the same rule on JSON

Remove the query from the request line. Replace the entire request with the following message. Change `blue` to `green` in the negative case.

```http
POST /gallery HTTP/1.1
Host: example.invalid
Content-Type: application/json

{"preferences":{"palette":"blue"}}
```

Use `palette` as the name, even inside a nested object. The rule compares keys, without interpreting a path such as `preferences.palette`. Keeping the original query would let the query field satisfy the rule before the JSON field was reached.

| Input | What Axiom reads |
|---|---|
| Query and URL-encoded forms | Name/value pairs, URL-decoded and trimmed. For forms, set the request Content-Type to `application/x-www-form-urlencoded`. |
| JSON request body | Scalar members with keys of 1 to 64 letters, digits, dots, underscores or hyphens in ASCII. Axiom omits nulls and values over 256 characters. Invalid JSON, duplicate keys or nesting beyond 32 levels can leave no fields to inspect. |
| Multipart form | Field names from Content-Disposition. Values are unavailable in this mode. |

The query comes first. The collector considers up to 64 fields across the request and returns up to five distinct matching names per rule. After a name matches, later occurrences of that name are skipped without regard to case.


## Field reference

A `.acheck` file contains one UTF-8 JSON object. Use double quotes around names and strings. Write numbers and booleans without quotes. Leave out unused fields. Comments, repeated keys, trailing commas and unknown fields cause errors.

### File wrapper

All three keys are required. Keep the spelling and capitalization shown here.

| Key | Type | Meaning |
|---|---|---|
| `schemaVersion` | Integer | Use `1`. This identifies the file format. |
| `revision` | Integer | Start at `1`. Increase it when you replace an installed check. |
| `rule` | Object | One definition with the fields below. |

### Inside rule

Start with these four fields and the matcher you want.

| Required field | Type | What to put here |
|---|---|---|
| `id` | String | A unique ID of 1 to 128 ASCII letters, digits, dots, underscores or hyphens. Keep this stable across revisions. Bundled IDs are reserved. |
| `name` | String | A nonblank title. Describe what the check actually observed. |
| `kind` | String | `INVENTORY`, `LEAD`, `FINDING` or `HYGIENE`. |
| `redact` | Boolean | Always `true`. Match locations remain available for local review. |

**Choosing a kind.** Use `INVENTORY` for context you may want later. Use `LEAD` for an observation that warrants investigation. Reserve `FINDING` for a conclusion the matched evidence can support on its own. Use `HYGIENE` for routine policy checks. The default Pentest profile leaves hygiene checks off.

| Optional field | Type | Default and effect |
|---|---|---|
| `category` | String | `General`. Groups related checks in the rule table. |
| `severity` | String | `LOW`. Also accepts `INFO` (or `INFORMATION`), `MEDIUM` and `HIGH`. Inventory always uses Information. |
| `confidence` | String | `FIRM`. Also accepts `TENTATIVE` and `CERTAIN`. Leads and Inventory have a ceiling of Firm. |
| `dedupeScope` | String | `PATH`. See the grouping example below. |
| `detail` | String | Axiom supplies a description if omitted. Explain what the reviewer is looking at. |
| `remediation` | String | Optional advice shown in the advisory. |
| `testHint` | String | Optional next step for the reviewer. |
| `matchType` | String | `REGEX` searches one message section. `PARAM_NAME` inspects request fields. |

**Grouping repeated observations.** Suppose the same check matches on `/gallery` and `/about`. With `ORIGIN` the two locations can share a row on the same scheme, host and port. With `PATH` each path gets its own row. Changing a query value alone does not create a different path. Use `PARAMETER` to distinguish matching field names at the same path. The check ID, title and ACheck revision also contribute to grouping. Test previews show the matches in the sample before grouping across exchanges.

### Filters shared by both matchers

All configured filters must pass. The status and content type come from the **response**, even when the check examines the request.

| Field | Type | Default and effect |
|---|---|---|
| `statusCodes` | Array of integers | Unrestricted. Each entry must be between 100 and 599. `[200, 201]` accepts either status. |
| `contentTypes` | Array of strings | Unrestricted. Any listed substring can match the Content-Type, ignoring case. `["text/plain"]` includes `text/plain; charset=utf-8`. |
| `skipStatic` | Boolean | `false`. Set to `true` to skip paths ending in common image, font, stylesheet, media, PDF or ZIP extensions. JavaScript and JSON remain eligible. |

### REGEX fields

| Field | Required | How it works |
|---|---|---|
| `target` | No | Defaults to `RESPONSE_BODY`. Choose one section from the table below. |
| `regex` | Yes | A nonblank Java regular expression. The first match is used. |
| `excludeRegex` | No | A Java expression searched first. Any match skips this section. |
| `validator` | No | An extra check on the inspected text after the first match. Use the exact spelling below. |

| Target | Text searched |
|---|---|
| `RESPONSE_BODY` | Up to the first 256 KiB of nonbinary response text. |
| `RESPONSE_HEADER` | Status line and response headers together. |
| `REQUEST_HEADER` | Request line and request headers together. |
| `REQUEST_PATH` | Path without its query string. |
| `REQUEST_URL` | Full URL assembled from the origin, path and query. |

There is no `REQUEST_BODY` regex target. To match a named request body field, use `PARAM_NAME`.

#### Optional validators

These are narrow checks for document shapes. Leave `validator` out for ordinary text. If validation fails, the rule stops after that first match.

| Value | Additional requirement |
|---|---|
| `schema` | The JSON object has a string at `data.__schema.queryType.name`. |
| `specification` | JSON contains an `info` object and an `openapi` or `swagger` string. The text alternative starts with `openapi:` or `swagger:` and has an `info:` line. |
| `links` | The JSON `_links` object contains a recognized management entry with a nonblank `href` string. Recognized names are `health`, `env`, `beans`, `mappings`, `heapdump`, `threaddump`, `metrics`, `loggers` and `conditions`. |
| `gitHead` | The match covers the whole inspected text after trimming surrounding whitespace. The expression determines the format. |
| `assignment` | Checks the matched value after `=` and rejects blanks and common placeholders. Include the assignment in the match. |
| `directory` | Looks for HTML link markup alongside a preformatted block, table or unordered list. |

### PARAM_NAME fields

| Field | Required | How it works |
|---|---|---|
| `parameterMode` | Yes | `NAME`, `VALUE`, `EITHER` or `BOTH`. See the [comparison table](acheck.md#parameter-modes). |
| `paramNames` | Except in `VALUE` | Array of exact names. Names are trimmed and compared without case. Use at least one nonblank entry. |
| `paramValueRegex` | Except in `NAME` | A Java expression searched within a nonempty value. Use `^` and `$` to require a whole value. |
| `skipRepeatedContext` | No | Defaults to `false`. For JSON name checks without a value expression, this can skip repeated text labels across objects with changing numeric measurements. |

Choose one family of matcher fields. Supplying `target`, `regex`, `excludeRegex` or `validator` on a parameter check is an error. The reverse also applies. ACheck excludes the ordinary rule file options `fixedPrefix`, `evidenceLabel` and `requireValueMatch`. Always specify `parameterMode` on a parameter check.

## Install and share

1. Run both cases. Once both pass, click **Install**.
2. Read the proposed library changes. Click **Apply** to accept or **Cancel** to leave the library alone.
3. In **Native passive**, filter by the rule ID and check its **Enabled** box and the selected profile. Changes apply to future eligible exchanges. Axiom leaves previous results in place.
4. On the Dashboard, open **Issues** for the live audit task. All the examples in this chapter use **Inventory**, which has its own counter. The main issue counters can stay at zero.

| To do this | Use |
|---|---|
| Save a draft | **Export** writes a valid definition to a `.acheck` file. You can export before the cases pass. Send sanitized sample messages separately if someone else needs to repeat your tests. |
| Open someone else's check | **Import** loads one definition into the editor. Read it and run your own two cases before installing. |
| Update an installed check | **Installed > Edit**. Keep the ID and increase `revision`, for example from `1` to `2`. Run both cases, then **Install > Apply**. Changing the ID creates a separate check. |
| Stop running a check | Clear its checkbox in **Native passive**. To delete the definition, use **Installed > Remove** and review the change. |
| Undo a library change | **Roll back** restores the previous approved set of definitions across the library. Check the proposed changes for other affected rules. Profile settings and existing issues are separate. |

Axiom keeps approved definitions and the previous set in `~/.opensuite/rules/.approved-rules` on this computer. Use **Export** to move a check to another installation. **Reload rules** reads ordinary `.json` files. Dropping a `.acheck` file in the rules directory will not install it.

### Limits

- Each definition must fit in 512 KiB. Installed AChecks share the ordinary user rule budget of 64 files, 2 MiB total and 200 rules.
- Each test message must fit in 4 MiB. Body matchers read up to 256 KiB. If a JSON request body exceeds that limit, Axiom skips its JSON fields entirely. Query fields remain eligible.
- Axiom limits each regular expression to 50 ms and two million character reads. The passive engine also limits work to 1.5 seconds per exchange. Keep expressions short and specific.
- ACheck evaluates one exchange at a time. It cannot send requests, run scripts, correlate separate exchanges or import Burp `.bcheck` syntax.

## Troubleshooting

| Symptom | What to check |
|---|---|
| The editor rejects the file | Start with the starter block. Check the three wrapper fields, `kind` and `redact`. Use a single `rule` object. Paste only the JSON, without Markdown fences. |
| Invalid regex | Check escaping at both layers. For a literal question mark, the JSON string should contain `\\?`. |
| Both cases match | Compare the actual messages in both tabs. A query field may match before a body field. Use `BOTH` if the name and value have to occur together. |
| Neither case matches | Check the origin, target, blank line after the headers and any response filters. A header expression that uses `^` to find a new line needs `(?m)`. |
| A match has no highlight | The URL may contain a constructed origin, or a decoded response may have different bytes from the original. The editor skips uncertain byte ranges. Try a plain, uncompressed sample. |
| A test is incomplete | Check the reported limit. Shorten the sample, supply plain text or simplify the expression. An incomplete run cannot pass the two-case gate. |
| Install is disabled | Editing any test input clears the result. Run both cases again. If replacing a check, also increase its revision. |
| The check passes locally but no issue appears | Verify enablement, scope and new traffic. Look in **Inventory** and clear filters. Repeated observations can share an existing row. |

For more on how results reach the dashboard, read [Passive analysis](passive-rules.md). The [rule catalogue](rule-catalogue.md) lists the bundled checks. For multi-rule JSON files, see [Custom rule files](custom-rules.md).
