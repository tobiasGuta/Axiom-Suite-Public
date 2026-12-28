---
layout: default
title: "Rule catalogue"
description: "All 30 built-in IDs, the five optional hygiene checks and the meaning of rule statistics."
nav_order: 5
---

# Rule catalogue

Open **Settings > Tools > Scanner > Native passive**. Search by ID to see a rule's display name, category, severity and source. The tables below describe a clean installation. A local override can change what you see.

- **Pentest (High-Signal)** enables 25 of 30 rules. It leaves the five rows labelled **Hygiene** off.
- **Compliance & Full Hygiene** enables all 30. The profile name describes a set of checks. It cannot certify compliance.
- **Custom** reflects individual changes. **Enable visible** and **Disable visible** use the current filter. Clear the filter to see everything. **Reset to Pentest** restores the default selection.

A **Mixed** rule assigns the kind after reading the evidence. Severity and confidence describe different things. A strong match for public information can still have little impact.

## Java checks

| Rule ID | Kind | Rule name and interpretation |
|---|---|---|
| `AX-PASSIVE-HDR-003` | Hygiene | **Content-Security-Policy Missing or Unsafe**<br />The response policy is missing or matches a configured concern. Page context matters. |
| `AX-PASSIVE-COOKIE-002` | Hygiene | **Cookie Missing Secure or SameSite Attribute**<br />Checks Secure and SameSite on relevant cookies. A cookie name alone cannot establish its purpose. |
| `AX-PASSIVE-CORS-001` | Mixed | **Insecure CORS Policy with Credentials**<br />Distinguishes observed origin handling from a wildcard with credentials. The latter goes to Inventory. |
| `AX-PASSIVE-CORS-002` | Lead | **CORS Allows Null Origin**<br />Records a literal null origin in the response policy. |
| `AX-PASSIVE-CSRF-001` | Lead | **HTML POST Form Missing Anti-CSRF Token**<br />A form did not show a recognised token. Server-side protections are outside this observation. |
| `AX-PASSIVE-REDIR-001` | Lead | **Reflected Open Redirect**<br />Compares an observed redirect with request input. It cannot establish the full redirect policy. |
| `AX-PASSIVE-SEC-001` | Mixed | **Exposed Secret or Private Key in Response Body**<br />Distinguishes public identifiers, client keys and private material. See the classification table below. |
| `AX-PASSIVE-AUTH-002` | Lead | **Unsigned JWT format**<br />Recognises a token format. There is no evidence here that a server accepts it. |
| `AX-PASSIVE-DISC-001` | Finding | **Verbose Stack Trace or Error Disclosure**<br />Matches diagnostic or stack trace signatures. Examples in documentation can look similar. |
| `AX-PASSIVE-DISC-002` | Hygiene | **Detailed Technology Version Banner Disclosure**<br />Recognises version details in a banner. The banner can be inaccurate. |
| `AX-PASSIVE-DISC-003` | Inventory | **Internal RFC1918 IPv4 Address Disclosure**<br />Records an address in text. It may be sample data. |
| `AX-PASSIVE-CACHE-001` | Hygiene | **Cache Policy on Request With Possible Credentials**<br />Checks response cache policy when a request has a possible credential. Personalisation is unknown. |
| `AX-PASSIVE-MIXED-001` | Hygiene | **Active Mixed Content on HTTPS Page**<br />Records active HTTP references in HTTPS content. The browser may block them. |

### Context across the exchange

| Rule ID | Kind | Rule name and interpretation |
|---|---|---|
| `AX-SIGNAL-JWT-001` | Mixed | **JWT metadata**<br />Groups token metadata by context. A token embedded in a page may identify a client rather than a session. |
| `AX-SIGNAL-JS-001` | Inventory | **JavaScript Attack Surface Leads**<br />Records script references and map annotations. It does not fetch them. |
| `AX-SIGNAL-REFL-001` | Inventory | **Reflected Input Parameter Lead**<br />Records shared text between input and output. It makes no claim about execution. |
| `AX-SIGNAL-OAUTH-001` | Mixed | **OAuth/OIDC Flow Security Leads**<br />Describes observed flow parameters. A single exchange may omit important context. |
| `AX-SIGNAL-CACHE-001` | Mixed | **Web Cache Poisoning & Deception Radar**<br />Separates cache indicators from additional observations such as a repeated header value. A cache hit alone says nothing about cross-user access. |

## Bundled JSON checks

The first six come from `exposures.json`. The next six come from `hunt-params.json`. A field name in a recorded message cannot tell you how the server uses that field.

| Rule ID | Kind | Rule name and interpretation |
|---|---|---|
| `AX-RULE-EXP-001` | Inventory | **GraphQL schema**<br />Recognised schema structure. |
| `AX-RULE-EXP-002` | Inventory | **OpenAPI or Swagger document**<br />Recognised API description structure. |
| `AX-RULE-EXP-003` | Lead | **Git HEAD metadata**<br />Text resembles repository metadata. |
| `AX-RULE-EXP-004` | Inventory | **Configuration assignment**<br />Records a configuration-shaped assignment. |
| `AX-RULE-EXP-005` | Inventory | **Management links**<br />Recognised a set of management links. |
| `AX-RULE-EXP-006` | Lead | **Directory index**<br />The listing resembles a directory index. |
| `AX-SIGNAL-HUNT-001` | Inventory | **Object Identifier Field**<br />An identifier field. |
| `AX-SIGNAL-HUNT-002` | Inventory | **URL or Destination Field**<br />A destination or URL field. |
| `AX-SIGNAL-HUNT-003` | Inventory | **File or Path Field**<br />A file or path field. |
| `AX-SIGNAL-HUNT-004` | Inventory | **Command or Expression Field**<br />A command or expression field. |
| `AX-SIGNAL-HUNT-005` | Inventory | **Role, Ownership or Billing Field**<br />A role, ownership or billing field. |
| `AX-SIGNAL-HUNT-006` | Inventory | **Serialized state field**<br />A field associated with serialised state. |

## Why some keys appear in Inventory

The two signature packs feed existing Java rules. Their 22 credential patterns and 18 diagnostic patterns do not count as 40 extra rules. The scanner does not use a captured key to test its permissions.

| Credential classification | Result |
|---|---|
| `IDENTIFIER` | Inventory, Information / Firm |
| `CLIENT_KEY` | Inventory, Information / Tentative for an unambiguous supported HTML or JavaScript response. Other contexts can yield a tentative lead. |
| `PRIVATE` | Finding, High / Firm. Validity remains unknown. |
| `PEM` | High / Firm only with a matching private key envelope and plausible encoded content. |
| `UNKNOWN` or unspecified | Lead, Information / Tentative |

## Read rule statistics

**Rule statistics** opens a sortable snapshot. Calls, errors, late calls, omissions and new or duplicate results describe the current session. Reloading a rule with the same ID keeps its counters. Review decisions include saved issues in the project, so their time span can be longer.

For example, a rule has eight confirmed records, two false positives, five open and one suppressed. The **Confirmed %** is 80 and the **False positive %** is 20. Only the ten explicit decisions count. If the same rule added three records this session and saw nine repeats, **Duplicate %** is 75. A repeat can be correct. A blank percentage means there is no denominator.

**Limited** counts calls that hit a local time or character-read limit. A call counts once even if several matches hit their limits. **Late** counts calls that finish beyond the exchange deadline.

**Mean ms** measures time in the rule call. **Mean allocated KiB** measures worker-thread allocations during calls when the JVM exposes that counter. It cannot tell you how much memory stayed in use. A blank cell means measurement was unavailable.

Check the number of decisions before changing a profile. One rejection out of one reviewed item is weak evidence. The engine leaves rule selection to you.

## Older projects

The current built-ins omit credentials in URLs, JWT or authentication over plaintext HTTP, password submission over HTTP, missing HSTS, missing content type protection and missing HttpOnly. Old records can remain in a project. Local rules are independent.

[Audit workflow](passive-rules.md) · [Custom rule files](custom-rules.md) · [Review an observation](review.md)
