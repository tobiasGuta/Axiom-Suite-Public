# Changes from Open Suite

**Modified 2026-12-29 by @tobiasGuta.** Axiom Suite V1 is an independent
modification of [Open Suite](https://github.com/open-web-security/open-suite)
by open-web-security and its [contributors](CONTRIBUTORS.md). The combined
work is distributed under the [GNU AGPL v3.0](LICENSE), without warranty.

## v1.0.0-beta.3, 2026-12-29

- Proxy refuses connections back to its own listeners. This prevents a request from repeatedly forwarding itself.
- The local REST API checks the listener address and port and rejects requests with an `Origin` header. Existing clients should use the exact configured address.
- When a saved proxy CA cannot be opened, Axiom keeps the file and its credential in place. Check the event log for the reason and restart after restoring access.
- Windows Credential Manager and macOS Keychain now store the password for the local CA. On Linux, Axiom continues to use Secret Service.
- CA rotation replaces the signing key without changing the password for an existing protected store. Axiom verifies a migrated legacy CA before removing the old file.

## v1.0.0-beta.2, 2026-12-28

- The standalone JAR runs on Windows, macOS and Linux with JDK 25. This release includes the matching source archive and SHA-256 checksums.
- The local REST API replies after reading the declared body length. Clients can keep their connection open while waiting for the response.
- The browser installer unpacks the browser and driver separately. A failed or cancelled extraction removes its own staging directory.
- The proxy and REST service finish sending plain HTTP error responses before closing rejected connections. Cleanup reads only a bounded amount of queued input.
- V1 rejects reserved certificate export paths before accessing the filesystem. It returns worker resources before reporting that a cancelled operation has stopped.
- Windows checkouts preserve shell scripts and dependency checksums. The [verification guide](docs/docs/verify.md) lists which lab checks run on each platform.

## v1.0.0-beta.1, 2026-12-28

- Read the handbook inside the desktop and review local ACheck definitions.
- Intruder enforces shared limits, pauses on configured response codes and stops at memory limits.
- Results distinguish protocol, response headers and first-byte timing. This build reads older saved results. Older builds cannot read the new format.
- Public links point to the independent Axiom Suite repository.

## V1 development snapshot, 2026-12-27

- Save copy refuses the active file. Scoped backups and filtered copies omit session and tool state, task cards, saved scope and settings.
- HTML and XML reports use the same byte limits and skip extracts with no retained selection. Preview lists the selected offsets and sizes.
- Rule statistics distinguish local budget limits from exchange timeouts.
- The desktop build verifies its library inputs. Linux menu entries handle installation paths with spaces and percent signs.

The original proxy, message editors, desktop tools and project model come
from Open Suite. This list covers the main differences in this checkout.
The exact upstream starting revision hasn't been established.

- The desktop now runs passive checks in process. It no longer starts ZAP.
  The review queue separates findings and leads from inventory. Selecting an
  observation can highlight the matching bytes in a saved exchange.
- The review workspace keeps bookmarks, notes and attachments in a project.
  A reviewer can choose what to carry into a finding and preview report evidence.
  Filtered project copies omit private reviews.
- Repeater supports local drafts and comparison of exchanges. The desktop
  also indicates activity on tools that are out of view.
- Startup, listener consent, certificate storage and project loading have
  separate controls. The V1 verification scripts exercise those boundaries.
- The desktop, documentation and reports identify Axiom Suite separately
  from Open Suite. A glass prism replaces the previous splash illustration.
  The desktop and local browser both include the offline handbook.

For component notices see [CREDITS.md](CREDITS.md) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
