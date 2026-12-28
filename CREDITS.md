# Credits

[Open Suite](https://github.com/open-web-security/open-suite) is the original
project, maintained by open-web-security. The [upstream contributor list](CONTRIBUTORS.md)
credits the people whose work made this version possible.

[@tobiasGuta](https://github.com/tobiasGuta) maintains Axiom Suite independently.
See [the dated changes](CHANGES.md) and the [GNU AGPL v3.0](LICENSE).
Open Suite's maintainers do not provide support for this version.

## Code and artwork

The original Open Suite desktop and blue cloud artwork were released under
the project's license. Axiom Suite uses its own triangular mark. The glass prism background was
generated for this fork with OpenAI image generation. The desktop draws the
title and startup status separately. Historical
resource names and the opensuite Java packages remain for compatibility.

The desktop JAR includes Bouncy Castle and the Brotli Java decoder.
[Third-party notices](THIRD-PARTY-NOTICES.md) reproduce their license terms.
[Dependencies](DEPENDENCIES.md) lists the versions, hashes and build inputs.

## Earlier integrations

Open Suite integrated [ZAP](https://github.com/zaproxy/zaproxy) from the
ZAP team and Checkmarx under Apache 2.0. Axiom Suite V1 removed that integration.
Chromium is a separate browser with its own license and component notices.
The standard desktop JAR contains neither a browser nor a Java runtime.
Review any separate runtime or browser distribution before shipping it.
