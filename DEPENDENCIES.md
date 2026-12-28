# Dependencies and Version Pins

Axiom Suite V1 is self-contained on **OpenJDK 25** and requires only **four pinned third-party JARs** in `lib/`. It does **not** require or bundle ZAP, Chromium, or AppImage runtimes for its V1 desktop workbench.

## Core V1 Runtime &amp; Pinned JARs

| Component | Version | Location | Purpose | License |
|---|---|---|---|---|
| **OpenJDK** | 25 (`25.0.5.1+2` pinned if using portable JDK) | System JDK or `jdk/` | Java runtime, Swing UI, `java.net.http` client, JFR diagnostics | GPL-2.0 with Classpath Exception |
| **BouncyCastle Provider** (`bcprov-jdk18on`) | `1.87` | `lib/bcprov-jdk18on-1.87.jar` | TLS cryptography &amp; keypair primitives for CA / leaf certs | MIT |
| **BouncyCastle PKIX/CMS** (`bcpkix-jdk18on`) | `1.87` | `lib/bcpkix-jdk18on-1.87.jar` | X.509 certificate issuance &amp; PKCS#12 handling | MIT |
| **BouncyCastle Util** (`bcutil-jdk18on`) | `1.87` | `lib/bcutil-jdk18on-1.87.jar` | ASN.1 / PKIX utility classes required by `bcpkix` | MIT |
| **Brotli Decoder** (`org.brotli:dec`) | `0.1.2` | `lib/dec-0.1.2.jar` | Pure-Java decoding of `Content-Encoding: br` HTTP responses | MIT |

During `./build.sh`, the four JARs under `lib/` are unpacked directly into `dist/opensuite.jar` (stripping signature metadata), producing one runnable desktop JAR (`Main-Class: opensuite.ui.Main`).

The [library notices](THIRD-PARTY-NOTICES.md) are included in both JAR builds
under `META-INF/`. The [source pins](v1/source-pins.sha256) cover the
matching Maven Central source archives. These archives are distributed
separately from the runtime classpath. See [release preparation](PUBLICATION.md).

## SHA-256 Verification

Every JAR in `lib/` is cryptographically pinned in `v1/lib-pins.sha256` and `tools/versions`:

```sh
sha256sum -c v1/lib-pins.sha256
```

Current V1 `lib/` digests (`v1/lib-pins.sha256`):
- `lib/bcpkix-jdk18on-1.87.jar`: `a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1`
- `lib/bcprov-jdk18on-1.87.jar`: `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa`
- `lib/bcutil-jdk18on-1.87.jar`: `af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0`
- `lib/dec-0.1.2.jar`: `615c0c3efef990d77831104475fba6a1f7971388691d4bad1471ad84101f6d52`

The `./v1/v1-compile.sh` closed-world build gate checks `v1/lib-pins.sha256` alongside source compilation.

## Optional Legacy Helper Scripts

The repository root retains optional/legacy upstream helper scripts inherited from Open Suite (`fetch-jdk.sh`, `fetch-browser.sh`, `package-appimage.sh`, `package-macos.sh`, `package-windows.sh`, `release.sh`, `publish.sh`) and corresponding download pins in `tools/versions`.

- **Not used by default in V1:** `./build.sh`, `./run.sh`, `./test.sh`, and `./v1/v1-compile.sh` run cleanly with only OpenJDK 25 (plus Python 3 for Phase 4 tests) and never invoke ZAP or Chromium downloads.
- `./run.sh` and `./build.sh` will automatically prefer a portable Temurin JDK at `jdk/` if you choose to populate it via `./fetch-jdk.sh`, and fall back cleanly to the system JDK otherwise.
- Note that the 19 native V1 passive security checks (`DefaultPassiveRules` + `PassiveEngine`) run entirely inside Axiom Suite's JVM with zero external engine process.
