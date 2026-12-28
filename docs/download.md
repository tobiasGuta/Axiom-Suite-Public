---
layout: default
title: Build and Run Axiom Suite V1
description: Source build, runtime prerequisites, desktop installation, and verification gates for Axiom Suite V1.
---

<section class="page-header">
  <div class="wrap">
    <h1>Build and Run Axiom Suite V1</h1>
    <p class="lead">Build dist/opensuite.jar locally on OpenJDK 25 with the four SHA-256-pinned JARs in lib/.</p>
  </div>
</section>

<section class="pad soft">
  <div class="wrap">
    <div class="prose">
      <h2>Run beta.2 with JDK 25</h2>
      <p>Download <code>axiom-suite-v1.0.0-beta.2.jar</code> and <code>SHA256SUMS</code> from the <a href="{{ site.repository_url }}/releases/tag/v1.0.0-beta.2">beta.2 release</a>. Verify the checksum, then run this command from the download folder on Windows, macOS or Linux.</p>
      <pre><code>java -jar axiom-suite-v1.0.0-beta.2.jar --inert</code></pre>
      <p>For the matching release source and Java library sources, download <code>axiom-source.tar.gz</code> from the same page.</p>
      <h2>Source repository</h2>
      <p>Get the Axiom Suite source from <a href="{{ site.repository_url }}">{{ site.repository_url }}</a>.</p>

      <h2>System requirements</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Requirement</th><th>Version / Notes</th></tr></thead>
          <tbody>
            <tr><td>OpenJDK</td><td>Java 25 (<code>java</code> and <code>javac</code> on PATH, or portable JDK under <code>jdk/</code>)</td></tr>
            <tr><td>Pinned runtime libraries</td><td>4 JARs in <code>lib/</code> (BouncyCastle 1.87 x3, Brotli <code>dec</code> 0.1.2)</td></tr>
            <tr><td>Python 3</td><td>Used by the documentation tools and Phase 4 of <code>./test.sh</code></td></tr>
          </tbody>
        </table>
      </div>
      <p>Axiom Suite V1 does <strong>not</strong> require external ZAP or Chromium downloads for normal workbench usage.</p>

      <h2>Build, launch, and desktop install</h2>
      <pre class="copy"><code># 1. Build dist/opensuite.jar
./build.sh

# 2. Launch the desktop workbench (auto HiDPI scale)
./run.sh

# 3. Optional desktop menu entry and hicolor icons (~/.local/share or --system)
./install-desktop.sh</code><button type="button" aria-label="Copy the commands">Copy</button></pre>

      <h2>Useful launch flags</h2>
      <ul>
        <li><code>./run.sh --no-splash</code> - bypass the frameless translucent startup splash window</li>
        <li><code>./run.sh --inert</code> - suppress automatic proxy listener startup when opening <code>.osuite</code> projects</li>
        <li><code>./run.sh --debug</code> - enable verbose diagnostic logs under <code>~/.opensuite/logs/</code></li>
        <li><code>./run.sh 1.5 path/to/capture.osuite</code> - force HiDPI scale 1.5 and open a project</li>
        <li><code>./run.sh -Dopensuite.port=18080</code> - pass JVM overrides before <code>-jar</code></li>
      </ul>

      <h2>Verify dependencies and build boundaries</h2>
      <pre class="copy"><code>sha256sum -c v1/lib-pins.sha256
./test.sh
V1_OUT="$(mktemp -d /tmp/v1-compile-XXXXXX)" &amp;&amp; ./v1/v1-compile.sh "$V1_OUT"</code><button type="button" aria-label="Copy the commands">Copy</button></pre>
      <p>See <a href="{{ site.baseurl }}/docs/verify/">verification gates</a> and <a href="{{ site.baseurl }}/docs/install/">install and troubleshoot</a> for full command details.</p>
    </div>
  </div>
</section>
