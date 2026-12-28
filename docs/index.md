---
layout: default
title: Axiom Suite
description: Axiom Suite is a Java desktop workbench for inspecting HTTP and WebSocket traffic, reviewing passive observations and keeping project evidence.
---

<section class="hero">
  <div class="wrap hero-inner">
    <div>
      <p class="sub">Axiom Suite V1 workbench</p>
      <h1>Axiom Suite</h1>
      <p class="lead">Follow a request from Proxy history to the site map, inspect the response and keep the exact passage that matters. Axiom Suite stores your review in a local project.</p>
      <div class="cta">
        <a class="btn btn-primary" href="{{ site.baseurl }}/download/">Build &amp; Run</a>
        <a class="btn btn-ghost" href="{{ site.baseurl }}/docs/getting-started/">Get started</a>
        <a class="btn btn-ghost" href="{{ site.repository_url }}">View on GitHub</a>
      </div>
      <p class="hero-note">Requires only OpenJDK 25 and the 4 SHA-256-pinned JARs in lib/ (BouncyCastle 1.87 and Brotli dec 0.1.2).</p>
    </div>
    <div class="hshot">
      <a href="{{ site.baseurl }}/assets/diagrams/components.svg">
        <img src="{{ site.baseurl }}/assets/diagrams/components.svg" alt="Tabs and shared project context in the desktop" width="562" height="506">
      </a>
    </div>
  </div>
</section>

<section class="osband" id="software-freedom">
  <div class="wrap">
    <h2>Built on Open Suite</h2>
    <p>Thanks to <a href="https://github.com/open-web-security/open-suite">open-web-security and the Open Suite contributors</a> for the original application. Axiom Suite is an independent fork under the GNU AGPL v3.0. <a href="{{ site.baseurl }}/docs/origins/">Read about the changes and credits</a>.</p>
  </div>
</section>

<section class="band" id="features">
  <div class="wrap">
    <h2>Nine focused tools in one window</h2>
    <p class="intro">Start with a recorded exchange. The history, audit and review workspace answer different questions about it.</p>
    <div class="grid">
      <div class="shot">
        <a href="{{ site.baseurl }}/assets/diagrams/context-data-flow.svg">
          <img src="{{ site.baseurl }}/assets/diagrams/context-data-flow.svg" alt="HTTP and WebSocket records follow separate paths" width="908" height="414" loading="lazy">
        </a>
      </div>
      <ul class="checks">
        <li>{% include check.html %}<div><strong>Capture and inspect</strong><span>See HTTP/1.1, HTTP/2 and WebSocket traffic in the desktop.</span></div></li>
        <li>{% include check.html %}<div><strong>Understand the audit</strong><span>The default profile runs 25 of 30 built-in rules. Inventory stays separate from the severity counts.</span></div></li>
        <li>{% include check.html %}<div><strong>Follow the evidence</strong><span>Check the original passage, attach a second exchange or keep a screenshot with your notes.</span></div></li>
        <li>{% include check.html %}<div><strong>Pick up where you left off</strong><span>Search Repeater tabs, save a named snapshot or compare two responses locally.</span></div></li>
        <li>{% include check.html %}<div><strong>Check what leaves the project</strong><span>Preview issue details and locations before exporting a report. Full project files can include sensitive traffic.</span></div></li>
      </ul>
    </div>
  </div>
</section>

<section class="pad soft" id="get-started">
  <div class="wrap">
    <div class="section-head">
      <h2>Build and run from source</h2>
      <p>From the repository root, build the JAR and start with proxy listeners off.</p>
    </div>
    <div class="steps">
      <h3>Quick start</h3>
      <p>Requires OpenJDK 25 and Python 3 (for Phase 4 tests).</p>
      <pre class="copy"><code>./build.sh
./run.sh --inert</code><button type="button" aria-label="Copy the commands">Copy</button></pre>
      <p class="hero-note">See <a href="{{ site.baseurl }}/docs/getting-started/">getting started</a>, <a href="{{ site.baseurl }}/docs/tools/">tools reference</a>, and <a href="{{ site.baseurl }}/docs/verify/">verification gates</a>.</p>
    </div>
  </div>
</section>

<section class="pad" id="faq">
  <div class="wrap">
    <div class="section-head">
      <h2>Frequently asked</h2>
      <p>Short answers to common questions. The <a href="{{ site.baseurl }}/docs/faq/">full FAQ</a> covers more detail.</p>
    </div>
    <div class="faq">
      <details><summary>Which tools are included in V1?</summary><p>Nine top-level tabs: Dashboard, Target, Proxy, Intruder, Repeater, Decoder, Comparer, Logger, and Extensions.</p></details>
      <details><summary>Does V1 require ZAP or Chromium?</summary><p>No. Axiom Suite V1 runs on OpenJDK 25 with 4 pinned JARs in lib/ and uses 30 built-in passive rules (18 Java and 12 bundled JSON) inside PassiveEngine without requiring ZAP or Chromium.</p></details>
      <details><summary>What does --inert do?</summary><p>It suppresses automatic listener startup. Project trust and actions that send traffic have separate controls.</p></details>
      <details><summary>How do I skip the startup splash?</summary><p>Pass --no-splash to ./run.sh (or -Dopensuite.noSplash=true). Headless runs bypass the splash automatically.</p></details>
    </div>
  </div>
</section>
