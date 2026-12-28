package opensuite.analysis;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.api.TriageState;
import opensuite.analysis.declarative.DeclarativeRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.declarative.SimpleJson;
import opensuite.analysis.OriginFixture;
import opensuite.analysis.rules.cors.CsrfMissingTokenRule;
import opensuite.analysis.rules.cors.OpenRedirectRule;
import opensuite.analysis.rules.headers.CookieSecurityAttributesRule;
import opensuite.analysis.rules.recon.JsAttackSurfaceRule;
import opensuite.analysis.rules.recon.PassiveReflectionLeadRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.ProjectStore;
import opensuite.core.ScanTask;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.scanner.ScannerTool;
import opensuite.target.PassiveCrawl;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Advisory;
import opensuite.ui.SettingsPolicy;
import opensuite.ui.StateIO;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * End-to-end merge-gate regression suite addressing Astra Round 2 findings (P1-A..P1-G and key P2s).
 */
public final class Wave4MergeGateTest {

    public void run() {
        Harness.suite("Wave 4 merge-gate regression");

        Harness.test("P1-A/B/P2-I end-to-end XML confidentiality, adjacent reflection/env redaction, query-only URL, and crawl log reset", () -> {
            String mJs = "JS_MAP_MARKER_1101";
            String mRedir = "REDIR_LOC_MARKER_2202";
            String mCsrf = "CSRF_ACTION_MARKER_3303";
            String mReflSecret = "REFL_ADJ_MARKER_4404";
            String mEnvLong = "ENV_LONG_MARKER_5505";
            String mQueryOnly = "QUERY_ONLY_MARKER_6606";

            // Query-only Location header redaction
            String qOnly = EvidenceRef.redactSnippet("Location: ?token=" + mQueryOnly, 512);
            Expect.isFalse(qOnly.contains(mQueryOnly), "query-only Location token redacted: " + qOnly);
            Expect.isTrue(qOnly.contains("token=[REDACTED]"), "query-only param name preserved");

            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new JsAttackSurfaceRule());
            reg.register(new OpenRedirectRule());
            reg.register(new CsrfMissingTokenRule());
            reg.register(new PassiveReflectionLeadRule());
            reg.register(DeclarativeRuleLoader.loadBundledDeclarativeRules().stream()
                    .filter(r -> "AX-RULE-EXP-004".equals(r.id()))
                    .findFirst().orElseThrow());

            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                // 1. JS source map with query marker
                LogEntry eJs = makeEntry("proxy", svc,
                        "GET /app.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nSourceMap: https://cdn.example/app.js.map?sig=" + mJs + "\r\n\r\nconsole.log(1);");
                ctx.store().add(eJs);

                // 2. External open redirect with query marker
                LogEntry eRedir = makeEntry("proxy", svc,
                        "GET /go?next=https://evil.example/cb?tok=" + mRedir + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example/cb?tok=" + mRedir + "\r\n\r\n");
                ctx.store().add(eRedir);

                // 3. CSRF POST form with query marker in action
                LogEntry eCsrf = makeEntry("proxy", svc,
                        "GET /account HTTP/1.1\r\nHost: app.example\r\nCookie: session=abc123456\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"POST\" action=\"/save?nonce=" + mCsrf + "\"><input name=\"bio\"></form>");
                ctx.store().add(eCsrf);

                // 4. Harmless reflected param right next to secret reflected param
                LogEntry eRefl = makeEntry("proxy", svc,
                        "GET /search?q=helloWorld&secret=" + mReflSecret + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>helloWorld " + mReflSecret + "</p>");
                ctx.store().add(eRefl);

                // 5. Long preceding .env assignment ending in marker
                LogEntry eEnv = makeEntry("proxy", svc,
                        "GET /.env HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nLONG_KEY=" + "x".repeat(220) + mEnvLong + "\nDB_PASSWORD=val123456\n");
                ctx.store().add(eEnv);

                Expect.isTrue(eng.awaitIdle(5000), "engine idle after confidentiality batch");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            Expect.isTrue(ctx.issues().size() >= 4, "real issues generated: " + ctx.issues().size());
            Report.Options opt = new Report.Options();
            opt.requests = Report.Messages.NONE;
            opt.responses = Report.Messages.NONE;
            String xml = Report.xml(ctx.issues(), opt);
            for (String marker : List.of(mJs, mRedir, mCsrf, mReflSecret, mEnvLong)) {
                Expect.isFalse(xml.contains(marker), "XML leaked marker " + marker);
                for (Issue i : ctx.issues()) {
                    Expect.isFalse(i.detail().contains(marker), "Issue.detail leaked " + marker);
                    Expect.isFalse(i.evidence().contains(marker), "Issue.evidence leaked " + marker);
                    for (String loc : i.locations()) {
                        Expect.isFalse(loc.contains(marker), "Issue.location leaked " + marker);
                    }
                }
            }

            // PassiveReflectionLeadRule specific check: harmless 'q' finding does not expose adjacent secret
            Issue qIssue = ctx.issues().stream()
                    .filter(i -> "AX-SIGNAL-REFL-001".equals(i.ruleId()) && "q".equals(i.param()))
                    .findFirst().orElse(null);
            Expect.notNull(qIssue, "harmless reflected parameter issue emitted");
            Expect.isFalse(qIssue.evidence().contains(mReflSecret), "adjacent reflected secret masked in snippet");

            // P2-I: PassiveCrawl redacts URL query values & ScanTask.resetLiveCounters clears log
            List<String> logged = new ArrayList<>();
            PassiveCrawl.listen(logged::add, () -> {});
            try {
                Method m = PassiveCrawl.class.getDeclaredMethod("responseProcessed", String.class);
                m.setAccessible(true);
                m.invoke(null, "https://app.example/cb?token=CRAWL_SECRET_999");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                PassiveCrawl.listen(null, null);
                PassiveCrawl.reset();
            }
            Expect.equal(logged.size(), 1, "crawl logged 1 line");
            Expect.isFalse(logged.get(0).contains("CRAWL_SECRET_999"), "crawl log redacted query secret");

            ScanTask task = new ScanTask(ScanTask.Type.LIVE_PASSIVE, "Live crawl", "");
            task.log("Visiting https://old.example/x");
            task.resetLiveCounters();
            Expect.equal(task.logLines().size(), 0, "resetLiveCounters cleared task log");
        });

        Harness.test("P1-C cross-path severity upgrade keeps provenance unified and prevents excluded leaks on scoped export", () -> {
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w4-upgrade-");
                File proj = tmp.resolve("scoped.osuite").toFile();
                SuiteContext src = new SuiteContext();
                HttpService svc = new HttpService("app.example", 443, true);
                src.scope().includeUrl(svc, "/public", false);

                PassiveRuleRegistry reg = new PassiveRuleRegistry();
                reg.register(new CookieSecurityAttributesRule());
                try (PassiveEngine eng = new PassiveEngine(src, reg)) {
                    LogEntry ePub = makeEntry("proxy", svc,
                            "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nSet-Cookie: theme=dark; Path=/\r\n\r\nok");
                    src.store().add(ePub);
                    Expect.isTrue(eng.awaitIdle(5000), "pub idle");

                    LogEntry ePriv = makeEntry("proxy", svc,
                            "GET /private HTTP/1.1\r\nHost: app.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=sec12345; Path=/\r\n\r\nok");
                    src.store().add(ePriv);
                    // Wait? /private is excluded by scope, so widen scope temporarily while collecting both.
                    Expect.isTrue(eng.awaitIdle(5000), "priv idle");
                }
                // Now run with /private included during capture, then restrict scope to /public for export.
                SuiteContext src2 = new SuiteContext();
                PassiveRuleRegistry reg2 = new PassiveRuleRegistry();
                reg2.register(new CookieSecurityAttributesRule());
                try (PassiveEngine eng2 = new PassiveEngine(src2, reg2)) {
                    LogEntry ePub = makeEntry("proxy", svc,
                            "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nSet-Cookie: theme=dark; Path=/\r\n\r\nok");
                    src2.store().add(ePub);
                    Expect.isTrue(eng2.awaitIdle(5000), "pub2 idle");
                    int pubId = ePub.number();

                    LogEntry ePriv = makeEntry("proxy", svc,
                            "GET /private HTTP/1.1\r\nHost: app.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=sec12345; Path=/\r\n\r\nok");
                    src2.store().add(ePriv);
                    Expect.isTrue(eng2.awaitIdle(5000), "priv2 idle");
                    int privId = ePriv.number();

                    Expect.equal(src2.issues().size(), 1, "merged into 1 cookie issue");
                    Issue merged = src2.issues().get(0);
                    Finding f = src2.passiveFindings().get(0);
                    Expect.equal(merged.severity(), Issue.Severity.MEDIUM, "upgraded to MEDIUM");
                    Expect.equal(merged.path(), "/private", "Issue primary path upgraded to /private");
                    Expect.equal(merged.exchangeId(), (long) privId, "Issue exchangeId upgraded to /private exchange");
                    Expect.isTrue(merged.exchangeId() != pubId, "no longer references /public exchange");
                    Expect.equal(merged.path(), f.path(), "Issue and Finding paths match");
                    Expect.equal(merged.exchangeId(), f.evidence().exchangeId(), "Issue and Finding exchangeIds match");
                }

                // Restrict scope to /public only and export
                src2.scope().includeUrl(svc, "/public", false);
                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                StateIO.save(src2, proj, so);

                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, proj, StateIO.OpenMode.TRUSTED);
                Expect.equal(dst.issues().size(), 0, "excluded /private-owned issue omitted from /public export");
                Expect.equal(dst.passiveFindings().size(), 0, "matching finding omitted too (no 1/0 split)");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("P1-D/P2-D/P2-J detached persistence snapshot, legacy kind/triage/inverse-orphan reconciliation, and Suppressed XML label", () -> {
            SuiteContext ctx = new SuiteContext();
            EvidenceRef ev = EvidenceRef.of(10L, EvidenceSection.RESPONSE_HEADER, 0, 15, 1, 1, "HTTP/1.1 200 OK");
            Finding f = new Finding("AX-PASSIVE-DISC-002", "Server banner",
                    FindingSeverity.LOW, FindingConfidence.CERTAIN,
                    "https://app.example/a", "app.example", 443, true, "/a",
                    "Server banner", "Review banner",
                    "AX-PASSIVE-DISC-002|https://app.example:443/|server banner",
                    TriageState.OPEN, ev, ProvenanceSource.PROXY, System.currentTimeMillis());
            ctx.addPassiveFinding(f, null, null, "HYGIENE", "Transport", "Review banner", "", "", true);

            SuiteContext.IssueAndPassiveSnapshot snap = ctx.snapshotIssuesAndPassive();
            // Mutate live triage AFTER snapshot acquisition (simulates concurrent save/triage).
            Expect.isTrue(ctx.updateIssuesTriage(ctx.issues(), TriageState.SUPPRESSED), "triage updated to SUPPRESSED");
            Expect.equal(snap.issues().get(0).triageState(), "OPEN", "detached snapshot Issue stayed OPEN");
            Expect.equal(snap.passiveFindings().get(0).triageState(), TriageState.OPEN, "detached snapshot Finding stayed OPEN");
            Expect.equal(ctx.issues().get(0).triageState(), "SUPPRESSED", "live Issue is SUPPRESSED");
            Expect.equal(ctx.passiveFindings().get(0).triageState(), TriageState.SUPPRESSED, "live Finding is SUPPRESSED");

            // Report.xml distinguishes Suppressed from False positive
            Report.Options opt = new Report.Options();
            opt.falsePositives = true;
            opt.includeHygiene = true;
            String xml = Report.xml(ctx.issues(), opt);
            Expect.isTrue(xml.contains("<severity>Suppressed</severity>"), "suppressed issue labeled Suppressed in XML");

            // Legacy restore: null kind recovers HYGIENE, conflicting SUPPRESSED finding reconciles OPEN issue
            Issue legacyIssue = Issue.builder("Server banner")
                    .low().certain().service(new HttpService("app.example", 443, true)).path("/a").build();
            legacyIssue.setPassiveProvenance("AX-PASSIVE-DISC-002", 10L, "Response Header", true, 0, 15, 1, 1, f.dedupeKey());
            Finding suppressedFinding = f.withTriageState(TriageState.SUPPRESSED);
            ctx.restoreSessionIssuesAndFindings(List.of(legacyIssue), List.of(suppressedFinding));
            Expect.equal(ctx.issues().get(0).kind(), "HYGIENE", "legacy banner kind recovered as HYGIENE");
            Expect.equal(ctx.issues().get(0).triageState(), "SUPPRESSED", "conflicting OPEN issue reconciled to SUPPRESSED");

            // Inverse orphan: passive Issue with missing Finding synthesizes Finding
            Issue orphanIssue = Issue.builder("Orphan Passive")
                    .low().firm().service(new HttpService("app.example", 443, true)).path("/orphan").build();
            orphanIssue.setPassiveProvenance("CUSTOM-ORPHAN-1", 11L, "Response Header", false, -1, -1, -1, -1, "orphan-key-1");
            ctx.restoreSessionIssuesAndFindings(List.of(orphanIssue), List.of());
            Expect.equal(ctx.passiveFindings().size(), 1, "inverse orphan synthesized Finding");
            Expect.equal(ctx.passiveFindings().get(0).dedupeKey(), "orphan-key-1", "synthesized Finding keeps dedupeKey");
        });

        Harness.test("P1-E deferred loading discards mutated or newly excluded queued entries and keeps offloaded entries", () -> {
            SuiteContext ctx = new SuiteContext();
            HttpService svc = new HttpService("app.example", 443, true);
            ctx.scope().includeUrl(svc, "/public", false);

            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            AtomicInteger privateHits = new AtomicInteger();

            PassiveRule gate = new PassiveRule() {
                @Override public String id() { return "TEST-GATE"; }
                @Override public String name() { return "Gate"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    if ("/gate".equals(pctx.path())) {
                        entered.countDown();
                        try { release.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    } else if ("/private".equals(pctx.path()) || "/public-later-excluded".equals(pctx.path())) {
                        privateHits.incrementAndGet();
                    }
                    return List.of();
                }
            };
            ctx.scope().includeUrl(svc, "/gate", false);
            ctx.scope().includeUrl(svc, "/public-later-excluded", false);

            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(gate);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                LogEntry eGate = makeEntry("proxy", svc,
                        "GET /gate HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok");
                ctx.store().add(eGate);
                Expect.isTrue(entered.await(5, TimeUnit.SECONDS), "worker blocked on gate");

                LogEntry eMut = makeEntry("proxy", svc,
                        "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok");
                ctx.store().add(eMut);
                // Mutate queued entry to excluded /private before worker executes it.
                eMut.setRequest(new HttpMessage(Bytes.bytes("GET /private HTTP/1.1\r\nHost: app.example\r\n\r\n")));

                LogEntry eScope = makeEntry("proxy", svc,
                        "GET /public-later-excluded HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok");
                ctx.store().add(eScope);
                // Exclude /public-later-excluded AFTER admission.
                ctx.scope().excludeUrl(svc, "/public-later-excluded", false);

                release.countDown();
                Expect.isTrue(eng.awaitIdle(5000), "engine idle");
                Expect.equal(privateHits.get(), 0, "mutated and newly excluded entries were NOT analyzed");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // Offloaded entry still processes cleanly
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w4-offload-");
                File storeFile = tmp.resolve("store.osuite").toFile();
                ProjectStore ps = new ProjectStore(storeFile.toPath(), 1024L * 1024L);
                SuiteContext offCtx = new SuiteContext();
                offCtx.store().useStore(ps);
                AtomicInteger okHits = new AtomicInteger();
                PassiveRuleRegistry offReg = new PassiveRuleRegistry();
                offReg.register(new PassiveRule() {
                    @Override public String id() { return "TEST-OFFLOAD"; }
                    @Override public String name() { return "Offload"; }
                    @Override public String category() { return "Test"; }
                    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                    @Override public List<Finding> analyze(PassiveContext pctx) {
                        if (pctx.responseBodyText().contains("OFFLOAD_OK")) okHits.incrementAndGet();
                        return List.of();
                    }
                });
                try (PassiveEngine eng = new PassiveEngine(offCtx, offReg)) {
                    LogEntry e = makeEntry("proxy", svc,
                            "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\n\r\nOFFLOAD_OK");
                    offCtx.store().add(e);
                    offCtx.store().flushStore();
                    Expect.isTrue(eng.awaitIdle(5000), "offload idle");
                }
                Expect.equal(okHits.get(), 1, "offloaded entry still analyzed");
                ps.close();
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("P1-F repeated export re-caps truncated response and caps originalResponse independently", () -> {
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w4-cap-");
                File p1 = tmp.resolve("p1.osuite").toFile();
                File p2 = tmp.resolve("p2.osuite").toFile();
                HttpService svc = new HttpService("app.example", 443, true);
                SuiteContext src = new SuiteContext();

                String big = "Z".repeat(30_000);
                LogEntry e1 = makeEntry("proxy", svc,
                        "GET /big HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + big);
                src.store().add(e1);

                LogEntry e2 = makeEntry("proxy", svc,
                        "GET /edited HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsmall");
                e2.setOriginalResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + big)));
                src.store().add(e2);

                StateIO.SaveOptions so1 = new StateIO.SaveOptions();
                so1.bodyCapBytes = 1024;
                StateIO.save(src, p1, so1);

                SuiteContext mid = new SuiteContext();
                StateIO.restore(mid, p1, StateIO.OpenMode.TRUSTED);

                StateIO.SaveOptions so2 = new StateIO.SaveOptions();
                so2.bodyCapBytes = 256;
                StateIO.save(mid, p2, so2);

                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, p2, StateIO.OpenMode.TRUSTED);
                LogEntry r1 = dst.store().all().stream().filter(e -> "/big".equals(e.requestPath())).findFirst().orElseThrow();
                LogEntry r2 = dst.store().all().stream().filter(e -> "/edited".equals(e.requestPath())).findFirst().orElseThrow();

                int r1Body = r1.response().length() - r1.response().bodyOffset();
                int r2OrigBody = r2.originalResponse().length() - r2.originalResponse().bodyOffset();
                Expect.isTrue(r1Body <= 256, "re-capped truncated response <= 256, got " + r1Body);
                Expect.isTrue(r2OrigBody <= 256, "originalResponse capped <= 256, got " + r2OrigBody);
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("P1-G/P2-C 50 matching rules share one 64 KiB response copy, queuedBytes includes requests, and capped locations stay honest", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < 50; i++) {
                Map<String, Object> spec = SimpleJson.parseObject(
                        "{\"id\":\"MATCH-" + i + "\",\"name\":\"Match " + i + "\",\"target\":\"RESPONSE_BODY\",\"regex\":\"NEEDLE\"}");
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User")));
            }
            String big = "NEEDLE " + "y".repeat(2 * 1024 * 1024);
            HttpService svc = new HttpService("big.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                LogEntry e = makeEntry("proxy", svc,
                        "GET /big HTTP/1.1\r\nHost: big.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + big);
                ctx.store().add(e);
                Expect.isTrue(eng.awaitIdle(10_000), "50 matching rules idle");
                Expect.equal(ctx.issues().size(), 50, "all 50 rules matched");
                HttpMessage firstResp = ctx.issues().get(0).response();
                int respBodyLen = firstResp.length() - firstResp.bodyOffset();
                Expect.isTrue(respBodyLen <= PassiveEngine.MAX_BRIDGED_ISSUE_BODY_BYTES,
                        "bridged response body capped at <= 64 KiB, got " + respBodyLen);
                for (Issue is : ctx.issues()) {
                    Expect.isTrue(is.response() == firstResp, "all 50 issues share one HttpMessage reference");
                }
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // Queue byte accounting includes large POST request bodies
            SuiteContext qCtx = new SuiteContext();
            CountDownLatch qEnter = new CountDownLatch(1);
            CountDownLatch qRelease = new CountDownLatch(1);
            PassiveRuleRegistry qReg = new PassiveRuleRegistry();
            qReg.register(new PassiveRule() {
                @Override public String id() { return "TEST-BLOCK"; }
                @Override public String name() { return "Block"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    qEnter.countDown();
                    try { qRelease.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    return List.of();
                }
            });
            try (PassiveEngine eng = new PassiveEngine(qCtx, qReg, 64, 8L * 1024L * 1024L)) {
                qCtx.store().add(makeEntry("proxy", svc,
                        "GET /block HTTP/1.1\r\nHost: big.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(qEnter.await(5, TimeUnit.SECONDS), "worker blocked");

                String postBody = "p".repeat(3 * 1024 * 1024);
                for (int i = 0; i < 4; i++) {
                    qCtx.store().add(makeEntry("proxy", svc,
                            "POST /upload/" + i + " HTTP/1.1\r\nHost: big.example\r\nContent-Length: " + postBody.length() + "\r\n\r\n" + postBody,
                            "HTTP/1.1 200 OK\r\n\r\nok"));
                }
                Expect.isTrue(eng.queuedBytes() >= 3L * 1024L * 1024L,
                        "queuedBytes accounts for request bodies: " + eng.queuedBytes());
                Expect.isTrue(eng.droppedCount() >= 1L, "queue byte cap dropped excess large POSTs");
                qRelease.countDown();
                Expect.isTrue(eng.awaitIdle(5000), "qCtx idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // Capped location honesty across serialization
            Issue locIssue = Issue.builder("Capped locs").low().certain().service(svc).path("/p0").build();
            for (int n = 1; n <= Issue.MAX_STORED_LOCATIONS + 25; n++) {
                locIssue.addLocation("/p" + n, null);
            }
            Expect.equal(locIssue.locationCount(), Issue.MAX_STORED_LOCATIONS, "capped count stays 100");
            Expect.isTrue(locIssue.locationsCapped(), "locationsCapped true");
            try {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (ObjectOutputStream oos = new ObjectOutputStream(baos)) { oos.writeObject(locIssue); }
                try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
                    Issue restored = (Issue) ois.readObject();
                    Expect.isTrue(restored.locationsCapped(), "locationsCapped preserved after restore");
                    restored.addLocation("/overflow-again", null);
                    Expect.equal(restored.locationCount(), Issue.MAX_STORED_LOCATIONS, "restore does not inflate count");
                    String html = Advisory.render(restored);
                    Expect.isTrue(html.contains("100+"), "Advisory displays capped 100+ count");
                    Expect.isFalse(html.contains("lists them all"), "Advisory no longer claims Settings lists all omitted locations");
                }
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("P2-B/E/F/G throwing listener keeps worker alive, rebuilt Scanner updates on reload, signature cap and policy limit", () -> {
            SuiteContext ctx = new SuiteContext();
            AtomicBoolean firstThrew = new AtomicBoolean();
            ctx.addIssueListener(new SuiteContext.IssueListener() {
                @Override public void issueAdded(Issue i) {
                    firstThrew.set(true);
                    throw new RuntimeException("boom in listener");
                }
                @Override public void issuesReloaded() {}
            });
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new OriginFixture());
            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /one HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(eng.awaitIdle(5000), "idle after throwing listener");
                Expect.isTrue(firstThrew.get(), "throwing listener was invoked");
                Expect.isTrue(eng.isRunning(), "worker thread stayed alive after throwing listener");

                ctx.store().add(makeEntry("proxy", svc,
                        "GET /two HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(eng.awaitIdle(5000), "second exchange processed cleanly");
                Expect.equal(eng.processedCount(), 2L, "both exchanges processed");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // P2-F: user stack-trace signature cap at 200 + SettingsPolicy accepts >4096 char list
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w4-sigs-");
                StringBuilder sb = new StringBuilder("{\"signatures\":[");
                for (int i = 0; i < 210; i++) {
                    if (i > 0) sb.append(',');
                    sb.append("{\"family\":\"usr-").append(i)
                            .append("\",\"label\":\"Usr ").append(i)
                            .append("\",\"regex\":\"USER_STACK_").append(i).append("\"}");
                }
                sb.append("]}");
                Files.writeString(tmp.resolve("stack-traces.json"), sb.toString(), StandardCharsets.UTF_8);
                List<String> warns = new ArrayList<>();
                List<DeclarativeRuleDefinition.StackTraceSignature> loaded =
                        DeclarativeRuleLoader.loadStackTraceSignatures(tmp, warns::add);
                Expect.isTrue(loaded.size() <= 220, "user stack signatures capped at 200 (+20 bundled), got " + loaded.size());
                Expect.isTrue(warns.stream().anyMatch(w -> w.contains("limit")), "warning emitted for signature cap");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }

            String longValidIds = "RULE_IDENTIFIER_".repeat(300) + "END";
            try {
                Method val = SettingsPolicy.class.getDeclaredMethod(
                        "validateSettingValue", String.class, String.class, boolean.class);
                val.setAccessible(true);
                val.invoke(null, "passive.disabledRules", longValidIds, false);
            } catch (Exception e) {
                throw new AssertionError("SettingsPolicy should accept valid >4096 char rule list: " + e.getMessage());
            }

            // P2-G: builtinRuleCount returns 30 cleanly without touching user rules
            Expect.equal(DefaultPassiveRules.builtinRuleCount(), 30, "builtinRuleCount is 30");

            // P2-E: rebuilt ScannerTool native page receives reload broadcast from registry
            try {
                SuiteContext uiCtx = new SuiteContext();
                PassiveRuleRegistry uiReg = DefaultPassiveRules.createDefaultRegistry();
                PassiveEngine uiEng = new PassiveEngine(uiCtx, uiReg);
                uiCtx.setPassiveEngine(uiEng);
                ScannerTool scanner = new ScannerTool();
                scanner.init(uiCtx);
                final JTable[] rebuiltTable = new JTable[1];
                SwingUtilities.invokeAndWait(() -> {
                    scanner.tabs(); // first build
                    var rebuilt = scanner.tabs(); // rebuild replaces listener binding
                    rebuiltTable[0] = findTable(rebuilt[0].component());
                });
                Expect.notNull(rebuiltTable[0], "rebuilt native table found");
                int beforeRows = rebuiltTable[0].getModel().getRowCount();
                List<PassiveRule> expanded = new ArrayList<>(uiReg.rules());
                expanded.add(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject("{\"id\":\"EXTRA-37\",\"name\":\"Extra 37\",\"target\":\"RESPONSE_HEADER\",\"regex\":\"X-Extra\"}"),
                        "User")));
                uiReg.replaceAll(expanded, uiCtx.settings());
                SwingUtilities.invokeAndWait(() -> {}); // flush EDT invokeLater
                Expect.equal(rebuiltTable[0].getModel().getRowCount(), beforeRows + 1,
                        "rebuilt Scanner page updated from registry reload broadcast");
                scanner.shutdown();
                uiEng.shutdown();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    private static LogEntry makeEntry(String tool, HttpService svc, String req, String resp) {
        LogEntry e = new LogEntry(tool, svc, new HttpMessage(Bytes.bytes(req)));
        if (resp != null) e.setResponse(new HttpMessage(Bytes.bytes(resp)));
        return e;
    }

    private static JTable findTable(Component root) {
        if (root instanceof JTable t) return t;
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                JTable found = findTable(child);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static void deleteDir(Path dir) {
        if (dir == null) return;
        try (var s = Files.walk(dir)) {
            s.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }
}
