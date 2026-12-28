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
import opensuite.analysis.rules.headers.CookieSecurityAttributesRule;
import opensuite.analysis.rules.recon.OAuthFlowLeadRule;
import opensuite.analysis.rules.recon.PassiveReflectionLeadRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.IssuesPanel;
import opensuite.ui.StateIO;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.io.File;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Regression suite covering all 7 Wave 1 P1 blockers from the architecture review:
 * redaction/report hygiene, scoped/capped project copies, atomic finding+issue persistence
 * and orphan reconciliation, dedupe severity retention/location hygiene/legacy dismissal survival,
 * bounded body allocation + queue byte budget + capped locations, regex deadlines, and
 * IssuesPanel project switching.
 */
public final class Wave1BlockersRegressionTest {

    public void run() {
        Harness.suite("Wave 1 P1 blockers regression");

        Harness.test("P1.1 sensitive markers are redacted across targetUrl, cookies, URLs, reflection, .env, and XML with Messages.NONE", () -> {
            String mAuth = "MARK_AUTH_9911";
            String mCookie2 = "MARK_COOKIE2_8822";
            String mRefl = "MARK_REFL_6644";
            String mOauth = "MARK_OAUTH_5555";
            String mEnv1 = "MARK_ENV1_4466";
            String mEnv2 = "MARK_ENV2_3377";

            // Multi-cookie + Authorization + X-API-Key
            String snip = EvidenceRef.redactSnippet(
                    "Authorization: Bearer " + mAuth + "\r\nCookie: sid=first12345; session2=" + mCookie2
                            + "\r\nX-API-Key: " + mAuth, 512);
            Expect.isFalse(snip.contains(mAuth), "auth header and x-api-key redacted");
            Expect.isFalse(snip.contains(mCookie2), "second cookie redacted");
            Expect.isTrue(snip.contains("session2="), "cookie name preserved");

            // PassiveReflectionLeadRule redacts reflected marker in snippet and targetUrl
            PassiveReflectionLeadRule reflRule = new PassiveReflectionLeadRule();
            PassiveContext reflCtx = pctx(2L, "app.example", 443, true,
                    "GET /search?q=" + mRefl + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Result: " + mRefl + "</p>");
            List<Finding> reflF = reflRule.analyze(reflCtx);
            Expect.equal(reflF.size(), 1, "reflection finding emitted");
            Expect.isFalse(reflF.get(0).targetUrl().contains(mRefl), "reflection targetUrl redacted");
            Expect.isFalse(reflF.get(0).evidence().snippet().contains(mRefl), "reflection snippet redacted");

            // OAuthFlowLeadRule redacts URL token in snippet and targetUrl
            OAuthFlowLeadRule oauthRule = new OAuthFlowLeadRule();
            PassiveContext oauthCtx = pctx(3L, "sso.example", 443, true,
                    "GET /oauth?client_id=web&redirect_uri=https://cb.example&access_token=" + mOauth + " HTTP/1.1\r\nHost: sso.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> oauthF = oauthRule.analyze(oauthCtx);
            Expect.isTrue(!oauthF.isEmpty(), "oauth findings emitted");
            for (Finding f : oauthF) {
                Expect.isFalse(f.targetUrl().contains(mOauth), "oauth targetUrl redacted");
                Expect.isFalse(f.evidence().snippet().contains(mOauth), "oauth snippet redacted");
            }

            // AX-RULE-EXP-004 (.env) redacts adjacent KEY=VALUE lines
            PassiveRule envRule = DeclarativeRuleLoader.loadBundledDeclarativeRules().stream()
                    .filter(r -> "AX-RULE-EXP-004".equals(r.id()))
                    .findFirst().orElseThrow();
            PassiveContext envCtx = pctx(4L, "cfg.example", 443, true,
                    "GET /.env HTTP/1.1\r\nHost: cfg.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDB_PASSWORD=" + mEnv1 + "\nOTHER_SECRET=" + mEnv2 + "\n");
            List<Finding> envF = envRule.analyze(envCtx);
            Expect.equal(envF.size(), 1, "env finding emitted");
            Expect.isFalse(envF.get(0).evidence().snippet().contains(mEnv1), "first env value redacted");
            Expect.isFalse(envF.get(0).evidence().snippet().contains(mEnv2), "adjacent env value redacted");

            // Report.xml omits <evidence> when both requests and responses are Messages.NONE
            Issue withEv = Issue.builder("Test issue").medium().certain()
                    .service(new HttpService("app.example", 443, true)).path("/x")
                    .evidence("RAW_EVIDENCE_MARKER_12345").build();
            Report.Options opt = new Report.Options();
            opt.requests = Report.Messages.NONE;
            opt.responses = Report.Messages.NONE;
            String xmlNone = Report.xml(List.of(withEv), opt);
            Expect.isFalse(xmlNone.contains("<evidence>"), "XML omits evidence when Messages.NONE");
            Expect.isFalse(xmlNone.contains("RAW_EVIDENCE_MARKER_12345"), "XML omits raw evidence text");

            opt.responses = Report.Messages.FULL;
            String xmlWithResp = Report.xml(List.of(withEv), opt);
            Expect.isTrue(xmlWithResp.contains("<evidence>"), "XML includes evidence when messages enabled");
        });

        Harness.test("P1.2 scoped and body-capped project copy filters folded locations and caps issue responses", () -> {
            Path tmpDir = null;
            try {
                tmpDir = Files.createTempDirectory("axiom-w1-scope-");
                File proj = tmpDir.resolve("copy.osuite").toFile();
                SuiteContext src = new SuiteContext();
                HttpService svc = new HttpService("app.example", 443, true);
                src.scope().includeUrl(svc, "/public", false);

                String bigBody = "A".repeat(30_000);
                HttpMessage req = new HttpMessage(Bytes.bytes("GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n"));
                HttpMessage resp = new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + bigBody.length() + "\r\n\r\n" + bigBody));
                LogEntry entry = new LogEntry("proxy", svc, req);
                entry.setResponse(resp);
                src.store().add(entry);

                Issue issue = Issue.builder("Missing Strict-Transport-Security Header")
                        .low().certain().service(svc).path("/public")
                        .request(req.copy()).response(resp.copy()).build();
                issue.addLocation("/private", null);
                src.addIssue(issue);

                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                so.bodyCapBytes = 256;
                StateIO.save(src, proj, so);

                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, proj, StateIO.OpenMode.TRUSTED);
                Expect.equal(dst.issues().size(), 1, "in-scope issue restored");
                Issue restored = dst.issues().get(0);
                Expect.isFalse(restored.locations().stream().anyMatch(l -> l.contains("/private")),
                        "out-of-scope folded location removed: " + restored.locations());
                int restoredBodyLen = restored.response().length() - restored.response().bodyOffset();
                Expect.isTrue(restoredBodyLen <= 256, "issue response body capped at <=256 bytes, got " + restoredBodyLen);
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmpDir);
            }
        });

        Harness.test("P1.3 orphan passive finding is reconciled into a visible issue on restore", () -> {
            SuiteContext ctx = new SuiteContext();
            EvidenceRef ev = EvidenceRef.of(1L, EvidenceSection.RESPONSE_HEADER, 0, 10, 1, 1, "HTTP/1.1 200 OK");
            Finding f = new Finding("AX-PASSIVE-HSTS-001", "Missing Strict-Transport-Security Header",
                    FindingSeverity.LOW, FindingConfidence.CERTAIN,
                    "https://app.example/public", "app.example", 443, true, "/public",
                    "Missing HSTS", "Enable HSTS",
                    "AX-PASSIVE-HSTS-001|https://app.example:443/|missing strict-transport-security header",
                    TriageState.OPEN, ev, ProvenanceSource.PROXY, System.currentTimeMillis());
            // Restore with 1 Finding and 0 Issues (simulates crash/save mid-publish on old code).
            ctx.restoreSessionIssuesAndFindings(List.of(), List.of(f));
            Expect.equal(ctx.passiveFindings().size(), 1, "1 passive finding restored");
            Expect.equal(ctx.issues().size(), 1, "orphaned finding reconciled into 1 visible issue");
            Expect.equal(ctx.issues().get(0).passiveDedupeKey(), f.dedupeKey(), "reconciled issue matches key");

            // Paired snapshot matches
            SuiteContext.IssueAndPassiveSnapshot snap = ctx.snapshotIssuesAndPassive();
            Expect.equal(snap.issues().size(), snap.passiveFindings().size(), "snapshot counts match");
        });

        Harness.test("P1.4 cookie dedupe keeps highest severity, HSTS avoids duplicate location, and legacy FP survives replay", () -> {
            // (a) Preference cookie (INFO) followed by session cookie (MEDIUM) retains MEDIUM
            SuiteContext c1 = new SuiteContext();
            PassiveRuleRegistry reg1 = new PassiveRuleRegistry();
            reg1.register(new CookieSecurityAttributesRule());
            try (PassiveEngine eng = new PassiveEngine(c1, reg1)) {
                LogEntry e1 = new LogEntry("proxy", new HttpService("app.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /prefs HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                e1.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: theme=dark; Path=/\r\n\r\nok")));
                c1.store().add(e1);
                Expect.isTrue(eng.awaitIdle(5000), "idle 1");

                LogEntry e2 = new LogEntry("proxy", new HttpService("app.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /login HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                e2.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=abc123; Path=/\r\n\r\nok")));
                c1.store().add(e2);
                Expect.isTrue(eng.awaitIdle(5000), "idle 2");

                Expect.equal(c1.issues().size(), 1, "single origin-deduped cookie issue");
                Issue merged = c1.issues().get(0);
                Expect.equal(merged.severity(), Issue.Severity.MEDIUM, "upgraded to MEDIUM severity");
                Expect.isTrue(merged.detail().contains("JSESSIONID"), "detail reflects higher-severity session cookie");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // (b) OriginFixture repeated on /public keeps locationCount == 1 (no [missing-hsts] duplicate)
            SuiteContext c2 = new SuiteContext();
            PassiveRuleRegistry reg2 = new PassiveRuleRegistry();
            reg2.register(new OriginFixture());
            try (PassiveEngine eng = new PassiveEngine(c2, reg2)) {
                for (int i = 0; i < 2; i++) {
                    LogEntry e = new LogEntry("proxy", new HttpService("app.example", 443, true),
                            new HttpMessage(Bytes.bytes("GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok")));
                    c2.store().add(e);
                }
                Expect.isTrue(eng.awaitIdle(5000), "idle hsts");
                Expect.equal(c2.issues().size(), 1, "one HSTS issue");
                Expect.equal(c2.issues().get(0).locationCount(), 1, "no fake [missing-hsts] duplicate location: " + c2.issues().get(0).locations());
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // (c) Legacy base-branch false-positive HSTS finding survives replay under canonicalized key
            SuiteContext c3 = new SuiteContext();
            PassiveRuleRegistry reg3 = new PassiveRuleRegistry();
            reg3.register(new OriginFixture());
            String legacyKey = "AX-PASSIVE-HSTS-001|https://app.example:443/public|missing-hsts";
            EvidenceRef ev = EvidenceRef.of(1L, EvidenceSection.RESPONSE_HEADER, 0, 10, 1, 1, "HTTP/1.1 200 OK");
            Finding legacyFinding = new Finding("AX-PASSIVE-HSTS-001", "Strict-Transport-Security Header Missing",
                    FindingSeverity.LOW, FindingConfidence.CERTAIN,
                    "https://app.example/public", "app.example", 443, true, "/public",
                    "Missing HSTS", "Enable HSTS", legacyKey, TriageState.FALSE_POSITIVE,
                    ev, ProvenanceSource.PROXY, System.currentTimeMillis());
            Issue legacyIssue = Issue.builder("Strict-Transport-Security Header Missing")
                    .low().certain().service(new HttpService("app.example", 443, true)).path("/public").build();
            legacyIssue.setPassiveProvenance("AX-PASSIVE-HSTS-001", 1L, "Response Header", true, 0, 10, 1, 1, legacyKey);
            legacyIssue.setTriageState(TriageState.FALSE_POSITIVE.name());
            c3.restoreSessionIssuesAndFindings(List.of(legacyIssue), List.of(legacyFinding));

            try (PassiveEngine eng = new PassiveEngine(c3, reg3)) {
                LogEntry replay = new LogEntry("proxy", new HttpService("app.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                replay.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok")));
                c3.store().add(replay);
                Expect.isTrue(eng.awaitIdle(5000), "idle replay");
                Expect.equal(c3.issues().size(), 1, "legacy FP not duplicated on replay");
                Expect.isTrue(c3.issues().get(0).falsePositive(), "legacy FP dismissal preserved");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("P1.5 50 declarative rules share bounded body view and Issue caps stored locations cleanly", () -> {
            String big = "x".repeat(2 * 1024 * 1024);
            PassiveContext ctx = pctx(50L, "big.example", 443, true,
                    "GET /big HTTP/1.1\r\nHost: big.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + big);
            String s1 = ctx.responseBodyTextBounded(256 * 1024);
            String s2 = ctx.responseBodyTextBounded(256 * 1024);
            Expect.isTrue(s1 == s2, "bounded 256 KiB view is cached and shared");

            List<PassiveRule> rules = new ArrayList<>();
            for (int i = 0; i < 50; i++) {
                Map<String, Object> spec = SimpleJson.parseObject(
                        "{\"id\":\"BENCH-" + i + "\",\"name\":\"Bench " + i + "\",\"target\":\"RESPONSE_BODY\",\"regex\":\"__NEVER_MATCH_" + i + "__\"}");
                rules.add(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User")));
            }
            long before = allocatedBytes();
            for (PassiveRule r : rules) {
                Expect.equal(r.analyze(ctx).size(), 0, "no match");
            }
            long delta = allocatedBytes() - before;
            if (before >= 0) {
                Expect.isTrue(delta < 16L * 1024L * 1024L, "allocation far below 112 MiB: " + delta);
            }

            // Issue location cap
            Issue i = Issue.builder("Many locs").low().certain()
                    .service(new HttpService("app.example", 443, true)).path("/p0").build();
            for (int n = 1; n <= Issue.MAX_STORED_LOCATIONS + 50; n++) {
                i.addLocation("/p" + n, null);
            }
            Expect.equal(i.locations().size(), Issue.MAX_STORED_LOCATIONS, "stored locations capped");
            Expect.equal(i.locationCount(), Issue.MAX_STORED_LOCATIONS, "locationCount matches stored entries");
            Expect.isTrue(i.locationsCapped(), "locationsCapped flag set past cap");
            for (int r = 0; r < 20; r++) {
                i.addLocation("/p" + (Issue.MAX_STORED_LOCATIONS + 50), null);
            }
            Expect.equal(i.locationCount(), Issue.MAX_STORED_LOCATIONS, "repeated overflow locations do not inflate count");
        });

        Harness.test("P1.6 backtracking declarative regex terminates promptly under DeadlineText", () -> {
            Map<String, Object> spec = SimpleJson.parseObject(
                    "{\"id\":\"REDOS-TEST\",\"name\":\"Slow Pattern\",\"target\":\"RESPONSE_BODY\",\"regex\":\"(a+)+$\"}");
            DeclarativeRule rule = new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User"));
            PassiveContext ctx = pctx(60L, "slow.example", 443, true,
                    "GET / HTTP/1.1\r\nHost: slow.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + "a".repeat(40) + "!");
            long t0 = System.nanoTime();
            List<Finding> out = rule.analyze(ctx);
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            Expect.equal(out.size(), 0, "timed-out regex produces no match");
            Expect.isTrue(elapsedMs < 1000L, "regex stopped well under 1s, took " + elapsedMs + "ms");
        });

        Harness.test("P1.7 IssuesPanel updates immediately on project replacement even when hidden", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    SuiteContext ctx = new SuiteContext();
                    Issue projA = Issue.builder("Project A Issue").high().certain()
                            .service(new HttpService("a.example", 443, true)).path("/a").build();
                    ctx.addIssue(projA);

                    IssuesPanel panel = new IssuesPanel(ctx);
                    JTable tbl = findTable(panel);
                    Expect.notNull(tbl, "IssuesPanel table found");
                    Expect.equal(tbl.getModel().getRowCount(), 1, "initially shows Project A");
                    Expect.equal(tbl.getModel().getValueAt(0, 2), "Project A Issue", "row 0 is Project A");

                    // Replace project while panel is NOT showing
                    Issue projB = Issue.builder("Project B Issue").low().certain()
                            .service(new HttpService("b.example", 443, true)).path("/b").build();
                    ctx.restoreSessionIssuesAndFindings(List.of(projB), List.of());

                    Expect.equal(tbl.getModel().getRowCount(), 1, "still 1 row after project switch");
                    Expect.equal(tbl.getModel().getValueAt(0, 2), "Project B Issue", "row 0 replaced with Project B");
                });
            } catch (Exception ex) {
                throw new AssertionError(ex);
            }
        });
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

    private static long allocatedBytes() {
        var bean = ManagementFactory.getThreadMXBean();
        if (bean instanceof com.sun.management.ThreadMXBean sunBean && sunBean.isThreadAllocatedMemorySupported()) {
            return sunBean.getCurrentThreadAllocatedBytes();
        }
        return -1L;
    }

    private static PassiveContext pctx(long id, String host, int port, boolean secure, String req, String resp) {
        return PassiveContext.of(id, ProvenanceSource.PROXY, host, port, secure, true,
                Bytes.bytes(req), resp == null ? new byte[0] : Bytes.bytes(resp));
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
