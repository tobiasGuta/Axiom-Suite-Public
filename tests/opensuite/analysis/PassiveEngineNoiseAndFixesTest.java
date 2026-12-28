package opensuite.analysis;

import opensuite.testkit.SyntheticValues;
import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.TriageState;
import opensuite.analysis.OriginFixture;
import opensuite.analysis.rules.cors.CsrfMissingTokenRule;
import opensuite.analysis.rules.cors.OpenRedirectRule;
import opensuite.analysis.rules.disclosure.VersionBannerDisclosureRule;
import opensuite.analysis.rules.secrets.InsecureJwtRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.Scope;
import opensuite.core.ScanTask;
import opensuite.core.SuiteContext;
import opensuite.dashboard.DashboardTool;
import opensuite.scanner.ScannerTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Advisory;
import opensuite.ui.IssuesPanel;

import javax.swing.JButton;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;

/**
 * Regression suite covering Phase 1 &amp; Phase 2 scan-engine fixes:
 * responseForScanning(), gzip decoding, 101/binary skips, empty-scope exclude
 * enforcement, passive.inScopeOnly, origin dedupe + addLocation(), PassiveProfile
 * settings persistence, 4-state triage sync, Advisory hints, and ScannerTool UI.
 */
public final class PassiveEngineNoiseAndFixesTest {

    public void run() {
        Harness.suite("passive engine noise fixes, profiles & triage (P1/P2)");

        Harness.test("PassiveEngine scans responseForScanning() original headers, not stripped proxy response", () -> {
            SuiteContext ctx = new SuiteContext();
            try (PassiveEngine engine = PassiveEngine.createDefault(ctx)) {
                HttpService svc = new HttpService("secure.example", 443, true);
                HttpMessage req = new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: secure.example\r\n\r\n"));
                HttpMessage original = new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\n"
                                + "Content-Type: text/html\r\n"
                                + "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
                                + "Content-Security-Policy: default-src 'self'\r\n"
                                + "X-Content-Type-Options: nosniff\r\n\r\n<html>ok</html>"));
                HttpMessage stripped = new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>ok</html>"));
                LogEntry e = new LogEntry("proxy", svc, req);
                e.setOriginalResponse(original);
                e.setResponse(stripped);
                ctx.store().add(e);
                Expect.isTrue(engine.awaitIdle(5000), "engine finished");
                Expect.equal(ctx.passiveFindings().size(), 0,
                        "zero false missing-header findings when server originally sent security headers");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("PassiveEngine decodes gzip-compressed response bodies when unpackGzip is disabled", () -> {
            SuiteContext ctx = new SuiteContext();
            try (PassiveEngine engine = PassiveEngine.createDefault(ctx)) {
                byte[] plain = "Traceback (most recent call last):\n  File \"/app/main.py\", line 12, in run\nValueError: boom"
                        .getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream gz = new ByteArrayOutputStream();
                try (GZIPOutputStream out = new GZIPOutputStream(gz)) { out.write(plain); }
                byte[] head = ("HTTP/1.1 500 Internal Server Error\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Content-Encoding: gzip\r\n"
                        + "Content-Length: " + gz.size() + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
                LogEntry e = new LogEntry("proxy", new HttpService("gz.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /fail HTTP/1.1\r\nHost: gz.example\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.concat(head, gz.toByteArray())));
                ctx.store().add(e);
                Expect.isTrue(engine.awaitIdle(5000), "engine finished gzip exchange");
                Expect.isTrue(ctx.passiveFindings().stream()
                        .anyMatch(f -> "AX-PASSIVE-DISC-001".equals(f.ruleId())),
                        "stack trace inside gzip response detected");
            } catch (Exception ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("PassiveEngine skips 101 upgrades and omits binary response bodies", () -> {
            SuiteContext ctx = new SuiteContext();
            try (PassiveEngine engine = PassiveEngine.createDefault(ctx)) {
                LogEntry ws = new LogEntry("proxy", new HttpService("ws.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /ws HTTP/1.1\r\nHost: ws.example\r\n\r\n")));
                ws.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 101 Switching Protocols\r\n\r\n")));
                ctx.store().add(ws);

                LogEntry png = new LogEntry("proxy", new HttpService("img.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /logo.png HTTP/1.1\r\nHost: img.example\r\n\r\n")));
                png.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n"
                                + SyntheticValues.accessId() + " Traceback (most recent call last):")));
                ctx.store().add(png);

                Expect.isTrue(engine.awaitIdle(5000), "engine finished");
                Expect.isTrue(ctx.passiveFindings().stream()
                        .noneMatch(f -> "AX-PASSIVE-SEC-001".equals(f.ruleId()) || "AX-PASSIVE-DISC-001".equals(f.ruleId())),
                        "body rules skipped on binary image/png response");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("empty scope still honors exclude rules and passive.inScopeOnly setting", () -> {
            SuiteContext ctx = new SuiteContext();
            ctx.scope().excludeUrl(new HttpService("cdn.noisy.test", 443, true), "/", true);
            Scope.Decision excluded = ctx.evaluateScope(
                    Scope.Operation.PASSIVE_COLLECTION, new HttpService("cdn.noisy.test", 443, true), "/app.js");
            Expect.isFalse(excluded.allowed(), "exclude rule honored even when include scope is empty");

            Scope.Decision other = ctx.evaluateScope(
                    Scope.Operation.PASSIVE_COLLECTION, new HttpService("app.target.test", 443, true), "/");
            Expect.isTrue(other.allowed(), "non-excluded host still allowed on empty include scope");

            try (PassiveEngine engine = PassiveEngine.createDefault(ctx)) {
                ctx.settings().setBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, true);
                LogEntry e = new LogEntry("proxy", new HttpService("app.target.test", 443, true),
                        new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: app.target.test\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\nok")));
                ctx.store().add(e);
                Expect.isTrue(engine.awaitIdle(5000), "engine idle");
                Expect.equal(ctx.passiveFindings().size(), 0,
                        "passive.inScopeOnly=true stays silent when no Target Scope include rule exists");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            } finally {
                ctx.settings().remove(PassiveProfile.SETTING_IN_SCOPE_ONLY);
            }
        });

        Harness.test("origin-deduped rules accumulate affected locations on duplicate hits", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new OriginFixture());
            reg.register(new VersionBannerDisclosureRule());
            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                for (String path : List.of("/one", "/two", "/three")) {
                    LogEntry e = new LogEntry("proxy", new HttpService("dedupe.test", 443, true),
                            new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: dedupe.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\nok")));
                    ctx.store().add(e);
                }
                Expect.isTrue(engine.awaitIdle(5000), "engine idle");
                Expect.equal(ctx.passiveFindings().size(), 2, "1 HSTS + 1 Server banner for whole origin");
                for (Issue is : ctx.issues()) {
                    Expect.equal(is.locationCount(), 3, "issue accumulated all 3 paths: " + is.locations());
                }
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("Generic DedupeScope canonicalizes CSRF forms, JWT carriers, parameters, and custom rules", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new CsrfMissingTokenRule());
            reg.register(new InsecureJwtRule());
            reg.register(new OpenRedirectRule());
            reg.register(new PassiveRule() {
                @Override public String id() { return "AX-CUSTOM-DEDUPE-TEST"; }
                @Override public String name() { return "Custom Duplicate Signal"; }
                @Override public String category() { return "Custom"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.LOW; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    if (!"/custom".equals(pctx.path())) return List.of();
                    EvidenceRef ev = EvidenceRef.of(pctx.exchangeId(), EvidenceSection.RESPONSE_HEADER, 0, 1, 1, 1, "X");
                    return List.of(
                            Finding.builder(id(), pctx, ev).title("Same Custom Title").severity(FindingSeverity.LOW)
                                    .confidence(FindingConfidence.FIRM)
                                    .dedupeKey(Finding.buildDedupeKey(id(), pctx.host(), pctx.port(), pctx.secure(), pctx.path(), "hidden-a"))
                                    .build(),
                            Finding.builder(id(), pctx, ev).title("Same Custom Title").severity(FindingSeverity.LOW)
                                    .confidence(FindingConfidence.FIRM)
                                    .dedupeKey(Finding.buildDedupeKey(id(), pctx.host(), pctx.port(), pctx.secure(), pctx.path(), "hidden-b"))
                                    .build());
                }
            });

            String hsJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln";
            String noneJwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.";
            String profileHtml = "<html><body>"
                    + "<form method=\"post\" action=\"./profile\"><input name=\"email\"></form>"
                    + "<form method=\"post\" action=\"./profile/image/file\" enctype=\"multipart/form-data\"></form>"
                    + "<form method=\"post\" action=\"./profile/image/url\"><input name=\"imageUrl\"></form>"
                    + "</body></html>";

            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                // 3 POST forms on /profile -> 1 CSRF finding with 3 affected locations
                LogEntry csrfEntry = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /profile HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nCookie: sid=abc\r\n\r\n")));
                csrfEntry.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=abc\r\n\r\n" + profileHtml)));
                ctx.store().add(csrfEntry);

                // Both Authorization: Bearer AND Cookie: token with plaintext JWT -> 1 finding; alg:none -> distinct title
                LogEntry jwtEntry = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /rest/user/whoami HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
                                + "Authorization: Bearer " + hsJwt + "\r\n"
                                + "Cookie: token=" + hsJwt + "\r\n\r\n")));
                jwtEntry.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                ctx.store().add(jwtEntry);

                LogEntry jwtAsset = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /assets/logo.png HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
                                + "Cookie: token=" + hsJwt + "\r\n\r\n")));
                jwtAsset.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                ctx.store().add(jwtAsset);

                LogEntry algNoneEntry = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /admin HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n"
                                + "Authorization: Bearer " + noneJwt + "\r\n\r\n")));
                algNoneEntry.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                ctx.store().add(algNoneEntry);

                // PARAMETER-scoped OpenRedirectRule with 2 distinct redirect params -> 2 findings with param populated
                LogEntry redir1 = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /go?next=https://evil.example/1 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n")));
                redir1.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 302 Found\r\nLocation: https://evil.example/1\r\n\r\n")));
                ctx.store().add(redir1);

                LogEntry redir2 = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /go?return=https://evil.example/2 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n")));
                redir2.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 302 Found\r\nLocation: https://evil.example/2\r\n\r\n")));
                ctx.store().add(redir2);

                // Custom non-builtin rule emitting hidden-a & hidden-b with same title/path -> 1 finding, 2 locations
                LogEntry customEntry = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /custom HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n")));
                customEntry.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                ctx.store().add(customEntry);

                Expect.isTrue(engine.awaitIdle(5000), "engine idle");

                List<Issue> csrfIssues = ctx.issues().stream()
                        .filter(i -> CsrfMissingTokenRule.RULE_ID.equals(i.ruleId())).toList();
                Expect.equal(csrfIssues.size(), 1, "3 POST forms on /profile collapse to 1 CSRF issue");
                Expect.equal(csrfIssues.get(0).locationCount(), 3, "CSRF issue preserves all 3 form variants");

                List<Issue> jwtIssues = ctx.issues().stream()
                        .filter(i -> InsecureJwtRule.RULE_ID.equals(i.ruleId())).toList();
                Expect.equal(jwtIssues.size(), 1, "only the unsigned token remains");

                List<Issue> redirIssues = ctx.issues().stream()
                        .filter(i -> OpenRedirectRule.RULE_ID.equals(i.ruleId())).toList();
                Expect.equal(redirIssues.size(), 2, "distinct redirect parameters stay separate");
                Expect.isTrue(redirIssues.stream().allMatch(i -> i.param() != null && !i.param().isBlank()),
                        "OpenRedirectRule populates Issue.param() insertion point");

                List<Issue> customIssues = ctx.issues().stream()
                        .filter(i -> "AX-CUSTOM-DEDUPE-TEST".equals(i.ruleId())).toList();
                Expect.equal(customIssues.size(), 1, "custom rule duplicates automatically collapsed");
                Expect.equal(customIssues.get(0).locationCount(), 2, "custom rule preserves both hidden variants");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("PassiveProfile pentest/compliance/custom persist via Settings and toggle rules cleanly", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
                reg.bindSettings(ctx.settings());
                Expect.equal(reg.profile(), PassiveProfile.PENTEST, "default bound profile is pentest");
                Expect.isFalse(reg.isEnabled(VersionBannerDisclosureRule.RULE_ID), "Banner hygiene rule disabled in pentest profile");
                Expect.isFalse(reg.isEnabled(VersionBannerDisclosureRule.RULE_ID), "VersionBanner disabled in pentest profile");
                Expect.isTrue(reg.isEnabled("AX-PASSIVE-SEC-001"), "Secrets rule enabled in pentest profile");
                Expect.isTrue(reg.isEnabled("AX-PASSIVE-CORS-001"), "CORS lead rule enabled in pentest profile");

                // Custom toggle persists across fresh registry binding
                reg.setEnabled(VersionBannerDisclosureRule.RULE_ID, true);
                reg.setEnabled("AX-PASSIVE-CORS-001", false);
                reg.saveToSettings(ctx.settings());

                PassiveRuleRegistry reloaded = DefaultPassiveRules.createDefaultRegistry();
                reloaded.bindSettings(ctx.settings());
                Expect.equal(reloaded.profile(), PassiveProfile.CUSTOM, "reloaded custom profile");
                Expect.isTrue(reloaded.isEnabled(VersionBannerDisclosureRule.RULE_ID), "re-enabled banner persisted");
                Expect.isFalse(reloaded.isEnabled("AX-PASSIVE-CORS-001"), "disabled CORS persisted");

                reloaded.applyProfile(PassiveProfile.COMPLIANCE);
                Expect.equal(reloaded.enabledCount(), reloaded.size(), "compliance enables all rules");
            } finally {
                ctx.settings().remove(PassiveProfile.SETTING_PROFILE);
                ctx.settings().remove(PassiveProfile.SETTING_DISABLED_RULES);
                ctx.settings().remove(PassiveProfile.SETTING_ENABLED_RULES);
            }
        });

        Harness.test("4-state TriageState syncs between Issue and SuiteContext and renders in Advisory", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new OriginFixture());
            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                AtomicInteger issueUpdatedEvents = new AtomicInteger();
                ctx.addIssueListener(new SuiteContext.IssueListener() {
                    @Override public void issueAdded(Issue i) {}
                    @Override public void issueUpdated(Issue i) { issueUpdatedEvents.incrementAndGet(); }
                });

                LogEntry e = new LogEntry("proxy", new HttpService("triage.test", 443, true),
                        new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: triage.test\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                ctx.store().add(e);
                Expect.isTrue(engine.awaitIdle(5000), "engine idle");
                Finding f = ctx.passiveFindings().get(0);
                Issue is = ctx.issues().get(0);
                int beforeUpdate = issueUpdatedEvents.get();

                ctx.updatePassiveFindingTriage(f.dedupeKey(), TriageState.SUPPRESSED);
                Expect.equal(ctx.passiveFindings().get(0).triageState(), TriageState.SUPPRESSED, "finding suppressed");
                Expect.equal(is.triageState(), "SUPPRESSED", "bridged issue synced to SUPPRESSED");
                Expect.isTrue(issueUpdatedEvents.get() > beforeUpdate, "IssueListener.issueUpdated fired on triage sync");
                Expect.isTrue(is.isDismissed(), "suppressed issue marked dismissed");
                Expect.equal(is.rank(), 13, "suppressed issue sorts after active findings");
                is.setTestHint("Verify via curl -I");
                String html = Advisory.render(is);
                Expect.isTrue(html.contains("Suppressed"), "Advisory displays Suppressed triage");
                Expect.isTrue(html.contains("Manual testing hint"), "Advisory displays Manual testing hint");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("Dashboard live audit badges and Summary table stay aligned for LEAD findings and dismissals", () -> {
            SuiteContext ctx = new SuiteContext();
            DashboardTool[] holder = new DashboardTool[1];
            try {
                SwingUtilities.invokeAndWait(() -> {
                    DashboardTool dt = new DashboardTool();
                    dt.init(ctx);
                    holder[0] = dt;
                });
                DashboardTool dt = holder[0];
                ScanTask liveAudit = null;
                for (ScanTask t : ctx.tasks()) {
                    if (t.type() == ScanTask.Type.LIVE_PASSIVE && t.title().startsWith("Live audit")) {
                        liveAudit = t;
                        break;
                    }
                }
                Expect.notNull(liveAudit, "DashboardTool created Live audit task");

                LogEntry e = new LogEntry("proxy", new HttpService("127.0.0.1", 3000, false),
                        new HttpMessage(Bytes.bytes("GET /go?next=https://other.example/1 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 302 Found\r\nLocation: https://other.example/1\r\n\r\n")));
                ctx.store().add(e);

                PassiveEngine engine = ctx.passiveEngine();
                Expect.notNull(engine, "DashboardTool started native PassiveEngine");
                Expect.isTrue(engine.awaitIdle(5000), "native passive engine idle");
                Finding lead = ctx.passiveFindings().stream()
                        .filter(f -> OpenRedirectRule.RULE_ID.equals(f.ruleId())).findFirst().orElseThrow();
                Expect.equal(ctx.issues().stream().filter(i -> !i.isInventory()).count(), 1L, "one review item");
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> i.isLead()
                        && lead.ruleId().equals(i.ruleId())), "bridged issue has LEAD kind");

                final ScanTask taskRef = liveAudit;
                Expect.isTrue(awaitCondition(() -> {
                    int[] rows = { -1 };
                    try {
                        SwingUtilities.invokeAndWait(() -> {
                            JTable st = dt.canonicalView().summaryTable();
                            rows[0] = st == null ? -1 : st.getRowCount();
                        });
                    } catch (Exception ex) {
                        return false;
                    }
                    return taskRef.low() == 1 && rows[0] == 1;
                }, 4000), "live audit low badge (1) matches summary table row count (1) for LEAD");

                Expect.isTrue(ctx.updatePassiveFindingTriage(lead.dedupeKey(), TriageState.SUPPRESSED),
                        "suppressing LEAD finding succeeds");

                Expect.isTrue(awaitCondition(() -> {
                    int[] rows = { -1 };
                    try {
                        SwingUtilities.invokeAndWait(() -> {
                            JTable st = dt.canonicalView().summaryTable();
                            rows[0] = st == null ? -1 : st.getRowCount();
                        });
                    } catch (Exception ex) {
                        return false;
                    }
                    return taskRef.low() == 0 && rows[0] == 0;
                }, 4000), "dismissed LEAD drops live audit low badge (0) and summary table row count (0)");
            } catch (Exception ex) {
                throw new AssertionError(ex);
            } finally {
                PassiveEngine engine = ctx.passiveEngine();
                if (engine != null) engine.close();
                if (holder[0] != null) {
                    try {
                        SwingUtilities.invokeAndWait(holder[0]::shutdown);
                    } catch (Exception ignored) {}
                }
            }
        });

        Harness.test("ScannerTool exposes native passive tab first and IssuesPanel filter button has active listeners", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    SuiteContext ctx = new SuiteContext();
                    ScannerTool scanner = new ScannerTool();
                    scanner.init(ctx);
                    var tabs = scanner.tabs();
                    Expect.equal(tabs.length, 1, "only native passive is available");
                    Expect.equal(tabs[0].title(), "native passive", "native passive tab is first");

                    IssuesPanel ip = new IssuesPanel(ctx);
                    JButton filterBtn = findButtonStartingWith(ip, "Filter:");
                    Expect.notNull(filterBtn, "IssuesPanel has Filter button");
                    Expect.isTrue(filterBtn.getActionListeners().length > 0,
                            "IssuesPanel Filter button is wired with ActionListener");
                });
            } catch (Exception ex) {
                throw new AssertionError(ex);
            }
        });
    }

    private static boolean awaitCondition(java.util.function.BooleanSupplier cond, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (cond.getAsBoolean()) return true;
            try { Thread.sleep(50); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
        }
        return cond.getAsBoolean();
    }

    private static JButton findButtonStartingWith(Component root, String prefix) {
        if (root instanceof JButton b && b.getText() != null && b.getText().startsWith(prefix)) return b;
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                JButton hit = findButtonStartingWith(child, prefix);
                if (hit != null) return hit;
            }
        }
        return null;
    }
}
