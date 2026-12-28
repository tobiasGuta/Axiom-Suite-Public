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
import opensuite.analysis.declarative.SimpleJson;
import opensuite.analysis.rules.cors.CsrfMissingTokenRule;
import opensuite.analysis.rules.recon.JsAttackSurfaceRule;
import opensuite.analysis.rules.recon.PassiveReflectionLeadRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsPolicy;
import opensuite.ui.StateIO;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Regression suite covering every Astra Round 3 finding (P1-1..P1-4, P2-1..P2-7).
 */
public final class Wave5SignOffTest {

    public void run() {
        Harness.suite("Wave 5 Round 3 sign-off regression");

        Harness.test("P1-1 URL userinfo credentials never leak into detail, evidence, or XML with Messages.NONE", () -> {
            String secret = "USERINFO_SECRET_9911";
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new JsAttackSurfaceRule());
            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                LogEntry e = makeEntry("proxy", svc,
                        "GET /app.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n"
                                + "SourceMap: https://dev:" + secret + "@cdn.example/app.js.map?sig=123\r\n\r\n"
                                + "console.log(1);");
                ctx.store().add(e);
                Expect.isTrue(eng.awaitIdle(5000), "idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), 1, "source map issue emitted");
            Report.Options opt = new Report.Options();
            opt.requests = Report.Messages.NONE;
            opt.responses = Report.Messages.NONE;
            String xml = Report.xml(ctx.issues(), opt);
            Issue is = ctx.issues().get(0);
            Expect.isFalse(is.detail().contains(secret), "detail redacted userinfo");
            Expect.isFalse(is.evidence().contains(secret), "evidence redacted userinfo");
            Expect.isFalse(xml.contains(secret), "XML redacted userinfo");
        });

        Harness.test("P1-2 snippet-boundary, overlapping prefix, escaped form action, fragment-only Location, and multiline declarative redaction", () -> {
            // 1. Clipped tail reflection secret
            String clippedTail = "TAIL_SECRET_8822";
            String longSecret = "K".repeat(28) + clippedTail;
            PassiveReflectionLeadRule refl = new PassiveReflectionLeadRule();
            PassiveContext cClip = pctx(1L,
                    "GET /s?q=helloWorld&tok=" + longSecret + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>helloWorld " + longSecret + "</p>");
            List<Finding> fClip = refl.analyze(cClip);
            Finding qClip = fClip.stream().filter(f -> f.dedupeKey().endsWith("|q")).findFirst().orElseThrow();
            Expect.isFalse(qClip.evidence().snippet().contains(clippedTail), "clipped secret suffix masked: " + qClip.evidence().snippet());

            // 2. Overlapping shared prefix
            String overlapSuffix = "OVERLAP_SECRET_7733";
            String overlapFull = "sharedVal" + overlapSuffix;
            PassiveContext cOverlap = pctx(2L,
                    "GET /s?a=sharedVal&b=" + overlapFull + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>" + overlapFull + "</p>");
            List<Finding> fOverlap = refl.analyze(cOverlap);
            for (Finding f : fOverlap) {
                Expect.isFalse(f.evidence().snippet().contains(overlapSuffix), "overlapping suffix masked: " + f.evidence().snippet());
            }

            // 3. HTML-escaped query separators in CSRF form action
            String escSecret = "ESCAPED_CSRF_6644";
            CsrfMissingTokenRule csrf = new CsrfMissingTokenRule();
            PassiveContext cCsrf = pctx(3L,
                    "GET /acct HTTP/1.1\r\nHost: app.example\r\nCookie: sid=sess12345\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<form method=\"POST\" action=\"/save&#63;tok=" + escSecret + "&amp;m=1\"><input name=\"x\"></form>");
            List<Finding> fCsrf = csrf.analyze(cCsrf);
            Expect.equal(fCsrf.size(), 1, "CSRF finding emitted");
            Expect.isFalse(fCsrf.get(0).detail().contains(escSecret), "escaped action redacted in detail");
            Expect.isFalse(fCsrf.get(0).evidence().snippet().contains(escSecret), "escaped action redacted in snippet");
            Expect.isFalse(fCsrf.get(0).dedupeKey().contains(escSecret), "escaped action redacted in dedupeKey");

            // 4. Fragment-only Location token
            String fragSecret = "FRAG_TOK_5555";
            String fragOut = EvidenceRef.redactSnippet("Location: #access_token=" + fragSecret, 512);
            Expect.isFalse(fragOut.contains(fragSecret), "fragment-only Location token redacted: " + fragOut);

            // 5. Declarative redact=true rule needing preceding-line context fails closed
            String decSecret = "DEC_CTX_4466";
            Map<String, Object> spec = SimpleJson.parseObject(
                    "{\"id\":\"CTX-REDACT-1\",\"name\":\"Ctx Secret\",\"target\":\"RESPONSE_BODY\","
                            + "\"regex\":\"(?s)CTX_HEADER\\\\nSECRET=([A-Z0-9_]+)\",\"redact\":true}");
            DeclarativeRule dec = new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User"));
            PassiveContext cDec = pctx(5L,
                    "GET /cfg HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nCTX_HEADER\nSECRET=" + decSecret + "\n");
            List<Finding> fDec = dec.analyze(cDec);
            Expect.equal(fDec.size(), 1, "declarative ctx finding emitted");
            Expect.isFalse(fDec.get(0).evidence().snippet().contains(decSecret),
                    "multiline declarative redacted match never leaks raw marker: " + fDec.get(0).evidence().snippet());
        });

        Harness.test("P1-3 scoped export strips excluded originalRequest from edited in-scope exchange", () -> {
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w5-origreq-");
                File proj = tmp.resolve("scoped.osuite").toFile();
                HttpService svc = new HttpService("app.example", 443, true);
                SuiteContext src = new SuiteContext();
                src.scope().includeUrl(svc, "/public", false);

                String origSecret = "ORIG_REQ_SECRET_3377";
                LogEntry e = makeEntry("proxy", svc,
                        "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok");
                e.setOriginalRequest(new HttpMessage(Bytes.bytes(
                        "GET /private?k=" + origSecret + " HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                src.store().add(e);

                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                so.bodyCapBytes = 256;
                StateIO.save(src, proj, so);

                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, proj, StateIO.OpenMode.TRUSTED);
                Expect.equal(dst.store().all().size(), 1, "edited /public entry retained");
                LogEntry restored = dst.store().all().get(0);
                Expect.isNull(restored.originalRequest(), "excluded originalRequest omitted on scoped export");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("P1-4 and P2-6 mid-analysis scope clear, engine disable, in-place mutation, and post-deadline cutoff", () -> {
            HttpService svc = new HttpService("app.example", 443, true);

            // (a) Clear all includes with passive.inScopeOnly=true mid-rule
            runMidAnalysisTest(svc, true, (ctx, eng) -> ctx.scope().replaceFrom(null), "clear-includes");

            // (b) Disable engine mid-rule
            runMidAnalysisTest(svc, false, (ctx, eng) -> eng.setEnabled(false), "disable-engine");

            // (c) In-place HttpMessage.setBody() mutation while queued
            SuiteContext mutCtx = new SuiteContext();
            CountDownLatch gateIn = new CountDownLatch(1);
            CountDownLatch gateOut = new CountDownLatch(1);
            AtomicInteger mutHits = new AtomicInteger();
            PassiveRuleRegistry mutReg = new PassiveRuleRegistry();
            mutReg.register(new PassiveRule() {
                @Override public String id() { return "TEST-MUT-GATE"; }
                @Override public String name() { return "MutGate"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    if ("/gate".equals(pctx.path())) {
                        gateIn.countDown();
                        try { gateOut.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    } else if (pctx.responseBodyText().contains("MUTATED_IN_PLACE")) {
                        mutHits.incrementAndGet();
                    }
                    return List.of();
                }
            });
            try (PassiveEngine eng = new PassiveEngine(mutCtx, mutReg)) {
                mutCtx.store().add(makeEntry("proxy", svc,
                        "GET /gate HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(gateIn.await(5, TimeUnit.SECONDS), "gate entered");
                LogEntry queued = makeEntry("proxy", svc,
                        "GET /target HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\ninitial");
                mutCtx.store().add(queued);
                queued.response().setBody(Bytes.bytes("MUTATED_IN_PLACE"));
                gateOut.countDown();
                Expect.isTrue(eng.awaitIdle(5000), "mut idle");
                Expect.equal(mutHits.get(), 0, "in-place mutated response discarded");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // (d) P2-6 late result after 1,500 ms deadline is NOT published
            SuiteContext lateCtx = new SuiteContext();
            PassiveRuleRegistry lateReg = new PassiveRuleRegistry();
            lateReg.register(new PassiveRule() {
                @Override public String id() { return "TEST-LATE"; }
                @Override public String name() { return "Late"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.LOW; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    try { Thread.sleep(1650L); } catch (InterruptedException ignored) {}
                    EvidenceRef ev = EvidenceRef.of(pctx.exchangeId(), EvidenceSection.RESPONSE_HEADER, -1, -1, -1, -1, "late");
                    return List.of(Finding.builder(id(), pctx, ev).title("Late Finding").build());
                }
            });
            try (PassiveEngine eng = new PassiveEngine(lateCtx, lateReg)) {
                lateCtx.store().add(makeEntry("proxy", svc,
                        "GET /late HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(eng.awaitIdle(5000), "late idle");
                Expect.equal(lateCtx.issues().size(), 0, "post-deadline finding discarded");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("P2-1 and P2-2 frozen shared messages protect snapshots and reduced exports deduplicate shared messages", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < 50; i++) {
                Map<String, Object> spec = SimpleJson.parseObject(
                        "{\"id\":\"SNAP-" + i + "\",\"name\":\"Snap " + i + "\",\"target\":\"RESPONSE_BODY\",\"regex\":\"NEEDLE\"}");
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User")));
            }
            HttpService svc = new HttpService("big.example", 443, true);
            String big = "NEEDLE " + "a".repeat(256 * 1024);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /big HTTP/1.1\r\nHost: big.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + big));
                Expect.isTrue(eng.awaitIdle(10_000), "50 rules idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), 50, "50 issues created");
            boolean threw = false;
            try {
                ctx.issues().get(0).response().setBody(Bytes.bytes("tampered"));
            } catch (UnsupportedOperationException expected) {
                threw = true;
            }
            Expect.isTrue(threw, "shared passive Issue message is frozen");

            // Also verify snapshotCopy isolates a mutable manually-built Issue
            SuiteContext mCtx = new SuiteContext();
            HttpMessage mutableResp = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nORIGINAL"));
            Issue mIssue = Issue.builder("Mutable").low().certain().service(svc).path("/m")
                    .response(mutableResp).build();
            mCtx.addIssue(mIssue);
            SuiteContext.IssueAndPassiveSnapshot snap = mCtx.snapshotIssuesAndPassive();
            mutableResp.setBody(Bytes.bytes("CHANGED"));
            Expect.equal(snap.issues().get(0).response().bodyText(), "ORIGINAL", "snapshotCopy isolated mutable message");

            // P2-2: scoped + 64 KiB capped export shares 1 message across 50 issues
            ctx.scope().includeUrl(svc, "/big", false);
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w5-expcache-");
                File proj = tmp.resolve("reduced.osuite").toFile();
                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                so.bodyCapBytes = 64 * 1024;
                byte[] snapBytes = invokeSessionStateBytes(ctx, so);
                Expect.isTrue(snapBytes.length < 250 * 1024,
                        "scoped+capped 50-issue snapshot deduplicated shared message, got " + snapBytes.length + " bytes");

                StateIO.save(ctx, proj, so);
                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, proj, StateIO.OpenMode.TRUSTED);
                Expect.equal(dst.issues().size(), 50, "all 50 issues restored");
                HttpMessage r0 = dst.issues().get(0).response();
                for (Issue ri : dst.issues()) {
                    Expect.isTrue(ri.response() == r0, "restored issues share 1 response HttpMessage");
                }
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("P2-3 chunked custom profile persists 100 and 200 disabled rules cleanly under 8192-char Prefs limit", () -> {
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < 200; i++) {
                String id = "CUSTOM_LONG_RULE_ID_" + String.format("%03d", i) + "_" + "X".repeat(65);
                Map<String, Object> spec = SimpleJson.parseObject(
                        "{\"id\":\"" + id + "\",\"name\":\"R" + i + "\",\"target\":\"RESPONSE_HEADER\",\"regex\":\"X-Test-" + i + "\"}");
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(spec, "User")));
            }
            for (int targetCount : new int[] { 100, 200 }) {
                reg.applyProfile(PassiveProfile.COMPLIANCE);
                List<PassiveRule> all = reg.rules();
                for (int i = 0; i < targetCount; i++) {
                    reg.setEnabled(all.get(i).id(), false);
                }
                Settings s = new Settings();
                reg.saveToSettings(s);
                for (String key : s.keys()) {
                    if (key.startsWith("passive.disabledRules") || key.startsWith("passive.enabledRules")) {
                        String val = s.get(key, "");
                        Expect.isTrue(val.length() <= PassiveRuleRegistry.MAX_PREF_CHUNK_CHARS,
                                "chunk " + key + " <= 4000 chars: " + val.length());
                        validateSetting(key, val);
                    }
                }
                PassiveRuleRegistry reloaded = new PassiveRuleRegistry();
                for (PassiveRule r : all) reloaded.register(r);
                reloaded.bindSettings(s);
                Expect.equal(reloaded.enabledCount(), 200 - targetCount,
                        "reloaded enabledCount matches for " + targetCount + " disabled rules");
            }
        });

        Harness.test("P2-4, P2-5, and P2-7 upgrade preserves uninitialized location, legacy cap, non-open triage precedence, and HTML Suppressed row", () -> {
            HttpService svc = new HttpService("app.example", 443, true);

            // P2-4a: uninitialized locations preserved on severity upgrade
            Issue up = Issue.builder("Cookie").info().firm().service(svc).path("/first").build();
            Expect.isTrue(up.upgradeIfMoreSevere(Issue.Severity.MEDIUM, Issue.Confidence.CERTAIN,
                    "session cookie", "Set-Cookie: JSESSIONID=x", "/second",
                    null, null, 2L, "Response Header", false, -1, -1, -1, -1), "upgraded");
            Expect.isTrue(up.locations().contains("/first"), "original /first location preserved before path swap");
            Expect.isTrue(up.locations().contains("/second"), "upgraded /second location added");

            // P2-4b: legacy oversized locations list (151 entries) normalized to 100 on restore
            Issue bigLegacy = Issue.builder("Oversized").low().certain().service(svc).path("/p0").build();
            List<String> raw151 = new ArrayList<>();
            for (int i = 0; i < 151; i++) raw151.add("/p" + i);
            try {
                Field locField = Issue.class.getDeclaredField("locations");
                locField.setAccessible(true);
                locField.set(bigLegacy, raw151);
                Field totalField = Issue.class.getDeclaredField("totalLocationCount");
                totalField.setAccessible(true);
                totalField.setInt(bigLegacy, 151);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            SuiteContext ctx = new SuiteContext();
            ctx.restoreSessionIssuesAndFindings(List.of(bigLegacy), List.of());
            Expect.equal(ctx.issues().get(0).locationCount(), Issue.MAX_STORED_LOCATIONS, "legacy 151 capped to 100");
            Expect.isTrue(ctx.issues().get(0).locationsCapped(), "legacy cap marked");

            // P2-5: CONFIRMED Issue + SUPPRESSED Finding -> both become SUPPRESSED, excluded by default
            EvidenceRef ev = EvidenceRef.of(5L, EvidenceSection.RESPONSE_HEADER, -1, -1, -1, -1, "h");
            Finding fSup = new Finding("RULE-TRIAGE", "Triage Conflict",
                    FindingSeverity.MEDIUM, FindingConfidence.CERTAIN,
                    "https://app.example/t", "app.example", 443, true, "/t",
                    "d", "r", "triage-key-1", TriageState.SUPPRESSED,
                    ev, ProvenanceSource.PROXY, System.currentTimeMillis());
            Issue iConf = Issue.builder("Triage Conflict").medium().certain().service(svc).path("/t").build();
            iConf.setPassiveProvenance("RULE-TRIAGE", 5L, "Response Header", false, -1, -1, -1, -1, "triage-key-1");
            iConf.setTriageState(TriageState.CONFIRMED.name());
            ctx.restoreSessionIssuesAndFindings(List.of(iConf), List.of(fSup));
            Expect.equal(ctx.issues().get(0).triageState(), "SUPPRESSED", "SUPPRESSED beat CONFIRMED");
            Expect.equal(ctx.passiveFindings().get(0).triageState(), TriageState.SUPPRESSED, "Finding stayed SUPPRESSED");
            Report.Options defOpt = new Report.Options();
            Expect.equal(Report.chosen(ctx.issues(), defOpt).size(), 0, "SUPPRESSED excluded from default report");

            // P2-7: HTML summary table/chart has a dedicated Suppressed row distinct from False positive
            Report.Options allOpt = new Report.Options();
            allOpt.falsePositives = true;
            Issue iFp = Issue.builder("FP Issue").low().certain().service(svc).path("/fp").build();
            iFp.setTriageState(TriageState.FALSE_POSITIVE.name());
            String html = Report.html(List.of(ctx.issues().get(0), iFp), allOpt);
            Expect.isTrue(html.contains("<th class=\"l\">Suppressed</th>"), "HTML summary includes Suppressed row");
            Expect.isTrue(html.contains("<th class=\"l\">False positive</th>"), "HTML summary keeps False positive row");
        });
    }

    private static void runMidAnalysisTest(
            HttpService svc,
            boolean inScopeOnly,
            java.util.function.BiConsumer<SuiteContext, PassiveEngine> mutator,
            String label) {
        SuiteContext ctx = new SuiteContext();
        ctx.settings().setBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, inScopeOnly);
        ctx.scope().includeUrl(svc, "/mid", false);
        CountDownLatch inRule = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        PassiveRuleRegistry reg = new PassiveRuleRegistry();
        reg.register(new PassiveRule() {
            @Override public String id() { return "TEST-MID-" + label; }
            @Override public String name() { return "Mid"; }
            @Override public String category() { return "Test"; }
            @Override public FindingSeverity defaultSeverity() { return FindingSeverity.LOW; }
            @Override public List<Finding> analyze(PassiveContext pctx) {
                inRule.countDown();
                try { release.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                EvidenceRef ev = EvidenceRef.of(pctx.exchangeId(), EvidenceSection.RESPONSE_HEADER, -1, -1, -1, -1, "mid");
                return List.of(Finding.builder(id(), pctx, ev).title("Should Not Publish " + label).build());
            }
        });
        try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
            ctx.store().add(makeEntry("proxy", svc,
                    "GET /mid HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\nok"));
            Expect.isTrue(inRule.await(5, TimeUnit.SECONDS), "rule started for " + label);
            mutator.accept(ctx, eng);
            release.countDown();
            Expect.isTrue(eng.awaitIdle(5000), "idle after " + label);
            Expect.equal(ctx.issues().size(), 0, "no finding published after " + label);
        } catch (InterruptedException ex) {
            throw new AssertionError(ex);
        }
    }

    private static byte[] invokeSessionStateBytes(SuiteContext ctx, StateIO.SaveOptions so) throws Exception {
        Method m = StateIO.class.getDeclaredMethod("sessionStateBytes", SuiteContext.class, StateIO.SaveOptions.class);
        m.setAccessible(true);
        return (byte[]) m.invoke(null, ctx, so);
    }

    private static void validateSetting(String key, String value) {
        try {
            Method val = SettingsPolicy.class.getDeclaredMethod(
                    "validateSettingValue", String.class, String.class, boolean.class);
            val.setAccessible(true);
            val.invoke(null, key, value, false);
        } catch (Exception e) {
            throw new AssertionError("SettingsPolicy rejected " + key + ": " + e.getMessage());
        }
    }

    private static LogEntry makeEntry(String tool, HttpService svc, String req, String resp) {
        LogEntry e = new LogEntry(tool, svc, new HttpMessage(Bytes.bytes(req)));
        if (resp != null) e.setResponse(new HttpMessage(Bytes.bytes(resp)));
        return e;
    }

    private static PassiveContext pctx(long id, String req, String resp) {
        return PassiveContext.of(id, ProvenanceSource.PROXY, "app.example", 443, true, true,
                Bytes.bytes(req), Bytes.bytes(resp));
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
