package opensuite.analysis;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.declarative.DeclarativeRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.SimpleJson;
import opensuite.analysis.rules.cors.CsrfMissingTokenRule;
import opensuite.analysis.rules.disclosure.MixedContentRule;
import opensuite.analysis.rules.recon.JsAttackSurfaceRule;
import opensuite.analysis.rules.recon.OAuthFlowLeadRule;
import opensuite.analysis.rules.recon.PassiveReflectionLeadRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.proxy.HistoryModel;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.RepeaterTabView;
import opensuite.ui.StateIO;

import java.io.File;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Reusable confidentiality matrix and Wave 6 sign-off suite covering all Astra Round 4 findings
 * (P1-A, P1-B, P2-A..P2-D, and P3 idempotency).
 */
public final class Wave6ConfidentialitySignOffTest {

    public void run() {
        Harness.suite("Wave 6 confidentiality sign-off");

        Harness.test("P1-A/B reusable confidentiality matrix across Finding, Issue, save/restore, XML NONE, and HTML NONE", () -> {
            String mParen = "PAREN_USERINFO_1111";
            String mQuest = "QUEST_ENTITY_2222";
            String mUnknownEnt = "UNKNOWN_ENTITY_3333";
            String mComma = "COMMA_QUERY_4444";
            String mSemi = "SEMI_QUERY_5555";
            String mArr = "ARRAY_QUERY_6666";
            String mOauthComma = "OAUTH_COMMA_7777";
            String mApiKeyLong = "APIKEY_LONG_8888";
            String mLocLong = "LOC_LONG_9999";
            String mApoHdr = "APO_HDR_1010";
            String mApoJs = "APO_JS_2020";
            String mApoCsrfUser = "APO_CSRF_USER_3030";
            String mApoCsrfTok = "APO_CSRF_TOK_4040";
            String mApoQuery = "APO_QUERY_5050";

            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new JsAttackSurfaceRule());
            reg.register(new CsrfMissingTokenRule());
            reg.register(new OAuthFlowLeadRule());
            reg.register(new PassiveReflectionLeadRule());

            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                // 1. URL credentials containing parentheses
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /a.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n"
                                + "SourceMap: https://user:p(" + mParen + ")@cdn.example/a.js.map\r\n\r\n1;"));

                // 2. Named HTML &quest; separator in CSRF form action
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /csrf1 HTTP/1.1\r\nHost: app.example\r\nCookie: sid=sess12345\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                                + "<form method=\"POST\" action=\"/save&quest;tok=" + mQuest + "&amp;a=1\"><input name=\"x\"></form>"));

                // 3. Unrecognized HTML entity in CSRF form action fails closed
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /csrf2 HTTP/1.1\r\nHost: app.example\r\nCookie: sid=sess12345\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                                + "<form method=\"POST\" action=\"/save2&bogusent;tok=" + mUnknownEnt + "\"><input name=\"x\"></form>"));

                // 4. Comma, semicolon, and array query values reflected into Location
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /r1?tok=a," + mComma + "&q=refComma HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://other.example/refComma?tok=a," + mComma + "\r\n\r\n"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /r2?tok=a;" + mSemi + "&q=refSemi HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://other.example/refSemi?tok=a;" + mSemi + "\r\n\r\n"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /r3?arr[]=" + mArr + "&q=refArray HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://other.example/refArray?arr[]=" + mArr + "\r\n\r\n"));

                // 5. OAuth Location with comma-separated value
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /oauth HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://sso.example/auth?client_id=web&redirect_uri=https://app.example&state=a," + mOauthComma + "\r\n\r\n"));

                // 6. Long X-API-Key header adjacent to reflected input
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /k?q=helloReflKey HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nX-Api-Key: helloReflKey" + "x".repeat(200) + mApiKeyLong + "\r\n\r\nok"));

                // 7. Long Location token adjacent to reflected input
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /l?q=helloReflLoc HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://app.example/helloReflLoc?pad=" + "y".repeat(200) + mLocLong + "\r\n\r\n"));

                // 8. Wave 7 P1-A: apostrophe in SourceMap header, JS sourceMappingURL comment, CSRF action, and query
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /apo-hdr.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n"
                                + "SourceMap: https://dev:O'" + mApoHdr + "@cdn.invalid/map\r\n\r\n1;"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /apo-js.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
                                + "1;\n//# sourceMappingURL=https://dev:O'" + mApoJs + "@cdn.invalid/app.js.map\n"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /apo-csrf HTTP/1.1\r\nHost: app.example\r\nCookie: sid=sess12345\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                                + "<form method=\"POST\" action=\"https://dev:O&#39;" + mApoCsrfUser + "@cdn.invalid/save&quest;tok=" + mApoCsrfTok + "\"><input name=\"x\"></form>"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /apo-q?a=O'x&b=" + mApoQuery + "&q=refApoQ HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 302 Found\r\nLocation: https://other.example/refApoQ?a=O'x&b=" + mApoQuery + "\r\n\r\n"));

                Expect.isTrue(eng.awaitIdle(10_000), "engine idle after matrix");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // Assert EVERY expected (ruleId, path) fixture produced an issue (no silent drops).
            String[][] expected = {
                    { JsAttackSurfaceRule.RULE_ID, "/a.js" },
                    { CsrfMissingTokenRule.RULE_ID, "/csrf1" },
                    { CsrfMissingTokenRule.RULE_ID, "/csrf2" },
                    { PassiveReflectionLeadRule.RULE_ID, "/r1" },
                    { PassiveReflectionLeadRule.RULE_ID, "/r2" },
                    { PassiveReflectionLeadRule.RULE_ID, "/r3" },
                    { OAuthFlowLeadRule.RULE_ID, "/oauth" },
                    { PassiveReflectionLeadRule.RULE_ID, "/k" },
                    { PassiveReflectionLeadRule.RULE_ID, "/l" },
                    { JsAttackSurfaceRule.RULE_ID, "/apo-hdr.js" },
                    { JsAttackSurfaceRule.RULE_ID, "/apo-js.js" },
                    { CsrfMissingTokenRule.RULE_ID, "/apo-csrf" },
                    { PassiveReflectionLeadRule.RULE_ID, "/apo-q" }
            };
            for (String[] pair : expected) {
                boolean found = ctx.issues().stream().anyMatch(i ->
                        pair[0].equals(i.ruleId()) && pair[1].equals(i.path()));
                Expect.isTrue(found, "missing expected issue " + pair[0] + " at " + pair[1]);
            }

            List<String> markers = List.of(
                    mParen, mQuest, mUnknownEnt, mComma, mSemi, mArr, mOauthComma, mApiKeyLong, mLocLong,
                    mApoHdr, mApoJs, mApoCsrfUser, mApoCsrfTok, mApoQuery);
            assertZeroLeakAcrossPipeline(ctx, markers);

            // Wave 7 P2-A: direct CsrfMissingTokenRule dedupeKey never carries URL userinfo
            CsrfMissingTokenRule directCsrf = new CsrfMissingTokenRule();
            PassiveContext dCtx = PassiveContext.of(99L, opensuite.analysis.api.ProvenanceSource.PROXY,
                    "app.example", 443, true, true,
                    Bytes.bytes("GET /f HTTP/1.1\r\nHost: app.example\r\nCookie: sid=sess12345\r\n\r\n"),
                    Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<form method=\"POST\" action=\"https://dev:DIRECT_CSRF_SECRET@cdn.invalid/submit\"><input name=\"x\"></form>"));
            List<Finding> dOut = directCsrf.analyze(dCtx);
            Expect.equal(dOut.size(), 1, "direct CSRF finding emitted");
            Expect.isFalse(dOut.get(0).dedupeKey().contains("DIRECT_CSRF_SECRET"),
                    "direct CSRF dedupeKey omits userinfo: " + dOut.get(0).dedupeKey());
        });

        Harness.test("Wave 7 P1-B documented CUSTOM-DEBUG-001 and redact=false header/URL rules sanitize before clipping", () -> {
            String mApiTail = "CanaryApiTail0319";
            String mReqHdr = "CanaryReqHdr0319";
            String mReqUrl = "CanaryReqUrl0319";

            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject(
                            "{\"id\":\"CUSTOM-DEBUG-001\",\"name\":\"Debug Header Enabled\",\"target\":\"RESPONSE_HEADER\","
                                    + "\"regex\":\"(?im)^X-Debug-Mode:\\\\s*true$\",\"redact\":false}"),
                    "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject(
                            "{\"id\":\"CUSTOM-REQHDR-001\",\"name\":\"Req Header Hit\",\"target\":\"REQUEST_HEADER\","
                                    + "\"regex\":\"(?im)^GET /hit\",\"redact\":false}"),
                    "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject(
                            "{\"id\":\"CUSTOM-REQURL-001\",\"name\":\"Req URL Hit\",\"target\":\"REQUEST_URL\","
                                    + "\"regex\":\"/hit\",\"redact\":false}"),
                    "User")));

            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /hit?tok=" + mReqHdr + "&u=" + mReqUrl + " HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nX-API-Key: " + "z".repeat(48) + mApiTail + "\r\nX-Debug-Mode: true\r\nContent-Length: 2\r\n\r\nok"));
                Expect.isTrue(eng.awaitIdle(5000), "idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            Expect.equal(ctx.issues().size(), 3, "all 3 declarative rules matched");
            assertZeroLeakAcrossPipeline(ctx, List.of(mApiTail, mReqHdr, mReqUrl));
        });

        Harness.test("Wave 7 P1-C 200 declarative rules on 16 MiB text and binary responses finish fast without dropping rules", () -> {
            HttpService svc = new HttpService("perf.example", 443, true);
            String body16m = "x".repeat(16 * 1024 * 1024);

            // 1. 200 text-body rules on 16 MiB response
            SuiteContext c1 = new SuiteContext();
            PassiveRuleRegistry r1 = new PassiveRuleRegistry();
            for (int i = 0; i < 200; i++) {
                r1.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject(
                                "{\"id\":\"PERF-T-" + i + "\",\"name\":\"PerfT " + i + "\",\"target\":\"RESPONSE_HEADER\",\"regex\":\"(?im)^X-Hit:\\\\s*1$\"}"),
                        "User")));
            }
            long t0 = System.nanoTime();
            try (PassiveEngine eng = new PassiveEngine(c1, r1)) {
                c1.store().add(makeEntry("proxy", svc,
                        "GET /16m HTTP/1.1\r\nHost: perf.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Hit: 1\r\n\r\n" + body16m));
                Expect.isTrue(eng.awaitIdle(5000), "16m text idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            long msText = (System.nanoTime() - t0) / 1_000_000L;
            Expect.equal(c1.issues().size(), 200, "all 200 rules fired on 16 MiB text response (elapsed=" + msText + "ms)");
            Expect.isTrue(msText < 1200L, "16 MiB text 200-rule analysis stayed fast: " + msText + "ms");

            // 2. 200 header-only rules on 16 MiB binary response
            SuiteContext c2 = new SuiteContext();
            long t1 = System.nanoTime();
            try (PassiveEngine eng = new PassiveEngine(c2, r1)) {
                c2.store().add(makeEntry("proxy", svc,
                        "GET /16m.bin HTTP/1.1\r\nHost: perf.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Hit: 1\r\n\r\n" + body16m));
                Expect.isTrue(eng.awaitIdle(5000), "16m binary idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            long msBin = (System.nanoTime() - t1) / 1_000_000L;
            Expect.equal(c2.issues().size(), 200, "all 200 header rules fired on 16 MiB binary response (elapsed=" + msBin + "ms)");
            Expect.isTrue(msBin < 1200L, "16 MiB binary 200-rule analysis stayed fast: " + msBin + "ms");
        });

        Harness.test("P3 EvidenceRef redaction is idempotent without malformed bracket or short-secret artifacts", () -> {
            String[] inputs = {
                    "?arr[]=secretVal&b=1,2;3",
                    "https://user:pass(sec)@cdn.example/p?k=v&arr[]=x",
                    "X-API-Key: superSecretKeyValue12345",
                    "X-API-Key: short",
                    "Authorization: Bearer short",
                    "Cookie: a=123; b=4567890",
                    "Location: https://app.example/cb?tok=a,b;c&arr[]=d"
            };
            for (String raw : inputs) {
                String r1 = EvidenceRef.redactHeaderLine(raw);
                String r2 = EvidenceRef.redactHeaderLine(r1);
                String r3 = EvidenceRef.redactHeaderLine(r2);
                Expect.equal(r2, r1, "redactHeaderLine idempotent step 2 for " + raw);
                Expect.equal(r3, r2, "redactHeaderLine idempotent step 3 for " + raw);
                Expect.isFalse(r1.contains("[REDACTED]]]"), "no malformed brackets: " + r1);
                Expect.isFalse(r1.contains("[RE..."), "no mangled short-secret placeholder: " + r1);

                String s1 = EvidenceRef.redactSnippet(raw, 512);
                String s2 = EvidenceRef.redactSnippet(s1, 512);
                Expect.equal(s2, s1, "redactSnippet idempotent for " + raw);
                Expect.isFalse(s1.contains("[REDACTED]]]"), "no malformed brackets in snippet: " + s1);
                Expect.isFalse(s1.contains("[RE..."), "no mangled short-secret placeholder in snippet: " + s1);
            }
            // Prose trailing parenthesis preserved outside URL
            String prose = EvidenceRef.redactDetailText("Header (https://evil.example/cb?tok=SECRET_PAREN)");
            Expect.isFalse(prose.contains("SECRET_PAREN"), "prose URL query redacted");
            Expect.isTrue(prose.endsWith(")"), "prose closing paren preserved: " + prose);
        });

        Harness.test("P2-A importing a shorter custom profile clears obsolete numbered preference chunks", () -> {
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < 200; i++) {
                String id = "LONG_CHUNK_RULE_" + String.format("%03d", i) + "_" + "Z".repeat(65);
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject("{\"id\":\"" + id + "\",\"name\":\"R" + i + "\",\"target\":\"RESPONSE_HEADER\",\"regex\":\"X-C\"}"),
                        "User")));
            }
            List<PassiveRule> all = reg.rules();
            for (PassiveRule r : all) reg.setEnabled(r.id(), false);

            Settings s = new Settings();
            reg.saveToSettings(s);
            Expect.isTrue(!s.get("passive.disabledRules.1", "").isEmpty(), "continuation chunk populated");

            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w6-import-");
                Path props = tmp.resolve("short-profile.properties");
                Files.writeString(props,
                        "passive.profile=custom\npassive.disabledRules=" + all.get(0).id() + "\n",
                        StandardCharsets.UTF_8);
                invokeImportSettings(s, "user", props);
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }

            PassiveRuleRegistry reloaded = new PassiveRuleRegistry();
            for (PassiveRule r : all) reloaded.register(r);
            reloaded.bindSettings(s);
            Expect.equal(reloaded.enabledCount(), 199, "stale chunks cleared on shorter profile import");
        });

        Harness.test("P2-B snapshotIssuesAndPassive deduplicates shared mutable Wave 4 messages", () -> {
            SuiteContext ctx = new SuiteContext();
            HttpService svc = new HttpService("legacy.example", 443, true);
            byte[] body = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + "M".repeat(64 * 1024))
                    .getBytes(StandardCharsets.ISO_8859_1);
            HttpMessage sharedMutable = new HttpMessage(body);
            for (int i = 0; i < 50; i++) {
                ctx.addIssue(Issue.builder("Legacy Issue " + i).low().certain()
                        .service(svc).path("/p" + i).response(sharedMutable).build());
            }
            SuiteContext.IssueAndPassiveSnapshot snap = ctx.snapshotIssuesAndPassive();
            HttpMessage first = snap.issues().get(0).response();
            Expect.isTrue(first.isReadOnly(), "snapshot message frozen");
            for (Issue i : snap.issues()) {
                Expect.isTrue(i.response() == first, "all 50 snapshot issues share 1 frozen message");
            }
            try {
                byte[] bytes = invokeSessionStateBytes(ctx, new StateIO.SaveOptions());
                Expect.isTrue(bytes.length < 250 * 1024, "serialized Wave 4 resave compact: " + bytes.length);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("P2-C freeze and encapsulated raw() prevent alias mutations on live and queued messages", () -> {
            HttpMessage msg = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nORIGINAL"));
            byte[] preAlias = msg.raw();
            msg.freeze();
            preAlias[preAlias.length - 1] = 'X';
            Expect.equal(msg.bodyText(), "ORIGINAL", "pre-freeze byte[] alias severed");

            SuiteContext ctx = new SuiteContext();
            HttpService svc = new HttpService("app.example", 443, true);
            CountDownLatch gateIn = new CountDownLatch(1);
            CountDownLatch gateOut = new CountDownLatch(1);
            AtomicInteger tamperedHits = new AtomicInteger();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new PassiveRule() {
                @Override public String id() { return "TEST-RAW-MUT"; }
                @Override public String name() { return "RawMut"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pctx) {
                    if ("/gate".equals(pctx.path())) {
                        gateIn.countDown();
                        try { gateOut.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    } else if (pctx.responseBodyText().contains("ZAMPERED")) {
                        tamperedHits.incrementAndGet();
                    }
                    return List.of();
                }
            });
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /gate HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nok"));
                Expect.isTrue(gateIn.await(5, TimeUnit.SECONDS), "gate entered");
                LogEntry queued = makeEntry("proxy", svc,
                        "GET /target HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\n\r\nTAMPERED");
                ctx.store().add(queued);
                byte[] liveRaw = queued.response().raw();
                int idx = queued.response().bodyOffset();
                liveRaw[idx] = 'Z'; // modifying returned clone cannot affect HttpMessage
                Expect.equal(queued.response().bodyText(), "TAMPERED", "HttpMessage.raw() clone protects live content");
                gateOut.countDown();
                Expect.isTrue(eng.awaitIdle(5000), "idle");
                Expect.equal(tamperedHits.get(), 0, "direct raw() clone write never corrupted queued message");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
        });

        Harness.test("P2-D scoped export keeps originalResponse consistent with attached passive Issue while dropping excluded originalRequest", () -> {
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w6-origresp-");
                File proj = tmp.resolve("scoped.osuite").toFile();
                HttpService svc = new HttpService("app.example", 443, true);
                SuiteContext src = new SuiteContext();
                src.scope().includeUrl(svc, "/public", false);

                LogEntry e = makeEntry("proxy", svc,
                        "GET /public HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nmodified");
                e.setOriginalRequest(new HttpMessage(Bytes.bytes(
                        "GET /private HTTP/1.1\r\nHost: app.example\r\n\r\n")));
                e.setOriginalResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nORIG_SERVER_RESP_" + "A".repeat(400))));

                PassiveRuleRegistry reg = new PassiveRuleRegistry();
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject("{\"id\":\"ORIG-MATCH\",\"name\":\"Orig Match\",\"target\":\"RESPONSE_BODY\",\"regex\":\"ORIG_SERVER_RESP\"}"),
                        "User")));
                try (PassiveEngine eng = new PassiveEngine(src, reg)) {
                    src.store().add(e);
                    Expect.isTrue(eng.awaitIdle(5000), "idle");
                }
                Expect.equal(src.issues().size(), 1, "issue created from server originalResponse");

                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                so.bodyCapBytes = 256;
                StateIO.save(src, proj, so);

                SuiteContext dst = new SuiteContext();
                StateIO.restore(dst, proj, StateIO.OpenMode.TRUSTED);
                LogEntry restored = dst.store().all().get(0);
                Expect.isNull(restored.originalRequest(), "excluded originalRequest dropped");
                Expect.notNull(restored.originalResponse(), "originalResponse for in-scope exchange retained");
                Expect.isTrue(restored.originalResponse().bodyText().startsWith("ORIG_SERVER_RESP_"), "history kept originalResponse");
                Expect.isTrue(restored.originalResponse().length() - restored.originalResponse().bodyOffset() <= 256, "history originalResponse capped");
                Expect.isTrue(dst.issues().get(0).response().bodyText().startsWith("ORIG_SERVER_RESP_"), "Issue kept matching response");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("Wave 8 P1-1 JS/body evidence avoids pre-clipping across 256-byte reduced export and long authorities", () -> {
            String mJsPrevTok = "JS_PREV_TOK_8111";
            String mLongAuthHead = "LONG_SM_HEAD_8110";
            String mLongAuthTail = "LONG_SM_TAIL_8112";
            String mDeclBody = "DECL_BODY_PREV_8113";
            String mMixedHead = "MIXED_HEAD_8115";
            String mMixedTail = "MIXED_TAIL_8114";

            HttpService svc = new HttpService("app.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);

            // 1. Default Pentest profile on JS source map after a long ?token= query value
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            reg.bindSettings(ctx.settings());
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject(
                            "{\"id\":\"CUSTOM-BODY-001\",\"name\":\"Body Marker\",\"target\":\"RESPONSE_BODY\","
                                    + "\"regex\":\"MARKER_LINE_END\",\"redact\":false}"),
                    "User")));
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /prev.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
                                + "const u = \"https://app.invalid/?token=" + "z".repeat(260) + mJsPrevTok + "\";\n"
                                + "//# sourceMappingURL=app.js.map\n"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /long-sm.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
                                + "1;\n//# sourceMappingURL=https://dev:" + mLongAuthHead + "a".repeat(540) + mLongAuthTail + "@cdn.invalid/app.js.map\n"));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /decl-body HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                                + "const q = \"https://app.invalid/?token=" + "w".repeat(48) + mDeclBody + "\";\n"
                                + "MARKER_LINE_END\n"));
                Expect.isTrue(eng.awaitIdle(10_000), "wave 8 p1-1 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            // Compliance check for MixedContentRule (>512-char authority, markers at both head and tail)
            MixedContentRule mixed = new MixedContentRule();
            PassiveContext mCtx = PassiveContext.of(501L, opensuite.analysis.api.ProvenanceSource.PROXY,
                    "app.example", 443, true, true,
                    Bytes.bytes("GET /page HTTP/1.1\r\nHost: app.example\r\n\r\n"),
                    Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<script src=\"http://user:" + mMixedHead + "b".repeat(540) + mMixedTail + "@cdn.invalid/x.js\"></script>"));
            List<Finding> mixedOut = mixed.analyze(mCtx);
            Expect.equal(mixedOut.size(), 1, "MixedContentRule matched >512-char URL");
            Expect.isFalse(mixedOut.get(0).evidence().snippet().contains(mMixedHead),
                    "MixedContentRule redacted >512-char URL authority head");
            Expect.isFalse(mixedOut.get(0).evidence().snippet().contains(mMixedTail),
                    "MixedContentRule redacted >512-char URL authority tail");

            Expect.isTrue(ctx.issues().stream().anyMatch(i -> JsAttackSurfaceRule.RULE_ID.equals(i.ruleId()) && "/prev.js".equals(i.path())),
                    "JS source map rule fired on /prev.js");
            Expect.isTrue(ctx.issues().stream().anyMatch(i -> JsAttackSurfaceRule.RULE_ID.equals(i.ruleId()) && "/long-sm.js".equals(i.path())),
                    "JS source map rule fired on /long-sm.js");
            Expect.isTrue(ctx.issues().stream().anyMatch(i -> "CUSTOM-BODY-001".equals(i.ruleId()) && "/decl-body".equals(i.path())),
                    "declarative body rule fired on /decl-body");

            List<String> markers = List.of(mJsPrevTok, mLongAuthHead, mLongAuthTail, mDeclBody);
            assertZeroLeakAcrossPipeline(ctx, markers);

            // Scoped, 256-byte body-capped .osuite export strips marker from both history and derived evidence
            Path tmp = null;
            try {
                tmp = Files.createTempDirectory("axiom-w8-p11-");
                File proj = tmp.resolve("capped.osuite").toFile();
                StateIO.SaveOptions so = new StateIO.SaveOptions();
                so.inScopeOnly = true;
                so.bodyCapBytes = 256;
                StateIO.save(ctx, proj, so);
                SuiteContext restored = new SuiteContext();
                StateIO.restore(restored, proj, StateIO.OpenMode.TRUSTED);
                for (LogEntry le : restored.store().all()) {
                    if (le.response() != null) {
                        Expect.isFalse(le.response().bodyText().contains(mJsPrevTok), "capped history body stripped marker");
                    }
                }
                for (Issue i : restored.issues()) {
                    if (i.response() != null) {
                        Expect.isFalse(i.response().bodyText().contains(mJsPrevTok), "capped issue body stripped marker");
                    }
                    Expect.isFalse(i.evidence().contains(mJsPrevTok), "capped issue evidence stripped marker");
                }
                for (Finding f : restored.passiveFindings()) {
                    Expect.isFalse(f.evidence().snippet().contains(mJsPrevTok), "capped finding evidence stripped marker");
                }
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(tmp);
            }
        });

        Harness.test("Wave 8 P1-2 declarative redact=true never strips sensitive header or env context before masking", () -> {
            String mApi = "API_KEY_SECRET_8211";
            String mAuth = "BEARER_SECRET_8212";
            String mCookie = "COOKIE_SECRET_8213";
            String mEnv = "ENV_PASS_SECRET_8214";

            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"RED-API\",\"name\":\"RedApi\",\"target\":\"RESPONSE_HEADER\","
                            + "\"regex\":\"(?im)^X-Api-Key:\",\"redact\":true}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"RED-AUTH\",\"name\":\"RedAuth\",\"target\":\"REQUEST_HEADER\","
                            + "\"regex\":\"(?im)^Authorization:\\\\s*Bearer\",\"redact\":true}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"RED-COOKIE\",\"name\":\"RedCookie\",\"target\":\"REQUEST_HEADER\","
                            + "\"regex\":\"(?im)^Cookie:\\\\s*session=\",\"redact\":true}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"RED-ENV\",\"name\":\"RedEnv\",\"target\":\"RESPONSE_BODY\","
                            + "\"regex\":\"(?m)^DB_PASSWORD=\",\"redact\":true}"), "User")));

            HttpService svc = new HttpService("app.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /hdrs HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer " + mAuth + "\r\n"
                                + "Cookie: session=" + mCookie + "\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Api-Key: " + mApi + "\r\n\r\n"
                                + "DB_PASSWORD=" + mEnv + "\n"));
                Expect.isTrue(eng.awaitIdle(5000), "wave 8 p1-2 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), 4, "all 4 redact=true prefix rules matched");
            assertZeroLeakAcrossPipeline(ctx, List.of(mApi, mAuth, mCookie, mEnv));
        });

        Harness.test("Wave 8 P1-3 declarative REQUEST_URL, REQUEST_PATH, and REQUEST_HEADER redact OData URLs", () -> {
            String mOdata = "ODATA_TOK_SECRET_8311";
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"ODATA-URL-F\",\"name\":\"ODataUrlF\",\"target\":\"REQUEST_URL\","
                            + "\"regex\":\"Persons\\\\(1\\\\)\",\"redact\":false}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"ODATA-URL-T\",\"name\":\"ODataUrlT\",\"target\":\"REQUEST_URL\","
                            + "\"regex\":\"Persons\\\\(1\\\\)\",\"redact\":true}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"ODATA-PATH\",\"name\":\"ODataPath\",\"target\":\"REQUEST_PATH\","
                            + "\"regex\":\"Persons\\\\(1\\\\)\",\"redact\":false}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"ODATA-HDR-F\",\"name\":\"ODataHdrF\",\"target\":\"REQUEST_HEADER\","
                            + "\"regex\":\"Persons\\\\(1\\\\)\",\"redact\":false}"), "User")));
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject("{\"id\":\"ODATA-HDR-T\",\"name\":\"ODataHdrT\",\"target\":\"REQUEST_HEADER\","
                            + "\"regex\":\"Persons\\\\(1\\\\)\",\"redact\":true}"), "User")));

            HttpService svc = new HttpService("odata.example", 443, true);
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /Persons(1)?$select=Name&token=" + mOdata + " HTTP/1.1\r\nHost: odata.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"));
                Expect.isTrue(eng.awaitIdle(5000), "wave 8 p1-3 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), 5, "all 5 OData rules matched");
            assertZeroLeakAcrossPipeline(ctx, List.of(mOdata));
        });

        Harness.test("Wave 8 P2-2 spoofed ...[REDACTED] suffix cannot bypass maskSecret idempotency", () -> {
            String marker = "Canary0319";
            String auth = "Authorization: Bearer LONG_SECRET_" + marker + "_...[REDACTED]";
            String cookie = "Cookie: sid=LONG_SECRET_" + marker + "_...[REDACTED]";

            for (String line : List.of(auth, cookie)) {
                String h1 = EvidenceRef.redactHeaderLine(line);
                String h2 = EvidenceRef.redactHeaderLine(h1);
                Expect.isFalse(h1.contains(marker), "redactHeaderLine masked spoofed suffix: " + h1);
                Expect.equal(h2, h1, "redactHeaderLine idempotent after masking spoofed suffix");

                String s1 = EvidenceRef.redactSnippet(line, 512);
                String s2 = EvidenceRef.redactSnippet(s1, 512);
                Expect.isFalse(s1.contains(marker), "redactSnippet masked spoofed suffix: " + s1);
                Expect.equal(s2, s1, "redactSnippet idempotent after masking spoofed suffix");
            }
        });

        Harness.test("Wave 8 P2-1 HistoryModel titles, RepeaterTabView.retainedBytes, and HttpMessage.copy avoid redundant raw clones", () -> {
            com.sun.management.ThreadMXBean tmxb =
                    (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
            long tid = Thread.currentThread().threadId();

            HttpService svc = new HttpService("alloc.example", 443, true);
            byte[] html2m = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>Hi</title></head><body>"
                    + "A".repeat(2 * 1024 * 1024) + "</body></html>").getBytes(StandardCharsets.ISO_8859_1);
            HistoryModel model = new HistoryModel("proxy");
            for (int i = 0; i < 16; i++) {
                LogEntry e = new LogEntry("proxy", svc, new HttpMessage(Bytes.bytes("GET /p" + i + " HTTP/1.1\r\nHost: alloc.example\r\n\r\n")));
                e.setResponse(new HttpMessage(html2m));
                model.add(e);
            }
            // Warm up once
            model.getValueAt(0, 10);
            long b0 = tmxb.getThreadAllocatedBytes(tid);
            for (int i = 0; i < 16; i++) {
                Object title = model.getValueAt(i, 10);
                Expect.equal(title, "Hi", "title parsed correctly");
            }
            long titleAlloc = tmxb.getThreadAllocatedBytes(tid) - b0;
            Expect.isTrue(titleAlloc < 2L * 1024 * 1024, "16x2MiB htmlTitle avoided full-body clones: " + titleAlloc + " bytes");

            // RepeaterTabView.HistoryEntry.retainedBytes() on 16 MiB message
            byte[] body16m = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + "B".repeat(16 * 1024 * 1024))
                    .getBytes(StandardCharsets.ISO_8859_1);
            HttpMessage bigMsg = new HttpMessage(body16m);
            try {
                Class<?> heCls = Class.forName(RepeaterTabView.class.getName() + "$HistoryEntry");
                Constructor<?> ctor = heCls.getDeclaredConstructor(
                        long.class, String.class, HttpService.class, byte[].class, HttpMessage.class,
                        String.class, String.class, String.class);
                ctor.setAccessible(true);
                Object entry = ctor.newInstance(1L, "", svc, Bytes.bytes("GET / HTTP/1.1\r\n\r\n"), bigMsg, "Done", "16M", "HTTP/1");
                Method retained = heCls.getDeclaredMethod("retainedBytes");
                retained.setAccessible(true);
                // Warm up
                retained.invoke(entry);
                long r0 = tmxb.getThreadAllocatedBytes(tid);
                int sum = 0;
                for (int i = 0; i < 4; i++) sum += (Integer) retained.invoke(entry);
                long retAlloc = tmxb.getThreadAllocatedBytes(tid) - r0;
                Expect.isTrue(sum > 64 * 1024 * 1024, "retainedBytes reported accurate length");
                Expect.isTrue(retAlloc < 64L * 1024, "4x16MiB retainedBytes avoided raw clones: " + retAlloc + " bytes");
            } catch (Exception e) {
                throw new AssertionError(e);
            }

            // HttpMessage.copy() performs exactly one clone, not two
            byte[] body4m = ("HTTP/1.1 200 OK\r\n\r\n" + "C".repeat(4 * 1024 * 1024))
                    .getBytes(StandardCharsets.ISO_8859_1);
            HttpMessage msg4m = new HttpMessage(body4m);
            msg4m.copy(); // warm up
            long c0 = tmxb.getThreadAllocatedBytes(tid);
            HttpMessage copied = msg4m.copy();
            long copyAlloc = tmxb.getThreadAllocatedBytes(tid) - c0;
            Expect.equal(copied.length(), msg4m.length(), "copy preserved length");
            Expect.isTrue(copyAlloc < 5L * 1024 * 1024, "4MiB HttpMessage.copy cloned once: " + copyAlloc + " bytes");
        });

        Harness.test("Wave 9 P1-1 truncated 2 MiB JS source-map URLs omit credentials across reduced export and XML/HTML NONE", () -> {
            final int scanLimit = 2 * 1024 * 1024;
            int[] offsets = { -48, -1, 0, 1 };
            String[] names = { "m48", "m1", "eq0", "p1" };

            HttpService svc = new HttpService("js2m.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);
            // This test needs all four findings to reach the exporters. Run the
            // production rule synchronously so worker timeouts cannot drop a case.
            JsAttackSurfaceRule rule = new JsAttackSurfaceRule();
            List<String> markers = new java.util.ArrayList<>();
            for (int i = 0; i < offsets.length; i++) {
                String head = "JS2M_HEAD_" + names[i] + "_9111";
                String tail = "JS2M_TAIL_" + names[i] + "_9112";
                markers.add(head);
                markers.add(tail);
                String smPrefix = "//# sourceMappingURL=https://dev:";
                String cred = head + "_" + "q".repeat(16) + "_" + tail;
                String suffix = "@cdn.invalid/app.js.map\n";
                int targetAt = scanLimit + offsets[i];
                int padLen = targetAt - smPrefix.length() - cred.length();
                String body = "a".repeat(padLen) + smPrefix + cred + suffix + " ".repeat(64);
                LogEntry entry = makeEntry("proxy", svc,
                        "GET /bound-" + names[i] + ".js HTTP/1.1\r\nHost: js2m.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + body);
                ctx.store().add(entry);
                PassiveContext snapshot = PassiveEngine.prepare(entry.number(), ProvenanceSource.PROXY, svc,
                        entry.request(), entry.response(), 0L).context();
                for (Finding candidate : rule.analyze(snapshot)) {
                    Finding finding = candidate.forPublication(snapshot, rule.kind());
                    Expect.isTrue(finding != null, "valid publication for " + entry.pathAndQuery());
                    ctx.addPassiveFinding(finding,
                            new HttpMessage(snapshot.boundedRequestBytes(PassiveEngine.MAX_BRIDGED_ISSUE_BODY_BYTES)).freeze(),
                            new HttpMessage(snapshot.boundedResponseBytes(PassiveEngine.MAX_BRIDGED_ISSUE_BODY_BYTES)).freeze(),
                            finding.effectiveKind(rule.kind()), rule.category(), rule.testHint());
                }
            }

            for (String n : names) {
                String path = "/bound-" + n + ".js";
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> JsAttackSurfaceRule.RULE_ID.equals(i.ruleId()) && path.equals(i.path())),
                        "JS source map rule fired on " + path);
            }

            assertZeroLeakAcrossPipeline(ctx, markers);
            assertZeroLeakAfterCappedExport(ctx, markers, 256);
        });

        Harness.test("Wave 9 P1-2 compact JSON at 511/512/513 bytes never leaks adjacent credentials through bundled or custom rules", () -> {
            HttpService svc = new HttpService("json.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            reg.bindSettings(ctx.settings());
            reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                    SimpleJson.parseObject(
                            "{\"id\":\"CUSTOM-JSON-BENIGN\",\"name\":\"CustomJsonBenign\",\"target\":\"RESPONSE_BODY\","
                                    + "\"contentTypes\":[\"json\"],\"regex\":\"\\\"status\\\"\\\\s*:\\\\s*\\\"ok\\\"\",\"redact\":false}"),
                    "User")));

            int[] sizes = { 511, 512, 513 };
            List<String> markers = new java.util.ArrayList<>();
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                for (int len : sizes) {
                    String mGql = "GQL_TOK_" + len + "_9211";
                    String mOapi = "OAPI_KEY_" + len + "_9212";
                    String mSwag = "SWAG_SEC_" + len + "_9213";
                    String mAct = "ACT_AUTH_" + len + "_9214";
                    String mCust = "CUST_SEC_" + len + "_9215";
                    markers.addAll(List.of(mGql, mOapi, mSwag, mAct, mCust));

                    ctx.store().add(makeEntry("proxy", svc,
                            "POST /gql-" + len + " HTTP/1.1\r\nHost: json.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                                    + compactJson("{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Q\"}}}", ",\"access_token\":\"" + mGql + "\"}", len)));
                    ctx.store().add(makeEntry("proxy", svc,
                            "GET /oapi-" + len + " HTTP/1.1\r\nHost: json.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                                    + compactJson("{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"A\"}", ",\"x-api-key\":\"" + mOapi + "\",\"Authorization\":\"Bearer " + mOapi + "\"}", len)));
                    ctx.store().add(makeEntry("proxy", svc,
                            "GET /swag-" + len + " HTTP/1.1\r\nHost: json.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                                    + compactJson("{\"swagger\":\"2.0\",\"info\":{\"title\":\"S\"}", ",\"x-secret\":\"" + mSwag + "\"}", len)));
                    ctx.store().add(makeEntry("proxy", svc,
                            "GET /act-" + len + " HTTP/1.1\r\nHost: json.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                                    + compactJson("{\"_links\":{\"env\":{\"href\":\"/e\"}}", ",\"Authorization\":\"Bearer " + mAct + "\"}", len)));
                    ctx.store().add(makeEntry("proxy", svc,
                            "GET /cust-" + len + " HTTP/1.1\r\nHost: json.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                                    + compactJson("{\"status\":\"ok\"", ",\"x-api-key\":\"" + mCust + "\"}", len)));
                }
                Expect.isTrue(eng.awaitIdle(10_000), "wave 9 p1-2 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            for (int len : sizes) {
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> "AX-RULE-EXP-001".equals(i.ruleId()) && ("/gql-" + len).equals(i.path())), "GQL fired " + len);
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> "AX-RULE-EXP-002".equals(i.ruleId()) && ("/oapi-" + len).equals(i.path())), "OpenAPI fired " + len);
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> "AX-RULE-EXP-002".equals(i.ruleId()) && ("/swag-" + len).equals(i.path())), "Swagger fired " + len);
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> "AX-RULE-EXP-005".equals(i.ruleId()) && ("/act-" + len).equals(i.path())), "Actuator fired " + len);
                Expect.isTrue(ctx.issues().stream().anyMatch(i -> "CUSTOM-JSON-BENIGN".equals(i.ruleId()) && ("/cust-" + len).equals(i.path())), "Custom JSON fired " + len);
            }

            assertZeroLeakAcrossPipeline(ctx, markers);
            assertZeroLeakAfterCappedExport(ctx, markers, 256);
        });

        Harness.test("Wave 9 P1-3 declarative redact=true masks .env assignments regardless of regex boundary", () -> {
            String marker = "CanaryEnv9319";
            String[] regexes = {
                    "(?m)^DB_PASSWORD=",
                    "(?m)^DB_PASSWORD=.*$",
                    "(?m)^DB_PASSWORD",
                    "(?m)^DB_PASSWORD(?==)",
                    "PASSWORD",
                    "CanaryEnv"
            };
            HttpService svc = new HttpService("env.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < regexes.length; i++) {
                String escaped = regexes[i].replace("\\", "\\\\");
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject("{\"id\":\"ENV-VAR-" + i + "\",\"name\":\"EnvVar" + i
                                + "\",\"target\":\"RESPONSE_BODY\",\"regex\":\"" + escaped + "\",\"redact\":true}"),
                        "User")));
            }
            String body = "A=1\n" + "# ".concat("p".repeat(270)) + "\nDB_PASSWORD=" + marker + "\n";
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /.env HTTP/1.1\r\nHost: env.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body));
                Expect.isTrue(eng.awaitIdle(5000), "wave 9 p1-3 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), regexes.length, "all 6 .env regex variants matched");
            // Value-only match keeps the variable name while stripping the entire value.
            Finding valOnly = ctx.passiveFindings().stream()
                    .filter(f -> "ENV-VAR-5".equals(f.ruleId())).findFirst().orElse(null);
            Expect.notNull(valOnly, "value-only finding present");
            Expect.equal(valOnly.evidence().snippet(), "DB_PASSWORD=[REDACTED]", "value-only env match masked value cleanly");

            assertZeroLeakAcrossPipeline(ctx, List.of(marker));
            assertZeroLeakAfterCappedExport(ctx, List.of(marker), 256);
        });

        Harness.test("Wave 10 P1-1A multiline leading whitespace .env rules fail closed on LF and CRLF", () -> {
            String mLf = "CanaryEnvLf1011";
            String mCrlf = "CanaryEnvCrlf1012";
            String[] regexes = {
                    "(?m)^\\s*DB_PASSWORD\\b",
                    "(?m)^\\s*DB_PASSWORD(?==)"
            };
            HttpService svc = new HttpService("env10.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            for (int i = 0; i < regexes.length; i++) {
                String escaped = regexes[i].replace("\\", "\\\\");
                reg.register(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                        SimpleJson.parseObject("{\"id\":\"ENV10-" + i + "\",\"name\":\"Env10-" + i
                                + "\",\"target\":\"RESPONSE_BODY\",\"regex\":\"" + escaped + "\",\"redact\":true}"),
                        "User")));
            }
            String lfBody = "# " + "p".repeat(260) + "\n\nDB_PASSWORD=" + mLf + "\n";
            String crlfBody = "# " + "q".repeat(260) + "\r\n\r\nDB_PASSWORD=" + mCrlf + "\r\n";
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /lf.env HTTP/1.1\r\nHost: env10.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + lfBody));
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /crlf.env HTTP/1.1\r\nHost: env10.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + crlfBody));
                Expect.isTrue(eng.awaitIdle(5000), "wave 10 p1-1a idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }
            Expect.equal(ctx.issues().size(), 4, "all 4 LF/CRLF multiline .env rules matched");
            assertZeroLeakAcrossPipeline(ctx, List.of(mLf, mCrlf));
            assertZeroLeakAfterCappedExport(ctx, List.of(mLf, mCrlf), 256);
        });

        Harness.test("Wave 10 P1-1B custom JSON rule loaded via reloadAll respects all 4 redact/evidenceLabel combinations", () -> {
            String marker = "JSON_TOK_1021";
            Path rulesDir = null;
            try {
                rulesDir = Files.createTempDirectory("axiom-w10-rules-");
                String rulesJson = """
                        {
                          "rules": [
                            {"id":"DEMO-J-FF","name":"JFF","target":"RESPONSE_BODY","regex":"active","redact":false},
                            {"id":"DEMO-J-FT","name":"JFT","target":"RESPONSE_BODY","regex":"active","redact":false,"evidenceLabel":"Active state"},
                            {"id":"DEMO-J-TF","name":"JTF","target":"RESPONSE_BODY","regex":"active","redact":true},
                            {"id":"DEMO-J-TT","name":"JTT","target":"RESPONSE_BODY","regex":"active","redact":true,"evidenceLabel":"Active state"}
                          ]
                        }
                        """;
                Files.writeString(rulesDir.resolve("demo.json"), rulesJson, StandardCharsets.UTF_8);

                SuiteContext ctx = new SuiteContext();
                HttpService svc = new HttpService("json10.example", 443, true);
                ctx.scope().includeUrl(svc, "/", true);
                PassiveRuleRegistry reg = new PassiveRuleRegistry();
                List<String> warnings = DefaultPassiveRules.reloadAll(reg, ctx.settings(), rulesDir);
                Expect.equal(warnings.size(), 0, "reloadAll reported zero warnings: " + warnings);

                String body = "{\"status\":\"active\",\"pad\":\"" + "x".repeat(260) + "\",\"access_token\":\"" + marker + "\"}";
                try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                    ctx.store().add(makeEntry("proxy", svc,
                            "GET /state HTTP/1.1\r\nHost: json10.example\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body));
                    Expect.isTrue(eng.awaitIdle(5000), "wave 10 p1-1b idle");
                }

                Map<String, String> expectedSnippets = Map.of(
                        "DEMO-J-FF", "active",
                        "DEMO-J-FT", "Active state",
                        "DEMO-J-TF", "[REDACTED]",
                        "DEMO-J-TT", "Active state");
                for (Map.Entry<String, String> e : expectedSnippets.entrySet()) {
                    Finding f = ctx.passiveFindings().stream()
                            .filter(x -> e.getKey().equals(x.ruleId())).findFirst().orElse(null);
                    Expect.notNull(f, "rule fired: " + e.getKey());
                    Expect.equal(f.evidence().snippet(), e.getValue(), "minimized snippet for " + e.getKey());
                }
                assertZeroLeakAcrossPipeline(ctx, List.of(marker));
                assertZeroLeakAfterCappedExport(ctx, List.of(marker), 256);
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                deleteDir(rulesDir);
            }
        });

        Harness.test("Wave 10 P2-1 incomplete inline script crossing 256 KiB HTML boundary fails closed", () -> {
            final int htmlLimit = 256 * 1024;
            String head = "HTML_SM_HEAD_1031";
            String tail = "HTML_SM_TAIL_1032";
            String open = "<html><body><script>";
            String smPrefix = "//# sourceMappingURL=https://dev:";
            String cred = head + "_" + "r".repeat(16) + "_" + tail;
            String suffix = "@cdn.invalid/inline.js.map\n</script></body></html>";
            int padLen = (htmlLimit + 10) - open.length() - smPrefix.length() - cred.length();
            String html = open + "a".repeat(padLen) + smPrefix + cred + suffix;

            HttpService svc = new HttpService("html10.example", 443, true);
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeUrl(svc, "/", true);
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            reg.bindSettings(ctx.settings());
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.store().add(makeEntry("proxy", svc,
                        "GET /inline.html HTTP/1.1\r\nHost: html10.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + html));
                Expect.isTrue(eng.awaitIdle(10_000), "wave 10 p2-1 idle");
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            }

            Finding smFinding = ctx.passiveFindings().stream()
                    .filter(f -> JsAttackSurfaceRule.RULE_ID.equals(f.ruleId()) && "/inline.html".equals(f.path()))
                    .findFirst().orElse(null);
            Expect.notNull(smFinding, "truncated inline script emitted JS source-map finding");
            Expect.equal(smFinding.evidence().snippet(), "//# sourceMappingURL=[REDACTED]", "truncated inline ref redacted");
            assertZeroLeakAcrossPipeline(ctx, List.of(head, tail));
            assertZeroLeakAfterCappedExport(ctx, List.of(head, tail), 256);
        });
    }

    private static String compactJson(String head, String tail, int totalLength) {
        String padKey = ",\"p\":\"";
        String padClose = "\"";
        int fixed = head.length() + padKey.length() + padClose.length() + tail.length();
        int padLen = Math.max(0, totalLength - fixed);
        String out = head + padKey + "x".repeat(padLen) + padClose + tail;
        if (out.length() != totalLength) {
            throw new IllegalStateException("expected JSON length " + totalLength + ", got " + out.length());
        }
        return out;
    }

    private static void assertZeroLeakAfterCappedExport(SuiteContext ctx, List<String> markers, int bodyCapBytes) {
        Path tmp = null;
        try {
            tmp = Files.createTempDirectory("axiom-w9-capped-");
            File proj = tmp.resolve("capped.osuite").toFile();
            StateIO.SaveOptions so = new StateIO.SaveOptions();
            so.inScopeOnly = true;
            so.bodyCapBytes = bodyCapBytes;
            StateIO.save(ctx, proj, so);
            SuiteContext restored = new SuiteContext();
            StateIO.restore(restored, proj, StateIO.OpenMode.TRUSTED);

            Report.Options opt = new Report.Options();
            opt.requests = Report.Messages.NONE;
            opt.responses = Report.Messages.NONE;
            String xml = Report.xml(restored.issues(), opt);
            String html = Report.html(restored.issues(), opt);
            for (String marker : markers) {
                for (LogEntry le : restored.store().all()) {
                    if (le.response() != null) {
                        Expect.isFalse(le.response().bodyText().contains(marker), "capped history body leaked " + marker);
                    }
                }
                for (Finding f : restored.passiveFindings()) {
                    Expect.isFalse(f.evidence().snippet().contains(marker), "capped finding evidence leaked " + marker);
                    Expect.isFalse(f.detail().contains(marker), "capped finding detail leaked " + marker);
                }
                for (Issue i : restored.issues()) {
                    if (i.response() != null) {
                        Expect.isFalse(i.response().bodyText().contains(marker), "capped issue body leaked " + marker);
                    }
                    Expect.isFalse(i.evidence().contains(marker), "capped issue evidence leaked " + marker);
                    Expect.isFalse(i.detail().contains(marker), "capped issue detail leaked " + marker);
                }
                Expect.isFalse(xml.contains(marker), "capped XML NONE leaked " + marker);
                Expect.isFalse(html.contains(marker), "capped HTML NONE leaked " + marker);
            }
        } catch (Exception e) {
            throw new AssertionError(e);
        } finally {
            deleteDir(tmp);
        }
    }

    private static void assertZeroLeakAcrossPipeline(SuiteContext ctx, List<String> markers) {
        for (String marker : markers) {
            for (Finding f : ctx.passiveFindings()) {
                Expect.isFalse(f.targetUrl().contains(marker), "Finding.targetUrl leaked " + marker);
                Expect.isFalse(f.path().contains(marker), "Finding.path leaked " + marker);
                Expect.isFalse(f.detail().contains(marker), "Finding.detail leaked " + marker);
                Expect.isFalse(f.dedupeKey().contains(marker), "Finding.dedupeKey leaked " + marker);
                Expect.isFalse(f.evidence().snippet().contains(marker), "Finding.evidence leaked " + marker + ": " + f.evidence().snippet());
            }
            for (Issue i : ctx.issues()) {
                Expect.isFalse(i.path().contains(marker), "Issue.path leaked " + marker);
                Expect.isFalse(i.detail().contains(marker), "Issue.detail leaked " + marker);
                Expect.isFalse(i.evidence().contains(marker), "Issue.evidence leaked " + marker);
                for (String loc : i.locations()) {
                    Expect.isFalse(loc.contains(marker), "Issue.location leaked " + marker);
                }
            }
        }

        Path tmp = null;
        try {
            tmp = Files.createTempDirectory("axiom-w6-matrix-");
            File proj = tmp.resolve("matrix.osuite").toFile();
            StateIO.save(ctx, proj, new StateIO.SaveOptions());
            SuiteContext restored = new SuiteContext();
            StateIO.restore(restored, proj, StateIO.OpenMode.TRUSTED);

            Report.Options opt = new Report.Options();
            opt.requests = Report.Messages.NONE;
            opt.responses = Report.Messages.NONE;
            String xml = Report.xml(restored.issues(), opt);
            String html = Report.html(restored.issues(), opt);
            for (String marker : markers) {
                for (Finding f : restored.passiveFindings()) {
                    Expect.isFalse(f.evidence().snippet().contains(marker), "Restored Finding.evidence leaked " + marker);
                    Expect.isFalse(f.detail().contains(marker), "Restored Finding.detail leaked " + marker);
                }
                for (Issue i : restored.issues()) {
                    Expect.isFalse(i.evidence().contains(marker), "Restored Issue.evidence leaked " + marker);
                    Expect.isFalse(i.detail().contains(marker), "Restored Issue.detail leaked " + marker);
                }
                Expect.isFalse(xml.contains(marker), "XML NONE leaked " + marker);
                Expect.isFalse(html.contains(marker), "HTML NONE leaked " + marker);
            }
        } catch (Exception e) {
            throw new AssertionError(e);
        } finally {
            deleteDir(tmp);
        }
    }

    private static void invokeImportSettings(Settings s, String kind, Path file) throws Exception {
        Method m = StateIO.class.getDeclaredMethod("importSettingsFromFile", Settings.class, String.class, Path.class);
        m.setAccessible(true);
        m.invoke(null, s, kind, file);
    }

    private static byte[] invokeSessionStateBytes(SuiteContext ctx, StateIO.SaveOptions so) throws Exception {
        Method m = StateIO.class.getDeclaredMethod("sessionStateBytes", SuiteContext.class, StateIO.SaveOptions.class);
        m.setAccessible(true);
        return (byte[]) m.invoke(null, ctx, so);
    }

    private static LogEntry makeEntry(String tool, HttpService svc, String req, String resp) {
        LogEntry e = new LogEntry(tool, svc, new HttpMessage(Bytes.bytes(req)));
        if (resp != null) e.setResponse(new HttpMessage(Bytes.bytes(resp)));
        return e;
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
