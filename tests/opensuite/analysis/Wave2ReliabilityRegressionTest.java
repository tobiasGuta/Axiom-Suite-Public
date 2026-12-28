package opensuite.analysis;

import opensuite.analysis.api.Finding;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.api.TriageState;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.declarative.SimpleJson;
import opensuite.analysis.rules.disclosure.VersionBannerDisclosureRule;
import opensuite.core.Bytes;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Regression suite covering Wave 2 P2/P3 reliability, reload isolation, ID reservation,
 * Settings persistence, unavailable param spans, Report suppression, SimpleJson strictness,
 * and AX-RULE-EXP-005 HAL JSON precision fixes.
 */
public final class Wave2ReliabilityRegressionTest {

    public void run() {
        Harness.suite("Wave 2 P2/P3 reliability regression");

        Harness.test("P2.2 & P2.3 per-engine signatures stay isolated, Java IDs are reserved, and reload surfaces warnings", () -> {
            Path tmpDir = null;
            try {
                tmpDir = Files.createTempDirectory("axiom-w2-rules-");
                Files.writeString(tmpDir.resolve("secrets.json"), """
                        {
                          "secrets": [
                            {
                              "kind": "custom-internal-token",
                              "label": "Custom Internal Token",
                              "fixedPrefix": "cit_",
                              "regex": "\\\\b(cit_[A-Za-z0-9]{16,})\\\\b"
                            }
                          ]
                        }
                        """, StandardCharsets.UTF_8);
                Files.writeString(tmpDir.resolve("stack-traces.json"), "{ invalid stack json", StandardCharsets.UTF_8);
                Files.writeString(tmpDir.resolve("override-java.json"), """
                        {
                          "id": "AX-PASSIVE-DISC-002",
                          "name": "Attempted Java Override",
                          "target": "RESPONSE_BODY",
                          "regex": "test"
                        }
                        """, StandardCharsets.UTF_8);

                PassiveRuleRegistry regA = DefaultPassiveRules.createDefaultRegistry();
                PassiveRuleRegistry regB = DefaultPassiveRules.createDefaultRegistry();

                List<String> warnings = DefaultPassiveRules.reloadAll(regA, null, tmpDir);
                Expect.isTrue(warnings.stream().anyMatch(w -> w.contains("stack-traces.json")),
                        "signature load warning surfaced: " + warnings);
                Expect.isTrue(warnings.stream().anyMatch(w -> w.contains("AX-PASSIVE-DISC-002")),
                        "reserved Java ID collision warned: " + warnings);

                // Java rule must NOT be replaced by JSON override
                PassiveRule bannerInA = regA.find(VersionBannerDisclosureRule.RULE_ID).orElseThrow();
                Expect.isTrue(bannerInA instanceof VersionBannerDisclosureRule, "built-in Java rule kept intact");

                Expect.isTrue(regA.find("AX-PASSIVE-SEC-001").isPresent(), "previous snapshot preserved");
                Files.delete(tmpDir.resolve("stack-traces.json"));
                Files.delete(tmpDir.resolve("override-java.json"));
                Expect.isTrue(DefaultPassiveRules.reloadAll(regA, null, tmpDir).isEmpty(), "corrected reload");
                // Custom secret signature applies ONLY to regA, NOT independent regB
                PassiveContext secretCtx = pctx(1L, "app.example", 443, true,
                        "GET /cfg.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nconst k='cit_0123456789abcdefXYZ';");
                PassiveRule secA = regA.find("AX-PASSIVE-SEC-001").orElseThrow();
                PassiveRule secB = regB.find("AX-PASSIVE-SEC-001").orElseThrow();
                Expect.equal(secA.analyze(secretCtx).size(), 1, "reloaded regA detects custom secret signature");
                Expect.equal(secB.analyze(secretCtx).size(), 0, "independent regB unaffected by regA reload");
            } catch (Exception ex) {
                throw new AssertionError(ex);
            } finally {
                deleteDir(tmpDir);
            }
        });

        Harness.test("P2.4 rule ID validation rejects separators, Custom profile persists, and rebindPassiveSettings syncs", () -> {
            boolean threw = false;
            try {
                Map<String, Object> bad = SimpleJson.parseObject(
                        "{\"id\":\"BAD,ID WITH SPACE\",\"name\":\"Bad\",\"target\":\"RESPONSE_BODY\",\"regex\":\"abc\"}");
                DeclarativeRuleDefinition.parseRuleSpec(bad, "User");
            } catch (IllegalArgumentException expected) {
                threw = true;
            }
            Expect.isTrue(threw, "invalid rule ID rejected");

            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            reg.bindSettings(ctx.settings());
            try (PassiveEngine eng = new PassiveEngine(ctx, reg)) {
                ctx.setPassiveEngine(eng);
                reg.applyProfile(PassiveProfile.CUSTOM);
                reg.saveToSettings(ctx.settings());
                Expect.equal(ctx.settings().get(PassiveProfile.SETTING_PROFILE, ""), PassiveProfile.CUSTOM,
                        "Custom profile persisted");

                ctx.settings().set(PassiveProfile.SETTING_PROFILE, PassiveProfile.COMPLIANCE);
                ctx.rebindPassiveSettings();
                Expect.equal(reg.profile(), PassiveProfile.COMPLIANCE, "rebindPassiveSettings synced live registry");
            }
        });

        Harness.test("P2.7 parameter evidence covers only the original parameter name", () -> {
            PassiveRule hunt = DeclarativeRuleLoader.loadBundledDeclarativeRules().stream()
                    .filter(r -> "AX-SIGNAL-HUNT-001".equals(r.id()))
                    .findFirst().orElseThrow();
            PassiveContext ctx = pctx(10L, "api.example", 443, true,
                    "GET /orders?account_id=42 HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
            List<Finding> out = hunt.analyze(ctx);
            Expect.equal(out.size(), 1, "HUNT finding emitted");
            Expect.isTrue(out.get(0).evidence().hasByteSpan(), "original name offset known");
            Expect.isFalse(out.get(0).evidence().hasLineSpan(), "line span marked unavailable");
            Expect.equal(ctx.requestHeaderText().substring(out.get(0).evidence().startOffset(), out.get(0).evidence().endOffset()), "account_id", "exact parameter span");
            Expect.equal(out.get(0).evidence().startLine(), -1, "startLine is -1");
        });

        Harness.test("P2.8 Report.chosen excludes SUPPRESSED issues unless dismissed issues requested", () -> {
            Issue active = Issue.builder("Active Issue").high().certain()
                    .service(new HttpService("app.example", 443, true)).path("/a").build();
            Issue suppressed = Issue.builder("Suppressed Issue").high().certain()
                    .service(new HttpService("app.example", 443, true)).path("/b").build();
            suppressed.setTriageState(TriageState.SUPPRESSED.name());

            Report.Options opts = new Report.Options();
            opts.falsePositives = false;
            List<Issue> defaultChosen = Report.chosen(List.of(active, suppressed), opts);
            Expect.equal(defaultChosen.size(), 1, "SUPPRESSED excluded by default");
            Expect.equal(defaultChosen.get(0).title(), "Active Issue", "only active issue kept");

            opts.falsePositives = true;
            Expect.equal(Report.chosen(List.of(active, suppressed), opts).size(), 2,
                    "SUPPRESSED included when falsePositives=true");
        });

        Harness.test("P3.1 SimpleJson rejects invalid \\u escapes, rejects 1e999, and preserves exact 64-bit longs", () -> {
            boolean badU = false;
            try { SimpleJson.parseObject("{\"a\":\"\\u+123\"}"); } catch (IllegalArgumentException e) { badU = true; }
            Expect.isTrue(badU, "signed \\u+123 rejected");

            boolean overflow = false;
            try { SimpleJson.parseObject("{\"n\":1e999}"); } catch (IllegalArgumentException e) { overflow = true; }
            Expect.isTrue(overflow, "non-finite 1e999 rejected");

            Map<String, Object> exact = SimpleJson.parseObject("{\"big\":9007199254740993}");
            Object bigVal = exact.get("big");
            Expect.isTrue(bigVal instanceof Long, "exact integer returned as Long, not Double");
            Expect.equal(bigVal, 9007199254740993L, "64-bit integer precision preserved");
        });

        Harness.test("AX-RULE-EXP-005 ignores generic HAL JSON _links.self and still detects Actuator endpoints", () -> {
            PassiveRule exp5 = DeclarativeRuleLoader.loadBundledDeclarativeRules().stream()
                    .filter(r -> "AX-RULE-EXP-005".equals(r.id()))
                    .findFirst().orElseThrow();
            PassiveContext hal = pctx(20L, "api.example", 443, true,
                    "GET /orders/1 HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/hal+json\r\n\r\n{\"_links\":{\"self\":{\"href\":\"/orders/1\"}}}");
            Expect.equal(exp5.analyze(hal).size(), 0, "ordinary HAL JSON does not trigger Actuator rule");

            PassiveContext act = pctx(21L, "api.example", 443, true,
                    "GET /actuator HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"_links\":{\"self\":{},\"env\":{\"href\":\"/actuator/env\"}}}");
            Expect.equal(exp5.analyze(act).size(), 1, "real Actuator links still detected");
        });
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
