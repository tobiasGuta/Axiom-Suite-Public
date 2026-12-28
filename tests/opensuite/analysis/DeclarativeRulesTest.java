package opensuite.analysis;

import opensuite.testkit.SyntheticValues;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.declarative.SimpleJson;
import opensuite.analysis.rules.disclosure.StackTraceDisclosureRule;
import opensuite.analysis.rules.secrets.ExposedSecretsRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.scanner.ScannerTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsDialog;
import opensuite.ui.api.SettingsDialogHost.PageSpec;

import javax.swing.JButton;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Tests for Phase 3B zero-dependency declarative JSON rule engine, expanded default
 * signature packs, user rule overrides, malformed-file resilience, and live reload.
 */
public final class DeclarativeRulesTest {

    public void run() {
        Harness.suite("declarative JSON rule engine (Phase 3B)");

        Harness.test("SimpleJson parses nested objects, arrays, escapes, and rejects malformed JSON", () -> {
            Map<String, Object> obj = SimpleJson.parseObject(
                    "{\"id\":\"T-1\",\"enabled\":true,\"codes\":[200,201],\"nested\":{\"msg\":\"hi\\n\\\"world\\\"\"}}");
            Expect.equal(SimpleJson.str(obj, "id", ""), "T-1", "string field");
            Expect.isTrue(SimpleJson.bool(obj, "enabled", false), "boolean field");
            Expect.equal(SimpleJson.intList(obj, "codes"), List.of(200, 201), "int array");

            boolean threw = false;
            try { SimpleJson.parseObject("{bad json"); } catch (IllegalArgumentException e) { threw = true; }
            Expect.isTrue(threw, "malformed JSON rejected");

            boolean deepThrew = false;
            try { SimpleJson.parse("[".repeat(40) + "]".repeat(40)); } catch (IllegalArgumentException e) { deepThrew = true; }
            Expect.isTrue(deepThrew, "excessive nesting depth rejected");
        });

        Harness.test("ExposedSecretsRule loads expanded secrets.json patterns, redacts values, and skips placeholders", () -> {
            ExposedSecretsRule rule = new ExposedSecretsRule();
            Expect.equal(rule.ruleSource(), "Rule file", "source label is Rule file");

            String gcp = "AIzaSy" + SyntheticValues.sample(33);
            String gitlab = "glpat-" + SyntheticValues.sample(20);
            String openai = "sk-proj-" + SyntheticValues.sample(22);
            String anthropic = "sk-ant-" + SyntheticValues.sample(22);
            String slackHook = "https://hooks.slack.com/services/T1234567/B7654321/" + SyntheticValues.sample(20);
            String dbUri = "postgresql://admin:SuperSecretDbPass99@db.internal:5432/prod";
            String placeholder = "sk-proj-YOUR_API_KEY_REPLACE_ME_12345";
            String repeated = "sk-proj-" + "x".repeat(28);

            String body = String.join("\n", gcp, gitlab, openai, anthropic, slackHook, dbUri);
            PassiveContext ctx = pctx(1L, "cfg.example", 443, true,
                    "GET /bundle.js HTTP/1.1\r\nHost: cfg.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + body);
            List<Finding> findings = rule.analyze(ctx);
            Expect.isTrue(findings.size() >= 6, "expanded secret signatures detected: " + findings.size());
            for (Finding f : findings) {
                for (String raw : List.of(gcp, gitlab, openai, anthropic, slackHook, "SuperSecretDbPass99")) {
                    Expect.isFalse(f.evidence().snippet().contains(raw), "snippet redacts " + raw);
                    Expect.isFalse(f.detail().contains(raw), "detail redacts " + raw);
                }
            }

            PassiveContext phCtx = pctx(2L, "cfg.example", 443, true,
                    "GET /docs.txt HTTP/1.1\r\nHost: cfg.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + placeholder + "\n" + repeated);
            Expect.equal(rule.analyze(phCtx).size(), 0, "obvious placeholders ignored");
        });

        Harness.test("StackTraceDisclosureRule loads expanded stack-traces.json signatures", () -> {
            StackTraceDisclosureRule rule = new StackTraceDisclosureRule();
            Expect.equal(rule.ruleSource(), "Rule file", "source label is Rule file");

            List<String> samples = List.of(
                    "TypeError: Cannot read properties of undefined\n    at handler (/app/routes/user.js:42:13)",
                    "goroutine 17 [running]:\nmain.handle()",
                    "You're seeing this error because you have <code>DEBUG = True</code>",
                    "{\"errors\":[{\"message\":\"Cannot query field 'usr'. Did you mean 'user'?\"}]}",
                    "jinja2.exceptions.TemplateSyntaxError: unexpected end of template"
            );
            for (int i = 0; i < samples.size(); i++) {
                PassiveContext ctx = pctx(10L + i, "app.example", 443, true,
                        "GET /err HTTP/1.1\r\nHost: app.example\r\n\r\n",
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n" + samples.get(i));
                Expect.equal(rule.analyze(ctx).size(), i == 3 ? 0 : 1, "signature sample #" + i);
            }
        });

        Harness.test("Bundled exposures.json detects API/debug exposures on 200 and redacts .env", () -> {
            List<PassiveRule> rules = DeclarativeRuleLoader.loadBundledDeclarativeRules();
            Map<String, PassiveRule> byId = rules.stream().collect(Collectors.toMap(PassiveRule::id, r -> r));

            PassiveContext gql = pctx(20L, "api.example", 443, true,
                    "POST /graphql HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}");
            Expect.equal(byId.get("AX-RULE-EXP-001").analyze(gql).size(), 1, "GraphQL introspection detected");

            PassiveContext swagger = pctx(21L, "api.example", 443, true,
                    "GET /openapi.json HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"openapi\":\"3.0.1\",\"info\":{}}");
            Expect.equal(byId.get("AX-RULE-EXP-002").analyze(swagger).size(), 1, "OpenAPI spec detected");

            PassiveContext gitHead = pctx(22L, "api.example", 443, true,
                    "GET /.git/HEAD HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nref: refs/heads/main");
            Expect.equal(byId.get("AX-RULE-EXP-003").analyze(gitHead).size(), 1, ".git/HEAD detected");

            String secretEnv = "DB_PASSWORD=UltraSecretEnvPassword42";
            PassiveContext envCtx = pctx(23L, "api.example", 443, true,
                    "GET /.env HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + secretEnv);
            List<Finding> envF = byId.get("AX-RULE-EXP-004").analyze(envCtx);
            Expect.equal(envF.size(), 1, ".env detected");
            Expect.isFalse(envF.get(0).evidence().snippet().contains("UltraSecretEnvPassword42"), ".env value redacted");

            PassiveContext env404 = pctx(24L, "api.example", 443, true,
                    "GET /.env HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n" + secretEnv);
            Expect.equal(byId.get("AX-RULE-EXP-004").analyze(env404).size(), 0, "404 ignored");

            PassiveContext act = pctx(25L, "api.example", 443, true,
                    "GET /actuator HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"_links\":{\"self\":{},\"env\":{\"href\":\"/actuator/env\"}}}");
            Expect.equal(byId.get("AX-RULE-EXP-005").analyze(act).size(), 1, "Spring Actuator detected");

            PassiveContext dir = pctx(26L, "api.example", 443, true,
                    "GET /backups/ HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Index of /backups/</title><pre><a href='file'>file</a></pre></html>");
            Expect.equal(byId.get("AX-RULE-EXP-006").analyze(dir).size(), 1, "Directory listing detected");
        });

        Harness.test("Bundled hunt-params.json tags parameters and populates Insertion point through PassiveEngine", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            reg.bindSettings(ctx.settings());
            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                String json = "{\"account_id\":42,\"webhook_url\":\"https://cb.example\",\"filepath\":\"report.pdf\",\"cmd\":\"ping\",\"isAdmin\":true,\"state_blob\":\"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==\"}";
                LogEntry e = new LogEntry("proxy", new HttpService("app.example", 443, true),
                        new HttpMessage(Bytes.bytes("POST /api/action HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\n"
                                + "Content-Length: " + json.length() + "\r\n\r\n" + json)));
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}")));
                ctx.store().add(e);
                Expect.isTrue(engine.awaitIdle(5000), "engine idle");

                Set<String> params = ctx.issues().stream()
                        .filter(i -> i.ruleId().startsWith("AX-SIGNAL-HUNT-"))
                        .map(Issue::param)
                        .collect(Collectors.toSet());
                Expect.isTrue(params.containsAll(Set.of("account_id", "webhook_url", "filepath", "cmd", "isAdmin", "state_blob")),
                        "all 6 HUNT categories populated Insertion point: " + params);
            } catch (InterruptedException ex) {
                throw new AssertionError(ex);
            } finally {
                ctx.settings().remove(PassiveProfile.SETTING_PROFILE);
                ctx.settings().remove(PassiveProfile.SETTING_DISABLED_RULES);
                ctx.settings().remove(PassiveProfile.SETTING_ENABLED_RULES);
            }
        });

        Harness.test("User custom rules load, override bundled IDs, warn on malformed JSON, and live-reload", () -> {
            Path tmpDir = null;
            try {
                tmpDir = Files.createTempDirectory("axiom-user-rules-");
                Files.writeString(tmpDir.resolve("custom.json"), """
                        {
                          "id": "USER-DEBUG-001",
                          "name": "Custom Debug Header",
                          "kind": "LEAD",
                          "category": "Custom",
                          "severity": "LOW",
                          "confidence": "FIRM",
                          "dedupeScope": "ORIGIN",
                          "target": "RESPONSE_HEADER",
                          "regex": "(?im)^X-Custom-Debug:\\\\s*.+$"
                        }
                        """, StandardCharsets.UTF_8);
                Files.writeString(tmpDir.resolve("override.json"), """
                        {
                          "id": "AX-RULE-EXP-006",
                          "name": "Custom Directory Index Override",
                          "kind": "FINDING",
                          "category": "API & Debug Exposure",
                          "severity": "HIGH",
                          "confidence": "CERTAIN",
                          "target": "RESPONSE_BODY",
                          "statusCodes": [200],
                          "regex": "(?i)<title>\\\\s*Index of /"
                        }
                        """, StandardCharsets.UTF_8);
                Files.writeString(tmpDir.resolve("broken.json"), "{ invalid json", StandardCharsets.UTF_8);

                PassiveRuleRegistry reg = new PassiveRuleRegistry();
                List<String> warnings = DefaultPassiveRules.reloadAll(reg, null, tmpDir);
                Expect.equal(warnings.size(), 1, "one warning reported for broken.json");
                Expect.isTrue(warnings.get(0).contains("broken.json"), "warning names broken file");

                Expect.equal(reg.size(), 0, "failed validation leaves registry untouched");
                Files.delete(tmpDir.resolve("broken.json"));
                Expect.isTrue(DefaultPassiveRules.reloadAll(reg, null, tmpDir).isEmpty(), "clean reload succeeds");
                PassiveRule custom = reg.find("USER-DEBUG-001").orElse(null);
                Expect.notNull(custom, "custom user rule registered");
                Expect.equal(custom.ruleSource(), "User", "custom rule source is User");

                PassiveRule overridden = reg.find("AX-RULE-EXP-006").orElse(null);
                Expect.notNull(overridden, "overridden rule present");
                Expect.equal(overridden.name(), "Custom Directory Index Override", "user override replaced bundled rule");
                Expect.equal(overridden.ruleSource(), "User", "override source is User");

                // Execute custom rule end-to-end through PassiveEngine
                SuiteContext ctx = new SuiteContext();
                try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                    LogEntry e = new LogEntry("proxy", new HttpService("custom.example", 443, true),
                            new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: custom.example\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes(
                            "HTTP/1.1 200 OK\r\nX-Custom-Debug: trace-on\r\n\r\nok")));
                    ctx.store().add(e);
                    Expect.isTrue(engine.awaitIdle(5000), "engine idle");
                    Expect.isTrue(ctx.issues().stream().anyMatch(i -> "USER-DEBUG-001".equals(i.ruleId())),
                            "custom user rule emitted finding through PassiveEngine");
                }
            } catch (Exception ex) {
                throw new AssertionError(ex);
            } finally {
                // Restore default bundled signatures cleanly after temp reload.
                ExposedSecretsRule.reloadSignatures(DeclarativeRuleLoader.defaultUserRulesDir());
                StackTraceDisclosureRule.reloadSignatures(DeclarativeRuleLoader.defaultUserRulesDir());
                if (tmpDir != null) {
                    try (var s = Files.list(tmpDir)) {
                        for (Path p : s.toList()) Files.deleteIfExists(p);
                    } catch (Exception ignored) {}
                    try { Files.deleteIfExists(tmpDir); } catch (Exception ignored) {}
                }
            }
        });

        Harness.test("Tools > Scanner builds cleanly in SettingsDialog and exposes Native passive controls", () -> {
            SuiteContext ctx = new SuiteContext();
            ScannerTool scanner = new ScannerTool();
            scanner.init(ctx);
            SettingsDialog.register("Scanner", () -> {
                JTabbedPane inner = new JTabbedPane();
                for (ToolModule.Tab t : scanner.tabs()) {
                    String title = t.title();
                    if (title != null && !title.isEmpty()) {
                        title = Character.toUpperCase(title.charAt(0)) + title.substring(1);
                    }
                    inner.addTab(title, t.component());
                }
                return inner;
            });
            try {
                SwingUtilities.invokeAndWait(() -> {
                    List<String> failures = SettingsDialog.buildEveryPage(ctx);
                    Expect.equal(String.join("\n    ", failures), "",
                            "every settings page including Tools > Scanner builds cleanly");

                    SettingsDialog.DesktopSettingsDialogHost host = new SettingsDialog.DesktopSettingsDialogHost(ctx);
                    PageSpec spec = host.pages().stream()
                            .filter(p -> "Tools > Scanner".equals(p.path()))
                            .findFirst()
                            .orElse(null);
                    Expect.notNull(spec, "Tools > Scanner PageSpec present");
                    Component built = spec.factory().get();
                    Expect.isTrue(built instanceof JTabbedPane, "Scanner settings renders tabbed pane");
                    JTabbedPane tabs = (JTabbedPane) built;
                    Expect.equal(tabs.getTitleAt(0), "Native passive", "first tab is Native passive");
                    Component nativeTab = tabs.getComponentAt(0);
                    Expect.isTrue(hasButton(nativeTab, "Reload rules"), "Native passive has Reload rules button");
                    Expect.isTrue(hasButton(nativeTab, "ACheck"), "Native passive has ACheck editor");
                    Expect.isTrue(hasButton(nativeTab, "Rules folder"), "Native passive has Rules folder button");
                    Expect.isTrue(hasButton(nativeTab, "Reset to Pentest"), "Native passive has Reset to Pentest button");
                });
            } catch (Exception ex) {
                throw new AssertionError(ex);
            }
        });
    }

    private static boolean hasButton(Component root, String text) {
        if (root instanceof JButton b && text.equals(b.getText())) return true;
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                if (hasButton(child, text)) return true;
            }
        }
        return false;
    }

    private static PassiveContext pctx(long id, String host, int port, boolean secure, String req, String resp) {
        return PassiveContext.of(id, ProvenanceSource.PROXY, host, port, secure, true,
                Bytes.bytes(req), resp == null ? new byte[0] : Bytes.bytes(resp));
    }
}
