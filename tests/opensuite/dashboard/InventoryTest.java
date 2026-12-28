package opensuite.dashboard;

import opensuite.analysis.DefaultPassiveRules;
import opensuite.analysis.PassiveEngine;
import opensuite.analysis.api.*;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.rules.secrets.ExposedSecretsRule;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.StateIO;

import javax.swing.*;
import java.awt.Component;
import java.awt.Container;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;

public final class InventoryTest {
    private static final HttpService SITE = new HttpService("fixture.example", 443, true);
    private static final String JS = "application/javascript";
    private static final String SAMPLE = "C7-abcdef";
    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static PassiveContext exchange(String type, String body) {
        return PassiveContext.of(7, ProvenanceSource.PROXY, SITE.host(), SITE.port(), true, true,
                bytes("GET /item HTTP/1.1\r\nHost: fixture.example\r\n\r\n"),
                bytes("HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\n\r\n" + body));
    }
    private static DeclarativeRuleDefinition.SecretSignature spec(String prefix, String type) {
        return DeclarativeRuleDefinition.parseSecretSignature(Map.of("kind", prefix, "label", prefix,
                "regex", prefix + "-[a-z]+", "credentialType", type));
    }
    private static SuiteContext mixed() throws Exception {
        SuiteContext ctx = new SuiteContext();
        PassiveRuleRegistry reg = new PassiveRuleRegistry();
        reg.register(new ExposedSecretsRule(List.of(spec("C7","CLIENT_KEY"), spec("P3","PRIVATE"), spec("Z1","UNKNOWN"))));
        var data = exchange(JS, "let values=['" + SAMPLE + "','P3-hijklm','Z1-pqrstu'];");
        try (var engine = new PassiveEngine(ctx, reg)) {
            var entry = new LogEntry("proxy", SITE, new HttpMessage(data.rawRequestBytes()));
            entry.setResponse(new HttpMessage(data.rawResponseBytes()));
            ctx.store().add(entry);
            Expect.isTrue(engine.awaitIdle(5000), "analysis finished");
            Expect.equal(ctx.issues().size(), 3, "one exchange, three classifications");
        }
        return ctx;
    }

    private static AbstractButton view(Container parent, String code) {
        for (Component child : parent.getComponents()) {
            if (child instanceof AbstractButton button && ("issues." + code).equals(button.getName())) return button;
            if (child instanceof Container group) {
                var button = view(group, code);
                if (button != null) return button;
            }
        }
        return null;
    }

    public void run() {
        Harness.suite("Inventory and credential evidence");
        Harness.test("The same arbitrary signature follows its metadata and carrier", () -> {
            for (String type : List.of("CLIENT_KEY", "PRIVATE", "IDENTIFIER", "UNKNOWN")) {
                var rule = new ExposedSecretsRule(List.of(spec("C7", type)));
                var f = rule.analyze(exchange(JS, SAMPLE)).getFirst();
                String kind = switch (type) {
                    case "CLIENT_KEY", "IDENTIFIER" -> "INVENTORY";
                    case "UNKNOWN" -> "LEAD";
                    default -> "FINDING";
                };
                Expect.equal(f.effectiveKind(rule.kind()), kind, type);
                Expect.equal(f.severity(), type.equals("PRIVATE") ? FindingSeverity.HIGH : FindingSeverity.INFO, type);
                Expect.isFalse((f.detail() + f.evidence().snippet()).contains(SAMPLE), "masked");
                if (type.equals("CLIENT_KEY")) {
                    Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "unverified restrictions");
                    var other = rule.analyze(exchange("text/plain", SAMPLE)).getFirst();
                    Expect.equal(other.effectiveKind(rule.kind()), "LEAD", "unknown audience");
                }
            }
        });
        Harness.test("Unknown signature types warn and legacy definitions enter review", () -> {
            var bundled = DeclarativeRuleLoader.loadSecretSignatures(null);
            Expect.isTrue(!bundled.isEmpty(), "credential metadata packaged");
            Expect.isTrue(bundled.stream().allMatch(s -> s.credentialType() !=
                    DeclarativeRuleDefinition.CredentialType.UNKNOWN), "every bundled signature declares its purpose");
            try {
                var dir = Files.createTempDirectory("inventory-test");
                var file = dir.resolve("secrets.json");
                try {
                    Files.writeString(file, """
                            {"secrets":[{"kind":"legacy","label":"Legacy","regex":"alpha"},
                            {"kind":"invalid","label":"Bad","regex":"beta","credentialType":"BROKEN"}]}
                            """);
                    var warnings = new java.util.ArrayList<String>();
                    var loaded = DeclarativeRuleLoader.loadSecretSignatures(dir, warnings::add);
                    Expect.equal(warnings.size(), 1, "bad policy rejected");
                    Expect.equal(loaded.stream().filter(s -> s.kind().equals("legacy")).findFirst().orElseThrow()
                            .credentialType(), DeclarativeRuleDefinition.CredentialType.UNKNOWN, "safe legacy fallback");
                } finally { Files.deleteIfExists(file); Files.deleteIfExists(dir); }
            } catch (Exception e) { throw new AssertionError(e); }
        });
        Harness.test("Sparse sibling measurements and independent fields are distinguished", () -> {
            var registry = DefaultPassiveRules.createDefaultRegistry();
            var field = registry.find("AX-SIGNAL-HUNT-003").orElseThrow();
            var url = registry.find("AX-SIGNAL-HUNT-002").orElseThrow();
            String json = """
                    {"one":{"path":"same","amount":1,"url":"sample"},"two":{"amount":3,"path":"same"}}
                    """.strip();
            var ctx = PassiveContext.of(1, ProvenanceSource.PROXY, SITE.host(), 443, true, true,
                    bytes("POST /submit HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + json),
                    bytes("HTTP/1.1 200 OK\r\n\r\nok"));
            Expect.isTrue(field.analyze(ctx).isEmpty(), "repeated measurement label");
            var f = url.analyze(ctx).getFirst().forPublication(ctx, url.kind());
            Expect.equal(f.effectiveKind(url.kind()), "INVENTORY", "standalone name match");
            Expect.equal(f.evidence().startOffset(), json.indexOf("url"), "exact name span");
            Expect.equal(registry.find("AX-SIGNAL-HUNT-006").orElseThrow().kind(), "INVENTORY", "value-based rule");
        });
        Harness.test("Classification and triage survive project export, restore and orphan recovery", () -> {
            try {
                var src = mixed();
                var inv = src.issues().stream().filter(Issue::isInventory).findFirst().orElseThrow();
                src.updateIssuesTriage(List.of(inv), TriageState.SUPPRESSED);
                var file = Files.createTempFile("inventory-", ".osuite");
                try {
                    StateIO.save(src, file.toFile());
                    var dst = new SuiteContext();
                    StateIO.restore(dst, file.toFile(), StateIO.OpenMode.TRUSTED);
                    Expect.equal(dst.issues().stream().filter(Issue::isInventory).count(), 1L, "retained");
                    dst.restoreSessionIssuesAndFindings(List.of(), dst.passiveFindings());
                    var item = dst.issues().stream().filter(Issue::isInventory).findFirst().orElseThrow();
                    Expect.equal(item.triageState(), "SUPPRESSED", "recovered from finding");
                    var options = new Report.Options();
                    options.falsePositives = true;
                    options.includeInventory = true;
                    Expect.isTrue(Report.xml(dst.issues(), options).contains("<kind>INVENTORY</kind>"), "XML");
                    Expect.isFalse(Report.html(dst.issues(), options).contains(SAMPLE), "HTML masked");
                } finally { Files.deleteIfExists(file); }
            } catch (Exception e) { throw new AssertionError(e); }
        });
        Harness.test("Dashboard isolates inventory and preserves search across views", () -> {
            try {
                var ctx = mixed();
                SwingUtilities.invokeAndWait(() -> {
                    var tool = new DashboardTool();
                    tool.init(ctx);
                    try {
                        var root = tool.canonicalView();
                        var table = tool.issuesTable();
                        var card = view(root, "inventory.card");
                        var summary = view(root, "inventory.summary");
                        Expect.equal(card.getAccessibleContext().getAccessibleName(), "Inventory (1)", "card count");
                        Expect.equal(summary.getAccessibleContext().getAccessibleName(), "Inventory (1)", "summary count");
                        Expect.equal(root.summaryTable().getRowCount(), 2, "summary excludes inventory");
                        var audit = root.selectedTaskId();
                        var crawl = root.visibleTaskCards().stream().filter(c -> !c.descriptor().id().equals(audit))
                                .findFirst().orElseThrow();
                        Expect.isTrue(view(crawl, "inventory.card") == null, "crawl has no inventory");
                        Expect.equal(table.getRowCount(), 2, "review");
                        view(root, "FINDING").doClick(0);
                        Expect.equal(table.getRowCount(), 1, "private");
                        Expect.isTrue(table.getValueAt(0, 2).toString().contains("P3"), "private title");
                        view(root, "LEAD").doClick(0);
                        Expect.equal(table.getRowCount(), 1, "lead");
                        tool.issuesSearchField().setText("C7");
                        Expect.equal(table.getRowCount(), 0, "search active");
                        var inventory = view(root, "INVENTORY");
                        Expect.isTrue(inventory.getText().contains("(1)"), "inventory count");
                        summary.doClick(0);
                        Expect.equal(root.taskTabs().getSelectedIndex(), root.taskTabs().indexOfTab("Issues"), "summary opens Issues");
                        Expect.isTrue(inventory.isSelected(), "summary selects inventory");
                        Expect.equal(tool.issuesSearchField().getText(), "C7", "shortcut preserves search");
                        Expect.equal(table.getRowCount(), 1, "search applied to inventory");
                        Expect.isTrue(table.getValueAt(0, 2).toString().startsWith("[Inventory]"), "label");
                        table.setRowSelectionInterval(0, 0);
                        Expect.isTrue(tool.issueResponseEditor().message().length() > 0, "can inspect original evidence");
                        tool.issuesSearchField().setText("");
                        view(root, "REVIEW").doClick(0);
                        Expect.equal(table.getRowCount(), 2, "review again");
                        Expect.equal(tool.issueResponseEditor().message().length(), 0, "hidden evidence cleared");
                        root.selectTask(crawl.descriptor().id());
                        Expect.isTrue(view(root, "inventory.summary") == null, "crawl summary has no inventory");
                        card.doClick(0);
                        Expect.equal(root.selectedTaskId(), audit, "card activates its task");
                        Expect.isTrue(inventory.isSelected(), "card opens inventory from another task");
                        Expect.equal(table.getRowCount(), 1, "same inventory total");
                    } finally { tool.shutdown(); }
                });
            } catch (Exception e) { throw new AssertionError(e.getCause() == null ? e : e.getCause()); }
        });
    }
}
