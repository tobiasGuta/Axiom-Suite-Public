package opensuite.analysis;

import opensuite.analysis.api.*;
import opensuite.core.*;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import static java.nio.charset.StandardCharsets.ISO_8859_1;

/** Local fixtures only. No listeners, sockets or user preference files are needed. */
public final class ACheckTest {
    private static final HttpService SERVICE = new HttpService("test.invalid", 443, true);
    private static final String REQUEST = "GET /display?note=blue HTTP/1.1\r\nHost: test.invalid\r\n\r\n";
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
    private static final String DOC = """
            {"schemaVersion":1,"revision":1,"rule":{"id":"LOCAL-QA","name":"Sample",
            "kind":"INVENTORY","redact":true,"regex":"PURPLE"}}""";

    private static ACheck.Preview preview(String document, String req, String body) {
        return ACheck.parse(document).preview(SERVICE, req.getBytes(ISO_8859_1), (OK + body).getBytes(ISO_8859_1));
    }

    private static void invalid(String input) {
        try { ACheck.parse(input); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Unexpectedly accepted invalid document");
    }

    private static LogEntry add(SuiteContext c, String response) {
        LogEntry entry = new LogEntry("proxy", SERVICE, new HttpMessage(REQUEST.getBytes(ISO_8859_1)));
        entry.setResponse(new HttpMessage(response.getBytes(ISO_8859_1)));
        c.store().add(entry);
        return entry;
    }

    private interface Run { void execute() throws Exception; }
    private static void test(String description, Run run) {
        Harness.test(description, () -> {
            try { run.execute(); }
            catch (Exception error) { throw new AssertionError(error); }
        });
    }

    public void run() {
        Harness.suite("ACheck local drafts and scanner evidence");
        test("Strict version, ID, masking, field type and unknown key checks", () -> {
            invalid(DOC.replace("redact", "redactt"));
            invalid(DOC.replace("true", "\"true\""));
            invalid(DOC.replace("true", "false"));
            invalid(DOC.replace("LOCAL-QA", "AX-RULE-EXP-006"));
            invalid(DOC.replace("schemaVersion\":1", "schemaVersion\":2"));
            invalid(DOC.replace("\"revision\":1", "\"revision\":1,\"revision\":2"));
            invalid(DOC.replace("\"regex\"", "\"unknown\":false,\"regex\""));
            invalid(DOC.replace("\"rule\":", "\"request\":\"unsaved\",\"rule\":"));
        });
        test("Preview masks the match and distinguishes incomplete content from a negative", () -> {
            var yes = preview(DOC, REQUEST, "PURPLE");
            Expect.isTrue(yes.complete() && yes.matches().size() == 1, "one complete match");
            var match = yes.matches().get(0);
            Expect.equal(match.start(), OK.length(), "full message offset");
            Expect.equal(match.finding().evidence().snippet(), "[REDACTED]", "masked");
            Expect.isTrue(!match.request() && match.finding().detail().contains("revision 1"), "provenance");
            var no = preview(DOC, REQUEST, "GRAY");
            Expect.isTrue(no.complete() && no.matches().isEmpty(), "negative");
            var limited = preview(DOC, REQUEST, " ".repeat(280000) + "PURPLE");
            Expect.isTrue(!limited.complete() && limited.matches().isEmpty(), "window");
        });
        test("URL evidence maps exact origin and absolute forms and downgrades inferred host", () -> {
            String rule = DOC.replace("INVENTORY", "FINDING").replace("\"regex\":\"PURPLE\"",
                    "\"target\":\"REQUEST_URL\",\"severity\":\"HIGH\",\"confidence\":\"CERTAIN\",\"regex\":\"display\"");
            for (String prefix : List.of("", SERVICE.url(), SERVICE.url() + ":443")) {
                String req = REQUEST.replace("GET /", "GET " + prefix + "/");
                var match = preview(rule, req, "").matches().get(0);
                Expect.equal(match.start(), req.indexOf("display"), "request target");
                Expect.equal(req.substring(match.start(), match.end()), "display", "exact range");
            }
            var inferred = preview(rule.replace("display", "invalid"), REQUEST, "").matches().get(0);
            Expect.equal(inferred.start(), -1, "no fabricated location");
            Expect.equal(inferred.finding().confidence(), FindingConfidence.TENTATIVE, "unlocated");
            Expect.equal(inferred.finding().severity(), FindingSeverity.INFO, "unlocated");
        });
        test("All four parameter modes on unrelated names and values", () -> {
            for (String mode : List.of("NAME", "VALUE", "BOTH", "EITHER")) {
                String rule = DOC.replace("\"regex\":\"PURPLE\"", "\"matchType\":\"PARAM_NAME\","
                        + "\"paramNames\":[\"palette\"],\"paramValueRegex\":\"^blue$\",\"parameterMode\":\"" + mode + "\"");
                for (boolean name : List.of(true, false)) for (boolean value : List.of(true, false)) {
                    String req = REQUEST.replace("note", name ? "palette" : "note").replace("blue", value ? "blue" : "gold");
                    boolean expected = switch (mode) {
                        case "NAME" -> name;
                        case "VALUE" -> value;
                        case "BOTH" -> name && value;
                        default -> name || value;
                    };
                    var result = preview(rule, req, "");
                    Expect.equal(result.matches().size(), expected ? 1 : 0, mode);
                    if (expected) Expect.isTrue(!result.matches().get(0).finding().evidence().snippet().contains("blue"), "masked");
                }
            }
        });
        test("An edited source cannot supply old bytes and an equal repeat repairs the highlight", () -> {
            var registry = new PassiveRuleRegistry();
            registry.register(ACheck.parse(DOC).rule());
            var c = new SuiteContext();
            try (var engine = new PassiveEngine(c, registry)) {
                var first = add(c, OK + " ".repeat(72000) + "PURPLE");
                Expect.isTrue(engine.awaitIdle(10000), "initial");
                var row = c.issues().get(0);
                c.updateIssuesTriage(List.of(row), TriageState.SUPPRESSED);
                Expect.notNull(row.evidenceSource().get(), "original snapshot");
                first.setResponse(new HttpMessage((OK + "GRAY").getBytes(ISO_8859_1)));
                c.store().updated(first);
                Expect.isTrue(row.evidenceSource().get() == null, "old range discarded");
                var fresh = add(c, OK + "PURPLE");
                Expect.isTrue(engine.awaitIdle(10000), "repeat");
                Expect.equal(c.issues().size(), 1, "one row");
                Expect.equal(row.exchangeId(), (long) fresh.number(), "new provenance");
                Expect.equal(row.triageState(), "SUPPRESSED", "triage retained");
                Expect.equal(row.evidenceRange(row.response(), false)[0], OK.length(), "correct range");
                Expect.equal(engine.stats().coverage().changed(), 1L, "freshness counter");
                add(c, OK + " ".repeat(280000));
                add(c, OK.replace("text/plain", "image/png") + "binary");
                add(c, OK.replace("text/plain", "text/plain\r\nContent-Encoding: gzip") + "plain");
                Expect.isTrue(engine.awaitIdle(10000), "coverage");
                Expect.equal(engine.stats().coverage().shortened(), 1L, "short window");
                Expect.equal(engine.stats().coverage().omitted(), 1L, "omitted media");
                Expect.equal(engine.stats().coverage().undecoded(), 1L, "failed decoding");
            }
        });
        test("Reload rejects typos and collisions, isolates drafts, persists revisions and rolls back", () -> {
            Path dir = Files.createTempDirectory("acheck-test-");
            try {
                var reg = DefaultPassiveRules.createDefaultRegistry();
                var settings = Settings.isolated();
                var plan = RuleLibrary.publish(dir, DOC);
                Expect.isTrue(reg.find("LOCAL-QA").isEmpty(), "not active while staged");
                plan.apply(reg, settings);
                Expect.isTrue(reg.isEnabled("LOCAL-QA"), "installed");
                Expect.equal(RuleLibrary.installed(dir).get("LOCAL-QA"), DOC, "round trip");
                var file = dir.resolve("demo.json");
                Files.writeString(file, "{\"id\":\"demo\",\"name\":\"Sample\",\"regex\":\"color\",\"redactt\":true}");
                Expect.isTrue(!RuleLibrary.reload(dir).errors().isEmpty(), "unknown key");
                Expect.isTrue(!DefaultPassiveRules.reloadAll(reg, settings, dir).isEmpty(), "direct reload also rejected");
                Expect.isTrue(reg.isEnabled("LOCAL-QA"), "active preserved");
                Files.writeString(file, Files.readString(file).replace("redactt","redact"));
                Files.copy(file, dir.resolve("copy.json"));
                Expect.isTrue(!RuleLibrary.reload(dir).errors().isEmpty(), "collision");
                Expect.isTrue(RuleLibrary.startup(dir).rules().stream().anyMatch(r -> r.id().equals("LOCAL-QA")), "restart");
                var second = RuleLibrary.publish(dir, DOC.replace("revision\":1", "revision\":2"));
                second.apply(reg, settings);
                Expect.equal(reg.find("LOCAL-QA").orElseThrow().ruleSource(), "ACheck r2", "new revision");
                RuleLibrary.rollback(dir).apply(reg, settings);
                Expect.equal(reg.find("LOCAL-QA").orElseThrow().ruleSource(), "ACheck r1", "rollback");
                RuleLibrary.remove(dir, "LOCAL-QA").apply(reg, settings);
                Expect.isTrue(reg.find("LOCAL-QA").isEmpty(), "removed");
            } finally {
                try (var files = Files.walk(dir)) {
                    for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
                }
            }
        });
    }
}
