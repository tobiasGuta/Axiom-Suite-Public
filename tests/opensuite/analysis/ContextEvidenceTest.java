package opensuite.analysis;

import opensuite.analysis.api.*;
import opensuite.analysis.declarative.DeclarativeRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

public final class ContextEvidenceTest {
    private final PassiveRuleRegistry rules = DefaultPassiveRules.createDefaultRegistry();

    private static byte[] bytes(String text) { return text.getBytes(StandardCharsets.UTF_8); }

    private static PassiveContext exchange(String headers, String body, String responseHeaders, String response) {
        return PassiveContext.of(37, ProvenanceSource.PROXY, "unit.example", 443, true, true,
                bytes("POST /resource HTTP/1.1\r\nHost: unit.example\r\n" + headers + "\r\n" + body),
                bytes("HTTP/1.1 200 OK\r\n" + responseHeaders + "\r\n" + response));
    }

    private static PassiveContext json(String body) {
        return exchange("Content-Type: application/json\r\n", body, "", "ok");
    }

    private List<Finding> check(String id, PassiveContext ctx) {
        return rules.find(id).orElseThrow().analyze(ctx);
    }

    private static void observation(Finding f) {
        Expect.equal(f.severity(), FindingSeverity.INFO, f.title());
        Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, f.title());
        Expect.isTrue(!f.detail().isBlank(), "reason included");
    }

    private static String sample(String key, String value) {
        return """
                {"west":{"%s":"%s","n":4,"label":"left"},"east":{"label":"right","n":5,"%s":"%s"}}
                """.formatted(key, value, key, value).trim();
    }

    public void run() {
        Harness.suite("Context and evidence across passive rule families");
        Harness.test("Retired rules and external scanner are absent even before profile filtering", () -> {
            for (String suffix : List.of("HSTS-001", "COOKIE-001", "HDR-001", "HDR-002", "AUTH-001", "AUTH-003"))
                Expect.isTrue(rules.find("AX-PASSIVE-" + suffix).isEmpty(), "retired " + suffix);
            Expect.isTrue(getClass().getResource("/opensuite/engine/ZapEngine.class") == null, "no scanner adapter");
        });
        Harness.test("Shared credential context excludes unrelated words, empty values and cookie attributes", () -> {
            for (String cookie : List.of("residence=1", "author=1", "session_display=x", "csrf_token=abc",
                    "sid=", "token=blue", "user=anonymous", "account=demo", "authorship=s")) {
                var ctx = exchange("Cookie: " + cookie + "\r\n", "",
                        "Age: 45\r\nContent-Type: text/html\r\nSet-Cookie: " + cookie + "; session=abc\r\n",
                        "<form method='post' action='/save'><input name='title'></form>");
                for (String id : List.of("AX-SIGNAL-CACHE-001", "AX-PASSIVE-CACHE-001",
                        "AX-PASSIVE-CSRF-001"))
                    Expect.isTrue(check(id, ctx).isEmpty(), id + " " + cookie);
            }
        });
        Harness.test("Credentials plus caching stay tentative, with no values in details", () -> {
            for (String carrier : List.of("Cookie: pref=on; unit-session=VALUE", "Authorization: Bearer VALUE")) {
                var ctx = exchange(carrier + "\r\n", "", "Age: 12\r\nCache-Control: public\r\n", "shared text");
                for (String rule : List.of("AX-SIGNAL-CACHE-001", "AX-PASSIVE-CACHE-001")) {
                    Finding f = check(rule, ctx).getFirst();
                    observation(f);
                    Expect.isFalse(f.detail().contains("VALUE"), "secret omitted");
                    Expect.isTrue(f.evidence().endOffset() > f.evidence().startOffset(), "retains precise evidence");
                }
            }
        });
        Harness.test("Cache directives are tokens and quoted arguments stay opaque", () -> {
            var cc = CacheDirectives.parse(List.of("x-private=1, extra=\"a, no-store, private\"", "Public"));
            Expect.isTrue(!cc.restricted() && cc.shared(), "quoted extensions");
            for (String control : List.of("private", "NO-STORE", "public, private=\"Field-A, Field-B\"")) {
                var ctx = exchange("Cookie: session=xyz\r\n", "", "Age: 4\r\nCache-Control: " + control + "\r\n", "body");
                Expect.isTrue(check("AX-SIGNAL-CACHE-001", ctx).isEmpty(), "restricted cache");
                Expect.isTrue(check("AX-PASSIVE-CACHE-001", ctx).isEmpty(), "restricted hygiene");
            }
        });
        Harness.test("Repeated labels across sibling measurements are ignored across name-only categories", () -> {
            int i = 0;
            for (String name : List.of("account_id", "endpoint", "path", "expression", "role")) {
                String rule = "AX-SIGNAL-HUNT-00" + (++i);
                String body = sample(name, "common");
                Expect.isTrue(check(rule, json(body)).isEmpty(), name);
                String independent = body.substring(0, body.length()-1) + ",\"" + name + "\":\"different\"}";
                Finding f = check(rule, json(independent)).getFirst();
                observation(f);
                Expect.equal(f.evidence().startOffset(), independent.lastIndexOf(name), "independent occurrence");
            }
        });
        Harness.test("Arrays, distinct inputs and value-backed rules survive repeated-label filtering", () -> {
            for (String body : List.of("[{\"path\":\"a\",\"n\":1,\"m\":\"x\"},{\"path\":\"a\",\"n\":2,\"m\":\"y\"}]",
                    sample("path", "common").replaceFirst("common", "other"),
                    "{\"a\":{\"path\":\"one\"},\"b\":{\"path\":\"one\"}}"))
                Expect.equal(check("AX-SIGNAL-HUNT-003", json(body)).size(), 1, "independent field");
            Expect.equal(check("AX-SIGNAL-HUNT-006", json(sample("payload", "gASVabc"))).size(), 1, "value match");
        });
        Harness.test("JSON fields retain original byte offsets and reject ambiguous documents", () -> {
            var ctx = json("{\"note\":\"café\",\"file\":\"demo\"}");
            var f = check("AX-SIGNAL-HUNT-003", ctx).getFirst();
            Expect.equal(ctx.requestBodyTextBounded(512).substring(f.evidence().startOffset(), f.evidence().endOffset()), "file", "wire bytes");
            for (String body : List.of("{\"file\":4,", "{\"file\":1,\"file\":2}", "{\"file\":\"a\"}" + " ".repeat(262144)))
                Expect.isTrue(check("AX-SIGNAL-HUNT-003", json(body)).isEmpty(), "no ambiguous span");
        });
        Harness.test("Custom name-only leads inherit observation policy independent of vocabulary", () -> {
            var spec = DeclarativeRuleDefinition.parseRuleSpec(Map.of("id", "test.custom", "name", "Candidate",
                    "kind", "LEAD", "matchType", "PARAM_NAME", "paramNames", List.of("dimension"),
                    "severity", "HIGH", "confidence", "CERTAIN"), "User");
            var f = new DeclarativeRule(spec).analyze(json(sample("dimension", "constant"))).getFirst();
            observation(f);
            Expect.isTrue(f.detail().contains("field name"), "explains basis");
        });
        Harness.test("Embedded tokens explain context without inferring a session", () -> {
            var b64 = Base64.getUrlEncoder().withoutPadding();
            String token = b64.encodeToString(bytes("{\"alg\":\"RS256\",\"kid\":\"v1\"}")) + "."
                    + b64.encodeToString(bytes("{\"role\":\"VALUE\"}")) + ".AA";
            var ctx = exchange("", "", "Content-Type: text/html\r\n", "<div data-any='" + token + "'></div>");
            var found = check("AX-SIGNAL-JWT-001", ctx);
            Expect.equal(found.size(), 1, "claim, key and expiration grouped");
            for (var f : found) {
                observation(f);
                Expect.isTrue(f.detail().contains("HTML attribute") && !f.detail().contains("VALUE"), "purpose unknown");
                Expect.equal(ctx.responseBodyTextBounded(512).substring(f.evidence().startOffset(),
                        f.evidence().endOffset()), token, "exact token");
            }
        });
        Harness.test("Proximity and coincidence alone are observations", () -> {
            var ctx = exchange("Content-Type: application/x-www-form-urlencoded\r\n", "q=sampleValue",
                    "Content-Type: text/html\r\n", "<p>sampleValue</p><script>let x=location.hash; el.innerHTML='';</script>");
            for (String id : List.of("AX-SIGNAL-JS-001", "AX-SIGNAL-REFL-001"))
                observation(check(id, ctx).getFirst());
        });
        Harness.test("Publication checks exchange and section, leaves verified findings alone", () -> {
            var ctx = json("{}");
            for (int end : List.of(2, 300)) {
                var ev = EvidenceRef.of(ctx.exchangeId(), EvidenceSection.REQUEST_BODY, 0, end, 1, 1, "label");
                var f = Finding.builder("example", ctx, ev).title("Example").confidence(FindingConfidence.CERTAIN)
                        .severity(FindingSeverity.HIGH).detail("Observed").build();
                var lead = f.forPublication(ctx, "LEAD");
                if (end == 2) {
                    Expect.equal(lead.confidence(), FindingConfidence.FIRM, "lead ceiling");
                    Expect.equal(f.forPublication(ctx, "FINDING"), f, "direct evidence");
                } else {
                    observation(lead);
                    Expect.equal(lead.evidence().startOffset(), -1, "no fabricated range");
                }
            }
            var ev = EvidenceRef.of(38, EvidenceSection.REQUEST_BODY, 0, 1, 1, 1, "other");
            var foreign = Finding.builder("example", ctx, ev).title("Other").build();
            Expect.isTrue(foreign.forPublication(ctx, "LEAD") == null, "wrong exchange");
        });
    }
}
