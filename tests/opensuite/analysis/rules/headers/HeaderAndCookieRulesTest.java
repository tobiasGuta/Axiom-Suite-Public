package opensuite.analysis.rules.headers;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Unit tests for the Header &amp; Cookie passive analysis rule pack (Milestone 3b).
 */
public final class HeaderAndCookieRulesTest {

    private static final String DEFAULT_REQ =
            "GET /account/profile HTTP/1.1\r\nHost: app.example\r\nUser-Agent: AxiomTest/1.0\r\n\r\n";

    public static void main(String[] args) {
        new HeaderAndCookieRulesTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("header & cookie passive rules (M3b)");

        Harness.test("HeaderAndCookieRulePack exposes 2 unique rules without duplicating HSTS", () -> {
            List<PassiveRule> rules = HeaderAndCookieRulePack.rules();
            Expect.equal(rules.size(), 2, "pack rule count");

            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.registerAll(rules);
            Expect.equal(reg.size(), 2, "registered rule count");

            Set<String> ids = new HashSet<>();
            for (PassiveRule r : rules) {
                Expect.isTrue(r.id() != null && !r.id().isBlank(), "non-blank rule id");
                Expect.isTrue(r.name() != null && !r.name().isBlank(), "non-blank rule name");
                Expect.isTrue(r.category() != null && !r.category().isBlank(), "non-blank rule category");
                Expect.notNull(r.defaultSeverity(), "default severity");
                Expect.isTrue(ids.add(r.id()), "unique rule id: " + r.id());
                Expect.isFalse("AX-PASSIVE-HSTS-001".equals(r.id()), "must not duplicate HSTS rule");
            }
            Expect.isTrue(ids.contains("AX-PASSIVE-HDR-003"), "contains HDR-003");
            Expect.isTrue(ids.contains("AX-PASSIVE-COOKIE-002"), "contains COOKIE-002");
        });

        Harness.test("AX-PASSIVE-HDR-003 true positive: missing CSP and unsafe CSP variants on HTML", () -> {
            PassiveRule rule = new ContentSecurityPolicyRule();

            PassiveContext missingCsp = makeCtx(301L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>");
            List<Finding> fMissing = rule.analyze(missingCsp);
            Expect.equal(fMissing.size(), 1, "missing CSP flagged");
            Expect.equal(fMissing.get(0).ruleId(), "AX-PASSIVE-HDR-003", "ruleId");
            Expect.equal(fMissing.get(0).severity(), FindingSeverity.LOW, "missing CSP severity");
            Expect.equal(fMissing.get(0).confidence(), FindingConfidence.CERTAIN, "confidence");
            assertValidHeaderEvidence(fMissing.get(0).evidence(), 301L, "HTTP/1.1 200 OK");

            PassiveContext unsafeInline = makeCtx(302L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'\r\n\r\n<html></html>");
            List<Finding> fInline = rule.analyze(unsafeInline);
            Expect.equal(fInline.size(), 1, "unsafe-inline CSP flagged");
            Expect.equal(fInline.get(0).ruleId(), "AX-PASSIVE-HDR-003", "ruleId");
            Expect.equal(fInline.get(0).severity(), FindingSeverity.MEDIUM, "unsafe CSP severity");
            Expect.equal(fInline.get(0).confidence(), FindingConfidence.CERTAIN, "confidence");
            assertValidHeaderEvidence(fInline.get(0).evidence(), 302L, "Content-Security-Policy:");

            PassiveContext wildcardDefault = makeCtx(303L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: default-src *\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(wildcardDefault).size(), 1, "wildcard default-src flagged");

            PassiveContext noScriptSrc = makeCtx(304L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: object-src 'none'; style-src 'self'\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(noScriptSrc).size(), 1, "missing script-src and default-src flagged");

            PassiveContext unsafeEval = makeCtx(305L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: script-src 'self' 'unsafe-eval'\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(unsafeEval).size(), 1, "unsafe-eval flagged");
        });

        Harness.test("AX-PASSIVE-HDR-003 true negative: strict CSP or non-HTML response", () -> {
            PassiveRule rule = new ContentSecurityPolicyRule();
            PassiveContext strictCsp = makeCtx(306L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-r4nd0m'; "
                            + "object-src 'none'\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(strictCsp).size(), 0, "strict CSP yields 0 findings");

            PassiveContext json = makeCtx(307L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}");
            Expect.equal(rule.analyze(json).size(), 0, "non-HTML yields 0 findings");

            // CSP Level 2/3: 'unsafe-inline' is ignored by browsers when paired with nonce/strict-dynamic.
            PassiveContext modernNonceCsp = makeCtx(3071L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: script-src 'nonce-xyz' 'strict-dynamic' 'unsafe-inline'\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(modernNonceCsp).size(), 0, "modern nonce+strict-dynamic CSP with unsafe-inline yields 0 findings");

            PassiveContext cdnBypassCsp = makeCtx(3072L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: script-src 'self' https://cdn.jsdelivr.net\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(cdnBypassCsp).size(), 1, "CSP allowing bypassable CDN flagged");
        });

        Harness.test("AX-PASSIVE-HDR-003 edge cases: null, no response, malformed CSP, ReDoS resilience", () -> {
            assertEdgeCasesSafe(new ContentSecurityPolicyRule());
            PassiveRule rule = new ContentSecurityPolicyRule();
            PassiveContext semiJunk = makeCtx(308L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                            + "Content-Security-Policy: " + ";".repeat(5000) + "\r\n\r\n<html></html>");
            Expect.equal(rule.analyze(semiJunk).size(), 1, "malformed empty-directive CSP handled fast without crash");
        });

        // ---- AX-PASSIVE-COOKIE-002 ----
        Harness.test("AX-PASSIVE-COOKIE-002 true positive: HTTPS missing Secure, SameSite=None without Secure, session missing SameSite", () -> {
            PassiveRule rule = new CookieSecurityAttributesRule();
            String sessionSecret = "TopSecretSessionIdValue998877";
            PassiveContext httpsCtx = makeCtx(501L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\n"
                            + "Set-Cookie: prefs=compact; Path=/; SameSite=Lax\r\n"
                            + "Set-Cookie: session_id=" + sessionSecret + "; HttpOnly; Path=/\r\n\r\nok");

            List<Finding> httpsFindings = rule.analyze(httpsCtx);
            Expect.equal(httpsFindings.size(), 2, "both cookies flagged on HTTPS");
            Expect.equal(httpsFindings.get(0).severity(), FindingSeverity.INFO, "non-session cookie downgraded to INFO");
            Expect.equal(httpsFindings.get(1).severity(), FindingSeverity.MEDIUM, "session cookie remains MEDIUM");
            for (Finding f : httpsFindings) {
                Expect.equal(f.ruleId(), "AX-PASSIVE-COOKIE-002", "ruleId");
                Expect.equal(f.confidence(), FindingConfidence.CERTAIN, "confidence");
                assertValidHeaderEvidence(f.evidence(), 501L, "Set-Cookie:");
                Expect.isTrue(f.evidence().snippet().contains("[REDACTED]"), "cookie secret redacted");
                Expect.isFalse(f.evidence().snippet().contains(sessionSecret), "raw session secret absent from snippet");
                Expect.isFalse(f.detail().contains(sessionSecret), "raw session secret absent from detail");
            }

            // __Host- prefix violation and broad Domain on session cookie
            PassiveContext prefixAndDomain = makeCtx(5011L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\n"
                            + "Set-Cookie: __Host-sid=abc; Secure; Domain=app.example; Path=/\r\n"
                            + "Set-Cookie: auth_session=xyz; HttpOnly; Secure; SameSite=Lax; Domain=.example\r\n\r\nok");
            List<Finding> pdFindings = rule.analyze(prefixAndDomain);
            Expect.equal(pdFindings.size(), 2, "__Host- violation and broad Domain flagged");

            // Over HTTP: SameSite=None without Secure AND session cookie without SameSite
            PassiveContext httpCtx = makeCtx(502L, false, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\n"
                            + "Set-Cookie: tracker=abc12345; SameSite=None; Path=/\r\n"
                            + "Set-Cookie: csrf_token=SecretCsrfValue12345; HttpOnly; Path=/\r\n\r\nok");
            List<Finding> httpFindings = rule.analyze(httpCtx);
            Expect.equal(httpFindings.size(), 2, "SameSite=None without Secure and session missing SameSite flagged on HTTP");
            Expect.equal(httpFindings.get(0).severity(), FindingSeverity.MEDIUM, "SameSite=None without Secure severity");
            Expect.equal(httpFindings.get(1).severity(), FindingSeverity.LOW, "HTTP session missing SameSite severity");
            Expect.equal(httpFindings.get(1).confidence(), FindingConfidence.FIRM, "HTTP session missing SameSite confidence");
        });

        Harness.test("AX-PASSIVE-COOKIE-002 true negative: Secure + valid SameSite on HTTPS, and non-session on HTTP", () -> {
            PassiveRule rule = new CookieSecurityAttributesRule();
            PassiveContext safeHttps = makeCtx(503L, true, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\n"
                            + "Set-Cookie: session=abc123456; HttpOnly; Secure; SameSite=Strict; Path=/\r\n"
                            + "Set-Cookie: sso_token=xyz987654; HttpOnly; Secure; SameSite=None; Path=/\r\n"
                            + "Set-Cookie: lang=en; Secure; Path=/\r\n\r\nok");
            Expect.equal(rule.analyze(safeHttps).size(), 0, "properly attributed HTTPS cookies yield 0 findings");

            PassiveContext safeHttp = makeCtx(504L, false, DEFAULT_REQ,
                    "HTTP/1.1 200 OK\r\n"
                            + "Set-Cookie: theme=dark; Path=/\r\n"
                            + "Set-Cookie: session=abc123456; HttpOnly; SameSite=Lax; Path=/\r\n\r\nok");
            Expect.equal(rule.analyze(safeHttp).size(), 0, "non-HTTPS cookies with proper SameSite yield 0 findings");
        });

        Harness.test("AX-PASSIVE-COOKIE-002 edge cases: null, no response, malformed Set-Cookie, immutability", () -> {
            assertEdgeCasesSafe(new CookieSecurityAttributesRule());
            PassiveRule rule = new CookieSecurityAttributesRule();
            byte[] req = DEFAULT_REQ.getBytes(StandardCharsets.ISO_8859_1);
            byte[] resp = ("HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123456; Path=/\r\n\r\nok")
                    .getBytes(StandardCharsets.ISO_8859_1);
            byte[] reqSnapshot = req.clone();
            byte[] respSnapshot = resp.clone();
            PassiveContext ctx = PassiveContext.of(505L, ProvenanceSource.PROXY, "app.example", 443, true, true, req, resp);
            for (PassiveRule r : HeaderAndCookieRulePack.rules()) {
                r.analyze(ctx);
            }
            Expect.isTrue(Arrays.equals(req, reqSnapshot), "raw request bytes untouched");
            Expect.isTrue(Arrays.equals(resp, respSnapshot), "raw response bytes untouched");
            Expect.isTrue(Arrays.equals(ctx.rawResponseBytes(), respSnapshot), "context response bytes untouched");
        });
    }

    private static void assertEdgeCasesSafe(PassiveRule rule) {
        Expect.equal(rule.analyze(null).size(), 0, rule.id() + " handles null context");

        PassiveContext noResp = PassiveContext.of(
                900L,
                ProvenanceSource.PROXY,
                "edge.example",
                443,
                true,
                true,
                DEFAULT_REQ.getBytes(StandardCharsets.ISO_8859_1),
                new byte[0]);
        Expect.isFalse(noResp.hasResponse(), "noResp hasResponse == false");
        Expect.equal(rule.analyze(noResp).size(), 0, rule.id() + " handles hasResponse() == false");

        PassiveContext malformed = makeCtx(901L, true, DEFAULT_REQ, "MALFORMED_NOT_HTTP\r\n\r\n");
        List<Finding> malformedOut = rule.analyze(malformed);
        Expect.notNull(malformedOut, rule.id() + " returns non-null list on malformed bytes");
        Expect.equal(malformedOut.size(), 0, rule.id() + " emits 0 findings on malformed non-HTTP response");
    }

    private static void assertValidHeaderEvidence(EvidenceRef ref, long expectedExchangeId, String expectedPrefix) {
        Expect.notNull(ref, "EvidenceRef must not be null");
        Expect.equal(ref.exchangeId(), expectedExchangeId, "EvidenceRef exchangeId");
        Expect.equal(ref.section(), EvidenceSection.RESPONSE_HEADER, "EvidenceRef section");
        Expect.isTrue(ref.hasByteSpan(), "EvidenceRef has valid byte span");
        Expect.isTrue(ref.hasLineSpan(), "EvidenceRef has valid line span");
        Expect.isTrue(ref.snippet() != null && !ref.snippet().isBlank(), "EvidenceRef snippet non-empty");
        Expect.isTrue(ref.snippet().contains(expectedPrefix),
                "EvidenceRef snippet contains <" + expectedPrefix + ">: " + ref.snippet());
    }

    private static PassiveContext makeCtx(long exchangeId, boolean secure, String rawReq, String rawResp) {
        return PassiveContext.of(
                exchangeId,
                ProvenanceSource.PROXY,
                "app.example",
                secure ? 443 : 80,
                secure,
                true,
                rawReq.getBytes(StandardCharsets.ISO_8859_1),
                rawResp.getBytes(StandardCharsets.ISO_8859_1));
    }
}
