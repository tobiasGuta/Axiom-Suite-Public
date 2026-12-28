package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Unit, true-negative, and malformed-input edge-case tests for the CORS, CSRF,
 * and Open Redirect passive rule pack (Milestone 3b).
 */
public final class CorsAndCsrfRulesTest {

    public static void main(String[] args) {
        new CorsAndCsrfRulesTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("cors, csrf & open redirect passive rule pack (M3b)");

        testRulePackRegistration();
        testCorsOriginCredentialsRule();
        testCorsNullOriginRule();
        testCsrfMissingTokenRule();
        testOpenRedirectRule();
    }

    private static void testRulePackRegistration() {
        Harness.test("CorsAndCsrfRulePack exposes all 4 distinct rules", () -> {
            List<PassiveRule> rules = CorsAndCsrfRulePack.rules();
            Expect.equal(rules.size(), 4, "rule pack size");
            Set<String> ids = new HashSet<>();
            for (PassiveRule r : rules) {
                Expect.notNull(r, "rule instance");
                Expect.isTrue(r.id() != null && !r.id().isBlank(), "non-blank rule id");
                Expect.isTrue(!"AX-PASSIVE-HSTS-001".equals(r.id()), "must not duplicate HSTS rule");
                Expect.isTrue(ids.add(r.id()), "unique rule id: " + r.id());
            }
            Expect.isTrue(ids.contains(CorsOriginCredentialsRule.RULE_ID), "contains CORS-001");
            Expect.isTrue(ids.contains(CorsNullOriginRule.RULE_ID), "contains CORS-002");
            Expect.isTrue(ids.contains(CsrfMissingTokenRule.RULE_ID), "contains CSRF-001");
            Expect.isTrue(ids.contains(OpenRedirectRule.RULE_ID), "contains REDIR-001");
        });
    }

    private static void testCorsOriginCredentialsRule() {
        PassiveRule rule = new CorsOriginCredentialsRule();

        Harness.test("CORS-001 true positive: reflected cross-origin with credentials=true emits TENTATIVE lead", () -> {
            PassiveContext ctx = ctx(
                    1L, "api.example", 443, true,
                    "GET /api/me HTTP/1.1\r\nHost: api.example\r\nOrigin: https://evil.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n"
                            + "Content-Type: application/json\r\n"
                            + "Access-Control-Allow-Origin: https://evil.example\r\n"
                            + "Access-Control-Allow-Credentials: true\r\n"
                            + "\r\n{\"user\":\"alice\"}");
            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 1, "finding count");
            Finding f = findings.get(0);
            Expect.equal(f.ruleId(), "AX-PASSIVE-CORS-001", "ruleId");
            Expect.equal(rule.kind(), "LEAD", "kind is LEAD");
            Expect.equal(f.severity(), FindingSeverity.MEDIUM, "cross-site unverified lead severity");
            Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "unverified passive reflection is TENTATIVE");
            Expect.equal(f.evidence().section(), EvidenceSection.RESPONSE_HEADER, "evidence section");
            Expect.isTrue(!f.evidence().snippet().isEmpty(), "non-empty snippet");
            Expect.isTrue(f.evidence().snippet().contains("Access-Control-Allow-Origin: https://evil.example"),
                    "snippet quotes ACAO header");
            Expect.equal(f.evidence().startLine(), 3, "ACAO header line");

            // Same-site subdomain SPA -> API flow downgraded to INFO / TENTATIVE lead
            PassiveContext sameSite = ctx(
                    1L, "api.example.com", 443, true,
                    "GET /api/me HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://app.example.com\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n"
                            + "Access-Control-Allow-Origin: https://app.example.com\r\n"
                            + "Access-Control-Allow-Credentials: true\r\n\r\n{}");
            List<Finding> ss = rule.analyze(sameSite);
            Expect.equal(ss.size(), 1, "same-site lead count");
            Expect.equal(ss.get(0).severity(), FindingSeverity.INFO, "same-site SPA->API downgraded to INFO");
            Expect.equal(ss.get(0).confidence(), FindingConfidence.TENTATIVE, "same-site confidence TENTATIVE");
        });

        Harness.test("CORS-001 true positive: wildcard ACAO with credentials=true", () -> {
            PassiveContext ctx = ctx(
                    2L, "api.example", 443, true,
                    "GET /api/config HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n"
                            + "Access-Control-Allow-Origin: *\r\n"
                            + "Access-Control-Allow-Credentials: true\r\n\r\n{}");
            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 1, "wildcard+creds finding count");
            Finding f = findings.get(0);
            Expect.equal(f.ruleId(), "AX-PASSIVE-CORS-001", "ruleId");
            Expect.equal(f.severity(), FindingSeverity.INFO, "wildcard is rejected with credentials");
            Expect.equal(f.effectiveKind(rule.kind()), "INVENTORY", "wildcard is inventory");
            Expect.equal(f.confidence(), FindingConfidence.FIRM, "observed header pair");
            Expect.isTrue(f.evidence().snippet().contains("Access-Control-Allow-Origin: *"), "snippet quotes *");
        });

        Harness.test("CORS-001 true negative: no credentials, same-origin reflection, or allowlist mismatch", () -> {
            PassiveContext noCreds = ctx(
                    3L, "api.example", 443, true,
                    "GET /api/public HTTP/1.1\r\nHost: api.example\r\nOrigin: https://evil.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.example\r\n\r\n{}");
            Expect.equal(rule.analyze(noCreds).size(), 0, "no ACAC=true");

            PassiveContext wildcardNoCreds = ctx(
                    4L, "api.example", 443, true,
                    "GET /api/public HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: false\r\n\r\n{}");
            Expect.equal(rule.analyze(wildcardNoCreds).size(), 0, "wildcard with ACAC=false");

            PassiveContext sameOrigin = ctx(
                    5L, "api.example", 443, true,
                    "POST /api/save HTTP/1.1\r\nHost: api.example\r\nOrigin: https://api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://api.example\r\n"
                            + "Access-Control-Allow-Credentials: true\r\n\r\n{}");
            Expect.equal(rule.analyze(sameOrigin).size(), 0, "same-origin reflection ignored");
        });

        Harness.test("CORS-001 edge cases: null ctx, no response, malformed headers", () -> {
            Expect.equal(rule.analyze(null).size(), 0, "null ctx");
            PassiveContext noResp = ctx(
                    6L, "api.example", 443, true,
                    "GET /api HTTP/1.1\r\nHost: api.example\r\nOrigin: not a uri\r\n\r\n",
                    null);
            Expect.isFalse(noResp.hasResponse(), "hasResponse is false");
            Expect.equal(rule.analyze(noResp).size(), 0, "no response");

            PassiveContext malformed = ctx(
                    7L, "api.example", 443, true,
                    "GET /api HTTP/1.1\r\nHost: api.example\r\nOrigin: ://bad\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: \r\nAccess-Control-Allow-Credentials: true\r\n\r\n");
            Expect.equal(rule.analyze(malformed).size(), 0, "malformed/empty ACAO");
        });
    }

    private static void testCorsNullOriginRule() {
        PassiveRule rule = new CorsNullOriginRule();

        Harness.test("CORS-002 true positive: ACAO null with and without credentials", () -> {
            PassiveContext withCreds = ctx(
                    10L, "app.example", 443, true,
                    "GET /account HTTP/1.1\r\nHost: app.example\r\nOrigin: null\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n"
                            + "Access-Control-Allow-Origin: null\r\n"
                            + "Access-Control-Allow-Credentials: true\r\n\r\n{}");
            List<Finding> highFindings = rule.analyze(withCreds);
            Expect.equal(highFindings.size(), 1, "null+creds finding count");
            Finding f1 = highFindings.get(0);
            Expect.equal(f1.ruleId(), "AX-PASSIVE-CORS-002", "ruleId");
            Expect.equal(f1.severity(), FindingSeverity.MEDIUM, "elevated severity with credentials");
            Expect.equal(f1.confidence(), FindingConfidence.TENTATIVE, "confidence");
            Expect.equal(f1.evidence().section(), EvidenceSection.RESPONSE_HEADER, "evidence section");
            Expect.isTrue(f1.evidence().snippet().contains("Access-Control-Allow-Origin: null"), "snippet");

            PassiveContext withoutCreds = ctx(
                    11L, "app.example", 443, true,
                    "GET /data HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: null\r\n\r\n{}");
            List<Finding> medFindings = rule.analyze(withoutCreds);
            Expect.equal(medFindings.size(), 1, "null without creds finding count");
            Expect.equal(medFindings.get(0).severity(), FindingSeverity.LOW, "lower severity without creds");
            Expect.equal(medFindings.get(0).confidence(), FindingConfidence.TENTATIVE, "confidence");
        });

        Harness.test("CORS-002 true negative: explicit origin or absent ACAO", () -> {
            PassiveContext benign = ctx(
                    12L, "app.example", 443, true,
                    "GET /data HTTP/1.1\r\nHost: app.example\r\nOrigin: https://trusted.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://trusted.example\r\n\r\n{}");
            Expect.equal(rule.analyze(benign).size(), 0, "explicit origin");
        });

        Harness.test("CORS-002 edge cases: null ctx, no response, malformed response", () -> {
            Expect.equal(rule.analyze(null).size(), 0, "null ctx");
            PassiveContext noResp = ctx(
                    13L, "app.example", 443, true,
                    "GET /data HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response");

            PassiveContext emptyResp = ctx(
                    14L, "app.example", 443, true,
                    "GET /data HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "GARBAGE");
            Expect.equal(rule.analyze(emptyResp).size(), 0, "malformed response");
        });
    }

    private static void testCsrfMissingTokenRule() {
        PassiveRule rule = new CsrfMissingTokenRule();

        Harness.test("CSRF-001 true positive: authenticated HTML POST forms (double/single/unquoted)", () -> {
            String html = "<html><body>\n"
                    + "<form action=\"/profile/email\" method=\"POST\">\n"
                    + "  <input type=\"hidden\" name=\"user_id\" value=\"42\">\n"
                    + "  <input type=\"email\" name=\"email\">\n"
                    + "</form>\n"
                    + "<form action='/profile/delete' method='post'>\n"
                    + "  <input type=\"text\" name=\"csrf_fake\">\n"
                    + "</form>\n"
                    + "<form action=/profile/theme method=Post>\n"
                    + "  <!-- <input type=\"hidden\" name=\"_token\" value=\"commented\"> -->\n"
                    + "  <button type=submit>Save</button>\n"
                    + "</form>\n"
                    + "</body></html>";
            PassiveContext ctx = ctx(
                    20L, "portal.example", 443, true,
                    "GET /settings HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=supersecretcookie\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html);
            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 3, "all 3 unprotected POST forms detected");
            Finding f = findings.get(0);
            Expect.equal(f.ruleId(), "AX-PASSIVE-CSRF-001", "ruleId");
            Expect.equal(rule.kind(), "LEAD", "CSRF passive rule is LEAD");
            Expect.equal(f.severity(), FindingSeverity.LOW, "severity");
            Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "confidence");
            Expect.equal(f.evidence().section(), EvidenceSection.RESPONSE_BODY, "evidence section");
            Expect.isTrue(f.evidence().snippet().contains("<form"), "evidence snippet shows form tag");
            Expect.isTrue(!f.evidence().snippet().contains("supersecretcookie"), "no cookie leakage");
            Expect.equal(f.evidence().startLine(), 2, "form start line in body");
        });

        Harness.test("CSRF-001 true positive: Set-Cookie or Authorization auth context also triggers", () -> {
            PassiveContext setCookieCtx = ctx(
                    21L, "portal.example", 443, true,
                    "GET /login-step2 HTTP/1.1\r\nHost: portal.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc; HttpOnly\r\nContent-Type: text/html\r\n\r\n"
                            + "<form method=post action=\"/confirm\"><input type=submit></form>");
            Expect.equal(rule.analyze(setCookieCtx).size(), 1, "Set-Cookie establishes session context");

            PassiveContext bearerCtx = ctx(
                    22L, "portal.example", 443, true,
                    "GET /admin HTTP/1.1\r\nHost: portal.example\r\nAuthorization: Bearer tok\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xhtml+xml\r\n\r\n"
                            + "<form method=\"post\" action=\"/kick\"></form>");
            Expect.equal(rule.analyze(bearerCtx).size(), 1, "Authorization header establishes auth context");
        });

        Harness.test("CSRF-001 true negative: protected tokens, GET forms, unauthenticated, JSON, comments/scripts", () -> {
            String protectedHtml = "<html><body>"
                    + "<form method=\"post\" action=\"/a\"><input type=\"hidden\" name=\"csrf_token\" value=\"t1\"></form>"
                    + "<form method='post' action='/b'><input name='XSRF-TOKEN' type='HIDDEN' value='t2'></form>"
                    + "<form method=post action=/c><input type=hidden name=_token value=t3></form>"
                    + "<form method=\"POST\" action=\"/d\"><input type=\"hidden\" name=\"authenticity_token\" value=\"t4\"></form>"
                    + "<form method=\"post\" action=\"/e\"><input type=\"hidden\" name=\"__RequestVerificationToken\" value=\"t5\"></form>"
                    + "<form method=\"get\" action=\"/search\"><input name=\"q\"></form>"
                    + "<form action=\"/implicit-get\"><input name=\"q\"></form>"
                    + "<!-- <form method=\"post\" action=\"/commented\"></form> -->"
                    + "<script>const tpl = '<form method=\"post\" action=\"/js\"></form>';</script>"
                    + "</body></html>";
            PassiveContext protectedCtx = ctx(
                    23L, "portal.example", 443, true,
                    "GET /forms HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + protectedHtml);
            Expect.equal(rule.analyze(protectedCtx).size(), 0, "protected, GET, commented, and script forms safe");

            PassiveContext unauthCtx = ctx(
                    24L, "portal.example", 443, true,
                    "GET /contact HTTP/1.1\r\nHost: portal.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"post\"></form>");
            Expect.equal(rule.analyze(unauthCtx).size(), 0, "unauthenticated form ignored");

            PassiveContext jsonCtx = ctx(
                    25L, "portal.example", 443, true,
                    "GET /api HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                            + "{\"html\":\"<form method=\\\"post\\\"></form>\"}");
            Expect.equal(rule.analyze(jsonCtx).size(), 0, "non-HTML content-type ignored");

            PassiveContext analyticsCookieCtx = ctx(
                    251L, "portal.example", 443, true,
                    "GET /contact HTTP/1.1\r\nHost: portal.example\r\nCookie: _ga=GA1.2.123; theme=dark\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"post\" action=\"/contact\"></form>");
            Expect.equal(rule.analyze(analyticsCookieCtx).size(), 0, "non-session analytics cookies ignored");

            PassiveContext loginFormCtx = ctx(
                    252L, "portal.example", 443, true,
                    "GET /login HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"post\" action=\"/login\"></form>");
            Expect.equal(rule.analyze(loginFormCtx).size(), 0, "benign /login form ignored");
        });

        Harness.test("CSRF-001 edge cases: no response, malformed tags, >256 KiB bound, raw bytes untouched", () -> {
            Expect.equal(rule.analyze(null).size(), 0, "null ctx");
            PassiveContext noResp = ctx(
                    26L, "portal.example", 443, true,
                    "GET / HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response");

            PassiveContext malformed = ctx(
                    27L, "portal.example", 443, true,
                    "GET / HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<form method=\"post\" <input unclosed");
            Expect.equal(rule.analyze(malformed).size(), 0, "malformed unclosed tag yields 0 exceptions");

            byte[] padding = new byte[CsrfMissingTokenRule.MAX_HTML_SCAN_BYTES + 1024];
            Arrays.fill(padding, (byte) ' ');
            String oversized = "<html><body>" + new String(padding, StandardCharsets.ISO_8859_1)
                    + "<form method=\"post\" action=\"/late\"></form></body></html>";
            PassiveContext bigCtx = ctx(
                    28L, "portal.example", 443, true,
                    "GET /big HTTP/1.1\r\nHost: portal.example\r\nCookie: sid=1\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + oversized);
            byte[] before = bigCtx.rawResponseBytes();
            Expect.equal(rule.analyze(bigCtx).size(), 0, "form beyond 256 KiB scan cap ignored cleanly");
            Expect.isTrue(Arrays.equals(before, bigCtx.rawResponseBytes()), "raw response bytes never mutated");
        });
    }

    private static void testOpenRedirectRule() {
        PassiveRule rule = new OpenRedirectRule();

        Harness.test("REDIR-001 true positive: 302 external Location matching query param", () -> {
            PassiveContext ctx = ctx(
                    30L, "auth.example", 443, true,
                    "GET /sso?next=https%3A%2F%2Fevil.example%2Fphish HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\n"
                            + "Location: https://evil.example/phish\r\n"
                            + "Content-Length: 0\r\n\r\n");
            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 1, "finding count");
            Finding f = findings.get(0);
            Expect.equal(f.ruleId(), "AX-PASSIVE-REDIR-001", "ruleId");
            Expect.equal(rule.kind(), "LEAD", "REDIR-001 is LEAD");
            Expect.equal(f.severity(), FindingSeverity.LOW, "severity");
            Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "confidence");
            Expect.equal(f.evidence().section(), EvidenceSection.RESPONSE_HEADER, "evidence section");
            Expect.isTrue(f.evidence().snippet().contains("Location: https://evil.example/phish"), "snippet");
            Expect.equal(f.evidence().startLine(), 2, "Location header line");
        });

        Harness.test("REDIR-001 true positive: protocol-relative // redirect and returnTo/dest params", () -> {
            PassiveContext protoRel = ctx(
                    31L, "auth.example", 443, true,
                    "GET /out?returnTo=%2F%2Fattacker.test%2Fland HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: //attacker.test/land\r\n\r\n");
            List<Finding> findings = rule.analyze(protoRel);
            Expect.equal(findings.size(), 1, "protocol-relative open redirect detected");
            Expect.equal(findings.get(0).severity(), FindingSeverity.LOW, "severity");

            for (String p : List.of("url", "redirect", "redirect_uri", "callback", "return", "goto", "dest")) {
                PassiveContext paramCtx = ctx(
                        32L, "auth.example", 443, true,
                        "GET /go?" + p + "=https%3A%2F%2Fexternal.test%2Fx HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://external.test/x\r\n\r\n");
                Expect.equal(rule.analyze(paramCtx).size(), 1, "param '" + p + "' detected");
            }
        });

        Harness.test("REDIR-001 true negative: relative path, same-origin, same-site SSO, non-3xx, or non-redirect param", () -> {
            PassiveContext relPath = ctx(
                    33L, "auth.example", 443, true,
                    "GET /login?next=%2Fdashboard HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n");
            Expect.equal(rule.analyze(relPath).size(), 0, "relative path ignored");

            PassiveContext sameOrigin = ctx(
                    34L, "auth.example", 443, true,
                    "GET /login?next=https%3A%2F%2Fauth.example%2Fhome HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: https://auth.example/home\r\n\r\n");
            Expect.equal(rule.analyze(sameOrigin).size(), 0, "same-origin redirect ignored");

            PassiveContext sameSiteSso = ctx(
                    341L, "app.example.com", 443, true,
                    "GET /sso?next=https%3A%2F%2Fauth.example.com%2Flogin HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: https://auth.example.com/login\r\n\r\n");
            Expect.equal(rule.analyze(sameSiteSso).size(), 0, "same-site subdomain SSO redirect ignored");

            PassiveContext status200 = ctx(
                    35L, "auth.example", 443, true,
                    "GET /login?next=https%3A%2F%2Fevil.example HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nLocation: https://evil.example\r\n\r\n");
            Expect.equal(rule.analyze(status200).size(), 0, "non-3xx status ignored");

            PassiveContext unrelatedParam = ctx(
                    36L, "auth.example", 443, true,
                    "GET /login?foo=https%3A%2F%2Fevil.example HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: https://evil.example\r\n\r\n");
            Expect.equal(rule.analyze(unrelatedParam).size(), 0, "unrelated param name ignored");
        });

        Harness.test("REDIR-001 edge cases: null ctx, no response, malformed URL and percent-encoding", () -> {
            Expect.equal(rule.analyze(null).size(), 0, "null ctx");
            PassiveContext noResp = ctx(
                    37L, "auth.example", 443, true,
                    "GET /go?next=https://evil.example HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response");

            PassiveContext malformed = ctx(
                    38L, "auth.example", 443, true,
                    "GET /go?next=%ZZbad HTTP/1.1\r\nHost: auth.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: http://[invalid uri\r\n\r\n");
            Expect.equal(rule.analyze(malformed).size(), 0, "malformed URI and encoding handled safely");
        });
    }

    private static PassiveContext ctx(
            long id,
            String host,
            int port,
            boolean secure,
            String rawReq,
            String rawResp) {
        byte[] reqBytes = rawReq == null ? new byte[0] : rawReq.getBytes(StandardCharsets.ISO_8859_1);
        byte[] respBytes = rawResp == null ? null : rawResp.getBytes(StandardCharsets.ISO_8859_1);
        return PassiveContext.of(id, ProvenanceSource.PROXY, host, port, secure, true, reqBytes, respBytes);
    }
}
