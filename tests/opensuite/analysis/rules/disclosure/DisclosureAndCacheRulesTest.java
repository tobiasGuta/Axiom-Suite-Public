package opensuite.analysis.rules.disclosure;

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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Unit and regression tests for the Disclosure, Cache &amp; Mixed-Content passive rule pack
 * (Milestone 3b): AX-PASSIVE-DISC-001..003, AX-PASSIVE-CACHE-001, AX-PASSIVE-MIXED-001.
 */
public final class DisclosureAndCacheRulesTest {

    private static PassiveContext exchange(
            long id,
            boolean secure,
            String rawRequest,
            String rawResponse) {
        return PassiveContext.of(
                id,
                ProvenanceSource.PROXY,
                "app.example.test",
                secure ? 443 : 80,
                secure,
                true,
                rawRequest == null ? new byte[0] : rawRequest.getBytes(StandardCharsets.ISO_8859_1),
                rawResponse == null ? new byte[0] : rawResponse.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static PassiveContext exchangeBytes(
            long id,
            boolean secure,
            String rawRequest,
            byte[] rawResponseBytes) {
        return PassiveContext.of(
                id,
                ProvenanceSource.PROXY,
                "app.example.test",
                secure ? 443 : 80,
                secure,
                true,
                rawRequest == null ? new byte[0] : rawRequest.getBytes(StandardCharsets.ISO_8859_1),
                rawResponseBytes);
    }

    private static void assertValidEvidence(Finding f, EvidenceSection expectedSection) {
        Expect.notNull(f.evidence(), "evidence");
        Expect.equal(f.evidence().section(), expectedSection, "evidence section");
        Expect.isTrue(f.evidence().snippet() != null && !f.evidence().snippet().isBlank(),
                "non-empty evidence snippet");
    }

    public void run() {
        Harness.suite("disclosure, cache & mixed-content passive rules (M3b)");

        // 0. Pack metadata and uniqueness
        Harness.test("pack exposes 5 unique passive rules without duplicating HSTS", () -> {
            List<PassiveRule> rules = DisclosureAndCacheRulePack.rules();
            Expect.equal(rules.size(), 5, "rule count");
            Set<String> ids = new HashSet<>();
            for (PassiveRule r : rules) {
                Expect.isTrue(r.id() != null && !r.id().isBlank(), "rule id non-blank");
                Expect.isTrue(!"AX-PASSIVE-HSTS-001".equals(r.id()), "must not duplicate HSTS rule");
                Expect.isTrue(ids.add(r.id()), "unique rule id: " + r.id());
            }
        });

        // 1. AX-PASSIVE-DISC-001: Stack traces & SQL errors
        Harness.test("DISC-001 detects Java stack trace, Python traceback, PHP error, and SQL errors", () -> {
            PassiveRule rule = new StackTraceDisclosureRule();

            PassiveContext javaCtx = exchange(1, true,
                    "GET /orders HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n"
                            + "java.lang.NullPointerException: Cannot invoke getId()\n"
                            + "\tat com.acme.OrderController.show(OrderController.java:84)\n");
            List<Finding> javaFindings = rule.analyze(javaCtx);
            Expect.equal(javaFindings.size(), 1, "Java stack trace finding count");
            Finding jf = javaFindings.get(0);
            Expect.equal(jf.ruleId(), StackTraceDisclosureRule.RULE_ID, "DISC-001 ruleId");
            Expect.equal(jf.severity(), FindingSeverity.MEDIUM, "DISC-001 severity");
            Expect.equal(jf.confidence(), FindingConfidence.CERTAIN, "DISC-001 confidence");
            assertValidEvidence(jf, EvidenceSection.RESPONSE_BODY);

            PassiveContext pyCtx = exchange(2, true,
                    "GET /py HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n"
                            + "<pre>Traceback (most recent call last):\n"
                            + "  File \"/srv/app/views.py\", line 42, in profile\n"
                            + "KeyError: 'uid'</pre>");
            Expect.equal(rule.analyze(pyCtx).size(), 1, "Python traceback detected");

            PassiveContext phpCtx = exchange(3, true,
                    "GET /php HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<b>Fatal error</b>: Uncaught Error: Call to undefined function foo() "
                            + "in <b>/var/www/html/index.php</b> on line <b>19</b>");
            Expect.equal(rule.analyze(phpCtx).size(), 1, "PHP fatal error detected");

            for (String sqlBody : List.of(
                    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax",
                    "ERROR:  syntax error at or near \"SELECT\"",
                    "Unclosed quotation mark after the character string 'admin'.",
                    "ORA-00933: SQL command not properly ended",
                    "SQLite3::query(): Unable to prepare statement: near \"foo\": syntax error")) {
                PassiveContext sqlCtx = exchange(4, true,
                        "GET /search?q=' HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n" + sqlBody);
                Expect.equal(rule.analyze(sqlCtx).size(), 1, "SQL error detected for: " + sqlBody);
            }
        });

        Harness.test("DISC-001 ignores benign text and handles malformed/empty/binary/no-response safely", () -> {
            PassiveRule rule = new StackTraceDisclosureRule();

            PassiveContext benign = exchange(10, true,
                    "GET /docs HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                            + "{\"status\":\"ok\",\"message\":\"No errors at all\"}");
            Expect.equal(rule.analyze(benign).size(), 0, "benign JSON yields 0 findings");

            PassiveContext noResp = exchange(11, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n", null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response yields 0 findings");

            byte[] binResp = ("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\0\1\2"
                    + "Traceback (most recent call last):\n  File \"a.py\", line 1").getBytes(StandardCharsets.ISO_8859_1);
            Expect.equal(rule.analyze(exchangeBytes(12, true, "GET /img HTTP/1.1\r\n\r\n", binResp)).size(), 0,
                    "binary response skipped");

            // Bounded scan <= 256 KiB: payload placed past 256 KiB must not exceed scan bound
            String padding = "A".repeat(260 * 1024);
            PassiveContext oversized = exchange(13, true,
                    "GET /big HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + padding + "ORA-00933: SQL command not properly ended");
            Expect.equal(rule.analyze(oversized).size(), 0, "scan bounded to 256 KiB");
        });

        // 2. AX-PASSIVE-DISC-002: Technology / version banner disclosure
        Harness.test("DISC-002 detects versioned Server and X-Powered-By / ASP.NET headers", () -> {
            PassiveRule rule = new VersionBannerDisclosureRule();

            PassiveContext nginxCtx = exchange(20, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 2\r\n\r\nok");
            List<Finding> f1 = rule.analyze(nginxCtx);
            Expect.equal(f1.size(), 1, "versioned Server finding count");
            Expect.equal(f1.get(0).ruleId(), VersionBannerDisclosureRule.RULE_ID, "DISC-002 ruleId");
            Expect.equal(f1.get(0).severity(), FindingSeverity.INFO, "DISC-002 severity");
            Expect.equal(f1.get(0).confidence(), FindingConfidence.CERTAIN, "DISC-002 confidence");
            assertValidEvidence(f1.get(0), EvidenceSection.RESPONSE_HEADER);
            Expect.isTrue(f1.get(0).evidence().snippet().contains("nginx/1.24.0"), "evidence quotes Server banner");

            PassiveContext poweredCtx = exchange(21, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Ubuntu)\r\nX-Powered-By: PHP/8.2.1\r\n"
                            + "X-AspNet-Version: 4.0.30319\r\nX-AspNetMvc-Version: 5.2\r\n\r\nhi");
            Expect.equal(rule.analyze(poweredCtx).size(), 4, "all 4 banner headers detected");
        });

        Harness.test("DISC-002 ignores generic Server names and handles malformed/no-response safely", () -> {
            PassiveRule rule = new VersionBannerDisclosureRule();

            PassiveContext benign = exchange(22, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nServer: cloudflare\r\nContent-Type: text/plain\r\n\r\nok");
            Expect.equal(rule.analyze(benign).size(), 0, "generic Server header ignored");

            PassiveContext s3 = exchange(23, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nServer: AmazonS3\r\n\r\nok");
            Expect.equal(rule.analyze(s3).size(), 0, "AmazonS3 without version ignored");

            PassiveContext noResp = exchange(24, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n", null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response yields 0 findings");

            PassiveContext emptyHeader = exchange(25, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nServer:   \r\nX-Powered-By: \r\n\r\n");
            Expect.equal(rule.analyze(emptyHeader).size(), 0, "blank banner headers ignored");
        });

        // 3. AX-PASSIVE-DISC-003: Internal RFC1918 IPv4 address leakage
        Harness.test("DISC-003 detects RFC1918 IPv4 addresses in headers and text bodies", () -> {
            PassiveRule rule = new InternalIpDisclosureRule();

            PassiveContext hdrCtx = exchange(30, true,
                    "GET /api HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nX-Backend-Server: 10.24.16.8\r\nContent-Type: text/plain\r\n\r\nok");
            List<Finding> hdrFindings = rule.analyze(hdrCtx);
            Expect.equal(hdrFindings.size(), 1, "header RFC1918 finding count");
            Finding hf = hdrFindings.get(0);
            Expect.equal(hf.ruleId(), InternalIpDisclosureRule.RULE_ID, "DISC-003 ruleId");
            Expect.equal(hf.severity(), FindingSeverity.INFO, "DISC-003 severity");
            Expect.equal(hf.confidence(), FindingConfidence.FIRM, "DISC-003 confidence");
            assertValidEvidence(hf, EvidenceSection.RESPONSE_HEADER);
            Expect.isTrue(hf.evidence().snippet().contains("10.24.16.8"), "header IP in evidence");

            PassiveContext bodyCtx = exchange(31, true,
                    "GET /status HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                            + "{\"upstream\":\"http://172.16.4.9:8080\",\"backup\":\"192.168.10.25\"}");
            List<Finding> bodyFindings = rule.analyze(bodyCtx);
            Expect.equal(bodyFindings.size(), 2, "both 172.16/12 and 192.168/16 IPs detected");
            assertValidEvidence(bodyFindings.get(0), EvidenceSection.RESPONSE_BODY);
            assertValidEvidence(bodyFindings.get(1), EvidenceSection.RESPONSE_BODY);

            PassiveContext metadataCtx = exchange(311, true,
                    "GET /ssrf-hint HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                            + "debug target: http://169.254.169.254/latest/meta-data/");
            List<Finding> metaFindings = rule.analyze(metadataCtx);
            Expect.equal(metaFindings.size(), 1, "cloud metadata IP detected");
            Expect.equal(metaFindings.get(0).severity(), FindingSeverity.INFO, "metadata IP remains informational");
        });

        Harness.test("DISC-003 rejects version numbers, extra octets, loopback, public IPs, and binary bodies", () -> {
            PassiveRule rule = new InternalIpDisclosureRule();

            PassiveContext falsePositives = exchange(32, true,
                    "GET /meta HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                            + "loopback=127.0.0.1 public=8.8.8.8 out_of_range=172.15.0.1,172.32.0.1,192.169.1.1\n"
                            + "ver1=v10.0.1.2 ver2=version 10.0.0.1 ver3=SDK/10.0.2.4 app_version=\"192.168.1.1\"\n"
                            + "extra=10.0.0.1.2 prefix=1.10.0.0.1 decimal=10.0.0.1.5 invalid=10.300.0.1\n");
            Expect.equal(rule.analyze(falsePositives).size(), 0, "all IP false positives suppressed");

            byte[] binaryResp = ("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n"
                    + "\0\0\1\2\3 10.0.0.5 192.168.1.1").getBytes(StandardCharsets.ISO_8859_1);
            Expect.equal(rule.analyze(exchangeBytes(33, true, "GET /bin HTTP/1.1\r\n\r\n", binaryResp)).size(), 0,
                    "binary body skipped safely");

            PassiveContext noResp = exchange(34, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n", null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response yields 0 findings");
        });

        // 4. AX-PASSIVE-CACHE-001: Cacheable authenticated/sensitive responses
        Harness.test("CACHE-001 flags cacheable 200 responses to authenticated requests without leaking secrets", () -> {
            PassiveRule rule = new CacheableSensitiveResponseRule();

            String secretBearer = "super-secret-bearer-token-9999";
            PassiveContext authCtx = exchange(40, true,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer "
                            + secretBearer + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: public, max-age=3600\r\n\r\n"
                            + "{\"email\":\"user@example.test\"}");
            List<Finding> findings = rule.analyze(authCtx);
            Expect.equal(findings.size(), 1, "Authorization + public Cache-Control finding count");
            Finding f = findings.get(0);
            Expect.equal(f.ruleId(), CacheableSensitiveResponseRule.RULE_ID, "CACHE-001 ruleId");
            Expect.equal(f.severity(), FindingSeverity.INFO, "CACHE-001 severity");
            Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "CACHE-001 confidence");
            assertValidEvidence(f, EvidenceSection.RESPONSE_HEADER);
            Expect.isFalse(f.evidence().snippet().contains(secretBearer), "token not leaked in snippet");
            Expect.isFalse(f.detail().contains(secretBearer), "token not leaked in detail");

            String secretSession = "SESS_SECRET_VALUE_XYZ";
            PassiveContext cookieCtx = exchange(41, true,
                    "GET /account HTTP/1.1\r\nHost: app.example.test\r\nCookie: theme=dark; JSESSIONID="
                            + secretSession + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Profile</body></html>");
            List<Finding> cookieFindings = rule.analyze(cookieCtx);
            Expect.equal(cookieFindings.size(), 1, "session Cookie + missing Cache-Control detected");
            Expect.isFalse(cookieFindings.get(0).detail().contains(secretSession), "cookie value not in detail");
        });

        Harness.test("CACHE-001 allows no-store/private, non-200, empty bodies, and non-session cookies", () -> {
            PassiveRule rule = new CacheableSensitiveResponseRule();

            PassiveContext noStore = exchange(42, true,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer tok123\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nCache-Control: no-store, max-age=0\r\n\r\n{\"ok\":true}");
            Expect.equal(rule.analyze(noStore).size(), 0, "no-store is safe");

            PassiveContext priv = exchange(43, true,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nCookie: session_id=abc\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nCache-Control: private, no-cache\r\n\r\n{\"ok\":true}");
            Expect.equal(rule.analyze(priv).size(), 0, "private is safe");

            PassiveContext nonSessionCookie = exchange(44, true,
                    "GET /public HTTP/1.1\r\nHost: app.example.test\r\nCookie: theme=dark; lang=en\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=600\r\n\r\npublic page");
            Expect.equal(rule.analyze(nonSessionCookie).size(), 0, "preference cookies ignored");

            PassiveContext emptyBody = exchange(45, true,
                    "GET /ping HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer tok123\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            Expect.equal(rule.analyze(emptyBody).size(), 0, "empty body ignored");

            PassiveContext noResp = exchange(46, true,
                    "GET /api/me HTTP/1.1\r\nAuthorization: Bearer tok\r\nCookie: ;;;=\r\n\r\n", null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response yields 0 findings");

            PassiveContext staticJs = exchange(47, true,
                    "GET /assets/app.js HTTP/1.1\r\nHost: app.example.test\r\nCookie: JSESSIONID=abc\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nCache-Control: max-age=86400\r\n\r\nconsole.log(1);");
            Expect.equal(rule.analyze(staticJs).size(), 0, "static JS asset skipped");

            PassiveContext authOnlyNoPublic = exchange(48, true,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer tok123\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}");
            Expect.equal(rule.analyze(authOnlyNoPublic).size(), 0, "Authorization-only without public/s-maxage skipped per RFC 9111");
        });

        // 5. AX-PASSIVE-MIXED-001: Active mixed content on HTTPS HTML pages
        Harness.test("MIXED-001 detects http:// script, iframe, and stylesheet link on HTTPS HTML pages", () -> {
            PassiveRule rule = new MixedContentRule();

            PassiveContext scriptCtx = exchange(50, true,
                    "GET /dashboard HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
                            + "<html><head><SCRIPT SRC=\"HTTP://cdn.example.test/app.js\"></SCRIPT></head></html>");
            List<Finding> sf = rule.analyze(scriptCtx);
            Expect.equal(sf.size(), 1, "active mixed script finding count");
            Expect.equal(sf.get(0).ruleId(), MixedContentRule.RULE_ID, "MIXED-001 ruleId");
            Expect.equal(sf.get(0).severity(), FindingSeverity.MEDIUM, "MIXED-001 severity");
            Expect.equal(sf.get(0).confidence(), FindingConfidence.CERTAIN, "MIXED-001 confidence");
            assertValidEvidence(sf.get(0), EvidenceSection.RESPONSE_BODY);

            PassiveContext iframeCtx = exchange(51, true,
                    "GET /embed HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<html><body><iframe src='http://widget.example.test/frame'></iframe></body></html>");
            Expect.equal(rule.analyze(iframeCtx).size(), 1, "mixed iframe detected");

            PassiveContext linkCtx = exchange(52, true,
                    "GET /style HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<html><head><link rel=\"stylesheet\" href=http://cdn.example.test/main.css></head></html>");
            Expect.equal(rule.analyze(linkCtx).size(), 1, "mixed stylesheet link detected");
        });

        Harness.test("MIXED-001 ignores HTTP pages, HTTPS assets, canonical links, comments, JSON, and malformed HTML", () -> {
            PassiveRule rule = new MixedContentRule();

            PassiveContext insecurePage = exchange(53, false,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<html><script src=\"http://cdn.example.test/a.js\"></script></html>");
            Expect.equal(rule.analyze(insecurePage).size(), 0, "non-HTTPS page ignored");

            PassiveContext safeHttps = exchange(54, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<html><head>"
                            + "<script src=\"https://cdn.example.test/a.js\"></script>"
                            + "<link rel=\"canonical\" href=\"http://app.example.test/\">"
                            + "<!-- <script src=\"http://commented.example/x.js\"></script> -->"
                            + "</head></html>");
            Expect.equal(rule.analyze(safeHttps).size(), 0, "safe HTTPS HTML yields 0 findings");

            PassiveContext jsonCtx = exchange(55, true,
                    "GET /api HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                            + "{\"snippet\":\"<script src=\\\"http://evil.example/a.js\\\"></script>\"}");
            Expect.equal(rule.analyze(jsonCtx).size(), 0, "JSON response ignored");

            PassiveContext malformed = exchange(56, true,
                    "GET /bad HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script src=\"http://unclosed");
            Expect.equal(rule.analyze(malformed).size(), 0, "unclosed malformed tag throws no exception");

            PassiveContext noResp = exchange(57, true,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n", null);
            Expect.equal(rule.analyze(noResp).size(), 0, "no response yields 0 findings");
        });
    }

    public static void main(String[] args) {
        new DisclosureAndCacheRulesTest().run();
        System.exit(Harness.report());
    }
}
