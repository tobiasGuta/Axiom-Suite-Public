package opensuite.analysis.rules.secrets;

import opensuite.testkit.SyntheticValues;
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
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Unit and edge-case tests for the Secrets &amp; Auth passive rule pack (Milestone 3b).
 */
public final class SecretsAndAuthRulesTest {

    public static void main(String[] args) {
        new SecretsAndAuthRulesTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("secrets & auth passive rule pack (M3b)");

        testRulePackRegistration();
        testExposedSecretsTruePositivesAndRedaction();
        testExposedSecretsTrueNegativesAndBounds();
        testExposedSecretsMalformedAndNoResponse();

        testInsecureJwtTruePositivesAndRedaction();
        testInsecureJwtTrueNegatives();
        testInsecureJwtMalformedAndNoResponse();

        testImmutabilityAndLinearTimeSafety();
    }

    private void testRulePackRegistration() {
        Harness.test("SecretsAndAuthRulePack exposes 2 unique rule IDs without duplicating HSTS", () -> {
            List<PassiveRule> rules = SecretsAndAuthRulePack.rules();
            Expect.equal(rules.size(), 2, "pack rule count");
            Set<String> ids = new LinkedHashSet<>();
            for (PassiveRule rule : rules) {
                Expect.notNull(rule.id(), "rule id");
                Expect.isTrue(!rule.id().isBlank(), "rule id non-blank");
                Expect.isTrue(!"AX-PASSIVE-HSTS-001".equals(rule.id()), "must not duplicate HSTS rule");
                Expect.isTrue(ids.add(rule.id()), "unique rule id: " + rule.id());
            }
            Expect.isTrue(ids.contains("AX-PASSIVE-SEC-001"), "contains AX-PASSIVE-SEC-001");
            Expect.isTrue(ids.contains("AX-PASSIVE-AUTH-002"), "contains AX-PASSIVE-AUTH-002");
        });
    }

    // ---- AX-PASSIVE-SEC-001 ----

    private void testExposedSecretsTruePositivesAndRedaction() {
        Harness.test("AX-PASSIVE-SEC-001 detects AWS/GitHub/Stripe/Slack/PEM secrets and redacts values", () -> {
            ExposedSecretsRule rule = new ExposedSecretsRule();
            String awsSecret = SyntheticValues.accessId();
            String ghClassic = "ghp_" + SyntheticValues.sample(28);
            String ghFine = "github_pat_" + SyntheticValues.sample(14) + "_" + SyntheticValues.sample(16);
            String stripeLive = "sk_live_" + SyntheticValues.sample(25);
            String slackTok = "xoxb-" + "012345".repeat(2) + "-" + "678901".repeat(2) + "-" + SyntheticValues.sample(20);
            String pemMaterial = "MIIEowIBAAKCAQEA7fakeKeyMaterialDoNotLeakInSnippetOrDetail123456";

            String body = "{\n"
                    + "  \"aws\": \"" + awsSecret + "\",\n"
                    + "  \"gh\": \"" + ghClassic + "\",\n"
                    + "  \"gh_pat\": \"" + ghFine + "\",\n"
                    + "  \"stripe\": \"" + stripeLive + "\",\n"
                    + "  \"slack\": \"" + slackTok + "\",\n"
                    + "  \"pem\": \"-----BEGIN RSA PRIVATE KEY-----\\n" + pemMaterial + "\\n-----END RSA PRIVATE KEY-----\"\n"
                    + "}";

            PassiveContext ctx = buildCtx(101, true,
                    "GET /config.json HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body);

            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 6, "all 6 secret signatures detected");

            List<String> rawSecrets = List.of(awsSecret, ghClassic, ghFine, stripeLive, slackTok, pemMaterial);
            for (Finding f : findings) {
                Expect.equal(f.ruleId(), "AX-PASSIVE-SEC-001", "ruleId");
                Expect.equal(f.severity(), f.title().contains("Access Key ID") ? FindingSeverity.INFO : FindingSeverity.HIGH, "severity");
                Expect.equal(f.confidence(), FindingConfidence.FIRM, "format evidence cannot establish validity");
                Expect.notNull(f.evidence(), "evidence");
                Expect.equal(f.evidence().section(), EvidenceSection.RESPONSE_BODY, "evidence section");
                Expect.isTrue(!f.evidence().snippet().isEmpty(), "non-empty evidence snippet");
                Expect.isTrue(f.evidence().hasByteSpan(), "has byte span");
                Expect.isTrue(f.evidence().hasLineSpan(), "has line span");

                for (String raw : rawSecrets) {
                    Expect.isFalse(f.evidence().snippet().contains(raw),
                            "snippet must not contain unredacted secret " + raw);
                    Expect.isFalse(f.detail().contains(raw),
                            "detail must not contain unredacted secret " + raw);
                    Expect.isFalse(f.dedupeKey().contains(raw),
                            "dedupeKey must not contain unredacted secret " + raw);
                }
            }
        });
    }

    private void testExposedSecretsTrueNegativesAndBounds() {
        Harness.test("AX-PASSIVE-SEC-001 ignores benign content, public certs, and bodies beyond 256 KiB", () -> {
            ExposedSecretsRule rule = new ExposedSecretsRule();

            String benignBody = "{\"status\":\"ok\",\"cert\":\"-----BEGIN CERTIFICATE-----\\nMIID...\\n-----END CERTIFICATE-----\"}";
            PassiveContext benign = buildCtx(102, true,
                    "GET /health HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + benignBody);
            Expect.equal(rule.analyze(benign).size(), 0, "benign response produces 0 findings");

            // Secret placed strictly past the 256 KiB scan limit must be skipped safely
            String padding = "A".repeat(256 * 1024 + 64);
            PassiveContext oversized = buildCtx(103, true,
                    "GET /large.txt HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + padding + " " + SyntheticValues.accessId());
            Expect.equal(rule.analyze(oversized).size(), 0, "body scanning bounded to 256 KiB");
        });
    }

    private void testExposedSecretsMalformedAndNoResponse() {
        Harness.test("AX-PASSIVE-SEC-001 handles null/empty/no-response contexts without exceptions", () -> {
            ExposedSecretsRule rule = new ExposedSecretsRule();
            Expect.equal(rule.analyze(null).size(), 0, "null context");

            PassiveContext noResp = buildCtx(104, true,
                    "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n", null);
            Expect.isFalse(noResp.hasResponse(), "hasResponse is false");
            Expect.equal(rule.analyze(noResp).size(), 0, "no response");

            PassiveContext emptyResp = buildCtx(105, true,
                    "GET / HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
                    "HTTP/1.1 204 No Content\r\n\r\n");
            Expect.equal(rule.analyze(emptyResp).size(), 0, "empty response body");

            PassiveContext malformed = PassiveContext.of(106, ProvenanceSource.PROXY, "api.example.test", 443, true, true,
                    new byte[0], new byte[]{(byte) 0xFF, 0x00, 0x01, 0x02});
            Expect.equal(rule.analyze(malformed).size(), 0, "malformed binary response");
        });
    }

    // ---- AX-PASSIVE-AUTH-002 ----

    private void testInsecureJwtTruePositivesAndRedaction() {
        Harness.test("AX-PASSIVE-AUTH-002 detects alg:none, ignores transport and redacts payload/signature", () -> {
            InsecureJwtRule rule = new InsecureJwtRule();

            // (a) alg:none with flexible whitespace and exact member names over HTTPS in Authorization: Bearer
            String algNoneHeader = b64Url("{ \"alg\" : \"none\" , \"typ\" : \"JWT\" }");
            String payload1 = b64Url("{\"sub\":\"admin-user-999\",\"role\":\"superuser\"}");
            String sig1 = "DummySignatureValue12345";
            String jwtAlgNone = algNoneHeader + "." + payload1 + "." + sig1;

            PassiveContext bearerAlgNone = buildCtx(301, true,
                    "GET /admin HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer " + jwtAlgNone + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> f1 = rule.analyze(bearerAlgNone);
            Expect.equal(f1.size(), 1, "alg:none Bearer JWT flagged");
            Finding finding1 = f1.get(0);
            Expect.equal(finding1.ruleId(), "AX-PASSIVE-AUTH-002", "ruleId");
            Expect.equal(finding1.severity(), FindingSeverity.INFO, "severity");
            Expect.equal(finding1.confidence(), FindingConfidence.TENTATIVE, "confidence");
            Expect.isTrue(!finding1.evidence().snippet().isEmpty(), "non-empty evidence");
            Expect.isFalse(finding1.evidence().snippet().contains(payload1), "snippet hides payload");
            Expect.isFalse(finding1.evidence().snippet().contains(sig1), "snippet hides signature");
            Expect.isFalse(finding1.detail().contains(payload1), "detail hides payload");
            Expect.isFalse(finding1.detail().contains(sig1), "detail hides signature");

            // (a) alg:none with empty signature in Cookie header
            String algNoneHeader2 = b64Url("{\"alg\":\"none\"}");
            String payload2 = b64Url("{\"user\":\"bob_secret_claim\"}");
            String jwtCookieAlgNone = algNoneHeader2 + "." + payload2 + ".";
            PassiveContext cookieAlgNone = buildCtx(302, true,
                    "GET /profile HTTP/1.1\r\nHost: app.example.test\r\nCookie: theme=dark; session=" + jwtCookieAlgNone + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> f2 = rule.analyze(cookieAlgNone);
            Expect.equal(f2.size(), 1, "alg:none Cookie JWT flagged");
            Expect.isFalse(f2.get(0).evidence().snippet().contains(payload2), "cookie snippet hides payload");
            Expect.isFalse(f2.get(0).detail().contains(payload2), "cookie detail hides payload");

            // (b) Signed HS256 JWT transmitted over plaintext HTTP (!ctx.secure())
            String hs256Header = b64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
            String payload3 = b64Url("{\"sub\":\"42\",\"email\":\"victim@example.test\"}");
            String sig3 = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
            String jwtPlaintext = hs256Header + "." + payload3 + "." + sig3;
            PassiveContext plaintextCtx = buildCtx(303, false,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer " + jwtPlaintext + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> f3 = rule.analyze(plaintextCtx);
            Expect.isTrue(f3.isEmpty(), "signed token over HTTP is outside this rule");
        });
    }

    private void testInsecureJwtTrueNegatives() {
        Harness.test("AX-PASSIVE-AUTH-002 ignores signed JWTs over HTTPS and non-JWT tokens", () -> {
            InsecureJwtRule rule = new InsecureJwtRule();
            String hs256Header = b64Url("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
            String payload = b64Url("{\"sub\":\"42\"}");
            String jwt = hs256Header + "." + payload + ".validSigHere";

            PassiveContext httpsJwt = buildCtx(304, true,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer " + jwt
                            + "\r\nCookie: sid=" + jwt + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            Expect.equal(rule.analyze(httpsJwt).size(), 0, "HTTPS signed JWT produces 0 findings");

            PassiveContext opaqueBearer = buildCtx(305, false,
                    "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer opaque-session-token-123\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            Expect.equal(rule.analyze(opaqueBearer).size(), 0, "non-JWT opaque Bearer token over HTTP ignored");
        });
    }

    private void testInsecureJwtMalformedAndNoResponse() {
        Harness.test("AX-PASSIVE-AUTH-002 handles corrupt Base64URL, empty headers, and hasResponse()==false safely", () -> {
            InsecureJwtRule rule = new InsecureJwtRule();
            Expect.equal(rule.analyze(null).size(), 0, "null context");

            PassiveContext corruptJwt = buildCtx(306, false,
                    "GET / HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer !!!.@@@.###\r\nCookie: broken=a.b\r\n\r\n",
                    null);
            Expect.isFalse(corruptJwt.hasResponse(), "hasResponse is false");
            Expect.equal(rule.analyze(corruptJwt).size(), 0, "corrupt JWT handled cleanly");

            PassiveContext emptyReq = buildCtx(307, false, "", null);
            Expect.equal(rule.analyze(emptyReq).size(), 0, "empty request handled cleanly");
        });
    }

    // ---- Immutability & ReDoS / Performance Safety ----

    private void testImmutabilityAndLinearTimeSafety() {
        Harness.test("Both rules preserve raw bytes and process 300 KiB inputs in linear time", () -> {
            byte[] reqBytes = ("POST /login?token=tok_123 HTTP/1.1\r\nHost: test.local\r\n"
                    + "Authorization: Basic dXNlcjpwYXNz\r\nContent-Type: application/json\r\n\r\n"
                    + "{\"password\":\"" + "a".repeat(300 * 1024)).getBytes(StandardCharsets.ISO_8859_1);
            byte[] respBytes = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                    + "-----BEGIN RSA PRIVATE KEY-----\n" + "B".repeat(300 * 1024)).getBytes(StandardCharsets.ISO_8859_1);

            byte[] reqBefore = reqBytes.clone();
            byte[] respBefore = respBytes.clone();
            PassiveContext ctx = PassiveContext.of(999, ProvenanceSource.PROXY, "test.local", 80, false, true,
                    reqBytes, respBytes);

            long t0 = System.nanoTime();
            for (PassiveRule rule : SecretsAndAuthRulePack.rules()) {
                rule.analyze(ctx);
            }
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;

            Expect.isTrue(Arrays.equals(ctx.rawRequestBytes(), reqBefore), "request bytes untouched");
            Expect.isTrue(Arrays.equals(ctx.rawResponseBytes(), respBefore), "response bytes untouched");
            Expect.isTrue(elapsedMs < 2000L, "300 KiB scan completed quickly in " + elapsedMs + "ms");
        });
    }

    // ---- Helpers ----

    private static PassiveContext buildCtx(long id, boolean secure, String rawReq, String rawResp) {
        byte[] req = rawReq == null ? new byte[0] : rawReq.getBytes(StandardCharsets.ISO_8859_1);
        byte[] resp = rawResp == null ? new byte[0] : rawResp.getBytes(StandardCharsets.ISO_8859_1);
        return PassiveContext.of(id, ProvenanceSource.PROXY, "example.test", secure ? 443 : 80, secure, true, req, resp);
    }

    private static String b64Url(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }
}
