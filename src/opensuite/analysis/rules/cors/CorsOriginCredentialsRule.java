package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.List;

/**
 * Passive rule {@code AX-PASSIVE-CORS-001}: detects credentialed CORS responses that either
 * reflect the cross-origin request {@code Origin} header or combine a wildcard
 * {@code Access-Control-Allow-Origin: *} with {@code Access-Control-Allow-Credentials: true}.
 */
public final class CorsOriginCredentialsRule implements PassiveRule {

    @Override public boolean variesByEvidence() { return true; }

    public static final String RULE_ID = "AX-PASSIVE-CORS-001";

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Insecure CORS Policy with Credentials";
    }

    @Override
    public String category() {
        return "CORS";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.MEDIUM;
    }

    @Override
    public String kind() {
        return "LEAD";
    }

    @Override
    public boolean needsBody() {
        return false;
    }

    @Override
    public DedupeScope dedupeScope() {
        return DedupeScope.ORIGIN;
    }

    @Override
    public String testHint() {
        return "Test in Repeater with Origin: https://evil.invalid, Origin: null, and Origin: https://<target>.evil.invalid "
                + "to confirm whether the server enforces a strict allowlist.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        if (!ctx.responseHeaders("Access-Control-Allow-Credentials").equals(List.of("true"))) return List.of();

        List<String> acaoValues = ctx.responseHeaders("Access-Control-Allow-Origin");
        if (acaoValues.size() != 1) {
            return List.of();
        }

        String reqOrigin = ctx.requestHeader("Origin");
        String normalizedReqOrigin = reqOrigin == null ? "" : reqOrigin.trim();

        for (String rawAcao : acaoValues) {
            if (rawAcao == null) continue;
            String acao = rawAcao.trim();
            if (acao.isEmpty()) continue;

            if ("*".equals(acao)) {
                EvidenceRef evidence = CorsAndCsrfSupport.headerEvidence(
                        ctx, "Access-Control-Allow-Origin", "*");
                String dedupeKey = Finding.buildDedupeKey(
                        RULE_ID, ctx.host(), ctx.port(), ctx.secure(), "/", "wildcard-creds");
                return List.of(Finding.builder(RULE_ID, ctx, evidence)
                        .kind("INVENTORY").title("CORS Wildcard Origin Combined with Credentials")
                        .severity(FindingSeverity.INFO)
                        .confidence(FindingConfidence.FIRM)
                        .detail("The response sets Access-Control-Allow-Origin: * together with "
                                + "Access-Control-Allow-Credentials: true. Browsers reject credentialed reads "
                                + "with a wildcard origin. These headers alone do not establish cross-origin access.")
                        .remediation("Never combine Access-Control-Allow-Origin: * with "
                                + "Access-Control-Allow-Credentials: true. Restrict Access-Control-Allow-Origin "
                                + "to an explicit allowlist of trusted origins.")
                        .dedupeKey(dedupeKey)
                        .build());
            }

            if (!normalizedReqOrigin.isEmpty()
                    && !"null".equalsIgnoreCase(normalizedReqOrigin)
                    && acao.equals(normalizedReqOrigin)
                    && !CorsAndCsrfSupport.isSameOrigin(normalizedReqOrigin, ctx)) {
                boolean sameSite = CorsAndCsrfSupport.isSameSiteOrigin(normalizedReqOrigin, ctx);
                EvidenceRef evidence = CorsAndCsrfSupport.headerEvidence(
                        ctx, "Access-Control-Allow-Origin", acao);
                String dedupeKey = Finding.buildDedupeKey(
                        RULE_ID, ctx.host(), ctx.port(), ctx.secure(), "/",
                        sameSite ? "same-site-origin-creds" : "origin-creds");
                return List.of(Finding.builder(RULE_ID, ctx, evidence)
                        .title(sameSite
                                ? "CORS Reflects Same-Site Origin with Credentials (Verify Allowlist)"
                                : "CORS Reflects Cross-Origin Header with Credentials (Verify Allowlist)")
                        .severity(sameSite ? FindingSeverity.INFO : FindingSeverity.MEDIUM)
                        .confidence(FindingConfidence.TENTATIVE)
                        .detail("The response reflects the request Origin header ("
                                + normalizedReqOrigin + ") in Access-Control-Allow-Origin alongside "
                                + "Access-Control-Allow-Credentials: true. Passive observation cannot prove whether "
                                + "arbitrary origins are accepted; replay with an attacker origin to verify.")
                        .remediation("Validate the Origin header against a strict, exact-match allowlist of "
                                + "trusted origins before returning Access-Control-Allow-Origin and "
                                + "Access-Control-Allow-Credentials: true.")
                        .dedupeKey(dedupeKey)
                        .build());
            }
        }
        return List.of();
    }
}
