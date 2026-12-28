package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.List;

/**
 * Passive rule {@code AX-PASSIVE-CORS-002}: flags responses returning
 * {@code Access-Control-Allow-Origin: null}, with elevated severity when combined with
 * {@code Access-Control-Allow-Credentials: true}.
 */
public final class CorsNullOriginRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-CORS-002";

    @Override
    public String kind() { return "LEAD"; }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "CORS Allows Null Origin";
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
    public boolean needsBody() {
        return false;
    }

    @Override
    public DedupeScope dedupeScope() {
        return DedupeScope.ORIGIN;
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        if (!ctx.responseHeaders("Access-Control-Allow-Origin").equals(List.of("null"))) return List.of();
        List<String> credentials = ctx.responseHeaders("Access-Control-Allow-Credentials");
        boolean allowCredentials = credentials.equals(List.of("true"));
        if (!credentials.isEmpty() && !allowCredentials) return List.of();

        FindingSeverity severity = allowCredentials ? FindingSeverity.MEDIUM : FindingSeverity.LOW;
        String discriminator = allowCredentials ? "null-origin-creds" : "null-origin";
        String detail = allowCredentials
                ? "The response returns Access-Control-Allow-Origin: null with "
                + "Access-Control-Allow-Credentials: true. The headers allow an opaque origin. "
                + "Whether a browser sends credentials or shares sensitive content is unverified."
                : "The response returns Access-Control-Allow-Origin: null, trusting opaque origins such as "
                + "sandboxed iframes (<iframe sandbox>), data: URLs, and file: origins.";

        EvidenceRef evidence = CorsAndCsrfSupport.headerEvidence(
                ctx, "Access-Control-Allow-Origin", "null");
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID, ctx.host(), ctx.port(), ctx.secure(), "/", discriminator);

        return List.of(Finding.builder(RULE_ID, ctx, evidence)
                .title(allowCredentials
                        ? "CORS Allows Null Origin with Credentials"
                        : "CORS Allows Null Origin")
                .severity(severity)
                .confidence(FindingConfidence.TENTATIVE)
                .detail(detail)
                .remediation("Remove 'null' from trusted CORS origins and allow only explicit, "
                        + "fully qualified HTTPS origins.")
                .dedupeKey(dedupeKey)
                .build());
    }
}
