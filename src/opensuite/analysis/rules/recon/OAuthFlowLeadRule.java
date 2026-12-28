package opensuite.analysis.rules.recon;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code AX-SIGNAL-OAUTH-001}: Identifies OAuth2 / OIDC authorization and callback flows
 * with incomplete context recorded as inventory.
 */
public final class OAuthFlowLeadRule implements PassiveRule {

    public static final String RULE_ID = "AX-SIGNAL-OAUTH-001";

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return "OAuth/OIDC Flow Security Leads"; }
    @Override public String category() { return "OAuth & OIDC"; }
    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.MEDIUM; }
    @Override public String kind() { return "LEAD"; }
    @Override public boolean variesByEvidence() { return true; }
    @Override public boolean needsBody() { return false; }
    @Override public DedupeScope dedupeScope() { return DedupeScope.PATH; }

    @Override
    public String testHint() {
        return "Test redirect_uri allowlist bypasses (subdomains, path traversal, open redirects), "
                + "state CSRF omission, and PKCE enforcement in Repeater.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null) return List.of();
        Map<String, String> params = new LinkedHashMap<>();
        for (ReconSupport.NameValue nv : ReconSupport.parseQueryParams(ctx.query())) {
            params.putIfAbsent(nv.name().toLowerCase(Locale.ROOT), nv.value());
        }
        EvidenceSection evSection = EvidenceSection.REQUEST_HEADER;
        String evText = ctx.requestHeaderText();
        String evHeader = null;
        String evFallback = ctx.requestStartLine();

        // Never combine independent request and redirect parameters into a synthetic flow.
        if (!looksLikeOAuth(params) && ctx.hasResponse()
                && java.util.Set.of(301, 302, 303, 307, 308).contains(ctx.statusCode())) {
            String loc = ctx.responseHeader("Location");
            if (loc != null && !loc.isBlank()) {
                params = parseParamsFromUrl(loc);
                evSection = EvidenceSection.RESPONSE_HEADER;
                evText = ctx.responseHeaderText();
                evHeader = "Location";
                evFallback = "Location: " + loc;
            }
        }

        if (!looksLikeOAuth(params)) return List.of();

        boolean hasClientId = params.containsKey("client_id");
        boolean hasRedirectUri = params.containsKey("redirect_uri");
        String responseType = params.getOrDefault("response_type", "");
        List<String> types = java.util.Arrays.asList(responseType.trim().split(" +"));
        boolean hasState = params.containsKey("state") && !params.get("state").isBlank();
        boolean hasPkce = params.containsKey("code_challenge") && !params.get("code_challenge").isBlank();

        EvidenceRef ev = evHeader != null
                ? ReconSupport.headerEvidence(ctx, evSection, evText, evHeader, null,
                        EvidenceRef.redactQueryAndFragmentInText(evFallback))
                : EvidenceRef.of(ctx.exchangeId(), EvidenceSection.REQUEST_HEADER,
                        0, ctx.requestStartLine().length(), 1, 1,
                        EvidenceRef.redactSnippet(
                                EvidenceRef.redactQueryAndFragmentInText(ctx.requestStartLine()),
                                EvidenceRef.MAX_SNIPPET_LENGTH));

        List<Finding> findings = new ArrayList<>();

        if (types.contains("token") || types.contains("id_token")) {
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .title("OAuth/OIDC Implicit or Hybrid Token Flow Detected")
                    .severity(FindingSeverity.MEDIUM)
                    .confidence(FindingConfidence.FIRM)
                    .detail("The OAuth request uses response_type='" + responseType
                            + "', exposing tokens directly to the browser URL/fragment rather than exchanging "
                            + "an authorization code server-side.")
                    .remediation("Migrate to the Authorization Code flow with PKCE (response_type=code).")
                    .build());
        }

        if (hasClientId && hasRedirectUri && !hasState && !hasPkce && params.getOrDefault("nonce", "").isBlank()) {
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .title("OAuth Authorization Flow Missing state Parameter (CSRF Lead)")
                    .severity(FindingSeverity.MEDIUM)
                    .confidence(FindingConfidence.TENTATIVE)
                    .detail("An OAuth authorization request with client_id and redirect_uri omits the 'state' "
                            + "parameter, which may enable login CSRF or account-linking attacks.")
                    .remediation("Require an unpredictable, session-bound 'state' parameter and validate it on callback.")
                    .build());
        }

        if (hasClientId && types.contains("code") && !hasPkce) {
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .title("OAuth Authorization Code Flow Missing PKCE (code_challenge)")
                    .severity(FindingSeverity.LOW)
                    .confidence(FindingConfidence.TENTATIVE)
                    .detail("An OAuth Authorization Code request omits 'code_challenge'. Test whether authorization "
                            + "codes can be intercepted or replayed without a code_verifier.")
                    .remediation("Require PKCE (S256 code_challenge) for public and confidential OAuth clients.")
                    .build());
        }

        if (findings.isEmpty() && hasClientId && hasRedirectUri) {
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .kind("INVENTORY").title("OAuth/OIDC redirect URI")
                    .severity(FindingSeverity.INFO)
                    .confidence(FindingConfidence.FIRM)
                    .detail("Observed an OAuth/OIDC flow with a 'redirect_uri' parameter. "
                            + "The registered redirect policy is unknown.")
                    .remediation("Validate redirect_uri using exact string matching against registered URIs.")
                    .build());
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private static Map<String, String> parseParamsFromUrl(String url) {
        Map<String, String> out = new LinkedHashMap<>();
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        if (q >= 0) {
            String qs = (h > q) ? url.substring(q + 1, h) : url.substring(q + 1);
            for (ReconSupport.NameValue nv : ReconSupport.parseQueryParams(qs)) {
                out.putIfAbsent(nv.name().toLowerCase(Locale.ROOT), nv.value());
            }
        }
        if (h >= 0 && h + 1 < url.length()) {
            for (ReconSupport.NameValue nv : ReconSupport.parseQueryParams(url.substring(h + 1))) {
                out.putIfAbsent(nv.name().toLowerCase(Locale.ROOT), nv.value());
            }
        }
        return out;
    }

    private static boolean looksLikeOAuth(Map<String, String> p) {
        boolean hasClient = p.containsKey("client_id");
        boolean hasRedir = p.containsKey("redirect_uri");
        boolean hasRespType = p.containsKey("response_type");
        boolean hasCodeOrState = p.containsKey("code") || p.containsKey("state");
        return (hasClient && hasRedir) || hasRespType || (hasRedir && hasCodeOrState);
    }
}
