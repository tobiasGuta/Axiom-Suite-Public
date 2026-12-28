package opensuite.analysis.rules.headers;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.List;
import java.util.Map;

/**
 * Flags HTML responses with a missing {@code Content-Security-Policy} header, an unsafe
 * {@code script-src} / fallback {@code default-src} directive ({@code 'unsafe-inline'},
 * {@code 'unsafe-eval'}, or wildcard {@code *}), or no {@code script-src}/{@code default-src} restriction.
 */
public final class ContentSecurityPolicyRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-HDR-003";

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Content-Security-Policy Missing or Unsafe";
    }

    @Override
    public String category() {
        return "Security Headers";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.MEDIUM;
    }

    @Override
    public String kind() {
        return "HYGIENE";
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
        return "Check whether script-src allows 'unsafe-eval', wildcard '*', 'data:', or JSONP/gadget CDN hosts for XSS CSP bypasses.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        int status = ctx.statusCode();
        if (status < 200 || status >= 400 || status == 204 || status == 304) {
            return List.of();
        }
        if (!HeaderRuleSupport.isHtmlResponse(ctx)) {
            return List.of();
        }

        List<String> cspHeaders = ctx.responseHeaders("Content-Security-Policy");
        if (cspHeaders.isEmpty() || allBlank(cspHeaders)) {
            EvidenceRef evidence = cspHeaders.isEmpty()
                    ? HeaderRuleSupport.responseStartLineEvidence(ctx)
                    : HeaderRuleSupport.responseHeaderLineEvidence(ctx, "Content-Security-Policy", 0);
            return List.of(buildFinding(
                    ctx,
                    "Content-Security-Policy Header Missing",
                    FindingSeverity.LOW,
                    "The HTML response does not include an enforcing Content-Security-Policy header "
                            + "(Content-Security-Policy-Report-Only alone does not enforce script restrictions).",
                    "missing-csp",
                    evidence));
        }

        // Multiple enforcing policies intersect. A script denial cannot be relaxed by another field.
        if (cspHeaders.size() > 1) {
            for (String policy : cspHeaders) {
                var directives = HeaderRuleSupport.parseCspDirectives(policy);
                var sources = directives.getOrDefault("script-src", directives.get("default-src"));
                if (sources != null && sources.equals(List.of("'none'"))) return List.of();
            }
        }
        boolean anyScriptRestriction = false;
        int firstNonBlankIdx = -1;

        for (int i = 0; i < cspHeaders.size(); i++) {
            String rawPolicy = cspHeaders.get(i);
            if (rawPolicy == null || rawPolicy.isBlank()) continue;
            if (firstNonBlankIdx < 0) firstNonBlankIdx = i;

            Map<String, List<String>> directives = HeaderRuleSupport.parseCspDirectives(rawPolicy);
            String effectiveName;
            List<String> effectiveSources = directives.get("script-src");
            if (effectiveSources != null) {
                effectiveName = "script-src";
            } else {
                effectiveSources = directives.get("default-src");
                effectiveName = "default-src";
            }
            if (effectiveSources == null) {
                continue;
            }
            anyScriptRestriction = true;

            String unsafeToken = findUnsafeScriptToken(effectiveSources);
            if (unsafeToken != null) {
                EvidenceRef evidence = HeaderRuleSupport.responseHeaderLineEvidence(
                        ctx, "Content-Security-Policy", i);
                return List.of(buildFinding(
                        ctx,
                        "Unsafe Content-Security-Policy (" + effectiveName + " allows " + unsafeToken + ")",
                        FindingSeverity.MEDIUM,
                        "The Content-Security-Policy header permits " + unsafeToken + " in " + effectiveName
                                + ", weakening protection against Cross-Site Scripting (XSS).",
                        "unsafe-csp:" + unsafeToken,
                        evidence));
            }

            String bypassHost = findBypassableCdnHost(effectiveSources);
            if (bypassHost != null) {
                EvidenceRef evidence = HeaderRuleSupport.responseHeaderLineEvidence(
                        ctx, "Content-Security-Policy", i);
                return List.of(buildFinding(
                        ctx,
                        "Potentially Bypassable CSP (" + effectiveName + " allows " + bypassHost + ")",
                        FindingSeverity.LOW,
                        "The Content-Security-Policy allows script loading from " + bypassHost
                                + ", a public CDN/host commonly usable for CSP gadget or JSONP bypasses.",
                        "csp-bypass:" + bypassHost,
                        evidence));
            }
        }

        if (!anyScriptRestriction) {
            EvidenceRef evidence = HeaderRuleSupport.responseHeaderLineEvidence(
                    ctx, "Content-Security-Policy", Math.max(0, firstNonBlankIdx));
            return List.of(buildFinding(
                    ctx,
                    "Content-Security-Policy Missing script-src/default-src",
                    FindingSeverity.MEDIUM,
                    "The Content-Security-Policy header defines neither a script-src nor a default-src "
                            + "directive, leaving script execution unrestricted.",
                    "missing-script-src",
                    evidence));
        }

        return List.of();
    }

    private static boolean allBlank(List<String> values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return false;
        }
        return true;
    }

    private static boolean hasNonceHashOrStrictDynamic(List<String> sources) {
        for (String token : sources) {
            if ("'strict-dynamic'".equals(token)
                    || token.startsWith("'nonce-")
                    || token.startsWith("'sha256-")
                    || token.startsWith("'sha384-")
                    || token.startsWith("'sha512-")) {
                return true;
            }
        }
        return false;
    }

    private static String findUnsafeScriptToken(List<String> sources) {
        boolean inlineIgnored = hasNonceHashOrStrictDynamic(sources);
        for (String token : sources) {
            if ("'unsafe-inline'".equals(token)) {
                if (!inlineIgnored) return token;
            } else if ("'unsafe-eval'".equals(token) || "*".equals(token) || "data:".equals(token)) {
                return token;
            }
        }
        return null;
    }

    private static final List<String> BYPASS_CDN_HOSTS = List.of(
            "cdn.jsdelivr.net",
            "unpkg.com",
            "cdnjs.cloudflare.com",
            "ajax.googleapis.com",
            "*.googleapis.com"
    );

    private static String findBypassableCdnHost(List<String> sources) {
        for (String token : sources) {
            for (String host : BYPASS_CDN_HOSTS) {
                if (token.equals(host) || token.endsWith("//" + host) || token.contains("://" + host + "/")) {
                    return host;
                }
            }
        }
        return null;
    }

    private Finding buildFinding(
            PassiveContext ctx,
            String title,
            FindingSeverity severity,
            String detail,
            String discriminator,
            EvidenceRef evidence) {
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID,
                ctx.host(),
                ctx.port(),
                ctx.secure(),
                "/",
                discriminator);
        return Finding.builder(RULE_ID, ctx, evidence)
                .title(title)
                .severity(severity)
                .confidence(FindingConfidence.CERTAIN)
                .detail(detail)
                .remediation("Deploy a strict Content-Security-Policy defining script-src (or default-src) "
                        + "without 'unsafe-inline', 'unsafe-eval', wildcard '*', or data:; prefer nonces or hashes.")
                .dedupeKey(dedupeKey)
                .build();
    }
}
