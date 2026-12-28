package opensuite.analysis.rules.headers;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Flags {@code Set-Cookie} response headers over HTTPS missing {@code Secure},
 * {@code SameSite=None} without {@code Secure}, or session-like cookies missing {@code SameSite}.
 */
public final class CookieSecurityAttributesRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-COOKIE-002";

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Cookie Missing Secure or SameSite Attribute";
    }

    @Override
    public String category() {
        return "Cookies";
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
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        List<String> setCookies = ctx.responseHeaders("Set-Cookie");
        if (setCookies.isEmpty()) {
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();
        for (int i = 0; i < setCookies.size(); i++) {
            HeaderRuleSupport.ParsedCookie cookie = HeaderRuleSupport.parseSetCookie(setCookies.get(i));
            if (cookie == null || cookie.isDeletion()) {
                continue;
            }

            boolean sessionLike = HeaderRuleSupport.isSessionLikeCookieName(cookie.name());
            boolean missingSecureOnHttps = ctx.secure() && !cookie.hasSecure();
            boolean sameSiteNoneWithoutSecure = "none".equalsIgnoreCase(cookie.sameSiteValue()) && !cookie.hasSecure();
            boolean sessionMissingSameSite = sessionLike && !cookie.hasValidSameSite();

            boolean hostPrefixViolation = cookie.name().startsWith("__Host-")
                    && (!cookie.hasSecure()
                        || (cookie.domain() != null && !cookie.domain().isBlank())
                        || !"/".equals(cookie.path()));
            boolean securePrefixViolation = cookie.name().startsWith("__Secure-") && !cookie.hasSecure();
            boolean broadSessionDomain = sessionLike && isBroadDomainAttribute(cookie.domain(), ctx.host());

            if (!missingSecureOnHttps && !sameSiteNoneWithoutSecure && !sessionMissingSameSite
                    && !hostPrefixViolation && !securePrefixViolation && !broadSessionDomain) {
                continue;
            }

            List<String> reasons = new ArrayList<>(6);
            if (missingSecureOnHttps) {
                reasons.add("missing Secure attribute on HTTPS response");
            }
            if (sameSiteNoneWithoutSecure) {
                reasons.add("SameSite=None specified without Secure attribute");
            }
            if (sessionMissingSameSite) {
                reasons.add("session-like cookie missing valid SameSite attribute");
            }
            if (hostPrefixViolation) {
                reasons.add("__Host- cookie violates prefix requirements (must set Secure, Path=/, and omit Domain)");
            }
            if (securePrefixViolation) {
                reasons.add("__Secure- cookie missing required Secure attribute");
            }
            if (broadSessionDomain) {
                reasons.add("session cookie uses broad Domain=" + cookie.domain() + " attribute (shared across subdomains)");
            }

            FindingSeverity severity;
            FindingConfidence confidence;
            if ((missingSecureOnHttps && sessionLike) || sameSiteNoneWithoutSecure
                    || hostPrefixViolation || securePrefixViolation) {
                severity = FindingSeverity.MEDIUM;
                confidence = FindingConfidence.CERTAIN;
            } else if (sessionMissingSameSite || broadSessionDomain) {
                severity = FindingSeverity.LOW;
                confidence = FindingConfidence.FIRM;
            } else {
                // Non-session cookie missing Secure on HTTPS is low-priority hygiene.
                severity = FindingSeverity.INFO;
                confidence = FindingConfidence.CERTAIN;
            }

            EvidenceRef evidence = HeaderRuleSupport.responseHeaderLineEvidence(ctx, "Set-Cookie", i);
            String dedupeKey = Finding.buildDedupeKey(
                    RULE_ID,
                    ctx.host(),
                    ctx.port(),
                    ctx.secure(),
                    "/",
                    "cookie:" + cookie.name().toLowerCase(Locale.ROOT));

            findings.add(Finding.builder(RULE_ID, ctx, evidence)
                    .title(name())
                    .severity(severity)
                    .confidence(confidence)
                    .detail("The Set-Cookie '" + cookie.name() + "' has weak security attributes: "
                            + String.join("; ", reasons) + ".")
                    .remediation("Set the Secure attribute on all HTTPS and SameSite=None cookies, configure "
                            + "SameSite=Lax or SameSite=Strict on session/authentication cookies, satisfy "
                            + "__Host-/__Secure- prefix requirements, and scope session cookies to host-only where possible.")
                    .dedupeKey(dedupeKey)
                    .build());
        }
        return findings;
    }

    private static boolean isBroadDomainAttribute(String domainAttr, String requestHost) {
        if (domainAttr == null || domainAttr.isBlank() || requestHost == null || requestHost.isBlank()) {
            return false;
        }
        String normDomain = domainAttr.trim().toLowerCase(Locale.ROOT);
        boolean leadingDot = normDomain.startsWith(".");
        if (leadingDot) normDomain = normDomain.substring(1);
        String normHost = requestHost.trim().toLowerCase(Locale.ROOT);
        if (normDomain.isEmpty() || !normHost.endsWith(normDomain)) return false;
        // Flag Domain attribute when it covers parent domains or explicitly uses leading-dot wildcard scope.
        return leadingDot || !normHost.equals(normDomain);
    }
}
