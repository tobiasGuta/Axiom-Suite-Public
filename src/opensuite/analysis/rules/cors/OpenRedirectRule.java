package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Passive rule {@code AX-PASSIVE-REDIR-001}: detects reflected open redirects where a {@code 3xx}
 * {@code Location} header points to an external origin matching a request query parameter.
 */
public final class OpenRedirectRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-REDIR-001";

    private static final Set<String> REDIRECT_PARAM_NAMES = Set.of(
            "next",
            "url",
            "redirect",
            "redirect_uri",
            "redirect_url",
            "return",
            "returnto",
            "return_url",
            "continue",
            "callback",
            "forward",
            "goto",
            "dest",
            "out",
            "target",
            "to",
            "r",
            "u"
    );

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Reflected Open Redirect";
    }

    @Override
    public String category() {
        return "Redirects";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.LOW;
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
        return DedupeScope.PARAMETER;
    }

    @Override
    public String testHint() {
        return "Replay in Repeater replacing the redirect parameter with https://example.invalid or //example.invalid "
                + "to verify whether the server redirects to arbitrary external domains.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        int status = ctx.statusCode();
        if (!Set.of(301, 302, 303, 307, 308).contains(status)) {
            return List.of();
        }
        String query = ctx.query();
        if (query == null || query.isBlank()) {
            return List.of();
        }
        List<String> locations = ctx.responseHeaders("Location");
        if (locations.isEmpty()) {
            return List.of();
        }

        String reqHost = CorsAndCsrfSupport.effectiveRequestHost(ctx);
        int reqPort = CorsAndCsrfSupport.effectiveRequestPort(ctx);
        String reqScheme = ctx.secure() ? "https" : "http";

        for (String rawLoc : locations) {
            if (rawLoc == null) continue;
            String location = rawLoc.trim();
            TargetOrigin locTarget = parseExternalTarget(location, reqScheme, reqHost, reqPort);
            if (locTarget == null) {
                continue;
            }

            MatchResult match = findMatchingRedirectParam(query, location, locTarget);
            if (match == null) {
                continue;
            }

            EvidenceRef evidence = CorsAndCsrfSupport.headerEvidence(ctx, "Location", location);
            String dedupeKey = Finding.buildDedupeKey(
                    RULE_ID,
                    ctx.host(),
                    ctx.port(),
                    ctx.secure(),
                    ctx.path(),
                    match.paramName());

            return List.of(Finding.builder(RULE_ID, ctx, evidence)
                    .title(name())
                    .severity(FindingSeverity.LOW)
                    .confidence(FindingConfidence.TENTATIVE)
                    .detail("The 3xx response Location header (" + EvidenceRef.redactUrl(location) + ") directs the client to an "
                            + "external origin matching the request query parameter '" + match.paramName() + "'. "
                            + "Verify in Repeater whether arbitrary attacker-controlled origins are accepted.")
                    .remediation("Restrict redirect targets to relative paths or validate target URLs against "
                            + "an explicit allowlist of trusted hosts and schemes before emitting Location.")
                    .dedupeKey(dedupeKey)
                    .build());
        }
        return List.of();
    }

    private record TargetOrigin(String scheme, String host, int port, String normalizedPath) {}

    private record MatchResult(String paramName, boolean exactMatch) {}

    private static TargetOrigin parseExternalTarget(
            String rawTarget,
            String reqScheme,
            String reqHost,
            int reqPort) {
        if (rawTarget == null || rawTarget.isEmpty()) {
            return null;
        }
        // Ignore single-slash relative paths, dot-relative paths, queries, and fragments.
        if (rawTarget.startsWith("./") || rawTarget.startsWith("../")
                || rawTarget.startsWith("?") || rawTarget.startsWith("#")) {
            return null;
        }
        if (rawTarget.startsWith("/") && !rawTarget.startsWith("//")) {
            return null;
        }

        String candidate = rawTarget;
        if (candidate.startsWith("//")) {
            // Protocol-relative URL: reject triple slashes like ///path
            if (candidate.length() < 3 || candidate.charAt(2) == '/' || candidate.charAt(2) == '\\') {
                return null;
            }
            candidate = reqScheme + ":" + candidate;
        }

        URI uri = CorsAndCsrfSupport.parseOriginOrUrl(candidate);
        if (uri == null || uri.getScheme() == null || uri.getHost() == null) {
            return null;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return null;
        }
        String targetHost = uri.getHost().toLowerCase(Locale.ROOT);
        if (targetHost.isEmpty()) {
            return null;
        }
        int targetPort = uri.getPort() > 0 ? uri.getPort() : CorsAndCsrfSupport.defaultPort(scheme);

        if (!reqHost.isEmpty()) {
            boolean sameHost = reqHost.equals(targetHost);
            boolean samePort = targetPort == reqPort;
            boolean sameScheme = reqScheme.equalsIgnoreCase(scheme);
            if (sameHost && samePort && sameScheme) {
                return null;
            }
            // Suppress legitimate same-site subdomain redirects (e.g., app.example.com -> auth.example.com).
            if (CorsAndCsrfSupport.isSameSiteHost(targetHost, reqHost)) {
                return null;
            }
        }

        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        return new TargetOrigin(scheme, targetHost, targetPort, path);
    }

    private static MatchResult findMatchingRedirectParam(
            String query,
            String rawLocation,
            TargetOrigin locTarget) {
        int start = 0;
        int len = query.length();
        while (start < len) {
            int amp = query.indexOf('&', start);
            String pair = amp < 0 ? query.substring(start) : query.substring(start, amp);
            start = amp < 0 ? len : amp + 1;
            if (pair.isEmpty()) continue;

            int eq = pair.indexOf('=');
            if (eq <= 0) continue;

            String paramName = decodeUrlComponent(pair.substring(0, eq)).trim();
            if (!REDIRECT_PARAM_NAMES.contains(paramName.toLowerCase(Locale.ROOT))) {
                continue;
            }
            String rawParamVal = pair.substring(eq + 1);
            if (rawParamVal.isEmpty()) continue;

            String decodedParamVal = decodeUrlComponent(rawParamVal).trim();
            if (decodedParamVal.isEmpty()) continue;

            if (rawLocation.equalsIgnoreCase(decodedParamVal)) {
                return new MatchResult(paramName, true);
            }
            if (matchesNormalizedLocation(locTarget, decodedParamVal)) {
                return new MatchResult(paramName, false);
            }
        }
        return null;
    }

    private static boolean matchesNormalizedLocation(TargetOrigin locTarget, String paramVal) {
        String paramCandidate = paramVal;
        if (paramCandidate.startsWith("//")) {
            if (paramCandidate.length() < 3 || paramCandidate.charAt(2) == '/' || paramCandidate.charAt(2) == '\\') {
                return false;
            }
            paramCandidate = locTarget.scheme() + ":" + paramCandidate;
        }

        URI paramUri = CorsAndCsrfSupport.parseOriginOrUrl(paramCandidate);
        if (paramUri == null || paramUri.getHost() == null || paramUri.getScheme() == null) {
            return false;
        }
        String paramScheme = paramUri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(paramScheme) && !"https".equals(paramScheme)) {
            return false;
        }
        String paramHost = paramUri.getHost().toLowerCase(Locale.ROOT);
        if (!locTarget.host().equals(paramHost)) {
            return false;
        }
        int paramPort = paramUri.getPort() > 0 ? paramUri.getPort() : CorsAndCsrfSupport.defaultPort(paramScheme);
        if (paramPort != locTarget.port()) {
            return false;
        }
        String paramPath = paramUri.getRawPath();
        if (paramPath == null || paramPath.isEmpty()) {
            paramPath = "/";
        }
        String locPath = locTarget.normalizedPath();
        if (locPath.equals(paramPath) || "/".equals(paramPath)) {
            return true;
        }
        String prefix = paramPath.endsWith("/") ? paramPath : paramPath + "/";
        return locPath.startsWith(prefix);
    }

    private static String decodeUrlComponent(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return raw;
        }
    }
}
