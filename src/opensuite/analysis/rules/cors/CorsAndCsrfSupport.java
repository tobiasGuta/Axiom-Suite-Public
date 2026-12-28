package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.PassiveContext;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.List;
import java.util.Locale;

/**
 * Package-private utilities for locating headers, computing evidence spans, and safely
 * comparing HTTP origins without regex backtracking or raw byte mutation.
 */
final class CorsAndCsrfSupport {

    private CorsAndCsrfSupport() {}

    record HeaderLocation(int startOffset, int endOffset, int startLine, int endLine, String rawLine) {}

    /**
     * Locate the first response header line matching {@code headerName} (case-insensitive),
     * optionally filtering by exact trimmed header value (case-insensitive).
     */
    static HeaderLocation findResponseHeader(PassiveContext ctx, String headerName, String expectedValue) {
        String headerText = ctx.responseHeaderText();
        if (headerText == null || headerText.isEmpty()) {
            return new HeaderLocation(-1, -1, -1, -1, "");
        }
        int len = headerText.length();
        int lineStart = 0;
        int lineNum = 1;
        while (lineStart < len) {
            int nl = headerText.indexOf('\n', lineStart);
            int rawEnd = nl < 0 ? len : nl;
            int lineEnd = (rawEnd > lineStart && headerText.charAt(rawEnd - 1) == '\r') ? rawEnd - 1 : rawEnd;
            String line = headerText.substring(lineStart, lineEnd);

            if (lineNum > 1) {
                if (line.isEmpty()) {
                    break;
                }
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String key = line.substring(0, colon).trim();
                    if (key.equalsIgnoreCase(headerName)) {
                        String val = line.substring(colon + 1).trim();
                        if (expectedValue == null || val.equalsIgnoreCase(expectedValue)) {
                            return new HeaderLocation(lineStart, lineEnd, lineNum, lineNum, line);
                        }
                    }
                }
            }

            if (nl < 0) {
                break;
            }
            lineStart = nl + 1;
            lineNum++;
        }

        String startLine = ctx.responseStartLine();
        int endOffset = startLine.isEmpty() ? 0 : startLine.length();
        return new HeaderLocation(0, endOffset, 1, 1, startLine);
    }

    static EvidenceRef headerEvidence(PassiveContext ctx, String headerName, String expectedValue) {
        HeaderLocation loc = findResponseHeader(ctx, headerName, expectedValue);
        String snippet = EvidenceRef.redactSnippet(loc.rawLine(), EvidenceRef.MAX_SNIPPET_LENGTH);
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_HEADER,
                loc.startOffset(),
                loc.endOffset(),
                loc.startLine(),
                loc.endLine(),
                snippet);
    }

    static boolean hasHeaderValueIgnoreCase(List<String> values, String expected) {
        if (values == null || values.isEmpty() || expected == null) {
            return false;
        }
        for (String v : values) {
            if (v != null && v.trim().equalsIgnoreCase(expected)) {
                return true;
            }
        }
        return false;
    }

    static int lineNumberAt(String text, int offset) {
        if (text == null || text.isEmpty() || offset <= 0) {
            return 1;
        }
        int bound = Math.min(offset, text.length());
        int line = 1;
        for (int i = 0; i < bound; i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    static int defaultPort(String scheme) {
        if ("https".equalsIgnoreCase(scheme)) return 443;
        if ("http".equalsIgnoreCase(scheme)) return 80;
        return -1;
    }

    static int effectiveRequestPort(PassiveContext ctx) {
        int port = ctx.port();
        if (port > 0) return port;
        return ctx.secure() ? 443 : 80;
    }

    static String effectiveRequestHost(PassiveContext ctx) {
        String host = ctx.host();
        if (host != null && !host.isBlank()) {
            return stripPortFromAuthorityHost(host.trim());
        }
        String hostHeader = ctx.requestHeader("Host");
        if (hostHeader != null && !hostHeader.isBlank()) {
            return stripPortFromAuthorityHost(hostHeader.trim());
        }
        return "";
    }

    private static String stripPortFromAuthorityHost(String raw) {
        if (raw.startsWith("[")) {
            int close = raw.indexOf(']');
            if (close > 0) {
                return raw.substring(0, close + 1).toLowerCase(Locale.ROOT);
            }
        }
        int colon = raw.indexOf(':');
        if (colon > 0 && raw.indexOf(':', colon + 1) < 0) {
            return raw.substring(0, colon).toLowerCase(Locale.ROOT);
        }
        return raw.toLowerCase(Locale.ROOT);
    }

    static URI parseOriginOrUrl(String raw) {
        if (raw == null) return null;
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.length() > 4096) {
            return null;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c == 0x7F) {
                return null;
            }
        }
        try {
            return new URI(trimmed);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    static boolean isSameOrigin(String originValue, PassiveContext ctx) {
        String reqHost = effectiveRequestHost(ctx);
        if (reqHost.isEmpty()) {
            return false;
        }
        URI uri = parseOriginOrUrl(originValue);
        if (uri == null || uri.getScheme() == null || uri.getHost() == null) {
            return false;
        }
        String expectedScheme = ctx.secure() ? "https" : "http";
        if (!expectedScheme.equalsIgnoreCase(uri.getScheme())) {
            return false;
        }
        String originHost = uri.getHost().toLowerCase(Locale.ROOT);
        if (!reqHost.equals(originHost)) {
            return false;
        }
        int originPort = uri.getPort() > 0 ? uri.getPort() : defaultPort(uri.getScheme());
        int reqPort = effectiveRequestPort(ctx);
        return originPort == reqPort;
    }

    private static final java.util.Set<String> MULTI_PART_TLDS = java.util.Set.of(
            "co.uk", "org.uk", "gov.uk", "ac.uk",
            "com.au", "net.au", "org.au",
            "co.jp", "ne.jp", "or.jp",
            "com.br", "org.br",
            "co.nz", "co.za", "co.in", "com.mx", "com.cn"
    );

    /**
     * Lightweight registrable-domain comparison (eTLD+1 heuristic) to tell same-site
     * subdomain flows ({@code app.example.com -> api.example.com}) apart from third-party origins.
     */
    static boolean isSameSiteHost(String targetHost, String requestHost) {
        if (targetHost == null || requestHost == null || targetHost.isBlank() || requestHost.isBlank()) {
            return false;
        }
        String a = stripPortFromAuthorityHost(targetHost.trim());
        String b = stripPortFromAuthorityHost(requestHost.trim());
        if (a.equals(b)) return true;
        if (isIpOrLocalhost(a) || isIpOrLocalhost(b)) return false;
        String baseA = registrableDomain(a);
        String baseB = registrableDomain(b);
        return !baseA.isEmpty() && baseA.equals(baseB);
    }

    static boolean isSameSiteOrigin(String originValue, PassiveContext ctx) {
        String reqHost = effectiveRequestHost(ctx);
        if (reqHost.isEmpty()) return false;
        URI uri = parseOriginOrUrl(originValue);
        if (uri == null || uri.getHost() == null) return false;
        return isSameSiteHost(uri.getHost(), reqHost);
    }

    private static boolean isIpOrLocalhost(String host) {
        if ("localhost".equals(host) || host.startsWith("[")) return true;
        boolean allDigitsAndDots = true;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (!Character.isDigit(c) && c != '.') { allDigitsAndDots = false; break; }
        }
        return allDigitsAndDots;
    }

    static String registrableDomain(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        String[] parts = h.split("\\.");
        if (parts.length <= 2) return h;
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (MULTI_PART_TLDS.contains(lastTwo) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }
}
