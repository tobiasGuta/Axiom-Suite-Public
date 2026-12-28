package opensuite.analysis.rules.headers;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.RequestContext;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Shared linear-time parsing, classification, and evidence extraction helpers for the
 * Header & Cookie passive rule pack.
 */
final class HeaderRuleSupport {

    private HeaderRuleSupport() {}

    record ParsedCookie(
            String name,
            String value,
            boolean hasHttpOnly,
            boolean hasSecure,
            boolean hasValidSameSite,
            String sameSiteValue,
            String domain,
            String path,
            Long maxAge,
            String expires) {

        boolean isDeletion() {
            if (value == null || value.isEmpty()) return true;
            if (maxAge != null && maxAge <= 0L) return true;
            if (expires != null && expires.contains("1970")) return true;
            return false;
        }
    }

    /**
     * Return {@code true} when the response {@code Content-Type} header specifies an HTML media type
     * ({@code text/html} or {@code application/xhtml+xml}).
     */
    static boolean isHtmlResponse(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return false;
        String ct = ctx.responseHeader("Content-Type");
        if (ct == null || ct.isBlank()) return false;
        int semi = ct.indexOf(';');
        String mediaType = (semi < 0 ? ct : ct.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
        return "text/html".equals(mediaType) || "application/xhtml+xml".equals(mediaType);
    }

    /** Return {@code true} if the response body contains at least one byte. */
    static boolean hasNonEmptyResponseBody(PassiveContext ctx) {
        return ctx != null && ctx.hasResponse() && ctx.responseBody().length > 0;
    }

    /**
     * Parse a single {@code Set-Cookie} header value in linear time without regex backtracking.
     * Returns {@code null} when the header lacks a valid {@code name=value} pair.
     */
    static ParsedCookie parseSetCookie(String rawHeader) {
        if (rawHeader == null || rawHeader.isBlank()) return null;
        int firstSemi = rawHeader.indexOf(';');
        String nameValue = (firstSemi < 0 ? rawHeader : rawHeader.substring(0, firstSemi)).trim();
        int eq = nameValue.indexOf('=');
        if (eq <= 0) return null;
        String name = nameValue.substring(0, eq).trim();
        if (name.isEmpty()) return null;
        String value = unquote(nameValue.substring(eq + 1).trim());

        boolean httpOnly = false;
        boolean secure = false;
        boolean validSameSite = false;
        String sameSiteValue = null;
        String domain = null;
        String path = null;
        Long maxAge = null;
        String expires = null;

        if (firstSemi >= 0) {
            int pos = firstSemi + 1;
            int len = rawHeader.length();
            while (pos < len) {
                int nextSemi = rawHeader.indexOf(';', pos);
                int end = nextSemi < 0 ? len : nextSemi;
                String attr = rawHeader.substring(pos, end).trim();
                if (!attr.isEmpty()) {
                    int attrEq = attr.indexOf('=');
                    if (attrEq < 0) {
                        String flag = attr.toLowerCase(Locale.ROOT);
                        if ("httponly".equals(flag)) {
                            httpOnly = true;
                        } else if ("secure".equals(flag)) {
                            secure = true;
                        }
                    } else {
                        String attrName = attr.substring(0, attrEq).trim().toLowerCase(Locale.ROOT);
                        String attrVal = unquote(attr.substring(attrEq + 1).trim());
                        switch (attrName) {
                            case "samesite" -> {
                                String rawVal = attrVal.toLowerCase(Locale.ROOT);
                                sameSiteValue = rawVal;
                                if ("strict".equals(rawVal) || "lax".equals(rawVal) || "none".equals(rawVal)) {
                                    validSameSite = true;
                                }
                            }
                            case "domain" -> domain = attrVal;
                            case "path" -> path = attrVal;
                            case "expires" -> expires = attrVal;
                            case "max-age" -> {
                                try {
                                    maxAge = Long.parseLong(attrVal);
                                } catch (NumberFormatException ignored) {}
                            }
                            default -> {}
                        }
                    }
                }
                if (nextSemi < 0) break;
                pos = nextSemi + 1;
            }
        }
        return new ParsedCookie(name, value, httpOnly, secure, validSameSite, sameSiteValue,
                domain, path, maxAge, expires);
    }

    /** True for double-submit anti-CSRF cookies that JavaScript must read intentionally. */
    static boolean isCsrfCookieName(String name) {
        return RequestContext.csrfName(name);
    }

    /** True when the media type represents a non-sniffable binary/media/font asset. */
    static boolean isBinaryOrMediaContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) return false;
        int semi = contentType.indexOf(';');
        String media = (semi < 0 ? contentType : contentType.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
        return media.startsWith("image/")
                || media.startsWith("audio/")
                || media.startsWith("video/")
                || media.startsWith("font/")
                || "application/wasm".equals(media);
    }

    /**
     * Heuristic classification for session, authentication, and CSRF cookies based on cookie name.
     */
    static boolean isSessionLikeCookieName(String name) {
        return RequestContext.sessionName(name) || RequestContext.csrfName(name);
    }

    /**
     * Parse a {@code Content-Security-Policy} header into lowercased directive names mapped to
     * their lowercased source tokens, keeping only the first occurrence of each directive per CSP spec.
     */
    static Map<String, List<String>> parseCspDirectives(String policy) {
        Map<String, List<String>> directives = new LinkedHashMap<>();
        if (policy == null || policy.isBlank()) return directives;

        int pos = 0;
        int len = policy.length();
        while (pos < len) {
            int nextSemi = policy.indexOf(';', pos);
            int end = nextSemi < 0 ? len : nextSemi;
            String segment = policy.substring(pos, end).trim();
            if (!segment.isEmpty()) {
                List<String> tokens = splitAsciiWhitespace(segment);
                if (!tokens.isEmpty()) {
                    String name = tokens.get(0).toLowerCase(Locale.ROOT);
                    if (!directives.containsKey(name)) {
                        List<String> values = new ArrayList<>(Math.max(0, tokens.size() - 1));
                        for (int i = 1; i < tokens.size(); i++) {
                            values.add(tokens.get(i).toLowerCase(Locale.ROOT));
                        }
                        directives.put(name, values);
                    }
                }
            }
            if (nextSemi < 0) break;
            pos = nextSemi + 1;
        }
        return directives;
    }

    /** Build an {@link EvidenceRef} targeting the response start line (line 1). */
    static EvidenceRef responseStartLineEvidence(PassiveContext ctx) {
        String startLine = ctx.responseStartLine();
        int endOffset = startLine.isEmpty() ? 0 : startLine.length();
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_HEADER,
                0,
                endOffset,
                1,
                1,
                EvidenceRef.redactSnippet(startLine, EvidenceRef.MAX_SNIPPET_LENGTH));
    }

    /**
     * Locate the {@code occurrenceIndex}-th (0-based) response header line matching {@code headerName}
     * (case-insensitive), returning an {@link EvidenceRef} with exact byte/line span and redacted snippet.
     * Falls back to {@link #responseStartLineEvidence(PassiveContext)} if not found.
     */
    static EvidenceRef responseHeaderLineEvidence(PassiveContext ctx, String headerName, int occurrenceIndex) {
        if (ctx == null || headerName == null || occurrenceIndex < 0) {
            return ctx == null ? null : responseStartLineEvidence(ctx);
        }
        String head = ctx.responseHeaderText();
        int len = head.length();
        int pos = 0;
        int lineNum = 1;
        int seen = 0;

        while (pos < len) {
            int nl = head.indexOf('\n', pos);
            int lineEndWithCr = nl < 0 ? len : nl;
            int lineEnd = (lineEndWithCr > pos && head.charAt(lineEndWithCr - 1) == '\r')
                    ? lineEndWithCr - 1
                    : lineEndWithCr;
            String line = head.substring(pos, lineEnd);
            if (lineNum > 1) {
                if (line.isEmpty()) break;
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String name = line.substring(0, colon).trim();
                    if (name.equalsIgnoreCase(headerName)) {
                        if (seen == occurrenceIndex) {
                            return EvidenceRef.of(
                                    ctx.exchangeId(),
                                    EvidenceSection.RESPONSE_HEADER,
                                    pos,
                                    lineEnd,
                                    lineNum,
                                    lineNum,
                                    EvidenceRef.redactSnippet(line, EvidenceRef.MAX_SNIPPET_LENGTH));
                        }
                        seen++;
                    }
                }
            }
            if (nl < 0) break;
            pos = nl + 1;
            lineNum++;
        }
        return responseStartLineEvidence(ctx);
    }

    private static List<String> splitAsciiWhitespace(String s) {
        List<String> out = new ArrayList<>();
        int len = s.length();
        int start = -1;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            boolean ws = c <= ' ';
            if (ws) {
                if (start >= 0) {
                    out.add(s.substring(start, i));
                    start = -1;
                }
            } else if (start < 0) {
                start = i;
            }
        }
        if (start >= 0) {
            out.add(s.substring(start, len));
        }
        return out;
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }
}
