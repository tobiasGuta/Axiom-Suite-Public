package opensuite.analysis.api;

import java.io.Serializable;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Immutable provenance pointer linking a derived {@link Finding} back to the
 * originating HTTP exchange, message section, byte/line span, and a bounded,
 * secret-redacted snippet.
 */
public record EvidenceRef(
        long exchangeId,
        EvidenceSection section,
        int startOffset,
        int endOffset,
        int startLine,
        int endLine,
        String snippet) implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Maximum length kept for persisted evidence snippets. */
    public static final int MAX_SNIPPET_LENGTH = 512;
    /** Maximum length kept for sanitized finding detail text. */
    public static final int MAX_DETAIL_LENGTH = 4096;

    private static final Pattern AUTH_HEADER_PATTERN = Pattern.compile(
            "(?i)((?:proxy-)?authorization\\s*:\\s*(?:(?:bearer|basic|digest|token)\\s+)?)([^\\r\\n]+)");
    private static final Pattern API_KEY_HEADER_PATTERN = Pattern.compile(
            "(?i)((?:x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)\\s*:\\s*)([^\\r\\n]+)");
    private static final Pattern ENV_LINE_PATTERN = Pattern.compile(
            "(?m)^([ \\t]*(?:export[ \\t]+)?[A-Za-z_][A-Za-z0-9_]*[ \\t]*=)([^\\r\\n]+)$");
    private static final Pattern SINGLE_ENV_LINE_PATTERN = Pattern.compile(
            "^[ \\t]*(?:export[ \\t]+)?[A-Za-z_][A-Za-z0-9_.-]*[ \\t]*=[^\\r\\n]+$");

    /** Locate the matched value in its original field, independently of the safe display label. */
    public static EvidenceRef headerValue(long exchangeId, EvidenceSection section, String headers,
            String name, String value, int start, int end, String label) {
        int at = headers.indexOf('\n') + 1;
        for (int line = 2; at > 0 && at < headers.length(); line++) {
            int nl = headers.indexOf('\n', at);
            int limit = nl < 0 ? headers.length() : nl;
            String field = headers.substring(at, limit);
            int colon = field.indexOf(':');
            if (colon > 0 && field.substring(0, colon).trim().equalsIgnoreCase(name)) {
                int base = colon + 1;
                while (base < field.length() && field.charAt(base) <= ' ') base++;
                if (field.substring(base).trim().equals(value) && start >= 0 && end > start && end <= value.length()) {
                    return of(exchangeId, section, at + base + start, at + base + end, line, line, label);
                }
            }
            at = nl + 1;
        }
        return of(exchangeId, section, -1, -1, -1, -1, label);
    }

    public EvidenceRef {
        if (exchangeId < 0) {
            throw new IllegalArgumentException("exchangeId must be >= 0: " + exchangeId);
        }
        Objects.requireNonNull(section, "section");
        if (startOffset < -1) {
            throw new IllegalArgumentException("startOffset must be >= -1: " + startOffset);
        }
        if (startOffset == -1) {
            endOffset = -1;
        } else if (endOffset < startOffset) {
            throw new IllegalArgumentException("endOffset (" + endOffset + ") < startOffset (" + startOffset + ")");
        }
        if (startLine < -1) {
            throw new IllegalArgumentException("startLine must be >= -1: " + startLine);
        }
        if (startLine == -1) {
            endLine = -1;
        } else if (endLine < startLine) {
            throw new IllegalArgumentException("endLine (" + endLine + ") < startLine (" + startLine + ")");
        }
        snippet = redactSnippet(snippet, MAX_SNIPPET_LENGTH);
    }

    /** Construct an immutable {@link EvidenceRef} with automatic snippet sanitization and redaction. */
    public static EvidenceRef of(
            long exchangeId,
            EvidenceSection section,
            int startOffset,
            int endOffset,
            int startLine,
            int endLine,
            String snippet) {
        return new EvidenceRef(exchangeId, section, startOffset, endOffset, startLine, endLine, snippet);
    }

    /** True when a valid non-negative byte offset span is recorded. */
    public boolean hasByteSpan() {
        return startOffset >= 0 && endOffset >= startOffset;
    }

    /** True when a valid non-negative line span is recorded. */
    public boolean hasLineSpan() {
        return startLine >= 0 && endLine >= startLine;
    }

    /** Format a concise human-readable pointer back to the exchange and span. */
    public String formatLocation() {
        StringBuilder sb = new StringBuilder();
        sb.append("Exchange #").append(exchangeId).append(" · ").append(section.label());
        if (hasLineSpan() || hasByteSpan()) {
            sb.append(" (");
            boolean needComma = false;
            if (hasLineSpan()) {
                sb.append("lines ").append(startLine).append('-').append(endLine);
                needComma = true;
            }
            if (hasByteSpan()) {
                if (needComma) sb.append(", ");
                sb.append("bytes ").append(startOffset).append('-').append(endOffset);
            }
            sb.append(')');
        }
        return sb.toString();
    }

    /**
     * Sanitize control characters, redact inline bearer/cookie secret values, and bound
     * the snippet length so persisted findings never retain raw sensitive payloads.
     */
    public static String redactSnippet(String raw, int maxLen) {
        if (raw == null || raw.isEmpty()) return "";
        int limit = maxLen <= 0 ? MAX_SNIPPET_LENGTH : Math.min(maxLen, MAX_SNIPPET_LENGTH);
        StringBuilder clean = new StringBuilder(Math.min(raw.length(), limit * 2));
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F) {
                clean.append(' ');
            } else {
                clean.append(c);
            }
        }
        String text = redactUrlUserinfo(clean.toString());
        text = redactQueryAndFragmentInText(text);
        text = AUTH_HEADER_PATTERN.matcher(text).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + maskSecret(mr.group(2))));
        text = API_KEY_HEADER_PATTERN.matcher(text).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + maskSecret(mr.group(2))));
        text = redactCookieLines(text);
        if (text.length() <= limit) return text;
        if (limit <= 3) return text.substring(0, limit);
        return text.substring(0, limit - 3) + "...";
    }

    /**
     * Sanitize prose detail text while preserving full sentences: strips unsafe control
     * characters and redacts URL userinfo, query/fragment values, auth/API-key headers, and cookies.
     */
    public static String redactDetailText(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        StringBuilder clean = new StringBuilder(Math.min(raw.length(), MAX_DETAIL_LENGTH));
        int srcLen = raw.length();
        for (int i = 0; i < srcLen; i++) {
            char c = raw.charAt(i);
            if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F) {
                clean.append(' ');
            } else {
                clean.append(c);
            }
        }
        String text = redactUrlUserinfo(clean.toString());
        text = redactQueryAndFragmentInText(text);
        text = AUTH_HEADER_PATTERN.matcher(text).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + maskSecret(mr.group(2))));
        text = API_KEY_HEADER_PATTERN.matcher(text).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + maskSecret(mr.group(2))));
        text = redactCookieLines(text);
        if (text.length() <= MAX_DETAIL_LENGTH) return text;
        return text.substring(0, MAX_DETAIL_LENGTH - 3) + "...";
    }

    /** Strip embedded {@code user:pass@} authority credentials from HTTP/protocol-relative URLs. */
    public static String redactUrlUserinfo(String text) {
        return redactUrlUserinfo(text, true);
    }

    private static String redactUrlUserinfo(String text, boolean allowQuotedBoundaries) {
        if (text == null || text.isEmpty() || text.indexOf('@') < 0) return text == null ? "" : text;
        int len = text.length();
        StringBuilder out = new StringBuilder(len + 16);
        int i = 0;
        while (i < len) {
            boolean singleQuoted = allowQuotedBoundaries && i > 0 && text.charAt(i - 1) == '\'';
            int authStart = -1;
            if (text.regionMatches(true, i, "https://", 0, 8)) {
                out.append(text, i, i + 8);
                authStart = i + 8;
            } else if (text.regionMatches(true, i, "http://", 0, 7)) {
                out.append(text, i, i + 7);
                authStart = i + 7;
            } else if (i + 1 < len && text.charAt(i) == '/' && text.charAt(i + 1) == '/'
                    && (i == 0 || isProtocolRelativePrefix(text.charAt(i - 1)))) {
                out.append("//");
                authStart = i + 2;
            }
            if (authStart >= 0) {
                int authEnd = authStart;
                while (authEnd < len && !isAuthorityTerminator(text, authEnd, singleQuoted)) {
                    authEnd++;
                }
                int at = text.lastIndexOf('@', authEnd - 1);
                if (at > authStart && at + 1 < authEnd) {
                    out.append("[REDACTED]@").append(text, at + 1, authEnd);
                } else {
                    out.append(text, authStart, authEnd);
                }
                i = authEnd;
                continue;
            }
            out.append(text.charAt(i));
            i++;
        }
        return out.toString();
    }

    private static boolean isProtocolRelativePrefix(char c) {
        return Character.isWhitespace(c) || c == ':' || c == '(' || c == '"' || c == '\'' || c == '=' || c == '<';
    }

    private static boolean isAuthorityTerminator(String s, int pos, boolean singleQuoted) {
        char c = s.charAt(pos);
        if (c == '/' || c == '?' || c == '#' || c == '\\' || c == '"' || c == '<' || c == '>'
                || Character.isWhitespace(c)) {
            return true;
        }
        if (c == '\'' && singleQuoted) {
            return pos + 1 >= s.length() || isQuoteClosingFollower(s.charAt(pos + 1));
        }
        return false;
    }

    private static boolean isQuoteClosingFollower(char next) {
        return Character.isWhitespace(next) || next == '>' || next == ',' || next == '.' || next == ')' || next == ';';
    }

    /**
     * Return true when {@code fullHeaderLine} names a credential, token, or cookie header
     * whose entire value must never leak even when partially matched by a custom rule.
     */
    public static boolean isSensitiveHeaderLine(String fullHeaderLine) {
        if (fullHeaderLine == null || fullHeaderLine.isEmpty()) return false;
        int colon = fullHeaderLine.indexOf(':');
        if (colon <= 0) return false;
        String rawName = fullHeaderLine.substring(0, colon);
        if (!isValidHeaderName(rawName)) return false;
        String lower = rawName.toLowerCase(java.util.Locale.ROOT);
        return "authorization".equals(lower)
                || "proxy-authorization".equals(lower)
                || "cookie".equals(lower)
                || "set-cookie".equals(lower)
                || "x-api-key".equals(lower)
                || "api-key".equals(lower)
                || "x-auth-token".equals(lower)
                || "x-access-token".equals(lower)
                || "x-csrf-token".equals(lower)
                || "x-xsrf-token".equals(lower)
                || lower.contains("secret")
                || lower.contains("apikey")
                || lower.contains("api-key")
                || lower.contains("auth-token")
                || lower.contains("access-token");
    }

    /** Return true when {@code fullHeaderLine} is a URL-carrying HTTP header. */
    public static boolean isUrlHeaderLine(String fullHeaderLine) {
        if (fullHeaderLine == null || fullHeaderLine.isEmpty()) return false;
        int colon = fullHeaderLine.indexOf(':');
        if (colon <= 0) return false;
        String rawName = fullHeaderLine.substring(0, colon);
        if (!isValidHeaderName(rawName)) return false;
        String lower = rawName.toLowerCase(java.util.Locale.ROOT);
        return "location".equals(lower)
                || "content-location".equals(lower)
                || "referer".equals(lower)
                || "origin".equals(lower)
                || "sourcemap".equals(lower)
                || "x-sourcemap".equals(lower);
    }

    private static boolean isValidHeaderName(String name) {
        if (name == null || name.isEmpty()) return false;
        for (int i = 0; i < name.length(); i++) {
            if (!isTokenChar(name.charAt(i))) return false;
        }
        return true;
    }

    private static boolean isTokenChar(char c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || "!#$%&'*+-.^_`|~".indexOf(c) >= 0;
    }

    /** Apply {@link #redactHeaderLine(String)} to every line in a raw header block. */
    public static String redactHeaderBlock(String rawBlock) {
        if (rawBlock == null || rawBlock.isEmpty()) return "";
        String[] lines = rawBlock.split("\n", -1);
        StringBuilder sanitized = new StringBuilder(rawBlock.length() + 16);
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) sanitized.append('\n');
            String rawLine = lines[i];
            boolean hasCr = rawLine.endsWith("\r");
            String line = hasCr ? rawLine.substring(0, rawLine.length() - 1) : rawLine;
            sanitized.append(redactHeaderLine(line));
        }
        return sanitized.toString();
    }

    /** True when {@code singleLine} is a KEY=VALUE environment or properties assignment line. */
    public static boolean isEnvAssignmentLine(String singleLine) {
        if (singleLine == null || singleLine.isEmpty()) return false;
        if (singleLine.indexOf('\n') >= 0 || singleLine.indexOf('\r') >= 0) return false;
        return SINGLE_ENV_LINE_PATTERN.matcher(singleLine).matches();
    }

    /**
     * Build a bounded, sanitized snippet from only the matched body span (never
     * expanding to neighboring characters or unrelated fields on the same line).
     */
    public static String safeBodySnippet(String fullBody, int startOffset, int endOffset) {
        if (fullBody == null || fullBody.isEmpty()) return "";
        int s = Math.max(0, Math.min(startOffset, fullBody.length()));
        int e = Math.max(s, Math.min(endOffset, fullBody.length()));
        while (e > s && (fullBody.charAt(e - 1) == '\n' || fullBody.charAt(e - 1) == '\r')) e--;
        if (e <= s) return "";
        if (e - s > 8192) return "[REDACTED]";
        String matched = fullBody.substring(s, e).trim();
        return redactSnippet(matched, MAX_SNIPPET_LENGTH);
    }

    /**
     * Redact a complete structured HTTP header line BEFORE any snippet clipping so sensitive
     * header names and URL query/fragment/userinfo delimiters are never lost by truncation.
     */
    public static String redactHeaderLine(String fullHeaderLine) {
        if (fullHeaderLine == null || fullHeaderLine.isEmpty()) return "";
        StringBuilder clean = new StringBuilder(fullHeaderLine.length());
        for (int i = 0; i < fullHeaderLine.length(); i++) {
            char c = fullHeaderLine.charAt(i);
            if ((c < 0x20 && c != '\t') || c == 0x7F) {
                clean.append(' ');
            } else {
                clean.append(c);
            }
        }
        String line = clean.toString();
        // Detect HTTP request start lines (METHOD SP request-target SP HTTP/x.y) before colon parsing
        // so absolute-form URIs or colons inside OData queries are sanitized via redactUrl().
        int firstSp = line.indexOf(' ');
        if (firstSp > 0 && isValidHeaderName(line.substring(0, firstSp))) {
            int targetStart = firstSp;
            while (targetStart < line.length() && line.charAt(targetStart) == ' ') targetStart++;
            int secondSp = line.indexOf(' ', targetStart);
            if (secondSp > targetStart) {
                int verStart = secondSp;
                while (verStart < line.length() && line.charAt(verStart) == ' ') verStart++;
                if (line.regionMatches(true, verStart, "HTTP/", 0, 5)) {
                    String prefix = line.substring(0, targetStart);
                    String target = line.substring(targetStart, secondSp);
                    String suffix = line.substring(secondSp);
                    return prefix + redactUrl(target) + suffix;
                }
            }
        }
        int colon = line.indexOf(':');
        if (colon > 0) {
            String prefix = line.substring(0, colon + 1);
            String val = line.substring(colon + 1);
            String headerName = line.substring(0, colon).trim();
            String headerLower = headerName.toLowerCase(java.util.Locale.ROOT);
            if ("authorization".equals(headerLower) || "proxy-authorization".equals(headerLower)) {
                return AUTH_HEADER_PATTERN.matcher(line).replaceAll(mr ->
                        Matcher.quoteReplacement(mr.group(1) + maskSecret(mr.group(2))));
            }
            if ("x-api-key".equals(headerLower) || "api-key".equals(headerLower)
                    || "x-auth-token".equals(headerLower) || "x-access-token".equals(headerLower)
                    || "x-csrf-token".equals(headerLower) || "x-xsrf-token".equals(headerLower)
                    || headerLower.contains("secret") || headerLower.contains("apikey")
                    || headerLower.contains("api-key") || headerLower.contains("auth-token")
                    || headerLower.contains("access-token")) {
                return prefix + " [REDACTED]";
            }
            if ("cookie".equals(headerLower) || "set-cookie".equals(headerLower)) {
                return redactCookieLines(line);
            }
            if ("location".equals(headerLower) || "content-location".equals(headerLower)
                    || "referer".equals(headerLower) || "origin".equals(headerLower)
                    || "sourcemap".equals(headerLower) || "x-sourcemap".equals(headerLower)) {
                int lead = 0;
                while (lead < val.length() && (val.charAt(lead) == ' ' || val.charAt(lead) == '\t')) lead++;
                return prefix + val.substring(0, lead) + redactUrl(val.substring(lead));
            }
        }
        String out = redactUrlUserinfo(line);
        return redactQueryAndFragmentInText(out);
    }

    /**
     * Keep scheme, host, port, and path intact while replacing URL userinfo and every query
     * or fragment parameter value with {@code [REDACTED]}.
     */
    public static String redactUrl(String url) {
        if (url == null || url.isEmpty()) return "";
        url = redactUrlUserinfo(url, false);
        try {
            String probe = url.startsWith("//") ? "http:" + url : url;
            java.net.URI uri = new java.net.URI(probe);
            String ui = uri.getRawUserInfo();
            if (ui != null && !ui.isEmpty() && !"[REDACTED]".equals(ui)) {
                int schemeEnd = url.indexOf("://");
                int authStart = schemeEnd >= 0 ? schemeEnd + 3 : (url.startsWith("//") ? 2 : -1);
                if (authStart >= 0 && url.startsWith(ui + "@", authStart)) {
                    url = url.substring(0, authStart) + "[REDACTED]@" + url.substring(authStart + ui.length() + 1);
                } else {
                    return "[REDACTED]";
                }
            }
        } catch (java.net.URISyntaxException ignored) {
            // Fall through to fail-closed authority check below.
        }
        // Fail closed if an unredacted '@' remains inside the authority component.
        int schemeEnd = url.indexOf("://");
        int authStart = schemeEnd >= 0 ? schemeEnd + 3 : (url.startsWith("//") ? 2 : -1);
        if (authStart >= 0) {
            int authEnd = authStart;
            while (authEnd < url.length() && !isAuthorityTerminator(url, authEnd, false)) {
                authEnd++;
            }
            int at = url.lastIndexOf('@', authEnd - 1);
            if (at > authStart && !"[REDACTED]".equals(url.substring(authStart, at))) {
                return "[REDACTED]";
            }
        }
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        int cut = q < 0 ? h : (h < 0 ? q : Math.min(q, h));
        if (cut < 0) return url;
        String base = url.substring(0, cut);
        String tail = url.substring(cut);
        StringBuilder out = new StringBuilder(url.length() + 16);
        out.append(base);
        int pos = 0;
        while (pos < tail.length()) {
            char delim = tail.charAt(pos);
            out.append(delim);
            pos++;
            int nextQ = tail.indexOf('?', pos);
            int nextH = tail.indexOf('#', pos);
            int end = nextQ < 0 ? (nextH < 0 ? tail.length() : nextH)
                    : (nextH < 0 ? nextQ : Math.min(nextQ, nextH));
            String segment = tail.substring(pos, end);
            out.append(redactQueryPairs(segment));
            pos = end;
        }
        return out.toString();
    }

    /**
     * Redact query and fragment parameter values inside URL-like tokens (such as HTTP
     * request start lines or {@code Location} headers) while preserving parameter names.
     */
    public static String redactQueryAndFragmentInText(String text) {
        if (text == null || text.isEmpty()) return "";
        if (text.indexOf('?') < 0 && text.indexOf('#') < 0) return text;
        StringBuilder out = new StringBuilder(text.length() + 16);
        int len = text.length();
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (c == '?' || c == '#') {
                boolean singleQuoted = isTokenSingleQuoted(text, i);
                int end = i + 1;
                while (end < len && !isUrlTokenTerminator(text, end, singleQuoted)) {
                    end++;
                }
                // Trim unbalanced trailing ')' so prose like "(https://host/p?k=v)" preserves ')'.
                while (end > i + 1 && text.charAt(end - 1) == ')'
                        && !hasBalancedOpenParen(text, i, end - 1)) {
                    end--;
                }
                int prev = i - 1;
                boolean looksUrl = prev >= 0 && isUrlPrefixChar(text.charAt(prev));
                if (!looksUrl && (c == '?' || c == '#')) {
                    String candidate = text.substring(i + 1, end);
                    int eq = candidate.indexOf('=');
                    looksUrl = eq > 0 && isQueryParamName(candidate.substring(0, eq));
                }
                if (!looksUrl) {
                    out.append(c);
                    i++;
                    continue;
                }
                out.append(redactUrl(text.substring(i, end)));
                i = end;
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static boolean isTokenSingleQuoted(String s, int pos) {
        int start = pos;
        while (start > 0) {
            char ch = s.charAt(start - 1);
            if (Character.isWhitespace(ch) || ch == '"' || ch == '<' || ch == '>') break;
            if (ch == '\'') {
                // Only treat as an opening quote if at token boundary.
                if (start - 1 == 0) return true;
                char before = s.charAt(start - 2);
                if (Character.isWhitespace(before) || before == '=' || before == '(' || before == ':' || before == ',') {
                    return true;
                }
            }
            start--;
        }
        return false;
    }

    private static boolean hasBalancedOpenParen(String s, int from, int toExclusive) {
        int depth = 0;
        for (int k = from; k < toExclusive; k++) {
            char ch = s.charAt(k);
            if (ch == '(') depth++;
            else if (ch == ')') depth--;
        }
        return depth > 0;
    }

    private static boolean isUrlTokenTerminator(String s, int pos, boolean singleQuoted) {
        char c = s.charAt(pos);
        if (Character.isWhitespace(c) || c == '"' || c == '<' || c == '>') return true;
        if (c == '\'' && singleQuoted) {
            return pos + 1 >= s.length() || isQuoteClosingFollower(s.charAt(pos + 1));
        }
        return false;
    }

    private static boolean isQueryParamName(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_' || c == '-' || c == '.' || c == '[' || c == ']' || c == '$')) {
                return false;
            }
        }
        return true;
    }

    /** Mask every {@code KEY=VALUE} assignment line (for {@code .env} and config snippets). */
    public static String redactEnvLines(String text) {
        if (text == null || text.isEmpty()) return "";
        return ENV_LINE_PATTERN.matcher(text).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + "[REDACTED]"));
    }

    private static boolean isUrlPrefixChar(char c) {
        return Character.isLetterOrDigit(c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || c == ':'
                || c == ')' || c == ']';
    }

    private static String redactQueryPairs(String segment) {
        if (segment.isEmpty()) return "";
        String[] parts = segment.split("&", -1);
        StringBuilder sb = new StringBuilder(segment.length() + 16);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('&');
            String part = parts[i];
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            if (eq > 0) {
                String name = part.substring(0, eq);
                String val = part.substring(eq + 1);
                sb.append(name).append('=').append(val.isEmpty() ? "" : "[REDACTED]");
            } else {
                sb.append("[REDACTED]");
            }
        }
        return sb.toString();
    }

    private static String redactCookieLines(String text) {
        if (text.indexOf(':') < 0) return text;
        String lower = text.toLowerCase(java.util.Locale.ROOT);
        if (!lower.contains("cookie")) return text;
        String[] lines = text.split("\n", -1);
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) out.append('\n');
            String rawLine = lines[i];
            boolean hasCr = rawLine.endsWith("\r");
            String line = hasCr ? rawLine.substring(0, rawLine.length() - 1) : rawLine;
            int colon = line.indexOf(':');
            if (colon > 0) {
                String headerName = line.substring(0, colon).trim().toLowerCase(java.util.Locale.ROOT);
                if ("cookie".equals(headerName)) {
                    String prefix = line.substring(0, colon + 1);
                    String val = line.substring(colon + 1);
                    int lead = 0;
                    while (lead < val.length() && (val.charAt(lead) == ' ' || val.charAt(lead) == '\t')) lead++;
                    out.append(prefix).append(val, 0, lead);
                    String[] pairs = val.substring(lead).split(";", -1);
                    for (int p = 0; p < pairs.length; p++) {
                        if (p > 0) out.append(';');
                        String pair = pairs[p];
                        int eq = pair.indexOf('=');
                        if (eq > 0) {
                            String namePart = pair.substring(0, eq);
                            String vPart = pair.substring(eq + 1);
                            out.append(namePart).append('=').append(maskSecret(vPart));
                        } else {
                            out.append(pair);
                        }
                    }
                    if (hasCr) out.append('\r');
                    continue;
                } else if ("set-cookie".equals(headerName)) {
                    String prefix = line.substring(0, colon + 1);
                    String val = line.substring(colon + 1);
                    int lead = 0;
                    while (lead < val.length() && (val.charAt(lead) == ' ' || val.charAt(lead) == '\t')) lead++;
                    String body = val.substring(lead);
                    int semi = body.indexOf(';');
                    String firstPair = semi < 0 ? body : body.substring(0, semi);
                    String rest = semi < 0 ? "" : body.substring(semi);
                    int eq = firstPair.indexOf('=');
                    out.append(prefix).append(val, 0, lead);
                    if (eq > 0) {
                        out.append(firstPair, 0, eq + 1).append(maskSecret(firstPair.substring(eq + 1))).append(rest);
                    } else {
                        out.append(body);
                    }
                    if (hasCr) out.append('\r');
                    continue;
                }
            }
            out.append(rawLine);
        }
        return out.toString();
    }

    private static String maskSecret(String value) {
        if (value == null) return "";
        String trimmed = value.trim();
        if (trimmed.isEmpty()) return "";
        if ("[REDACTED]".equals(trimmed)
                || (trimmed.length() == 16
                    && trimmed.endsWith("...[REDACTED]")
                    && !Character.isWhitespace(trimmed.charAt(0))
                    && !Character.isWhitespace(trimmed.charAt(1))
                    && !Character.isWhitespace(trimmed.charAt(2)))) {
            return trimmed;
        }
        if (trimmed.length() <= 6) return "[REDACTED]";
        return trimmed.substring(0, 3) + "...[REDACTED]";
    }
}
