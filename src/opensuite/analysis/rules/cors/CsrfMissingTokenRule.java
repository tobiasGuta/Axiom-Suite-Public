package opensuite.analysis.rules.cors;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.RequestContext;
import opensuite.analysis.api.PassiveRule;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Passive rule {@code AX-PASSIVE-CSRF-001}: flags authenticated/session-bearing HTML responses
 * containing a POST {@code <form>} without a hidden anti-CSRF token {@code <input>}.
 *
 * <p>Uses a strictly linear-time HTML tag scanner bounded to 256 KiB of body content.
 */
public final class CsrfMissingTokenRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-CSRF-001";
    public static final int MAX_HTML_SCAN_BYTES = 256 * 1024;

    private static final Set<String> EXACT_CSRF_NAMES = Set.of(
            "_token",
            "authenticity_token",
            "__requestverificationtoken",
            "_wpnonce",
            "form_key",
            "struts.token",
            "antiforgery"
    );

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "HTML POST Form Missing Anti-CSRF Token";
    }

    @Override
    public String category() {
        return "CSRF";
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
    public String testHint() {
        return "Check whether session cookies enforce SameSite=Lax/Strict or whether the form submits via JavaScript "
                + "with a custom header/Bearer token. Use Send to CSRF PoC to verify cross-origin exploitability.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        int status = ctx.statusCode();
        if (status < 200 || status >= 400) {
            return List.of();
        }
        if (!hasAuthOrSessionContext(ctx)) {
            return List.of();
        }
        if (!isHtmlCandidate(ctx)) {
            return List.of();
        }

        byte[] rawBody = ctx.responseBody();
        if (rawBody.length == 0) {
            return List.of();
        }
        int scanLen = Math.min(rawBody.length, MAX_HTML_SCAN_BYTES);
        String html = new String(rawBody, 0, scanLen, StandardCharsets.ISO_8859_1);
        if (ctx.responseHeaders("Content-Type").isEmpty() && !looksLikeHtml(html)) {
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();
        Set<String> seenActions = new LinkedHashSet<>();
        int len = html.length();
        int i = 0;

        while (i < len) {
            int lt = html.indexOf('<', i);
            if (lt < 0) break;

            if (startsWithAt(html, lt, "<!--")) {
                int commentEnd = html.indexOf("-->", lt + 4);
                i = commentEnd < 0 ? len : commentEnd + 3;
                continue;
            }
            if (isTagNamed(html, lt, "script")) {
                i = skipRawElement(html, lt, "</script>");
                continue;
            }
            if (isTagNamed(html, lt, "style")) {
                i = skipRawElement(html, lt, "</style>");
                continue;
            }

            if (isTagNamed(html, lt, "form")) {
                int tagEnd = findTagEnd(html, lt + 5);
                if (tagEnd < 0) break;
                Map<String, String> formAttrs = parseAttributes(html, lt + 5, tagEnd);
                String method = formAttrs.get("method");
                if (method != null && method.trim().equalsIgnoreCase("post")) {
                    ScanFormResult formResult = scanFormForCsrfToken(html, tagEnd + 1);
                    if (!formResult.hasCsrfToken) {
                        String rawAction = formAttrs.getOrDefault("action", "").trim();
                        String action = decodeHtmlEntities(rawAction).trim();
                        if (!isBenignNonCsrfFormAction(action)) {
                            String actionPath = stripQueryAndFragment(action);
                            String actionKey = actionPath.isEmpty() ? "<self>" : actionPath;
                            if (seenActions.add(actionKey)) {
                                findings.add(buildFinding(ctx, html, lt, tagEnd + 1, rawAction, action));
                            }
                        }
                    }
                    i = formResult.nextOffset;
                    continue;
                }
                i = tagEnd + 1;
                continue;
            }

            i = lt + 1;
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private static Finding buildFinding(
            PassiveContext ctx, String html, int startOffset, int endOffset, String rawAction, String decodedAction) {
        int startLine = CorsAndCsrfSupport.lineNumberAt(html, startOffset);
        int endLine = CorsAndCsrfSupport.lineNumberAt(html, Math.max(startOffset, endOffset - 1));
        String rawTag = html.substring(startOffset, Math.min(endOffset, html.length()));
        String safeAction;
        String actionPath;
        if (decodedAction.isEmpty()) {
            safeAction = "";
            actionPath = "";
        } else if (hasUnparsedHtmlEntity(decodedAction)) {
            // Fail closed when an unrecognized entity remains so hidden separators cannot leak tokens.
            safeAction = "[REDACTED]";
            actionPath = "";
        } else {
            safeAction = EvidenceRef.redactUrl(decodedAction);
            actionPath = stripQueryAndFragment(safeAction);
        }
        if (!rawAction.isEmpty()) {
            rawTag = rawTag.replace(rawAction, safeAction);
        }
        if (!decodedAction.isEmpty() && !decodedAction.equals(rawAction)) {
            rawTag = rawTag.replace(decodedAction, safeAction);
        }
        String snippet = EvidenceRef.redactSnippet(decodeHtmlUrlSeparators(rawTag), EvidenceRef.MAX_SNIPPET_LENGTH);
        EvidenceRef evidence = EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_BODY,
                startOffset,
                endOffset,
                startLine,
                endLine,
                snippet);
        String discriminator = actionPath.isEmpty() ? "post-form" : "post-form:" + actionPath;
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID, ctx.host(), ctx.port(), ctx.secure(), ctx.path(), discriminator);
        String detailAction = decodedAction.isEmpty() ? "(current URL)" : safeAction;
        return Finding.builder(RULE_ID, ctx, evidence)
                .title(nameStatic())
                .severity(FindingSeverity.LOW)
                .confidence(FindingConfidence.TENTATIVE)
                .detail("An HTML POST form targeting " + detailAction + " on a response with a possible session or credential "
                        + "indicator does not include a recognizable hidden anti-CSRF token input field. "
                        + "Verify whether SameSite cookies, custom headers, or origin checks protect this action.")
                .remediation("Include an unpredictable, per-session or per-request anti-CSRF token as a hidden "
                        + "input in every state-changing HTML form, validate it server-side, and enforce "
                        + "SameSite=Lax or SameSite=Strict on session cookies.")
                .dedupeKey(dedupeKey)
                .build();
    }

    private static String stripQueryAndFragment(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        int q = raw.indexOf('?');
        int h = raw.indexOf('#');
        int cut = q < 0 ? h : (h < 0 ? q : Math.min(q, h));
        return (cut < 0 ? raw : raw.substring(0, cut)).trim();
    }

    private static String decodeHtmlUrlSeparators(String s) {
        if (s == null || s.indexOf('&') < 0) return s == null ? "" : s;
        return decodeHtmlEntities(s);
    }

    private static final java.util.Map<String, Character> NAMED_URL_ENTITIES = java.util.Map.ofEntries(
            java.util.Map.entry("amp", '&'),
            java.util.Map.entry("lt", '<'),
            java.util.Map.entry("gt", '>'),
            java.util.Map.entry("quot", '"'),
            java.util.Map.entry("apos", '\''),
            java.util.Map.entry("quest", '?'),
            java.util.Map.entry("num", '#'),
            java.util.Map.entry("equals", '='),
            java.util.Map.entry("sol", '/'),
            java.util.Map.entry("bsol", '\\'),
            java.util.Map.entry("colon", ':'),
            java.util.Map.entry("semi", ';'),
            java.util.Map.entry("comma", ','),
            java.util.Map.entry("commat", '@'),
            java.util.Map.entry("lpar", '('),
            java.util.Map.entry("rpar", ')'),
            java.util.Map.entry("lsqb", '['),
            java.util.Map.entry("rsqb", ']'),
            java.util.Map.entry("percnt", '%'),
            java.util.Map.entry("plus", '+'),
            java.util.Map.entry("period", '.'),
            java.util.Map.entry("tilde", '~'),
            java.util.Map.entry("lowbar", '_'),
            java.util.Map.entry("hyphen", '-'),
            java.util.Map.entry("dash", '-'),
            java.util.Map.entry("tab", '\t'),
            java.util.Map.entry("newline", '\n'));

    private static final java.util.regex.Pattern UNPARSED_ENTITY =
            java.util.regex.Pattern.compile("&(?:[A-Za-z][A-Za-z0-9]{1,31}|#[0-9]+|#[xX][0-9A-Fa-f]+);");

    private static boolean hasUnparsedHtmlEntity(String s) {
        return s != null && s.indexOf('&') >= 0 && UNPARSED_ENTITY.matcher(s).find();
    }

    private static String decodeHtmlEntities(String raw) {
        if (raw == null || raw.indexOf('&') < 0) return raw == null ? "" : raw;
        StringBuilder out = new StringBuilder(raw.length());
        int len = raw.length();
        for (int i = 0; i < len; i++) {
            char c = raw.charAt(i);
            if (c == '&') {
                int semi = raw.indexOf(';', i + 1);
                if (semi > i + 1 && semi - i <= 32) {
                    String ent = raw.substring(i + 1, semi);
                    int codePoint = -1;
                    if (ent.startsWith("#x") || ent.startsWith("#X")) {
                        try { codePoint = Integer.parseInt(ent.substring(2), 16); } catch (NumberFormatException ignored) {}
                    } else if (ent.startsWith("#")) {
                        try { codePoint = Integer.parseInt(ent.substring(1), 10); } catch (NumberFormatException ignored) {}
                    } else {
                        Character mapped = NAMED_URL_ENTITIES.get(ent.toLowerCase(Locale.ROOT));
                        if (mapped != null) codePoint = mapped;
                    }
                    if ((codePoint >= 0x20 || codePoint == '\t' || codePoint == '\n') && codePoint <= 0xFFFF) {
                        out.append((char) codePoint);
                        i = semi;
                        continue;
                    }
                }
            }
            out.append(c);
        }
        return out.toString();
    }

    private static String nameStatic() {
        return "HTML POST Form Missing Anti-CSRF Token";
    }

    private record ScanFormResult(boolean hasCsrfToken, int nextOffset) {}

    private static ScanFormResult scanFormForCsrfToken(String html, int bodyStart) {
        int len = html.length();
        int i = bodyStart;
        boolean hasToken = false;

        while (i < len) {
            int lt = html.indexOf('<', i);
            if (lt < 0) {
                return new ScanFormResult(hasToken, len);
            }
            if (startsWithAt(html, lt, "<!--")) {
                int commentEnd = html.indexOf("-->", lt + 4);
                i = commentEnd < 0 ? len : commentEnd + 3;
                continue;
            }
            if (isTagNamed(html, lt, "script")) {
                i = skipRawElement(html, lt, "</script>");
                continue;
            }
            if (isTagNamed(html, lt, "style")) {
                i = skipRawElement(html, lt, "</style>");
                continue;
            }
            if (isTagNamed(html, lt, "/form")) {
                int closeEnd = findTagEnd(html, lt + 6);
                return new ScanFormResult(hasToken, closeEnd < 0 ? len : closeEnd + 1);
            }
            if (isTagNamed(html, lt, "form")) {
                // Nested/unclosed previous form: stop here so outer form ends cleanly and inner form is scanned next.
                return new ScanFormResult(hasToken, lt);
            }
            if (isTagNamed(html, lt, "input")) {
                int tagEnd = findTagEnd(html, lt + 6);
                if (tagEnd < 0) {
                    return new ScanFormResult(hasToken, len);
                }
                if (!hasToken) {
                    Map<String, String> attrs = parseAttributes(html, lt + 6, tagEnd);
                    String type = attrs.get("type");
                    String name = attrs.get("name");
                    if (type != null && type.trim().equalsIgnoreCase("hidden") && isAntiCsrfTokenName(name)) {
                        hasToken = true;
                    }
                }
                i = tagEnd + 1;
                continue;
            }
            i = lt + 1;
        }
        return new ScanFormResult(hasToken, len);
    }

    static boolean isAntiCsrfTokenName(String rawName) {
        if (rawName == null) return false;
        String lower = rawName.trim().toLowerCase(Locale.ROOT);
        if (lower.isEmpty()) return false;
        if (lower.contains("csrf") || lower.contains("xsrf")) {
            return true;
        }
        if (EXACT_CSRF_NAMES.contains(lower)) {
            return true;
        }
        if (lower.contains("antiforgery") || lower.contains("verificationtoken")) {
            return true;
        }
        return lower.endsWith("._token") || lower.endsWith("[_token]");
    }

    private static final Set<String> BENIGN_FORM_ACTIONS = Set.of(
            "/login", "/signin", "/sign-in", "/search", "/logout", "/signout", "/sign-out", "/register", "/signup"
    );

    private static boolean isBenignNonCsrfFormAction(String rawAction) {
        if (rawAction == null || rawAction.isBlank()) return false;
        String lower = rawAction.trim().toLowerCase(Locale.ROOT);
        int q = lower.indexOf('?');
        if (q >= 0) lower = lower.substring(0, q);
        for (String suffix : BENIGN_FORM_ACTIONS) {
            if (lower.equals(suffix) || lower.endsWith(suffix)) return true;
        }
        return false;
    }

    private static boolean hasAuthOrSessionContext(PassiveContext ctx) {
        return RequestContext.inspect(ctx).hasHint() || RequestContext.setsSessionCookie(ctx);
    }

    private static boolean isHtmlCandidate(PassiveContext ctx) {
        List<String> contentTypes = ctx.responseHeaders("Content-Type");
        if (contentTypes.isEmpty()) {
            return true;
        }
        for (String ct : contentTypes) {
            if (ct == null) continue;
            String mime = ct.trim().toLowerCase(Locale.ROOT);
            int semi = mime.indexOf(';');
            if (semi >= 0) {
                mime = mime.substring(0, semi).trim();
            }
            if ("text/html".equals(mime) || "application/xhtml+xml".equals(mime)) {
                return true;
            }
        }
        return false;
    }

    private static boolean looksLikeHtml(String text) {
        int limit = Math.min(text.length(), 4096);
        String prefix = text.substring(0, limit).toLowerCase(Locale.ROOT);
        return prefix.contains("<html") || prefix.contains("<!doctype html") || prefix.contains("<form");
    }

    private static boolean startsWithAt(String s, int offset, String prefix) {
        return offset + prefix.length() <= s.length()
                && s.regionMatches(true, offset, prefix, 0, prefix.length());
    }

    private static boolean isTagNamed(String s, int ltOffset, String name) {
        int nameStart = ltOffset + 1;
        int after = nameStart + name.length();
        if (after > s.length()) return false;
        if (!s.regionMatches(true, nameStart, name, 0, name.length())) return false;
        if (after == s.length()) return true;
        char next = s.charAt(after);
        return Character.isWhitespace(next) || next == '>' || next == '/';
    }

    private static int skipRawElement(String s, int ltOffset, String closeTag) {
        int tagEnd = findTagEnd(s, ltOffset + 1);
        if (tagEnd < 0) return s.length();
        int searchFrom = tagEnd + 1;
        int len = s.length();
        int closeLen = closeTag.length();
        for (int idx = searchFrom; idx + closeLen <= len; idx++) {
            if (s.charAt(idx) == '<' && s.regionMatches(true, idx, closeTag, 0, closeLen)) {
                int end = findTagEnd(s, idx + closeLen - 1);
                return end < 0 ? len : end + 1;
            }
        }
        return len;
    }

    private static int findTagEnd(String s, int start) {
        char quote = 0;
        int len = s.length();
        for (int i = start; i < len; i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '>') {
                return i;
            }
        }
        return -1;
    }

    private static Map<String, String> parseAttributes(String s, int start, int end) {
        Map<String, String> attrs = new LinkedHashMap<>();
        int i = start;
        while (i < end) {
            while (i < end && (Character.isWhitespace(s.charAt(i)) || s.charAt(i) == '/')) {
                i++;
            }
            if (i >= end) break;

            int nameStart = i;
            while (i < end) {
                char c = s.charAt(i);
                if (Character.isWhitespace(c) || c == '=' || c == '/') break;
                i++;
            }
            String attrName = s.substring(nameStart, i).toLowerCase(Locale.ROOT);
            while (i < end && Character.isWhitespace(s.charAt(i))) {
                i++;
            }

            String attrVal = "";
            if (i < end && s.charAt(i) == '=') {
                i++;
                while (i < end && Character.isWhitespace(s.charAt(i))) {
                    i++;
                }
                if (i < end) {
                    char q = s.charAt(i);
                    if (q == '"' || q == '\'') {
                        int valStart = i + 1;
                        int valEnd = s.indexOf(q, valStart);
                        if (valEnd < 0 || valEnd > end) {
                            valEnd = end;
                            i = end;
                        } else {
                            i = valEnd + 1;
                        }
                        attrVal = s.substring(valStart, valEnd);
                    } else {
                        int valStart = i;
                        while (i < end && !Character.isWhitespace(s.charAt(i))) {
                            i++;
                        }
                        attrVal = s.substring(valStart, i);
                    }
                }
            }
            if (!attrName.isEmpty()) {
                attrs.putIfAbsent(attrName, attrVal);
            }
        }
        return attrs;
    }
}
