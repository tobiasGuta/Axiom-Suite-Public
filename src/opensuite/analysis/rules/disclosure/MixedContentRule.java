package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.List;
import java.util.Locale;

/**
 * {@code AX-PASSIVE-MIXED-001}: Detects active mixed content ({@code <script src="http://...">},
 * {@code <iframe src="http://...">}, and stylesheet/script {@code <link href="http://...">})
 * inside HTTPS HTML responses using a bounded, linear-time HTML tag scanner.
 */
public final class MixedContentRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-MIXED-001";
    private static final int MAX_TAG_LENGTH = 4096;

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Active Mixed Content on HTTPS Page";
    }

    @Override
    public String category() {
        return "Transport Security";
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
    public DedupeScope dedupeScope() {
        return DedupeScope.ORIGIN;
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.secure() || !ctx.hasResponse()) {
            return List.of();
        }
        byte[] bodyBytes = ctx.responseBody();
        if (bodyBytes.length == 0 || DisclosureSupport.isBinaryResponse(ctx, bodyBytes)) {
            return List.of();
        }
        String body = DisclosureSupport.boundedResponseBodyText(ctx);
        if (!isHtmlResponse(ctx, body)) {
            return List.of();
        }

        MixedHit hit = scanForMixedContent(body);
        if (hit == null) {
            return List.of();
        }

        EvidenceRef evidence = DisclosureSupport.bodyEvidence(ctx, body, hit.startOffset(), hit.endOffset());
        // Dedupe by origin + tag + target host so shared header templates emit once per site.
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID,
                ctx.host(),
                ctx.port(),
                ctx.secure(),
                "/",
                hit.tagName() + ":" + hit.targetHost());

        Finding finding = Finding.builder(RULE_ID, ctx, evidence)
                .title(name())
                .severity(defaultSeverity())
                .confidence(FindingConfidence.CERTAIN)
                .detail("The HTTPS HTML response loads active content via an insecure http:// URL in a <"
                        + hit.tagName() + "> element, exposing the page to active man-in-the-middle tampering.")
                .remediation("Load all scripts, iframes, and stylesheets over HTTPS (https://) or relative URLs, "
                        + "and enforce upgrade-insecure-requests / block-all-mixed-content via Content-Security-Policy.")
                .dedupeKey(dedupeKey)
                .build();
        return List.of(finding);
    }

    private static boolean isHtmlResponse(PassiveContext ctx, String body) {
        String ct = ctx.responseHeader("Content-Type");
        if (ct != null && !ct.isBlank()) {
            String mime = DisclosureSupport.stripMediaTypeParams(ct);
            return mime.equals("text/html") || mime.equals("application/xhtml+xml");
        }
        String trimmed = body.stripLeading();
        if (trimmed.isEmpty() || trimmed.charAt(0) != '<') {
            return false;
        }
        String headLower = trimmed.substring(0, Math.min(trimmed.length(), 512)).toLowerCase(Locale.ROOT);
        return headLower.startsWith("<!doctype html")
                || headLower.contains("<html")
                || headLower.contains("<head")
                || headLower.contains("<body")
                || headLower.contains("<script")
                || headLower.contains("<iframe")
                || headLower.contains("<link");
    }

    private record MixedHit(String tagName, String targetHost, int startOffset, int endOffset) {}

    private static MixedHit scanForMixedContent(String html) {
        int len = html.length();
        int i = 0;
        while (i < len) {
            int lt = html.indexOf('<', i);
            if (lt < 0) {
                break;
            }
            if (lt + 3 < len && html.regionMatches(lt, "<!--", 0, 4)) {
                int commentEnd = html.indexOf("-->", lt + 4);
                if (commentEnd < 0) {
                    break;
                }
                i = commentEnd + 3;
                continue;
            }
            int nameStart = lt + 1;
            if (nameStart >= len) {
                break;
            }
            int nameEnd = nameStart;
            while (nameEnd < len && isTagNameChar(html.charAt(nameEnd))) {
                nameEnd++;
            }
            if (nameEnd == nameStart) {
                i = lt + 1;
                continue;
            }
            String tag = html.substring(nameStart, nameEnd).toLowerCase(Locale.ROOT);
            if (tag.equals("template")) {
                int end = indexOfIgnoreCase(html, "</template", nameEnd);
                if (end < 0) break;
                i = end + "</template".length();
                continue;
            }
            if (!tag.equals("script") && !tag.equals("iframe") && !tag.equals("link")) {
                i = nameEnd;
                continue;
            }
            if (nameEnd < len && !Character.isWhitespace(html.charAt(nameEnd))
                    && html.charAt(nameEnd) != '/' && html.charAt(nameEnd) != '>') {
                i = nameEnd;
                continue;
            }

            int gt = findTagClose(html, nameEnd, Math.min(len, lt + MAX_TAG_LENGTH));
            if (gt < 0) {
                i = nameEnd;
                continue;
            }

            String attrRegion = html.substring(nameEnd, gt);
            String targetUrl = findActiveMixedUrl(tag, attrRegion);
            if (targetUrl != null) {
                return new MixedHit(tag, extractHostLower(targetUrl), lt, gt + 1);
            }

            if (tag.equals("script")) {
                int closeScript = indexOfIgnoreCase(html, "</script", gt + 1);
                if (closeScript >= 0) {
                    int closeGt = html.indexOf('>', closeScript + 8);
                    i = closeGt >= 0 ? closeGt + 1 : closeScript + 8;
                    continue;
                }
            }
            i = gt + 1;
        }
        return null;
    }

    private static int findTagClose(String s, int from, int limit) {
        char quote = 0;
        for (int i = from; i < limit; i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
            } else {
                if (c == '"' || c == '\'') {
                    quote = c;
                } else if (c == '>') {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String findActiveMixedUrl(String tag, String attrs) {
        String src = null;
        String href = null;
        String rel = null;
        String asAttr = null;

        int len = attrs.length();
        int i = 0;
        while (i < len) {
            while (i < len && (Character.isWhitespace(attrs.charAt(i)) || attrs.charAt(i) == '/')) {
                i++;
            }
            if (i >= len) {
                break;
            }
            int nameStart = i;
            while (i < len && !Character.isWhitespace(attrs.charAt(i))
                    && attrs.charAt(i) != '=' && attrs.charAt(i) != '/') {
                i++;
            }
            String attrName = attrs.substring(nameStart, i).toLowerCase(Locale.ROOT);
            while (i < len && Character.isWhitespace(attrs.charAt(i))) {
                i++;
            }
            String attrVal = "";
            if (i < len && attrs.charAt(i) == '=') {
                i++;
                while (i < len && Character.isWhitespace(attrs.charAt(i))) {
                    i++;
                }
                if (i < len) {
                    char q = attrs.charAt(i);
                    if (q == '"' || q == '\'') {
                        int vStart = i + 1;
                        int vEnd = attrs.indexOf(q, vStart);
                        if (vEnd < 0) {
                            attrVal = attrs.substring(vStart);
                            i = len;
                        } else {
                            attrVal = attrs.substring(vStart, vEnd);
                            i = vEnd + 1;
                        }
                    } else {
                        int vStart = i;
                        while (i < len && !Character.isWhitespace(attrs.charAt(i))) {
                            i++;
                        }
                        attrVal = attrs.substring(vStart, i);
                    }
                }
            }
            switch (attrName) {
                case "src" -> src = attrVal;
                case "href" -> href = attrVal;
                case "rel" -> rel = attrVal;
                case "as" -> asAttr = attrVal;
                default -> {}
            }
        }

        if (tag.equals("script") || tag.equals("iframe")) {
            return isInsecureHttpUrl(src) ? src.trim() : null;
        }
        if (tag.equals("link") && isInsecureHttpUrl(href) && isActiveLinkRel(rel, asAttr)) {
            return href.trim();
        }
        return null;
    }

    private static String extractHostLower(String url) {
        try {
            java.net.URI u = java.net.URI.create(url);
            if (u.getHost() != null) return u.getHost().toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ignored) {}
        return url.toLowerCase(Locale.ROOT);
    }

    private static boolean isActiveLinkRel(String rel, String asAttr) {
        if (rel == null || rel.isBlank()) {
            return false;
        }
        String[] tokens = rel.trim().toLowerCase(Locale.ROOT).split("\\s+");
        boolean isPreload = false;
        for (String t : tokens) {
            if (t.equals("stylesheet") || t.equals("modulepreload") || t.equals("import")) {
                return true;
            }
            if (t.equals("preload") || t.equals("prefetch")) {
                isPreload = true;
            }
        }
        if (isPreload && asAttr != null) {
            String asLower = asAttr.trim().toLowerCase(Locale.ROOT);
            return asLower.equals("script") || asLower.equals("style") || asLower.equals("worker");
        }
        return false;
    }

    private static boolean isInsecureHttpUrl(String value) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.length() <= 7) {
            return false;
        }
        return trimmed.regionMatches(true, 0, "http://", 0, 7)
                && !Character.isWhitespace(trimmed.charAt(7));
    }

    private static boolean isTagNameChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    private static int indexOfIgnoreCase(String haystack, String needleLower, int fromIndex) {
        int max = haystack.length() - needleLower.length();
        for (int i = Math.max(0, fromIndex); i <= max; i++) {
            if (haystack.regionMatches(true, i, needleLower, 0, needleLower.length())) {
                return i;
            }
        }
        return -1;
    }
}
