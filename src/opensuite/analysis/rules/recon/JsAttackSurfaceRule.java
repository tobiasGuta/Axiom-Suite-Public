package opensuite.analysis.rules.recon;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code AX-SIGNAL-JS-001}: Scans JavaScript bundles and inline HTML {@code <script>} blocks
 * for client-side attack surface leads (source maps, unsafe {@code postMessage} listeners,
 * DOM XSS source-to-sink proximity, and cloud/internal endpoint references).
 */
public final class JsAttackSurfaceRule implements PassiveRule {

    public static final String RULE_ID = "AX-SIGNAL-JS-001";

    private static final Pattern SOURCE_MAP_PATTERN = Pattern.compile(
            "//[#@]\\s*sourceMappingURL=([^\\s\"<>]+)");
    private static final Pattern POST_MESSAGE_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_$.])(?:(?:window|self|globalThis)\\.)?addEventListener\\s*\\(\\s*['\"]message['\"]"
                    + "|(?<![A-Za-z0-9_$.])(?:window|self|globalThis)\\.onmessage\\s*=");
    private static final Pattern DOM_SOURCE_PATTERN = Pattern.compile(
            "\\b(?:location\\.hash|location\\.search|document\\.referrer|window\\.name)\\b");
    private static final Pattern DOM_SINK_PATTERN = Pattern.compile(
            "\\.(?:innerHTML|outerHTML)\\b|dangerouslySetInnerHTML|document\\.write\\s*\\(|\\beval\\s*\\(");
    private static final int MAX_SCRIPT_FINDINGS = 12;
    private static final Pattern CLOUD_OR_INTERNAL_URL = Pattern.compile(
            "https?://(?:[A-Za-z0-9-]+\\.)+(?:s3(?:[.-][a-z0-9-]+)?\\.amazonaws\\.com"
                    + "|blob\\.core\\.windows\\.net|firebaseio\\.com"
                    + "|internal|local|corp)(?::\\d{1,5})?(?:/[^\\s'\"<>)]{0,64})?"
                    + "|https?://storage\\.googleapis\\.com/[A-Za-z0-9._-]{3,64}");
    private static final Pattern SCRIPT_TYPE = Pattern.compile(
            "(?i)\\stype\\s*=\\s*[\"']?([^\\s\"'>;]+)");
    private static final Pattern SCRIPT_SRC = Pattern.compile("(?i)\\ssrc\\s*=");
    private static final Pattern INLINE_SCRIPT_OPEN = Pattern.compile("(?i)<script(?:\\s[^>]*)?>");
    private static final Pattern INLINE_SCRIPT_CLOSE = Pattern.compile("(?i)</script>");

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return "JavaScript Attack Surface Leads"; }
    @Override public String category() { return "Client-Side & JS"; }
    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
    @Override public String kind() { return "INVENTORY"; }
    @Override public String observationKey(Finding finding) {
        String prefix = Finding.buildDedupeKey(finding.ruleId(), finding.host(), finding.port(),
                finding.secure(), finding.path(), null) + "|";
        return finding.dedupeKey().startsWith(prefix) ? finding.dedupeKey().substring(prefix.length()) : "";
    }
    @Override public DedupeScope dedupeScope() { return DedupeScope.PATH; }

    @Override
    public String testHint() {
        return "Fetch exposed .map files to inspect original source; test postMessage handlers from a cross-origin "
                + "iframe; trace DOM sources into sinks with DevTools breakpoints.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return List.of();
        if (ctx.responseLooksBinary()) return List.of();

        List<Finding> findings = new ArrayList<>();
        Set<String> emittedTitles = new LinkedHashSet<>();

        // 1. SourceMap / X-SourceMap header on any response
        String respHead = ctx.responseHeaderText();
        String sourceMapHdr = ctx.responseHeader("SourceMap");
        if (sourceMapHdr == null || sourceMapHdr.isBlank()) {
            sourceMapHdr = ctx.responseHeader("X-SourceMap");
        }
        if (sourceMapHdr != null && !sourceMapHdr.isBlank()) {
            String title = "JavaScript Source Map Reference Exposed";
            if (emittedTitles.add(title)) {
                String hdrName = ctx.responseHeader("SourceMap") != null ? "SourceMap" : "X-SourceMap";
                EvidenceRef ev = ReconSupport.headerEvidence(ctx, EvidenceSection.RESPONSE_HEADER,
                        respHead, hdrName, null, hdrName + ": " + sourceMapHdr);
                findings.add(Finding.builder(RULE_ID, ctx, ev)
                        .title(title)
                        .severity(FindingSeverity.INFO)
                        .confidence(FindingConfidence.CERTAIN)
                        .detail("The response exposes a " + hdrName + " header referencing '" + EvidenceRef.redactUrl(sourceMapHdr)
                                + "', which may allow recovery of original unminified client source code.")
                        .remediation("Remove source maps from production web roots and omit SourceMap headers.")
                        .build());
            }
        }

        if (ctx.responseBodyLength() == 0) {
            return findings.isEmpty() ? List.of() : List.copyOf(findings);
        }

        if (ReconSupport.isJavaScriptResponse(ctx)) {
            String js = ReconSupport.boundedBodyText(ctx, ReconSupport.MAX_JS_SCAN_BYTES);
            boolean truncated = ctx.responseBodyLength() > js.length();
            scanScript(ctx, js, 0, js, truncated, emittedTitles, findings);
        } else if (ReconSupport.isHtmlResponse(ctx)) {
            String html = ReconSupport.boundedBodyText(ctx, ReconSupport.MAX_BODY_SCAN_BYTES);
            boolean truncated = ctx.responseBodyLength() > html.length();
            scanInlineScripts(ctx, html, truncated, emittedTitles, findings);
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private void scanInlineScripts(
            PassiveContext ctx, String html, boolean inputTruncated,
            Set<String> emittedTitles, List<Finding> findings) {
        Matcher open = INLINE_SCRIPT_OPEN.matcher(html);
        Matcher close = INLINE_SCRIPT_CLOSE.matcher(html);
        int pos = 0;
        while (open.find(pos)) {
            String openTag = open.group();
            Matcher type = SCRIPT_TYPE.matcher(openTag);
            if (SCRIPT_SRC.matcher(openTag).find() || (type.find()
                    && !type.group(1).matches("(?i)module|(?:text|application)/(?:java|ecma)script"))) {
                if (!close.find(open.end())) break;
                pos = close.end();
                continue;
            }
            int contentStart = open.end();
            if (!close.find(contentStart)) {
                if (inputTruncated && contentStart < html.length()) {
                    scanScript(ctx, html.substring(contentStart), contentStart, html,
                            true, emittedTitles, findings);
                }
                break;
            }
            int contentEnd = close.start();
            if (contentEnd > contentStart) {
                scanScript(ctx, html.substring(contentStart, contentEnd), contentStart, html,
                        false, emittedTitles, findings);
            }
            pos = close.end();
        }
    }

    private void scanScript(
            PassiveContext ctx, String script, int baseOffset, String fullBody,
            boolean inputTruncated, Set<String> emittedTitles, List<Finding> findings) {
        if (script.isEmpty() || findings.size() >= MAX_SCRIPT_FINDINGS) return;
        LexicalContext lexical = new LexicalContext(script);

        // 1. //# sourceMappingURL=...
        String mapTitle = "JavaScript Source Map Reference Exposed";
        if (!emittedTitles.contains(mapTitle)) {
            Matcher sm = SOURCE_MAP_PATTERN.matcher(script);
            if (sm.find() && lexical.lineStarts.get(sm.start())) {
                String target = sm.group(1);
                if (!target.toLowerCase(Locale.ROOT).startsWith("data:")) {
                    emittedTitles.add(mapTitle);
                    boolean truncatedRef = inputTruncated && (baseOffset + sm.end() >= fullBody.length());
                    String prefix = script.substring(sm.start(), sm.start(1));
                    String safeRef = truncatedRef ? null : EvidenceRef.redactUrl(target);
                    String safeSnippet = truncatedRef ? (prefix + "[REDACTED]") : (prefix + safeRef);
                    String detail = truncatedRef
                            ? "The JavaScript contains a sourceMappingURL reference that extends past the scan limit "
                                    + "(reference omitted), which may expose original application source code, routes, and comments."
                            : "The JavaScript references source map '" + safeRef
                                    + "', which may expose original application source code, routes, and comments.";
                    EvidenceRef ev = ReconSupport.bodyEvidenceWithSnippet(
                            ctx, fullBody, baseOffset + sm.start(), baseOffset + sm.end(), safeSnippet);
                    findings.add(Finding.builder(RULE_ID, ctx, ev)
                            .title(mapTitle)
                            .severity(FindingSeverity.INFO)
                            .confidence(FindingConfidence.CERTAIN)
                            .detail(detail)
                            .remediation("Strip sourceMappingURL comments and block public access to .map files in production.")
                            .build());
                }
            }
        }

        // 2. postMessage listener missing .origin check in next 600 chars
        String pmTitle = "JavaScript postMessage Listener With Unverified Origin Check";
        if (!emittedTitles.contains(pmTitle)) {
            Matcher pm = POST_MESSAGE_PATTERN.matcher(script);
            while (pm.find()) {
                if (lexical.nonCode.get(pm.start())) continue;
                int windowEnd = Math.min(script.length(), pm.end() + 600);
                String handlerWindow = script.substring(pm.end(), windowEnd).toLowerCase(Locale.ROOT);
                if (!handlerWindow.contains(".origin")
                        && !handlerWindow.matches("(?s)^\\s*,\\s*[a-z_$][a-z0-9_$]*\\s*[,)].*")) {
                    emittedTitles.add(pmTitle);
                    EvidenceRef ev = ReconSupport.bodyEvidenceWithSnippet(
                            ctx, fullBody, baseOffset + pm.start(), baseOffset + pm.end(), pm.group());
                    findings.add(Finding.builder(RULE_ID, ctx, ev)
                            .title(pmTitle)
                            .observation("A window message listener was detected without an obvious '.origin' validation "
                                    + "nearby. A local text window cannot establish how the handler validates senders.")
                            .remediation("Validate event.origin against an explicit allowlist of exact origins before processing message data.")
                            .build());
                    break;
                }
            }
        }

        // 3. DOM XSS source -> sink proximity (within 800 chars)
        String domTitle = "Nearby DOM Input and Output Operations in JavaScript";
        if (!emittedTitles.contains(domTitle)) {
            Matcher src = DOM_SOURCE_PATTERN.matcher(script);
            if (src.find() && !lexical.nonCode.get(src.start())) {
                Matcher sink = DOM_SINK_PATTERN.matcher(script);
                while (sink.find()) {
                    if (lexical.nonCode.get(sink.start()) || lexical.nonCode.get(src.start())) continue;
                    if (sink.group().endsWith("HTML") && sink.group().startsWith(".")
                            && !script.substring(sink.end(), Math.min(script.length(), sink.end()+40))
                                    .matches("(?s)^\\s*\\+?=(?!=).*")) continue;
                    int dist = Math.abs(sink.start() - src.start());
                    if (dist <= 800) {
                        emittedTitles.add(domTitle);
                        int evStart = Math.min(src.start(), sink.start());
                        int evEnd = Math.max(src.end(), sink.end());
                        EvidenceRef ev = ReconSupport.bodyEvidenceWithSnippet(
                                ctx, fullBody, baseOffset + evStart, baseOffset + evEnd, src.group() + " ... " + sink.group());
                        findings.add(Finding.builder(RULE_ID, ctx, ev)
                                .title(domTitle)
                                .observation("A DOM input source ('" + src.group() + "') appears near a dangerous sink ('"
                                        + sink.group() + "'). Proximity alone does not establish data flow.")
                                .remediation("Use safe sinks (textContent) and sanitize untrusted HTML with a strict library.")
                                .build());
                        break;
                    }
                    if (sink.start() > src.start() + 800) {
                        if (!src.find(sink.start() - 800)) break;
                    }
                }
            }
        }

        // 4. Cloud bucket or internal staging URL
        {
            Matcher cl = CLOUD_OR_INTERNAL_URL.matcher(script);
            while (cl.find()) {
                if (lexical.comments.get(cl.start())) continue;
                // Validate the entire authority, even if the candidate regex ended inside a label.
                int from = script.indexOf("://", cl.start()) + 3;
                int to = from;
                while (to < script.length() && to - from <= 260
                        && !Character.isWhitespace(script.charAt(to))
                        && "/?#'\"<>\u0060)".indexOf(script.charAt(to)) < 0) to++;
                if (to > cl.end() || to - from > 260 || (inputTruncated && to == script.length())) continue;
                String host;
                try {
                    java.net.URI url = java.net.URI.create(script.substring(cl.start(), to));
                    host = url.getHost();
                    if (host == null || url.getRawUserInfo() != null || url.getPort() > 65535) continue;
                } catch (IllegalArgumentException invalid) { continue; }
                boolean internal = host.endsWith(".internal") || host.endsWith(".local") || host.endsWith(".corp");
                String cloudTitle = internal ? "Internal-looking Hostname Reference in JavaScript"
                        : "Cloud Storage Reference in JavaScript";
                if (findings.size() >= MAX_SCRIPT_FINDINGS) break;
                if (!emittedTitles.add(cloudTitle + "|" + host.toLowerCase(Locale.ROOT))) continue;
                boolean truncatedCloud = inputTruncated && (baseOffset + cl.end() >= fullBody.length());
                String safeCloud = truncatedCloud ? "[REDACTED]" : EvidenceRef.redactUrl(cl.group());
                String cloudDetail = truncatedCloud
                        ? "The JavaScript references a cloud storage or internal endpoint extending past the scan limit "
                                + "(reference omitted). Access permissions and reachability are unknown."
                        : "The JavaScript references cloud storage or an internal endpoint ('" + safeCloud
                                + "'). Access permissions and reachability are unknown.";
                EvidenceRef ev = ReconSupport.bodyEvidenceWithSnippet(
                        ctx, fullBody, baseOffset + cl.start(), baseOffset + cl.end(), safeCloud);
                findings.add(Finding.builder(RULE_ID, ctx, ev)
                        .title(cloudTitle)
                        .dedupeKey(Finding.buildDedupeKey(RULE_ID, ctx.host(), ctx.port(), ctx.secure(),
                                EvidenceRef.redactUrl(ctx.path()), host.toLowerCase(Locale.ROOT)))
                        .severity(FindingSeverity.INFO)
                        .confidence(FindingConfidence.FIRM)
                        .detail(cloudDetail)
                        .remediation("Review whether this reference is intended for client-side use.")
                        .build());
            }
        }
    }

    /** Preserve offsets. Only exclude unambiguous comments and quoted text from code checks. */
    private static final class LexicalContext {
        final java.util.BitSet nonCode = new java.util.BitSet();
        final java.util.BitSet comments = new java.util.BitSet();
        final java.util.BitSet lineStarts = new java.util.BitSet();

        LexicalContext(String text) {
            int n = text.length();
            for (int i = 0; i < n;) {
                int start = i;
                char c = text.charAt(i++);
                if (c == '/' && i < n && (text.charAt(i) == '/' || text.charAt(i) == '*')) {
                    if (text.charAt(i++) == '/') {
                        lineStarts.set(start);
                        while (i < n && text.charAt(i) != '\n' && text.charAt(i) != '\r') i++;
                    } else {
                        int end = text.indexOf("*/", i);
                        i = end < 0 ? n : end + 2;
                    }
                    comments.set(start, i);
                } else if (c == '\'' || c == '"' || c == 96) {
                    while (i < n) {
                        char t = text.charAt(i++);
                        if (t == '\\' && i < n) i++;
                        else if (t == c || (c != 96 && (t == '\n' || t == '\r'))) break;
                    }
                } else continue;
                nonCode.set(start, i);
            }
        }
    }
}
