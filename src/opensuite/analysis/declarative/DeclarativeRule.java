package opensuite.analysis.declarative;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.core.DeadlineText;
import opensuite.core.Debug;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive rule driven entirely by a validated {@link DeclarativeRuleDefinition.RuleSpec}
 * loaded from bundled or user-editable JSON rule files.
 */
public final class DeclarativeRule implements PassiveRule {

    private static final int MAX_SCAN_BYTES = 256 * 1024;
    private static final int MAX_PARAM_MATCHES = 5;
    private static final long REGEX_TIMEOUT_MS = 50L;
    private static final long REGEX_MAX_READS = 2_000_000L;
    private static final String REDACTED = "[REDACTED]";

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".css", ".scss", ".less", ".mp3", ".mp4", ".webm", ".wav", ".pdf", ".zip"
    );

    private static final Pattern MULTIPART_NAME = Pattern.compile(
            "(?i)Content-Disposition\\s*:[^\\r\\n]*;\\s*name\\s*=\\s*(?:\"([^\"]{1,64})\"|'([^']{1,64})'|([^\\s;\\r\\n]{1,64}))");

    private final DeclarativeRuleDefinition.RuleSpec spec;
    private final Set<String> paramNameSet;
    private final long revision;

    @Override public String observationKey(Finding finding) {
        return revision > 0 ? "acheck-" + revision : "";
    }

    public DeclarativeRule(DeclarativeRuleDefinition.RuleSpec spec) {
        this(spec, 0);
    }

    public DeclarativeRule(DeclarativeRuleDefinition.RuleSpec spec, long revision) {
        this.revision = revision;
        this.spec = Objects.requireNonNull(spec, "spec");
        this.paramNameSet = spec.paramNames().isEmpty() ? Set.of() : Set.copyOf(spec.paramNames());
    }

    private String provenance(String detail) {
        return revision == 0 ? detail : detail + " ACheck revision " + revision + ".";
    }

    public DeclarativeRuleDefinition.RuleSpec spec() { return spec; }

    @Override public String id() { return spec.id(); }
    @Override public String name() { return spec.name(); }
    @Override public String category() { return spec.category(); }
    @Override public FindingSeverity defaultSeverity() {
        return "INVENTORY".equals(kind()) ? FindingSeverity.INFO : spec.severity();
    }
    @Override public String kind() { return spec.kind(); }
    @Override public DedupeScope dedupeScope() { return spec.dedupeScope(); }
    @Override public String ruleSource() { return spec.sourceLabel(); }
    @Override public String testHint() { return spec.testHint(); }

    @Override
    public boolean needsBody() {
        return DeclarativeRuleDefinition.MATCH_REGEX.equals(spec.matchType())
                && DeclarativeRuleDefinition.TARGET_RESPONSE_BODY.equals(spec.target());
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null) return List.of();
        if (!spec.statusCodes().isEmpty()) {
            if (!ctx.hasResponse() || !spec.statusCodes().contains(ctx.statusCode())) return List.of();
        }
        if (spec.skipStatic() && isStaticAsset(ctx)) return List.of();
        if (!spec.contentTypes().isEmpty() && !matchesContentType(ctx)) return List.of();

        if (DeclarativeRuleDefinition.MATCH_PARAM_NAME.equals(spec.matchType())) {
            return analyzeParams(ctx);
        }
        return analyzeRegex(ctx);
    }

    private List<Finding> analyzeRegex(PassiveContext ctx) {
        EvidenceSection section;
        String text;
        switch (spec.target()) {
            case DeclarativeRuleDefinition.TARGET_RESPONSE_HEADER -> {
                if (!ctx.hasResponse()) return List.of();
                section = EvidenceSection.RESPONSE_HEADER;
                text = ctx.responseHeaderText();
            }
            case DeclarativeRuleDefinition.TARGET_REQUEST_HEADER -> {
                section = EvidenceSection.REQUEST_HEADER;
                text = ctx.requestHeaderText();
            }
            case DeclarativeRuleDefinition.TARGET_REQUEST_PATH -> {
                section = EvidenceSection.REQUEST_HEADER;
                text = ctx.path();
            }
            case DeclarativeRuleDefinition.TARGET_REQUEST_URL -> {
                section = EvidenceSection.REQUEST_HEADER;
                text = ctx.url();
            }
            default -> {
                if (!ctx.hasResponse()) return List.of();
                if (ctx.responseBodyLength() == 0 || ctx.responseLooksBinary()) return List.of();
                section = EvidenceSection.RESPONSE_BODY;
                text = ctx.responseBodyTextBounded(MAX_SCAN_BYTES);
            }
        }
        if (text == null || text.isEmpty()) return List.of();
        if (spec.excludeRegex() != null) {
            try {
                if (timedMatcher(spec.excludeRegex(), text, ctx).find()) {
                    return List.of();
                }
            } catch (DeadlineText.TimeUp tu) {
                ctx.recordBudgetStop();
                Debug.log("declarative rule '" + spec.id() + "' excludeRegex timed out on exchange #" + ctx.exchangeId());
                return List.of();
            }
        }
        Matcher m = timedMatcher(spec.regex(), text, ctx);
        boolean found;
        try {
            found = m.find();
        } catch (DeadlineText.TimeUp tu) {
            ctx.recordBudgetStop();
            Debug.log("declarative rule '" + spec.id() + "' regex timed out on exchange #" + ctx.exchangeId());
            return List.of();
        }
        if (!found) return List.of();

        int start = m.start();
        int end = m.end();
        if (!validDocument(text, start, end)) return List.of();
        int startLine = lineNumberAt(text, start);
        int endLine = lineNumberAt(text, end);

        String snippet = revision > 0 ? REDACTED : buildSafeSnippet(text, start, end, ctx);

        if (spec.target().equals(DeclarativeRuleDefinition.TARGET_REQUEST_URL)
                || spec.target().equals(DeclarativeRuleDefinition.TARGET_REQUEST_PATH)) {
            String line = ctx.requestStartLine();
            int base = line.indexOf(' ') + 1;
            int stop = line.indexOf(' ', base);
            String target = line.substring(base, stop < 0 ? line.length() : stop);
            int delta = base;
            if (!target.startsWith(text)) {
                // Map only an exact path/query suffix, never a synthetic origin.
                String suffix = ctx.path() + (ctx.query().isEmpty() ? "" : "?" + ctx.query());
                int prefix = spec.target().equals(DeclarativeRuleDefinition.TARGET_REQUEST_URL)
                        ? text.length() - suffix.length() : 0;
                int scheme = target.indexOf("://");
                int path = target.startsWith("/") ? 0 : scheme > 0 ? target.indexOf('/', scheme + 3) : -1;
                if (path < 0 || prefix < 0 || start < prefix || !target.substring(path).equals(suffix)
                        || !target.regionMatches(path, text, prefix, text.length() - prefix)) base = -1;
                else delta += path - prefix;
            }
            if (base > 0 && end > start) {
                start += delta;
                end += delta;
            } else {
                start = end = startLine = endLine = -1;
            }
        }
        boolean located = start >= 0 && end > start;
        EvidenceRef ev = EvidenceRef.of(ctx.exchangeId(), section, start, end, startLine, endLine, snippet);
        String detail = spec.detail().isEmpty()
                ? "Matched declarative rule '" + spec.name() + "' on " + ctx.path() + "."
                : spec.detail();
        return List.of(Finding.builder(spec.id(), ctx, ev)
                .title(spec.name())
                .severity(located ? defaultSeverity() : FindingSeverity.INFO)
                .confidence(located ? spec.confidence() : opensuite.analysis.api.FindingConfidence.TENTATIVE)
                .detail(provenance(located ? detail : detail + " No exact byte range is available for this match."))
                .remediation(spec.remediation())
                .build());
    }

    /** A lexical match alone does not establish a document's type. */
    private boolean validDocument(String text, int start, int end) {
        String validator = spec.validator();
        if (validator.isEmpty()) return true;
        if (validator.equals("gitHead")) return text.strip().equals(text.substring(start, end).strip());
        if (validator.equals("assignment")) {
            String match = text.substring(start, end);
            String value = match.substring(match.indexOf('=') + 1).strip();
            return !value.isBlank() && !value.matches(
                    "(?i)[\"']?(?:\\$\\{[^}]*\\}|\\$\\w+|\\[?redacted\\]?|changeme|placeholder|null|\\*+)[\"']?");
        }
        if (validator.equals("directory")) {
            String lower = text.toLowerCase(Locale.ROOT);
            return lower.contains("<a ") && lower.contains("href=")
                    && (lower.contains("<pre") || lower.contains("<table") || lower.contains("<ul"));
        }
        if (validator.equals("specification") && !text.stripLeading().startsWith("{")) {
            return text.startsWith("openapi:") || text.startsWith("swagger:")
                    ? Pattern.compile("(?m)^info\\s*:").matcher(text).find() : false;
        }
        try {
            var root = SimpleJson.parseObject(text);
            return switch (validator) {
                case "schema" -> root.get("data") instanceof java.util.Map<?, ?> data
                        && data.get("__schema") instanceof java.util.Map<?, ?> schema
                        && schema.get("queryType") instanceof java.util.Map<?, ?> query
                        && query.get("name") instanceof String;
                case "specification" -> root.get("info") instanceof java.util.Map
                        && (root.get("openapi") instanceof String || root.get("swagger") instanceof String);
                case "links" -> root.get("_links") instanceof java.util.Map<?, ?> links
                        && links.entrySet().stream().anyMatch(e -> e.getValue() instanceof java.util.Map<?, ?> link
                            && link.get("href") instanceof String href && !href.isBlank()
                            && e.getKey().toString().matches("health|env|beans|mappings|heapdump|threaddump|metrics|loggers|conditions"));
                default -> false;
            };
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }

    private String buildSafeSnippet(String text, int start, int end, PassiveContext ctx) {
        String replacement = spec.fixedPrefix() != null
                ? spec.fixedPrefix() + "..." + REDACTED
                : REDACTED;
        String target = spec.target();
        if (DeclarativeRuleDefinition.TARGET_REQUEST_URL.equals(target)
                || DeclarativeRuleDefinition.TARGET_REQUEST_PATH.equals(target)) {
            if (!spec.redact()) {
                return EvidenceRef.redactSnippet(EvidenceRef.redactUrl(text), EvidenceRef.MAX_SNIPPET_LENGTH);
            }
            String rawMatch = text.substring(start, end);
            if (containsAny(rawMatch, "?#@:")) {
                return replacement;
            }
            String directRedacted = text.substring(0, start) + replacement + text.substring(end);
            String masked = redactMatches(spec.regex(), EvidenceRef.redactUrl(directRedacted), replacement, ctx);
            return EvidenceRef.redactSnippet(EvidenceRef.redactUrl(masked), EvidenceRef.MAX_SNIPPET_LENGTH);
        }
        if (DeclarativeRuleDefinition.TARGET_REQUEST_HEADER.equals(target)
                || DeclarativeRuleDefinition.TARGET_RESPONSE_HEADER.equals(target)) {
            int lineStart = text.lastIndexOf('\n', Math.max(0, start - 1));
            lineStart = lineStart < 0 ? 0 : lineStart + 1;
            int lineEnd = text.indexOf('\n', end);
            if (lineEnd < 0) lineEnd = text.length();
            String matchedBlock = text.substring(lineStart, lineEnd);
            if (!spec.redact()) {
                return EvidenceRef.redactSnippet(EvidenceRef.redactHeaderBlock(matchedBlock), EvidenceRef.MAX_SNIPPET_LENGTH);
            }
            if (matchedBlock.indexOf('\n') >= 0 || matchedBlock.length() > EvidenceRef.MAX_SNIPPET_LENGTH) {
                return replacement;
            }
            String line = matchedBlock.endsWith("\r")
                    ? matchedBlock.substring(0, matchedBlock.length() - 1)
                    : matchedBlock;
            int relStart = Math.min(start - lineStart, line.length());
            int relEnd = Math.min(end - lineStart, line.length());
            if (EvidenceRef.isSensitiveHeaderLine(line)) {
                int colon = line.indexOf(':');
                return relStart <= colon ? replacement : line.substring(0, colon + 1) + " " + replacement;
            }
            String rawMatch = line.substring(relStart, relEnd);
            if (containsAny(rawMatch, ":@?# ")) {
                if (EvidenceRef.isUrlHeaderLine(line)) {
                    int colon = line.indexOf(':');
                    return relStart <= colon ? replacement : line.substring(0, colon + 1) + " " + replacement;
                }
                return replacement;
            }
            String directRedacted = line.substring(0, relStart) + replacement + line.substring(relEnd);
            String redactedLine = EvidenceRef.redactHeaderLine(directRedacted);
            redactedLine = redactMatches(spec.regex(), redactedLine, replacement, ctx);
            redactedLine = EvidenceRef.redactHeaderLine(redactedLine);
            return EvidenceRef.redactSnippet(redactedLine, EvidenceRef.MAX_SNIPPET_LENGTH);
        }
        // RESPONSE_BODY
        if (!spec.evidenceLabel().isEmpty()) {
            return EvidenceRef.redactSnippet(spec.evidenceLabel(), EvidenceRef.MAX_SNIPPET_LENGTH);
        }
        if (!spec.redact()) {
            return EvidenceRef.safeBodySnippet(text, start, end);
        }
        // Multiline redacted match fails closed immediately (e.g., leading \s* across a blank line).
        int nlInMatch = text.indexOf('\n', start);
        if (nlInMatch >= 0 && nlInMatch < end) {
            return replacement;
        }
        int matchLineStart = text.lastIndexOf('\n', Math.max(0, start - 1));
        int boundedLineStart = matchLineStart < 0 ? 0 : matchLineStart + 1;
        int matchLineEnd = text.indexOf('\n', end);
        int boundedLineEnd = matchLineEnd < 0 ? text.length() : matchLineEnd;
        if (boundedLineStart <= start && end <= boundedLineEnd
                && boundedLineEnd - boundedLineStart <= EvidenceRef.MAX_SNIPPET_LENGTH) {
            String rawWindow = text.substring(boundedLineStart, boundedLineEnd);
            String window = rawWindow.endsWith("\r") ? rawWindow.substring(0, rawWindow.length() - 1) : rawWindow;
            int relStart = Math.min(start - boundedLineStart, window.length());
            if (EvidenceRef.isEnvAssignmentLine(window)) {
                int eq = window.indexOf('=');
                return relStart <= eq ? replacement : window.substring(0, eq + 1) + replacement;
            }
        }
        // Minimize evidence for all other redacted body matches: emit only the replacement token
        // (or fixedPrefix...[REDACTED]) while preserving original byte/line coordinates.
        return replacement;
    }

    private static boolean containsAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) {
            if (chars.indexOf(s.charAt(i)) >= 0) return true;
        }
        return false;
    }

    private List<Finding> analyzeParams(PassiveContext ctx) {
        List<NameValue> params = collectParams(ctx);
        if (params.isEmpty()) return List.of();

        List<Finding> findings = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (NameValue nv : params) {
            if (findings.size() >= MAX_PARAM_MATCHES || ctx.isDeadlineExceeded()) break;
            String lowerName = nv.name.toLowerCase(Locale.ROOT);
            if (seen.contains(lowerName)) continue;

            boolean nameHit = paramNameSet.contains(lowerName);
            boolean valHit = false;
            String mode = spec.parameterMode();
            if (!mode.equals("NAME") && (!nameHit || !mode.equals("EITHER"))
                    && spec.paramValueRegex() != null && !nv.value.isEmpty()) {
                try {
                    valHit = timedMatcher(spec.paramValueRegex(), nv.value, ctx).find();
                } catch (DeadlineText.TimeUp tu) {
                    ctx.recordBudgetStop();
                    Debug.log("declarative rule '" + spec.id() + "' paramValueRegex timed out on exchange #" + ctx.exchangeId());
                    continue;
                }
            }
            boolean accept = switch (mode) {
                case "BOTH" -> nameHit && valHit;
                case "NAME" -> nameHit;
                case "VALUE" -> valHit;
                default -> nameHit || valHit;
            };
            if (!accept) continue;
            seen.add(lowerName);

            // Never embed raw parameter values in snippets, and highlight just the original name.
            String snippet = nv.value.isEmpty() ? nv.name : (nv.name + "=" + REDACTED);
            EvidenceRef ev = EvidenceRef.of(ctx.exchangeId(), nv.section, nv.start, nv.end, -1, -1, snippet);

            String detail = spec.detail().isEmpty()
                    ? "Parameter '" + nv.name + "' matched '" + spec.name() + "' on " + ctx.path() + "."
                    : spec.detail() + " (matched parameter: " + nv.name + ")";
            String dedupeKey = Finding.buildDedupeKey(
                    spec.id(), ctx.host(), ctx.port(), ctx.secure(), ctx.path(), nv.name);
            detail = provenance(detail);
            if (valHit) detail += mode.equals("BOTH")
                    ? " Field name and value matched. The highlight marks the name."
                    : " The value matched. The highlight marks the field name to keep the value private.";
            Finding.Builder builder = Finding.builder(spec.id(), ctx, ev)
                    .title(spec.name())
                    .severity(defaultSeverity())
                    .confidence(spec.confidence())
                    .remediation(spec.remediation())
                    .dedupeKey(dedupeKey);
            if (("LEAD".equals(kind()) || "INVENTORY".equals(kind())) && !valHit) {
                builder.observation(detail + " Only the field name matched. Server-side use is unknown.");
            } else {
                builder.detail(detail);
            }
            findings.add(builder.build());
        }
        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private record NameValue(String name, String value, EvidenceSection section, int start, int end) {}

    private List<NameValue> collectParams(PassiveContext ctx) {
        List<NameValue> out = new ArrayList<>();
        parseUrlEncoded(ctx.query(), EvidenceSection.REQUEST_HEADER, ctx.requestStartLine().indexOf('?') + 1, out);

        String bounded = ctx.requestBodyTextBounded(MAX_SCAN_BYTES);
        if (!bounded.isEmpty()) {
            String ct = ctx.requestHeader("Content-Type");
            String ctLower = ct == null ? "" : ct.toLowerCase(Locale.ROOT);
            if (ctLower.contains("x-www-form-urlencoded")) {
                parseUrlEncoded(bounded, EvidenceSection.REQUEST_BODY, 0, out);
            } else if (ctLower.contains("json")) {
                for (var field : ctx.requestJsonFields()) {
                    if (out.size() >= 64) break;
                    if (spec.skipRepeatedContext() && field.repeatedContext() && spec.paramValueRegex() == null) continue;
                    out.add(new NameValue(field.key(), field.value(), EvidenceSection.REQUEST_BODY,
                            field.start(), field.end()));
                }
            } else if (ctLower.contains("multipart/form-data")) {
                try {
                    Matcher m = timedMatcher(MULTIPART_NAME, bounded, ctx);
                    while (m.find() && out.size() < 64) {
                        String name = m.group(1) != null ? m.group(1) : (m.group(2) != null ? m.group(2) : m.group(3));
                        if (name != null && !name.isBlank()) {
                            int group = m.group(1) != null ? 1 : m.group(2) != null ? 2 : 3;
                            out.add(new NameValue(name.trim(), "", EvidenceSection.REQUEST_BODY, m.start(group), m.end(group)));
                        }
                    }
                } catch (DeadlineText.TimeUp ignored) { ctx.recordBudgetStop(); }
            }
        }
        return out;
    }

    private static Matcher timedMatcher(Pattern p, CharSequence text, PassiveContext ctx) {
        return p.matcher(DeadlineText.withinUntil(text, ctx.effectiveDeadlineNanos(REGEX_TIMEOUT_MS), REGEX_MAX_READS));
    }

    private static String redactMatches(Pattern p, String window, String replacement, PassiveContext ctx) {
        try {
            Matcher m = timedMatcher(p, window, ctx);
            StringBuilder sb = null;
            String rep = Matcher.quoteReplacement(replacement);
            while (m.find()) {
                if (sb == null) sb = new StringBuilder(window.length());
                m.appendReplacement(sb, rep);
            }
            if (sb != null) {
                m.appendTail(sb);
                return sb.toString();
            }
            return window;
        } catch (DeadlineText.TimeUp tu) {
            ctx.recordBudgetStop();
            return replacement;
        }
    }

    private static void parseUrlEncoded(String raw, EvidenceSection section, int base, List<NameValue> out) {
        if (raw == null || raw.isEmpty()) return;
        int pos = 0;
        int len = raw.length();
        while (pos < len && out.size() < 64) {
            int amp = raw.indexOf('&', pos);
            int end = amp < 0 ? len : amp;
            if (end > pos) {
                int eq = raw.indexOf('=', pos, end);
                if (eq > pos) {
                    String name = urlDecodeSafe(raw.substring(pos, eq)).trim();
                    String val = urlDecodeSafe(raw.substring(eq + 1, end)).trim();
                    if (!name.isEmpty()) out.add(new NameValue(name, val, section, base + pos, base + eq));
                }
            }
            if (amp < 0) break;
            pos = amp + 1;
        }
    }

    private boolean matchesContentType(PassiveContext ctx) {
        if (!ctx.hasResponse()) return false;
        String ct = ctx.responseHeader("Content-Type");
        if (ct == null || ct.isBlank()) return false;
        String lower = ct.toLowerCase(Locale.ROOT);
        for (String want : spec.contentTypes()) {
            if (lower.contains(want)) return true;
        }
        return false;
    }

    private static boolean isStaticAsset(PassiveContext ctx) {
        String p = ctx.path().toLowerCase(Locale.ROOT);
        int dot = p.lastIndexOf('.');
        if (dot > p.lastIndexOf('/')) {
            return STATIC_EXTENSIONS.contains(p.substring(dot));
        }
        return false;
    }

    private static boolean isBinaryResponse(PassiveContext ctx, byte[] bodyBytes) {
        String ct = ctx.responseHeader("Content-Type");
        if (ct != null && !ct.isBlank()) {
            int semi = ct.indexOf(';');
            String mime = (semi < 0 ? ct : ct.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
            if (mime.startsWith("image/") || mime.startsWith("audio/") || mime.startsWith("video/")
                    || mime.startsWith("font/") || mime.equals("application/octet-stream")
                    || mime.equals("application/pdf") || mime.equals("application/zip")
                    || mime.equals("application/gzip") || mime.equals("application/wasm")) {
                return true;
            }
        }
        int limit = Math.min(bodyBytes.length, 4096);
        int control = 0;
        for (int i = 0; i < limit; i++) {
            int b = bodyBytes[i] & 0xFF;
            if (b == 0) return true;
            if ((b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f') || b == 0x7F) control++;
        }
        return limit >= 16 && (control * 10) > limit;
    }

    private static int lineNumberAt(String text, int offset) {
        int line = 1;
        int end = Math.min(Math.max(0, offset), text.length());
        for (int i = 0; i < end; i++) {
            if (text.charAt(i) == '\n') line++;
        }
        return line;
    }

    private static String urlDecodeSafe(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '+') {
                bytes.write(' ');
            } else if (c == '%' && i + 2 < raw.length()) {
                int hi = Character.digit(raw.charAt(i + 1), 16);
                int lo = Character.digit(raw.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes.write((hi << 4) | lo);
                    i += 2;
                } else {
                    bytes.write('%');
                }
            } else if (c < 0x80) {
                bytes.write(c);
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                bytes.write(utf8, 0, utf8.length);
            }
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }
}
