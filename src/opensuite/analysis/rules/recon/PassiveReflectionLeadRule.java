package opensuite.analysis.rules.recon;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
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
 * {@code AX-SIGNAL-REFL-001}: Detects non-trivial request parameter values reflected verbatim
 * into HTML/JS/SVG/XML response bodies or redirect/custom response headers (skipping JSON API echoes).
 */
public final class PassiveReflectionLeadRule implements PassiveRule {

    public static final String RULE_ID = "AX-SIGNAL-REFL-001";
    private static final int MAX_FINDINGS_PER_EXCHANGE = 5;
    private static final int MAX_CANDIDATE_CHECKS = 40;
    private static final int MIN_VAL_LEN = 5;
    private static final int MAX_VAL_LEN = 200;

    private static final Pattern DIGITS_ONLY = Pattern.compile("^\\d+$");
    private static final Pattern HEX_ONLY = Pattern.compile("^[0-9a-fA-F]{16,}$");
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern ISO_DATE = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}(?:[T ]\\d{2}:\\d{2}.*)?$");
    private static final Pattern JSON_STR_KV = Pattern.compile(
            "\"([A-Za-z0-9_.-]{1,64})\"\\s*:\\s*\"([^\"\\\\]{5,200})\"");

    private static final Set<String> TRIVIAL_VALUES = Set.of(
            "false", "null", "undefined", "english", "default", "search", "index",
            "login", "logout", "admin", "submit", "bearer", "application",
            "https", "localhost", "127.0.0.1", "utf-8", "en-us", "en_us");

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return "Reflected Input Parameter Lead"; }
    @Override public String category() { return "Injection & XSS"; }
    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
    @Override public String kind() { return "INVENTORY"; }
    @Override public DedupeScope dedupeScope() { return DedupeScope.PARAMETER; }

    @Override
    public String testHint() {
        return "Send to Repeater and test minimal context-breaking characters (<, >, \", ', {{7*7}}, CRLF) "
                + "to verify XSS, SSTI, or header injection.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return List.of();
        int status = ctx.statusCode();
        if (status < 200 || status >= 400 || status == 304) return List.of();

        if (ctx.responseLooksBinary()) return List.of();

        List<ReconSupport.NameValue> candidates = collectCandidates(ctx);
        if (candidates.isEmpty()) return List.of();

        boolean scanBody = ctx.responseBodyLength() > 0 && ReconSupport.isReflectableBodyResponse(ctx);
        String bodyText = scanBody ? ReconSupport.boundedBodyText(ctx, ReconSupport.MAX_BODY_SCAN_BYTES) : "";
        String respHead = ctx.responseHeaderText();
        List<HeaderPair> reflectableHeaders = collectReflectableHeaders(respHead);

        List<Finding> findings = new ArrayList<>();
        Set<String> emittedParams = new LinkedHashSet<>();
        int checked = 0;

        for (ReconSupport.NameValue nv : candidates) {
            if (findings.size() >= MAX_FINDINGS_PER_EXCHANGE || checked >= MAX_CANDIDATE_CHECKS) break;
            String paramKey = nv.name().toLowerCase(Locale.ROOT);
            if (emittedParams.contains(paramKey)) continue;
            if (!isInterestingValue(nv.value(), ctx)) continue;
            checked++;

            // Body reflection (HTML/JS/SVG/XML only)
            if (scanBody && !bodyText.isEmpty()) {
                int idx = bodyText.indexOf(nv.value());
                if (idx >= 0) {
                    emittedParams.add(paramKey);
                    int matchEnd = idx + nv.value().length();
                    ReconSupport.LineSpan span = ReconSupport.lineSpan(bodyText, idx, matchEnd);
                    String maskedSnippet = buildSafeReflectionSnippet(
                            bodyText, idx, matchEnd, nv.name(), nv.value(), candidates);
                    EvidenceRef ev = EvidenceRef.of(
                            ctx.exchangeId(), EvidenceSection.RESPONSE_BODY,
                            idx, matchEnd, span.startLine(), span.endLine(), maskedSnippet);
                    String dedupeKey = Finding.buildDedupeKey(
                            RULE_ID, ctx.host(), ctx.port(), ctx.secure(), ctx.path(), nv.name());
                    findings.add(Finding.builder(RULE_ID, ctx, ev)
                            .title("Request Parameter Value Present in Response Body")
                            .observation("The value of parameter '" + nv.name() + "' also appears verbatim in the "
                                    + ReconSupport.stripMediaTypeParams(ctx.responseHeader("Content-Type"))
                                    + " response body. Causality and output safety are unknown.")
                            .remediation("Apply context-appropriate output encoding or escaping for all untrusted input.")
                            .dedupeKey(dedupeKey)
                            .build());
                    continue;
                }
            }

            // Header reflection (Location or custom X-* headers)
            for (HeaderPair hp : reflectableHeaders) {
                if (hp.value.contains(nv.value())) {
                    emittedParams.add(paramKey);
                    // Redact the full structured header line BEFORE clipping so sensitive header
                    // names and URL query/fragment delimiters are never lost to truncation.
                    String sanitizedLine = EvidenceRef.redactHeaderLine(hp.fullLine);
                    String maskedHeader;
                    int hIdx = sanitizedLine.indexOf(nv.value());
                    if (hIdx >= 0) {
                        maskedHeader = buildSafeReflectionSnippet(
                                sanitizedLine, hIdx, hIdx + nv.value().length(),
                                nv.name(), nv.value(), candidates);
                    } else {
                        maskedHeader = EvidenceRef.redactSnippet(sanitizedLine, EvidenceRef.MAX_SNIPPET_LENGTH);
                    }
                    EvidenceRef ev = EvidenceRef.of(
                            ctx.exchangeId(), EvidenceSection.RESPONSE_HEADER,
                            hp.startOffset, hp.endOffset, hp.line, hp.line,
                            maskedHeader);
                    String dedupeKey = Finding.buildDedupeKey(
                            RULE_ID, ctx.host(), ctx.port(), ctx.secure(), ctx.path(), nv.name());
                    findings.add(Finding.builder(RULE_ID, ctx, ev)
                            .title("Request Parameter Value Present in Response Header")
                            .observation("The value of parameter '" + nv.name() + "' also appears verbatim in response header '"
                                    + hp.name + "'. Causality and header handling are unknown.")
                            .remediation("Validate user input against an allowlist and strip CR/LF before writing response headers.")
                            .dedupeKey(dedupeKey)
                            .build());
                    break;
                }
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private record HeaderPair(String name, String value, String fullLine, int startOffset, int endOffset, int line) {}

    private static List<ReconSupport.NameValue> collectCandidates(PassiveContext ctx) {
        List<ReconSupport.NameValue> out = new ArrayList<>();
        out.addAll(ReconSupport.parseQueryParams(ctx.query()));

        String bounded = ctx.requestBodyTextBounded(ReconSupport.MAX_BODY_SCAN_BYTES);
        if (!bounded.isEmpty()) {
            String ct = ReconSupport.stripMediaTypeParams(ctx.requestHeader("Content-Type"));
            if (ct.contains("x-www-form-urlencoded")) {
                out.addAll(ReconSupport.parseQueryParams(bounded));
            } else if (ct.contains("json")) {
                Matcher m = JSON_STR_KV.matcher(bounded);
                while (m.find() && out.size() < 64) {
                    out.add(new ReconSupport.NameValue(m.group(1), m.group(2)));
                }
            }
        }
        return out;
    }

    private static List<HeaderPair> collectReflectableHeaders(String headerText) {
        if (headerText == null || headerText.isEmpty()) return List.of();
        List<HeaderPair> out = new ArrayList<>();
        int len = headerText.length();
        int lineStart = 0;
        int lineNum = 1;
        while (lineStart < len) {
            int nl = headerText.indexOf('\n', lineStart);
            int rawEnd = nl < 0 ? len : nl;
            int lineEnd = (rawEnd > lineStart && headerText.charAt(rawEnd - 1) == '\r') ? rawEnd - 1 : rawEnd;
            if (lineNum > 1 && lineEnd > lineStart) {
                String line = headerText.substring(lineStart, lineEnd);
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String name = line.substring(0, colon).trim();
                    String nameLower = name.toLowerCase(Locale.ROOT);
                    if (nameLower.equals("location")
                            || (nameLower.startsWith("x-") && !nameLower.equals("x-request-id"))) {
                        String val = line.substring(colon + 1).trim();
                        if (!val.isEmpty()) {
                            out.add(new HeaderPair(name, val, line, lineStart, lineEnd, lineNum));
                        }
                    }
                }
            }
            if (nl < 0) break;
            lineStart = nl + 1;
            lineNum++;
        }
        return out;
    }

    private record SensitiveSpan(int start, int end, boolean pureTarget) {}

    /**
     * Collect and merge all candidate sensitive spans on the full text BEFORE clipping,
     * so clipped boundary tails and overlapping shared-prefix secrets cannot leak.
     */
    private static String buildSafeReflectionSnippet(
            String fullText, int targetStart, int targetEnd,
            String targetName, String targetVal,
            List<ReconSupport.NameValue> allCandidates) {
        if (fullText == null || fullText.isEmpty()) return "";
        int len = fullText.length();
        int tStart = Math.max(0, Math.min(targetStart, len));
        int tEnd = Math.max(tStart, Math.min(targetEnd, len));
        int clipStart = Math.max(0, tStart - 32);
        int clipEnd = Math.min(len, tEnd + 32);
        if (clipEnd - clipStart > EvidenceRef.MAX_SNIPPET_LENGTH) {
            clipEnd = clipStart + EvidenceRef.MAX_SNIPPET_LENGTH;
        }
        int scanStart = Math.max(0, clipStart - MAX_VAL_LEN);
        int scanEnd = Math.min(len, clipEnd + MAX_VAL_LEN);

        List<SensitiveSpan> spans = new ArrayList<>();
        spans.add(new SensitiveSpan(tStart, tEnd, true));
        Set<String> seenVals = new LinkedHashSet<>();
        for (ReconSupport.NameValue c : allCandidates) {
            String v = c.value();
            if (v == null || v.length() < 3 || !seenVals.add(v)) continue;
            int from = Math.max(0, scanStart - v.length() + 1);
            while (from < scanEnd) {
                int hit = fullText.indexOf(v, from);
                if (hit < 0 || hit >= scanEnd) break;
                int hitEnd = hit + v.length();
                if (hitEnd > scanStart) {
                    boolean pure = (hit == tStart && hitEnd == tEnd && v.equals(targetVal));
                    spans.add(new SensitiveSpan(hit, hitEnd, pure));
                }
                from = hit + 1;
            }
        }
        spans.sort((a, b) -> a.start != b.start ? Integer.compare(a.start, b.start) : Integer.compare(b.end, a.end));
        List<SensitiveSpan> merged = new ArrayList<>(spans.size());
        for (SensitiveSpan s : spans) {
            if (merged.isEmpty()) {
                merged.add(s);
                continue;
            }
            SensitiveSpan prev = merged.get(merged.size() - 1);
            if (s.start < prev.end) {
                boolean bothSameTarget = prev.pureTarget && s.pureTarget && prev.start == s.start && prev.end == s.end;
                merged.set(merged.size() - 1,
                        new SensitiveSpan(prev.start, Math.max(prev.end, s.end), bothSameTarget));
            } else {
                merged.add(s);
            }
        }

        StringBuilder out = new StringBuilder(clipEnd - clipStart + 48);
        int cursor = clipStart;
        for (SensitiveSpan s : merged) {
            if (s.end <= clipStart) continue;
            if (s.start >= clipEnd) break;
            if (s.start > cursor) {
                out.append(fullText, cursor, Math.min(s.start, clipEnd));
            }
            out.append(s.pureTarget ? ("[REFLECTED:" + targetName + "]") : "[REDACTED]");
            cursor = Math.max(cursor, Math.min(s.end, clipEnd));
        }
        if (cursor < clipEnd) {
            out.append(fullText, cursor, clipEnd);
        }
        String safe = EvidenceRef.redactEnvLines(out.toString().trim());
        return EvidenceRef.redactSnippet(safe, EvidenceRef.MAX_SNIPPET_LENGTH);
    }

    private static boolean isInterestingValue(String val, PassiveContext ctx) {
        if (val == null) return false;
        int len = val.length();
        if (len < MIN_VAL_LEN || len > MAX_VAL_LEN) return false;
        String lower = val.toLowerCase(Locale.ROOT);
        if (TRIVIAL_VALUES.contains(lower)) return false;
        if (DIGITS_ONLY.matcher(val).matches()) return false;
        if (HEX_ONLY.matcher(val).matches()) return false;
        if (UUID_PATTERN.matcher(val).matches()) return false;
        if (ISO_DATE.matcher(val).matches()) return false;
        if (val.equalsIgnoreCase(ctx.host()) || val.equalsIgnoreCase(ctx.path())) return false;
        return true;
    }
}
