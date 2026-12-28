package opensuite.analysis.rules.disclosure;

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
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code AX-PASSIVE-DISC-003}: Detects internal RFC1918 IPv4 address leakage
 * ({@code 10.0.0.0/8}, {@code 172.16.0.0/12}, {@code 192.168.0.0/16}) in response headers and
 * text response bodies while filtering version numbers, extra octets, decimals, and loopback IPs.
 */
public final class InternalIpDisclosureRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-DISC-003";
    private static final int MAX_FINDINGS_PER_EXCHANGE = 5;

    private static final Pattern IPV4_CANDIDATE = Pattern.compile(
            "((?:0|[1-9]\\d{0,2})\\.(?:0|[1-9]\\d{0,2})\\.(?:0|[1-9]\\d{0,2})\\.(?:0|[1-9]\\d{0,2}))");

    private static final Pattern VERSION_LOOKBEHIND = Pattern.compile(
            "(?i)(?:^|[^A-Za-z0-9])(?:version|ver|release|rev|build)\\s*[:=\\s\"']{0,6}$");

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Internal RFC1918 IPv4 Address Disclosure";
    }

    @Override
    public String category() {
        return "Information Disclosure";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.INFO;
    }

    @Override
    public String kind() {
        return "INVENTORY";
    }

    @Override
    public String testHint() {
        return "Check whether leaked internal IPs or cloud metadata endpoints (169.254.169.254) are reachable via SSRF "
                + "or reveal internal load-balancer/container topology.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        List<Finding> findings = new ArrayList<>();
        Set<String> seenIps = new LinkedHashSet<>();

        String headerText = ctx.responseHeaderText();
        if (!headerText.isEmpty()) {
            scanHeaders(ctx, headerText, seenIps, findings);
        }

        if (findings.size() < MAX_FINDINGS_PER_EXCHANGE) {
            byte[] bodyBytes = ctx.responseBody();
            if (bodyBytes.length > 0 && !DisclosureSupport.isBinaryResponse(ctx, bodyBytes)) {
                String bodyText = DisclosureSupport.boundedResponseBodyText(ctx);
                if (!bodyText.isEmpty()) {
                    scanBody(ctx, bodyText, seenIps, findings);
                }
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private void scanHeaders(
            PassiveContext ctx,
            String headerText,
            Set<String> seenIps,
            List<Finding> findings) {
        // Skip the HTTP response status line (line 1) to scan only response header lines.
        int firstNl = headerText.indexOf('\n');
        if (firstNl < 0 || firstNl + 1 >= headerText.length()) {
            return;
        }
        Matcher m = IPV4_CANDIDATE.matcher(headerText);
        m.region(firstNl + 1, headerText.length());
        while (m.find() && findings.size() < MAX_FINDINGS_PER_EXCHANGE) {
            int start = m.start(1);
            int end = m.end(1);
            String ip = m.group(1);
            if (!isInternalOrMetadataIpv4(ip) || isLikelyFalsePositive(headerText, start, end)) {
                continue;
            }
            if (!seenIps.add(ip)) {
                continue;
            }
            int lineStart = headerText.lastIndexOf('\n', start - 1);
            lineStart = lineStart < 0 ? 0 : lineStart + 1;
            int lineEnd = headerText.indexOf('\n', end);
            if (lineEnd < 0) {
                lineEnd = headerText.length();
            }
            if (lineEnd > lineStart && headerText.charAt(lineEnd - 1) == '\r') {
                lineEnd--;
            }
            DisclosureSupport.LineSpan span = DisclosureSupport.lineSpan(headerText, start, end);
            String lineSnippet = headerText.substring(lineStart, lineEnd);
            EvidenceRef evidence = EvidenceRef.of(
                    ctx.exchangeId(),
                    EvidenceSection.RESPONSE_HEADER,
                    start,
                    end,
                    span.startLine(),
                    span.endLine(),
                    EvidenceRef.redactSnippet(EvidenceRef.redactHeaderLine(lineSnippet), EvidenceRef.MAX_SNIPPET_LENGTH));
            findings.add(buildFinding(ctx, evidence, ip, "response header", true));
        }
    }

    private void scanBody(
            PassiveContext ctx,
            String bodyText,
            Set<String> seenIps,
            List<Finding> findings) {
        Matcher m = IPV4_CANDIDATE.matcher(bodyText);
        while (m.find() && findings.size() < MAX_FINDINGS_PER_EXCHANGE) {
            int start = m.start(1);
            int end = m.end(1);
            String ip = m.group(1);
            if (!isInternalOrMetadataIpv4(ip) || isLikelyFalsePositive(bodyText, start, end)) {
                continue;
            }
            if (!seenIps.add(ip)) {
                continue;
            }
            EvidenceRef evidence = DisclosureSupport.bodyEvidence(ctx, bodyText, start, end);
            findings.add(buildFinding(ctx, evidence, ip, "response body", false));
        }
    }

    private Finding buildFinding(PassiveContext ctx, EvidenceRef evidence, String ip, String location, boolean fromHeader) {
        boolean isMetadata = "169.254.169.254".equals(ip);
        // Header leaks repeat across every endpoint on the origin, so dedupe by origin; keep body leaks per path.
        String dedupePath = fromHeader ? "/" : ctx.path();
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID,
                ctx.host(),
                ctx.port(),
                ctx.secure(),
                dedupePath,
                ip);
        return Finding.builder(RULE_ID, ctx, evidence)
                .title(isMetadata ? "Cloud Metadata IP (169.254.169.254) Reference Disclosed" : name())
                .severity(defaultSeverity())
                .confidence(FindingConfidence.FIRM)
                .detail("The " + location + " discloses an internal "
                        + (isMetadata ? "cloud metadata IPv4 address" : "RFC1918 IPv4 address")
                        + " (" + ip + "), exposing private network topology or backend addressing.")
                .remediation("Strip internal IP headers at edge proxies and avoid embedding private IPv4 "
                        + "addresses in client-visible responses, redirects, or error payloads.")
                .dedupeKey(dedupeKey)
                .build();
    }

    static boolean isInternalOrMetadataIpv4(String candidate) {
        return "169.254.169.254".equals(candidate) || isRfc1918Ipv4(candidate);
    }

    static boolean isRfc1918Ipv4(String candidate) {
        String[] parts = candidate.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            try {
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) {
                    return false;
                }
                octets[i] = v;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (octets[0] == 10) {
            return true;
        }
        if (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) {
            return true;
        }
        return octets[0] == 192 && octets[1] == 168;
    }

    private static boolean isLikelyFalsePositive(String text, int start, int end) {
        if (start > 0) {
            char prev = text.charAt(start - 1);
            if (prev == '.' || Character.isDigit(prev) || Character.isLetter(prev) || prev == '_') {
                return true;
            }
            if (prev == '/') {
                // Allow URL authority forms like http://10.0.0.1 or //10.0.0.1, reject Product/10.0.0.1.
                boolean doubleSlash = start >= 2 && text.charAt(start - 2) == '/';
                if (!doubleSlash && start >= 2) {
                    char beforeSlash = text.charAt(start - 2);
                    if (Character.isLetterOrDigit(beforeSlash) || beforeSlash == '-' || beforeSlash == '_' || beforeSlash == '.') {
                        return true;
                    }
                }
            }
        }
        if (end < text.length()) {
            char next = text.charAt(end);
            if (next == '.' || Character.isDigit(next) || Character.isLetter(next) || next == '_') {
                return true;
            }
        }
        int lookbackStart = Math.max(0, start - 32);
        int lineStart = text.lastIndexOf('\n', start - 1);
        if (lineStart >= lookbackStart) {
            lookbackStart = lineStart + 1;
        }
        if (lookbackStart < start) {
            String prefix = text.substring(lookbackStart, start);
            if (VERSION_LOOKBEHIND.matcher(prefix).find()) {
                return true;
            }
        }
        return false;
    }
}
