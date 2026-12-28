package opensuite.analysis.rules.secrets;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Package-private redaction, bounded scanning, and line/offset helpers for the
 * Secrets &amp; Auth passive rule pack.
 */
final class SecretMasking {

    /** Maximum request/response body characters scanned per exchange (256 KiB). */
    static final int MAX_SCAN_BYTES = 256 * 1024;

    static final String REDACTED = "[REDACTED]";

    static final Pattern AWS_KEY_PATTERN = Pattern.compile("\\b(AKIA[0-9A-Z]{16})\\b");
    static final Pattern GITHUB_CLASSIC_PATTERN = Pattern.compile("\\b(ghp_[A-Za-z0-9]{20,})\\b");
    static final Pattern GITHUB_PAT_PATTERN = Pattern.compile("\\b(github_pat_[A-Za-z0-9_]{20,})\\b");
    static final Pattern STRIPE_LIVE_PATTERN = Pattern.compile("\\b(sk_live_[A-Za-z0-9]{16,})\\b");
    static final Pattern SLACK_TOKEN_PATTERN = Pattern.compile("\\b(xox[baprs]-[A-Za-z0-9-]+)\\b");
    static final Pattern PEM_PRIVATE_KEY_HEADER_PATTERN = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----");

    private static final Pattern PEM_BLOCK_PATTERN = Pattern.compile(
            "(-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----)[\\s\\S]*");

    private SecretMasking() {}

    /** Bound text scanning to {@link #MAX_SCAN_BYTES} without mutating input. */
    static String boundScanText(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        return text.length() <= MAX_SCAN_BYTES ? text : text.substring(0, MAX_SCAN_BYTES);
    }

    /** Compute 1-based line number for a 0-based character offset in {@code text}. */
    static int lineNumberAt(String text, int offset) {
        if (text == null || text.isEmpty() || offset <= 0) {
            return 1;
        }
        int end = Math.min(offset, text.length());
        int line = 1;
        for (int i = 0; i < end; i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    /** Extract a bounded context window around a match, avoiding huge single-line dumps. */
    static String extractWindow(String text, int matchStart, int matchEnd, int contextChars) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int start = Math.max(0, matchStart - contextChars);
        int end = Math.min(text.length(), matchEnd + contextChars);
        String prefix = start > 0 ? "..." : "";
        String suffix = end < text.length() ? "..." : "";
        return prefix + text.substring(start, end) + suffix;
    }

    /**
     * Mask a matched API/cloud token preserving only a non-sensitive type prefix
     * (never exposing secret characters or suffixes).
     */
    static String maskTypedSecret(String secret, String visiblePrefix) {
        if (secret == null || secret.isEmpty()) {
            return REDACTED;
        }
        if (visiblePrefix != null && !visiblePrefix.isEmpty() && secret.startsWith(visiblePrefix)) {
            return visiblePrefix + "..." + REDACTED;
        }
        return REDACTED;
    }

    /**
     * Scrub all known body secret patterns and any PEM private-key body material
     * from a snippet before constructing {@code EvidenceRef}.
     */
    static String redactBodySecrets(String snippet) {
        if (snippet == null || snippet.isEmpty()) {
            return "";
        }
        String out = PEM_BLOCK_PATTERN.matcher(snippet).replaceAll(mr ->
                Matcher.quoteReplacement(mr.group(1) + "\n[REDACTED PRIVATE KEY MATERIAL]"));
        out = replaceTokenMatches(out, AWS_KEY_PATTERN, "AKIA");
        out = replaceTokenMatches(out, GITHUB_CLASSIC_PATTERN, "ghp_");
        out = replaceTokenMatches(out, GITHUB_PAT_PATTERN, "github_pat_");
        out = replaceTokenMatches(out, STRIPE_LIVE_PATTERN, "sk_live_");
        out = replaceTokenMatches(out, SLACK_TOKEN_PATTERN, null);
        return out;
    }

    private static String replaceTokenMatches(String input, Pattern pattern, String fixedPrefix) {
        Matcher m = pattern.matcher(input);
        StringBuilder sb = null;
        while (m.find()) {
            if (sb == null) {
                sb = new StringBuilder(input.length());
            }
            String matched = m.group(1);
            String prefix = fixedPrefix;
            if (prefix == null && matched.length() >= 5 && matched.charAt(4) == '-') {
                prefix = matched.substring(0, 5);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(maskTypedSecret(matched, prefix)));
        }
        if (sb == null) {
            return input;
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Mask a JWT so only the header (or redacted prefix) remains and both payload
     * and signature are completely replaced with {@link #REDACTED}.
     */
    static String maskJwt(String headerPart) {
        if (headerPart == null || headerPart.isEmpty()) {
            return REDACTED + "." + REDACTED + "." + REDACTED;
        }
        String safeHeader = headerPart.length() > 64 ? headerPart.substring(0, 64) + "..." : headerPart;
        return safeHeader + "." + REDACTED + "." + REDACTED;
    }

    /**
     * Safe, non-throwing {@code application/x-www-form-urlencoded} decoder.
     * Malformed {@code %} escapes are preserved verbatim rather than throwing.
     */
    static String urlDecodeSafe(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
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

    /** Locate a header line (case-insensitive name) inside raw header text and return its 1-based line number. */
    static int findHeaderLine(String headerText, String headerNameLower) {
        if (headerText == null || headerText.isEmpty() || headerNameLower == null) {
            return 1;
        }
        int lineNum = 1;
        int start = 0;
        int len = headerText.length();
        while (start < len) {
            int nl = headerText.indexOf('\n', start);
            int end = nl < 0 ? len : nl;
            String line = headerText.substring(start, end);
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                if (name.equals(headerNameLower)) {
                    return lineNum;
                }
            }
            if (nl < 0) {
                break;
            }
            lineNum++;
            start = nl + 1;
        }
        return 1;
    }

    /** Locate the byte/char offset of a header line (case-insensitive name) in raw header text. */
    static int findHeaderOffset(String headerText, String headerNameLower) {
        if (headerText == null || headerText.isEmpty() || headerNameLower == null) {
            return 0;
        }
        int start = 0;
        int len = headerText.length();
        while (start < len) {
            int nl = headerText.indexOf('\n', start);
            int end = nl < 0 ? len : nl;
            String line = headerText.substring(start, end);
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                if (name.equals(headerNameLower)) {
                    return start;
                }
            }
            if (nl < 0) {
                break;
            }
            start = nl + 1;
        }
        return 0;
    }
}
