package opensuite.analysis.rules.recon;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.PassiveContext;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Shared bounded, linear-time, read-only helpers for core pentester recon analyzers.
 */
final class ReconSupport {

    static final int MAX_BODY_SCAN_BYTES = 256 * 1024;
    static final int MAX_JS_SCAN_BYTES = 2 * 1024 * 1024;
    static final int MAX_QUERY_PARAMS = 128;
    static final String REDACTED = "[REDACTED]";
    private static final int BINARY_PREFIX_CHECK_BYTES = 4096;

    private static final Set<String> STATIC_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".css", ".scss", ".less", ".map",
            ".js", ".mjs",
            ".mp3", ".mp4", ".webm", ".wav", ".pdf", ".zip"
    );

    private ReconSupport() {}

    record LineSpan(int startLine, int endLine) {}

    record HeaderMatch(int startOffset, int endOffset, int startLine, int endLine, String lineText) {}

    record NameValue(String name, String value) {}

    static String stripMediaTypeParams(String contentType) {
        if (contentType == null) return "";
        int semi = contentType.indexOf(';');
        return (semi < 0 ? contentType : contentType.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
    }

    static boolean isBinaryResponse(PassiveContext ctx, byte[] bodyBytes) {
        if (ctx == null || !ctx.hasResponse()) return true;
        String ct = ctx.responseHeader("Content-Type");
        if (ct != null && !ct.isBlank()) {
            String mime = stripMediaTypeParams(ct);
            if (mime.startsWith("image/")
                    || mime.startsWith("audio/")
                    || mime.startsWith("video/")
                    || mime.startsWith("font/")
                    || mime.equals("application/octet-stream")
                    || mime.equals("application/pdf")
                    || mime.equals("application/zip")
                    || mime.equals("application/gzip")
                    || mime.equals("application/x-gzip")
                    || mime.equals("application/wasm")
                    || mime.equals("application/protobuf")
                    || mime.equals("application/x-protobuf")) {
                return true;
            }
        }
        if (bodyBytes == null || bodyBytes.length == 0) return false;
        int limit = Math.min(bodyBytes.length, BINARY_PREFIX_CHECK_BYTES);
        int controlCount = 0;
        for (int i = 0; i < limit; i++) {
            int b = bodyBytes[i] & 0xFF;
            if (b == 0) return true;
            if ((b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f') || b == 0x7F) {
                controlCount++;
            }
        }
        return limit >= 16 && (controlCount * 10) > limit;
    }

    static boolean isJavaScriptResponse(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return false;
        String mime = stripMediaTypeParams(ctx.responseHeader("Content-Type"));
        if (mime.contains("javascript") || mime.contains("ecmascript")) return true;
        if (mime.contains("script") && !mime.contains("html")) return true;
        if (mime.isEmpty() || mime.equals("text/plain")) {
            String p = ctx.path().toLowerCase(Locale.ROOT);
            return p.endsWith(".js") || p.endsWith(".mjs");
        }
        return false;
    }

    static boolean isHtmlResponse(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return false;
        String mime = stripMediaTypeParams(ctx.responseHeader("Content-Type"));
        return mime.contains("html") || mime.contains("xhtml");
    }

    static boolean isReflectableBodyResponse(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return false;
        String mime = stripMediaTypeParams(ctx.responseHeader("Content-Type"));
        return mime.contains("html")
                || mime.contains("xhtml")
                || mime.equals("image/svg+xml")
                || mime.contains("xml")
                || mime.contains("javascript")
                || mime.contains("ecmascript");
    }

    static boolean isStaticAsset(PassiveContext ctx) {
        if (ctx == null) return false;
        String mime = stripMediaTypeParams(ctx.responseHeader("Content-Type"));
        if (mime.startsWith("image/")
                || mime.startsWith("font/")
                || mime.startsWith("audio/")
                || mime.startsWith("video/")
                || mime.equals("text/css")
                || mime.equals("application/javascript")
                || mime.equals("text/javascript")
                || mime.equals("application/wasm")) {
            return true;
        }
        String p = ctx.path().toLowerCase(Locale.ROOT);
        int dot = p.lastIndexOf('.');
        if (dot > p.lastIndexOf('/')) {
            return STATIC_EXTENSIONS.contains(p.substring(dot));
        }
        return false;
    }

    static String boundedBodyText(PassiveContext ctx, int maxBytes) {
        if (ctx == null || !ctx.hasResponse()) return "";
        return ctx.responseBodyTextBounded(maxBytes);
    }

    static LineSpan lineSpan(String text, int startOffset, int endOffset) {
        if (text == null || text.isEmpty() || startOffset < 0) return new LineSpan(1, 1);
        int s = Math.min(startOffset, text.length());
        int e = Math.min(Math.max(s, endOffset), text.length());
        int startLine = 1;
        for (int i = 0; i < s; i++) {
            if (text.charAt(i) == '\n') startLine++;
        }
        int endLine = startLine;
        for (int i = s; i < e; i++) {
            if (text.charAt(i) == '\n') endLine++;
        }
        return new LineSpan(startLine, endLine);
    }

    static EvidenceRef bodyEvidence(PassiveContext ctx, String body, int startOffset, int endOffset) {
        int s = Math.max(0, Math.min(startOffset, body.length()));
        int e = Math.max(s, Math.min(endOffset, body.length()));
        while (e > s && (body.charAt(e - 1) == '\n' || body.charAt(e - 1) == '\r')) e--;
        LineSpan span = lineSpan(body, s, e);
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_BODY,
                s,
                e,
                span.startLine(),
                span.endLine(),
                EvidenceRef.safeBodySnippet(body, s, e));
    }

    static EvidenceRef bodyEvidenceWithSnippet(
            PassiveContext ctx, String body, int startOffset, int endOffset, String preSanitizedSnippet) {
        int s = Math.max(0, Math.min(startOffset, body.length()));
        int e = Math.max(s, Math.min(endOffset, body.length()));
        while (e > s && (body.charAt(e - 1) == '\n' || body.charAt(e - 1) == '\r')) e--;
        LineSpan span = lineSpan(body, s, e);
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_BODY,
                s,
                e,
                span.startLine(),
                span.endLine(),
                EvidenceRef.redactSnippet(preSanitizedSnippet, EvidenceRef.MAX_SNIPPET_LENGTH));
    }

    static HeaderMatch findHeaderLine(String headerText, String headerName, String valueSubLower) {
        if (headerText == null || headerText.isEmpty() || headerName == null || headerName.isEmpty()) return null;
        String target = headerName.toLowerCase(Locale.ROOT);
        int len = headerText.length();
        int lineStart = 0;
        int lineNumber = 1;
        while (lineStart < len) {
            int nl = headerText.indexOf('\n', lineStart);
            int lineEndWithCr = nl < 0 ? len : nl;
            int lineEnd = (lineEndWithCr > lineStart && headerText.charAt(lineEndWithCr - 1) == '\r')
                    ? lineEndWithCr - 1 : lineEndWithCr;
            if (lineNumber > 1 && lineEnd > lineStart) {
                String line = headerText.substring(lineStart, lineEnd);
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                    if (name.equals(target)) {
                        String valLower = line.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
                        if (valueSubLower == null || valLower.contains(valueSubLower)) {
                            return new HeaderMatch(lineStart, lineEnd, lineNumber, lineNumber, line);
                        }
                    }
                }
            }
            if (nl < 0) break;
            lineStart = nl + 1;
            lineNumber++;
        }
        return null;
    }

    static EvidenceRef headerEvidence(
            PassiveContext ctx, EvidenceSection section, String headerText,
            String headerName, String valueSubLower, String fallbackSnippet) {
        HeaderMatch hm = findHeaderLine(headerText, headerName, valueSubLower);
        if (hm != null) {
            return EvidenceRef.of(
                    ctx.exchangeId(),
                    section,
                    hm.startOffset(),
                    hm.endOffset(),
                    hm.startLine(),
                    hm.endLine(),
                    EvidenceRef.redactSnippet(EvidenceRef.redactHeaderLine(hm.lineText()), EvidenceRef.MAX_SNIPPET_LENGTH));
        }
        return EvidenceRef.of(
                ctx.exchangeId(),
                section,
                0,
                0,
                1,
                1,
                EvidenceRef.redactSnippet(EvidenceRef.redactHeaderLine(fallbackSnippet), EvidenceRef.MAX_SNIPPET_LENGTH));
    }

    static List<NameValue> parseQueryParams(String query) {
        if (query == null || query.isEmpty()) return List.of();
        List<NameValue> out = new ArrayList<>();
        int pos = 0;
        int len = query.length();
        while (pos < len && out.size() < MAX_QUERY_PARAMS) {
            int amp = query.indexOf('&', pos);
            int end = amp < 0 ? len : amp;
            if (end > pos) {
                int eq = query.indexOf('=', pos, end);
                if (eq > pos) {
                    String name = urlDecodeSafe(query.substring(pos, eq)).trim();
                    String val = urlDecodeSafe(query.substring(eq + 1, end)).trim();
                    if (!name.isEmpty()) out.add(new NameValue(name, val));
                }
            }
            if (amp < 0) break;
            pos = amp + 1;
        }
        return out;
    }

    static String urlDecodeSafe(String raw) {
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

    static String base64UrlDecodeUtf8(String b64Url) {
        if (b64Url == null || b64Url.isEmpty()) return null;
        try {
            return new String(Base64.getUrlDecoder().decode(b64Url), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static String maskJwt(String headerB64) {
        if (headerB64 == null || headerB64.isEmpty()) {
            return REDACTED + "." + REDACTED + "." + REDACTED;
        }
        String safeHeader = headerB64.length() > 64 ? headerB64.substring(0, 64) + "..." : headerB64;
        return safeHeader + "." + REDACTED + "." + REDACTED;
    }
}
