package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.PassiveContext;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Shared bounded, read-only parsing and evidence helpers for the Disclosure, Cache &amp;
 * Mixed-Content passive rule pack.
 */
final class DisclosureSupport {

    /** Maximum response body bytes scanned by any rule in this pack (256 KiB). */
    static final int MAX_BODY_SCAN_BYTES = 256 * 1024;
    private static final int BINARY_PREFIX_CHECK_BYTES = 4096;

    private DisclosureSupport() {}

    record LineSpan(int startLine, int endLine) {}

    record HeaderMatch(int startOffset, int endOffset, int startLine, int endLine, String lineText) {}

    /**
     * Return true when the response carries at least one body byte without mutating context state.
     */
    static boolean hasNonEmptyResponseBody(PassiveContext ctx) {
        return ctx != null && ctx.hasResponse() && ctx.responseBodyLength() > 0;
    }

    /**
     * Extract at most {@link #MAX_BODY_SCAN_BYTES} bytes of the response body as ISO-8859-1 text,
     * preserving 1:1 byte-to-char offsets for {@link EvidenceRef} without cloning the body array.
     */
    static String boundedResponseBodyText(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return "";
        }
        return ctx.responseBodyTextBounded(MAX_BODY_SCAN_BYTES);
    }

    /** Zero-copy binary response check backed by {@link PassiveContext#responseLooksBinary()}. */
    static boolean isBinaryResponse(PassiveContext ctx) {
        return ctx == null || ctx.responseLooksBinary();
    }

    /**
     * Detect binary responses via Content-Type and a bounded NUL/control-byte heuristic.
     */
    static boolean isBinaryResponse(PassiveContext ctx, byte[] bodyBytes) {
        if (ctx == null || !ctx.hasResponse()) {
            return true;
        }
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
                    || mime.equals("application/x-tar")
                    || mime.equals("application/x-7z-compressed")
                    || mime.equals("application/wasm")
                    || mime.equals("application/protobuf")
                    || mime.equals("application/x-protobuf")) {
                return true;
            }
        }
        if (bodyBytes == null || bodyBytes.length == 0) {
            return false;
        }
        int limit = Math.min(bodyBytes.length, BINARY_PREFIX_CHECK_BYTES);
        int controlCount = 0;
        for (int i = 0; i < limit; i++) {
            int b = bodyBytes[i] & 0xFF;
            if (b == 0) {
                return true;
            }
            if ((b < 0x20 && b != '\t' && b != '\n' && b != '\r' && b != '\f') || b == 0x7F) {
                controlCount++;
            }
        }
        return limit >= 16 && (controlCount * 10) > limit;
    }

    /** Return lowercased MIME type without parameters (e.g. {@code "text/html"}). */
    static String stripMediaTypeParams(String contentType) {
        if (contentType == null) {
            return "";
        }
        int semi = contentType.indexOf(';');
        String base = semi < 0 ? contentType : contentType.substring(0, semi);
        return base.trim().toLowerCase(Locale.ROOT);
    }

    /** Compute 1-based inclusive line numbers for {@code [startOffset, endOffset)} within {@code text}. */
    static LineSpan lineSpan(String text, int startOffset, int endOffset) {
        if (text == null || text.isEmpty() || startOffset < 0) {
            return new LineSpan(1, 1);
        }
        int boundedStart = Math.min(startOffset, text.length());
        int boundedEnd = Math.min(Math.max(boundedStart, endOffset), text.length());
        int startLine = 1;
        for (int i = 0; i < boundedStart; i++) {
            if (text.charAt(i) == '\n') {
                startLine++;
            }
        }
        int endLine = startLine;
        for (int i = boundedStart; i < boundedEnd; i++) {
            if (text.charAt(i) == '\n') {
                endLine++;
            }
        }
        return new LineSpan(startLine, endLine);
    }

    /**
     * Locate a response header line by case-insensitive header name and optional required value substring.
     */
    static HeaderMatch findResponseHeaderLine(
            String headerText, String headerName, String requiredValueSubstringLower) {
        if (headerText == null || headerText.isEmpty() || headerName == null || headerName.isEmpty()) {
            return null;
        }
        String targetLower = headerName.toLowerCase(Locale.ROOT);
        int len = headerText.length();
        int lineStart = 0;
        int lineNumber = 1;
        while (lineStart < len) {
            int nl = headerText.indexOf('\n', lineStart);
            int lineEndWithCr = nl < 0 ? len : nl;
            int lineEnd = (lineEndWithCr > lineStart && headerText.charAt(lineEndWithCr - 1) == '\r')
                    ? lineEndWithCr - 1
                    : lineEndWithCr;
            if (lineNumber > 1 && lineEnd > lineStart) {
                String line = headerText.substring(lineStart, lineEnd);
                int colon = line.indexOf(':');
                if (colon > 0) {
                    String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                    if (name.equals(targetLower)) {
                        String valLower = line.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
                        if (requiredValueSubstringLower == null || valLower.contains(requiredValueSubstringLower)) {
                            return new HeaderMatch(lineStart, lineEnd, lineNumber, lineNumber, line);
                        }
                    }
                }
            }
            if (nl < 0) {
                break;
            }
            lineStart = nl + 1;
            lineNumber++;
        }
        return null;
    }

    /** Build an {@link EvidenceRef} pointing to the HTTP response start line. */
    static EvidenceRef statusLineEvidence(PassiveContext ctx) {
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

    /** Build an {@link EvidenceRef} for a matched slice inside the response body. */
    static EvidenceRef bodyEvidence(PassiveContext ctx, String body, int startOffset, int endOffset) {
        int safeStart = Math.max(0, Math.min(startOffset, body.length()));
        int safeEnd = Math.max(safeStart, Math.min(endOffset, body.length()));
        while (safeEnd > safeStart && (body.charAt(safeEnd - 1) == '\n' || body.charAt(safeEnd - 1) == '\r')) {
            safeEnd--;
        }
        LineSpan span = lineSpan(body, safeStart, safeEnd);
        String safeSnippet = (safeEnd - safeStart > 8192)
                ? "[REDACTED]"
                : EvidenceRef.redactSnippet(body.substring(safeStart, safeEnd).trim(), EvidenceRef.MAX_SNIPPET_LENGTH);
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_BODY,
                safeStart,
                safeEnd,
                span.startLine(),
                span.endLine(),
                safeSnippet);
    }
}
