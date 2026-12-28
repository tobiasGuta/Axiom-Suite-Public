package opensuite.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.function.BooleanSupplier;

/**
 * Centralized, validated resource limits and explicit HTTP framing dispositions.
 *
 * <p>All limits use explicit byte or item units so HTTP parsers, decompression
 * paths, offloaders, REST handlers and archive readers enforce consistent
 * bounded memory and temporary-storage policies rather than ad-hoc caps.
 */
public final class ResourceBudgets {
    private ResourceBudgets() {}

    /**
     * Explicit completeness and framing state for a parsed HTTP response.
     * Callers (and future native scanner adapters) inspect this instead of
     * assuming that every returned {@link HttpMessage} represents a complete
     * wire exchange.
     */
    public enum FramingDisposition {
        COMPLETE,
        BODILESS,
        CLOSE_DELIMITED,
        TRUNCATED_LIMIT,
        INCOMPLETE_EOF,
        INCOMPLETE_CHUNKED,
        MALFORMED_FRAMING,
        UNSUPPORTED_ENCODING
    }

    /** Maximum origin response header section accepted by {@link HttpClient} (512 KiB). */
    public static final int MAX_HTTP_HEADER_BYTES = 512 * 1024;

    /** Maximum client/origin header section accepted by {@link opensuite.proxy.ProxyServer} (1 MiB). */
    public static final int MAX_PROXY_HEAD_BYTES = 1024 * 1024;

    /** Maximum number of header fields permitted in a single HTTP/1.1 or HTTP/2 message. */
    public static final int MAX_HTTP_HEADER_COUNT = 512;

    /** Maximum chunk-size or trailer line length in bytes (8 KiB). */
    public static final int CHUNK_LINE_LIMIT = 8192;

    /** Maximum cumulative byte length of a chunked trailer section (64 KiB). */
    public static final int MAX_TRAILER_BYTES = 64 * 1024;

    /** Maximum stacked {@code Content-Encoding} transforms decoded in sequence. */
    public static final int MAX_ENCODING_LAYERS = 8;

    /** Maximum REST API request header section size in bytes (64 KiB). */
    public static final int MAX_REST_HEADER_BYTES = 64 * 1024;

    /** Maximum REST API request body size in bytes (8 MiB). */
    public static final int MAX_REST_BODY_BYTES = 8 * 1024 * 1024;

    /** Maximum ZIP entry count allowed when importing a legacy v6 project archive. */
    public static final int MAX_V6_ARCHIVE_ENTRIES = 64;

    /** Maximum total expanded bytes allowed when reading a legacy v6 archive (512 MiB). */
    public static final long MAX_V6_EXPANDED_BYTES = 512L * 1024 * 1024;

    /** Maximum entry count allowed when unpacking a pinned managed browser archive. */
    public static final int MAX_INSTALLER_ARCHIVE_ENTRIES = 20_000;

    /** Maximum total expanded bytes allowed when unpacking a managed browser archive (1 GiB). */
    public static final long MAX_INSTALLER_ARCHIVE_BYTES = 1024L * 1024 * 1024;

    /** Maximum single WebSocket frame payload size accepted by the relay (64 MiB). */
    public static final int MAX_WEBSOCKET_PAYLOAD_BYTES = 64 * 1024 * 1024;

    /** Maximum pending byte backlog queued in traffic/WebSocket store offloaders (64 MiB). */
    public static final long MAX_OFFLOADER_PENDING_BYTES = 64L * 1024 * 1024;

    /** Validate that a ZIP entry name represents a clean relative path without traversal segments. */
    public static boolean isSafeArchiveEntry(String name) {
        if (name == null || name.isEmpty()) return false;
        if (name.indexOf('\0') >= 0 || name.indexOf('\\') >= 0) return false;
        if (name.startsWith("/")) return false;
        if (name.length() >= 2 && name.charAt(1) == ':') return false;
        String[] parts = name.split("/");
        for (String part : parts) {
            if (".".equals(part) || "..".equals(part)) return false;
        }
        return true;
    }

    /** Count header field lines present in raw HTTP head bytes (excluding the start line and blank terminator). */
    public static int countHeaderFields(byte[] headBytes) {
        if (headBytes == null || headBytes.length == 0) return 0;
        int fields = 0;
        boolean afterStart = false;
        int lineStart = 0;
        for (int i = 0; i <= headBytes.length; i++) {
            boolean end = (i == headBytes.length) || headBytes[i] == '\n';
            if (!end) continue;
            int lineEnd = i;
            if (lineEnd > lineStart && headBytes[lineEnd - 1] == '\r') lineEnd--;
            if (afterStart && lineEnd > lineStart) fields++;
            afterStart = true;
            lineStart = i + 1;
        }
        return fields;
    }

    /**
     * Read all remaining bytes of the current stream up to {@code maxBytes}, throwing
     * {@link IOException} before allocating past the budget.
     */
    public static byte[] readBounded(InputStream in, long maxBytes, String context) throws IOException {
        if (maxBytes < 0) throw new IOException(context + " exceeds expanded-size budget");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int k;
        while ((k = in.read(buf)) >= 0) {
            if (k == 0) continue;
            if ((long) out.size() + k > maxBytes) {
                throw new IOException(context + " exceeds expanded-size limit of " + maxBytes + " bytes");
            }
            out.write(buf, 0, k);
        }
        return out.toByteArray();
    }

    /**
     * Copy from {@code in} to {@code out} without exceeding {@code maxRemainingBytes}
     * and checking cancellation cooperatively.
     */
    public static long copyBounded(InputStream in, OutputStream out, long maxRemainingBytes,
                                   BooleanSupplier cancelled, String context) throws IOException {
        if (maxRemainingBytes < 0) throw new IOException(context + " exceeds expanded-size budget");
        byte[] buf = new byte[8192];
        long total = 0;
        int k;
        while ((k = in.read(buf)) >= 0) {
            if (cancelled != null && cancelled.getAsBoolean()) throw new IOException("Cancelled.");
            if (k == 0) continue;
            total += k;
            if (total > maxRemainingBytes) {
                throw new IOException(context + " exceeds expanded-size limit");
            }
            out.write(buf, 0, k);
        }
        return total;
    }
}
