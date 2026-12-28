package opensuite.proxy;

import opensuite.core.Bytes;
import opensuite.core.Debug;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.ResourceBudgets;
import opensuite.race.h2.Hpack;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Dependency-free (JDK-only) server-side HTTP/2 connection handler and HPACK
 * response encoder for {@link ProxyServer} TLS ALPN {@code h2} interception
 * (RFC 7540 / RFC 9113 and RFC 7541).
 *
 * <p>Each negotiated {@code h2} client socket runs a sequential frame reader loop
 * (preserving HPACK dynamic-table ordering) that dispatches complete HTTP/2
 * request streams onto concurrent virtual threads so slow or intercepted streams
 * never head-of-line block other multiplexed streams on the same connection.
 */
final class Http2ProxyCodec {

    static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
    private static final byte[] EMPTY = new byte[0];

    // Frame types (RFC 7540 section 6)
    static final int FRAME_DATA = 0x0;
    static final int FRAME_HEADERS = 0x1;
    static final int FRAME_PRIORITY = 0x2;
    static final int FRAME_RST_STREAM = 0x3;
    static final int FRAME_SETTINGS = 0x4;
    static final int FRAME_PUSH_PROMISE = 0x5;
    static final int FRAME_PING = 0x6;
    static final int FRAME_GOAWAY = 0x7;
    static final int FRAME_WINDOW_UPDATE = 0x8;
    static final int FRAME_CONTINUATION = 0x9;

    // Frame flags
    static final int FLAG_END_STREAM = 0x1;
    static final int FLAG_ACK = 0x1;
    static final int FLAG_END_HEADERS = 0x4;
    static final int FLAG_PADDED = 0x8;
    static final int FLAG_PRIORITY = 0x20;

    // Settings identifiers (RFC 7540 section 6.5.2)
    static final int SETTINGS_HEADER_TABLE_SIZE = 0x1;
    static final int SETTINGS_ENABLE_PUSH = 0x2;
    static final int SETTINGS_MAX_CONCURRENT_STREAMS = 0x3;
    static final int SETTINGS_INITIAL_WINDOW_SIZE = 0x4;
    static final int SETTINGS_MAX_FRAME_SIZE = 0x5;
    static final int SETTINGS_MAX_HEADER_LIST_SIZE = 0x6;

    // Error codes (RFC 7540 section 7)
    static final int ERR_NO_ERROR = 0x0;
    static final int ERR_PROTOCOL_ERROR = 0x1;
    static final int ERR_INTERNAL_ERROR = 0x2;
    static final int ERR_FLOW_CONTROL_ERROR = 0x3;
    static final int ERR_STREAM_CLOSED = 0x5;
    static final int ERR_FRAME_SIZE_ERROR = 0x6;
    static final int ERR_REFUSED_STREAM = 0x7;
    static final int ERR_CANCEL = 0x8;
    static final int ERR_COMPRESSION_ERROR = 0x9;
    static final int ERR_ENHANCE_YOUR_CALM = 0xb;

    // Bounded connection and stream budgets
    static final int DEFAULT_WINDOW_SIZE = 65535;
    static final int DEFAULT_MAX_FRAME_SIZE = 16384;
    static final int MAX_ALLOWED_FRAME_SIZE = 16777215;
    static final int DEFAULT_HEADER_TABLE_SIZE = 4096;
    static final int LOCAL_MAX_CONCURRENT_STREAMS = 128;
    static final int LOCAL_INITIAL_WINDOW_SIZE = 262144;    // 256 KiB per stream
    static final int LOCAL_CONN_WINDOW_SIZE = 1048576;      // 1 MiB connection window
    static final int WINDOW_UPDATE_THRESHOLD = 32768;       // replenish every 32 KiB consumed
    static final int MAX_HEADER_BLOCK_BYTES = ResourceBudgets.MAX_PROXY_HEAD_BYTES;
    static final int MAX_HEADER_FIELDS = ResourceBudgets.MAX_HTTP_HEADER_COUNT;
    private static final long FLOW_WAIT_TIMEOUT_MS = 120_000L;
    private static final long WORKER_JOIN_TIMEOUT_MS = 2_000L;

    private static final ThreadFactory STREAM_THREADS = Thread.ofVirtual().name("proxy-h2-stream-", 0).factory();

    private Http2ProxyCodec() {}

    /** Outcome returned by {@link ExchangeHandler} for one decoded HTTP/2 request. */
    static final class ExchangeOutcome {
        enum Kind { RESPONSE, DROPPED, SUPPRESSED_ERROR }

        final Kind kind;
        final HttpMessage response;

        private ExchangeOutcome(Kind kind, HttpMessage response) {
            this.kind = kind;
            this.response = response;
        }

        static ExchangeOutcome response(HttpMessage response) {
            return new ExchangeOutcome(Kind.RESPONSE, response);
        }

        static ExchangeOutcome dropped() {
            return new ExchangeOutcome(Kind.DROPPED, null);
        }

        static ExchangeOutcome suppressedError() {
            return new ExchangeOutcome(Kind.SUPPRESSED_ERROR, null);
        }
    }

    /** Callback into {@link ProxyServer} to process one decoded HTTP/2 request. */
    interface ExchangeHandler {
        ExchangeOutcome handle(HttpService tunnelService, HttpMessage request, HttpClient.Cancel cancel);
    }

    /**
     * Compliant RFC 7541 HPACK encoder using static-table exact and name indexing,
     * never-indexed representation for sensitive fields, and RFC 7541 section 4.2
     * dynamic table size updates whenever the peer lowers {@code SETTINGS_HEADER_TABLE_SIZE}.
     */
    static final class ResponseEncoder {
        private static final String[][] STATIC_TABLE = {
            {":authority", ""},
            {":method", "GET"},
            {":method", "POST"},
            {":path", "/"},
            {":path", "/index.html"},
            {":scheme", "http"},
            {":scheme", "https"},
            {":status", "200"},
            {":status", "204"},
            {":status", "206"},
            {":status", "304"},
            {":status", "400"},
            {":status", "404"},
            {":status", "500"},
            {"accept-charset", ""},
            {"accept-encoding", "gzip, deflate"},
            {"accept-language", ""},
            {"accept-ranges", ""},
            {"accept", ""},
            {"access-control-allow-origin", ""},
            {"age", ""},
            {"allow", ""},
            {"authorization", ""},
            {"cache-control", ""},
            {"content-disposition", ""},
            {"content-encoding", ""},
            {"content-language", ""},
            {"content-length", ""},
            {"content-location", ""},
            {"content-range", ""},
            {"content-type", ""},
            {"cookie", ""},
            {"date", ""},
            {"etag", ""},
            {"expect", ""},
            {"expires", ""},
            {"from", ""},
            {"host", ""},
            {"if-match", ""},
            {"if-modified-since", ""},
            {"if-none-match", ""},
            {"if-range", ""},
            {"if-unmodified-since", ""},
            {"last-modified", ""},
            {"link", ""},
            {"location", ""},
            {"max-forwards", ""},
            {"proxy-authenticate", ""},
            {"proxy-authorization", ""},
            {"range", ""},
            {"referer", ""},
            {"refresh", ""},
            {"retry-after", ""},
            {"server", ""},
            {"set-cookie", ""},
            {"strict-transport-security", ""},
            {"transfer-encoding", ""},
            {"user-agent", ""},
            {"vary", ""},
            {"via", ""},
            {"www-authenticate", ""},
        };

        private static final Map<String, Integer> STATIC_NAME_INDEX = new HashMap<>();
        private static final Map<String, Integer> STATIC_EXACT_INDEX = new HashMap<>();
        private static final Set<String> NEVER_INDEX_NAMES = Set.of("authorization", "cookie", "set-cookie");

        static {
            for (int i = 0; i < STATIC_TABLE.length; i++) {
                int idx = i + 1;
                String name = STATIC_TABLE[i][0];
                String value = STATIC_TABLE[i][1];
                STATIC_NAME_INDEX.putIfAbsent(name, idx);
                if (!value.isEmpty()) {
                    STATIC_EXACT_INDEX.putIfAbsent(name + "\0" + value, idx);
                }
            }
        }

        private int currentTableMaxSize = DEFAULT_HEADER_TABLE_SIZE;
        private boolean hasPendingSizeUpdate = false;
        private int pendingMinTableSize = DEFAULT_HEADER_TABLE_SIZE;
        private int pendingFinalTableSize = DEFAULT_HEADER_TABLE_SIZE;

        /** Called when the peer advertises a new {@code SETTINGS_HEADER_TABLE_SIZE}. */
        void updatePeerMaxTableSize(int newMaxSize) {
            int clamped = Math.max(0, newMaxSize);
            if (!hasPendingSizeUpdate) {
                if (clamped < currentTableMaxSize) {
                    hasPendingSizeUpdate = true;
                    pendingMinTableSize = clamped;
                    pendingFinalTableSize = clamped;
                } else {
                    currentTableMaxSize = clamped;
                }
            } else {
                pendingMinTableSize = Math.min(pendingMinTableSize, clamped);
                pendingFinalTableSize = clamped;
            }
        }

        byte[] encode(List<String[]> headers) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream(256);
            if (hasPendingSizeUpdate) {
                if (pendingMinTableSize < pendingFinalTableSize) {
                    writeInteger(out, 0x20, 5, pendingMinTableSize);
                }
                writeInteger(out, 0x20, 5, pendingFinalTableSize);
                currentTableMaxSize = pendingFinalTableSize;
                hasPendingSizeUpdate = false;
            }
            for (String[] field : headers) {
                String name = field[0];
                String value = field[1];
                if (!isValidHeaderName(name) || !isValidHeaderValue(value)) {
                    throw new IOException("invalid HTTP/2 response header: " + name);
                }
                Integer exact = STATIC_EXACT_INDEX.get(name + "\0" + value);
                if (exact != null && !NEVER_INDEX_NAMES.contains(name)) {
                    writeInteger(out, 0x80, 7, exact);
                    continue;
                }
                int mask = NEVER_INDEX_NAMES.contains(name) ? 0x10 : 0x00;
                Integer nameIdx = STATIC_NAME_INDEX.get(name);
                if (nameIdx != null) {
                    writeInteger(out, mask, 4, nameIdx);
                } else {
                    out.write(mask);
                    writeString(out, name);
                }
                writeString(out, value);
            }
            return out.toByteArray();
        }

        private static void writeInteger(ByteArrayOutputStream out, int mask, int prefixBits, int value) {
            int max = (1 << prefixBits) - 1;
            if (value < max) {
                out.write(mask | value);
                return;
            }
            out.write(mask | max);
            value -= max;
            while (value >= 128) {
                out.write((value & 0x7f) | 0x80);
                value >>>= 7;
            }
            out.write(value);
        }

        private static void writeString(ByteArrayOutputStream out, String text) {
            byte[] octets = text.getBytes(StandardCharsets.ISO_8859_1);
            writeInteger(out, 0x00, 7, octets.length);
            out.write(octets, 0, octets.length);
        }
    }

    /** One server-side HTTP/2 connection over a decrypted MITM TLS socket. */
    static final class Connection {
        private final Socket socket;
        private final HttpService tunnelService;
        private final ExchangeHandler handler;
        private final InputStream in;
        private final OutputStream out;

        private final Object writeLock = new Object();
        private final Object flowLock = new Object();

        private final Hpack.Decoder hpackDecoder = new Hpack.Decoder(DEFAULT_HEADER_TABLE_SIZE);
        private final ResponseEncoder responseEncoder = new ResponseEncoder();

        private final Map<Integer, StreamState> streams = new ConcurrentHashMap<>();
        private final Set<Thread> activeWorkers = ConcurrentHashMap.newKeySet();
        private final AtomicBoolean closed = new AtomicBoolean(false);
        private final AtomicBoolean goawaySent = new AtomicBoolean(false);

        private volatile int lastClientStreamId = 0;
        private volatile int peerMaxFrameSize = DEFAULT_MAX_FRAME_SIZE;
        private int peerInitialWindowSize = DEFAULT_WINDOW_SIZE;

        // Flow control: guarded by flowLock (send side) and reader-thread-only (recv side)
        private long connSendWindow = DEFAULT_WINDOW_SIZE;
        private int connRecvWindow = LOCAL_CONN_WINDOW_SIZE;
        private int connRecvConsumed = 0;

        // Continuation tracking (reader thread only)
        private int expectedContinuationStreamId = 0;

        Connection(Socket socket, HttpService tunnelService, ExchangeHandler handler) throws IOException {
            this.socket = socket;
            this.tunnelService = tunnelService;
            this.handler = handler;
            this.in = new BufferedInputStream(socket.getInputStream(), 32768);
            this.out = new BufferedOutputStream(socket.getOutputStream(), 32768);
        }

        HttpService tunnelService() { return tunnelService; }

        void run() {
            try {
                if (!readPreface()) {
                    return;
                }
                sendInitialSettings();
                readLoop();
            } catch (SocketTimeoutException ignored) {
                sendGoawayBestEffort(ERR_NO_ERROR);
            } catch (EOFException ignored) {
                // Clean peer disconnect.
            } catch (IOException e) {
                if (!closed.get()) {
                    Debug.log("proxy HTTP/2 connection closed: " + e.getMessage());
                }
            } catch (Throwable t) {
                Debug.error("proxy HTTP/2 connection error", t);
                sendGoawayBestEffort(ERR_INTERNAL_ERROR);
            } finally {
                closed.set(true);
                synchronized (flowLock) {
                    flowLock.notifyAll();
                }
                cancelAllStreams();
                try { socket.close(); } catch (IOException ignored) {}
                joinWorkers();
            }
        }

        /**
         * Initiates graceful teardown (used by {@link ProxyServer#stopAll()}):
         * sends {@code GOAWAY(NO_ERROR)}, cancels active streams, and closes the socket.
         */
        void shutdownGracefully() {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            synchronized (flowLock) {
                flowLock.notifyAll();
            }
            cancelAllStreams();
            sendGoawayBestEffort(ERR_NO_ERROR);
            try { socket.close(); } catch (IOException ignored) {}
        }

        private void cancelAllStreams() {
            for (StreamState st : streams.values()) {
                st.cancel();
            }
            for (Thread worker : activeWorkers) {
                worker.interrupt();
            }
        }

        private void joinWorkers() {
            long deadline = System.currentTimeMillis() + WORKER_JOIN_TIMEOUT_MS;
            for (Thread worker : new ArrayList<>(activeWorkers)) {
                if (worker == Thread.currentThread()) continue;
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0) break;
                try {
                    worker.join(rem);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        private boolean readPreface() throws IOException {
            byte[] buf = new byte[PREFACE.length];
            int off = 0;
            while (off < buf.length) {
                int n = in.read(buf, off, buf.length - off);
                if (n < 0) {
                    return false;
                }
                off += n;
            }
            if (!Arrays.equals(buf, PREFACE)) {
                sendGoawayBestEffort(ERR_PROTOCOL_ERROR);
                return false;
            }
            return true;
        }

        private void sendInitialSettings() throws IOException {
            byte[] settings = new byte[5 * 6];
            putSetting(settings, 0, SETTINGS_HEADER_TABLE_SIZE, DEFAULT_HEADER_TABLE_SIZE);
            putSetting(settings, 6, SETTINGS_MAX_CONCURRENT_STREAMS, LOCAL_MAX_CONCURRENT_STREAMS);
            putSetting(settings, 12, SETTINGS_INITIAL_WINDOW_SIZE, LOCAL_INITIAL_WINDOW_SIZE);
            putSetting(settings, 18, SETTINGS_MAX_FRAME_SIZE, DEFAULT_MAX_FRAME_SIZE);
            putSetting(settings, 24, SETTINGS_MAX_HEADER_LIST_SIZE, MAX_HEADER_BLOCK_BYTES);

            int connInc = LOCAL_CONN_WINDOW_SIZE - DEFAULT_WINDOW_SIZE;
            synchronized (writeLock) {
                if (closed.get()) return;
                writeFrameLocked(FRAME_SETTINGS, 0, 0, settings, 0, settings.length);
                if (connInc > 0) {
                    byte[] wu = int32Bytes(connInc);
                    writeFrameLocked(FRAME_WINDOW_UPDATE, 0, 0, wu, 0, 4);
                }
                out.flush();
            }
        }

        private void readLoop() throws IOException {
            byte[] header = new byte[9];
            while (!closed.get()) {
                int first = in.read();
                if (first < 0) return;
                header[0] = (byte) first;
                readFully(in, header, 1, 8);

                int length = ((header[0] & 0xff) << 16) | ((header[1] & 0xff) << 8) | (header[2] & 0xff);
                int type = header[3] & 0xff;
                int flags = header[4] & 0xff;
                int streamId = ((header[5] & 0x7f) << 24)
                        | ((header[6] & 0xff) << 16)
                        | ((header[7] & 0xff) << 8)
                        | (header[8] & 0xff);

                if (length > DEFAULT_MAX_FRAME_SIZE) {
                    sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                    return;
                }
                byte[] payload = length == 0 ? EMPTY : new byte[length];
                if (length > 0) {
                    readFully(in, payload, 0, length);
                }

                if (expectedContinuationStreamId != 0) {
                    if (type != FRAME_CONTINUATION || streamId != expectedContinuationStreamId) {
                        sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                        return;
                    }
                    if (!handleContinuation(streamId, flags, payload)) return;
                    continue;
                }

                switch (type) {
                    case FRAME_SETTINGS -> {
                        if (!handleSettings(streamId, flags, payload)) return;
                    }
                    case FRAME_PING -> {
                        if (!handlePing(streamId, flags, payload)) return;
                    }
                    case FRAME_WINDOW_UPDATE -> {
                        if (!handleWindowUpdate(streamId, payload)) return;
                    }
                    case FRAME_PRIORITY -> {
                        if (!handlePriority(streamId, payload)) return;
                    }
                    case FRAME_RST_STREAM -> {
                        if (!handleRstStream(streamId, payload)) return;
                    }
                    case FRAME_GOAWAY -> {
                        if (!handleGoaway(streamId, payload)) return;
                    }
                    case FRAME_PUSH_PROMISE -> {
                        sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                        return;
                    }
                    case FRAME_HEADERS -> {
                        if (!handleHeaders(streamId, flags, payload)) return;
                    }
                    case FRAME_CONTINUATION -> {
                        sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                        return;
                    }
                    case FRAME_DATA -> {
                        if (!handleData(streamId, flags, payload)) return;
                    }
                    default -> {
                        // RFC 7540 section 4.1: implementations MUST ignore unknown frame types.
                    }
                }
            }
        }

        private boolean handleSettings(int streamId, int flags, byte[] payload) throws IOException {
            if (streamId != 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if ((flags & FLAG_ACK) != 0) {
                if (payload.length != 0) {
                    sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                    return false;
                }
                return true;
            }
            if (payload.length % 6 != 0) {
                sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                return false;
            }
            for (int i = 0; i < payload.length; i += 6) {
                int id = ((payload[i] & 0xff) << 8) | (payload[i + 1] & 0xff);
                long val = ((long) (payload[i + 2] & 0xff) << 24)
                        | ((long) (payload[i + 3] & 0xff) << 16)
                        | ((long) (payload[i + 4] & 0xff) << 8)
                        | (payload[i + 5] & 0xff);
                switch (id) {
                    case SETTINGS_HEADER_TABLE_SIZE -> {
                        int tableMax = (int) Math.min(val, Integer.MAX_VALUE);
                        synchronized (writeLock) {
                            responseEncoder.updatePeerMaxTableSize(tableMax);
                        }
                    }
                    case SETTINGS_ENABLE_PUSH -> {
                        if (val != 0 && val != 1) {
                            sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                            return false;
                        }
                    }
                    case SETTINGS_INITIAL_WINDOW_SIZE -> {
                        if (val > Integer.MAX_VALUE) {
                            sendGoawayAndClose(ERR_FLOW_CONTROL_ERROR);
                            return false;
                        }
                        int newWindow = (int) val;
                        long delta = (long) newWindow - peerInitialWindowSize;
                        peerInitialWindowSize = newWindow;
                        synchronized (flowLock) {
                            for (StreamState st : streams.values()) {
                                long updated = st.sendWindow + delta;
                                if (updated > Integer.MAX_VALUE) {
                                    sendGoawayAndClose(ERR_FLOW_CONTROL_ERROR);
                                    return false;
                                }
                                st.sendWindow = updated;
                            }
                            if (delta > 0) {
                                flowLock.notifyAll();
                            }
                        }
                    }
                    case SETTINGS_MAX_FRAME_SIZE -> {
                        if (val < DEFAULT_MAX_FRAME_SIZE || val > MAX_ALLOWED_FRAME_SIZE) {
                            sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                            return false;
                        }
                        peerMaxFrameSize = (int) val;
                    }
                    default -> {
                        // Unknown or server-advisory settings ignored per RFC 7540 section 6.5.2.
                    }
                }
            }
            synchronized (writeLock) {
                if (closed.get()) return false;
                writeFrameLocked(FRAME_SETTINGS, FLAG_ACK, 0, EMPTY, 0, 0);
                out.flush();
            }
            return true;
        }

        private boolean handlePing(int streamId, int flags, byte[] payload) throws IOException {
            if (streamId != 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if (payload.length != 8) {
                sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                return false;
            }
            if ((flags & FLAG_ACK) == 0) {
                synchronized (writeLock) {
                    if (closed.get()) return false;
                    writeFrameLocked(FRAME_PING, FLAG_ACK, 0, payload, 0, 8);
                    out.flush();
                }
            }
            return true;
        }

        private boolean handleWindowUpdate(int streamId, byte[] payload) throws IOException {
            if (payload.length != 4) {
                sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                return false;
            }
            int increment = ((payload[0] & 0x7f) << 24)
                    | ((payload[1] & 0xff) << 16)
                    | ((payload[2] & 0xff) << 8)
                    | (payload[3] & 0xff);
            if (increment == 0) {
                if (streamId == 0) {
                    sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                    return false;
                }
                sendRstStream(streamId, ERR_PROTOCOL_ERROR);
                StreamState removed = streams.remove(streamId);
                if (removed != null) removed.cancel();
                return true;
            }
            if (streamId == 0) {
                synchronized (flowLock) {
                    if (connSendWindow + increment > Integer.MAX_VALUE) {
                        sendGoawayAndClose(ERR_FLOW_CONTROL_ERROR);
                        return false;
                    }
                    connSendWindow += increment;
                    flowLock.notifyAll();
                }
                return true;
            }
            if (streamId > lastClientStreamId) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            StreamState st = streams.get(streamId);
            if (st != null) {
                synchronized (flowLock) {
                    if (st.sendWindow + increment > Integer.MAX_VALUE) {
                        sendRstStream(streamId, ERR_FLOW_CONTROL_ERROR);
                        streams.remove(streamId);
                        st.cancel();
                        flowLock.notifyAll();
                        return true;
                    }
                    st.sendWindow += increment;
                    flowLock.notifyAll();
                }
            }
            return true;
        }

        private boolean handlePriority(int streamId, byte[] payload) throws IOException {
            if (streamId == 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if (payload.length != 5) {
                sendRstStream(streamId, ERR_FRAME_SIZE_ERROR);
                return true;
            }
            int dep = ((payload[0] & 0x7f) << 24)
                    | ((payload[1] & 0xff) << 16)
                    | ((payload[2] & 0xff) << 8)
                    | (payload[3] & 0xff);
            if (dep == streamId) {
                sendRstStream(streamId, ERR_PROTOCOL_ERROR);
            }
            return true;
        }

        private boolean handleRstStream(int streamId, byte[] payload) throws IOException {
            if (streamId == 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if (payload.length != 4) {
                sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                return false;
            }
            if (streamId > lastClientStreamId) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            StreamState st = streams.remove(streamId);
            if (st != null) {
                st.cancel();
                synchronized (flowLock) {
                    flowLock.notifyAll();
                }
            }
            return true;
        }

        private boolean handleGoaway(int streamId, byte[] payload) throws IOException {
            if (streamId != 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if (payload.length < 8) {
                sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                return false;
            }
            // Wait briefly for in-flight streams to send their responses, then exit cleanly.
            joinWorkers();
            return false;
        }

        private boolean handleHeaders(int streamId, int flags, byte[] payload) throws IOException {
            if (streamId == 0 || (streamId & 1) == 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            int offset = 0;
            int end = payload.length;
            if ((flags & FLAG_PADDED) != 0) {
                if (end < 1) {
                    sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                    return false;
                }
                int padLen = payload[offset++] & 0xff;
                if (padLen >= end - offset + 1) {
                    sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                    return false;
                }
                end -= padLen;
            }
            if ((flags & FLAG_PRIORITY) != 0) {
                if (end - offset < 5) {
                    sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                    return false;
                }
                int dep = ((payload[offset] & 0x7f) << 24)
                        | ((payload[offset + 1] & 0xff) << 16)
                        | ((payload[offset + 2] & 0xff) << 8)
                        | (payload[offset + 3] & 0xff);
                offset += 5;
                if (dep == streamId) {
                    sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                    return false;
                }
            }
            if (offset > end) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }

            boolean endStream = (flags & FLAG_END_STREAM) != 0;
            boolean endHeaders = (flags & FLAG_END_HEADERS) != 0;

            StreamState existing = streams.get(streamId);
            if (existing != null) {
                // Trailing HEADERS block on an open stream.
                if (existing.remoteClosed || !existing.headersDecoded || !endStream) {
                    sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                    return false;
                }
                existing.readingTrailers = true;
                existing.endStreamFlag = true;
                existing.headerBlock.reset();
                if (!appendHeaderFragment(existing, payload, offset, end - offset)) {
                    sendGoawayAndClose(ERR_ENHANCE_YOUR_CALM);
                    return false;
                }
                if (endHeaders) {
                    return finishHeaderBlock(existing);
                }
                expectedContinuationStreamId = streamId;
                return true;
            }

            if (streamId <= lastClientStreamId) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            lastClientStreamId = streamId;

            boolean refuseOverLimit = streams.size() >= LOCAL_MAX_CONCURRENT_STREAMS;
            StreamState st = new StreamState(streamId, peerInitialWindowSize, LOCAL_INITIAL_WINDOW_SIZE, refuseOverLimit);
            st.endStreamFlag = endStream;
            if (!appendHeaderFragment(st, payload, offset, end - offset)) {
                sendGoawayAndClose(ERR_ENHANCE_YOUR_CALM);
                return false;
            }
            streams.put(streamId, st);
            if (endHeaders) {
                return finishHeaderBlock(st);
            }
            expectedContinuationStreamId = streamId;
            return true;
        }

        private boolean handleContinuation(int streamId, int flags, byte[] payload) throws IOException {
            StreamState st = streams.get(streamId);
            if (st == null) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            if (!appendHeaderFragment(st, payload, 0, payload.length)) {
                sendGoawayAndClose(ERR_ENHANCE_YOUR_CALM);
                return false;
            }
            if ((flags & FLAG_END_HEADERS) != 0) {
                expectedContinuationStreamId = 0;
                return finishHeaderBlock(st);
            }
            return true;
        }

        private boolean appendHeaderFragment(StreamState st, byte[] data, int off, int len) {
            if (st.headerBlock.size() + len > MAX_HEADER_BLOCK_BYTES) {
                return false;
            }
            if (len > 0) {
                st.headerBlock.write(data, off, len);
            }
            return true;
        }

        private boolean finishHeaderBlock(StreamState st) throws IOException {
            byte[] block = st.headerBlock.toByteArray();
            st.headerBlock.reset();

            List<String[]> fields;
            try {
                fields = hpackDecoder.decode(block, MAX_HEADER_FIELDS, MAX_HEADER_BLOCK_BYTES);
            } catch (Hpack.HpackException e) {
                sendGoawayAndClose(ERR_COMPRESSION_ERROR);
                return false;
            }

            if (st.refusedOverLimit) {
                streams.remove(st.streamId);
                sendRstStream(st.streamId, ERR_REFUSED_STREAM);
                return true;
            }

            if (st.readingTrailers) {
                for (String[] f : fields) {
                    if (f[0].startsWith(":")) {
                        streams.remove(st.streamId);
                        sendRstStream(st.streamId, ERR_PROTOCOL_ERROR);
                        return true;
                    }
                }
                st.remoteClosed = true;
                dispatchStream(st);
                return true;
            }

            st.decodedHeaders = fields;
            st.headersDecoded = true;
            try {
                st.parsedRequest = parseRequestHeaders(fields, tunnelService);
            } catch (MalformedH2HeaderException bad) {
                streams.remove(st.streamId);
                sendRstStream(st.streamId, ERR_PROTOCOL_ERROR);
                return true;
            }

            if (st.endStreamFlag) {
                st.remoteClosed = true;
                dispatchStream(st);
            }
            return true;
        }

        private boolean handleData(int streamId, int flags, byte[] payload) throws IOException {
            if (streamId == 0) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            int frameLen = payload.length;
            int offset = 0;
            int end = frameLen;
            if ((flags & FLAG_PADDED) != 0) {
                if (end < 1) {
                    sendGoawayAndClose(ERR_FRAME_SIZE_ERROR);
                    return false;
                }
                int padLen = payload[offset++] & 0xff;
                if (padLen >= frameLen) {
                    sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                    return false;
                }
                end -= padLen;
            }

            // RFC 7540 section 6.9: entire frame payload (including padding) consumes flow-control window.
            if (frameLen > 0) {
                connRecvWindow -= frameLen;
                connRecvConsumed += frameLen;
                if (connRecvWindow < 0) {
                    sendGoawayAndClose(ERR_FLOW_CONTROL_ERROR);
                    return false;
                }
                if (connRecvConsumed >= WINDOW_UPDATE_THRESHOLD) {
                    int inc = connRecvConsumed;
                    connRecvConsumed = 0;
                    connRecvWindow += inc;
                    sendWindowUpdate(0, inc);
                }
            }

            if (streamId > lastClientStreamId) {
                sendGoawayAndClose(ERR_PROTOCOL_ERROR);
                return false;
            }
            StreamState st = streams.get(streamId);
            if (st == null || st.remoteClosed || !st.headersDecoded) {
                sendRstStream(streamId, ERR_STREAM_CLOSED);
                return true;
            }

            if (frameLen > 0) {
                st.recvWindow -= frameLen;
                st.recvConsumed += frameLen;
                if (st.recvWindow < 0) {
                    streams.remove(streamId);
                    st.cancel();
                    sendRstStream(streamId, ERR_FLOW_CONTROL_ERROR);
                    return true;
                }
            }

            int dataLen = end - offset;
            if (dataLen > 0 && !st.bodyOversize) {
                try {
                    st.body.write(payload, offset, dataLen);
                } catch (HttpClient.CappedBody.Full tooLarge) {
                    st.bodyOversize = true;
                }
            }

            boolean endStream = (flags & FLAG_END_STREAM) != 0;
            if (!endStream && st.recvConsumed >= WINDOW_UPDATE_THRESHOLD && !st.bodyOversize) {
                int inc = st.recvConsumed;
                st.recvConsumed = 0;
                st.recvWindow += inc;
                sendWindowUpdate(streamId, inc);
            }

            if (endStream) {
                st.remoteClosed = true;
                dispatchStream(st);
            }
            return true;
        }

        private void dispatchStream(StreamState st) {
            if (st.bodyOversize) {
                streams.remove(st.streamId);
                try {
                    HttpMessage tooLarge = new HttpMessage(Bytes.bytes(
                            "HTTP/2 413\r\ncontent-length: 0\r\n\r\n"));
                    sendResponse(st, tooLarge, st.parsedRequest.method);
                } catch (IOException ignored) {}
                return;
            }

            byte[] bodyBytes = st.body.toByteArray();
            if (st.parsedRequest.expectedContentLength >= 0 && bodyBytes.length != st.parsedRequest.expectedContentLength) {
                streams.remove(st.streamId);
                try { sendRstStream(st.streamId, ERR_PROTOCOL_ERROR); } catch (IOException ignored) {}
                return;
            }

            HttpMessage requestMsg = buildHttpMessage(st.parsedRequest, bodyBytes);
            final String requestMethod = st.parsedRequest.method;

            Runnable task = () -> {
                Thread me = Thread.currentThread();
                st.worker = me;
                try {
                    if (closed.get() || st.cancelled) return;
                    ExchangeOutcome outcome = handler.handle(tunnelService, requestMsg, st.cancel);
                    if (closed.get() || st.cancelled) return;
                    if (outcome == null || outcome.kind == ExchangeOutcome.Kind.DROPPED
                            || outcome.kind == ExchangeOutcome.Kind.SUPPRESSED_ERROR) {
                        sendRstStream(st.streamId, ERR_CANCEL);
                    } else if (outcome.response != null) {
                        sendResponse(st, outcome.response, requestMethod);
                    } else {
                        sendRstStream(st.streamId, ERR_INTERNAL_ERROR);
                    }
                } catch (IOException e) {
                    if (!closed.get() && !st.cancelled) {
                        Debug.log("proxy HTTP/2 stream " + st.streamId + " write failed: " + e.getMessage());
                    }
                } catch (Throwable t) {
                    Debug.error("proxy HTTP/2 stream " + st.streamId + " failed", t);
                    if (!closed.get() && !st.cancelled) {
                        try { sendRstStream(st.streamId, ERR_INTERNAL_ERROR); } catch (IOException ignored) {}
                    }
                } finally {
                    streams.remove(st.streamId);
                    activeWorkers.remove(me);
                }
            };

            Thread worker = STREAM_THREADS.newThread(task);
            activeWorkers.add(worker);
            try {
                worker.start();
            } catch (Throwable t) {
                activeWorkers.remove(worker);
                streams.remove(st.streamId);
                try { sendRstStream(st.streamId, ERR_INTERNAL_ERROR); } catch (IOException ignored) {}
            }
        }

        private void sendResponse(StreamState st, HttpMessage response, String requestMethod) throws IOException {
            int status = response.statusCode();
            if (status <= 0) status = 502;
            boolean bodiless = "HEAD".equalsIgnoreCase(requestMethod)
                    || status == 204 || status == 304 || (status >= 100 && status < 200);
            byte[] body = bodiless ? EMPTY : response.body();

            List<String[]> h2Headers = buildResponseHeaders(response, status, body.length, bodiless);

            // Encode headers and write HEADERS (+ CONTINUATION) atomically under writeLock
            // so HPACK table updates stay strictly ordered with the wire frames.
            synchronized (writeLock) {
                if (closed.get() || st.cancelled) return;
                byte[] block = responseEncoder.encode(h2Headers);
                int maxFrame = peerMaxFrameSize;
                int off = 0;
                boolean first = true;
                do {
                    int take = Math.min(maxFrame, block.length - off);
                    boolean lastHeaderFrame = (off + take) >= block.length;
                    int flags = 0;
                    if (first && body.length == 0) flags |= FLAG_END_STREAM;
                    if (lastHeaderFrame) flags |= FLAG_END_HEADERS;
                    writeFrameLocked(first ? FRAME_HEADERS : FRAME_CONTINUATION, flags, st.streamId, block, off, take);
                    off += take;
                    first = false;
                } while (off < block.length);
                out.flush();
            }

            if (body.length == 0) return;

            int sent = 0;
            while (sent < body.length) {
                int quota;
                long waitDeadline = System.currentTimeMillis() + FLOW_WAIT_TIMEOUT_MS;
                synchronized (flowLock) {
                    while (!closed.get() && !st.cancelled && (connSendWindow <= 0 || st.sendWindow <= 0)) {
                        long rem = waitDeadline - System.currentTimeMillis();
                        if (rem <= 0) {
                            throw new SocketTimeoutException("HTTP/2 flow control window stalled");
                        }
                        try {
                            flowLock.wait(Math.min(rem, 1000L));
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            return;
                        }
                    }
                    if (closed.get() || st.cancelled) return;
                    long avail = Math.min((long) (body.length - sent),
                            Math.min((long) peerMaxFrameSize, Math.min(connSendWindow, st.sendWindow)));
                    quota = (int) avail;
                    connSendWindow -= quota;
                    st.sendWindow -= quota;
                }

                boolean lastData = (sent + quota) >= body.length;
                synchronized (writeLock) {
                    if (closed.get() || st.cancelled) return;
                    writeFrameLocked(FRAME_DATA, lastData ? FLAG_END_STREAM : 0, st.streamId, body, sent, quota);
                    out.flush();
                }
                sent += quota;
            }
        }

        private void sendWindowUpdate(int streamId, int increment) throws IOException {
            byte[] payload = int32Bytes(increment & 0x7fffffff);
            synchronized (writeLock) {
                if (closed.get()) return;
                writeFrameLocked(FRAME_WINDOW_UPDATE, 0, streamId, payload, 0, 4);
                out.flush();
            }
        }

        private void sendRstStream(int streamId, int errorCode) throws IOException {
            byte[] payload = int32Bytes(errorCode);
            synchronized (writeLock) {
                if (closed.get()) return;
                writeFrameLocked(FRAME_RST_STREAM, 0, streamId, payload, 0, 4);
                out.flush();
            }
        }

        private void sendGoawayAndClose(int errorCode) {
            sendGoawayBestEffort(errorCode);
            closed.set(true);
            try { socket.close(); } catch (IOException ignored) {}
        }

        private void sendGoawayBestEffort(int errorCode) {
            if (!goawaySent.compareAndSet(false, true)) return;
            byte[] payload = new byte[8];
            int lastId = lastClientStreamId & 0x7fffffff;
            payload[0] = (byte) (lastId >>> 24);
            payload[1] = (byte) (lastId >>> 16);
            payload[2] = (byte) (lastId >>> 8);
            payload[3] = (byte) lastId;
            payload[4] = (byte) (errorCode >>> 24);
            payload[5] = (byte) (errorCode >>> 16);
            payload[6] = (byte) (errorCode >>> 8);
            payload[7] = (byte) errorCode;
            synchronized (writeLock) {
                try {
                    writeFrameLocked(FRAME_GOAWAY, 0, 0, payload, 0, 8);
                    out.flush();
                } catch (IOException ignored) {
                    // Best effort during teardown.
                }
            }
        }

        private void writeFrameLocked(int type, int flags, int streamId, byte[] payload, int off, int len)
                throws IOException {
            byte[] hdr = new byte[9];
            hdr[0] = (byte) ((len >>> 16) & 0xff);
            hdr[1] = (byte) ((len >>> 8) & 0xff);
            hdr[2] = (byte) (len & 0xff);
            hdr[3] = (byte) (type & 0xff);
            hdr[4] = (byte) (flags & 0xff);
            hdr[5] = (byte) ((streamId >>> 24) & 0x7f);
            hdr[6] = (byte) ((streamId >>> 16) & 0xff);
            hdr[7] = (byte) ((streamId >>> 8) & 0xff);
            hdr[8] = (byte) (streamId & 0xff);
            out.write(hdr);
            if (len > 0) {
                out.write(payload, off, len);
            }
        }
    }

    /** Per-stream accumulation and flow-control state. */
    private static final class StreamState {
        final int streamId;
        final boolean refusedOverLimit;
        final ByteArrayOutputStream headerBlock = new ByteArrayOutputStream();
        final HttpClient.CappedBody body = new HttpClient.CappedBody(HttpClient.bodyLimit());
        final HttpClient.Cancel cancel = new HttpClient.Cancel();

        long sendWindow;
        int recvWindow;
        int recvConsumed;

        boolean headersDecoded;
        boolean readingTrailers;
        boolean endStreamFlag;
        boolean remoteClosed;
        boolean bodyOversize;
        volatile boolean cancelled;
        volatile Thread worker;

        List<String[]> decodedHeaders;
        ParsedRequest parsedRequest;

        StreamState(int streamId, int initialSendWindow, int initialRecvWindow, boolean refusedOverLimit) {
            this.streamId = streamId;
            this.sendWindow = initialSendWindow;
            this.recvWindow = initialRecvWindow;
            this.refusedOverLimit = refusedOverLimit;
        }

        void cancel() {
            cancelled = true;
            cancel.cancel();
            Thread t = worker;
            if (t != null) t.interrupt();
        }
    }

    /** Validated HTTP/2 request header fields before body assembly. */
    static final class ParsedRequest {
        final String method;
        final String scheme;
        final String authority;
        final String path;
        final List<String[]> headers;
        final long expectedContentLength;
        final boolean hasHostHeader;
        final boolean hasContentLengthHeader;

        ParsedRequest(String method, String scheme, String authority, String path,
                      List<String[]> headers, long expectedContentLength,
                      boolean hasHostHeader, boolean hasContentLengthHeader) {
            this.method = method;
            this.scheme = scheme;
            this.authority = authority;
            this.path = path;
            this.headers = headers;
            this.expectedContentLength = expectedContentLength;
            this.hasHostHeader = hasHostHeader;
            this.hasContentLengthHeader = hasContentLengthHeader;
        }
    }

    static final class MalformedH2HeaderException extends Exception {
        MalformedH2HeaderException(String message) { super(message); }
    }

    /**
     * Validates RFC 7540 section 8.1.2 pseudo-headers and regular headers, joining
     * split {@code cookie} fields per section 8.1.2.5.
     */
    static ParsedRequest parseRequestHeaders(List<String[]> fields, HttpService tunnelService)
            throws MalformedH2HeaderException {
        String method = null;
        String scheme = null;
        String authority = null;
        String path = null;
        boolean regularSeen = false;
        boolean hasHost = false;
        boolean hasContentLength = false;
        long expectedCl = -1;

        List<String[]> regular = new ArrayList<>();
        StringBuilder cookies = new StringBuilder();

        for (String[] pair : fields) {
            if (pair == null || pair.length != 2) {
                throw new MalformedH2HeaderException("invalid header pair");
            }
            String name = pair[0];
            String value = pair[1];
            if (name == null || name.isEmpty() || value == null) {
                throw new MalformedH2HeaderException("empty header name or null value");
            }
            if (!isValidHeaderName(name) || !isValidHeaderValue(value)) {
                throw new MalformedH2HeaderException("illegal characters in header " + name);
            }
            if (name.charAt(0) == ':') {
                if (regularSeen) {
                    throw new MalformedH2HeaderException("pseudo-header after regular header: " + name);
                }
                switch (name) {
                    case ":method" -> {
                        if (method != null || value.isEmpty()) throw new MalformedH2HeaderException("bad :method");
                        method = value;
                    }
                    case ":scheme" -> {
                        if (scheme != null || value.isEmpty()) throw new MalformedH2HeaderException("bad :scheme");
                        scheme = value;
                    }
                    case ":authority" -> {
                        if (authority != null) throw new MalformedH2HeaderException("duplicate :authority");
                        authority = value;
                    }
                    case ":path" -> {
                        if (path != null || value.isEmpty()) throw new MalformedH2HeaderException("bad :path");
                        path = value;
                    }
                    default -> throw new MalformedH2HeaderException("unknown pseudo-header: " + name);
                }
                continue;
            }

            regularSeen = true;
            switch (name) {
                case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" ->
                        throw new MalformedH2HeaderException("forbidden HTTP/2 header: " + name);
                case "te" -> {
                    if (!"trailers".equalsIgnoreCase(value.trim())) {
                        throw new MalformedH2HeaderException("invalid TE header value in HTTP/2: " + value);
                    }
                    regular.add(new String[]{name, value});
                }
                case "cookie" -> {
                    if (cookies.length() > 0) cookies.append("; ");
                    cookies.append(value);
                }
                case "host" -> {
                    hasHost = true;
                    regular.add(new String[]{name, value});
                }
                case "content-length" -> {
                    long parsed;
                    try {
                        parsed = Long.parseLong(value.trim());
                        if (parsed < 0) throw new NumberFormatException();
                    } catch (NumberFormatException e) {
                        throw new MalformedH2HeaderException("invalid content-length: " + value);
                    }
                    if (hasContentLength && expectedCl != parsed) {
                        throw new MalformedH2HeaderException("conflicting content-length headers");
                    }
                    hasContentLength = true;
                    expectedCl = parsed;
                    regular.add(new String[]{name, value.trim()});
                }
                default -> regular.add(new String[]{name, value});
            }
        }

        if (method == null) throw new MalformedH2HeaderException("missing :method");
        if (!"CONNECT".equalsIgnoreCase(method)) {
            if (scheme == null) throw new MalformedH2HeaderException("missing :scheme");
            if (path == null) throw new MalformedH2HeaderException("missing :path");
        } else {
            if (authority == null || authority.isEmpty()) {
                throw new MalformedH2HeaderException("missing :authority for CONNECT");
            }
            if (path == null) path = authority;
        }
        if (cookies.length() > 0) {
            regular.add(new String[]{"cookie", cookies.toString()});
        }
        if ((authority == null || authority.isEmpty()) && tunnelService != null) {
            authority = tunnelService.defaultPort()
                    ? tunnelService.host()
                    : tunnelService.host() + ":" + tunnelService.port();
        }
        return new ParsedRequest(method, scheme == null ? "https" : scheme,
                authority == null ? "" : authority, path, regular, expectedCl, hasHost, hasContentLength);
    }

    /** Translates a decoded HTTP/2 request and body into the suite's canonical {@link HttpMessage}. */
    static HttpMessage buildHttpMessage(ParsedRequest req, byte[] body) {
        StringBuilder sb = new StringBuilder(256);
        sb.append(req.method).append(' ').append(req.path).append(" HTTP/2\r\n");
        if (!req.hasHostHeader && !req.authority.isEmpty()) {
            sb.append("Host: ").append(req.authority).append("\r\n");
        }
        for (String[] h : req.headers) {
            sb.append(h[0]).append(": ").append(h[1]).append("\r\n");
        }
        if (body.length > 0 && !req.hasContentLengthHeader) {
            sb.append("content-length: ").append(body.length).append("\r\n");
        }
        sb.append("\r\n");
        byte[] head = Bytes.bytes(sb.toString());
        return new HttpMessage(body.length == 0 ? head : Bytes.concat(head, body));
    }

    /** Translates an {@link HttpMessage} response into valid lowercase RFC 7540 response headers. */
    static List<String[]> buildResponseHeaders(HttpMessage response, int status, int bodyLength, boolean bodiless) {
        List<String[]> out = new ArrayList<>();
        out.add(new String[]{":status", String.valueOf(status)});

        // Collect any extra hop-by-hop header names listed inside Connection headers.
        Set<String> connectionTokens = new HashSet<>();
        for (String connVal : response.headers("Connection")) {
            for (String token : connVal.split(",")) {
                String t = token.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) connectionTokens.add(t);
            }
        }

        boolean sawContentLength = false;
        for (String line : response.headerLines()) {
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if (name.isEmpty() || name.charAt(0) == ':') continue;
            if (!isValidHeaderName(name) || !isValidHeaderValue(value)) continue;
            if (isForbiddenH2Header(name) || connectionTokens.contains(name)) continue;
            if ("content-length".equals(name)) {
                if (bodiless) {
                    // Preserve Content-Length on HEAD responses; drop on 204/1xx per RFC 9110.
                    if (status != 204 && !(status >= 100 && status < 200)) {
                        out.add(new String[]{"content-length", value});
                    }
                    sawContentLength = true;
                } else {
                    if (!sawContentLength) {
                        out.add(new String[]{"content-length", String.valueOf(bodyLength)});
                        sawContentLength = true;
                    }
                }
                continue;
            }
            out.add(new String[]{name, value});
        }

        if (!bodiless && !sawContentLength) {
            out.add(new String[]{"content-length", String.valueOf(bodyLength)});
        }
        return out;
    }

    private static boolean isForbiddenH2Header(String lowerName) {
        return switch (lowerName) {
            case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te" -> true;
            default -> false;
        };
    }

    static boolean isValidHeaderName(String name) {
        if (name == null || name.isEmpty()) return false;
        int start = name.charAt(0) == ':' ? 1 : 0;
        if (start >= name.length()) return false;
        for (int i = start; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c >= 'A' && c <= 'Z') return false;
            if (c <= 0x20 || c >= 0x7f || c == ':') return false;
        }
        return true;
    }

    static boolean isValidHeaderValue(String value) {
        if (value == null) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c > 0xff || c == 0 || c == '\r' || c == '\n') return false;
        }
        return true;
    }

    private static void putSetting(byte[] dst, int off, int id, int val) {
        dst[off] = (byte) ((id >>> 8) & 0xff);
        dst[off + 1] = (byte) (id & 0xff);
        dst[off + 2] = (byte) ((val >>> 24) & 0xff);
        dst[off + 3] = (byte) ((val >>> 16) & 0xff);
        dst[off + 4] = (byte) ((val >>> 8) & 0xff);
        dst[off + 5] = (byte) (val & 0xff);
    }

    private static byte[] int32Bytes(int v) {
        return new byte[]{
            (byte) ((v >>> 24) & 0xff),
            (byte) ((v >>> 16) & 0xff),
            (byte) ((v >>> 8) & 0xff),
            (byte) (v & 0xff)
        };
    }

    private static void readFully(InputStream in, byte[] dst, int off, int len) throws IOException {
        int end = off + len;
        while (off < end) {
            int n = in.read(dst, off, end - off);
            if (n < 0) throw new EOFException("unexpected EOF in HTTP/2 frame");
            off += n;
        }
    }
}
