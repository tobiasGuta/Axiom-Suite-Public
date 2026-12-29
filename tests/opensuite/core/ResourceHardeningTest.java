package opensuite.core;

import opensuite.proxy.BrowserInstaller;
import opensuite.proxy.ProxyServer;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.StateIO;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Targeted security and resource-budget verification tests for AX-RESOURCE-01:
 * HTTP/1.1 & HTTP/2 framing limits, explicit incompleteness dispositions,
 * decompression bombs, archive bounds, REST limits, offloader caps, and
 * measured bounded heap / temporary storage usage.
 */
public final class ResourceHardeningTest {

    public static void main(String[] args) {
        new ResourceHardeningTest().run();
        System.exit(Harness.report());
    }

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }

    private static byte[] gzip(byte[] data) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(data);
        }
        return out.toByteArray();
    }

    private static void invokeUnzipBounded(Path zip, Path dest, int maxEntries, long maxBytes) throws Exception {
        Method m = BrowserInstaller.class.getDeclaredMethod(
                "unzipBounded", Path.class, Path.class,
                java.util.function.BooleanSupplier.class, int.class, long.class);
        m.setAccessible(true);
        try {
            m.invoke(null, zip, dest, (java.util.function.BooleanSupplier) () -> false, maxEntries, maxBytes);
        } catch (InvocationTargetException ite) {
            Throwable c = ite.getCause();
            if (c instanceof Exception ex) throw ex;
            throw new RuntimeException(c);
        }
    }

    private static void invokeRestoreV6(SuiteContext ctx, java.io.File file, StateIO.OpenMode mode) throws Exception {
        Method m = StateIO.class.getDeclaredMethod("restoreV6", SuiteContext.class, java.io.File.class, StateIO.OpenMode.class);
        m.setAccessible(true);
        try {
            m.invoke(null, ctx, file, mode);
        } catch (InvocationTargetException ite) {
            Throwable c = ite.getCause();
            if (c instanceof Exception ex) throw ex;
            throw new RuntimeException(c);
        }
    }

    private static byte[] invokeProxyReadBody(InputStream in, HttpMessage head) throws Exception {
        Method m = ProxyServer.class.getDeclaredMethod("readBody", InputStream.class, HttpMessage.class);
        m.setAccessible(true);
        try {
            return (byte[]) m.invoke(null, in, head);
        } catch (InvocationTargetException ite) {
            Throwable c = ite.getCause();
            if (c instanceof Exception ex) throw ex;
            throw new RuntimeException(c);
        }
    }

    public void run() {
        Harness.suite("resource hardening (AX-RESOURCE-01)");

        Harness.test("truncated chunked response does not synthesize Content-Length and keeps framed[0]=false", () -> {
            try {
                boolean[] framed = new boolean[2];
                byte[] wire = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel");
                byte[] raw = HttpClient.readResponse(new ByteArrayInputStream(wire), "GET", null, -1, framed, false);
                Expect.isFalse(framed[0], "incomplete chunked response must never mark socket reusable");
                Expect.equal(HttpClient.lastFramingDisposition(), ResourceBudgets.FramingDisposition.INCOMPLETE_CHUNKED,
                        "explicit INCOMPLETE_CHUNKED disposition");
                HttpMessage parsed = new HttpMessage(raw);
                Expect.equal(parsed.header("Transfer-Encoding"), "chunked",
                        "Transfer-Encoding header preserved on incomplete chunked body");
                Expect.isNull(parsed.header("Content-Length"),
                        "Content-Length must NOT be synthesized for truncated chunked body");
                Expect.equal(parsed.bodyText(), "hel", "partial captured bytes kept without corruption");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("malformed chunk terminator sets MALFORMED_FRAMING and does not rewrite headers", () -> {
            try {
                boolean[] framed = new boolean[2];
                byte[] wire = bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloBAD");
                byte[] raw = HttpClient.readResponse(new ByteArrayInputStream(wire), "GET", null, -1, framed, false);
                Expect.isFalse(framed[0], "malformed chunk terminator disables reuse");
                Expect.equal(HttpClient.lastFramingDisposition(), ResourceBudgets.FramingDisposition.MALFORMED_FRAMING,
                        "explicit MALFORMED_FRAMING disposition");
                HttpMessage parsed = new HttpMessage(raw);
                Expect.equal(parsed.header("Transfer-Encoding"), "chunked", "Transfer-Encoding kept");
                Expect.isNull(parsed.header("Content-Length"), "no synthesized Content-Length");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("truncated Content-Length EOF clears framed[0] and flags INCOMPLETE_EOF", () -> {
            try {
                boolean[] framed = new boolean[2];
                byte[] wire = bytes("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789");
                byte[] raw = HttpClient.readResponse(new ByteArrayInputStream(wire), "GET", null, -1, framed, false);
                Expect.isFalse(framed[0], "EOF before Content-Length forbids socket reuse");
                Expect.equal(HttpClient.lastFramingDisposition(), ResourceBudgets.FramingDisposition.INCOMPLETE_EOF,
                        "explicit INCOMPLETE_EOF disposition");
                Expect.equal(new HttpMessage(raw).bodyText(), "0123456789", "received prefix retained");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("64-bit Content-Length over Integer.MAX_VALUE triggers bounded cap instead of int wraparound", () -> {
            long oldLimit = HttpClient.bodyLimitBytes;
            HttpClient.bodyLimitBytes = 1024;
            try {
                boolean[] framed = new boolean[2];
                byte[] head = bytes("HTTP/1.1 200 OK\r\nContent-Length: 5000000000\r\n\r\n");
                byte[] payload = new byte[2048];
                Arrays.fill(payload, (byte) 'A');
                byte[] wire = Bytes.concat(head, payload);
                byte[] raw = HttpClient.readResponse(new ByteArrayInputStream(wire), "GET", null, -1, framed, false);
                Expect.isFalse(framed[0], "truncated capped response marks connection unusable");
                Expect.equal(HttpClient.lastFramingDisposition(), ResourceBudgets.FramingDisposition.TRUNCATED_LIMIT,
                        "explicit TRUNCATED_LIMIT disposition");
                Expect.equal(new HttpMessage(raw).body().length, 1024, "body capped cleanly at configured budget");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally { HttpClient.bodyLimitBytes = oldLimit; }
        });

        Harness.test("oversized response headers, header field bomb, and truncated header section fail closed", () -> {
            try {
                // 1) > MAX_HTTP_HEADER_BYTES
                byte[] pad = new byte[ResourceBudgets.MAX_HTTP_HEADER_BYTES + 64];
                Arrays.fill(pad, (byte) 'x');
                byte[] overBytes = Bytes.concat(bytes("HTTP/1.1 200 OK\r\nX-Big: "), pad, bytes("\r\n\r\n"));
                boolean rejectedBig = false;
                try { HttpClient.readResponse(new ByteArrayInputStream(overBytes), "GET", null, -1, new boolean[2], false); }
                catch (IOException expected) { rejectedBig = true; }
                Expect.isTrue(rejectedBig, "response header bytes past MAX_HTTP_HEADER_BYTES refused");

                // 2) > MAX_HTTP_HEADER_COUNT
                StringBuilder hdrs = new StringBuilder("HTTP/1.1 200 OK\r\n");
                for (int i = 0; i <= ResourceBudgets.MAX_HTTP_HEADER_COUNT; i++) {
                    hdrs.append("X-H").append(i).append(": 1\r\n");
                }
                hdrs.append("\r\n");
                boolean rejectedCount = false;
                try { HttpClient.readResponse(new ByteArrayInputStream(bytes(hdrs.toString())), "GET", null, -1, new boolean[2], false); }
                catch (IOException expected) { rejectedCount = true; }
                Expect.isTrue(rejectedCount, "excessive header count past MAX_HTTP_HEADER_COUNT refused");

                // 3) Truncated header EOF before blank line
                boolean rejectedEof = false;
                try {
                    HttpClient.readResponse(new ByteArrayInputStream(bytes("HTTP/1.1 204 No Content\r\nX-Half: 1")),
                            "GET", null, -1, new boolean[2], false);
                } catch (IOException expected) { rejectedEof = true; }
                Expect.isTrue(rejectedEof, "truncated header section before blank line refused even on 204");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("chunk-size line exceeding CHUNK_LINE_LIMIT is rejected", () -> {
            byte[] ext = new byte[ResourceBudgets.CHUNK_LINE_LIMIT + 16];
            Arrays.fill(ext, (byte) 'e');
            byte[] wire = Bytes.concat(bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;"),
                    ext, bytes("\r\nhello\r\n0\r\n\r\n"));
            boolean rejected = false;
            try { HttpClient.readResponse(new ByteArrayInputStream(wire), "GET", null, -1, new boolean[2], false); }
            catch (IOException expected) { rejected = true; }
            Expect.isTrue(rejected, "oversize chunk-size line refused");
        });

        Harness.test("proxy readBody rejects conflicting Content-Length, TE+CL ambiguity, and incomplete bodies; proxy answers 400", () -> {
            try {
                // Conflicting Content-Length
                HttpMessage clConflict = new HttpMessage(bytes("POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"));
                boolean threwCl = false;
                try { invokeProxyReadBody(new ByteArrayInputStream(bytes("0123456789")), clConflict); }
                catch (IOException expected) { threwCl = true; }
                Expect.isTrue(threwCl, "conflicting Content-Length values rejected");

                // Transfer-Encoding + Content-Length
                HttpMessage teCl = new HttpMessage(bytes("POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"));
                boolean threwTeCl = false;
                try { invokeProxyReadBody(new ByteArrayInputStream(bytes("5\r\nhello\r\n0\r\n\r\n")), teCl); }
                catch (IOException expected) { threwTeCl = true; }
                Expect.isTrue(threwTeCl, "TE+CL smuggling ambiguity rejected");

                // Live loopback ProxyServer returns 400 Bad Request on conflicting Content-Length
                Path caDir = Files.createTempDirectory("ax-res-proxy-ca-");
                caDir.toFile().deleteOnExit();
                int port;
                try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) { port = probe.getLocalPort(); }
                SuiteContext ctx = new SuiteContext();
                ProxyServer server = new ProxyServer(ctx, caDir);
                server.listeners().get(0).port = port;
                server.startAll();
                try (Socket c = new Socket()) {
                    c.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 5000);
                    c.setSoTimeout(5000);
                    c.getOutputStream().write(bytes("POST http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"));
                    c.getOutputStream().flush();
                    String resp = new String(c.getInputStream().readNBytes(200), StandardCharsets.ISO_8859_1);
                    Expect.isTrue(resp.startsWith("HTTP/1.1 400 Bad Request"), "proxy returned 400 Bad Request, got: " + resp);
                } finally {
                    server.stopAll();
                }
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("decodeBody rejects stacked Content-Encoding chains above MAX_ENCODING_LAYERS", () -> {
            try {
                byte[] gz = gzip(bytes("hello"));
                for (int i = 1; i < ResourceBudgets.MAX_ENCODING_LAYERS + 1; i++) gz = gzip(gz);
                String chain = String.join(", ", java.util.Collections.nCopies(ResourceBudgets.MAX_ENCODING_LAYERS + 1, "gzip"));
                boolean tooMany = false;
                try { HttpClient.decodeBody(chain, gz, 1024 * 1024); }
                catch (HttpClient.BodyTooLarge expected) { tooMany = true; }
                Expect.isTrue(tooMany, "stacked encodings beyond MAX_ENCODING_LAYERS refused");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("ProjectStore.inflate rejects inputs exceeding unpackLimit without int overflow or large preallocation", () -> {
            long prev = ProjectStore.unpackLimit;
            ProjectStore.unpackLimit = 1024;
            try {
                byte[] zeros = new byte[4096];
                byte[] packed = ProjectStore.deflate(zeros);
                var mx = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
                long before = mx.getCurrentThreadAllocatedBytes();
                boolean refused = false;
                try { ProjectStore.inflate(packed); }
                catch (IOException expected) { refused = true; }
                long alloc = mx.getCurrentThreadAllocatedBytes() - before;
                Expect.isTrue(refused, "inflate past unpackLimit refused");
                Expect.isTrue(alloc < 256 * 1024, "bounded allocation on inflate refusal (" + alloc + " bytes)");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally { ProjectStore.unpackLimit = prev; }
        });

        Harness.test("StateIO.readV6 refuses zip path traversal, excess entries, and expanded-byte bombs", () -> {
            Field limitField = null;
            try {
                Path tmpDir = Files.createTempDirectory("ax-res-v6-");
                tmpDir.toFile().deleteOnExit();
                limitField = StateIO.class.getDeclaredField("v6ExpandedLimitBytes");
                limitField.setAccessible(true);

                // Valid serialized payload inside "state"
                ByteArrayOutputStream objBytes = new ByteArrayOutputStream();
                try (ObjectOutputStream oos = new ObjectOutputStream(objBytes)) {
                    oos.writeInt(6);
                    oos.writeObject(new java.util.ArrayList<>()); // entries
                    oos.writeObject(new Scope());                  // scope
                    oos.writeObject(new java.util.HashMap<>());    // settings
                    oos.writeObject(null);                         // session
                    oos.writeObject(null);                         // reserved legacy slot
                    oos.writeObject(null);                         // issues
                    oos.writeObject(null);                         // toolStates
                    oos.writeObject(null);                         // tasks
                }

                // 1) Entry-count limit (> MAX_V6_ARCHIVE_ENTRIES)
                Path tooManyEntries = tmpDir.resolve("many.osuite");
                try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(tooManyEntries))) {
                    zos.putNextEntry(new ZipEntry("state"));
                    zos.write(objBytes.toByteArray());
                    zos.closeEntry();
                    for (int i = 0; i < ResourceBudgets.MAX_V6_ARCHIVE_ENTRIES + 2; i++) {
                        zos.putNextEntry(new ZipEntry("e" + i));
                        zos.write('a');
                        zos.closeEntry();
                    }
                }
                boolean threwCount = false;
                try { invokeRestoreV6(new SuiteContext(), tooManyEntries.toFile(), StateIO.OpenMode.DATA_ONLY); }
                catch (Exception expected) { threwCount = true; }
                Expect.isTrue(threwCount, "v6 archive exceeding MAX_V6_ARCHIVE_ENTRIES refused");

                // 2) Path traversal entry
                Path traversal = tmpDir.resolve("trav.osuite");
                try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(traversal))) {
                    zos.putNextEntry(new ZipEntry("../escape"));
                    zos.write(objBytes.toByteArray());
                    zos.closeEntry();
                }
                boolean threwTrav = false;
                try { invokeRestoreV6(new SuiteContext(), traversal.toFile(), StateIO.OpenMode.DATA_ONLY); }
                catch (Exception expected) { threwTrav = true; }
                Expect.isTrue(threwTrav, "v6 archive with path traversal entry refused");

                // 3) Expanded size bomb under bounded limit
                limitField.setLong(null, 4096L);
                Path bomb = tmpDir.resolve("bomb.osuite");
                try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(bomb))) {
                    zos.putNextEntry(new ZipEntry("state"));
                    zos.write(new byte[32768]);
                    zos.closeEntry();
                }
                boolean threwBomb = false;
                try { invokeRestoreV6(new SuiteContext(), bomb.toFile(), StateIO.OpenMode.DATA_ONLY); }
                catch (Exception expected) { threwBomb = true; }
                Expect.isTrue(threwBomb, "v6 expanded size beyond limit refused");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally {
                if (limitField != null) try { limitField.setLong(null, 0L); } catch (Exception ignored) {}
            }
        });

        Harness.test("BrowserInstaller.unzipBounded enforces entry/size bounds and cleans partial extraction on failure", () -> {
            try {
                Path tmpDir = Files.createTempDirectory("ax-res-unzip-");
                tmpDir.toFile().deleteOnExit();
                Path zip = tmpDir.resolve("over-bytes.zip");
                try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
                    zos.putNextEntry(new ZipEntry("first.txt"));
                    zos.write(new byte[512]);
                    zos.closeEntry();
                    zos.putNextEntry(new ZipEntry("second.txt"));
                    zos.write(new byte[1024]);
                    zos.closeEntry();
                }
                Path dest = tmpDir.resolve("extracted");
                boolean refused = false;
                try { invokeUnzipBounded(zip, dest, 10, 1000L); }
                catch (IOException expected) { refused = true; }
                Expect.isTrue(refused, "browser archive past expanded byte limit refused");
                Expect.isFalse(Files.exists(dest), "partial extraction directory cleaned up on failure");

                // Valid archive within limits succeeds
                Path okDest = tmpDir.resolve("ok");
                invokeUnzipBounded(zip, okDest, 10, 2048L);
                Expect.isTrue(Files.exists(okDest.resolve("second.txt")), "archive within limits unpacked cleanly");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("RestApi reads exactly one bounded HTTP request and rejects invalid framing", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            RestApi api = ctx.restApi();
            s.set(RestApi.URL, "http://127.0.0.1:0");
            s.set(RestApi.NO_KEY, "true");
            s.set(RestApi.RUNNING, "true");
            try {
                int port = api.port();
                String authority = "127.0.0.1:" + port;
                // A normal HTTP client waits for a response without closing its write side.
                for (String request : java.util.List.of("GET /v0.1/ HTTP/1.1\r\nHost: " + authority + "\r\n\r\n",
                        "GET /v0.1/history HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: 0\r\n\r\n",
                        "GET /v0.1/history HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: 2\r\n\r\n{}")) {
                    try (Socket sock = new Socket("127.0.0.1", port)) {
                        sock.setSoTimeout(2000);
                        sock.getOutputStream().write(bytes(request));
                        String resp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                        Expect.isTrue(resp.startsWith("HTTP/1.1 200"), "REST should reply before EOF: " + resp);
                    }
                }
                try (Socket sock = new Socket("127.0.0.1", port)) {
                    sock.setSoTimeout(5000);
                    sock.getOutputStream().write(bytes("POST /v0.1/scan HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: 3\r\n\r\n{}"));
                    sock.shutdownOutput();
                    String resp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                    Expect.isTrue(resp.startsWith("HTTP/1.1 400"), "REST should reject an incomplete body: " + resp);
                }
                // 1) Oversize REST header (> MAX_REST_HEADER_BYTES) -> 431
                byte[] bigHdr = new byte[ResourceBudgets.MAX_REST_HEADER_BYTES + 128];
                Arrays.fill(bigHdr, (byte) 'a');
                try (Socket sock = new Socket("127.0.0.1", port)) {
                    sock.setSoTimeout(5000);
                    OutputStream os = sock.getOutputStream();
                    os.write(Bytes.concat(bytes("GET /v0.1/ HTTP/1.1\r\nHost: " + authority + "\r\nX-Pad: "), bigHdr, bytes("\r\n\r\n")));
                    os.flush();
                    String resp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                    Expect.isTrue(resp.startsWith("HTTP/1.1 431"), "REST API returns 431 on oversized headers: " + resp);
                }
                // 2) Body claiming > MAX_REST_BODY_BYTES -> 413 immediately without reading huge stream
                try (Socket sock = new Socket("127.0.0.1", port)) {
                    sock.setSoTimeout(5000);
                    OutputStream os = sock.getOutputStream();
                    os.write(bytes("POST /v0.1/scan HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: "
                            + (ResourceBudgets.MAX_REST_BODY_BYTES + 1L) + "\r\n\r\n"));
                    os.flush();
                    String resp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                    Expect.isTrue(resp.startsWith("HTTP/1.1 413"), "REST API returns 413 before reading oversized body: " + resp);
                }
                // 3) Conflicting Content-Length -> 400
                try (Socket sock = new Socket("127.0.0.1", port)) {
                    sock.setSoTimeout(5000);
                    OutputStream os = sock.getOutputStream();
                    os.write(bytes("POST /v0.1/scan HTTP/1.1\r\nHost: " + authority + "\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}"));
                    os.flush();
                    String resp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
                    Expect.isTrue(resp.startsWith("HTTP/1.1 400"), "REST API returns 400 on conflicting CL: " + resp);
                }
            } catch (Exception e) { throw new RuntimeException(e); }
            finally {
                s.set(RestApi.RUNNING, "false");
                s.remove(RestApi.RUNNING);
                s.remove(RestApi.URL);
                s.remove(RestApi.NO_KEY);
            }
        });

        Harness.test("Http2Client surfaces header-count overflow fail-closed via loopback h2c", () -> {
            final var clientDone = new java.util.concurrent.CountDownLatch(1);
            try (ServerSocket h2 = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
                h2.setSoTimeout(5000);
                Thread srv = new Thread(() -> {
                    try (Socket c = h2.accept()) {
                        c.setSoTimeout(5000);
                        InputStream in = c.getInputStream();
                        OutputStream out = c.getOutputStream();
                        // Consume HTTP/1.1 h2c Upgrade request headers cleanly
                        ByteArrayOutputStream upgradeReq = new ByteArrayOutputStream();
                        int prev3 = 0, prev2 = 0, prev1 = 0, b;
                        while ((b = in.read()) >= 0) {
                            upgradeReq.write(b);
                            if (prev3 == '\r' && prev2 == '\n' && prev1 == '\r' && b == '\n') break;
                            prev3 = prev2; prev2 = prev1; prev1 = b;
                        }
                        if (Bytes.str(upgradeReq.toByteArray()).contains("Upgrade: h2c")) {
                            out.write(bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"));
                            out.flush();
                        }
                        // Consume 24-byte HTTP/2 client connection preface
                        in.readNBytes(24);
                        // Send empty server SETTINGS frame (len=0, type=4, flags=0, stream=0)
                        out.write(new byte[]{0, 0, 0, 4, 0, 0, 0, 0, 0});
                        out.flush();
                        // Read client SETTINGS and send SETTINGS ACK
                        byte[] clientSettingsHdr = in.readNBytes(9);
                        if (clientSettingsHdr.length == 9) {
                            int csLen = ((clientSettingsHdr[0] & 0xFF) << 16) | ((clientSettingsHdr[1] & 0xFF) << 8) | (clientSettingsHdr[2] & 0xFF);
                            in.readNBytes(csLen);
                            out.write(new byte[]{0, 0, 0, 4, 1, 0, 0, 0, 0});
                            out.flush();
                        }
                        // Build HEADERS payload with 515 literal header fields (:status 200 + 515 headers) on stream 1
                        ByteArrayOutputStream hpack = new ByteArrayOutputStream();
                        hpack.write(0x88); // indexed :status 200
                        for (int i = 0; i < ResourceBudgets.MAX_HTTP_HEADER_COUNT + 3; i++) {
                            byte[] name = bytes("x-h-" + i);
                            byte[] val = bytes("v");
                            hpack.write(0x00); // literal without indexing, new name
                            hpack.write(name.length);
                            hpack.write(name);
                            hpack.write(val.length);
                            hpack.write(val);
                        }
                        byte[] hp = hpack.toByteArray();
                        // Stream 1 carries the upgraded GET response directly in h2c 101 mode
                        out.write(new byte[]{
                                (byte) ((hp.length >>> 16) & 0xFF),
                                (byte) ((hp.length >>> 8) & 0xFF),
                                (byte) (hp.length & 0xFF),
                                1, 5, 0, 0, 0, 1
                        });
                        out.write(hp);
                        out.flush();
                        clientDone.await(3, java.util.concurrent.TimeUnit.SECONDS);
                    } catch (Exception ignored) {}
                });
                srv.setDaemon(true);
                srv.start();

                HttpService svc = new HttpService("127.0.0.1", h2.getLocalPort(), false);
                HttpMessage req = new HttpMessage(bytes("GET /h2test HTTP/1.1\r\nHost: 127.0.0.1:" + h2.getLocalPort() + "\r\n\r\n"));
                HttpClient.Options opt = new HttpClient.Options();
                opt.mode = HttpMode.HTTP_2;
                HttpClient.Result res = Http2Client.send(svc, req, opt);
                Expect.isFalse(res.ok(), "HTTP/2 response with >512 header fields rejected fail-closed");
                Expect.isTrue(res.error.contains("header field count"), "diagnostic explains limit: " + res.error);
            } catch (Exception e) { throw new RuntimeException(e); }
            finally { clientDone.countDown(); }
        });

        Harness.test("bounded synthetic workload keeps heap and temporary disk footprint bounded", () -> {
            Path workTmp = null;
            try {
                workTmp = Files.createTempDirectory("ax-res-bench-");
                Runtime rt = Runtime.getRuntime();
                System.gc();
                long baseUsed = rt.totalMemory() - rt.freeMemory();
                long peakUsed = baseUsed;
                var mx = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
                long allocStart = mx.getCurrentThreadAllocatedBytes();

                Path storePath = workTmp.resolve("bench.store");
                ProjectStore store = new ProjectStore(storePath, 1 << 20);
                byte[] samplePayload = new byte[16 * 1024];
                Arrays.fill(samplePayload, (byte) 'B');
                byte[] gz = gzip(samplePayload);
                byte[] chunkedWire = Bytes.concat(
                        bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                                + Integer.toHexString(gz.length) + "\r\n"),
                        gz,
                        bytes("\r\n0\r\n\r\n"));
                for (int i = 0; i < 40; i++) {
                    byte[] raw = HttpClient.readResponse(new ByteArrayInputStream(chunkedWire), "GET", null, -1, new boolean[2], false);
                    HttpMessage m = new HttpMessage(raw);
                    HttpClient.unpack(m);
                    Expect.equal(m.body().length, samplePayload.length, "decoded payload round-trip #" + i);
                    store.append(ProjectStore.BODY, m.raw());
                    long used = rt.totalMemory() - rt.freeMemory();
                    if (used > peakUsed) peakUsed = used;
                }
                store.close();
                long storeBytes = Files.size(storePath);
                long allocBytes = mx.getCurrentThreadAllocatedBytes() - allocStart;
                long peakDelta = Math.max(0L, peakUsed - baseUsed);
                System.out.printf("AX-RESOURCE-01_METRICS: messages=40 payloadEachBytes=%d storeDiskBytes=%d peakHeapDeltaBytes=%d threadAllocBytes=%d%n",
                        samplePayload.length, storeBytes, peakDelta, allocBytes);
                Expect.isTrue(storeBytes < (2L << 20), "compressed ProjectStore remains compact (" + storeBytes + " bytes)");
                Expect.isTrue(peakDelta < (64L << 20), "heap growth stays well within 64 MiB (" + peakDelta + " bytes)");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally {
                if (workTmp != null) {
                    try (var walk = Files.walk(workTmp)) {
                        for (Path p : (Iterable<Path>) walk.sorted(java.util.Comparator.reverseOrder())::iterator) {
                            Files.deleteIfExists(p);
                        }
                    } catch (IOException ignored) {}
                }
            }
        });
    }
}
