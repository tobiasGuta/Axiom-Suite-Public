package opensuite.core;

import com.sun.management.ThreadMXBean;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.lang.management.ManagementFactory;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

/**
 * Verifies PERF-03 HttpMessage.startLine() byte-for-byte equivalence against the
 * legacy Bytes.lines(headerText()) implementation, non-caching on raw mutation,
 * and zero-copy absent Content-Type mimeType() classification.
 */
public final class HttpMessageStartLineEquivalenceTest {

    public void run() {
        Harness.suite("HttpMessage.startLine & mimeType equivalence (PERF-03)");

        Harness.test("startLine matches reference implementation on edge cases and 20,000 random byte arrays", () -> {
            byte[][] edgeCases = new byte[][]{
                    new byte[0],
                    Bytes.bytes("GET / HTTP/1.1"),
                    Bytes.bytes("GET / HTTP/1.1\r"),
                    Bytes.bytes("GET / HTTP/1.1\nHost: a"),
                    Bytes.bytes("GET / HTTP/1.1\r\nHost: a"),
                    Bytes.bytes("GET http://EXAMPLE.TEST:8080/a/b?c=1 HTTP/1.1\r\nHost: example.test\r\n\r\nbody"),
                    Bytes.bytes("\nHost: a"),
                    Bytes.bytes("\r\nHost: a"),
                    Bytes.bytes("GET /a\r\r\nHost: a"),
                    Bytes.bytes("HTTP/1.1 200 OK\n\n\r\nbody"),
                    new byte[]{(byte) 0xFF, (byte) 0x80, ' ', '/', 'x', '\r', '\n', 'b'},
                    new byte[]{'A', '\r', '\n', '\r', '\n', 'B'}
            };
            for (int i = 0; i < edgeCases.length; i++) {
                HttpMessage m = new HttpMessage(edgeCases[i]);
                Expect.equal(m.startLine(), refStartLine(m), "edge case #" + i);
            }

            Random rng = new Random(0x5EED_CAFE_1234L);
            for (int i = 0; i < 20_000; i++) {
                int len = rng.nextInt(96);
                byte[] buf = new byte[len];
                for (int k = 0; k < len; k++) {
                    int r = rng.nextInt(12);
                    if (r == 0) buf[k] = 10;
                    else if (r == 1) buf[k] = 13;
                    else if (r == 2) buf[k] = ' ';
                    else buf[k] = (byte) rng.nextInt(256);
                }
                HttpMessage m = new HttpMessage(buf);
                String actual = m.startLine();
                String expected = refStartLine(m);
                if (!expected.equals(actual)) {
                    throw new AssertionError("mismatch at seed iter " + i + ": expected=<" + expected + "> actual=<" + actual + ">");
                }
            }
        });

        Harness.test("startLine stays isolated from raw() aliases and updates immediately on setRaw()", () -> {
            byte[] raw = Bytes.bytes("GET /first HTTP/1.1\r\nHost: a.test\r\n\r\n");
            HttpMessage m = new HttpMessage(raw);
            Expect.equal(m.startLine(), "GET /first HTTP/1.1", "initial startLine");
            raw[5] = 's';
            raw[6] = 'e';
            raw[7] = 'c';
            raw[8] = 'o';
            raw[9] = 'n';
            Expect.equal(m.startLine(), "GET /first HTTP/1.1", "constructor byte[] alias cannot mutate HttpMessage");
            byte[] copy = m.raw();
            copy[5] = 'x';
            Expect.equal(m.startLine(), "GET /first HTTP/1.1", "raw() defensive copy cannot mutate HttpMessage");
            m.setRaw(Bytes.bytes("POST /third HTTP/1.1\r\n\r\n"));
            Expect.equal(m.startLine(), "POST /third HTTP/1.1", "reflects setRaw()");
        });

        Harness.test("mimeType without Content-Type classifies accurately with zero full-body copy", () -> {
            byte[] bigText = new byte[128 + 2 * 1024 * 1024];
            byte[] hdr = Bytes.bytes("HTTP/1.1 200 OK\r\n\r\n");
            System.arraycopy(hdr, 0, bigText, 0, hdr.length);
            Arrays.fill(bigText, hdr.length, bigText.length, (byte) 'A');
            HttpMessage textMsg = new HttpMessage(bigText);
            Expect.equal(textMsg.mimeType(), "other text", "printable prefix classified as other text");

            byte[] bigBin = bigText.clone();
            bigBin[hdr.length + 100] = (byte) 0x01;
            HttpMessage binMsg = new HttpMessage(bigBin);
            Expect.equal(binMsg.mimeType(), "other binary", "non-printable byte within 256 classified as other binary");

            byte[] lateBin = bigText.clone();
            lateBin[hdr.length + 300] = (byte) 0x01;
            Expect.equal(new HttpMessage(lateBin).mimeType(), "other text", "only first 256 body bytes checked");

            Expect.equal(new HttpMessage(Bytes.bytes("HTTP/1.1 204 No Content\r\n\r\n")).mimeType(), "", "empty body returns empty mime");

            // Warm up & measure allocation for mimeType() on 2 MiB body
            for (int i = 0; i < 5; i++) textMsg.mimeType();
            ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
            long a0 = tmx.getCurrentThreadAllocatedBytes();
            for (int i = 0; i < 100; i++) textMsg.mimeType();
            long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
            Expect.isTrue(da < 64 * 1024, "100 mimeType() calls on 2 MiB body do not copy body (alloc=" + da + ")");
        });
    }

    private static String refStartLine(HttpMessage m) {
        List<String> l = Bytes.lines(m.headerText());
        return l.isEmpty() ? "" : l.get(0);
    }
}
