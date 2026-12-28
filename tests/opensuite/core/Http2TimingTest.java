package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** A single local exchange with separate response header and body frames. */
public final class Http2TimingTest {
    public void run() {
        Harness.suite("HTTP response diagnostics");
        Harness.test("HTTP/2 headers are measured separately from body completion and first byte", () -> {
            var done = new CountDownLatch(1);
            try (var server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                server.setSoTimeout(5000);
                var fixture = java.util.concurrent.CompletableFuture.runAsync(() -> {
                    try (var socket = server.accept()) {
                        socket.setSoTimeout(5000);
                        var in = socket.getInputStream();
                        var out = socket.getOutputStream();
                        int tail = 0;
                        while (tail != 0x0d0a0d0a) {
                            int b = in.read();
                            if (b < 0) throw new java.io.EOFException();
                            tail = (tail << 8) | b;
                        }
                        out.write(Bytes.bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"));
                        out.flush();
                        in.readNBytes(24); // connection preface
                        out.write(new byte[]{0,0,0,4,0,0,0,0,0}); // SETTINGS
                        out.write(new byte[]{0,0,1,1,4,0,0,0,1,(byte)0x88}); // HEADERS, status 200
                        out.flush();
                        Thread.sleep(150);
                        out.write(new byte[]{0,0,1,0,1,0,0,0,1,'x'}); // final DATA
                        out.flush();
                        done.await(5, TimeUnit.SECONDS);
                    } catch (Exception e) { throw new RuntimeException(e); }
                });
                var options = new HttpClient.Options();
                options.mode = HttpMode.HTTP_2;
                options.h2Reuse = false;
                options.readTimeoutMs = 4000;
                var svc = new HttpService("127.0.0.1", server.getLocalPort(), false);
                var req = new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
                var result = new HttpClient().send(svc, req, options);
                done.countDown();
                fixture.get(6, TimeUnit.SECONDS);
                Expect.isTrue(result.ok(), "local exchange " + result.error);
                Expect.equal(result.responseProtocol, "HTTP/2", "negotiated version");
                Expect.isTrue(result.headersMillis >= 0 && result.headersMillis < result.millis, "headers before completion");
                Expect.equal(result.firstByteMillis, -1L, "no invented wire timing");
                Expect.equal(result.sentAt, 0L, "no invented write timestamp");
            } catch (Exception e) { throw new AssertionError(e); }
            finally { done.countDown(); }
        });
    }
}
