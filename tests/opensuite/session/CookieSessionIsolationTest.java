package opensuite.session;

import opensuite.core.Bytes;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.PlatformAuth;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsPolicy;
import opensuite.ui.StateIO;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Targeted security and isolation verification for AX-COOKIE-02:
 * cookie domain/path/prefix/expiration/deletion/size rules, redirect
 * credential and cookie isolation, PlatformAuth origin/epoch scoping,
 * project-transition isolation, confidentiality canaries, and concurrency.
 */
public final class CookieSessionIsolationTest {

    public static void main(String[] args) {
        new CookieSessionIsolationTest().run();
        System.exit(Harness.report());
    }

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.ISO_8859_1); }

    private static HttpMessage resp(String raw) {
        return new HttpMessage(bytes(raw.replace("\n", "\r\n")));
    }

    private static HttpMessage req(String method, String path, String hostHeader, String extraHeaders) {
        return new HttpMessage(bytes(method + " " + path + " HTTP/1.1\r\nHost: " + hostHeader + "\r\n"
                + (extraHeaders == null ? "" : extraHeaders) + "\r\n"));
    }

    public void run() {
        Harness.suite("cookie, session and auth isolation (AX-COOKIE-02)");

        Harness.test("empty-domain Cookie fails closed and normalized key distinguishes hostOnly vs domain cookies", () -> {
            Cookie wild = new Cookie("sid", "secret", "", "/", false, 0);
            Expect.isFalse(wild.matches(new HttpService("victim.test", 80, false), "/"),
                    "empty-domain Cookie object never matches any host");

            CookieJar jar = new CookieJar();
            jar.set(wild);
            Expect.equal(jar.size(), 0, "empty-domain cookie rejected by jar.set");

            HttpService host = new HttpService("app.example.test", 443, true);
            jar.updateFrom(host, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: dup=hostval; Path=/\n"
                    + "Set-Cookie: dup=domval; Domain=app.example.test; Path=/\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 2, "distinct key preserves hostOnly vs domain-scoped entries");
        });

        Harness.test("Max-Age=0, negative Max-Age, past Expires, and precedence delete cookies cleanly", () -> {
            CookieJar jar = new CookieJar();
            HttpService svc = new HttpService("app.test", 443, true);
            jar.updateFrom(svc, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: a=1; Path=/\nSet-Cookie: b=2; Path=/\n"
                    + "Set-Cookie: c=3; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 3, "Max-Age overrides older Expires per RFC 6265");

            jar.updateFrom(svc, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: a=gone; Max-Age=0; Path=/\n"
                    + "Set-Cookie: b=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/\n"
                    + "Set-Cookie: c=gone; Expires=Wed, 01 Jan 2099 00:00:00 GMT; Max-Age=-5; Path=/\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 0, "all three deleted immediately");
            Expect.isNull(jar.headerFor(svc, req("GET", "/", "app.test", null), null), "no deleted cookies sent");

            // Huge Max-Age clamps safely without integer overflow to negative
            jar.updateFrom(svc, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: stay=ok; Max-Age=99999999999999999; Path=/\n\n"));
            Expect.equal(jar.size(), 1, "huge positive Max-Age stays unexpired");
        });

        Harness.test("__Host- and __Secure- prefixes, HttpOnly summary, public-suffix & IP domain limits", () -> {
            CookieJar jar = new CookieJar();
            HttpService http = new HttpService("app.test", 80, false);
            HttpService https = new HttpService("app.test", 443, true);

            // __Secure- and __Host- rejected over HTTP or missing invariants
            jar.updateFrom(http, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: __Secure-s=1; Secure\n"
                    + "Set-Cookie: __Host-h=1; Secure; Path=/\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 0, "prefix cookies rejected over insecure http");

            jar.updateFrom(https, "/", resp("HTTP/1.1 200 OK\n"
                    + "Set-Cookie: __Host-bad1=1; Secure; Domain=app.test; Path=/\n"
                    + "Set-Cookie: __Host-bad2=1; Secure; Path=/sub\n"
                    + "Set-Cookie: __Secure-bad=1; Path=/\n"
                    + "Set-Cookie: __Host-good=ok; Secure; Path=/; HttpOnly\n"
                    + "Set-Cookie: __Secure-good=ok2; Secure; Domain=app.test; Path=/\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 2, "only valid __Host- and __Secure- cookies accepted");

            Cookie hostCookie = jar.all().stream().filter(c -> c.name.equals("__Host-good")).findFirst().orElseThrow();
            Cookie.AttributeSummary summary = hostCookie.attributeSummary();
            Expect.isTrue(summary.secure() && summary.httpOnly() && summary.hostOnly() && !summary.hasExplicitDomain(),
                    "AttributeSummary records HttpOnly/Secure/hostOnly");
            Expect.isFalse(summary.toString().contains("ok") || summary.toString().contains("__Host-good"),
                    "AttributeSummary exposes no cookie name or value");

            // Conservative 2-label public-suffix & IP address refusal
            jar.updateFrom(new HttpService("sub.co.uk", 443, true), "/",
                    resp("HTTP/1.1 200 OK\nSet-Cookie: ps=bad; Domain=co.uk; Path=/\nContent-Length: 0\n\n"));
            jar.updateFrom(new HttpService("127.0.0.1", 8080, false), "/",
                    resp("HTTP/1.1 200 OK\nSet-Cookie: ip=bad; Domain=0.0.1; Path=/\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 2, "conservative multi-label public suffix and IP parent domain rejected");
        });

        Harness.test("longest path ordering, default path fallback, CR/LF rejection, and jar size bound", () -> {
            CookieJar jar = new CookieJar();
            HttpService svc = new HttpService("app.test", 443, true);
            jar.updateFrom(svc, "/portal/area/page", resp("HTTP/1.1 200 OK\n"
                    + "Set-Cookie: k=root; Path=/\n"
                    + "Set-Cookie: k=area; Path=/portal/area\n"
                    + "Set-Cookie: def=v; Path=invalid-no-slash\n"
                    + "Set-Cookie: bad=a\rb\n"
                    + "Set-Cookie: novalue_equals\nContent-Length: 0\n\n"));
            Expect.equal(jar.size(), 3, "malformed and CR/LF cookies rejected, invalid Path falls back to default path");
            String hdr = jar.headerFor(svc, req("GET", "/portal/area/sub", "app.test", null), null);
            Expect.isTrue(hdr.contains("def=v") && hdr.contains("k="), "valid cookies emitted: " + hdr);
            // Shortest path applied last? RFC 6265 orders longest-path first; headerFor merges longest first, wait:
            // When two cookies share name k, CookieJar map puts Path=/portal/area first if sorted longest-first, then Path=/ overwrites!
            // Verify longest-path vs distinct names order explicitly:
            CookieJar orderJar = new CookieJar();
            orderJar.updateFrom(svc, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: a=1; Path=/\nSet-Cookie: b=2; Path=/app/sub\n\n"));
            String ordered = orderJar.headerFor(svc, req("GET", "/app/sub/x", "app.test", null), null);
            Expect.equal(ordered, "b=2; a=1", "longer path precedes shorter path per RFC 6265 §5.4");

            // Capacity cap
            CookieJar capped = new CookieJar();
            for (int i = 0; i < CookieJar.MAX_COOKIES + 25; i++) {
                capped.set(new Cookie("c" + i, "v", "bounded.test", "/", false, 0));
            }
            Expect.equal(capped.size(), CookieJar.MAX_COOKIES, "CookieJar enforces MAX_COOKIES cap");
        });

        Harness.test("redirects isolate paths/schemes, process Set-Cookie deletions, and block non-HTTP schemes", () -> {
            try {
                List<String> seen = Collections.synchronizedList(new ArrayList<>());
                try (ServerSocket srv = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
                    srv.setSoTimeout(5000);
                    Thread t = new Thread(() -> {
                        while (!srv.isClosed()) {
                            try (Socket s = srv.accept()) {
                                byte[] buf = new byte[4096];
                                int n = s.getInputStream().read(buf);
                                String r = new String(buf, 0, Math.max(0, n), StandardCharsets.ISO_8859_1);
                                seen.add(r);
                                OutputStream out = s.getOutputStream();
                                if (r.startsWith("GET /step1 ")) {
                                    out.write(bytes("HTTP/1.1 302 Found\r\nLocation: /public\r\n"
                                            + "Set-Cookie: admin=secret; Path=/admin\r\n"
                                            + "Set-Cookie: dropme=; Max-Age=0; Path=/\r\n"
                                            + "Set-Cookie: ok=yes; Path=/\r\nContent-Length: 0\r\n\r\n"));
                                } else if (r.startsWith("GET /badscheme ")) {
                                    out.write(bytes("HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\n\r\n"));
                                } else if (r.startsWith("GET /userinfo ")) {
                                    out.write(bytes("HTTP/1.1 302 Found\r\nLocation: http://user:pass@127.0.0.1:"
                                            + srv.getLocalPort() + "/public\r\nContent-Length: 0\r\n\r\n"));
                                } else {
                                    out.write(bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
                                }
                                out.flush();
                            } catch (IOException ignored) {}
                        }
                    });
                    t.setDaemon(true);
                    t.start();

                    HttpService svc = new HttpService("127.0.0.1", srv.getLocalPort(), false);
                    HttpClient client = new HttpClient();

                    // 1) Redirect cookie path + Max-Age=0 deletion
                    HttpClient.Options opt = new HttpClient.Options();
                    opt.followRedirects = true;
                    opt.cookiesInRedirects = true;
                    HttpClient.Result res = client.send(svc, req("GET", "/step1",
                            "127.0.0.1:" + srv.getLocalPort(), "Cookie: dropme=stale; keep=1\r\n"), opt);
                    Expect.isTrue(res.ok() && res.redirectsFollowed == 1, "redirect followed cleanly");
                    String second = seen.get(1);
                    Expect.isFalse(second.contains("admin=secret"), "Path=/admin cookie not forwarded to /public redirect");
                    Expect.isFalse(second.contains("dropme="), "Max-Age=0 deleted existing cookie on redirect");
                    Expect.isTrue(second.contains("ok=yes") && second.contains("keep=1"), "matching cookies forwarded");

                    // 2) file:// and user:pass@ redirect targets refused cleanly
                    seen.clear();
                    HttpClient.Result badScheme = client.send(svc, req("GET", "/badscheme",
                            "127.0.0.1:" + srv.getLocalPort(), null), opt);
                    Expect.equal(badScheme.redirectsFollowed, 0, "file:// redirect blocked");
                    HttpClient.Result userInfo = client.send(svc, req("GET", "/userinfo",
                            "127.0.0.1:" + srv.getLocalPort(), null), opt);
                    Expect.equal(userInfo.redirectsFollowed, 0, "user:pass@ redirect URL blocked");
                }
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("PlatformAuth isolates prompted cache by origin and clears across project close", () -> {
            SuiteContext ctx = new SuiteContext();
            ctx.settings().setBool(PlatformAuth.ON, true);
            ctx.settings().setBool(PlatformAuth.PROMPT, true);
            AtomicInteger promptCount = new AtomicInteger();
            PlatformAuth.setPrompter((host, schemes) -> {
                int idx = promptCount.incrementAndGet();
                return new PlatformAuth.Login("Basic", "u" + idx, "CANARY_PW_" + idx, "", "");
            });
            try (ServerSocket s1 = new ServerSocket(0, 4, InetAddress.getLoopbackAddress());
                 ServerSocket s2 = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
                serve401OnceThen200(s1, "Basic " + java.util.Base64.getEncoder().encodeToString(bytes("u1:CANARY_PW_1")));
                serve401OnceThen200(s2, "Basic " + java.util.Base64.getEncoder().encodeToString(bytes("u2:CANARY_PW_2")));

                HttpClient client = new HttpClient();
                HttpClient.Options opt = new HttpClient.Options();
                HttpClient.Result r1 = client.send(new HttpService("127.0.0.1", s1.getLocalPort(), false),
                        req("GET", "/a", "127.0.0.1:" + s1.getLocalPort(), null), opt);
                Expect.isTrue(r1.ok() && r1.response.statusCode() == 200, "origin 1 authenticated");

                // Different port on SAME host 127.0.0.1 must prompt separately (origin-scoped cache)
                HttpClient.Result r2 = client.send(new HttpService("127.0.0.1", s2.getLocalPort(), false),
                        req("GET", "/b", "127.0.0.1:" + s2.getLocalPort(), null), opt);
                Expect.isTrue(r2.ok() && r2.response.statusCode() == 200, "origin 2 prompted separately: " + r2.error);
                Expect.equal(promptCount.get(), 2, "two distinct origins prompted independently");

                // Manual Authorization header must be preserved (PlatformAuth must not prompt or overwrite it)
                int promptsBefore = promptCount.get();
                HttpMessage manual = req("GET", "/manual", "127.0.0.1:" + s1.getLocalPort(),
                        "Authorization: Bearer MANUAL_CANARY_TOK\r\n");
                HttpClient.Result manualRes = client.send(new HttpService("127.0.0.1", s1.getLocalPort(), false), manual, opt);
                Expect.equal(manualRes.response.statusCode(), 401, "manual request keeps its own 401 without auto-overwrite");
                Expect.equal(promptCount.get(), promptsBefore, "PlatformAuth did not prompt when manual Authorization was supplied");

                // Project close invalidates PlatformAuth session cache
                StateIO.closeProject(ctx);
                Expect.equal(ctx.sessions().jar().size(), 0, "project close cleared cookie jar");
            } catch (Exception e) { throw new RuntimeException(e); }
            finally {
                PlatformAuth.setPrompter(null);
                PlatformAuth.clearSessionCache();
            }
        });

        Harness.test("project transition blocks in-flight stale response from leaking cookies into new generation", () -> {
            SuiteContext ctx = new SuiteContext();
            SessionManager sm = ctx.sessions();
            ctx.settings().set(SessionManager.jarKey("repeater"), "true");
            sm.setTracing(true);

            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch releaseServer = new CountDownLatch(1);
            try (ServerSocket srv = new ServerSocket(0, 2, InetAddress.getLoopbackAddress())) {
                srv.setSoTimeout(5000);
                Thread t = new Thread(() -> {
                    try (Socket c = srv.accept()) {
                        c.getInputStream().read(new byte[2048]);
                        arrived.countDown();
                        releaseServer.await(5, TimeUnit.SECONDS);
                        c.getOutputStream().write(bytes("HTTP/1.1 200 OK\r\nSet-Cookie: leaked=STALE_PROJECT_CANARY; Path=/\r\n"
                                + "Content-Length: 2\r\n\r\nok"));
                        c.getOutputStream().flush();
                    } catch (Exception ignored) {}
                });
                t.setDaemon(true);
                t.start();

                HttpClient.Options opt = new HttpClient.Options();
                opt.session = sm;
                opt.sessionTool = "repeater";
                HttpService svc = new HttpService("127.0.0.1", srv.getLocalPort(), false);
                Thread sender = new Thread(() -> new HttpClient().send(svc, req("GET", "/slow", "127.0.0.1:" + srv.getLocalPort(), null), opt));
                sender.start();

                Expect.isTrue(arrived.await(5, TimeUnit.SECONDS), "request reached server");
                // Transition project BEFORE the slow response arrives!
                ctx.advanceProjectEpoch();
                sm.reset();
                releaseServer.countDown();
                sender.join(5000);

                Expect.equal(sm.jar().size(), 0, "stale response from prior epoch must not write cookie into new project jar");
            } catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("session tracer and config export sanitize synthetic credential canaries + concurrent CookieJar stress", () -> {
            SuiteContext ctx = new SuiteContext();
            SessionManager sm = ctx.sessions();
            sm.setTracing(true);
            SessionRule r = new SessionRule();
            r.name = "all-tools";
            r.useCookieJar = true;
            sm.rules().add(r);
            HttpService svc = new HttpService("canary.test", 443, true);
            sm.jar().set(new Cookie("sid", "CANARY_COOKIE_SECRET_999", "canary.test", "/", true, 0));

            HttpMessage outReq = req("GET", "/app", "canary.test", null);
            sm.beforeSend("scanner", svc, outReq);
            String traceDump = sm.trace().toString();
            Expect.isTrue(traceDump.contains("sid"), "trace keeps cookie name");
            Expect.isFalse(traceDump.contains("CANARY_COOKIE_SECRET_999"), "trace redacts raw cookie value canary");

            // Settings export allowlist excludes auth.* secrets
            Expect.equal(SettingsPolicy.classify(PlatformAuth.ROWS), SettingsPolicy.OwnershipClass.CREDENTIAL_SECRET_REF,
                    "PlatformAuth.ROWS classified as CREDENTIAL_SECRET_REF");
            Map<String, String> settings = new LinkedHashMap<>();
            settings.put(PlatformAuth.ROWS, "true\tcanary.test\tBasic\talice\tCANARY_AUTH_SECRET\t\t");
            settings.put(SessionManager.jarKey("proxy"), "true");
            try {
                Method ps = StateIO.class.getDeclaredMethod("projectSettings", Map.class);
                ps.setAccessible(true);
                @SuppressWarnings("unchecked")
                var exported = (Map<String, String>) ps.invoke(null, settings);
                Expect.isFalse(exported.containsKey(PlatformAuth.ROWS), "platform auth credentials excluded from portable export");
                Expect.equal(exported.get(SessionManager.jarKey("proxy")), "true", "non-secret session flag preserved");
            } catch (Exception e) { throw new RuntimeException(e); }

            // Concurrent jar updates & header generation
            CookieJar jar = new CookieJar();
            AtomicBoolean failed = new AtomicBoolean();
            List<Thread> threads = new ArrayList<>();
            for (int t = 0; t < 4; t++) {
                final int id = t;
                Thread th = new Thread(() -> {
                    try {
                        for (int i = 0; i < 100; i++) {
                            jar.updateFrom(svc, "/", resp("HTTP/1.1 200 OK\nSet-Cookie: k" + id + "_" + (i % 10)
                                    + "=v" + i + "; Secure; Path=/\n\n"));
                            jar.headerFor(svc, outReq, null);
                            jar.all();
                        }
                    } catch (Throwable ex) {
                        failed.set(true);
                    }
                });
                threads.add(th);
                th.start();
            }
            try {
                for (Thread th : threads) th.join(5000);
            } catch (InterruptedException e) { throw new RuntimeException(e); }
            Expect.isFalse(failed.get(), "concurrent CookieJar access remained thread-safe");
        });
    }

    private static void serve401OnceThen200(ServerSocket srv, String expectedAuth) {
        Thread t = new Thread(() -> {
            for (int i = 0; i < 3; i++) {
                try (Socket c = srv.accept()) {
                    byte[] buf = new byte[4096];
                    int n = c.getInputStream().read(buf);
                    String req = new String(buf, 0, Math.max(0, n), StandardCharsets.ISO_8859_1);
                    boolean ok = req.contains("Authorization: " + expectedAuth);
                    String body = ok ? "ok" : "auth";
                    c.getOutputStream().write(bytes((ok
                            ? "HTTP/1.1 200 OK\r\n"
                            : "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\n")
                            + "Connection: close\r\nContent-Length: " + body.length() + "\r\n\r\n" + body));
                    c.getOutputStream().flush();
                } catch (IOException ignored) {}
            }
        });
        t.setDaemon(true);
        t.start();
    }
}
