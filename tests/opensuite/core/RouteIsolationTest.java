package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Synthetic offline qualification for AX-ROUTE-01:
 * explicit routing, fail-closed upstream failures, HTTP/1 vs HTTP/2 parity,
 * SOCKS and HTTP proxy credential isolation, policy-change invalidation,
 * and confidentiality-safe diagnostics.
 */
public final class RouteIsolationTest {

    public void run() {
        Harness.suite("AX-ROUTE-01 routing and credential isolation");

        Harness.test("authorized HTTP CONNECT and SOCKS5 proxies route traffic with expected credentials", () -> {
            try (MockTarget target = new MockTarget("ok-target");
                 MockConnectProxy httpProxy = new MockConnectProxy(target.port(), "proxyUser", "proxyPass");
                 MockSocks5Proxy socksProxy = new MockSocks5Proxy(target.port(), "socksUser", "socksPass", true)) {
                UpstreamProxy hp = new UpstreamProxy();
                hp.type = UpstreamProxy.Type.HTTP;
                hp.host = "127.0.0.1";
                hp.port = httpProxy.port();
                hp.user = "proxyUser";
                hp.pass = "proxyPass";

                HttpClient.setProxyProvider(svc -> svc.host().equals("via-http.test") ? hp : null);
                HttpService svc1 = new HttpService("via-http.test", target.port(), false);
                HttpClient.Result r1 = new HttpClient().send(svc1, getReq("via-http.test"), opts());
                Expect.isTrue(r1.ok(), "HTTP CONNECT proxy succeeds: " + r1.error);
                Expect.equal(httpProxy.connectCount(), 1, "HTTP CONNECT count");
                Expect.isTrue(new String(r1.response.body(), StandardCharsets.UTF_8).equals("ok-target"), "target body via HTTP proxy");

                UpstreamProxy sp = new UpstreamProxy();
                sp.type = UpstreamProxy.Type.SOCKS;
                sp.host = "127.0.0.1";
                sp.port = socksProxy.port();
                sp.user = "socksUser";
                sp.pass = "socksPass";
                HttpClient.setProxyProvider(svc -> svc.host().equals("via-socks.test") ? sp : null);
                HttpService svc2 = new HttpService("via-socks.test", target.port(), false);
                HttpClient.Result r2 = new HttpClient().send(svc2, getReq("via-socks.test"), opts());
                Expect.isTrue(r2.ok(), "SOCKS5 rule succeeds: " + r2.error);
                Expect.equal(socksProxy.seenUsers().size(), 1, "SOCKS5 connection count");
                Expect.equal(socksProxy.seenUsers().get(0), "socksUser:socksPass", "SOCKS5 used rule credentials");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetGlobalRouting(null);
            }
        });

        Harness.test("unreachable or invalid upstream override fails closed without direct fallback", () -> {
            try (MockTarget directTarget = new MockTarget("must-never-reach-direct")) {
                int deadPort = closedLoopbackPort();
                UpstreamProxy down = new UpstreamProxy();
                down.type = UpstreamProxy.Type.HTTP;
                down.host = "127.0.0.1";
                down.port = deadPort;

                HttpService svc = new HttpService("127.0.0.1", directTarget.port(), false);
                HttpClient.Options o = opts();
                o.upstream = down;
                HttpClient.Result r = new HttpClient().send(svc, getReq("127.0.0.1"), o);
                Expect.isFalse(r.ok(), "unreachable opt.upstream must fail");
                Expect.equal(directTarget.hits(), 0, "direct target received zero connections on HTTP override failure");

                // Invalid blank upstream host must also fail closed (never bind loopback via InetSocketAddress("", port)).
                UpstreamProxy blank = new UpstreamProxy();
                blank.type = UpstreamProxy.Type.HTTP;
                blank.host = "   ";
                blank.port = directTarget.port();
                HttpClient.Options oBlank = opts();
                oBlank.upstream = blank;
                HttpClient.Result rBlank = new HttpClient().send(svc, getReq("127.0.0.1"), oBlank);
                Expect.isFalse(rBlank.ok(), "blank opt.upstream host must fail closed");
                Expect.equal(directTarget.hits(), 0, "direct target received zero connections on blank override");

                // Unreachable ProxyProvider rule must also fail closed.
                HttpClient.setProxyProvider(s -> down);
                HttpClient.Result rRule = new HttpClient().send(svc, getReq("127.0.0.1"), opts());
                Expect.isFalse(rRule.ok(), "unreachable ProxyProvider rule must fail closed");
                Expect.equal(directTarget.hits(), 0, "direct target received zero connections on provider failure");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetGlobalRouting(null);
            }
        });

        Harness.test("HTTP/2 paths and probeHttp2 enforce opt.upstream, proxyProvider, SOCKS, DNS override and gate", () -> {
            Settings s = new Settings();
            int[] probed = { 0 };
            ProxySelector prevSelector = ProxySelector.getDefault();
            try (MockTarget directTarget = new MockTarget("direct-must-not-run");
                 MockConnectProxy proxy = new MockConnectProxy(directTarget.port(), null, null)) {
                NetworkConfig.bind(s);
                NetworkConfig.setHttp2Probe(svc -> { probed[0]++; return true; });

                // probeHttp2 must not bypass ProxyProvider, SOCKS, or DNS override.
                UpstreamProxy up = new UpstreamProxy();
                up.host = "127.0.0.1";
                up.port = proxy.port();
                HttpClient.setProxyProvider(svc -> up);
                HttpService tlsTarget = new HttpService("h2-routed.invalid", 443, true);
                Expect.isFalse(NetworkConfig.speaksHttp2(tlsTarget), "speaksHttp2 refuses to probe directly when ProxyProvider routes host");
                Expect.equal(probed[0], 0, "probe was never called for proxied host");

                // opt.upstream with HTTP_2 on HttpClient.send uses proxy, and fails closed when proxy is down.
                HttpClient.setProxyProvider(null);
                int deadPort = closedLoopbackPort();
                UpstreamProxy deadUp = new UpstreamProxy();
                deadUp.host = "127.0.0.1";
                deadUp.port = deadPort;
                HttpClient.Options h2WithUp = opts();
                h2WithUp.mode = HttpMode.HTTP_2;
                h2WithUp.upstream = deadUp;
                HttpService directSvc = new HttpService("127.0.0.1", directTarget.port(), false);
                HttpClient.Result r1 = new HttpClient().send(directSvc, getReq("127.0.0.1"), h2WithUp);
                Expect.isFalse(r1.ok(), "HttpClient HTTP_2 with dead opt.upstream fails closed");
                Expect.equal(directTarget.hits(), 0, "direct target not reached over HTTP/2 override");

                // Direct Http2Client.send honors opt.upstream (routes via proxy or fails closed), DNS override, and gate.
                UpstreamProxy liveUp = new UpstreamProxy();
                liveUp.host = "127.0.0.1";
                liveUp.port = proxy.port();
                HttpClient.Options directH2Up = opts();
                directH2Up.mode = HttpMode.HTTP_2;
                directH2Up.upstream = liveUp;
                HttpClient.Result r2 = Http2Client.send(new HttpService("127.0.0.1", directTarget.port(), false), getReq("127.0.0.1"), directH2Up);
                Expect.isTrue(r2.ok(), "direct Http2Client.send routed through opt.upstream: " + r2.error);
                Expect.equal(proxy.connectCount(), 1, "proxy received CONNECT from direct Http2Client.send");
                Expect.isTrue(r2.note.contains("HTTP/1"), "result explains HTTP/1 routing");

                // DNS override forces direct Http2Client.send onto overridden loopback address via HTTP/1.
                s.set(NetworkConfig.DNS_OVERRIDES, "true\toverride.invalid\t127.0.0.1\n");
                HttpClient.Options h2Dns = opts();
                h2Dns.mode = HttpMode.HTTP_2;
                HttpClient.Result rDns = Http2Client.send(new HttpService("override.invalid", directTarget.port(), false),
                        getReq("override.invalid"), h2Dns);
                Expect.isTrue(rDns.ok(), "direct Http2Client.send followed DNS override: " + rDns.error);
                Expect.equal(rDns.remoteIp, "127.0.0.1", "remoteIp uses overridden address");

                // Gate refusal blocks direct Http2Client.send.
                s.remove(NetworkConfig.DNS_OVERRIDES);
                HttpClient.setGate((svc, req) -> "blocked-by-gate");
                HttpClient.Result rGate = Http2Client.send(directSvc, getReq("127.0.0.1"), opts());
                Expect.isFalse(rGate.ok(), "gate refuses direct Http2Client.send");
                Expect.isTrue(rGate.error.contains("blocked-by-gate"), "gate reason preserved");

                // Http2Client.build sets NO_PROXY so an ambient JVM ProxySelector cannot hijack HTTP/2 sends.
                HttpClient.setGate(null);
                AtomicInteger selectorCalls = new AtomicInteger();
                ProxySelector.setDefault(new ProxySelector() {
                    @Override public List<Proxy> select(URI uri) {
                        selectorCalls.incrementAndGet();
                        return List.of(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", deadPort)));
                    }
                    @Override public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {}
                });
                HttpClient.Options h2Direct = opts();
                h2Direct.mode = HttpMode.HTTP_2;
                h2Direct.h2Reuse = false;
                HttpClient.Result rNoAmbient = Http2Client.send(directSvc, getReq("127.0.0.1"), h2Direct);
                Expect.isTrue(rNoAmbient.ok(), "Http2Client ignores ambient default ProxySelector: " + rNoAmbient.error);
                Expect.equal(selectorCalls.get(), 0, "JVM default ProxySelector never consulted");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                ProxySelector.setDefault(prevSelector);
                NetworkConfig.setHttp2Probe(null);
                resetGlobalRouting(s);
            }
        });

        Harness.test("SOCKS credentials are isolated by host, port, and explicit rule without global fallback", () -> {
            Settings s = new Settings();
            try (MockTarget target = new MockTarget("socks-ok");
                 MockSocks5Proxy globalProxy = new MockSocks5Proxy(target.port(), "globalU", "GLOBAL_SECRET_111", true);
                 MockSocks5Proxy sameHostOtherPortNoAuth = new MockSocks5Proxy(target.port(), "", "", false);
                 MockSocks5Proxy sameHostOtherPortDemandsAuth = new MockSocks5Proxy(target.port(), "otherU", "OTHER_SECRET", true);
                 MockSocks5Proxy ruleOwnCreds = new MockSocks5Proxy(target.port(), "ruleU", "RULE_SECRET_222", true)) {
                NetworkConfig.bind(s);
                s.set(NetworkConfig.SOCKS_HOST, "127.0.0.1");
                s.set(NetworkConfig.SOCKS_PORT, String.valueOf(globalProxy.port()));
                s.set(NetworkConfig.SOCKS_USER, "globalU");
                s.set(NetworkConfig.SOCKS_PASSWORD, "GLOBAL_SECRET_111");
                s.setBool(NetworkConfig.SOCKS_ON, true);

                // socksLogin rejects null/blank host and wrong port.
                Expect.isNull(NetworkConfig.socksLogin(null), "socksLogin(null) fails closed");
                Expect.isNull(NetworkConfig.socksLogin("  "), "socksLogin(blank) fails closed");
                Expect.isNull(NetworkConfig.socksLogin("127.0.0.1", globalProxy.port() + 1), "wrong port rejected");
                Expect.isTrue(NetworkConfig.socksLogin("127.0.0.1", globalProxy.port()) != null, "matching host+port accepted");

                // 1) Explicit anonymous SOCKS rule on 127.0.0.1 at another port succeeds without auth subnegotiation.
                UpstreamProxy anonRule = new UpstreamProxy();
                anonRule.type = UpstreamProxy.Type.SOCKS;
                anonRule.host = "127.0.0.1";
                anonRule.port = sameHostOtherPortNoAuth.port();
                HttpClient.setProxyProvider(svc -> anonRule);
                HttpClient.Result rAnon = new HttpClient().send(new HttpService("a.test", target.port(), false), getReq("a.test"), opts());
                Expect.isTrue(rAnon.ok(), "anonymous SOCKS rule succeeds without creds: " + rAnon.error);
                Expect.equal(sameHostOtherPortNoAuth.seenUsers().size(), 0, "no RFC 1929 credentials sent to NO_AUTH rule");

                // 2) Explicit anonymous SOCKS rule against an auth-requiring proxy on another port must NOT send global creds.
                UpstreamProxy anonAuthPort = new UpstreamProxy();
                anonAuthPort.type = UpstreamProxy.Type.SOCKS;
                anonAuthPort.host = "127.0.0.1";
                anonAuthPort.port = sameHostOtherPortDemandsAuth.port();
                HttpClient.setProxyProvider(svc -> anonAuthPort);
                HttpClient.Result rAnonDemands = new HttpClient().send(new HttpService("a2.test", target.port(), false), getReq("a2.test"), opts());
                Expect.isFalse(rAnonDemands.ok(), "unauthenticated rule fails when distinct-port proxy demands auth");
                Expect.isFalse(containsSecret(sameHostOtherPortDemandsAuth.seenUsers(), "GLOBAL_SECRET_111"),
                        "global SOCKS secret never sent to distinct-port SOCKS proxy");

                // 3) Same anonymous SOCKS rule targeting globalProxy's exact host:port still cannot borrow global SOCKS creds.
                UpstreamProxy anonToAuthProxy = new UpstreamProxy();
                anonToAuthProxy.type = UpstreamProxy.Type.SOCKS;
                anonToAuthProxy.host = "127.0.0.1";
                anonToAuthProxy.port = globalProxy.port();
                HttpClient.setProxyProvider(svc -> anonToAuthProxy);
                HttpClient.Result rNoLeakSamePort = new HttpClient().send(new HttpService("b.test", target.port(), false), getReq("b.test"), opts());
                Expect.isFalse(rNoLeakSamePort.ok(), "unauthenticated UpstreamProxy SOCKS rule cannot borrow global SOCKS creds");
                Expect.isFalse(containsSecret(globalProxy.seenUsers(), "GLOBAL_SECRET_111"),
                        "global SOCKS secret never sent for anonymous UpstreamProxy rule");

                // 4) Explicit SOCKS rule WITH its own creds sends only its own creds.
                UpstreamProxy ruleAuth = new UpstreamProxy();
                ruleAuth.type = UpstreamProxy.Type.SOCKS;
                ruleAuth.host = "127.0.0.1";
                ruleAuth.port = ruleOwnCreds.port();
                ruleAuth.user = "ruleU";
                ruleAuth.pass = "RULE_SECRET_222";
                HttpClient.setProxyProvider(svc -> ruleAuth);
                HttpClient.Result rOwn = new HttpClient().send(new HttpService("c.test", target.port(), false), getReq("c.test"), opts());
                Expect.isTrue(rOwn.ok(), "rule with own SOCKS creds succeeds: " + rOwn.error);
                Expect.equal(ruleOwnCreds.seenUsers(), List.of("ruleU:RULE_SECRET_222"), "only rule's own credentials used");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetGlobalRouting(s);
            }
        });

        Harness.test("idle HTTP/1 pool and shared HTTP/2 transport invalidate on policy, credential, and provider changes", () -> {
            Settings s = new Settings();
            try (MockTarget target = new MockTarget("pool-ok");
                 MockConnectProxy proxyA = new MockConnectProxy(target.port(), "u1", "P1_SECRET");
                 MockConnectProxy proxyB = new MockConnectProxy(target.port(), "u2", "P2_SECRET")) {
                NetworkConfig.bind(s);

                // Keep-alive through proxyA with u1:P1_SECRET.
                UpstreamProxy p1 = new UpstreamProxy();
                p1.host = "127.0.0.1";
                p1.port = proxyA.port();
                p1.user = "u1";
                p1.pass = "P1_SECRET";
                UpstreamProxyManager mgr = new UpstreamProxyManager(s);
                mgr.rules().add(p1);
                mgr.save();
                HttpClient.setProxyProvider(mgr);

                HttpClient.Options ka = opts();
                ka.keepAlive = true;
                HttpService svc = new HttpService("pooled.test", target.port(), false);
                Expect.isTrue(new HttpClient().send(svc, getReq("pooled.test"), ka).ok(), "first request via proxyA");
                Expect.equal(proxyA.connectCount(), 1, "one tunnel opened");

                // Same host:port but updated credentials -> must NOT reuse u1's idle socket (and proxyA rejects u2!).
                p1.user = "u2";
                p1.pass = "P2_SECRET";
                mgr.save();
                HttpClient.Result afterCredChange = new HttpClient().send(svc, getReq("pooled.test"), ka);
                Expect.isFalse(afterCredChange.ok(), "changing upstream credentials invalidates idle tunnel and enforces new auth");

                // Switch provider to proxyB -> succeeds over new tunnel.
                p1.port = proxyB.port();
                mgr.save();
                Expect.isTrue(new HttpClient().send(svc, getReq("pooled.test"), ka).ok(), "switched to proxyB succeeds");
                Expect.equal(proxyB.connectCount(), 1, "proxyB opened fresh tunnel");

                // Switch back to direct keep-alive, then enable SOCKS -> must NOT reuse direct socket.
                HttpClient.setProxyProvider(null);
                HttpService directSvc = new HttpService("127.0.0.1", target.port(), false);
                HttpClient.Result directRes = new HttpClient().send(directSvc, getReq("127.0.0.1"), ka);
                Expect.isTrue(directRes.ok(), "direct keep-alive: " + directRes.error);
                int deadPort = closedLoopbackPort();
                s.set(NetworkConfig.SOCKS_HOST, "127.0.0.1");
                s.set(NetworkConfig.SOCKS_PORT, String.valueOf(deadPort));
                s.setBool(NetworkConfig.SOCKS_ON, true);
                HttpClient.Result afterSocks = new HttpClient().send(directSvc, getReq("127.0.0.1"), ka);
                Expect.isFalse(afterSocks.ok(), "enabling SOCKS invalidates direct keep-alive socket and fails closed on dead SOCKS");

                // Shared HTTP/2 client reference changes upon policy invalidation / TLS verification change.
                s.setBool(NetworkConfig.SOCKS_ON, false);
                s.setBool(NetworkConfig.TLS_VERIFY, false);
                Field sharedField = Http2Client.class.getDeclaredField("shared");
                sharedField.setAccessible(true);
                HttpClient.Options h2SharedOpt = opts();
                h2SharedOpt.mode = HttpMode.HTTP_2;
                h2SharedOpt.h2Reuse = true;
                Http2Client.send(directSvc, getReq("127.0.0.1"), h2SharedOpt);
                Object firstShared = sharedField.get(null);
                Expect.isTrue(firstShared != null, "shared HTTP/2 client created when verify=false and h2Reuse=true");

                s.setBool(NetworkConfig.TLS_VERIFY, true);
                Expect.isNull(sharedField.get(null), "changing TLS_VERIFY clears shared HTTP/2 transport immediately");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetGlobalRouting(s);
            }
        });

        Harness.test("failure diagnostics, logs, and idle pool keys never expose proxy passwords", () -> {
            Settings s = new Settings();
            String secret1 = "CONFIDENTIAL_HTTP_PASS_991";
            String secret2 = "CONFIDENTIAL_SOCKS_PASS_882";
            try (MockTarget target = new MockTarget("unused");
                 MockConnectProxy authRejectingProxy = new MockConnectProxy(target.port(), "different", "other");
                 MockConnectProxy okProxy = new MockConnectProxy(target.port(), "alice", secret1)) {
                NetworkConfig.bind(s);
                UpstreamProxy badHttp = new UpstreamProxy();
                badHttp.type = UpstreamProxy.Type.HTTP;
                badHttp.host = "127.0.0.1";
                badHttp.port = authRejectingProxy.port();
                badHttp.user = "alice";
                badHttp.pass = secret1;

                HttpClient.Options o = opts();
                o.upstream = badHttp;
                HttpClient.Result rHttp = new HttpClient().send(new HttpService("secret-check.test", target.port(), false),
                        getReq("secret-check.test"), o);
                Expect.isFalse(rHttp.ok(), "407 proxy failure");
                Expect.isFalse(rHttp.error.contains(secret1), "HTTP proxy secret not in error");
                Expect.isFalse(rHttp.note.contains(secret1), "HTTP proxy secret not in note");

                // Dead SOCKS override must not disclose SOCKS secret in error or note.
                UpstreamProxy badSocks = new UpstreamProxy();
                badSocks.type = UpstreamProxy.Type.SOCKS;
                badSocks.host = "127.0.0.1";
                badSocks.port = closedLoopbackPort();
                badSocks.user = "bob";
                badSocks.pass = secret2;
                HttpClient.Options oSocks = opts();
                oSocks.upstream = badSocks;
                HttpClient.Result rSocks = new HttpClient().send(new HttpService("secret-check.test", target.port(), false),
                        getReq("secret-check.test"), oSocks);
                Expect.isFalse(rSocks.ok(), "dead SOCKS override fails");
                Expect.isFalse(rSocks.error.contains(secret2), "SOCKS secret not in error");
                Expect.isFalse(rSocks.note.contains(secret2), "SOCKS secret not in note");

                // IDLE pool key hashes credential rather than storing plaintext secret1.
                UpstreamProxy validHttp = new UpstreamProxy();
                validHttp.type = UpstreamProxy.Type.HTTP;
                validHttp.host = "127.0.0.1";
                validHttp.port = okProxy.port();
                validHttp.user = "alice";
                validHttp.pass = secret1;
                HttpClient.Options ka = opts();
                ka.keepAlive = true;
                ka.upstream = validHttp;
                Expect.isTrue(new HttpClient().send(new HttpService("secret-pool.test", target.port(), false),
                        getReq("secret-pool.test"), ka).ok(), "pooled auth proxy succeeds");
                Field idleField = HttpClient.class.getDeclaredField("IDLE");
                idleField.setAccessible(true);
                java.util.Map<?, ?> idleMap = (java.util.Map<?, ?>) idleField.get(null);
                for (Object k : idleMap.keySet()) {
                    Expect.isFalse(String.valueOf(k).contains(secret1), "IDLE pool key hashes credential instead of storing plaintext");
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetGlobalRouting(s);
            }
        });
    }

    private static boolean containsSecret(List<String> items, String secret) {
        for (String item : items) {
            if (item != null && item.contains(secret)) return true;
        }
        return false;
    }

    private static HttpClient.Options opts() {
        HttpClient.Options o = new HttpClient.Options();
        o.connectTimeoutMs = 1500;
        o.readTimeoutMs = 1500;
        return o;
    }

    private static HttpMessage getReq(String host) {
        return new HttpMessage(("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
    }

    private static void resetGlobalRouting(Settings s) {
        if (s != null) {
            for (String k : new String[]{
                    NetworkConfig.SOCKS_ON, NetworkConfig.SOCKS_HOST, NetworkConfig.SOCKS_PORT,
                    NetworkConfig.SOCKS_USER, NetworkConfig.SOCKS_PASSWORD, NetworkConfig.SOCKS_DNS,
                    NetworkConfig.SOCKS_BYPASS, NetworkConfig.DNS_MODE, NetworkConfig.DNS_OVERRIDES,
                    NetworkConfig.TLS_VERIFY, "upstream.proxies", "http.keepAlive"
            }) {
                s.remove(k);
            }
        }
        HttpClient.setProxyProvider(null);
        HttpClient.setGate(null);
        NetworkConfig.bind(null);
        HttpClient.invalidateRoutingState();
    }

    private static int closedLoopbackPort() throws IOException {
        try (ServerSocket ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return ss.getLocalPort();
        }
    }

    private static final class MockTarget implements AutoCloseable {
        private final ServerSocket ss;
        private final AtomicInteger hits = new AtomicInteger();
        private volatile boolean closed;

        MockTarget(String body) throws IOException {
            ss = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
            Thread t = new Thread(() -> {
                byte[] resp = ("HTTP/1.1 200 OK\r\nContent-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body)
                        .getBytes(StandardCharsets.ISO_8859_1);
                while (!closed) {
                    try {
                        Socket c = ss.accept();
                        hits.incrementAndGet();
                        Thread h = new Thread(() -> {
                            try (c) {
                                c.setSoTimeout(1500);
                                InputStream in = c.getInputStream();
                                int b, state = 0;
                                while ((b = in.read()) >= 0) {
                                    if (state == 0 && b == '\r') state = 1;
                                    else if (state == 1 && b == '\n') state = 2;
                                    else if (state == 2 && b == '\r') state = 3;
                                    else if (state == 3 && b == '\n') break;
                                    else state = 0;
                                }
                                c.getOutputStream().write(resp);
                                c.getOutputStream().flush();
                            } catch (IOException ignored) {}
                        }, "mock-target-conn");
                        h.setDaemon(true);
                        h.start();
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }, "mock-target");
            t.setDaemon(true);
            t.start();
        }

        int port() { return ss.getLocalPort(); }
        int hits() { return hits.get(); }
        @Override public void close() throws IOException { closed = true; ss.close(); }
    }

    private static final class MockConnectProxy implements AutoCloseable {
        private final ServerSocket ss;
        private final AtomicInteger connects = new AtomicInteger();
        private volatile boolean closed;

        MockConnectProxy(int forwardPort, String user, String pass) throws IOException {
            ss = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
            String expectedCred = (user == null || user.isEmpty()) ? null
                    : "Basic " + Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.ISO_8859_1));
            Thread t = new Thread(() -> {
                while (!closed) {
                    try {
                        Socket client = ss.accept();
                        Thread h = new Thread(() -> handle(client, forwardPort, expectedCred), "mock-connect-conn");
                        h.setDaemon(true);
                        h.start();
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }, "mock-connect-proxy");
            t.setDaemon(true);
            t.start();
        }

        private void handle(Socket client, int forwardPort, String expectedCred) {
            try (client) {
                client.setSoTimeout(2000);
                InputStream in = client.getInputStream();
                OutputStream out = client.getOutputStream();
                String head = readHeaders(in);
                if (!head.startsWith("CONNECT ")) {
                    out.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    return;
                }
                if (expectedCred != null && !containsAuth(head, expectedCred)) {
                    out.write("HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n"
                            .getBytes(StandardCharsets.ISO_8859_1));
                    return;
                }
                connects.incrementAndGet();
                try (Socket upstream = new Socket()) {
                    upstream.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), forwardPort), 1500);
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    relay(client, upstream);
                }
            } catch (IOException ignored) {}
        }

        private static boolean containsAuth(String head, String expected) {
            for (String line : head.split("\r\n")) {
                if (line.regionMatches(true, 0, "Proxy-Authorization:", 0, 20)) {
                    return line.substring(20).trim().equals(expected);
                }
            }
            return false;
        }

        int port() { return ss.getLocalPort(); }
        int connectCount() { return connects.get(); }
        @Override public void close() throws IOException { closed = true; ss.close(); }
    }

    private static final class MockSocks5Proxy implements AutoCloseable {
        private final ServerSocket ss;
        private final List<String> seenUsers = new CopyOnWriteArrayList<>();
        private volatile boolean closed;

        MockSocks5Proxy(int forwardPort, String expectedUser, String expectedPass, boolean requireUserPass) throws IOException {
            ss = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
            Thread t = new Thread(() -> {
                while (!closed) {
                    try {
                        Socket client = ss.accept();
                        Thread h = new Thread(() -> handle(client, forwardPort, expectedUser, expectedPass, requireUserPass), "mock-socks5-conn");
                        h.setDaemon(true);
                        h.start();
                    } catch (IOException ignored) {
                        break;
                    }
                }
            }, "mock-socks5-proxy");
            t.setDaemon(true);
            t.start();
        }

        private void handle(Socket client, int forwardPort, String expectedUser, String expectedPass, boolean requireUserPass) {
            try (client) {
                client.setSoTimeout(2000);
                InputStream in = client.getInputStream();
                OutputStream out = client.getOutputStream();
                int ver = in.read();
                int nMethods = in.read();
                if (ver != 5 || nMethods <= 0) return;
                byte[] methods = in.readNBytes(nMethods);
                boolean hasNoAuth = false, hasUserPass = false;
                for (byte m : methods) {
                    if (m == 0) hasNoAuth = true;
                    if (m == 2) hasUserPass = true;
                }
                if (requireUserPass) {
                    if (!hasUserPass) {
                        out.write(new byte[]{ 5, (byte) 0xFF });
                        return;
                    }
                    out.write(new byte[]{ 5, 2 });
                    out.flush();
                    int authVer = in.read();
                    int uLen = in.read();
                    if (authVer < 0 || uLen < 0) return;
                    String u = new String(in.readNBytes(uLen), StandardCharsets.UTF_8);
                    int pLen = in.read();
                    if (pLen < 0) return;
                    String p = new String(in.readNBytes(pLen), StandardCharsets.UTF_8);
                    seenUsers.add(u + ":" + p);
                    boolean ok = authVer == 1 && u.equals(expectedUser) && p.equals(expectedPass);
                    out.write(new byte[]{ 1, ok ? (byte) 0 : (byte) 1 });
                    out.flush();
                    if (!ok) return;
                } else {
                    if (!hasNoAuth) {
                        out.write(new byte[]{ 5, (byte) 0xFF });
                        return;
                    }
                    out.write(new byte[]{ 5, 0 });
                    out.flush();
                }
                byte[] reqHdr = in.readNBytes(4);
                if (reqHdr.length < 4 || reqHdr[1] != 1) return;
                int atyp = reqHdr[3] & 0xFF;
                if (atyp == 1) in.readNBytes(4);
                else if (atyp == 3) {
                    int len = in.read();
                    in.readNBytes(Math.max(0, len));
                } else if (atyp == 4) in.readNBytes(16);
                in.readNBytes(2);
                try (Socket upstream = new Socket()) {
                    upstream.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), forwardPort), 1500);
                    out.write(new byte[]{ 5, 0, 0, 1, 127, 0, 0, 1, 0, 80 });
                    out.flush();
                    relay(client, upstream);
                }
            } catch (IOException ignored) {}
        }

        int port() { return ss.getLocalPort(); }
        List<String> seenUsers() { return seenUsers; }
        @Override public void close() throws IOException { closed = true; ss.close(); }
    }

    private static String readHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int state = 0, b;
        while ((b = in.read()) >= 0) {
            out.write(b);
            if (state == 0 && b == '\r') state = 1;
            else if (state == 1 && b == '\n') state = 2;
            else if (state == 2 && b == '\r') state = 3;
            else if (state == 3 && b == '\n') break;
            else state = 0;
        }
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    private static void relay(Socket a, Socket b) {
        CountDownLatch done = new CountDownLatch(2);
        Thread t1 = new Thread(() -> pipe(a, b, done), "relay-ab");
        Thread t2 = new Thread(() -> pipe(b, a, done), "relay-ba");
        t1.setDaemon(true);
        t2.setDaemon(true);
        t1.start();
        t2.start();
        try { done.await(3, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
    }

    private static void pipe(Socket from, Socket to, CountDownLatch done) {
        try {
            byte[] buf = new byte[4096];
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
                out.flush();
            }
            to.shutdownOutput();
        } catch (IOException ignored) {
        } finally {
            done.countDown();
        }
    }
}
