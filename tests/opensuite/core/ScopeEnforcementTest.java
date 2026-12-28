package opensuite.core;

import com.sun.net.httpserver.HttpServer;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.StateIO;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Synthetic offline qualification for AX-SCOPE-01:
 * explicit scope decision modes, scheme/host/port/path boundaries,
 * invalid/null/malformed rule rejection, fail-closed exclusions,
 * bounded regex evaluation, invalid persisted scope resilience,
 * redirect + drop-gate enforcement, and AX-ROUTE-01 compatibility.
 */
public final class ScopeEnforcementTest {

    private static HttpMessage get(String host, String path) {
        return new HttpMessage(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
    }

    public void run() {
        Harness.suite("AX-SCOPE-01 scope enforcement and authorization safety");

        Harness.test("explicit scope operations distinguish passive collection, manual requests, and automated scanning", () -> {
            Scope empty = new Scope();
            HttpService target = new HttpService("app.test", 443, true);

            Scope.Decision passive = empty.evaluate(Scope.Operation.PASSIVE_COLLECTION, target, "/");
            Expect.isTrue(passive.allowed() && passive.emptyScope() && passive.validScope(),
                    "passive collection allowed on empty scope");

            Scope.Decision manual = empty.evaluate(Scope.Operation.MANUAL_REQUEST, target, "/");
            Expect.isTrue(manual.allowed(), "manual proxy request preserved");

            for (Scope.Operation restricted : new Scope.Operation[] {
                    Scope.Operation.DROP_GATE,
                    Scope.Operation.PROXY_RULE,
                    Scope.Operation.EXPORT_FILTER,
                    Scope.Operation.AUTOMATED_SCAN
            }) {
                Scope.Decision d = empty.evaluate(restricted, target, "/");
                Expect.isFalse(d.allowed(), restricted + " must fail closed on empty scope");
                Expect.isTrue(d.emptyScope(), restricted + " reports emptyScope");
            }
        });

        Harness.test("scheme, host, port, and path boundaries plus exclusions are strictly enforced", () -> {
            Scope s = new Scope();
            s.include().add(Scope.Rule.prefix("https://app.test:8443/v1", false));
            s.exclude().add(Scope.Rule.prefix("https://app.test:8443/v1/admin", false));

            Expect.isTrue(s.isInScope(new HttpService("app.test", 8443, true), "/v1/items"), "exact scheme/host/port/path");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 8443, false), "/v1/items"), "wrong scheme rejected");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 443, true), "/v1/items"), "wrong port rejected");
            Expect.isFalse(s.isInScope(new HttpService("sub.app.test", 8443, true), "/v1/items"), "subdomain rejected without opt-in");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 8443, true), "/v2/items"), "other path rejected");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 8443, true), "/v1/admin/users"), "excluded path denied");

            // Invalid/null services and null rules never match or throw.
            Expect.isFalse(s.isInScope(null, "/v1/items"), "null service rejected");
            Expect.isFalse(s.isInScope(new HttpService("", 8443, true), "/v1/items"), "blank host rejected");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 0, true), "/v1/items"), "port 0 rejected");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 70000, true), "/v1/items"), "port > 65535 rejected");

            s.include().add(null);
            Expect.isTrue(s.isInScope(new HttpService("app.test", 8443, true), "/v1/items"), "null include entry ignored safely");
            s.exclude().add(null);
            Expect.isFalse(s.isInScope(new HttpService("app.test", 8443, true), "/v1/items"), "null exclude entry fails closed");
        });

        Harness.test("invalid regexes never fall back to substring matching and never inject into urlRegex()", () -> {
            Scope.Rule brokenInclude = new Scope.Rule("https", "app.test[", "", "");
            Scope s = new Scope();
            s.include().add(brokenInclude);
            Expect.isFalse(s.isValid(), "broken regex fails validation");
            Expect.isFalse(s.isInScope(new HttpService("app.test[", 443, true), "/"),
                    "invalid regex does not fall back to substring .contains()");
            Expect.isNull(brokenInclude.urlRegex(), "invalid regex produces null urlRegex");

            // Regex paren breakout attempt in host or file must be rejected.
            Scope.Rule injHost = new Scope.Rule("https", "app.test)|(?:https://evil.test", "", "");
            Expect.isTrue(!injHost.validate(true).isEmpty(), "paren-breakout host rejected");
            Expect.isNull(injHost.urlRegex(), "paren-breakout host produces null urlRegex");

            Scope.Rule injFile = new Scope.Rule("any", "^app\\.test$", "", "/app)|(?:https://evil.test/");
            Expect.isTrue(!injFile.validate(true).isEmpty(), "paren-breakout file rejected");
            Expect.isNull(injFile.urlRegex(), "paren-breakout file produces null urlRegex");

            // Invalid protocol must never fall back to HTTP.
            Scope.Rule badProto = new Scope.Rule("ftp", "app\\.test", "", "");
            s = new Scope();
            s.include().add(badProto);
            Expect.isFalse(s.isValid(), "unsupported protocol rejected");
            Expect.isFalse(s.isInScope(new HttpService("app.test", 80, false), "/"), "ftp rule does not match HTTP");
            Expect.isNull(badProto.urlRegex(), "invalid protocol yields null urlRegex");

            // Invalid exclude rule fails closed so scope cannot be broadened.
            Scope brokenExcludeScope = new Scope();
            brokenExcludeScope.include().add(Scope.Rule.prefix("https://app.test", false));
            brokenExcludeScope.exclude().add(new Scope.Rule("https", "evil[", "", ""));
            Expect.isFalse(brokenExcludeScope.isValid(), "broken exclude fails scope validation");
            Expect.isFalse(brokenExcludeScope.isInScope(new HttpService("app.test", 443, true), "/"),
                    "broken exclude fails closed rather than broadening include");
        });

        Harness.test("malformed prefixes and unbounded regexes fail validation and run within bounds", () -> {
            Expect.isNull(Scope.normalisePrefix("ftp://app.test/"), "non-http/https scheme rejected");
            Expect.isNull(Scope.normalisePrefix("javascript:alert(1)"), "javascript URI rejected");
            Expect.isNull(Scope.normalisePrefix("https://user:pass@app.test/"), "embedded credentials rejected");
            Expect.isNull(Scope.normalisePrefix("https://app.test:0/"), "port 0 rejected");
            Expect.isNull(Scope.normalisePrefix("https://app.test:99999/"), "port > 65535 rejected");
            Expect.isNull(Scope.normalisePrefix("https://app.test/app?q=1"), "query rejected in prefix");
            Expect.isNull(Scope.normalisePrefix("https://app.test/a/../b"), "dot segment rejected in prefix");

            // Unbounded / nested quantifier / backreference patterns rejected by validate().
            for (String dangerous : new String[] {
                    "(a+)+$",
                    "(.*a){20}b",
                    "(a)\\1+",
                    "a{101}",
                    "(((((((((a)))))))))",
                    "a".repeat(600)
            }) {
                Scope.Rule r = new Scope.Rule("https", "^app\\.test$", "", dangerous);
                Expect.isTrue(!r.validate(true).isEmpty(), "dangerous regex rejected: " + dangerous);
                Expect.isNull(r.urlRegex(), "dangerous regex gives null urlRegex");
            }

            // DeadlineText step cap aborts tight backtracking quickly even with fast CPU / long timeout.
            boolean timedOut = false;
            try {
                java.util.regex.Pattern.compile("(.*a){20}b")
                        .matcher(DeadlineText.within("/" + "a".repeat(40), 5000, 10_000))
                        .find();
            } catch (DeadlineText.TimeUp e) {
                timedOut = true;
            }
            Expect.isTrue(timedOut, "DeadlineText maxReads cap triggers TimeUp before wall-clock timeout");

            // Slow exclude regex fails closed.
            Scope slowExclude = new Scope();
            slowExclude.include().add(Scope.Rule.prefix("http://x.test", false));
            slowExclude.exclude().add(new Scope.Rule("", "", "", "(.*a){20}b"));
            Expect.isFalse(slowExclude.isInScope(new HttpService("x.test", 80, false), "/" + "a".repeat(40)),
                    "slow/invalid exclude fails closed");
        });

        Harness.test("invalid persisted scope settings in StoredScope and StateIO are refused fail-closed", () -> {
            Settings settings = new Settings();
            String key = "scope.outOfScope.custom";
            try {
                Scope corrupt = new Scope();
                corrupt.include().add(new Scope.Rule("ftp", "evil[", "", ""));
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (ObjectOutputStream oos = new ObjectOutputStream(baos)) { oos.writeObject(corrupt); }
                settings.set(key, Base64.getEncoder().encodeToString(baos.toByteArray()));

                StoredScope loaded = new StoredScope(settings, key);
                Expect.isTrue(loaded.scope().isEmpty(), "invalid persisted StoredScope cleared to empty");
                Expect.isTrue(!loaded.lastError().isEmpty(), "StoredScope records validation error");
                Expect.equal(settings.get(key, ""), "", "corrupt StoredScope setting cleared");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                settings.remove(key);
            }

            // Project snapshot with invalid scope is rejected without activating broken rules.
            File project = null;
            try {
                SuiteContext source = new SuiteContext();
                source.scope().include().add(new Scope.Rule("ftp", "broken[", "", ""));
                project = Files.createTempFile("ax-scope-invalid-", ".osuite").toFile();
                StateIO.save(source, project);

                SuiteContext restored = new SuiteContext();
                restored.scope().include().add(Scope.Rule.prefix("https://previous.test/", false));
                StateIO.restore(restored, project, StateIO.OpenMode.TRUSTED);
                Expect.isTrue(restored.scope().isEmpty(), "invalid persisted project scope leaves ctx.scope() empty (fail-closed)");
                Expect.isTrue(restored.alerts().stream().anyMatch(a -> a.message.contains("Ignored invalid persisted scope")),
                        "invalid persisted scope raises alert");

                // Save with inScopeOnly=true and empty scope must not include WebSocket frames.
                SuiteContext wsCtx = new SuiteContext();
                wsCtx.wsStore().add(new WebSocketMessage(1, "out.test",
                        WebSocketMessage.Direction.C2S, WebSocketMessage.Op.TEXT,
                        "secret".getBytes(StandardCharsets.UTF_8), true));
                File exported = Files.createTempFile("ax-scope-export-", ".osuite").toFile();
                try {
                    StateIO.SaveOptions opts = new StateIO.SaveOptions();
                    opts.inScopeOnly = true;
                    StateIO.save(wsCtx, exported, opts);
                    SuiteContext reimported = new SuiteContext();
                    StateIO.restore(reimported, exported, StateIO.OpenMode.TRUSTED);
                    Expect.equal(reimported.wsStore().size(), 0, "empty scope + inScopeOnly=true exports zero WebSocket frames");
                    reimported.store().closeStore();
                    reimported.wsStore().closeStore();
                } finally {
                    exported.delete();
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (project != null) project.delete();
            }
        });

        Harness.test("redirects cannot bypass drop-out-of-scope or path-scoped filters across AX-ROUTE-01 transports", () -> {
            AtomicInteger outHits = new AtomicInteger();
            HttpServer inTarget = null, outTarget = null;
            try {
                outTarget = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
                outTarget.createContext("/", ex -> {
                    outHits.incrementAndGet();
                    byte[] b = "OUT-REACHED".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(200, b.length);
                    ex.getResponseBody().write(b);
                    ex.close();
                });
                outTarget.start();
                int outPort = outTarget.getAddress().getPort();

                inTarget = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
                inTarget.createContext("/start", ex -> {
                    ex.getResponseHeaders().set("Location", "http://127.0.0.2:" + outPort + "/other");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                });
                inTarget.createContext("/app/redir", ex -> {
                    ex.getResponseHeaders().set("Location", "/outside/secret");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                });
                inTarget.createContext("/outside/secret", ex -> {
                    outHits.incrementAndGet();
                    byte[] b = "PATH-LEAK".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(200, b.length);
                    ex.getResponseBody().write(b);
                    ex.close();
                });
                inTarget.start();
                int inPort = inTarget.getAddress().getPort();

                SuiteContext ctx = new SuiteContext();
                String previousDrop = ctx.settings().get(SuiteContext.DROP_OUT_OF_SCOPE, null);
                try {
                    ctx.scope().include().add(Scope.Rule.prefix("http://127.0.0.1:" + inPort + "/start", false));
                    ctx.scope().include().add(Scope.Rule.prefix("http://127.0.0.1:" + inPort + "/app", false));
                    ctx.settings().setBool(SuiteContext.DROP_OUT_OF_SCOPE, true);

                    HttpService svc = new HttpService("127.0.0.1", inPort, false);
                    HttpClient.Options opt = new HttpClient.Options();
                    opt.followRedirects = true;
                    // The first exchange includes cold server and client startup on CI.
                    opt.connectTimeoutMs = 5000;
                    opt.readTimeoutMs = 5000;

                    HttpClient.Result crossHost = new HttpClient().send(svc, get("127.0.0.1", "/start"), opt);
                    Expect.isTrue(crossHost.ok() && crossHost.response.statusCode() == 302, "stops at 302 before cross-host redirect: " + crossHost.error);
                    Expect.equal(crossHost.redirectsFollowed, 0, "no cross-host redirect followed");
                    Expect.isTrue(crossHost.note != null && crossHost.note.contains("dropped: out of scope"),
                            "drop note recorded: " + crossHost.note);
                    Expect.equal(outHits.get(), 0, "out-of-scope target never contacted");

                    // Same host, path-scoped redirectFilter via redirectPathFilter.
                    ctx.settings().setBool(SuiteContext.DROP_OUT_OF_SCOPE, false);
                    opt.redirectPathFilter = (to, path) -> ctx.scope().isInScope(to, path);
                    HttpClient.Result outPath = new HttpClient().send(svc, get("127.0.0.1", "/app/redir"), opt);
                    Expect.equal(outPath.redirectsFollowed, 0, "path-scoped redirectFilter blocks /outside/secret on same host");
                    Expect.equal(outHits.get(), 0, "out-of-scope path never contacted");
                } finally {
                    // Restore shared preferences even when the first assertion fails.
                    if (previousDrop == null) ctx.settings().remove(SuiteContext.DROP_OUT_OF_SCOPE);
                    else ctx.settings().set(SuiteContext.DROP_OUT_OF_SCOPE, previousDrop);
                    HttpClient.setGate(null);
                    HttpClient.setProxyProvider(null);
                    ctx.scanChecks().close();
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (inTarget != null) inTarget.stop(0);
                if (outTarget != null) outTarget.stop(0);
            }
        });

        Harness.test("automated REST API, scheduled scans, and ScanChecks enforce scope and generation boundaries", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                List<String> launched = new ArrayList<>();
                ctx.setScanLauncher((url, audit) -> launched.add(url));
                ctx.scope().include().add(Scope.Rule.prefix("https://authorized.test/app", false));

                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"https://evil.test/app\"]}")[0].startsWith("403"),
                        "REST scan outside configured scope returns 403");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"https://user@authorized.test/app\"]}")[0].startsWith("400"),
                        "REST scan rejects malformed authority/port/userinfo");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"https://authorized.test/app/x\"]}")[0].startsWith("201"),
                        "REST scan inside scope returns 201");
                Expect.equal(launched, List.of("https://authorized.test/app/x"), "only authorized scan launched");

                // Scheduled task outside scope is refused.
                launched.clear();
                TaskSchedule.run(ctx, new TaskSchedule.Entry("09:00", "Daily", "https://evil.test/app"));
                Expect.isTrue(launched.isEmpty(), "scheduled scan outside scope refused");
                TaskSchedule.run(ctx, new TaskSchedule.Entry("09:00", "Daily", "https://authorized.test/app/home"));
                Expect.equal(launched, List.of("https://authorized.test/app/home"), "scheduled scan inside scope launches");

                // Scope revision advances on edits and scopeChanged().
                long revBefore = ctx.scope().revision();
                ctx.scope().includeUrl(new HttpService("extra.test", 443, true), "/api", false);
                Expect.isTrue(ctx.scope().revision() > revBefore, "scope revision increments on modification");
                long revAfterEdit = ctx.scope().revision();
                ctx.scopeChanged();
                Expect.isTrue(ctx.scope().revision() > revAfterEdit, "scope revision increments on scopeChanged()");

                // SuiteContext automated scan check refuses when scope is empty or restoring.
                ctx.scope().include().clear();
                Expect.isFalse(ctx.evaluateScope(Scope.Operation.AUTOMATED_SCAN,
                        new HttpService("authorized.test", 443, true), "/app").allowed(),
                        "automated scan decision fails closed after scope cleared");
                ctx.setRestoring(true);
                ctx.scope().include().add(Scope.Rule.prefix("https://authorized.test/", false));
                Expect.isFalse(ctx.authorizeScan(ctx.scope(), ctx.projectEpoch(),
                        new HttpService("authorized.test", 443, true), "/app").allowed(),
                        "authorizeScan refuses while restore is in progress");
                ctx.setRestoring(false);
                long oldEpoch = ctx.projectEpoch();
                ctx.advanceProjectEpoch();
                Expect.isFalse(ctx.authorizeScan(ctx.scope(), oldEpoch,
                        new HttpService("authorized.test", 443, true), "/app").allowed(),
                        "authorizeScan rejects stale project epoch");
            } finally {
                s.remove(RestApi.NO_KEY);
                ctx.scanChecks().close();
            }
        });
    }
}
