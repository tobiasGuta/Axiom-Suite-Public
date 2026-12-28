package opensuite.ui;

import com.sun.net.httpserver.HttpServer;
import opensuite.core.Bytes;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpMode;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.PlatformAuth;
import opensuite.core.PrivateFiles;
import opensuite.core.ScanTask;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.WebSocketMessage;
import opensuite.intruder.AttackEngine;
import opensuite.intruder.AttackType;
import opensuite.intruder.ResponseGrep;
import opensuite.intruder.ResultsWindow;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.SwingUtilities;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Deterministic concurrency, worker-quiescence, credential-isolation, and
 * atomic backup coordination tests for AX-LIFECYCLE-01.
 */
public final class LifecycleIsolationTest {

    public void run() {
        Harness.suite("AX-LIFECYCLE-01 project lifecycle, worker isolation, and backup coordination");

        Harness.test("project transition cancels active workers, blocks stale queued callbacks, and isolates session/auth state", checked(() -> {
            Path dir = Files.createTempDirectory("ax-lifecycle-trans-");
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            CountDownLatch requestReachedServer = new CountDownLatch(1);
            CountDownLatch releaseServer = new CountDownLatch(1);
            AtomicInteger promptCalls = new AtomicInteger();

            server.createContext("/slow", ex -> {
                requestReachedServer.countDown();
                try { releaseServer.await(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(200, body.length);
                try (OutputStream out = ex.getResponseBody()) { out.write(body); }
            });
            server.createContext("/auth", ex -> {
                String hdr = ex.getRequestHeaders().getFirst("Authorization");
                if (hdr == null) {
                    ex.getResponseHeaders().set("WWW-Authenticate", "Basic realm=\"realm\"");
                    ex.sendResponseHeaders(401, -1);
                } else {
                    byte[] body = "authed".getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(200, body.length);
                    try (OutputStream out = ex.getResponseBody()) { out.write(body); }
                }
            });
            server.start();

            SuiteContext ctx = null;
            ResultsWindow[] winRef = new ResultsWindow[1];
            try {
                File fileA = dir.resolve("project-a.osuite").toFile();
                File fileB = dir.resolve("project-b.osuite").toFile();
                saveProjectFixture(fileA, "https://a.test/", "pref.a", "val-a");
                saveProjectFixture(fileB, "https://b.test/", "pref.b", "val-b");

                ctx = new SuiteContext();
                StateIO.closeProject(ctx);
                Settings s = ctx.settings();
                String[] userKeys = { "ui.theme", "ui.accent", "ui.fontSize", "editor.font", "startup.trustProjects" };
                java.util.Map<String, String> savedUser = new java.util.LinkedHashMap<>();
                for (String k : userKeys) savedUser.put(k, s.get(k, null));
                // User-global appearance preferences that must survive all project transitions.
                s.set("ui.theme", "slate-teal");
                s.set("ui.accent", "#2b7a78");
                s.set("ui.fontSize", "13");
                s.set("editor.font", "Monospaced");
                s.set("startup.trustProjects", "true");
                try {

                StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
                long epochA = ctx.projectEpoch();

                // Populate Project A PlatformAuth cached prompt state.
                PlatformAuth.bind(s);
                s.set(PlatformAuth.ON, "true");
                s.set(PlatformAuth.PROMPT, "true");
                PlatformAuth.setPrompter((host, scheme) -> {
                    promptCalls.incrementAndGet();
                    return new PlatformAuth.Login("basic", "user", "pass", "", "");
                });
                HttpService loopSvc = new HttpService("127.0.0.1", server.getAddress().getPort(), false);
                HttpClient.Result authRes1 = new HttpClient().send(loopSvc,
                        new HttpMessage(Bytes.bytes("GET /auth HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")),
                        new HttpClient.Options());
                Expect.isTrue(authRes1.ok() && authRes1.response.statusCode() == 200, "auth succeeds in A");
                Expect.equal(promptCalls.get(), 1, "prompted once in A");
                HttpClient.Result authResCached = new HttpClient().send(loopSvc,
                        new HttpMessage(Bytes.bytes("GET /auth HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")),
                        new HttpClient.Options());
                Expect.isTrue(authResCached.ok() && authResCached.response.statusCode() == 200, "cached auth reused within A");
                Expect.equal(promptCalls.get(), 1, "still only prompted once within A");

                // Start an in-flight Intruder AttackEngine bound to Project A against the barrier.
                SuiteContext activeCtx = ctx;
                SwingUtilities.invokeAndWait(() -> {
                    ResultsWindow win = new ResultsWindow(activeCtx, 1, ResponseGrep.none(), loopSvc);
                    winRef[0] = win;
                    AttackEngine.Options opts = new AttackEngine.Options();
                    opts.keepAlive = false;
                    AttackEngine eng = new AttackEngine(activeCtx, loopSvc,
                            "GET /slow?p=§§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                            AttackType.SNIPER, 1, List.of(List.of("one", "two", "three")),
                            ResponseGrep.none(), 1, false, 0, HttpMode.HTTP_1, win, opts);
                    win.setOnClose(eng::stop);
                    eng.start();
                });

                Expect.isTrue(requestReachedServer.await(2, TimeUnit.SECONDS), "attack reached server before transition");

                // Transition A -> B while Intruder worker is blocked in-flight + verify EDT responsiveness.
                CountDownLatch edtResponsive = new CountDownLatch(1);
                SwingUtilities.invokeLater(edtResponsive::countDown);
                StateIO.restore(ctx, fileB, StateIO.OpenMode.TRUSTED);
                releaseServer.countDown();
                Expect.isTrue(edtResponsive.await(2, TimeUnit.SECONDS), "EDT remained responsive during restore");

                // Wait briefly for any queued invokeLater callbacks from before switch to flush.
                SwingUtilities.invokeAndWait(() -> {});
                ResultsWindow.closeProjectWindows(ctx);

                Expect.isTrue(ctx.projectEpoch() > epochA, "project epoch advanced after transition");
                Expect.isTrue(ctx.store().all().stream().noneMatch(le -> "intruder".equals(le.tool())),
                        "no stale Intruder entries from A published into Project B store");
                Expect.isTrue(ctx.scope().isInScope(new HttpService("b.test", 443, true), "/"), "B scope active");
                Expect.isFalse(ctx.scope().isInScope(new HttpService("a.test", 443, true), "/"), "A scope gone");

                // PlatformAuth session prompt cache must NOT leak from A into B.
                HttpClient.Result authResB = new HttpClient().send(loopSvc,
                        new HttpMessage(Bytes.bytes("GET /auth HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")),
                        new HttpClient.Options());
                Expect.isTrue(authResB.ok() && authResB.response.statusCode() == 200, "auth succeeds in B");
                Expect.equal(promptCalls.get(), 2, "Project B prompted freshly rather than reusing Project A cached credential");

                // Appearance settings survived.
                Expect.equal(s.get("ui.theme", ""), "slate-teal", "theme preserved across switch");
                Expect.equal(s.get("ui.accent", ""), "#2b7a78", "accent preserved across switch");
                Expect.equal(s.get("ui.fontSize", ""), "13", "fontSize preserved across switch");
                Expect.equal(s.get("editor.font", ""), "Monospaced", "editor font preserved across switch");
                } finally {
                    for (java.util.Map.Entry<String, String> e : savedUser.entrySet()) {
                        if (e.getValue() == null) s.remove(e.getKey());
                        else s.set(e.getKey(), e.getValue());
                    }
                }
            } finally {
                if (winRef[0] != null) SwingUtilities.invokeLater(() -> winRef[0].dispose());
                releaseServer.countDown();
                server.stop(0);
                PlatformAuth.setPrompter(null);
                PlatformAuth.clearSessionCache();
                if (ctx != null) {
                    ctx.wsStore().useStore(null);
                    ctx.store().useStore(null);
                    StateIO.closeProject(ctx);
                    ctx.scanChecks().close();
                }
                deleteTree(dir);
            }
        }));

        Harness.test("non-terminating worker exceeding quiescence budget aborts transition fail-closed", checked(() -> {
            Path dir = Files.createTempDirectory("ax-lifecycle-stuck-");
            CountDownLatch workerStarted = new CountDownLatch(1);
            CountDownLatch releaseWorker = new CountDownLatch(1);
            AtomicBoolean cancelledCalled = new AtomicBoolean();
            SuiteContext ctx = new SuiteContext();
            try {
                File fileA = dir.resolve("a.osuite").toFile();
                File fileB = dir.resolve("b.osuite").toFile();
                saveProjectFixture(fileA, "https://a.test/", "project.bodyCapKb", "11");
                saveProjectFixture(fileB, "https://b.test/", "project.bodyCapKb", "22");

                StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
                long epochA = ctx.projectEpoch();
                ctx.setWorkerQuiesceTimeoutMs(80);

                Thread stubbornThread = new Thread(() -> {
                    workerStarted.countDown();
                    try { releaseWorker.await(3, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                    // Deliberately wait uninterruptibly on second barrier so timeout triggers cleanly.
                    long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(400);
                    while (releaseWorker.getCount() > 0 && System.nanoTime() < end) {
                        try { Thread.sleep(20); } catch (InterruptedException ignored) {}
                    }
                }, "stubborn-test-worker");
                stubbornThread.setDaemon(true);
                stubbornThread.start();
                Expect.isTrue(workerStarted.await(1, TimeUnit.SECONDS), "stubborn worker started");

                SuiteContext.ProjectWorker stubborn = new SuiteContext.ProjectWorker() {
                    @Override public String name() { return "stubborn-worker"; }
                    @Override public void cancel() { cancelledCalled.set(true); }
                    @Override public boolean awaitTermination(long timeoutMs) throws InterruptedException {
                        stubbornThread.join(timeoutMs);
                        return !stubbornThread.isAlive();
                    }
                };
                ctx.registerWorker(stubborn);

                boolean aborted = false;
                try {
                    StateIO.restore(ctx, fileB, StateIO.OpenMode.TRUSTED);
                } catch (IOException expected) {
                    aborted = expected.getMessage() != null && expected.getMessage().contains("stubborn-worker");
                }
                Expect.isTrue(aborted, "transition aborted with worker timeout IOException");
                Expect.isTrue(cancelledCalled.get(), "worker cancel invoked");
                Expect.isTrue(ctx.isTransitionBlocked(), "context marked fail-closed transitionBlocked");
                Expect.isFalse(ctx.canScan(), "scanning blocked after failed quiescence");
                Expect.isFalse(ctx.authorizeScan(ctx.scope(), epochA, new HttpService("a.test", 443, true), "/").allowed(),
                        "previous A authorization revoked");
                Expect.isFalse(ctx.authorizeScan(ctx.scope(), ctx.projectEpoch(), new HttpService("b.test", 443, true), "/").allowed(),
                        "Project B not authorized or activated");
                Expect.isTrue(ctx.projectFile() == null || !ctx.projectFile().getName().equals("b.osuite"),
                        "Project B never bound as active project file");

                // Release stubborn worker and recover cleanly via valid transition to B.
                releaseWorker.countDown();
                stubbornThread.join(1000);
                StateIO.restore(ctx, fileB, StateIO.OpenMode.TRUSTED);
                Expect.isFalse(ctx.isTransitionBlocked(), "transitionRecovered clears transitionBlocked");
                Expect.isTrue(ctx.scope().isInScope(new HttpService("b.test", 443, true), "/"),
                        "recovery transition activates B cleanly");
            } finally {
                releaseWorker.countDown();
                ctx.wsStore().useStore(null);
                ctx.store().useStore(null);
                StateIO.closeProject(ctx);
                ctx.scanChecks().close();
                deleteTree(dir);
            }
        }));

        Harness.test("failed restore leaves live project state uncontaminated and preserves appearance prefs", checked(() -> {
            Path dir = Files.createTempDirectory("ax-lifecycle-fail-");
            SuiteContext ctx = new SuiteContext();
            try {
                File good = dir.resolve("good.osuite").toFile();
                File corrupt = dir.resolve("corrupt.osuite").toFile();
                saveProjectFixture(good, "https://good.test/", "project.bodyCapKb", "33");
                Files.writeString(corrupt.toPath(), "not-a-valid-zip-or-v7-store");

                ctx.settings().set("ui.theme", "classic-dark");
                StateIO.restore(ctx, good, StateIO.OpenMode.TRUSTED);
                long epochGood = ctx.projectEpoch();

                boolean threw = false;
                try {
                    StateIO.restore(ctx, corrupt, StateIO.OpenMode.TRUSTED);
                } catch (Exception expected) {
                    threw = true;
                }
                Expect.isTrue(threw, "corrupt project fails pre-validation");
                Expect.equal(ctx.projectEpoch(), epochGood, "live project epoch untouched on pre-validation failure");
                Expect.isTrue(ctx.scope().isInScope(new HttpService("good.test", 443, true), "/"), "live scope preserved");
                Expect.equal(ctx.settings().get("ui.theme", ""), "classic-dark", "appearance setting preserved");
            } finally {
                ctx.wsStore().useStore(null);
                ctx.store().useStore(null);
                StateIO.closeProject(ctx);
                ctx.scanChecks().close();
                deleteTree(dir);
            }
        }));

        Harness.test("concurrent save and backup flush disk stores, guard against stale backups, and enforce owner-only perms", checked(() -> {
            Path dir = Files.createTempDirectory("ax-lifecycle-backup-");
            SuiteContext ctx = new SuiteContext();
            try {
                File proj = dir.resolve("proj.osuite").toFile();
                ctx.scope().include().add(Scope.Rule.prefix("https://backup.test/", false));
                StateIO.bindNew(ctx, proj, null);
                ctx.setProjectFile(proj);

                // Queue disk-backed messages + websockets and save + backup concurrently.
                HttpService svc = new HttpService("backup.test", 443, true);
                for (int i = 0; i < 10; i++) {
                    HttpMessage req = new HttpMessage(Bytes.bytes("GET /item/" + i + " HTTP/1.1\r\nHost: backup.test\r\n\r\n"));
                    HttpMessage resp = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"));
                    LogEntry le = new LogEntry("proxy", svc, req);
                    le.setResponse(resp);
                    ctx.store().add(le);
                    ctx.wsStore().add(new WebSocketMessage(1, "backup.test",
                            WebSocketMessage.Direction.C2S, WebSocketMessage.Op.TEXT,
                            ("msg-" + i).getBytes(StandardCharsets.UTF_8), false));
                }

                // Concurrent saves & backups under contention must serialize cleanly and produce valid archives.
                CountDownLatch startGate = new CountDownLatch(1);
                AtomicReference<Throwable> workerError = new AtomicReference<>();
                Thread tSave = new Thread(() -> {
                    try {
                        startGate.await();
                        StateIO.save(ctx, proj);
                    } catch (Throwable t) { workerError.compareAndSet(null, t); }
                });
                Thread tBak = new Thread(() -> {
                    try {
                        startGate.await();
                        AutoBackup.backUp(ctx);
                    } catch (Throwable t) { workerError.compareAndSet(null, t); }
                });
                tSave.start();
                tBak.start();
                startGate.countDown();
                tSave.join(3000);
                tBak.join(3000);
                Expect.isNull(workerError.get(), "concurrent save and AutoBackup completed without race exception");

                File bak = AutoBackup.fileFor(proj);
                if (!bak.exists()) AutoBackup.backUp(ctx);
                Expect.isTrue(bak.exists(), "backup file created");
                if (Files.getFileStore(bak.toPath()).supportsFileAttributeView("posix")) {
                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(bak.toPath());
                    Expect.isFalse(perms.contains(PosixFilePermission.GROUP_READ), "backup is not group-readable");
                    Expect.isFalse(perms.contains(PosixFilePermission.OTHERS_READ), "backup is not world-readable");
                }

                // Stale backup/save bound to superseded epoch must be rejected cleanly and not touch newer state.
                long staleEpoch = ctx.projectEpoch();
                long newerEpoch = ctx.advanceProjectEpoch();
                ctx.touch();
                File newerBak = AutoBackup.backUp(ctx);
                Expect.isTrue(newerBak != null && newerBak.exists(), "newer epoch backup succeeds");
                long mtimeAfterNew = newerBak.lastModified();
                byte[] newerBytes = Files.readAllBytes(newerBak.toPath());
                Expect.isFalse(StateIO.saveIfCurrent(ctx, newerBak, null, proj, staleEpoch),
                        "stale saveIfCurrent rejected cleanly");
                Expect.isTrue(ctx.projectEpoch() == newerEpoch, "epoch remained at newerEpoch");
                Expect.isTrue(java.util.Arrays.equals(newerBytes, Files.readAllBytes(newerBak.toPath())),
                        "stale save did not overwrite newer backup");
                Expect.equal(newerBak.lastModified(), mtimeAfterNew, "backup timestamp untouched");

                // Unchanged stamp skips redundant backup rewrite.
                Expect.isNull(AutoBackup.backUp(ctx), "unchanged (epoch, stamp) skips redundant backup");

                // Verify clean restore of backup recovers all 10 flushed entries and 10 WebSocket frames.
                SuiteContext verify = new SuiteContext();
                try {
                    int restoredCount = StateIO.restore(verify, newerBak, StateIO.OpenMode.TRUSTED);
                    Expect.equal(restoredCount, 10, "flushed backup holds all 10 log entries");
                    Expect.equal(verify.wsStore().all().size(), 10, "flushed backup holds all 10 ws frames");
                } finally {
                    verify.wsStore().useStore(null);
                    verify.store().useStore(null);
                    StateIO.closeProject(verify);
                    verify.scanChecks().close();
                }

                // Verify temp .saving / .previous files are cleaned up in dir.
                try (var stream = Files.list(dir)) {
                    long leftovers = stream.filter(p -> {
                        String n = p.getFileName().toString();
                        return n.endsWith(".saving") || n.endsWith(".previous") || n.endsWith(".migrate");
                    }).count();
                    Expect.equal(leftovers, 0L, "no temporary save files left behind");
                }
            } finally {
                ctx.wsStore().useStore(null);
                ctx.store().useStore(null);
                StateIO.closeProject(ctx);
                ctx.scanChecks().close();
                deleteTree(dir);
            }
        }));
    }

    @FunctionalInterface private interface Action { void run() throws Exception; }

    private static Runnable checked(Action a) {
        return () -> {
            try { a.run(); }
            catch (RuntimeException re) { throw re; }
            catch (Exception e) { throw new RuntimeException(e); }
        };
    }

    private static void saveProjectFixture(File file, String scopePrefix, String key, String value) throws IOException {
        SuiteContext s = new SuiteContext();
        try {
            s.scope().include().add(Scope.Rule.prefix(scopePrefix, false));
            s.settings().set(key, value);
            StateIO.save(s, file);
        } finally {
            s.wsStore().useStore(null);
            s.store().useStore(null);
            s.scanChecks().close();
        }
    }

    private static void deleteTree(Path root) {
        if (root == null) return;
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
