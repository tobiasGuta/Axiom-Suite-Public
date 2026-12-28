package opensuite.proxy;

import opensuite.core.Bytes;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Os;
import opensuite.core.PrivateFiles;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.spider.Cdp;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.SettingsPolicy;
import opensuite.ui.api.HistoryFilterSpec;
import opensuite.v1.V1DisposableSecretBackend;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verifies EmbeddedBrowser launch hygiene (no CDP/automation flags, hardware GPU enabled by default,
 * no --test-type or --disk-cache-size=1), Axiom Suite browser branding, dynamic concurrent browser
 * profiles, security hygiene, and loopback HTTP history auto-highlighting.
 */
public final class EmbeddedBrowserTest {

    public void run() {
        Harness.suite("embedded browser");

        Harness.test("buildCommand uses clean interactive flags without automation or CDP indicators", () -> {
            Settings s = new Settings();
            s.remove(BrowserFlags.GPU);
            s.remove(BrowserFlags.NO_SANDBOX);
            List<String> cmd = EmbeddedBrowser.buildCommand(
                    "/usr/bin/google-chrome", Path.of("/tmp/ax-profile"), 8080, "spkiPin==", s, false, null);

            Expect.equal(cmd.get(0), "/usr/bin/google-chrome", "binary first");
            Expect.isTrue(cmd.contains("--proxy-server=http://127.0.0.1:8080"), "routes through proxy");
            Expect.isTrue(cmd.contains("--proxy-bypass-list=<-loopback>"), "bypass list set");
            Expect.isTrue(cmd.contains("--ignore-certificate-errors-spki-list=spkiPin=="), "CA SPKI pin set");
            Expect.isTrue(cmd.contains("--disable-quic"), "QUIC disabled");
            Expect.equal(cmd.get(cmd.size() - 1), "http://axiom/", "default start URL uses Axiom branding");

            for (String arg : cmd) {
                Expect.isFalse(arg.startsWith("--remote-debugging-pipe"), "no remote-debugging-pipe: " + arg);
                Expect.isFalse(arg.startsWith("--remote-debugging-port"), "no remote-debugging-port: " + arg);
                Expect.isFalse(arg.equals("--enable-automation"), "no enable-automation");
                Expect.isFalse(arg.equals("--test-type"), "no test-type flag");
                Expect.isFalse(arg.startsWith("--disk-cache-size=1"), "no 1-byte disk cache cripple");
                Expect.isFalse(arg.equals("--disable-gpu"), "hardware GPU enabled by default");
                Expect.isFalse(arg.startsWith("--user-agent"), "stock User-Agent kept");
                Expect.isFalse(arg.equals("--ozone-platform=x11"), "does not force XWayland on Wayland");
            }
            if (!Os.MAC && !Os.WINDOWS) {
                Expect.isTrue(cmd.contains("--class=opensuite-browser"), "WM class set on Linux");
                Expect.isTrue(cmd.contains("--ozone-platform-hint=auto"), "auto ozone platform hint on Linux");
            }
        });

        Harness.test("buildCommand honours explicit browser.gpu=false and browser.noSandbox=true toggles", () -> {
            Settings s = new Settings();
            try {
                s.setBool(BrowserFlags.GPU, false);
                s.setBool(BrowserFlags.NO_SANDBOX, true);
                List<String> cmd = EmbeddedBrowser.buildCommand(
                        "/usr/bin/chromium", Path.of("/tmp/ax-profile"), 9090, "pin==", s, true, "https://example.test/");
                Expect.isTrue(cmd.contains("--disable-gpu"), "browser.gpu=false passes --disable-gpu");
                Expect.isTrue(cmd.contains("--no-sandbox"), "browser.noSandbox=true passes --no-sandbox");
                Expect.isTrue(cmd.contains("--disable-web-security"), "relaxSecurity passes testing flags");
                Expect.equal(cmd.get(cmd.size() - 1), "https://example.test/", "custom start URL preserved");
            } finally {
                s.remove(BrowserFlags.GPU);
                s.remove(BrowserFlags.NO_SANDBOX);
            }
        });

        Harness.test("desktop entry uses Axiom Suite browser branding", () -> {
            String entry = BrowserDesktopEntry.desktopEntryText();
            Expect.isTrue(entry.contains("Name=Axiom Suite browser"), "desktop entry displays Axiom Suite browser");
            Expect.isFalse(entry.contains("Open Suite browser"), "legacy Open Suite browser label removed");
            Expect.isTrue(entry.contains("StartupWMClass=opensuite-browser"), "WMClass preserved for icon matching");
        });

        Harness.test("BrowserProfiles rejects traversal, leading punct, Windows reserved names and bad chars", () -> {
            for (String good : new String[]{ "admin", "acct-a", "role_1", "a", "a".repeat(48) }) {
                Expect.isTrue(BrowserProfiles.isValidSlug(good), "valid slug accepted: " + good);
                Expect.equal(BrowserProfiles.validateSlug(good), good, "validateSlug returns canonical slug: " + good);
            }
            String[] bad = {
                "", ".", "..", "../escape", "a/b", "a\\b", ".hidden", "-flag", "_under",
                "Admin", "has space", "con", "prn", "aux", "nul", "com1", "com9", "lpt1", "lpt9",
                "a\0b", "a".repeat(49)
            };
            for (String s : bad) {
                Expect.isFalse(BrowserProfiles.isValidSlug(s), "invalid slug rejected by isValidSlug: " + s);
                boolean threw = false;
                try {
                    BrowserProfiles.validateSlug(s);
                } catch (IllegalArgumentException expected) {
                    threw = true;
                }
                Expect.isTrue(threw, "validateSlug throws for: " + s);
            }
            Expect.equal(BrowserProfiles.normalizeHighlight(null), "", "null highlight normalizes to empty");
            Expect.equal(BrowserProfiles.normalizeHighlight("none"), "", "'none' normalizes to empty");
            Expect.equal(BrowserProfiles.normalizeHighlight("CYAN"), "cyan", "uppercase valid highlight normalized");
        });

        Harness.test("BrowserProfiles enforces 0700 dirs, 0600 metadata, and refuses symlinks and wide perms", () -> {
            if (Os.WINDOWS) return;
            Path base = null;
            Path outside = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-bp-test").toRealPath();
                outside = PrivateFiles.createTempDirectory("opensuite-bp-outside").toRealPath();
                Path root = base.resolve("profiles");
                BrowserProfiles.rootOverride = root;

                Files.writeString(outside.resolve("keep.txt"), "safe");
                BrowserProfiles.ProfileInfo created = BrowserProfiles.createProfile("admin", "cyan");
                Expect.equal(created.slug(), "admin", "created slug matches");
                Expect.equal(created.highlightColor(), "cyan", "highlight stored");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(root, LinkOption.NOFOLLOW_LINKS)),
                        "rwx------", "profiles root is 0700");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(created.dir(), LinkOption.NOFOLLOW_LINKS)),
                        "rwx------", "profile dir is 0700");
                Path meta = root.resolve("profiles.properties");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(meta, LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "profiles.properties is 0600");
                Expect.isFalse(Files.exists(created.dir().resolve("Default")), "metadata is not inside Chrome Default/");

                // Symlink refusal on launch dir & delete
                Path evilLink = root.resolve("evil");
                Files.createSymbolicLink(evilLink, outside);
                boolean ensureThrew = false;
                try {
                    BrowserProfiles.ensureProfileDir("evil");
                } catch (IOException expected) {
                    ensureThrew = true;
                }
                Expect.isTrue(ensureThrew, "ensureProfileDir refuses symlink");

                boolean deleteThrew = false;
                try {
                    BrowserProfiles.deleteProfile("evil");
                } catch (IOException expected) {
                    deleteThrew = true;
                }
                Expect.isTrue(deleteThrew, "deleteProfile refuses symlink");
                Expect.isTrue(Files.exists(outside.resolve("keep.txt")), "symlink target remains untouched");
                Files.deleteIfExists(evilLink);

                // Insecure pre-existing directory permissions (0755) refused
                Path wide = root.resolve("wide");
                Files.createDirectory(wide, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x")));
                boolean wideThrew = false;
                try {
                    BrowserProfiles.ensureProfileDir("wide");
                } catch (IOException expected) {
                    wideThrew = true;
                }
                Expect.isTrue(wideThrew, "ensureProfileDir refuses 0755 directory");
            } catch (IOException e) {
                throw new RuntimeException(e);
            } finally {
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
                if (outside != null) EmbeddedBrowser.deleteTree(outside.toFile());
            }
        });

        Harness.test("EmbeddedBrowser tracks concurrent processes, preserves persistent profiles, and keeps track(null,null)", () -> {
            if (Os.WINDOWS) return;
            EmbeddedBrowser.shutdown();
            Path tmp1 = null, tmp2 = null, keep = null;
            try {
                tmp1 = PrivateFiles.createTempDirectory("opensuite-conc-1");
                tmp2 = PrivateFiles.createTempDirectory("opensuite-conc-2");
                keep = PrivateFiles.createTempDirectory("opensuite-conc-keep");
                Files.writeString(tmp1.resolve("Local State"), "{}");
                Files.writeString(tmp2.resolve("Local State"), "{}");
                Files.writeString(keep.resolve("Preferences"), "{\"ok\":true}");

                Process p1 = new ProcessBuilder("sleep", "60").start();
                Process p2 = new ProcessBuilder("sleep", "60").start();
                Process p3 = new ProcessBuilder("sleep", "60").start();
                EmbeddedBrowser.track(p1, tmp1);
                EmbeddedBrowser.track(p2, tmp2);
                EmbeddedBrowser.trackProfile(p3, null, keep, "kept-acct", null);

                Expect.isTrue(EmbeddedBrowser.isRunning(), "isRunning true while concurrent instances live");
                Expect.isTrue(EmbeddedBrowser.isProfileRunning("kept-acct"), "named profile reported running");
                Expect.isTrue(EmbeddedBrowser.runningProfileSlugs().contains("kept-acct"), "running slugs contains kept-acct");

                EmbeddedBrowser.shutdown();
                Expect.isFalse(p1.isAlive(), "first process terminated");
                Expect.isFalse(p2.isAlive(), "second process terminated");
                Expect.isFalse(p3.isAlive(), "third process terminated");
                Expect.isFalse(EmbeddedBrowser.isRunning(), "isRunning false after shutdown");
                Expect.isFalse(Files.exists(tmp1), "first throwaway dir removed");
                Expect.isFalse(Files.exists(tmp2), "second throwaway dir removed");
                Expect.isTrue(Files.exists(keep.resolve("Preferences")), "persistent profile data preserved");

                // Legacy contract for BrowserInstallerTest
                Process p4 = new ProcessBuilder("sleep", "60").start();
                EmbeddedBrowser.track(p4, null);
                Expect.isTrue(EmbeddedBrowser.isRunning(), "track(p4, null) marks running");
                EmbeddedBrowser.track(null, null);
                Expect.isFalse(EmbeddedBrowser.isRunning(), "track(null, null) clears tracked state");
                p4.destroyForcibly();
                p4.waitFor();
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                EmbeddedBrowser.shutdown();
                if (tmp1 != null) EmbeddedBrowser.deleteTree(tmp1.toFile());
                if (tmp2 != null) EmbeddedBrowser.deleteTree(tmp2.toFile());
                if (keep != null) EmbeddedBrowser.deleteTree(keep.toFile());
            }
        });

        Harness.test("Live profile collision guard protects cache and detects live vs stale SingletonLock", () -> {
            if (Os.WINDOWS) return;
            EmbeddedBrowser.shutdown();
            Path base = null;
            Process dummy = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-lock-test").toRealPath();
                BrowserProfiles.rootOverride = base;
                BrowserProfiles.ProfileInfo info = BrowserProfiles.createProfile("live-a", "red");
                Path cacheFile = info.dir().resolve("Default/Cache/keep.bin");
                Files.createDirectories(cacheFile.getParent());
                Files.writeString(cacheFile, "cache-bytes");

                dummy = new ProcessBuilder("sleep", "60").start();
                EmbeddedBrowser.trackProfile(dummy, null, info.dir(), "live-a", null);

                String busy = EmbeddedBrowser.checkProfileAvailable(info.dir(), "live-a");
                Expect.notNull(busy, "active tracked process detected");
                Expect.isTrue(busy.contains("already open"), "message explains profile is open");

                boolean clearThrew = false;
                try {
                    BrowserProfiles.clearProfileCache("live-a");
                } catch (IOException expected) {
                    clearThrew = true;
                }
                Expect.isTrue(clearThrew, "clearProfileCache refuses while profile running");
                Expect.isTrue(Files.exists(cacheFile), "Default/Cache/keep.bin untouched");

                EmbeddedBrowser.shutdown();
                dummy = null;

                // POSIX SingletonLock pointing at live current PID vs dead child PID
                Path lockDir = base.resolve("lockprobe");
                Files.createDirectories(lockDir);
                Path singleton = lockDir.resolve("SingletonLock");
                Files.createSymbolicLink(singleton, Path.of("127.0.0.1-" + ProcessHandle.current().pid()));
                Expect.isTrue(EmbeddedBrowser.hasLiveProfileLock(lockDir), "live SingletonLock PID detected");
                Files.delete(singleton);

                Process ended = new ProcessBuilder("true").start();
                ended.waitFor();
                Files.createSymbolicLink(singleton, Path.of("127.0.0.1-" + ended.pid()));
                Expect.isFalse(EmbeddedBrowser.hasLiveProfileLock(lockDir), "dead SingletonLock PID ignored as stale");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (dummy != null && dummy.isAlive()) dummy.destroyForcibly();
                EmbeddedBrowser.shutdown();
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
            }
        });

        Harness.test("Concurrent profile endpoints tag HTTP history without modifying outbound wire headers", () -> {
            Path caDir = null;
            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            List<String> capturedRequests = Collections.synchronizedList(new ArrayList<>());

            try (ServerSocket origin = new ServerSocket(0, 16, InetAddress.getLoopbackAddress())) {
                caDir = PrivateFiles.createTempDirectory("opensuite-ep-ca");
                Thread originThread = new Thread(() -> {
                    while (!origin.isClosed()) {
                        try (Socket c = origin.accept()) {
                            c.setSoTimeout(5000);
                            BufferedReader r = new BufferedReader(
                                    new InputStreamReader(c.getInputStream(), StandardCharsets.ISO_8859_1));
                            StringBuilder raw = new StringBuilder();
                            String line;
                            while ((line = r.readLine()) != null) {
                                raw.append(line).append("\r\n");
                                if (line.isEmpty()) break;
                            }
                            if (raw.length() > 0) {
                                capturedRequests.add(raw.toString());
                                byte[] body = "target-ok".getBytes(StandardCharsets.UTF_8);
                                OutputStream out = c.getOutputStream();
                                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length
                                        + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                                out.write(body);
                                out.flush();
                            }
                        } catch (IOException ignored) {}
                    }
                }, "test-ep-origin");
                originThread.setDaemon(true);
                originThread.start();

                SuiteContext ctx = new SuiteContext();
                ProxyServer server = new ProxyServer(ctx, caDir, backend);
                int basePort;
                try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                    basePort = probe.getLocalPort();
                }
                server.listeners().get(0).port = basePort;
                server.startAll();

                try (ProxyServer.ProfileProxyEndpoint epA = server.openProfileEndpoint("acct-a", "cyan");
                     ProxyServer.ProfileProxyEndpoint epB = server.openProfileEndpoint("acct-b", "orange")) {
                    Expect.equal(server.openProfileEndpointCount(), 2, "two concurrent endpoints registered");
                    String hostHeader = "127.0.0.1:" + origin.getLocalPort();
                    String ua = "Mozilla/5.0 TestBrowser/1.0";

                    sendProxiedHttp(epA.port(), "http://" + hostHeader + "/probe-a", hostHeader, ua);
                    sendProxiedHttp(epB.port(), "http://" + hostHeader + "/probe-b", hostHeader, ua);

                    Expect.equal(capturedRequests.size(), 2, "origin received both requests");
                    for (String reqRaw : capturedRequests) {
                        Expect.isFalse(reqRaw.contains("acct-a"), "no acct-a leak in outbound request");
                        Expect.isFalse(reqRaw.contains("acct-b"), "no acct-b leak in outbound request");
                        Expect.isFalse(reqRaw.toLowerCase().contains("x-opensuite"), "no custom header injected");
                        Expect.isFalse(reqRaw.toLowerCase().contains("x-profile"), "no profile header injected");
                        Expect.isTrue(reqRaw.contains("User-Agent: " + ua), "User-Agent preserved untouched");
                    }

                    // Normalize header lines (excluding target path) to confirm zero header difference
                    String hA = headerLinesWithoutRequestLine(capturedRequests.get(0));
                    String hB = headerLinesWithoutRequestLine(capturedRequests.get(1));
                    Expect.equal(hA, hB, "outbound headers from both profiles are byte-identical");

                    List<LogEntry> logged = ctx.store().all();
                    Expect.equal(logged.size(), 2, "both exchanges recorded in MessageStore");

                    Map<String, LogEntry> byPath = new LinkedHashMap<>();
                    for (LogEntry e : logged) {
                        byPath.put(e.request().path(), e);
                    }
                    LogEntry eA = byPath.get("/probe-a");
                    LogEntry eB = byPath.get("/probe-b");
                    Expect.notNull(eA, "/probe-a recorded");
                    Expect.notNull(eB, "/probe-b recorded");
                    Expect.equal(eA.highlight(), "cyan", "acct-a auto-highlighted cyan");
                    Expect.isTrue(eA.notes().contains("[profile:acct-a]"), "acct-a note stamped");
                    Expect.equal(eB.highlight(), "orange", "acct-b auto-highlighted orange");
                    Expect.isTrue(eB.notes().contains("[profile:acct-b]"), "acct-b note stamped");

                    HistoryFilterSpec filterA = HistoryFilterSpec.everything();
                    filterA.searchTerm = "[profile:acct-a]";
                    filterA.prepare();
                    Expect.isTrue(filterA.test(new LogEntryRecord(eA), null, null), "filter matches acct-a");
                    Expect.isFalse(filterA.test(new LogEntryRecord(eB), null, null), "filter excludes acct-b");
                } finally {
                    server.stopAll();
                }
                Expect.equal(server.openProfileEndpointCount(), 0, "all profile endpoints closed on teardown");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (caDir != null) EmbeddedBrowser.deleteTree(caDir.toFile());
            }
        });

        Harness.test("browser.activeProfile is classified RUNTIME_ONLY", () -> {
            Expect.equal(SettingsPolicy.classify(BrowserFlags.ACTIVE_PROFILE),
                    SettingsPolicy.OwnershipClass.RUNTIME_ONLY,
                    "browser.activeProfile must remain strictly installation-local");
        });

        Harness.test("Regular ProxyServer listeners never inherit profile highlight or notes while profile endpoint is open or after close", () -> {
            Path caDir = null;
            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();

            try (ServerSocket origin = new ServerSocket(0, 16, InetAddress.getLoopbackAddress())) {
                caDir = PrivateFiles.createTempDirectory("opensuite-reg-ep-ca");
                Thread originThread = new Thread(() -> {
                    while (!origin.isClosed()) {
                        try (Socket c = origin.accept()) {
                            c.setSoTimeout(5000);
                            BufferedReader r = new BufferedReader(
                                    new InputStreamReader(c.getInputStream(), StandardCharsets.ISO_8859_1));
                            StringBuilder raw = new StringBuilder();
                            String line;
                            while ((line = r.readLine()) != null) {
                                raw.append(line).append("\r\n");
                                if (line.isEmpty()) break;
                            }
                            if (raw.length() > 0) {
                                byte[] body = "target-ok".getBytes(StandardCharsets.UTF_8);
                                OutputStream out = c.getOutputStream();
                                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length
                                        + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                                out.write(body);
                                out.flush();
                            }
                        } catch (IOException ignored) {}
                    }
                }, "test-reg-ep-origin");
                originThread.setDaemon(true);
                originThread.start();

                SuiteContext ctx = new SuiteContext();
                ctx.settings().set(BrowserFlags.ACTIVE_PROFILE, "acct-active");
                ProxyServer server = new ProxyServer(ctx, caDir, backend);
                int regPort1;
                int regPort2;
                try (ServerSocket probe1 = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
                     ServerSocket probe2 = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                    regPort1 = probe1.getLocalPort();
                    regPort2 = probe2.getLocalPort();
                }
                server.listeners().get(0).port = regPort1;
                ProxyListener listener2 = new ProxyListener(regPort2);
                listener2.bind = ProxyListener.Bind.LOOPBACK;
                listener2.bindAddress = "127.0.0.1";
                listener2.running = true;
                server.listeners().add(listener2);
                server.startAll();

                String hostHeader = "127.0.0.1:" + origin.getLocalPort();
                String ua = "Mozilla/5.0 TestBrowser/1.0";
                try {
                    try (ProxyServer.ProfileProxyEndpoint ep = server.openProfileEndpoint("acct-active", "orange")) {
                        sendProxiedHttp(ep.port(), "http://" + hostHeader + "/profile-open", hostHeader, ua);
                        sendProxiedHttp(regPort1, "http://" + hostHeader + "/reg1-while-open", hostHeader, ua);
                        sendProxiedHttp(regPort2, "http://" + hostHeader + "/reg2-while-open", hostHeader, ua);
                    }
                    // Profile endpoint is now closed; ACTIVE_PROFILE remains set in settings
                    Expect.equal(server.openProfileEndpointCount(), 0, "profile endpoint closed");
                    Expect.equal(BrowserFlags.activeProfile(ctx.settings()), "acct-active",
                            "browser.activeProfile still set after profile close");

                    sendProxiedHttp(regPort1, "http://" + hostHeader + "/reg1-after-close", hostHeader, ua);
                    sendProxiedHttp(regPort2, "http://" + hostHeader + "/reg2-after-close", hostHeader, ua);

                    List<LogEntry> logged = ctx.store().all();
                    Expect.equal(logged.size(), 5, "all five exchanges recorded");
                    Map<String, LogEntry> byPath = new LinkedHashMap<>();
                    for (LogEntry e : logged) {
                        byPath.put(e.request().path(), e);
                    }

                    LogEntry prof = byPath.get("/profile-open");
                    Expect.notNull(prof, "/profile-open recorded");
                    Expect.equal(prof.highlight(), "orange", "profile endpoint entry highlighted orange");
                    Expect.isTrue(prof.notes().contains("[profile:acct-active]"), "profile endpoint entry tagged");

                    for (String path : new String[] {
                            "/reg1-while-open", "/reg2-while-open", "/reg1-after-close", "/reg2-after-close" }) {
                        LogEntry e = byPath.get(path);
                        Expect.notNull(e, path + " recorded");
                        Expect.isTrue(e.highlight() == null || e.highlight().isEmpty(),
                                path + " on regular listener must not have highlight (got '" + e.highlight() + "')");
                        Expect.isTrue(e.notes() != null && e.notes().isEmpty(),
                                path + " on regular listener must have empty notes (got '" + e.notes() + "')");
                    }
                } finally {
                    server.stopAll();
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (caDir != null) EmbeddedBrowser.deleteTree(caDir.toFile());
            }
        });

        Harness.test("BrowserProfileTheme seeds 0700 Default dir and 0600 Preferences/Local State with Chrome theme color", () -> {
            if (Os.WINDOWS) return;
            Path base = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-theme-fresh").toRealPath();
                BrowserProfiles.rootOverride = base;
                BrowserProfiles.ProfileInfo info = BrowserProfiles.createProfile("acct-cyan", "cyan");
                BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-cyan", "cyan");

                Path defDir = info.dir().resolve("Default");
                Path prefsFile = defDir.resolve("Preferences");
                Path stateFile = info.dir().resolve("Local State");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(defDir, LinkOption.NOFOLLOW_LINKS)),
                        "rwx------", "Default dir is 0700");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(prefsFile, LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "Preferences is 0600");
                Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(stateFile, LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "Local State is 0600");

                Integer expectedSk = BrowserProfileTheme.skColor("cyan");
                Expect.notNull(expectedSk, "cyan SkColor non-null");
                Expect.equal(expectedSk.intValue(), (0xFF << 24) | 0x66D9E8, "cyan signed 32-bit SkColor matches");

                Cdp.JsonValue prefs = Cdp.JsonValue.parse(Files.readString(prefsFile, StandardCharsets.UTF_8));
                Expect.equal(prefs.get("profile").get("name").asString(), "acct-cyan", "Preferences profile.name");
                Expect.isFalse(prefs.get("profile").get("using_default_name").asBoolean(), "Preferences using_default_name false");
                Expect.equal(prefs.get("extensions").get("theme").get("id").asString(), "user_color_theme_id", "extensions.theme.id");
                Expect.equal(prefs.get("extensions").get("theme").get("system_theme").asInt(), 0, "extensions.theme.system_theme=0");
                Expect.isFalse(prefs.get("browser").get("theme").get("follows_system_colors").asBoolean(), "follows_system_colors=false");
                Expect.equal(prefs.get("browser").get("theme").get("user_color2").asInt(), expectedSk.intValue(), "user_color2");
                Expect.equal(prefs.get("browser").get("theme").get("color_variant2").asInt(), 3, "color_variant2=3");

                Cdp.JsonValue local = Cdp.JsonValue.parse(Files.readString(stateFile, StandardCharsets.UTF_8));
                Cdp.JsonValue defCache = local.get("profile").get("info_cache").get("Default");
                Expect.equal(defCache.get("name").asString(), "acct-cyan", "Local State Default.name");
                Expect.equal(defCache.get("shortcut_name").asString(), "acct-cyan", "Local State shortcut_name");
                Expect.isFalse(defCache.get("is_using_default_name").asBoolean(), "Local State is_using_default_name false");
                Expect.equal(defCache.get("profile_highlight_color").asInt(), expectedSk.intValue(), "Local State profile_highlight_color");

                Expect.isTrue(BrowserProfileTheme.skColor("") == null, "empty highlight returns null SkColor");
                Set<Integer> seenColors = new HashSet<>();
                for (String c : BrowserProfiles.HIGHLIGHT_COLORS) {
                    if (c.isEmpty()) continue;
                    Integer sk = BrowserProfileTheme.skColor(c);
                    Expect.notNull(sk, "palette SkColor non-null for " + c);
                    Expect.isTrue(sk.intValue() < 0, "opaque ARGB SkColor is signed negative int for " + c);
                    Expect.isTrue(seenColors.add(sk), "distinct SkColor for " + c);
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            } finally {
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
            }
        });

        Harness.test("BrowserProfileTheme merges Preferences/Local State losslessly and never mutates running profiles", () -> {
            if (Os.WINDOWS) return;
            EmbeddedBrowser.shutdown();
            Path base = null;
            Process dummy = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-theme-merge").toRealPath();
                BrowserProfiles.rootOverride = base;
                BrowserProfiles.ProfileInfo info = BrowserProfiles.createProfile("acct-merge", "");
                Path defDir = info.dir().resolve("Default");
                PrivateFiles.ensureDirectory(defDir);
                Path prefsFile = defDir.resolve("Preferences");
                Path stateFile = info.dir().resolve("Local State");

                Files.writeString(prefsFile,
                        "{\"homepage\":\"https://example.test/\",\"download\":{\"default_directory\":\"/tmp/dl\"},"
                                + "\"browser\":{\"window_placement\":{\"left\":100,\"top\":200}},\"profile\":{\"last_used\":\"Default\"}}",
                        StandardCharsets.UTF_8);
                Files.writeString(stateFile,
                        "{\"os_crypt\":{\"encrypted_key\":\"abc\"},\"profile\":{\"info_cache\":{\"Default\":{\"active_time\":1700000000.5}}}}",
                        StandardCharsets.UTF_8);

                BrowserProfiles.setHighlight("acct-merge", "orange");
                int orangeSk = BrowserProfileTheme.skColor("orange");

                Cdp.JsonValue prefs = Cdp.JsonValue.parse(Files.readString(prefsFile, StandardCharsets.UTF_8));
                Expect.equal(prefs.get("homepage").asString(), "https://example.test/", "homepage preserved");
                Expect.equal(prefs.get("download").get("default_directory").asString(), "/tmp/dl", "download dir preserved");
                Expect.equal(prefs.get("browser").get("window_placement").get("left").asInt(), 100, "window left preserved");
                Expect.equal(prefs.get("browser").get("window_placement").get("top").asInt(), 200, "window top preserved");
                Expect.equal(prefs.get("profile").get("last_used").asString(), "Default", "profile.last_used preserved");
                Expect.equal(prefs.get("browser").get("theme").get("user_color2").asInt(), orangeSk, "orange user_color2 set");

                Cdp.JsonValue local = Cdp.JsonValue.parse(Files.readString(stateFile, StandardCharsets.UTF_8));
                Expect.equal(local.get("os_crypt").get("encrypted_key").asString(), "abc", "os_crypt preserved");
                Expect.equal(String.valueOf(local.get("profile").get("info_cache").get("Default").get("active_time").asDouble()),
                        "1.7000000005E9", "active_time preserved");
                Expect.equal(local.get("profile").get("info_cache").get("Default").get("profile_highlight_color").asInt(),
                        orangeSk, "Local State orange color set");

                // While profile is running, setHighlight updates metadata but must NOT touch JSON on disk
                dummy = new ProcessBuilder("sleep", "60").start();
                EmbeddedBrowser.trackProfile(dummy, null, info.dir(), "acct-merge", null);
                BrowserProfiles.setHighlight("acct-merge", "red");
                Expect.equal(BrowserProfiles.highlightOf("acct-merge"), "red", "metadata updated while running");
                Cdp.JsonValue stillOrange = Cdp.JsonValue.parse(Files.readString(prefsFile, StandardCharsets.UTF_8));
                Expect.equal(stillOrange.get("browser").get("theme").get("user_color2").asInt(), orangeSk,
                        "running profile Preferences untouched");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (dummy != null && dummy.isAlive()) dummy.destroyForcibly();
                EmbeddedBrowser.shutdown();
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
            }
        });

        Harness.test("BrowserProfileTheme clears only Chrome color theme keys on None and keeps third-party theme IDs", () -> {
            if (Os.WINDOWS) return;
            Path base = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-theme-reset").toRealPath();
                BrowserProfiles.rootOverride = base;
                BrowserProfiles.ProfileInfo info = BrowserProfiles.createProfile("acct-reset", "blue");
                Path defDir = info.dir().resolve("Default");
                PrivateFiles.ensureDirectory(defDir);
                Path prefsFile = defDir.resolve("Preferences");
                Path stateFile = info.dir().resolve("Local State");

                Files.writeString(prefsFile,
                        "{\"homepage\":\"https://keep.test/\",\"download\":{\"default_directory\":\"/tmp/keep\"},"
                                + "\"browser\":{\"window_placement\":{\"left\":50}}}",
                        StandardCharsets.UTF_8);

                BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-reset", "blue");
                BrowserProfiles.setHighlight("acct-reset", "");

                Cdp.JsonValue prefs = Cdp.JsonValue.parse(Files.readString(prefsFile, StandardCharsets.UTF_8));
                Expect.equal(prefs.get("profile").get("name").asString(), "acct-reset", "profile.name retained on reset");
                Expect.equal(prefs.get("homepage").asString(), "https://keep.test/", "homepage retained on reset");
                Expect.equal(prefs.get("download").get("default_directory").asString(), "/tmp/keep", "download dir retained on reset");
                Expect.equal(prefs.get("browser").get("window_placement").get("left").asInt(), 50, "window_placement retained on reset");
                Expect.isTrue(prefs.get("browser").get("theme").get("user_color2") == null, "user_color2 removed");
                Expect.isTrue(prefs.get("browser").get("theme").get("color_variant2") == null, "color_variant2 removed");
                Expect.isTrue(prefs.get("extensions").get("theme").get("id") == null, "user_color_theme_id removed");

                Cdp.JsonValue local = Cdp.JsonValue.parse(Files.readString(stateFile, StandardCharsets.UTF_8));
                Expect.isTrue(local.get("profile").get("info_cache").get("Default").get("profile_highlight_color") == null,
                        "profile_highlight_color removed");

                // Third-party extension theme ID must be preserved when highlight is cleared
                Files.writeString(prefsFile,
                        "{\"extensions\":{\"theme\":{\"id\":\"custom_ext_abc\"}}}",
                        StandardCharsets.UTF_8);
                BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-reset", "");
                Cdp.JsonValue extKept = Cdp.JsonValue.parse(Files.readString(prefsFile, StandardCharsets.UTF_8));
                Expect.equal(extKept.get("extensions").get("theme").get("id").asString(), "custom_ext_abc",
                        "third-party extension theme ID preserved");
            } catch (IOException e) {
                throw new RuntimeException(e);
            } finally {
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
            }
        });

        Harness.test("BrowserProfileTheme fails safe on malformed JSON and refuses symlinks", () -> {
            if (Os.WINDOWS) return;
            Path base = null;
            Path outside = null;
            try {
                base = PrivateFiles.createTempDirectory("opensuite-theme-safe").toRealPath();
                outside = PrivateFiles.createTempDirectory("opensuite-theme-outside").toRealPath();
                BrowserProfiles.rootOverride = base;
                BrowserProfiles.ProfileInfo info = BrowserProfiles.createProfile("acct-safe", "green");
                Path defDir = info.dir().resolve("Default");
                PrivateFiles.ensureDirectory(defDir);
                Path prefsFile = defDir.resolve("Preferences");
                Path stateFile = info.dir().resolve("Local State");

                String badPrefs = "{not valid json";
                String badState = "{\"a\":1} trailing";
                Files.writeString(prefsFile, badPrefs, StandardCharsets.UTF_8);
                Files.writeString(stateFile, badState, StandardCharsets.UTF_8);

                BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-safe", "green");
                Expect.equal(Files.readString(prefsFile, StandardCharsets.UTF_8), badPrefs, "malformed Preferences left untouched");
                Expect.equal(Files.readString(stateFile, StandardCharsets.UTF_8), badState, "malformed Local State left untouched");

                // Symlink on Preferences refused without touching target
                Path extTarget = outside.resolve("secret.json");
                Files.writeString(extTarget, "{\"secret\":true}", StandardCharsets.UTF_8);
                Files.delete(prefsFile);
                Files.createSymbolicLink(prefsFile, extTarget);
                boolean prefSymThrew = false;
                try {
                    BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-safe", "green");
                } catch (IOException expected) {
                    prefSymThrew = true;
                }
                Expect.isTrue(prefSymThrew, "symlinked Preferences refused");
                Expect.equal(Files.readString(extTarget, StandardCharsets.UTF_8), "{\"secret\":true}", "Preferences symlink target untouched");

                // Restore real Preferences, then symlink on Local State refused
                Files.delete(prefsFile);
                Files.delete(stateFile);
                Files.createSymbolicLink(stateFile, extTarget);
                boolean stateSymThrew = false;
                try {
                    BrowserProfileTheme.seedChromeAppearance(info.dir(), "acct-safe", "green");
                } catch (IOException expected) {
                    stateSymThrew = true;
                }
                Expect.isTrue(stateSymThrew, "symlinked Local State refused");
                Expect.equal(Files.readString(extTarget, StandardCharsets.UTF_8), "{\"secret\":true}", "Local State symlink target untouched");
            } catch (IOException e) {
                throw new RuntimeException(e);
            } finally {
                BrowserProfiles.rootOverride = null;
                if (base != null) EmbeddedBrowser.deleteTree(base.toFile());
                if (outside != null) EmbeddedBrowser.deleteTree(outside.toFile());
            }
        });
    }

    private static void sendProxiedHttp(int proxyPort, String url, String hostHeader, String userAgent) throws IOException {
        try (Socket s = new Socket(InetAddress.getLoopbackAddress(), proxyPort)) {
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            InputStream in = s.getInputStream();
            String req = "GET " + url + " HTTP/1.1\r\n"
                    + "Host: " + hostHeader + "\r\n"
                    + "User-Agent: " + userAgent + "\r\n"
                    + "Connection: close\r\n\r\n";
            out.write(req.getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            byte[] resp = in.readAllBytes();
            String text = Bytes.str(resp);
            Expect.isTrue(text.contains("200 OK") && text.contains("target-ok"), "proxied response OK for " + url);
        }
    }

    private static String headerLinesWithoutRequestLine(String rawRequest) {
        int firstNewline = rawRequest.indexOf("\r\n");
        return firstNewline < 0 ? rawRequest : rawRequest.substring(firstNewline + 2);
    }
}
