package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.PrivateFiles;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.core.StoredScope;
import opensuite.core.SuiteContext;
import opensuite.engine.ScanConfig;
import opensuite.engine.ScanConfigStore;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Qualification tests for AX-SETTINGS-01 configuration boundaries, closed allowlists,
 * synthetic secret confidentiality, atomic import validation, StoredScope data-only codec,
 * ScanConfigStore permissions/validation, and AX-THEME-04 appearance compatibility.
 */
public final class ConfigurationBoundaryTest {

    public void run() {
        Harness.suite("AX-SETTINGS-01 configuration boundaries, allowlists, and confidentiality");

        Harness.test("wildcard prefixes and unknown future keys are rejected across user export, project export, and snapshots", () -> {
            Map<String, String> input = new LinkedHashMap<>();
            // Valid reviewed entries including AX-THEME-04 v1/v2 appearance keys
            input.put("ui.theme", "slate-teal");
            input.put("ui.theme.profileId", "slate-teal");
            input.put("ui.theme.baseMode", "dark");
            input.put("ui.theme.schemaVersion", "2");
            input.put("ui.theme.density", "compact");
            input.put("ui.theme.customColors", "accent=#2B7A78,text=#EAEAEA");
            input.put("ui.layout.dashboardSidebar", "340");
            input.put("ui.layout.proxySplit", "0.35");
            input.put("project.bodyCapKb", "256");
            input.put("timeout.connect", "30");

            // Unknown future keys under formerly wildcarded prefixes MUST stay excluded
            String[] unallowlisted = {
                    "inspector.unknownFutureFlag",
                    "editor.request.unknownWidget",
                    "editor.response.customEval",
                    "hotkey.UnreviewedAction",
                    "proxy.customFutureSetting",
                    "project.unreviewedExtension",
                    "http.customSecretHeader",
                    "timeout.futureOverride",
                    "tasks.autostart",          // operational trigger excluded from portable .properties
                    "tasks.schedule"            // operational trigger excluded from portable .properties
            };
            for (String k : unallowlisted) input.put(k, "val-" + k);

            StateIO.SettingsTransferResult userPlan = StateIO.planSettingsTransfer(input, "user");
            Expect.equal(userPlan.settings().size(), 8, "all 8 valid user/AX-THEME-04 keys admitted");
            for (String k : unallowlisted) Expect.isFalse(userPlan.settings().containsKey(k), k + " excluded from user export");

            StateIO.SettingsTransferResult projPlan = StateIO.planSettingsTransfer(input, "project");
            Expect.equal(projPlan.settings().size(), 2, "only reviewed portable project keys admitted");
            for (String k : unallowlisted) Expect.isFalse(projPlan.settings().containsKey(k), k + " excluded from portable project export");
            Expect.isFalse(projPlan.settings().containsKey("ui.theme.profileId"), "theme keys excluded from project export");
            Expect.isFalse(projPlan.settings().containsKey("ui.layout.dashboardSidebar"), "layout keys excluded from project export");

            // Project snapshot excludes unknown proxy.*/project.*/http.* keys cleanly
            Map<String, String> snap = StateIO.projectSettings(input);
            Expect.isTrue(snap.containsKey("project.bodyCapKb") && snap.containsKey("timeout.connect"), "allowlisted snapshot keys retained");
            Expect.isTrue(snap.containsKey("tasks.autostart") && snap.containsKey("tasks.schedule"), "explicit trusted snapshot supports tasks.*");
            Expect.isFalse(snap.containsKey("proxy.customFutureSetting"), "unknown proxy.* key excluded from snapshot");
            Expect.isFalse(snap.containsKey("project.unreviewedExtension"), "unknown project.* key excluded from snapshot");
            Expect.isFalse(snap.containsKey("http.customSecretHeader"), "unknown http.* key excluded from snapshot");
            Expect.isFalse(snap.containsKey("ui.theme.profileId"), "theme keys stay out of project snapshots");
            Expect.isFalse(snap.containsKey("ui.layout.dashboardSidebar"), "workspace layout keys stay out of project snapshots");
        });

        Harness.test("atomic import validation rejects malformed, duplicate, oversized, symlink, credential, and script inputs", checked(() -> {
            Path dir = PrivateFiles.createTempDirectory("ax-settings-import-");
            Settings s = new Settings();
            String[] keys = {"ui.theme", "ui.accent", "ui.fontSize", "ui.zebra",
                    "ui.theme.profileId", "ui.theme.baseMode", "ui.theme.schemaVersion", "ui.theme.density",
                    "ui.theme.customColors", "ui.layout.dashboardSidebar", "backup.minutes", "project.bodyCapKb", "scope.outOfScope.custom"};
            Map<String, String> orig = snapshotKeys(s, keys);
            try {
                s.set("ui.theme", "light");
                s.set("ui.accent", "#112233");
                s.set("ui.fontSize", "12");
                s.set("ui.zebra", "true");
                s.set("backup.minutes", "30");
                s.set("project.bodyCapKb", "64");

                // 1. Out-of-range numeric alongside valid setting -> must not partially apply ui.fontSize!
                Path badRange = dir.resolve("bad-range.properties");
                Files.writeString(badRange, "ui.theme=dark\nui.fontSize=15\nintruder.threads=999999\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "user", badRange);
                Expect.equal(s.get("ui.theme", ""), "light", "ui.theme unchanged on failed range import");
                Expect.equal(s.get("ui.fontSize", ""), "12", "ui.fontSize unchanged on failed range import");

                // 2. Duplicate conflicting property key rejected atomically
                Path dup = dir.resolve("dup.properties");
                Files.writeString(dup, "ui.theme=dark\nui.fontSize=14\nui.fontSize=16\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "user", dup);
                Expect.equal(s.get("ui.theme", ""), "light", "ui.theme unchanged on duplicate key rejection");

                // 3. Invalid type + executable content rejected atomically
                Path exec = dir.resolve("exec.properties");
                Files.writeString(exec, "ui.theme=dark\nui.accent=javascript\\:alert(1)\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "user", exec);
                Expect.equal(s.get("ui.accent", ""), "#112233", "ui.accent unchanged on executable rejection");

                // 4. Secret/credential value leak rejected on portable project import
                Path secretVal = dir.resolve("secret-proj.properties");
                Files.writeString(secretVal, "project.bodyCapKb=512\nproject.name=-----BEGIN RSA PRIVATE KEY-----\\nCANARY\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "project", secretVal);
                Expect.equal(s.get("project.bodyCapKb", ""), "64", "project.bodyCapKb untouched when private key value rejected");

                // 5. Malformed StoredScope value in project import rejected cleanly
                Path badScope = dir.resolve("bad-scope.properties");
                Files.writeString(badScope, "project.bodyCapKb=128\nscope.outOfScope.custom=not_valid_base64_or_scope\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "project", badScope);
                Expect.equal(s.get("project.bodyCapKb", ""), "64", "project.bodyCapKb untouched when malformed StoredScope rejected");

                // 6. Oversized import file (> 1 MiB) rejected
                Path huge = dir.resolve("huge.properties");
                Files.writeString(huge, "ui.theme=light\n# " + "a".repeat(SettingsPolicy.MAX_IMPORT_BYTES + 128) + "\n", StandardCharsets.UTF_8);
                assertImportRejected(s, "user", huge);

                // 7. Valid AX-THEME-04 schema v2 import succeeds cleanly
                Path goodUser = dir.resolve("good-user.properties");
                Files.writeString(goodUser,
                        "ui.theme=slate-teal\nui.theme.profileId=slate-teal\nui.theme.baseMode=dark\n"
                                + "ui.theme.schemaVersion=2\nui.theme.density=comfortable\n"
                                + "ui.theme.customColors=accent\\=#2B7A78\nui.layout.dashboardSidebar=380\n",
                        StandardCharsets.UTF_8);
                StateIO.SettingsTransferResult res = StateIO.importSettingsFromFile(s, "user", goodUser);
                Expect.equal(res.settings().size(), 7, "all 7 AX-THEME-04 appearance settings imported");
                Expect.equal(s.get("ui.theme.density", ""), "comfortable", "density applied cleanly");
                Expect.equal(s.get("ui.layout.dashboardSidebar", ""), "380", "layout preference applied cleanly");
            } finally {
                restoreKeys(s, orig);
                deleteTree(dir);
            }
        }));

        Harness.test("synthetic credential canaries never leak in portable exports while project HTTP evidence survives", checked(() -> {
            Path dir = PrivateFiles.createTempDirectory("ax-settings-canary-");
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            String[] keys = {"auth.platform.rows", "upstream.proxies", "socks.password", "rest.keys", "project.name", "project.bodyCapKb"};
            Map<String, String> orig = snapshotKeys(s, keys);
            try {
                String canary = "CANARY_SECRET_XYZ_987";
                s.set("auth.platform.rows", "true\tapp.test\tbasic\tadmin\t" + canary + "\t\t");
                s.set("upstream.proxies", "true\tHTTP\tproxy.test\t8080\t" + Base64.getEncoder().encodeToString("u".getBytes()) + "\t"
                        + Base64.getEncoder().encodeToString(canary.getBytes()) + "\t*");
                s.set("socks.password", canary);
                s.set("rest.keys", canary);
                s.set("project.name", "https://alice:" + canary + "@target.test/");
                s.set("project.bodyCapKb", "256");

                Path userExport = dir.resolve("user-export.properties");
                Path projExport = dir.resolve("proj-export.properties");
                StateIO.exportSettingsToFile(s, "user", userExport);
                StateIO.exportSettingsToFile(s, "project", projExport);

                String uText = Files.readString(userExport, StandardCharsets.UTF_8);
                String pText = Files.readString(projExport, StandardCharsets.UTF_8);
                Expect.isFalse(uText.contains(canary), "synthetic credential canary absent from user export");
                Expect.isFalse(pText.contains(canary), "synthetic credential canary absent from project export");
                Expect.isTrue(pText.contains("project.bodyCapKb=256"), "safe project setting exported");

                // Legitimate HTTP evidence still saves and restores intact in .osuite files
                HttpService svc = new HttpService("evidence.test", 443, true);
                ctx.scope().include().add(Scope.Rule.prefix("https://evidence.test/", false));
                HttpMessage req = new HttpMessage(Bytes.bytes("GET /data HTTP/1.1\r\nHost: evidence.test\r\n\r\n"));
                HttpMessage resp = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npayload"));
                LogEntry le = new LogEntry("proxy", svc, req);
                le.setResponse(resp);
                ctx.store().add(le);
                File projFile = dir.resolve("evidence.osuite").toFile();
                s.set("project.name", "Safe Name");
                StateIO.save(ctx, projFile);

                SuiteContext reopened = new SuiteContext();
                try {
                    int n = StateIO.restore(reopened, projFile, StateIO.OpenMode.TRUSTED);
                    Expect.equal(n, 1, "legitimate HTTP evidence retained in project file");
                } finally {
                    reopened.wsStore().useStore(null);
                    reopened.store().useStore(null);
                    StateIO.closeProject(reopened);
                    reopened.scanChecks().close();
                }
            } finally {
                ctx.wsStore().useStore(null);
                ctx.store().useStore(null);
                StateIO.closeProject(ctx);
                ctx.scanChecks().close();
                restoreKeys(s, orig);
                deleteTree(dir);
            }
        }));

        Harness.test("malformed trusted project snapshot fails validation before mutating live context", checked(() -> {
            Path dir = PrivateFiles.createTempDirectory("ax-settings-snapfail-");
            SuiteContext clean = new SuiteContext();
            String prevCap = clean.settings().get("project.bodyCapKb", null);
            try {
                File goodFile = dir.resolve("good.osuite").toFile();
                File badFile = dir.resolve("bad-trusted.osuite").toFile();
                clean.scope().include().add(Scope.Rule.prefix("https://alive.test/", false));
                clean.settings().set("project.bodyCapKb", "42");
                StateIO.save(clean, goodFile);

                SuiteContext bad = new SuiteContext();
                try {
                    bad.scope().include().add(Scope.Rule.prefix("https://evil.test/", false));
                    bad.settings().set("project.bodyCapKb", "-999");
                    StateIO.save(bad, badFile);
                } finally {
                    bad.wsStore().useStore(null);
                    bad.store().useStore(null);
                    bad.scanChecks().close();
                }
                clean.settings().set("project.bodyCapKb", "42");

                SuiteContext live = new SuiteContext();
                try {
                    StateIO.restore(live, goodFile, StateIO.OpenMode.TRUSTED);
                    long epochBefore = live.projectEpoch();
                    boolean failed = false;
                    try {
                        StateIO.restore(live, badFile, StateIO.OpenMode.TRUSTED);
                    } catch (Exception expected) {
                        failed = true;
                    }
                    Expect.isTrue(failed, "malformed trusted project snapshot rejected cleanly");
                    Expect.equal(live.projectEpoch(), epochBefore, "live projectEpoch untouched when snapshot validation fails");
                    Expect.equal(live.settings().get("project.bodyCapKb", ""), "42", "live settings untouched on failed restore");
                    Expect.isTrue(live.scope().isInScope(new HttpService("alive.test", 443, true), "/"), "live scope untouched");
                } finally {
                    live.wsStore().useStore(null);
                    live.store().useStore(null);
                    StateIO.closeProject(live);
                    live.scanChecks().close();
                }
            } finally {
                if (prevCap == null) clean.settings().remove("project.bodyCapKb");
                else clean.settings().set("project.bodyCapKb", prevCap);
                clean.wsStore().useStore(null);
                clean.store().useStore(null);
                clean.scanChecks().close();
                deleteTree(dir);
            }
        }));

        Harness.test("StoredScope writes versioned data-only format and tightens legacy deserialization", checked(() -> {
            Settings s = new Settings();
            String key = "http.streaming.scope";
            try {
                StoredScope sc = new StoredScope(s, key);
                sc.scope().include().add(Scope.Rule.prefix("https://stream.test/api", false));
                sc.save();
                String stored = s.get(key, "");
                Expect.isTrue(stored.startsWith("axiom.scope/1\n"), "StoredScope writes data-only format");

                StoredScope reloaded = new StoredScope(s, key);
                Expect.isTrue(reloaded.scope().isInScope(new HttpService("stream.test", 443, true), "/api/events"),
                        "data-only StoredScope round-trips accurately");

                // Legacy non-Scope class (e.g., HashMap) inside Base64 stream must be rejected by tightened filter
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
                    oos.writeObject(new java.util.HashMap<String, String>());
                }
                boolean legacyRejected = false;
                try {
                    StoredScope.decodeAndValidate(Base64.getEncoder().encodeToString(baos.toByteArray()));
                } catch (Exception expected) {
                    legacyRejected = true;
                }
                Expect.isTrue(legacyRejected, "unexpected legacy object type refused by StoredScope");
            } finally {
                s.remove(key);
            }
        }));

        Harness.test("ScanConfigStore enforces owner-only perms, path safety, and strict validation", checked(() -> {
            Path fakeHome = PrivateFiles.createTempDirectory("ax-scanconfig-");
            String prevHome = System.getProperty("user.home");
            System.setProperty("user.home", fakeHome.toString());
            try {
                ScanConfigStore.save("SafePreset", ScanConfig.preset("Fast"));
                Path saved = fakeHome.resolve(".opensuite").resolve("scan-configs").resolve("SafePreset.properties");
                Expect.isTrue(Files.isRegularFile(saved, LinkOption.NOFOLLOW_LINKS), "config file saved");
                if (saved.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(saved, LinkOption.NOFOLLOW_LINKS)),
                            "rw-------", "scan config file has 0600 permissions");
                }
                String txt = Files.readString(saved, StandardCharsets.UTF_8);
                Expect.isTrue(txt.contains("schemaVersion=1"), "scan config writes schemaVersion=1");

                // Inject unknown/rogue key into properties file -> must be refused
                Path rogue = fakeHome.resolve(".opensuite").resolve("scan-configs").resolve("Rogue.properties");
                Files.writeString(rogue, "schemaVersion=1\nname=Rogue\next.command=evil\n", StandardCharsets.UTF_8);
                boolean rogueRejected = false;
                try { ScanConfigStore.load("Rogue"); } catch (IOException expected) { rogueRejected = true; }
                Expect.isTrue(rogueRejected, "ScanConfigStore rejects unallowlisted property");

                // Symlink refused
                Path link = fakeHome.resolve(".opensuite").resolve("scan-configs").resolve("SymlinkCfg.properties");
                try {
                    Files.createSymbolicLink(link, saved);
                    boolean linkRejected = false;
                    try { ScanConfigStore.load("SymlinkCfg"); } catch (IOException expected) { linkRejected = true; }
                    Expect.isTrue(linkRejected, "ScanConfigStore refuses symlink file");
                } catch (UnsupportedOperationException ignore) { }
            } finally {
                System.setProperty("user.home", prevHome);
                deleteTree(fakeHome);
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

    private static void assertImportRejected(Settings s, String kind, Path file) {
        boolean rejected = false;
        try {
            StateIO.importSettingsFromFile(s, kind, file);
        } catch (IOException | IllegalArgumentException expected) {
            rejected = true;
        }
        Expect.isTrue(rejected, "expected rejection importing " + file.getFileName());
    }

    private static Map<String, String> snapshotKeys(Settings s, String[] keys) {
        Map<String, String> m = new LinkedHashMap<>();
        for (String k : keys) m.put(k, s.get(k, null));
        return m;
    }

    private static void restoreKeys(Settings s, Map<String, String> orig) {
        for (var e : orig.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else s.set(e.getKey(), e.getValue());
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
