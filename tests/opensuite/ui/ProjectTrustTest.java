package opensuite.ui;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.Map;

/** Project open modes and portable settings. */
public final class ProjectTrustTest {

    public void run() {
        Harness.suite("project file trust");

        Harness.test("a data-only open ignores a local mark and old automatic trust and preserves the source", () -> {
            try { verifyDataOnlyCopy(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("credential groups, their destinations and verification choices are local", () -> {
            Map<String, String> all = new LinkedHashMap<>();
            String[] local = {"socks.host", "socks.password", "socks.overrideProject", "upstream.proxies",
                    "auth.platform.rows", "tls.client.rows", "rest.keys",
                    "tls.verifyUpstream", "tls.ca.rows", "browser.noSandbox",
                    "browser.relaxSecurity", "browser.storeData", "browser.dataFolder", "browser.activeProfile",
                    "startup.trustProjects"};
            for (String k : local) all.put(k, "placeholder");
            all.put("project.name", "p");
            all.put("ui.theme", "light");
            Expect.equal(StateIO.projectSettings(all), Map.of("project.name", "p"), "only the portable project setting travels");
            Expect.equal(SettingsDialog.settingsOfKind(all, "project"), Map.of("project.name", "p"), "project settings export and import");
            Expect.equal(SettingsDialog.settingsOfKind(all, "user"), Map.of("ui.theme", "light"), "user settings export and import");
            Expect.isFalse(StateIO.isSafeUserExportKey(opensuite.proxy.BrowserFlags.ACTIVE_PROFILE),
                    "browser.activeProfile is excluded from user settings export");
            Expect.isFalse(StateIO.isSafeProjectExportKey(opensuite.proxy.BrowserFlags.ACTIVE_PROFILE),
                    "browser.activeProfile is excluded from project settings export");
            Expect.isTrue(StateIO.projectSettings(null).isEmpty(), "nothing in, nothing out");
        });

        Harness.test("a trusted file brings project settings only: user settings stay with the installation", () -> {
            java.util.Map<String, String> all = new java.util.LinkedHashMap<>();
            // What a project owns.
            all.put("project.bodyCapKb", "64");
            all.put("scope.outOfScope.mode", "drop");
            all.put("proxy.logOutOfScope", "false");
            all.put("repeater.follow", "always");
            all.put("http.http2", "true");
            all.put("timeout.connect", "30");
            all.put("dns.overrides", "example.test\t127.0.0.1");
            all.put("tls.verifyUpstream", "false");
            all.put("tasks.autostart", "true");
            all.put(StateIO.INSTALL_ID, "someone");
            // What belongs to the installation.
            String[] theirs = { "rest.running", "rest.url", "rest.noKey", "rest.keys", "browser.noSandbox", "browser.relaxSecurity",
                    "browser.dataFolder", "browser.activeProfile", "browser.logFolder", "perf.logDir", "temp.dir", "startup.trustProjects", "startup.pauseTasks",
                    "suite.noConfirmClose", "updates.channel", "backup.auto", "logging.proxy.requests", "logging.proxy.requests.file",
                    "tls.verifyUpstream", "tls.ca.rows", "tls.java.disableSni", "proxy.intercept.startup", "ui.theme", "editor.font",
                    "hotkey.Send to Repeater", "intruder.threads", "a.setting.nobody.has.thought.of" };
            for (String k : theirs) all.put(k, "x");
            java.util.Map<String, String> kept = StateIO.projectSettings(all);
            for (String k : theirs) Expect.isFalse(kept.containsKey(k), k + " stays with the installation");
            for (String k : new String[]{ "project.bodyCapKb", "scope.outOfScope.mode", "proxy.logOutOfScope", "repeater.follow", "http.http2",
                    "timeout.connect", "dns.overrides", "tasks.autostart", StateIO.INSTALL_ID })
                Expect.isTrue(kept.containsKey(k), k + " travels with the project");
        });

        Harness.test("Load and Save settings take only their own kind, and never secrets, paths or unknown keys", () -> {
            Map<String, String> file = new LinkedHashMap<>();
            file.put("ui.theme", "dark");
            file.put("startup.pauseTasks", "true");
            file.put("hotkey.Send to Repeater", "ctrl R");
            file.put("rest.running", "true");
            file.put("rest.noKey", "true");
            file.put("rest.url", "http://127.0.0.1:1337");
            file.put("perf.debugId", "debug-123");
            file.put("temp.dir", "/tmp/work");
            file.put("ext.apiToken", "tok-123");
            file.put("logging.proxy.requests.file", "/tmp/proxy.log");
            file.put("custom.unknown", "value");
            file.put("browser.noSandbox", "true");
            file.put("startup.trustProjects", "true");
            file.put("tls.ca.rows", "evil");
            file.put("timeout.connect", "30");
            file.put("project.bodyCapKb", "64");
            file.put(StateIO.INSTALL_ID, "x");
            file.put(StateIO.INSTALL_SECRET, "00");
            Map<String, String> project = SettingsDialog.settingsOfKind(file, "project");
            Expect.equal(String.join(",", project.keySet()), "timeout.connect,project.bodyCapKb", "a project settings file brings allowlisted project settings only");
            Map<String, String> user = SettingsDialog.settingsOfKind(file, "user");
            Expect.equal(String.join(",", user.keySet()), "ui.theme,startup.pauseTasks,hotkey.Send to Repeater",
                    "a user settings file brings allowlisted user settings only");
            for (String blocked : new String[] { "timeout.connect", "rest.running", "rest.noKey", "rest.url",
                    "perf.debugId", "temp.dir", "ext.apiToken", "logging.proxy.requests.file", "custom.unknown",
                    "browser.noSandbox", "startup.trustProjects", "tls.ca.rows",
                    StateIO.INSTALL_ID, StateIO.INSTALL_SECRET }) {
                Expect.isFalse(user.containsKey(blocked), blocked + " must not be imported/exported in user settings");
            }
        });

        Harness.test("closing a project takes its settings out of the user's store and puts the user's own back", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            StateIO.closeProject(ctx);   // any project an earlier test opened
            s.set("project.bodyCapKb", "10");
            s.remove("timeout.connect");
            s.set("ui.theme", "mine");
            try {
                Map<String, String> file = new LinkedHashMap<>();
                file.put("project.bodyCapKb", "99");
                file.put("timeout.connect", "45");
                file.put(StateIO.INSTALL_ID, "x");
                StateIO.applySettings(ctx, file, null);
                Expect.equal(s.get("project.bodyCapKb", ""), "99", "the project's value while it is open");
                Expect.equal(s.get("timeout.connect", ""), "45", "a setting the user never had");
                s.set("repeater.follow", "always");   // changed while the project was open
                StateIO.closeProject(ctx);
                Expect.equal(s.get("project.bodyCapKb", ""), "10", "the user's own value is back");
                Expect.equal(s.get("timeout.connect", "unset"), "unset", "the project's own setting is gone");
                Expect.equal(s.get("repeater.follow", "unset"), "unset", "a project setting changed in the project goes with it");
                Expect.equal(s.get("ui.theme", ""), "mine", "user settings are untouched");
            } finally {
                StateIO.closeProject(ctx);
                for (String k : new String[]{ "project.bodyCapKb", "timeout.connect", "ui.theme", "repeater.follow" }) s.remove(k);
            }
        });

        Harness.test("opening a trusted file leaves the REST API and other user settings as they were", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            java.util.Map<String, String> file = new java.util.LinkedHashMap<>();
            file.put("rest.running", "true");
            file.put("rest.noKey", "true");
            file.put("rest.url", "http://0.0.0.0:1337");
            file.put("perf.logDir", "/somewhere/else");
            file.put("project.bodyCapKb", "77");
            String capBefore = s.get("project.bodyCapKb", "");
            try {
                s.restore(StateIO.projectSettings(file));
                Expect.equal(s.get("rest.running", "unset"), "unset", "the REST API is not switched on");
                Expect.equal(s.get("rest.noKey", "unset"), "unset", "nor made to run without a key");
                Expect.equal(s.get("rest.url", "unset"), "unset", "nor given an address");
                Expect.equal(s.get("perf.logDir", "unset"), "unset", "no folder on this disk is named");
                Expect.equal(s.get("project.bodyCapKb", ""), "77", "the project's own setting is taken");
            } finally {
                if (capBefore.isEmpty()) s.remove("project.bodyCapKb"); else s.set("project.bodyCapKb", capBefore);
                opensuite.core.HttpClient.setGate(null);
            }
        });

        Harness.test("a saved project file holds no user settings, and opening it brings none", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            String[] users = { "rest.noKey", "rest.url", "perf.logDir", "temp.dir", "browser.noSandbox" };
            java.util.Map<String, String> before = new java.util.LinkedHashMap<>();
            for (String k : users) before.put(k, s.get(k, null));
            before.put("project.bodyCapKb", s.get("project.bodyCapKb", null));
            java.io.File f = null;
            try {
                for (String k : users) s.set(k, "from-the-saving-installation");
                s.set("project.bodyCapKb", "77");
                f = java.nio.file.Files.createTempFile("opensuite-trust", ".osuite").toFile();
                StateIO.save(ctx, f);
                // The opening installation has none of these set.
                for (String k : users) s.remove(k);
                s.remove("project.bodyCapKb");
                SuiteContext back = new SuiteContext();
                StateIO.restore(back, f, StateIO.OpenMode.TRUSTED);
                for (String k : users) Expect.equal(back.settings().get(k, "unset"), "unset", k + " did not come out of the file");
                Expect.equal(back.settings().get("project.bodyCapKb", "unset"), "77", "the project's own setting did");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                for (java.util.Map.Entry<String, String> e : before.entrySet()) {
                    if (e.getValue() == null) s.remove(e.getKey()); else s.set(e.getKey(), e.getValue());
                }
                if (f != null) f.delete();
                opensuite.core.HttpClient.setGate(null);
            }
        });

        Harness.test("extension settings stay with the computer, whatever else a project file carries", () -> {
            java.util.Map<String, String> all = new java.util.LinkedHashMap<>();
            all.put(opensuite.extensions.ExtensionLoader.JAVA_LIBS, "/home/someone/jars");
            all.put("ext.jython", "/home/someone/jython-standalone.jar");
            all.put("ext.reloadOnStartup", "true");
            all.put("project.name", "p");
            all.put("http.timeout", "30");
            java.util.Map<String, String> kept = StateIO.projectSettings(all);
            Expect.isFalse(kept.containsKey(opensuite.extensions.ExtensionLoader.JAVA_LIBS),
                    "the library folder is not written into a project file");
            Expect.isTrue(kept.keySet().stream().noneMatch(k -> k.startsWith("ext.")),
                    "nor any other extension setting: " + kept.keySet());
            Expect.equal(kept.get("project.name"), "p", "the project's own settings still travel");
            Expect.equal(kept.get("http.timeout"), "30", "and the suite's");
        });

        Harness.test("switching projects isolates settings, sessions, scope, tasks, websockets and tools across trusted and data-only modes", () -> {
            try { verifyProjectTransitionIsolation(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("switching to a v6 project in data-only mode does not inherit prior websockets, settings or session state", () -> {
            try { verifyV6DataOnlyTransitionIsolation(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("stale backup and autosave epochs do not write after a project switch", () -> {
            try { verifySaveAndBackupEpochFencing(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("failed v6 migration and storage errors preserve active project state", () -> {
            try { verifyStorageFailureRollback(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("reopening the currently bound v7 project flushes queued records before scanning", () -> {
            try { verifySameFileReopenConsistency(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("renaming a bound project updates open store paths and keeps incremental saves working", () -> {
            try { verifyProjectRenameStorageConsistency(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("backup cleanup failure raises alert and closing detaches temporary import copies", () -> {
            try { verifyBackupCleanupAlertAndTempCleanup(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("explicit settings export and import allowlists block secrets, local paths, extensions and unknown keys", () -> {
            verifyExplicitSettingsAllowlists();
        });

        Harness.test("settings export writes private properties omitting secrets and imports safe legacy subsets cleanly", () -> {
            try { verifySettingsPropertiesExportImport(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("private scratch directories, temp stores, browser logs and diagnostic files enforce owner-only permissions and safe cleanup", () -> {
            try { verifyPrivateScratchAndDiagnosticsPermissions(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("diagnostic redaction strips credentials, tokens and secret fields from logs and stack traces", () -> {
            verifyDiagnosticRedaction();
        });

        Harness.test("in-scope backup saves exclude out-of-scope HTTP history and WebSocket frames consistently", () -> {
            try { verifyBackupInScopeFilteringWebSockets(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });
    }

    private static void verifyDataOnlyCopy() throws Exception {
        SuiteContext source = new SuiteContext();
        Settings s = source.settings();
        String cap = s.get("project.bodyCapKb", null);
        String oldTrust = s.get("startup.trustProjects", null);
        String schedule = s.get("tasks.schedule", null);
        java.nio.file.Path file = java.nio.file.Files.createTempFile("opensuite-import-fixture", ".osuite");
        SuiteContext target = null;
        java.nio.file.Path copy = null;
        try {
            s.set("project.bodyCapKb", "77");
            s.set("tasks.schedule", "synthetic schedule");
            StateIO.save(source, file.toFile());
            byte[] before = java.nio.file.Files.readAllBytes(file);
            s.set("project.bodyCapKb", "16");
            s.remove("tasks.schedule");
            s.setBool("startup.trustProjects", true);
            target = new SuiteContext();
            StateIO.restore(target, file.toFile(), StateIO.OpenMode.DATA_ONLY);
            copy = target.store().diskStore().path();
            Expect.isFalse(file.equals(copy), "used a separate working copy");
            Expect.isNull(target.projectFile(), "autosave is not bound to the import source");
            Expect.equal(target.settings().get("project.bodyCapKb", ""), "16", "local preferences are unchanged");
            Expect.isNull(target.settings().get("tasks.schedule", null), "the file's schedule stayed inactive");
            Expect.isTrue(java.util.Arrays.equals(before, java.nio.file.Files.readAllBytes(file)), "source contents unchanged");

            StateIO.restore(target, file.toFile(), StateIO.OpenMode.TRUSTED);
            Expect.equal(target.settings().get("project.bodyCapKb", ""), "77", "portable settings require explicit trust");
        } finally {
            if (target != null) {
                target.wsStore().closeStore();
                target.store().closeStore();
                StateIO.closeProject(target);
            }
            if (cap == null) s.remove("project.bodyCapKb"); else s.set("project.bodyCapKb", cap);
            if (oldTrust == null) s.remove("startup.trustProjects"); else s.set("startup.trustProjects", oldTrust);
            if (schedule == null) s.remove("tasks.schedule"); else s.set("tasks.schedule", schedule);
            if (copy != null) java.nio.file.Files.deleteIfExists(copy);
            java.nio.file.Files.deleteIfExists(file);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static opensuite.core.LogEntry syntheticEntry(String host, String path) {
        opensuite.core.HttpService svc = new opensuite.core.HttpService(host, 443, true);
        opensuite.core.LogEntry e = new opensuite.core.LogEntry("proxy", svc,
                new opensuite.core.HttpMessage(opensuite.core.Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")));
        e.setResponse(new opensuite.core.HttpMessage(opensuite.core.Bytes.bytes(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + host + path)));
        return e;
    }

    private static opensuite.core.ToolModule registerSyntheticTool(SuiteContext ctx, String name, String[] holder) {
        opensuite.core.ToolModule mod = new opensuite.core.ToolModule() {
            @Override public String name() { return name; }
            @Override public Tab[] tabs() { return new Tab[0]; }
            @Override public java.io.Serializable saveState() { return holder[0]; }
            @Override public void restoreState(java.io.Serializable state) { holder[0] = state == null ? null : state.toString(); }
            @Override public void resetState() { holder[0] = null; }
        };
        ctx.registerTool(mod);
        return mod;
    }

    private static void populateFixtureA(java.io.File fileA) throws Exception {
        SuiteContext a = new SuiteContext();
        String[] toolState = { "tool-secret-A" };
        registerSyntheticTool(a, "synthetic-tool", toolState);
        a.settings().set("project.bodyCapKb", "77");
        a.settings().set("tasks.schedule", "00:00\tDaily\tPause tasks");
        a.settings().set("dns.overrides", "true\ta.example\t127.0.0.1");
        a.scope().includeUrl(new opensuite.core.HttpService("a.example", 443, true), "/api", true);
        a.sessions().jar().set(new opensuite.session.Cookie("sid", "cookie-a", "a.example", "/", false, 0));
        opensuite.session.SessionRule ruleA = new opensuite.session.SessionRule();
        ruleA.name = "rule-a";
        a.sessions().rules().add(ruleA);
        a.sessions().macros().add(new opensuite.session.Macro("macro-a"));
        opensuite.core.ScanTask taskA = new opensuite.core.ScanTask(opensuite.core.ScanTask.Type.AUDIT, "Audit A", "passive");
        taskA.setState(opensuite.core.ScanTask.State.FINISHED);
        a.addTask(taskA);
        a.addIssue(new opensuite.core.Issue("Issue A", opensuite.core.Issue.Severity.LOW, opensuite.core.Issue.Confidence.CERTAIN,
                new opensuite.core.HttpService("a.example", 443, true), "/issueA", "p", "synthetic", "none", "none", null, null));
        a.store().add(syntheticEntry("a.example", "/a"));
        a.wsStore().add(new opensuite.core.WebSocketMessage(1, "a.example",
                opensuite.core.WebSocketMessage.Direction.C2S, opensuite.core.WebSocketMessage.Op.TEXT,
                "ws-secret-a".getBytes(java.nio.charset.StandardCharsets.UTF_8), false));
        a.holdToolState("unloaded-ext", "ext-secret-a");
        StateIO.save(a, fileA);
        a.wsStore().closeStore();
        a.store().closeStore();
        StateIO.closeProject(a);
    }

    private static void populateFixtureB(java.io.File fileB) throws Exception {
        SuiteContext b = new SuiteContext();
        b.settings().set("project.bodyCapKb", "88");
        b.scope().includeUrl(new opensuite.core.HttpService("b.example", 443, true), "/b", false);
        b.addIssue(new opensuite.core.Issue("Issue B", opensuite.core.Issue.Severity.INFORMATION, opensuite.core.Issue.Confidence.CERTAIN,
                new opensuite.core.HttpService("b.example", 443, true), "/issueB", "q", "synthetic", "none", "none", null, null));
        b.store().add(syntheticEntry("b.example", "/b"));
        b.wsStore().add(new opensuite.core.WebSocketMessage(2, "b.example",
                opensuite.core.WebSocketMessage.Direction.S2C, opensuite.core.WebSocketMessage.Op.TEXT,
                "ws-b".getBytes(java.nio.charset.StandardCharsets.UTF_8), false));
        StateIO.save(b, fileB);
        b.wsStore().closeStore();
        b.store().closeStore();
        StateIO.closeProject(b);
    }

    private static void verifyProjectTransitionIsolation() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-iso");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File fileB = dir.resolve("projB.osuite").toFile();
        java.io.File badFile = dir.resolve("bad.osuite").toFile();
        java.io.File savedDataOnly = dir.resolve("saved-b.osuite").toFile();
        SuiteContext ctx = null;
        try {
            Settings seed = new Settings();
            String origCap = seed.get("project.bodyCapKb", null);
            String origSched = seed.get("tasks.schedule", null);
            String origDns = seed.get("dns.overrides", null);
            try {
                populateFixtureA(fileA);
                populateFixtureB(fileB);

                // Write a malformed v7 snapshot to verify failed switch preserves active project A.
                try (var baos = new java.io.ByteArrayOutputStream();
                     var oos = new java.io.ObjectOutputStream(baos);
                     var ps = new opensuite.core.ProjectStore(badFile.toPath(), 1024 * 1024)) {
                    for (int i = 0; i < 7; i++) oos.writeObject("bad-" + i);
                    oos.flush();
                    ps.append(opensuite.core.ProjectStore.ENTRY, syntheticEntry("bad.example", "/bad").indexBytes());
                    ps.append(opensuite.core.ProjectStore.SNAPSHOT, baos.toByteArray());
                    ps.sync();
                }

                seed.set("project.bodyCapKb", "16");
                seed.remove("tasks.schedule");
                seed.remove("dns.overrides");

                ctx = new SuiteContext();
                String[] liveTool = { null };
                registerSyntheticTool(ctx, "synthetic-tool", liveTool);

                StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
                ctx.holdToolState("unloaded-ext", "ext-secret-a");
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "77", "trusted A applies A setting");
                Expect.equal(liveTool[0], "tool-secret-A", "trusted A restores A tool state");

                // Failed switch must not clobber active project A.
                boolean rejected = false;
                try { StateIO.restore(ctx, badFile, StateIO.OpenMode.TRUSTED); }
                catch (Exception expected) { rejected = true; }
                Expect.isTrue(rejected, "invalid snapshot rejected");
                Expect.equal(ctx.projectFile(), fileA, "failed switch preserves active projectFile");
                Expect.equal(ctx.store().all().get(0).pathAndQuery(), "/a", "failed switch preserves A history");
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "77", "failed switch preserves A settings");

                // Switch TRUSTED A -> DATA_ONLY B: no A carryover, B settings/scope/tasks stay inactive.
                StateIO.restore(ctx, fileB, StateIO.OpenMode.DATA_ONLY);
                java.nio.file.Path dataCopy = ctx.store().diskStore().path();
                Expect.isNull(ctx.projectFile(), "data-only switch unbinds projectFile");
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "16", "baseline restored instead of A or B");
                Expect.isNull(ctx.settings().get("tasks.schedule", null), "A schedule cleared on data-only switch");
                Expect.isNull(ctx.settings().get("dns.overrides", null), "A DNS override cleared on data-only switch");
                Expect.isTrue(ctx.scope().isEmpty(), "A scope cleared on data-only switch");
                Expect.equal(ctx.sessions().jar().size(), 0, "A cookies cleared");
                Expect.isTrue(ctx.sessions().macros().isEmpty(), "A macros cleared");
                Expect.equal(ctx.sessions().rules().size(), 1, "A session rules reset to default");
                Expect.isTrue(ctx.tasks().isEmpty(), "A tasks cleared");
                Expect.isNull(ctx.takeHeldToolState("unloaded-ext"), "A held tool state cleared");
                Expect.isNull(liveTool[0], "A live tool state reset");
                Expect.equal(ctx.store().all().size(), 1, "only B history loaded");
                Expect.equal(ctx.store().all().get(0).pathAndQuery(), "/b", "B history path");
                Expect.equal(ctx.wsStore().size(), 1, "only B websocket frame loaded");
                Expect.equal(ctx.wsStore().all().get(0).text(), "ws-b", "B websocket text");
                Expect.equal(ctx.issues().size(), 1, "only B issue loaded");
                Expect.equal(ctx.issues().get(0).title(), "Issue B", "B issue name");

                // Saving the data-only session must not persist any A data.
                StateIO.save(ctx, savedDataOnly);
                SuiteContext checkSaved = new SuiteContext();
                try {
                    StateIO.restore(checkSaved, savedDataOnly, StateIO.OpenMode.TRUSTED);
                    Expect.equal(checkSaved.store().all().size(), 1, "saved copy has only B history");
                    Expect.equal(checkSaved.wsStore().size(), 1, "saved copy has only B websocket");
                    Expect.equal(checkSaved.wsStore().all().get(0).text(), "ws-b", "saved copy websocket is B");
                    Expect.isTrue(checkSaved.scope().isEmpty(), "saved copy has empty scope");
                    Expect.equal(checkSaved.sessions().jar().size(), 0, "saved copy has no A cookies");
                    Expect.equal(checkSaved.settings().get("dns.overrides", "unset"), "unset", "saved copy has no A DNS override");
                } finally {
                    checkSaved.wsStore().closeStore();
                    checkSaved.store().closeStore();
                    StateIO.closeProject(checkSaved);
                }

                // Switch DATA_ONLY B -> TRUSTED A -> TRUSTED B: keys unique to A are removed, tool state reset.
                StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
                Expect.isFalse(java.nio.file.Files.exists(dataCopy), "previous temporary import copy deleted after switch");
                StateIO.restore(ctx, fileB, StateIO.OpenMode.TRUSTED);
                Expect.equal(ctx.projectFile(), fileB, "trusted switch binds fileB");
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "88", "B setting applied");
                Expect.isNull(ctx.settings().get("tasks.schedule", null), "A-only schedule absent after trusted switch");
                Expect.isNull(ctx.settings().get("dns.overrides", null), "A-only DNS override absent after trusted switch");
                Expect.isNull(liveTool[0], "A tool state absent when B has no state for that tool");
                Expect.equal(ctx.scope().include().size(), 1, "only B scope applied");
                Expect.equal(ctx.sessions().jar().size(), 0, "A cookies do not carry into B");

                StateIO.closeProject(ctx);
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "16", "closeProject restores user baseline");
            } finally {
                if (ctx != null) {
                    ctx.wsStore().closeStore();
                    ctx.store().closeStore();
                    StateIO.closeProject(ctx);
                }
                if (origCap == null) seed.remove("project.bodyCapKb"); else seed.set("project.bodyCapKb", origCap);
                if (origSched == null) seed.remove("tasks.schedule"); else seed.set("tasks.schedule", origSched);
                if (origDns == null) seed.remove("dns.overrides"); else seed.set("dns.overrides", origDns);
                opensuite.core.HttpClient.setGate(null);
            }
        } finally {
            for (java.io.File f : new java.io.File[]{ fileA, fileB, badFile, savedDataOnly }) f.delete();
            java.nio.file.Files.deleteIfExists(dir);
        }
    }

    private static void verifyV6DataOnlyTransitionIsolation() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-v6iso");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File v6B = dir.resolve("projB-v6.osuite").toFile();
        SuiteContext ctx = null;
        java.nio.file.Path migratedCopy = null;
        try {
            Settings seed = new Settings();
            String origCap = seed.get("project.bodyCapKb", null);
            String origSched = seed.get("tasks.schedule", null);
            try {
                populateFixtureA(fileA);

                java.util.List<opensuite.core.LogEntry> v6Entries = java.util.List.of(syntheticEntry("v6.example", "/v6"));
                opensuite.core.Scope v6Scope = new opensuite.core.Scope();
                v6Scope.includeUrl(new opensuite.core.HttpService("v6.example", 443, true), "/", false);
                Map<String, String> v6Settings = new java.util.HashMap<>();
                v6Settings.put("project.bodyCapKb", "99");
                v6Settings.put("tasks.schedule", "02:00\tDaily\tResume tasks");
                try (var zos = new java.util.zip.ZipOutputStream(new java.io.BufferedOutputStream(new java.io.FileOutputStream(v6B)))) {
                    zos.putNextEntry(new java.util.zip.ZipEntry("opensuite"));
                    java.io.ObjectOutputStream oos = new java.io.ObjectOutputStream(zos);
                    oos.writeInt(6);
                    oos.writeObject(v6Entries);
                    oos.writeObject(v6Scope);
                    oos.writeObject(v6Settings);
                    oos.writeObject(null);
                    oos.writeObject(null);
                    oos.writeObject(null);
                    oos.writeObject(null);
                    oos.writeObject(null);
                    oos.flush();
                    zos.closeEntry();
                }
                byte[] v6BytesBefore = java.nio.file.Files.readAllBytes(v6B.toPath());

                seed.set("project.bodyCapKb", "16");
                seed.remove("tasks.schedule");
                ctx = new SuiteContext();
                String[] liveTool = { null };
                registerSyntheticTool(ctx, "synthetic-tool", liveTool);

                StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
                Expect.equal(ctx.wsStore().size(), 1, "A websocket active before v6 switch");

                StateIO.restore(ctx, v6B, StateIO.OpenMode.DATA_ONLY);
                migratedCopy = ctx.store().diskStore().path();
                Expect.isTrue(java.util.Arrays.equals(v6BytesBefore, java.nio.file.Files.readAllBytes(v6B.toPath())),
                        "original v6 source file unchanged");
                Expect.isFalse(v6B.toPath().equals(migratedCopy), "v6 data-only migrated into temporary copy");
                Expect.isNull(ctx.projectFile(), "v6 data-only leaves projectFile null");
                Expect.equal(ctx.wsStore().size(), 0, "A websockets cleared before v6 migration");
                Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "16", "user baseline retained");
                Expect.isNull(ctx.settings().get("tasks.schedule", null), "neither A nor v6 B schedule active");
                Expect.isTrue(ctx.scope().isEmpty(), "scope cleared");
                Expect.equal(ctx.sessions().jar().size(), 0, "cookies cleared");
                Expect.isNull(liveTool[0], "tool state cleared");

                // Verify the temporary migrated store itself contains zero A websockets.
                ctx.wsStore().closeStore();
                ctx.store().closeStore();
                SuiteContext check = new SuiteContext();
                try {
                    StateIO.restore(check, migratedCopy.toFile(), StateIO.OpenMode.TRUSTED);
                    Expect.equal(check.store().all().size(), 1, "migrated temp copy has only v6 entry");
                    Expect.equal(check.wsStore().size(), 0, "migrated temp copy contains no A websockets");
                    Expect.isTrue(check.scope().isEmpty(), "migrated temp copy contains no A scope");
                } finally {
                    check.wsStore().closeStore();
                    check.store().closeStore();
                    StateIO.closeProject(check);
                }
            } finally {
                if (ctx != null) {
                    ctx.wsStore().closeStore();
                    ctx.store().closeStore();
                    StateIO.closeProject(ctx);
                }
                if (migratedCopy != null) java.nio.file.Files.deleteIfExists(migratedCopy);
                if (origCap == null) seed.remove("project.bodyCapKb"); else seed.set("project.bodyCapKb", origCap);
                if (origSched == null) seed.remove("tasks.schedule"); else seed.set("tasks.schedule", origSched);
                opensuite.core.HttpClient.setGate(null);
            }
        } finally {
            fileA.delete();
            v6B.delete();
            java.nio.file.Files.deleteIfExists(dir);
        }
    }

    private static void verifySaveAndBackupEpochFencing() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-epoch");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File fileB = dir.resolve("projB.osuite").toFile();
        java.io.File bakA = AutoBackup.fileFor(fileA);
        SuiteContext ctx = new SuiteContext();
        try {
            populateFixtureA(fileA);
            populateFixtureB(fileB);

            StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
            long epochA = ctx.projectEpoch();
            StateIO.restore(ctx, fileB, StateIO.OpenMode.TRUSTED);

            boolean wroteStaleBackup = StateIO.saveIfCurrent(ctx, bakA, new StateIO.SaveOptions(), fileA, epochA);
            Expect.isFalse(wroteStaleBackup, "stale epoch save/backup is fenced after project switch");
            Expect.isFalse(bakA.exists(), "previous project's .bak is not written with next project's state");
        } finally {
            ctx.wsStore().closeStore();
            ctx.store().closeStore();
            StateIO.closeProject(ctx);
            bakA.delete();
            fileA.delete();
            fileB.delete();
            java.nio.file.Files.deleteIfExists(dir);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static void writeSyntheticV6(java.io.File out, String host, String path) throws Exception {
        java.util.List<opensuite.core.LogEntry> entries = java.util.List.of(syntheticEntry(host, path));
        opensuite.core.Scope scope = new opensuite.core.Scope();
        scope.includeUrl(new opensuite.core.HttpService(host, 443, true), path, false);
        Map<String, String> settings = new java.util.HashMap<>();
        settings.put("project.bodyCapKb", "99");
        try (var zos = new java.util.zip.ZipOutputStream(new java.io.BufferedOutputStream(new java.io.FileOutputStream(out)))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("opensuite"));
            java.io.ObjectOutputStream oos = new java.io.ObjectOutputStream(zos);
            oos.writeInt(6);
            oos.writeObject(entries);
            oos.writeObject(scope);
            oos.writeObject(settings);
            oos.writeObject(null);
            oos.writeObject(null);
            oos.writeObject(null);
            oos.writeObject(null);
            oos.writeObject(null);
            oos.flush();
            zos.closeEntry();
        }
    }

    /** Prevent the migration from creating its staging file while leaving the old project readable. */
    private static AutoCloseable blockStagingWrites(Path dir) throws java.io.IOException {
        var posix = Files.getFileAttributeView(dir, PosixFileAttributeView.class);
        if (posix != null) {
            var original = posix.readAttributes().permissions();
            posix.setPermissions(PosixFilePermissions.fromString("r-x------"));
            return () -> posix.setPermissions(original);
        }
        var acl = Files.getFileAttributeView(dir, AclFileAttributeView.class);
        if (acl == null) throw new java.io.IOException("No directory permission view available");
        var original = acl.getAcl();
        var restricted = new java.util.ArrayList<>(original);
        var user = dir.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
        restricted.add(0, AclEntry.newBuilder().setType(AclEntryType.DENY)
                .setPrincipal(user).setPermissions(AclEntryPermission.ADD_FILE).build());
        acl.setAcl(restricted);
        return () -> acl.setAcl(original);
    }

    private static void verifyStorageFailureRollback() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-failrb");
        java.nio.file.Path roDir = java.nio.file.Files.createTempDirectory("opensuite-rodir");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File v6File = roDir.resolve("readonly-v6.osuite").toFile();
        java.io.File badImport = dir.resolve("not-a-project.osuite").toFile();
        SuiteContext ctx = new SuiteContext();
        try {
            populateFixtureA(fileA);
            writeSyntheticV6(v6File, "ro.example", "/ro");
            java.nio.file.Files.writeString(badImport.toPath(), "corrupt-bytes");

            StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
            String[] liveTool = { "tool-secret-A" };
            registerSyntheticTool(ctx, "synthetic-tool", liveTool);

            // 1. Corrupt incoming file (DATA_ONLY & TRUSTED) leaves A completely intact.
            boolean failedBad = false;
            try { StateIO.restore(ctx, badImport, StateIO.OpenMode.DATA_ONLY); }
            catch (Exception expected) { failedBad = true; }
            Expect.isTrue(failedBad, "corrupt DATA_ONLY file rejected");
            Expect.equal(ctx.projectFile(), fileA, "projectFile preserved after corrupt DATA_ONLY");
            Expect.equal(ctx.store().all().get(0).pathAndQuery(), "/a", "A history preserved");
            Expect.equal(ctx.settings().get("project.bodyCapKb", ""), "77", "A settings preserved");
            Expect.equal(liveTool[0], "tool-secret-A", "A tool state preserved");

            // Data-only imports make a temporary copy. Trusted migrations stage beside the original.
            try (var ignored = blockStagingWrites(roDir)) {
                String originalTmp = System.setProperty("java.io.tmpdir", roDir.toString());
                boolean failedStaging = false;
                try { StateIO.restore(ctx, v6File, StateIO.OpenMode.DATA_ONLY); }
                catch (java.io.IOException expected) { failedStaging = true; }
                finally { System.setProperty("java.io.tmpdir", originalTmp); }
                Expect.isTrue(failedStaging, "unwritable temp directory aborts DATA_ONLY import");
                Expect.equal(ctx.projectFile(), fileA, "projectFile preserved when temp storage fails");
                Expect.equal(ctx.store().all().get(0).pathAndQuery(), "/a", "A history preserved when temp storage fails");
                Expect.equal(ctx.sessions().jar().size(), 1, "A cookies preserved when temp storage fails");

                // 3. TRUSTED v6 in a read-only directory falls back to in-memory cleanly and still clears A's store/state.
                byte[] v6Before = java.nio.file.Files.readAllBytes(v6File.toPath());
                int loaded = StateIO.restore(ctx, v6File, StateIO.OpenMode.TRUSTED);
                Expect.equal(loaded, 1, "trusted v6 in read-only dir opens in memory");
                Expect.isNull(ctx.store().diskStore(), "A's disk store detached when v6 migration fails");
                Expect.equal(ctx.sessions().jar().size(), 0, "A cookies cleared on fallback v6 open");
                Expect.isTrue(java.util.Arrays.equals(v6Before, java.nio.file.Files.readAllBytes(v6File.toPath())),
                        "read-only v6 bytes unchanged");
            }
        } finally {
            ctx.wsStore().useStore(null);
            ctx.store().useStore(null);
            StateIO.closeProject(ctx);
            v6File.delete();
            badImport.delete();
            fileA.delete();
            java.nio.file.Files.deleteIfExists(roDir);
            java.nio.file.Files.deleteIfExists(dir);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static void verifySameFileReopenConsistency() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-reopen");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        SuiteContext ctx = new SuiteContext();
        try {
            populateFixtureA(fileA);
            StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
            ctx.store().add(syntheticEntry("a.example", "/queued-before-reopen"));
            ctx.wsStore().add(new opensuite.core.WebSocketMessage(9, "a.example",
                    opensuite.core.WebSocketMessage.Direction.S2C, opensuite.core.WebSocketMessage.Op.TEXT,
                    "ws-queued".getBytes(java.nio.charset.StandardCharsets.UTF_8), false));

            int n = StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
            Expect.equal(n, 2, "reopening the currently bound v7 project flushes queued HTTP entries first");
            Expect.equal(ctx.wsStore().size(), 2, "reopening flushes queued WebSocket frames first");
            Expect.equal(ctx.store().all().get(1).pathAndQuery(), "/queued-before-reopen", "flushed entry present");
            Expect.equal(ctx.wsStore().all().get(1).text(), "ws-queued", "flushed frame present");
        } finally {
            ctx.wsStore().useStore(null);
            ctx.store().useStore(null);
            StateIO.closeProject(ctx);
            fileA.delete();
            java.nio.file.Files.deleteIfExists(dir);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static void verifyProjectRenameStorageConsistency() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-rename");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File renamed = dir.resolve("renamedA.osuite").toFile();
        java.io.File oldBak = AutoBackup.fileFor(fileA);
        SuiteContext ctx = new SuiteContext();
        try {
            populateFixtureA(fileA);
            StateIO.restore(ctx, fileA, StateIO.OpenMode.TRUSTED);
            long preRenameEpoch = ctx.projectEpoch();

            StateIO.renameProject(ctx, fileA, renamed);
            Expect.isFalse(fileA.exists(), "old project path moved");
            Expect.isTrue(renamed.exists(), "renamed project path exists");
            Expect.equal(ctx.projectFile(), renamed, "ctx.projectFile updated to renamed target");
            Expect.equal(ctx.store().diskStore().path().toAbsolutePath().normalize(),
                    renamed.toPath().toAbsolutePath().normalize(), "ProjectStore path updated after rename");
            Expect.isFalse(StateIO.saveIfCurrent(ctx, oldBak, new StateIO.SaveOptions(), fileA, preRenameEpoch),
                    "pre-rename backup epoch fenced");
            Expect.isFalse(oldBak.exists(), "old .bak not written after rename");

            ctx.store().add(syntheticEntry("a.example", "/after-rename"));
            StateIO.save(ctx, renamed);
            Expect.equal(ctx.store().diskStore().path().toAbsolutePath().normalize(),
                    renamed.toPath().toAbsolutePath().normalize(), "incremental save kept bound store on renamed path");

            ctx.wsStore().useStore(null);
            ctx.store().useStore(null);
            SuiteContext verify = new SuiteContext();
            try {
                int n = StateIO.restore(verify, renamed, StateIO.OpenMode.TRUSTED);
                Expect.equal(n, 2, "renamed file reopens with pre- and post-rename entries");
                Expect.equal(verify.store().all().get(1).pathAndQuery(), "/after-rename", "post-rename entry persisted");
            } finally {
                verify.wsStore().useStore(null);
                verify.store().useStore(null);
                StateIO.closeProject(verify);
            }
        } finally {
            ctx.wsStore().useStore(null);
            ctx.store().useStore(null);
            StateIO.closeProject(ctx);
            oldBak.delete();
            fileA.delete();
            renamed.delete();
            java.nio.file.Files.deleteIfExists(dir);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static void verifyBackupCleanupAlertAndTempCleanup() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-bakclean");
        java.io.File fileA = dir.resolve("projA.osuite").toFile();
        java.io.File bakDir = AutoBackup.fileFor(fileA);
        java.io.File inner = new java.io.File(bakDir, "keep");
        SuiteContext ctx = new SuiteContext();
        String origDelete = ctx.settings().get(AutoBackup.DELETE_ON_EXIT, null);
        try {
            populateFixtureA(fileA);
            StateIO.restore(ctx, fileA, StateIO.OpenMode.DATA_ONLY);
            java.nio.file.Path copy = ctx.store().diskStore().path();
            Expect.isTrue(java.nio.file.Files.exists(copy), "DATA_ONLY temp copy exists while open");

            // Closing stores then closeProject removes the DATA_ONLY temporary copy immediately.
            ctx.wsStore().useStore(null);
            ctx.store().useStore(null);
            StateIO.closeProject(ctx);
            Expect.isFalse(java.nio.file.Files.exists(copy), "closeProject deletes detached DATA_ONLY temp copy");

            // Non-empty directory at .bak forces Files.deleteIfExists failure on clean exit.
            Expect.isTrue(bakDir.mkdirs() && inner.createNewFile(), "create synthetic non-empty .bak blocker");
            ctx.setProjectFile(fileA);
            ctx.settings().setBool(AutoBackup.DELETE_ON_EXIT, true);
            ctx.clearAlerts();
            AutoBackup.onCleanExit(ctx);
            boolean alerted = ctx.alerts().stream().anyMatch(a -> a.message.contains("Could not remove automatic backup"));
            Expect.isTrue(alerted, "backup deletion failure raises alert");
            Expect.isTrue(bakDir.exists(), "non-empty directory not recursively deleted");
        } finally {
            if (origDelete == null) ctx.settings().remove(AutoBackup.DELETE_ON_EXIT);
            else ctx.settings().set(AutoBackup.DELETE_ON_EXIT, origDelete);
            inner.delete();
            bakDir.delete();
            fileA.delete();
            java.nio.file.Files.deleteIfExists(dir);
            opensuite.core.HttpClient.setGate(null);
        }
    }

    private static void verifyExplicitSettingsAllowlists() {
        Map<String, String> all = new LinkedHashMap<>();
        // Safe user preferences (exact + safe UI-only prefixes)
        all.put("ui.theme", "dark");
        all.put("ui.fontSize", "14");
        all.put("editor.request.pretty.show", "true");
        all.put("editor.display.highlightRequest", "true");
        all.put("inspector.headers.open", "false");
        all.put("hotkey.Send to Repeater", "ctrl R");
        all.put("intruder.threads", "10");
        all.put("proxy.intercept.startup", "never");
        all.put("backup.auto", "true");
        // Safe project preferences
        all.put("project.bodyCapKb", "256");
        all.put("scope.outOfScope.mode", "drop");
        all.put("proxy.opt.interceptRequests", "true");
        all.put("timeout.connect", "45");
        all.put("sessions.jar.proxy", "true");
        // Sensitive credentials, tokens, keys, local paths, REST flags, extensions and unknown keys
        String[] sensitive = {
                "auth.platform.rows", "upstream.proxies", "socks.host", "socks.password",
                "tls.client.rows", "tls.ca.rows", "tls.verifyUpstream", "tls.java.disableSni",
                "rest.keys", "rest.running", "rest.noKey", "rest.url",
                StateIO.INSTALL_ID, StateIO.INSTALL_SECRET,
                "startup.trustProjects", "browser.noSandbox", "browser.relaxSecurity",
                "browser.storeData", "browser.dataFolder", "browser.logFolder",
                "perf.debugId", "perf.logDir", "perf.logLocal", "temp.dir", "temp.mode",
                "logging.proxy.requests", "logging.proxy.requests.file", "intruder.lists.dir",
                "ext.jython", "ext.apiToken", "custom.unknown",
                "proxy.password", "project.apiToken", "hotkey.secret", "tls.privateKey"
        };
        for (String k : sensitive) all.put(k, "SYNTHETIC_SECRET_VALUE");

        StateIO.SettingsTransferResult userPlan = StateIO.planSettingsTransfer(all, "user");
        Expect.equal(userPlan.settings().size(), 9, "all 9 allowlisted user preferences exported");
        Expect.equal(userPlan.excludedOtherCategory(), 5, "5 project preferences counted as other category");
        Expect.equal(userPlan.excludedSensitiveOrUnallowlisted(), sensitive.length, "all sensitive/unknown keys excluded from user export");
        for (String k : sensitive) Expect.isFalse(userPlan.settings().containsKey(k), k + " excluded from user plan");

        StateIO.SettingsTransferResult projPlan = StateIO.planSettingsTransfer(all, "project");
        Expect.equal(projPlan.settings().size(), 5, "all 5 allowlisted project preferences exported");
        Expect.equal(projPlan.excludedOtherCategory(), 9, "9 user preferences counted as other category");
        Expect.equal(projPlan.excludedSensitiveOrUnallowlisted(), sensitive.length, "all sensitive/unknown keys excluded from project export");
        for (String k : sensitive) Expect.isFalse(projPlan.settings().containsKey(k), k + " excluded from project plan");

        Expect.isTrue(StateIO.exportableSettings(all, "unknown").isEmpty(), "unknown export kind exports nothing");
    }

    private static void verifySettingsPropertiesExportImport() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("opensuite-settings-xfer");
        java.nio.file.Path userOut = dir.resolve("user-settings.properties");
        java.nio.file.Path legacyIn = dir.resolve("legacy-user-settings.properties");
        java.nio.file.Path symlink = dir.resolve("symlink-settings.properties");
        Settings s = new Settings();
        String[] resetKeys = {
                "ui.theme", "ui.accent", "editor.search.regex", "startup.pauseTasks",
                "auth.platform.rows", "socks.password", "rest.keys", "rest.running",
                "perf.debugId", "temp.dir", "ext.customSecret", "ext.token", "project.bodyCapKb"
        };
        java.util.Map<String, String> prior = new java.util.LinkedHashMap<>();
        Settings previous = new Settings(); // Snapshot without priming the cache being tested.
        for (String k : resetKeys) prior.put(k, previous.get(k, null));
        try {
            // Seed persisted preference in another Settings instance so collectSettings(s) proves it reads uncached persisted keys too.
            new Settings().set("ui.accent", "#224466");
            Expect.isFalse(s.snapshot().containsKey("ui.accent"), "precondition: ui.accent is not yet cached in s.snapshot()");
            s.set("ui.theme", "light");
            s.setBool("editor.search.regex", true);
            s.set("project.bodyCapKb", "128");
            s.set("auth.platform.rows", "synthetic-user\tsynthetic-pw");
            s.set("socks.password", "synthetic-socks-pw");
            s.set("rest.keys", "synthetic-api-hash");
            s.set("rest.running", "true");
            s.set("perf.debugId", "synthetic-id");
            s.set("temp.dir", "/synthetic/tmp");
            s.set("ext.customSecret", "synthetic-ext-secret");

            StateIO.SettingsTransferResult exported = StateIO.exportSettingsToFile(s, "user", userOut);
            Expect.isTrue(exported.settings().containsKey("ui.theme"), "cached safe preference exported");
            Expect.isTrue(exported.settings().containsKey("ui.accent"), "persisted uncached safe preference exported");
            Expect.isTrue(exported.settings().containsKey("editor.search.regex"), "safe editor search flag exported");
            Expect.isTrue(exported.excludedSensitiveOrUnallowlisted() >= 7, "excluded count reflects omitted sensitive/local keys");
            Expect.isTrue(exported.excludedOtherCategory() >= 1, "project setting excluded as other category");

            String written = java.nio.file.Files.readString(userOut, java.nio.charset.StandardCharsets.UTF_8);
            Expect.isTrue(written.contains("ui.theme=light") && written.contains("ui.accent="), "exported properties preserve safe settings");
            for (String leak : new String[] { "synthetic-pw", "synthetic-socks-pw", "synthetic-api-hash", "synthetic-id", "synthetic-ext-secret", "rest.running", "temp.dir", "project.bodyCapKb" }) {
                Expect.isFalse(written.contains(leak), "exported properties must not contain " + leak);
            }
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                var perms = java.nio.file.Files.getPosixFilePermissions(userOut, java.nio.file.LinkOption.NOFOLLOW_LINKS);
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(perms), "rw-------", "exported settings file is 0600 owner-only");
            }

            // Simulate a legacy pre-DR-04A user export file containing mixed safe + sensitive + project entries.
            java.nio.file.Files.writeString(legacyIn,
                    "ui.theme=dark\nstartup.pauseTasks=false\nrest.running=true\nauth.platform.rows=evil\next.token=secret\nproject.bodyCapKb=999\n",
                    java.nio.charset.StandardCharsets.UTF_8);
            // Reset sensitive keys before importing legacy file so we verify import does not write them.
            s.remove("ui.theme");
            s.remove("startup.pauseTasks");
            s.remove("rest.running");
            s.remove("auth.platform.rows");
            s.remove("ext.token");
            StateIO.SettingsTransferResult imported = StateIO.importSettingsFromFile(s, "user", legacyIn);
            Expect.equal(imported.settings().size(), 2, "legacy import keeps the 2 safe user preferences");
            Expect.equal(imported.excludedSensitiveOrUnallowlisted(), 3, "legacy import rejects sensitive/unallowlisted entries");
            Expect.equal(imported.excludedOtherCategory(), 1, "legacy import rejects cross-category project entry");
            Expect.equal(s.get("ui.theme", ""), "dark", "safe user setting applied on import");
            Expect.equal(s.get("startup.pauseTasks", ""), "false", "safe legacy user setting applied on import");
            Expect.isNull(s.get("rest.running", null), "rest.running untouched by import");
            Expect.isNull(s.get("auth.platform.rows", null), "auth.platform.rows untouched by import");
            Expect.isNull(s.get("ext.token", null), "ext.token untouched by import");

            // Symlink refusal on import
            try {
                java.nio.file.Files.createSymbolicLink(symlink, userOut);
                boolean refused = false;
                try { StateIO.importSettingsFromFile(s, "user", symlink); }
                catch (java.io.IOException expected) { refused = true; }
                Expect.isTrue(refused, "import refuses symlink settings files");
            } catch (UnsupportedOperationException ignore) { }
        } finally {
            for (var e : prior.entrySet()) {
                if (e.getValue() == null) s.remove(e.getKey());
                else s.set(e.getKey(), e.getValue());
            }
            java.nio.file.Files.deleteIfExists(symlink);
            java.nio.file.Files.deleteIfExists(legacyIn);
            java.nio.file.Files.deleteIfExists(userOut);
            java.nio.file.Files.deleteIfExists(dir);
        }
    }

    private static void verifyPrivateScratchAndDiagnosticsPermissions() throws Exception {
        java.nio.file.Path root = opensuite.core.PrivateFiles.createTempDirectory("opensuite-dr04b-");
        boolean posix = root.getFileSystem().supportedFileAttributeViews().contains("posix");
        if (posix) {
            var perms = java.nio.file.Files.getPosixFilePermissions(root, java.nio.file.LinkOption.NOFOLLOW_LINKS);
            Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(perms), "rwx------", "PrivateFiles.createTempDirectory sets 0700");
        }
        java.nio.file.Path scratchTrafficDir = root.resolve("traffic");
        java.nio.file.Path scratchWsDir = root.resolve("ws-traffic");
        java.nio.file.Path boundProject = root.resolve("bound.osuite");
        java.nio.file.Path logFolder = root.resolve("browser-logs");
        java.nio.file.Path fakeHome = root.resolve("home");
        java.nio.file.Path symlink = root.resolve("sym-target");
        String oldHome = System.getProperty("user.home");
        opensuite.core.MessageStore ms = new opensuite.core.MessageStore();
        opensuite.core.WebSocketStore ws = new opensuite.core.WebSocketStore();
        opensuite.core.ProjectStore bound = null;
        try {
            // PrivateFiles.appendBytes creates 0600 file in 0700 parent
            java.nio.file.Path appendTarget = root.resolve("sub").resolve("appended.log");
            opensuite.core.PrivateFiles.appendBytes(appendTarget, "line1\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            if (posix) {
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(appendTarget.getParent(), java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                        "rwx------", "appendBytes parent is 0700");
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(appendTarget, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "appendBytes target is 0600");
            }

            // Symlink refusal for requireOwnerOnlyDirectory and appendBytes
            try {
                java.nio.file.Files.createSymbolicLink(symlink, appendTarget.getParent());
                boolean dirRefused = false;
                try { opensuite.core.PrivateFiles.requireOwnerOnlyDirectory(symlink); }
                catch (java.io.IOException expected) { dirRefused = true; }
                Expect.isTrue(dirRefused, "requireOwnerOnlyDirectory refuses symlink directory");

                boolean appendRefused = false;
                try { opensuite.core.PrivateFiles.appendBytes(root.resolve("sym-log"), "x".getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
                catch (java.io.IOException ignored) { }
                java.nio.file.Path symFile = root.resolve("sym-append.log");
                java.nio.file.Files.createSymbolicLink(symFile, appendTarget);
                try { opensuite.core.PrivateFiles.appendBytes(symFile, "x".getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
                catch (java.io.IOException expected) { appendRefused = true; }
                Expect.isTrue(appendRefused, "appendBytes refuses symlink file");
                java.nio.file.Files.deleteIfExists(symFile);
            } catch (UnsupportedOperationException ignore) { }

            // MessageStore & WebSocketStore scratch lifecycle and cleanup
            ms.useDiskStore(scratchTrafficDir);
            ws.useDiskStore(scratchWsDir);
            java.nio.file.Path msScratch = ms.diskStore().path();
            java.nio.file.Path wsScratch = ws.diskStore().path();
            Expect.isTrue(java.nio.file.Files.exists(msScratch) && java.nio.file.Files.exists(wsScratch), "scratch stores created");
            if (posix) {
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(scratchTrafficDir, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                        "rwx------", "traffic scratch dir is 0700");
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(msScratch, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "traffic scratch file is 0600");
                Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(wsScratch, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                        "rw-------", "ws scratch file is 0600");
            }
            // Replacing scratch with bound ProjectStore deletes owned scratch files cleanly while keeping bound file
            bound = new opensuite.core.ProjectStore(boundProject, 1024 * 1024);
            ms.useStore(bound);
            ws.useStore(bound);
            Expect.isFalse(java.nio.file.Files.exists(msScratch), "replacing MessageStore removes owned scratch file");
            Expect.isFalse(java.nio.file.Files.exists(wsScratch), "replacing WebSocketStore removes owned scratch file");
            Expect.isTrue(java.nio.file.Files.exists(boundProject), "user bound ProjectStore remains intact");
            ms.closeStore();
            ws.closeStore();
            Expect.isTrue(java.nio.file.Files.exists(boundProject), "closing store never deletes user bound ProjectStore");

            // BrowserFlags private log folder creation
            Settings bs = new Settings();
            String origLog = bs.get(opensuite.proxy.BrowserFlags.LOG, null);
            String origLogDir = bs.get(opensuite.proxy.BrowserFlags.LOG_FOLDER, null);
            try {
                bs.setBool(opensuite.proxy.BrowserFlags.LOG, true);
                bs.set(opensuite.proxy.BrowserFlags.LOG_FOLDER, logFolder.toString());
                java.util.List<String> flags = opensuite.proxy.BrowserFlags.fromSettings(bs);
                Expect.isTrue(flags.stream().anyMatch(f -> f.startsWith("--log-file=" + logFolder)), "browser log flag targets configured folder");
                if (posix) {
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                            java.nio.file.Files.getPosixFilePermissions(logFolder, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                            "rwx------", "browser log directory is 0700");
                }
            } finally {
                if (origLog == null) bs.remove(opensuite.proxy.BrowserFlags.LOG); else bs.set(opensuite.proxy.BrowserFlags.LOG, origLog);
                if (origLogDir == null) bs.remove(opensuite.proxy.BrowserFlags.LOG_FOLDER); else bs.set(opensuite.proxy.BrowserFlags.LOG_FOLDER, origLogDir);
            }

            // RecentProjects & Launch memory-mb private permissions under synthetic user.home
            System.setProperty("user.home", fakeHome.toString());
            java.io.File sampleProj = root.resolve("sample.osuite").toFile();
            java.nio.file.Files.writeString(sampleProj.toPath(), "placeholder");
            RecentProjects.record("sample", sampleProj);
            java.nio.file.Path recent = fakeHome.resolve(".opensuite").resolve("recent-projects.tsv");
            Expect.isTrue(java.nio.file.Files.exists(recent), "recent-projects.tsv written");
            Settings ls = new Settings();
            String origMemMode = ls.get(opensuite.core.Launch.MEMORY_MODE, null);
            String origMemMb = ls.get(opensuite.core.Launch.MEMORY_MB, null);
            try {
                ls.set(opensuite.core.Launch.MEMORY_MODE, "custom");
                ls.setInt(opensuite.core.Launch.MEMORY_MB, 512);
                opensuite.core.Launch.writeMemoryFile(ls, fakeHome.resolve(".opensuite"));
                java.nio.file.Path memFile = fakeHome.resolve(".opensuite").resolve(opensuite.core.Launch.MEMORY_FILE);
                Expect.isTrue(java.nio.file.Files.exists(memFile), "memory-mb file written");
                if (posix) {
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                            java.nio.file.Files.getPosixFilePermissions(recent, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                            "rw-------", "recent-projects.tsv is 0600");
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(
                            java.nio.file.Files.getPosixFilePermissions(memFile, java.nio.file.LinkOption.NOFOLLOW_LINKS)),
                            "rw-------", "memory-mb is 0600");
                }
            } finally {
                if (origMemMode == null) ls.remove(opensuite.core.Launch.MEMORY_MODE); else ls.set(opensuite.core.Launch.MEMORY_MODE, origMemMode);
                if (origMemMb == null) ls.remove(opensuite.core.Launch.MEMORY_MB); else ls.set(opensuite.core.Launch.MEMORY_MB, origMemMb);
            }
        } finally {
            System.setProperty("user.home", oldHome);
            ms.useStore(null);
            ws.useStore(null);
            if (bound != null) try { bound.close(); } catch (Exception ignored) { }
            try (var walk = java.nio.file.Files.walk(root)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                    try { java.nio.file.Files.deleteIfExists(p); } catch (Exception ignored) { }
                });
            }
        }
    }

    private static void verifyDiagnosticRedaction() {
        String sample = "connect https://alice:SuperSecretPass@proxy.example:8443/path "
                + "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig "
                + "api.key=deadbeef1234 password=hunter2 token=tok_live_xyz";
        String red = opensuite.core.Debug.redact(sample);
        Expect.isFalse(red.contains("SuperSecretPass"), "URL password redacted");
        Expect.isFalse(red.contains("eyJhbGciOiJIUzI1NiJ9"), "Bearer token redacted");
        Expect.isFalse(red.contains("deadbeef1234"), "api.key value redacted");
        Expect.isFalse(red.contains("hunter2"), "password value redacted");
        Expect.isFalse(red.contains("tok_live_xyz"), "token value redacted");
        Expect.isTrue(red.contains("proxy.example:8443/path") && red.contains("[REDACTED]"), "non-secret host context preserved with redaction marker");
    }

    private static void verifyBackupInScopeFilteringWebSockets() throws Exception {
        java.nio.file.Path dir = opensuite.core.PrivateFiles.createTempDirectory("opensuite-bakscope-");
        java.io.File backupFile = dir.resolve("scope-backup.osuite").toFile();
        SuiteContext src = new SuiteContext();
        SuiteContext dst = new SuiteContext();
        try {
            opensuite.core.HttpService inSvc = new opensuite.core.HttpService("in-scope.example", 443, true);
            opensuite.core.HttpService outSvc = new opensuite.core.HttpService("out-scope.example", 443, true);
            src.scope().includeUrl(inSvc, "/", true);
            byte[] req = "GET / HTTP/1.1\r\nHost: example\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            src.store().add(new opensuite.core.LogEntry("proxy", inSvc, new opensuite.core.HttpMessage(req)));
            src.store().add(new opensuite.core.LogEntry("proxy", outSvc, new opensuite.core.HttpMessage(req)));
            src.wsStore().add(new opensuite.core.WebSocketMessage(1, "in-scope.example", opensuite.core.WebSocketMessage.Direction.C2S,
                    opensuite.core.WebSocketMessage.Op.TEXT, "in-ws".getBytes(java.nio.charset.StandardCharsets.UTF_8), false)
                    .from("wss://in-scope.example/chat", true, 8080));
            src.wsStore().add(new opensuite.core.WebSocketMessage(2, "out-scope.example", opensuite.core.WebSocketMessage.Direction.C2S,
                    opensuite.core.WebSocketMessage.Op.TEXT, "out-ws".getBytes(java.nio.charset.StandardCharsets.UTF_8), false)
                    .from("wss://out-scope.example/feed", true, 8080));

            StateIO.SaveOptions o = new StateIO.SaveOptions();
            o.inScopeOnly = true;
            StateIO.save(src, backupFile, o);

            StateIO.restore(dst, backupFile, StateIO.OpenMode.TRUSTED);
            Expect.equal(dst.store().all().size(), 1, "only 1 in-scope HTTP entry kept in backup");
            Expect.equal(dst.store().all().get(0).service().host(), "in-scope.example", "in-scope HTTP entry preserved");
            Expect.equal(dst.wsStore().all().size(), 1, "only 1 in-scope WebSocket frame kept in backup");
            Expect.equal(dst.wsStore().all().get(0).host, "in-scope.example", "in-scope WebSocket frame preserved");
        } finally {
            dst.wsStore().useStore(null);
            dst.store().useStore(null);
            StateIO.closeProject(dst);
            try (var walk = java.nio.file.Files.walk(dir)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                    try { java.nio.file.Files.deleteIfExists(p); } catch (Exception ignored) { }
                });
            }
            opensuite.core.HttpClient.setGate(null);
        }
    }
}
