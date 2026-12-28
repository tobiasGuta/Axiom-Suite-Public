package opensuite.ui;

import opensuite.core.*;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.File;
import java.io.Serializable;
import java.nio.file.Files;
import java.util.Arrays;

/**
 * A save writes a whole project or none: Save As over a project file that is
 * already there (the overwrite the Save dialog offers) must leave that project
 * as it was when the write fails part way, rather than an empty or half-written
 * file in its place.
 */
public final class ProjectSaveFailureTest {

    private static final HttpService SVC = new HttpService("example.com", 443, true);

    private static LogEntry entry(String path, int bodyLen) {
        LogEntry e = new LogEntry("proxy", SVC,
                new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: example.com\r\n\r\n")));
        e.setResponse(new HttpMessage(Bytes.bytes(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + "x".repeat(bodyLen))));
        return e;
    }

    private static File tmp() throws Exception {
        java.nio.file.Path dir = Files.createTempDirectory("opensuite-savefail");
        File f = dir.resolve("project.osuite").toFile();
        dir.toFile().deleteOnExit();
        return f;
    }

    /** A tool whose state cannot be written, as one holding something a project file will not take is. */
    private static final class BrokenState implements ToolModule {
        @Override public String name() { return "broken"; }
        @Override public Tab[] tabs() { return new Tab[0]; }
        @Override public Serializable saveState() { throw new IllegalStateException("this tool's state cannot be written"); }
    }

    public void run() {
        Harness.suite("project file: a save that fails part way");

        Harness.test("Save copy refuses the project and file aliases without changing saved state", () -> {
            SuiteContext ctx = new SuiteContext();
            SuiteContext reopened = new SuiteContext();
            try {
                File live = tmp();
                live.deleteOnExit();
                var issue = Issue.builder("Review").service(SVC).path("/").low().certain().build();
                ctx.addIssue(issue);
                ctx.updateReview(issue, issue.review(), issue.review().change("KEEP_NOTE", "", false, false,
                        java.util.List.of(), "saved"));
                ctx.store().add(entry("/first", 150));
                StateIO.bindNew(ctx, live, new StateIO.SaveOptions());
                ctx.setProjectFile(live);
                var paths = new java.util.ArrayList<>(java.util.List.of(live, new File(live.getParentFile(), "./" + live.getName())));
                var dir = live.getParentFile().toPath();
                for (boolean symbolic : new boolean[]{false, true}) {
                    try {
                        var link = symbolic ? Files.createSymbolicLink(dir.resolve("sym"), live.toPath())
                                : Files.createLink(dir.resolve("hard"), live.toPath());
                        link.toFile().deleteOnExit();
                        paths.add(link.toFile());
                    } catch (UnsupportedOperationException | java.io.IOException unsupported) {
                        // Creating links can require extra privileges on Windows.
                    }
                }
                byte[] before = Files.readAllBytes(live.toPath());
                long stamp = ctx.savedStamp();
                for (File alias : paths) {
                    for (boolean scoped : new boolean[]{false, true}) {
                        var o = new StateIO.SaveOptions();
                        o.inScopeOnly = scoped;
                        try {
                            StateIO.saveCopy(ctx, alias, o);
                            throw new AssertionError("accepted live destination");
                        } catch (java.io.IOException expected) {
                            Expect.isTrue(expected.getMessage().contains("active project"), "alias rejected before writing");
                        }
                    }
                }
                Expect.isTrue(Arrays.equals(before, Files.readAllBytes(live.toPath())), "original bytes unchanged");
                Expect.equal(ctx.savedStamp(), stamp, "saved stamp unchanged");
                StateIO.save(ctx, live, new StateIO.SaveOptions());
                ctx.wsStore().closeStore();
                ctx.store().closeStore();
                StateIO.restore(reopened, live, StateIO.OpenMode.TRUSTED);
                Expect.equal(reopened.issues().getFirst().review().notes(), "KEEP_NOTE", "review survived");
                Expect.equal(reopened.store().all().size(), 1, "history survived");
            } catch (Exception ex) { throw new AssertionError(ex); }
            finally {
                ctx.wsStore().closeStore();
                ctx.store().closeStore();
                reopened.wsStore().closeStore();
                reopened.store().closeStore();
            }
        });

        Harness.test("filtered copies and scoped backups exclude private session and tool state", () -> {
            var ctx = new SuiteContext();
            String old = ctx.settings().get(AutoBackup.IN_SCOPE, null);
            try {
                var other = new HttpService("other.invalid", 443, true);
                ctx.scope().includeUrl(SVC, "/", true);
                ctx.store().add(entry("/kept", 200));
                ctx.store().add(new LogEntry("other", other, new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\n\r\n"))));
                ctx.sessions().afterResponse("proxy", other, new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\n\r\n")),
                        new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nSet-Cookie: example=PRIVATE_COOKIE; Path=/\r\n\r\n")));
                ctx.addTask(new ScanTask(ScanTask.Type.AUDIT, "PRIVATE_TASK", "test"));
                ctx.registerTool(new ToolModule() {
                    public String name() { return "fixture"; }
                    public Tab[] tabs() { return new Tab[0]; }
                    public Serializable saveState() { return "PRIVATE_TOOL"; }
                });
                var options = new StateIO.SaveOptions();
                String original = Bytes.str(StateIO.sessionStateBytes(ctx, options));
                Expect.isTrue(original.contains("PRIVATE_COOKIE") && original.contains("PRIVATE_TOOL")
                        && original.contains("PRIVATE_TASK"), "full control contains all markers");
                ctx.registerTool(new BrokenState());
                var project = tmp();
                ctx.setProjectFile(project);
                ctx.settings().set(AutoBackup.IN_SCOPE, "true");
                for (int mode = 0; mode < 3; mode++) {
                    options = new StateIO.SaveOptions();
                    if (mode == 0) options.tools = java.util.Set.of("proxy");
                    else options.inScopeOnly = true;
                    if (mode == 1) options.bodyCapBytes = 100;
                    Expect.isFalse(Bytes.str(StateIO.sessionStateBytes(ctx, options)).contains("PRIVATE_"), "no private state");
                    File file = mode == 2 ? StateIO.saveBackupIfCurrent(ctx) : tmp();
                    Expect.notNull(file, "output file");
                    file.deleteOnExit();
                    if (mode != 2) StateIO.saveCopy(ctx, file, options);
                    var dst = new SuiteContext();
                    try {
                        StateIO.restore(dst, file, StateIO.OpenMode.TRUSTED);
                        Expect.equal(dst.store().all().size(), 1, "only eligible history");
                        Expect.isTrue(dst.sessions().jar().all().isEmpty() && dst.scope().isEmpty()
                                && dst.taskSnapshots().isEmpty(), "session, rules and tasks omitted");
                    } finally {
                        dst.wsStore().closeStore();
                        dst.store().closeStore();
                    }
                }
            } catch (Exception ex) { throw new AssertionError(ex); }
            finally {
                if (old == null) ctx.settings().remove(AutoBackup.IN_SCOPE);
                else ctx.settings().set(AutoBackup.IN_SCOPE, old);
                ctx.wsStore().closeStore();
                ctx.store().closeStore();
            }
        });

        Harness.test("a failed save onto an existing project leaves the project that was there", () -> {
            try {
                File f = tmp();
                SuiteContext first = new SuiteContext();
                StateIO.bindNew(first, f, StateIO.SaveOptions.fromSettings(first));
                first.store().add(entry("/kept/a", 500));
                first.store().add(entry("/kept/b", 700));
                StateIO.save(first, f);
                first.store().closeStore();
                Expect.isTrue(f.length() > 64, "the project that is there holds records");
                byte[] before = Files.readAllBytes(f.toPath());

                // Save As onto that name, and the write fails part way through.
                SuiteContext second = new SuiteContext();
                second.store().add(entry("/new", 300));
                second.registerTool(new BrokenState());
                boolean failed = false;
                try {
                    StateIO.saveOrBind(second, f, StateIO.SaveOptions.fromSettings(second));
                } catch (Exception expected) {
                    failed = true;
                }
                Expect.isTrue(failed, "the save reports that it failed");
                Expect.isTrue(Arrays.equals(Files.readAllBytes(f.toPath()), before),
                        "the project file is left exactly as it was (" + f.length() + " bytes, was " + before.length + ")");
                try (var files = Files.list(f.toPath().getParent())) {
                    Expect.isTrue(files.noneMatch(p -> {
                                String n = p.getFileName().toString();
                                return n.startsWith(".project-") && (n.endsWith(".saving") || n.endsWith(".previous"));
                            }),
                            "no half-written or staged file is left beside it");
                }

                // And it still opens with what it held.
                SuiteContext back = new SuiteContext();
                Expect.equal(StateIO.restore(back, f, StateIO.OpenMode.TRUSTED), 2, "the project that was there still opens");
                Expect.equal(back.store().all().get(0).pathAndQuery(), "/kept/a", "with its first item");
                Expect.equal(back.store().all().get(1).pathAndQuery(), "/kept/b", "and its second");
                back.store().closeStore();
                f.delete();
                Files.deleteIfExists(f.toPath().getParent());
            } catch (Exception e) { throw new RuntimeException(e); }
        });
    }
}
