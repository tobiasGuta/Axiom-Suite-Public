package opensuite.ui;

import opensuite.core.*;
import opensuite.dashboard.DashboardTool;
import opensuite.intruder.IntruderTool;
import opensuite.proxy.ProxyServer;
import opensuite.proxy.WebSocketConnection;
import opensuite.proxy.WebSocketFrame;
import opensuite.repeater.RepeaterTool;
import opensuite.target.PassiveCrawl;
import opensuite.target.TargetTool;
import opensuite.ui.api.TargetHost;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.JTabbedPane;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import java.awt.Color;
import java.awt.Component;
import java.io.File;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Regression tests for four project persistence and scope-enforcement bugs:
 * 1. Repeater Send button disabled after project reload.
 * 2. Intruder creating extra default tabs (1, 3, 5) across save/reload cycles.
 * 3. Target -> Site map deleted hosts/URLs reappearing after reopen.
 * 4. WebSockets history logging out-of-scope URLs when out-of-scope logging is off.
 */
public final class ProjectPersistenceAndScopeRegressionTest {

    private interface ThrowingEdt { void run() throws Exception; }

    private static void onEdt(ThrowingEdt action) {
        try {
            if (SwingUtilities.isEventDispatchThread()) {
                action.run();
            } else {
                SwingUtilities.invokeAndWait(() -> {
                    try { action.run(); }
                    catch (Exception e) { throw new RuntimeException(e); }
                });
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static void flushEdt() {
        onEdt(() -> {});
    }

    private static File tempProjectFile() throws Exception {
        File f = Files.createTempFile("opensuite-regress-", ".osuite").toFile();
        f.delete();
        f.deleteOnExit();
        return f;
    }

    private static void closeStores(SuiteContext ctx) {
        if (ctx == null) return;
        try { ctx.wsStore().closeStore(); } catch (Exception ignored) {}
        try { ctx.store().closeStore(); } catch (Exception ignored) {}
    }

    private static void registerTools(SuiteContext ctx, RepeaterTool repeater, IntruderTool intruder, TargetTool target) {
        if (target != null) {
            target.init(ctx);
            onEdt(target::tabs);
            ctx.registerTool(target);
        }
        if (intruder != null) {
            intruder.init(ctx);
            onEdt(intruder::tabs);
            ctx.registerTool(intruder);
        }
        if (repeater != null) {
            repeater.init(ctx);
            onEdt(repeater::tabs);
            ctx.registerTool(repeater);
        }
    }

    // ---------------- Bug 1: Repeater Send enabled after reload ----------------

    private static void testRepeaterSendEnabledAfterReload() throws Exception {
        File f = tempProjectFile();
        SuiteContext ctx1 = new SuiteContext();
        RepeaterTool rep1 = new RepeaterTool();
        registerTools(ctx1, rep1, null, null);

        try {
            onEdt(() -> {
                HttpService svc = new HttpService("api-edge.example.test", 443, true);
                HttpMessage req = new HttpMessage(Bytes.bytes(
                        "GET /v3/groups HTTP/1.1\r\nHost: api-edge.example.test\r\n\r\n"));
                HttpMessage resp = new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
                ctx1.sendTo("repeater", svc, req, resp, null);
                ctx1.sendTo("repeater", new HttpService("folded.example.test", 443, true),
                        new HttpMessage(Bytes.bytes("GET /folded HTTP/1.1\r\nHost: folded.example.test\r\n\r\n")),
                        null, null);
            });
            flushEdt();

            // Put the second tab into a collapsed group to verify folded tabs refresh too.
            onEdt(() -> {
                JTabbedPane strip = rep1.canonicalView().tabsPane();
                Component foldedTab = null;
                for (int i = 0; i < strip.getTabCount(); i++) {
                    if (strip.getComponentAt(i) instanceof RepeaterTabView tv
                            && "folded.example.test".equals(tv.hostField().getText())) {
                        foldedTab = tv;
                        break;
                    }
                }
                Expect.notNull(foldedTab, "second repeater tab created");
                Method createGroup = RepeaterTool.class.getDeclaredMethod(
                        "createGroup", String.class, Color.class, List.class);
                createGroup.setAccessible(true);
                Object group = createGroup.invoke(rep1, "Folded", new Color(0x8E, 0x8E, 0xEE), List.of(foldedTab));
                Method setCollapsed = RepeaterTool.class.getDeclaredMethod(
                        "setGroupCollapsed", group.getClass(), boolean.class);
                setCollapsed.setAccessible(true);
                setCollapsed.invoke(rep1, group, true);
            });

            StateIO.bindNew(ctx1, f, StateIO.SaveOptions.fromSettings(ctx1));
            StateIO.save(ctx1, f);
            closeStores(ctx1);

            // Reopen in a fresh context off the EDT (just as StateIO.restoreAsync does).
            SuiteContext ctx2 = new SuiteContext();
            RepeaterTool rep2 = new RepeaterTool();
            registerTools(ctx2, rep2, null, null);
            try {
                StateIO.restore(ctx2, f, StateIO.OpenMode.TRUSTED);
                flushEdt();

                onEdt(() -> {
                    Expect.isFalse(ctx2.restoring(), "ctx.restoring() cleared after restore");
                    JTabbedPane strip = rep2.canonicalView().tabsPane();
                    RepeaterTabView visibleTab = null;
                    for (int i = 0; i < strip.getTabCount(); i++) {
                        if (strip.getComponentAt(i) instanceof RepeaterTabView tv) {
                            visibleTab = tv;
                            break;
                        }
                    }
                    Expect.notNull(visibleTab, "restored repeater tab present");
                    Expect.equal(visibleTab.hostField().getText(), "api-edge.example.test",
                            "restored target host preserved");
                    Expect.equal(visibleTab.portField().getText(), "443", "restored target port preserved");
                    Expect.isTrue(visibleTab.sslBox().isSelected(), "restored target TLS flag preserved");
                    Expect.isTrue(visibleTab.targetLabel().getText().contains("https://api-edge.example.test"),
                            "target header displays restored host: " + visibleTab.targetLabel().getText());
                    Expect.isTrue(visibleTab.sendButton().isEnabled(),
                            "Send button must be enabled after project reload");
                    Expect.isFalse(visibleTab.cancelButton().isEnabled(),
                            "Cancel button must be disabled when idle after project reload");

                    // Also verify the folded tab inside the collapsed group has Send enabled once unfolded.
                    Method groupsM = RepeaterTool.class.getDeclaredMethod("groups");
                    groupsM.setAccessible(true);
                    List<?> groups = (List<?>) groupsM.invoke(rep2);
                    Expect.equal(groups.size(), 1, "collapsed tab group restored");
                    Object grp = groups.get(0);
                    Method setCollapsed = RepeaterTool.class.getDeclaredMethod(
                            "setGroupCollapsed", grp.getClass(), boolean.class);
                    setCollapsed.setAccessible(true);
                    setCollapsed.invoke(rep2, grp, false);

                    RepeaterTabView unfolded = null;
                    for (int i = 0; i < strip.getTabCount(); i++) {
                        if (strip.getComponentAt(i) instanceof RepeaterTabView tv
                                && "folded.example.test".equals(tv.hostField().getText())) {
                            unfolded = tv;
                            break;
                        }
                    }
                    Expect.notNull(unfolded, "unfolded tab restored");
                    Expect.isTrue(unfolded.sendButton().isEnabled(),
                            "Send button on folded group tab must be enabled after reload");
                    Expect.isFalse(unfolded.cancelButton().isEnabled(),
                            "Cancel button on folded group tab must be disabled after reload");
                });

                // Closing the project resets Repeater to a fresh blank tab whose Send is also enabled.
                StateIO.closeProject(ctx2);
                flushEdt();
                onEdt(() -> {
                    RepeaterTabView blank = rep2.canonicalView().selectedTab();
                    Expect.notNull(blank, "blank tab present after closeProject");
                    Expect.isTrue(blank.sendButton().isEnabled(),
                            "Send button enabled on starter tab after closeProject");
                    Expect.isFalse(blank.cancelButton().isEnabled(),
                            "Cancel button disabled on starter tab after closeProject");
                });
            } finally {
                closeStores(ctx2);
            }
        } finally {
            closeStores(ctx1);
            f.delete();
        }
    }

    // ---------------- Bug 2: Intruder extra tabs on reopen ----------------

    private static List<String> intruderTitles(IntruderTool intruder) throws Exception {
        Field f = IntruderTool.class.getDeclaredField("tabs");
        f.setAccessible(true);
        JTabbedPane tp = (JTabbedPane) f.get(intruder);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < tp.getTabCount(); i++) {
            String title = tp.getTitleAt(i);
            if (!"+".equals(title)) out.add(title);
        }
        return out;
    }

    private static void testIntruderTabsAcrossReloads() throws Exception {
        File f = tempProjectFile();
        SuiteContext ctx = new SuiteContext();
        IntruderTool intruder = new IntruderTool(ctx);
        registerTools(ctx, null, intruder, null);

        try {
            // Untouched Intruder starts with a single tab "1".
            flushEdt();
            onEdt(() -> Expect.equal(intruderTitles(intruder), List.of("1"), "initial intruder tab is [1]"));
            StateIO.bindNew(ctx, f, StateIO.SaveOptions.fromSettings(ctx));
            StateIO.save(ctx, f);
            closeStores(ctx);

            // Reopen and re-save 3 times without adding tabs: must stay [1], never [1, 3, 5].
            for (int cycle = 1; cycle <= 3; cycle++) {
                SuiteContext reopenCtx = new SuiteContext();
                IntruderTool reopenIntruder = new IntruderTool(reopenCtx);
                registerTools(reopenCtx, null, reopenIntruder, null);
                try {
                    StateIO.restore(reopenCtx, f, StateIO.OpenMode.TRUSTED);
                    flushEdt();
                    final int c = cycle;
                    onEdt(() -> Expect.equal(intruderTitles(reopenIntruder), List.of("1"),
                            "cycle " + c + ": intruder tab list remains [1] without duplicates or skipped numbers"));
                    StateIO.save(reopenCtx, f);
                } finally {
                    closeStores(reopenCtx);
                }
            }

            // Now add a second customized tab and verify [1, 2] stays exact across 2 more save/reload cycles.
            SuiteContext editCtx = new SuiteContext();
            IntruderTool editIntruder = new IntruderTool(editCtx);
            registerTools(editCtx, null, editIntruder, null);
            try {
                StateIO.restore(editCtx, f, StateIO.OpenMode.TRUSTED);
                flushEdt();
                onEdt(() -> editCtx.sendTo("intruder", new HttpService("target.example", 443, true),
                        new HttpMessage(Bytes.bytes("POST /login HTTP/1.1\r\nHost: target.example\r\n\r\nu=a")),
                        null, null));
                flushEdt();
                onEdt(() -> Expect.equal(intruderTitles(editIntruder), List.of("1", "2"),
                        "second tab added cleanly as 2"));
                StateIO.save(editCtx, f);
            } finally {
                closeStores(editCtx);
            }

            for (int cycle = 1; cycle <= 2; cycle++) {
                SuiteContext reopenCtx = new SuiteContext();
                IntruderTool reopenIntruder = new IntruderTool(reopenCtx);
                registerTools(reopenCtx, null, reopenIntruder, null);
                try {
                    StateIO.restore(reopenCtx, f, StateIO.OpenMode.TRUSTED);
                    flushEdt();
                    final int c = cycle;
                    onEdt(() -> {
                        Expect.equal(intruderTitles(reopenIntruder), List.of("1", "2"),
                                "multi-tab cycle " + c + ": intruder keeps exact saved tabs [1, 2]");
                    });
                    StateIO.save(reopenCtx, f);
                } finally {
                    closeStores(reopenCtx);
                }
            }

            // Empty saved list restores exactly one clean tab "1".
            onEdt(() -> {
                IntruderTool emptyCheck = new IntruderTool(new SuiteContext());
                emptyCheck.tabs();
                emptyCheck.restoreState(new ArrayList<>());
                try {
                    Expect.equal(intruderTitles(emptyCheck), List.of("1"),
                            "empty saved state leaves single clean tab [1]");
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            flushEdt();
        } finally {
            closeStores(ctx);
            f.delete();
        }
    }

    // ---------------- Bug 3: Target Site map deletions persist ----------------

    private static void awaitCrawlIdle(TargetTool target, long timeoutMs) throws Exception {
        Method idle = TargetTool.class.getDeclaredMethod("isCrawlIdle");
        idle.setAccessible(true);
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            flushEdt();
            if (Boolean.TRUE.equals(idle.invoke(target))) {
                flushEdt();
                if (Boolean.TRUE.equals(idle.invoke(target))) return;
            }
            Thread.sleep(15);
        }
        throw new AssertionError("TargetTool crawl did not become idle within " + timeoutMs + " ms");
    }

    private static TargetSiteMapView siteMapViewOf(TargetTool target) throws Exception {
        Field f = TargetTool.class.getDeclaredField("siteMapView");
        f.setAccessible(true);
        return (TargetSiteMapView) f.get(target);
    }

    private static List<String> hostLabels(TargetSiteMapView view) {
        JTree tree = view.tree();
        List<String> hosts = new ArrayList<>();
        Object root = tree.getModel().getRoot();
        int count = tree.getModel().getChildCount(root);
        for (int i = 0; i < count; i++) {
            hosts.add(String.valueOf(tree.getModel().getChild(root, i)));
        }
        return hosts;
    }

    private static List<String> pathsUnderHost(TargetSiteMapView view, String hostName) {
        JTree tree = view.tree();
        List<String> out = new ArrayList<>();
        Object root = tree.getModel().getRoot();
        int count = tree.getModel().getChildCount(root);
        for (int i = 0; i < count; i++) {
            Object hostNode = tree.getModel().getChild(root, i);
            if (String.valueOf(hostNode).contains(hostName)) {
                collectTreeLabels(tree, hostNode, out);
            }
        }
        return out;
    }

    private static void collectTreeLabels(JTree tree, Object node, List<String> out) {
        int count = tree.getModel().getChildCount(node);
        for (int i = 0; i < count; i++) {
            Object child = tree.getModel().getChild(node, i);
            out.add(String.valueOf(child));
            collectTreeLabels(tree, child, out);
        }
    }

    private static TargetHost targetHostOf(TargetSiteMapView view) throws Exception {
        Field f = TargetSiteMapView.class.getDeclaredField("host");
        f.setAccessible(true);
        return (TargetHost) f.get(view);
    }

    private static void testSiteMapDeletionsPersistAcrossReopen() throws Exception {
        File f = tempProjectFile();
        SuiteContext ctx1 = new SuiteContext();
        TargetTool target1 = new TargetTool();
        registerTools(ctx1, null, null, target1);

        try {
            StateIO.bindNew(ctx1, f, StateIO.SaveOptions.fromSettings(ctx1));

            HttpService keptSvc = new HttpService("kept.example", 443, true);
            HttpService multiSvc = new HttpService("deleted-multi.example", 443, true);

            // 1. Two requests to the same endpoint on deleted-multi.example (tests deduplication leak).
            for (int i = 0; i < 2; i++) {
                LogEntry e = new LogEntry("proxy", multiSvc,
                        new HttpMessage(Bytes.bytes("GET /api HTTP/1.1\r\nHost: deleted-multi.example\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                                + "<a href='https://deleted-from-deleted.example/x'>x</a>")));
                ctx1.store().add(e);
                ctx1.siteMapChanged(e);
            }

            // 2. Kept host HTML page linking to an external host and a sub-branch that will both be deleted.
            LogEntry kept = new LogEntry("proxy", keptSvc,
                    new HttpMessage(Bytes.bytes("GET /home HTTP/1.1\r\nHost: kept.example\r\n\r\n")));
            kept.setResponse(new HttpMessage(Bytes.bytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<a href='https://deleted-linked.example/tracker.js'>t</a>"
                            + "<a href='/deleted-branch/sub'>b</a>")));
            ctx1.store().add(kept);
            ctx1.siteMapChanged(kept);

            awaitCrawlIdle(target1, 10_000);
            flushEdt();

            onEdt(() -> {
                try {
                    TargetSiteMapView view = siteMapViewOf(target1);
                    List<String> hostsBefore = hostLabels(view);
                    Expect.isTrue(hostsBefore.stream().anyMatch(h -> h.contains("kept.example")),
                            "kept host present before delete");
                    Expect.isTrue(hostsBefore.stream().anyMatch(h -> h.contains("deleted-multi.example")),
                            "deleted-multi host present before delete");
                    Expect.isTrue(hostsBefore.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                            "deleted-linked host present before delete");
                    Expect.isTrue(pathsUnderHost(view, "kept.example").contains("deleted-branch"),
                            "deleted-branch present before delete");

                    long stampBefore = ctx1.changeStamp();
                    TargetHost host = targetHostOf(view);
                    host.deleteNodes(List.of(), List.of(
                            "https://deleted-multi.example",
                            "https://deleted-linked.example",
                            "https://kept.example/deleted-branch"));
                    Expect.isTrue(ctx1.changeStamp() > stampBefore,
                            "site map deletion marks project dirty for autosave");
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            awaitCrawlIdle(target1, 10_000);
            flushEdt();

            onEdt(() -> {
                try {
                    TargetSiteMapView view = siteMapViewOf(target1);
                    List<String> hostsAfterDelete = hostLabels(view);
                    Expect.isFalse(hostsAfterDelete.stream().anyMatch(h -> h.contains("deleted-multi.example")),
                            "deleted-multi removed immediately");
                    Expect.isFalse(hostsAfterDelete.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                            "deleted-linked removed immediately");
                    Expect.isFalse(pathsUnderHost(view, "kept.example").contains("deleted-branch"),
                            "deleted-branch removed immediately");
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });

            StateIO.save(ctx1, f);
            closeStores(ctx1);

            // Reopen in a fresh context and confirm deleted hosts/branches do NOT resurrect.
            SuiteContext ctx2 = new SuiteContext();
            TargetTool target2 = new TargetTool();
            registerTools(ctx2, null, null, target2);
            try {
                StateIO.restore(ctx2, f, StateIO.OpenMode.TRUSTED);
                awaitCrawlIdle(target2, 10_000);
                flushEdt();

                onEdt(() -> {
                    try {
                        TargetSiteMapView view = siteMapViewOf(target2);
                        List<String> hostsReopened = hostLabels(view);
                        Expect.isTrue(hostsReopened.stream().anyMatch(h -> h.contains("kept.example")),
                                "kept host remains after project reopen: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("deleted-multi.example")),
                                "deleted multi-request host must stay deleted after reopen: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                                "deleted linked host must stay deleted after reopen: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("deleted-from-deleted.example")),
                                "links from deleted host must not be re-crawled after reopen: " + hostsReopened);
                        Expect.isFalse(pathsUnderHost(view, "kept.example").contains("deleted-branch"),
                                "deleted branch must stay deleted after reopen: " + pathsUnderHost(view, "kept.example"));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });
            } finally {
                closeStores(ctx2);
            }
        } finally {
            closeStores(ctx1);
            f.delete();
        }
    }

    private static void testSiteMapDeletionsPersistWhenTasksUnpaused() throws Exception {
        boolean prevCrawlEnabled = PassiveCrawl.enabled();
        File f = tempProjectFile();
        SuiteContext ctx1 = new SuiteContext();
        DashboardTool dash1 = new DashboardTool();
        TargetTool target1 = new TargetTool();
        onEdt(() -> dash1.init(ctx1));
        ctx1.registerTool(dash1);
        registerTools(ctx1, null, null, target1);

        try {
            Expect.isTrue(PassiveCrawl.enabled(), "DashboardTool starts Live passive crawl enabled");
            StateIO.bindNew(ctx1, f, StateIO.SaveOptions.fromSettings(ctx1));

            HttpService keptSvc = new HttpService("kept.example", 443, true);
            HttpService mixedSvc = new HttpService("Deleted-Mixed.Example", 443, true);
            HttpService legacyOffSvc = new HttpService("deleted-legacy-offmap.example", 443, true);
            ctx1.scope().includeUrl(keptSvc, "/", true);
            ctx1.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, false);

            // 1. Legacy offSiteMap entry without explicit deletedSiteMapKeys entry.
            LogEntry legacyOff = new LogEntry("proxy", legacyOffSvc,
                    new HttpMessage(Bytes.bytes("GET /pixel.gif HTTP/1.1\r\nHost: deleted-legacy-offmap.example\r\n\r\n")));
            legacyOff.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")));
            legacyOff.setOffSiteMap(true);
            ctx1.store().add(legacyOff);

            // 2. Mixed-case host entry that will be explicitly deleted.
            LogEntry mixed = new LogEntry("proxy", mixedSvc,
                    new HttpMessage(Bytes.bytes("GET /app.js HTTP/1.1\r\nHost: Deleted-Mixed.Example\r\n\r\n")));
            mixed.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")));
            ctx1.store().add(mixed);
            ctx1.siteMapChanged(mixed);

            // 3. Kept HTML page linking to deleted hosts, out-of-scope hosts, deleted branch, and a kept link.
            LogEntry kept = new LogEntry("proxy", keptSvc,
                    new HttpMessage(Bytes.bytes("GET /home HTTP/1.1\r\nHost: kept.example\r\n\r\n")));
            kept.setResponse(new HttpMessage(Bytes.bytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                            + "<a href='https://deleted-linked.example/tracker.js'>d1</a>"
                            + "<a href='https://deleted-mixed.example/app.js'>d2</a>"
                            + "<a href='https://deleted-legacy-offmap.example/pixel.gif'>d3</a>"
                            + "<a href='https://out-of-scope-linked.example/ad.js'>oos</a>"
                            + "<a href='/deleted-branch/sub'>b</a>"
                            + "<a href='/valid-unvisited'>ok</a>")));
            ctx1.store().add(kept);
            ctx1.siteMapChanged(kept);

            awaitCrawlIdle(target1, 10_000);
            flushEdt();

            onEdt(() -> {
                try {
                    TargetSiteMapView view = siteMapViewOf(target1);
                    TargetHost host = targetHostOf(view);
                    host.deleteNodes(List.of(), List.of(
                            "https://deleted-linked.example",
                            "https://Deleted-Mixed.Example",
                            "https://kept.example/deleted-branch"));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            awaitCrawlIdle(target1, 10_000);
            flushEdt();

            StateIO.save(ctx1, f);
            closeStores(ctx1);

            // Reopen in a fresh context with TRUSTED mode and automated tasks UNPAUSED.
            SuiteContext ctx2 = new SuiteContext();
            DashboardTool dash2 = new DashboardTool();
            TargetTool target2 = new TargetTool();
            onEdt(() -> dash2.init(ctx2));
            ctx2.registerTool(dash2);
            registerTools(ctx2, null, null, target2);
            try {
                StateIO.restore(ctx2, f, StateIO.OpenMode.TRUSTED);
                // Do NOT call ctx2.pauseAllTasks(): simulates "Pause automated tasks" UNCHECKED.
                Expect.isTrue(PassiveCrawl.enabled(), "Live passive crawl remains enabled when unpaused");
                // Allow TargetTool.syncTimer (40 ms initial delay) to run and drain.
                Thread.sleep(80);
                awaitCrawlIdle(target2, 10_000);
                flushEdt();

                onEdt(() -> {
                    try {
                        TargetSiteMapView view = siteMapViewOf(target2);
                        List<String> hostsReopened = hostLabels(view);
                        Expect.isTrue(hostsReopened.stream().anyMatch(h -> h.contains("kept.example")),
                                "kept host remains after unpaused reopen: " + hostsReopened);
                        Expect.isTrue(pathsUnderHost(view, "kept.example").contains("valid-unvisited"),
                                "non-deleted in-scope link is still discovered when unpaused");
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                                "deleted linked host must stay deleted when unpaused: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.toLowerCase(java.util.Locale.ROOT).contains("deleted-mixed.example")),
                                "deleted mixed-case host must stay deleted when unpaused: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("deleted-legacy-offmap.example")),
                                "host with offSiteMap entries must not resurrect via passive crawl when unpaused: " + hostsReopened);
                        Expect.isFalse(hostsReopened.stream().anyMatch(h -> h.contains("out-of-scope-linked.example")),
                                "out-of-scope linked host must stay suppressed when logOutOfScope=false: " + hostsReopened);
                        Expect.isFalse(pathsUnderHost(view, "kept.example").contains("deleted-branch"),
                                "deleted branch must stay deleted when unpaused: " + pathsUnderHost(view, "kept.example"));
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });

                // Passive "link" events must never clear tombstones; only a genuine live proxy hit does.
                LogEntry linkProbe = new LogEntry("link", new HttpService("deleted-linked.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /again HTTP/1.1\r\nHost: deleted-linked.example\r\n\r\n")));
                ctx2.siteMapSeen(linkProbe);
                ctx2.siteMapChanged(linkProbe);
                awaitCrawlIdle(target2, 10_000);
                flushEdt();
                onEdt(() -> {
                    try {
                        List<String> hostsAfterLink = hostLabels(siteMapViewOf(target2));
                        Expect.isFalse(hostsAfterLink.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                                "passive link notifications must not clear tombstone or resurrect host");
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });

                LogEntry realHit = new LogEntry("proxy", new HttpService("deleted-linked.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET /new HTTP/1.1\r\nHost: deleted-linked.example\r\n\r\n")));
                ctx2.siteMapChanged(realHit);
                awaitCrawlIdle(target2, 10_000);
                flushEdt();
                onEdt(() -> {
                    try {
                        List<String> hostsAfterReal = hostLabels(siteMapViewOf(target2));
                        Expect.isTrue(hostsAfterReal.stream().anyMatch(h -> h.contains("deleted-linked.example")),
                                "genuine new live HTTP exchange clears tombstone and adds host");
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });
            } finally {
                dash2.shutdown();
                target2.shutdown();
                closeStores(ctx2);
            }
        } finally {
            dash1.shutdown();
            target1.shutdown();
            closeStores(ctx1);
            PassiveCrawl.setEnabled(prevCrawlEnabled);
            f.delete();
        }
    }

    // ---------------- Bug 4: WebSockets history scope enforcement ----------------

    private static ServerSocket startEchoWebSocketServer(String tag) throws Exception {
        ServerSocket upstream = new ServerSocket(0, 4, InetAddress.getLoopbackAddress());
        Thread t = new Thread(() -> {
            while (!upstream.isClosed()) {
                try (Socket s = upstream.accept()) {
                    readUntilBlankLine(s.getInputStream());
                    OutputStream o = s.getOutputStream();
                    o.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: x\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    o.flush();
                    WebSocketFrame c2s = WebSocketFrame.read(s.getInputStream());
                    if (c2s != null) {
                        String reply = tag + ":" + new String(c2s.payload, StandardCharsets.UTF_8);
                        o.write(WebSocketFrame.encode(true, 1, reply.getBytes(StandardCharsets.UTF_8), false));
                        o.write(WebSocketFrame.encode(true, 8, new byte[0], false));
                        o.flush();
                    }
                } catch (Exception ignored) {
                    if (upstream.isClosed()) break;
                }
            }
        }, "ws-echo-" + tag);
        t.setDaemon(true);
        t.start();
        return upstream;
    }

    private static String exchangeWebSocketViaProxy(int proxyPort, int targetPort, String message) throws Exception {
        try (Socket c = new Socket(InetAddress.getLoopbackAddress(), proxyPort)) {
            c.setSoTimeout(5000);
            OutputStream out = c.getOutputStream();
            InputStream in = c.getInputStream();
            String host = "127.0.0.1:" + targetPort;
            out.write(("GET http://" + host + "/ws HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\n"
                    + "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    + "Sec-WebSocket-Version: 13\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            String resp = readUntilBlankLine(in);
            Expect.isTrue(resp.startsWith("HTTP/1.1 101"), "WebSocket upgrade relayed cleanly");
            out.write(WebSocketFrame.encode(true, 1, message.getBytes(StandardCharsets.UTF_8), true));
            out.flush();
            WebSocketFrame reply = WebSocketFrame.read(in);
            Expect.notNull(reply, "echoed WebSocket frame received");
            // Wait briefly for close frame so the relay finishes cleanly.
            try { WebSocketFrame.read(in); } catch (Exception ignored) {}
            return new String(reply.payload, StandardCharsets.UTF_8);
        }
    }

    private static String readUntilBlankLine(InputStream in) throws Exception {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            sb.append((char) c);
            if (sb.length() >= 4 && sb.substring(sb.length() - 4).equals("\r\n\r\n")) break;
        }
        return sb.toString();
    }

    private static void testWebSocketsOutOfScopeLoggingPolicy() throws Exception {
        boolean wasIntercepting = WebSocketConnection.intercepting;
        WebSocketConnection.intercepting = false;
        Path caDir = Files.createTempDirectory("opensuite-ws-scope-");
        SuiteContext ctx = new SuiteContext();
        ProxyServer server = new ProxyServer(ctx, caDir);
        int proxyPort;
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            proxyPort = probe.getLocalPort();
        }
        server.listeners().get(0).port = proxyPort;
        server.startAll();

        try (ServerSocket outOfScopeUpstream = startEchoWebSocketServer("oos");
             ServerSocket inScopeUpstream = startEchoWebSocketServer("in")) {
            HttpService inSvc = new HttpService("127.0.0.1", inScopeUpstream.getLocalPort(), false);
            ctx.scope().includeUrl(inSvc, "/", true);
            server.logOutOfScope = false;

            // 1. Out-of-scope WebSocket traffic must still proxy cleanly, but NOT log to wsStore or HTTP store.
            String oosEcho = exchangeWebSocketViaProxy(proxyPort, outOfScopeUpstream.getLocalPort(), "hello-oos");
            Expect.equal(oosEcho, "oos:hello-oos", "out-of-scope WebSocket traffic still proxies normally");
            Expect.equal(ctx.wsStore().size(), 0,
                    "out-of-scope WebSocket frames suppressed when logOutOfScope=false");
            Expect.equal(ctx.store().size(), 0,
                    "out-of-scope WebSocket handshake suppressed when logOutOfScope=false");

            // 2. In-scope WebSocket traffic must both proxy cleanly AND log frames + handshake.
            String inEcho = exchangeWebSocketViaProxy(proxyPort, inScopeUpstream.getLocalPort(), "hello-in");
            Expect.equal(inEcho, "in:hello-in", "in-scope WebSocket traffic proxies normally");
            Expect.isTrue(ctx.store().size() == 1, "in-scope WebSocket handshake logged");
            List<WebSocketMessage> logged = ctx.wsStore().all();
            Expect.isTrue(logged.stream().anyMatch(m -> "hello-in".equals(m.text())),
                    "in-scope C2S WebSocket frame logged");
            Expect.isTrue(logged.stream().anyMatch(m -> "in:hello-in".equals(m.text())),
                    "in-scope S2C WebSocket frame logged");
            Expect.isTrue(logged.stream().noneMatch(m -> m.text().contains("oos")),
                    "no out-of-scope WebSocket frames present");
        } finally {
            WebSocketConnection.intercepting = wasIntercepting;
            server.stopAll();
        }
    }

    public void run() {
        Harness.suite("project persistence and scope regression");

        Harness.test("Repeater Send button stays enabled after .osuite save and reload", () -> {
            try { testRepeaterSendEnabledAfterReload(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("Intruder preserves exact tab list across multiple .osuite save and reload cycles", () -> {
            try { testIntruderTabsAcrossReloads(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("Target Site map deletions persist across .osuite save and reload", () -> {
            try { testSiteMapDeletionsPersistAcrossReopen(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("Target Site map deletions stay deleted when reopened with automated tasks unpaused", () -> {
            try { testSiteMapDeletionsPersistWhenTasksUnpaused(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });

        Harness.test("WebSockets history suppresses out-of-scope traffic when out-of-scope logging is disabled", () -> {
            try { testWebSocketsOutOfScopeLoggingPolicy(); }
            catch (Exception e) { throw new RuntimeException(e); }
        });
    }
}
