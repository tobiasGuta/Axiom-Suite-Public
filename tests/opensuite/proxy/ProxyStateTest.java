package opensuite.proxy;

import opensuite.core.ProjectObjectFilter;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.ColumnRows;
import opensuite.ui.CustomColumnState;
import opensuite.ui.StateIO;
import opensuite.ui.TableLayoutMenu;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableColumn;
import java.io.File;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.util.List;

/**
 * What the Proxy tool keeps in a project: the history filter and the custom
 * columns. The project file admits only the classes on its list, so the state
 * is put through the same copy a save makes and read back as an open would.
 */
public final class ProxyStateTest {

    public void run() {
        Harness.suite("proxy saved state");

        Harness.test("the filter and the custom columns survive a save and an open", () -> {
            String src = "return requestResponse.request().method();";
            String ws = "return message.direction();";
            ProxyTool.ProxyState state = new ProxyTool.ProxyState(HistoryFilter.proxyDefaults(),
                    new CustomColumnState(List.of(new CustomColumnState.Def("Method", src))),
                    new CustomColumnState(List.of(new CustomColumnState.Def("Way", ws))));
            Object back;
            try { back = ProjectObjectFilter.copyForSnapshot(state); }
            catch (Exception e) { throw new RuntimeException("the project file refused it: " + e, e); }
            Expect.isTrue(back instanceof ProxyTool.ProxyState, "the same kind of state comes back");
            ProxyTool.ProxyState got = (ProxyTool.ProxyState) back;
            Expect.isTrue(got.filter != null, "the filter is there");
            Expect.equal(got.columns.columns().size(), 1, "one column");
            Expect.equal(got.columns.columns().get(0).name(), "Method", "its name");
            Expect.equal(got.columns.columns().get(0).source(), src, "its script");
            Expect.equal(got.wsColumns.columns().size(), 1, "one WebSockets history column");
            Expect.equal(got.wsColumns.columns().get(0).source(), ws, "the WebSockets column's script");
        });

        Harness.test("a state with no custom columns survives too", () -> {
            ProxyTool.ProxyState state = new ProxyTool.ProxyState(HistoryFilter.proxyDefaults(),
                    new CustomColumnState(List.of()), null);
            Object back;
            try { back = ProjectObjectFilter.copyForSnapshot(state); }
            catch (Exception e) { throw new RuntimeException("the project file refused it: " + e, e); }
            Expect.isTrue(back instanceof ProxyTool.ProxyState ps && ps.columns.isEmpty(), "an empty list of columns");
        });

        Harness.test("clearing the custom columns leaves the table's own columns as they were", () -> {
            DefaultTableModel base = new DefaultTableModel(new Object[][] {{"a", "b", "c"}}, new Object[] {"One", "Two", "Three"});
            JTable t = new JTable(base);
            t.getColumnModel().getColumn(0).setPreferredWidth(123);
            t.moveColumn(2, 1);
            TableColumn two = t.getColumnModel().getColumn(2);
            t.getColumnModel().removeColumn(two);   // hidden by the user
            ColumnRows rows = new ColumnRows() {
                @Override public Object key(int row) { return row; }
                @Override public opensuite.script.api.HttpRequestResponse message(int row) { return null; }
            };
            TableLayoutMenu.addInactive(t, rows, "Extra", "return 1;");
            Expect.equal(t.getColumnCount(), 3, "the custom column is on show");

            TableLayoutMenu.clear(t);
            Expect.isTrue(t.getModel() == base, "the table is back on its own model");
            Expect.equal(t.getColumnCount(), 2, "the hidden column stays hidden and the custom one is gone");
            Expect.equal(String.valueOf(t.getColumnModel().getColumn(0).getHeaderValue()), "One", "first column");
            Expect.equal(String.valueOf(t.getColumnModel().getColumn(1).getHeaderValue()), "Three", "the order the user chose");
            Expect.equal(t.getColumnModel().getColumn(0).getPreferredWidth(), 123, "the width the user chose");
            Expect.isTrue(TableLayoutMenu.definitions(t).isEmpty(), "no custom columns left");
        });

        Harness.test("custom proxy listeners round-trip through snapshot filter without leaking cert passwords", () -> {
            ProxyListener loop = new ProxyListener(allocateFreeLoopbackPort());
            loop.bind = ProxyListener.Bind.LOOPBACK;
            loop.running = true;

            ProxyListener lan = new ProxyListener(allocateFreeLoopbackPort());
            lan.bind = ProxyListener.Bind.SPECIFIC;
            lan.bindAddress = "198.51.100.10";
            lan.running = true;
            lan.cert = ProxyListener.Cert.CUSTOM;
            lan.certFile = "/tmp/nonexistent-test-cert.p12";
            lan.certPassword = "";

            ProxyTool.ProxyState state = new ProxyTool.ProxyState(
                    HistoryFilter.proxyDefaults(),
                    new CustomColumnState(List.of()),
                    null,
                    List.of(loop, lan));
            Object back;
            try { back = ProjectObjectFilter.copyForSnapshot(state); }
            catch (Exception e) { throw new RuntimeException("the project file refused listeners: " + e, e); }
            Expect.isTrue(back instanceof ProxyTool.ProxyState, "ProxyState restored");
            ProxyTool.ProxyState got = (ProxyTool.ProxyState) back;
            Expect.notNull(got.listeners, "listeners preserved");
            Expect.equal(got.listeners.size(), 2, "two listeners preserved");
            Expect.equal(got.listeners.get(0).port, loop.port, "loopback listener port preserved");
            Expect.equal(got.listeners.get(1).bind, ProxyListener.Bind.SPECIFIC, "SPECIFIC bind preserved");
            Expect.equal(got.listeners.get(1).bindAddress, "198.51.100.10", "non-loopback bindAddress preserved");
            Expect.equal(got.listeners.get(1).certPassword, "", "cert password not persisted");
        });

        Harness.test("custom proxy listeners persist across trusted .osuite reopen while honoring V1ListenerPolicy and untrusted DATA_ONLY isolation", () -> {
            Settings settings = new Settings();
            String prevStartup = settings.get(ProxyTool.LISTENER_STARTUP, null);
            boolean prevDefer = ProxyTool.deferListenerStartupUntilConsent;
            File projectFile = null;
            SuiteContext ctx = null;
            ProxyTool tool = null;
            try {
                // Initialize inert first so we never contend on the default port
                settings.set(ProxyTool.LISTENER_STARTUP, "inert");
                ProxyTool.deferListenerStartupUntilConsent = false;
                ctx = new SuiteContext();
                tool = new ProxyTool();
                tool.init(ctx);
                ctx.registerTool(tool);
                ProxyServer server = tool.server();
                Expect.notNull(server, "ProxyServer initialized");

                int basePort = allocateFreeLoopbackPort();
                int extraLoopPort = allocateFreeLoopbackPort();
                int lanPort = allocateFreeLoopbackPort();
                while (extraLoopPort == basePort) extraLoopPort = allocateFreeLoopbackPort();
                while (lanPort == basePort || lanPort == extraLoopPort) lanPort = allocateFreeLoopbackPort();

                // Now enable auto startup for loopback listeners
                ctx.settings().set(ProxyTool.LISTENER_STARTUP, "auto");
                ProxyListener base = server.listeners().get(0);
                base.port = basePort;
                base.bind = ProxyListener.Bind.LOOPBACK;
                base.running = true;

                ProxyListener extraLoop = new ProxyListener(extraLoopPort);
                extraLoop.bind = ProxyListener.Bind.LOOPBACK;
                extraLoop.running = true;
                extraLoop.http2 = false;
                server.listeners().add(extraLoop);

                ProxyListener lan = new ProxyListener(lanPort);
                lan.bind = ProxyListener.Bind.SPECIFIC;
                lan.bindAddress = "198.51.100.10";
                lan.running = true;
                lan.certPassword = "should-never-be-saved";
                server.listeners().add(lan);

                // Verify ListenersPanel mutation marks context dirty via ctx.touch()
                long beforeStamp = ctx.changeStamp();
                final SuiteContext fCtx = ctx;
                final ProxyServer fServer = server;
                SwingUtilities.invokeAndWait(() -> {
                    ListenersPanel lp = new ListenersPanel(fCtx, fServer);
                    javax.swing.JTable tbl = findTable(lp);
                    Expect.notNull(tbl, "ListenersPanel contains JTable");
                    tbl.getModel().setValueAt(Boolean.TRUE, 1, 6);
                });
                Expect.isTrue(ctx.changeStamp() > beforeStamp, "ListenersPanel mutation calls ctx.touch()");

                // Ensure snapshot strips certPassword
                ProxyTool.ProxyState snap = (ProxyTool.ProxyState) tool.saveState();
                Expect.notNull(snap.listeners, "snapshot contains listeners");
                Expect.equal(snap.listeners.size(), 3, "three listeners saved");
                for (ProxyListener l : snap.listeners) {
                    Expect.equal(l.certPassword, "", "saved listener password cleared");
                }

                projectFile = Files.createTempFile("opensuite-listeners-", ".osuite").toFile();
                StateIO.save(ctx, projectFile);

                // Close project and confirm custom listeners reset
                StateIO.closeProject(ctx);
                Expect.equal(server.listeners().size(), 1, "listeners reset on closeProject");
                Expect.equal(server.listeners().get(0).bind, ProxyListener.Bind.LOOPBACK, "reset listener is loopback");

                // 1. Reopen TRUSTED with startup=auto -> all 3 preserved, loopbacks bound, non-loopback STOPPED
                ctx.settings().set(ProxyTool.LISTENER_STARTUP, "auto");
                StateIO.restore(ctx, projectFile, StateIO.OpenMode.TRUSTED);
                Expect.equal(server.listeners().size(), 3, "all 3 listeners preserved on trusted reopen");
                ProxyListener rBase = findByPort(server.listeners(), basePort);
                ProxyListener rLoop = findByPort(server.listeners(), extraLoopPort);
                ProxyListener rLan = findByPort(server.listeners(), lanPort);
                Expect.notNull(rBase, "base loopback restored");
                Expect.notNull(rLoop, "extra loopback restored");
                Expect.notNull(rLan, "non-loopback listener preserved in table");
                Expect.isTrue(rBase.running, "base loopback auto-started under auto");
                Expect.isTrue(rLoop.running, "extra loopback auto-started under auto");
                Expect.isTrue(rLoop.http2, "extra loopback http2 flag preserved");
                Expect.isFalse(rLan.running, "non-loopback listener NOT auto-bound under V1ListenerPolicy");
                Expect.equal(rLan.bindAddress, "198.51.100.10", "non-loopback address preserved");
                Expect.equal(rLan.certPassword, "", "restored listener password empty");

                // 2. Reopen TRUSTED with startup=inert -> all 3 preserved, ALL stopped
                ctx.settings().set(ProxyTool.LISTENER_STARTUP, "inert");
                StateIO.restore(ctx, projectFile, StateIO.OpenMode.TRUSTED);
                Expect.equal(server.listeners().size(), 3, "all 3 listeners preserved in inert mode");
                for (ProxyListener l : server.listeners()) {
                    Expect.isFalse(l.running, "listener " + l.interfaceLabel() + " stays stopped in inert mode");
                }

                // 3. Reopen DATA_ONLY (untrusted) -> saved custom listeners ignored
                ctx.settings().set(ProxyTool.LISTENER_STARTUP, "auto");
                StateIO.restore(ctx, projectFile, StateIO.OpenMode.DATA_ONLY);
                Expect.isNull(findByPort(server.listeners(), extraLoopPort),
                        "untrusted DATA_ONLY must ignore custom loopback listener");
                Expect.isNull(findByPort(server.listeners(), lanPort),
                        "untrusted DATA_ONLY must ignore non-loopback listener");
                Expect.equal(server.listeners().size(), 1, "only default listener present after DATA_ONLY open");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                if (tool != null && tool.server() != null) tool.server().stopAll();
                if (ctx != null) {
                    ctx.wsStore().closeStore();
                    ctx.store().closeStore();
                    StateIO.closeProject(ctx);
                }
                if (prevStartup == null) settings.remove(ProxyTool.LISTENER_STARTUP);
                else settings.set(ProxyTool.LISTENER_STARTUP, prevStartup);
                ProxyTool.deferListenerStartupUntilConsent = prevDefer;
                if (projectFile != null) projectFile.delete();
            }
        });
    }

    private static int allocateFreeLoopbackPort() {
        try (ServerSocket ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return ss.getLocalPort();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static ProxyListener findByPort(List<ProxyListener> list, int port) {
        for (ProxyListener l : list) {
            if (l.port == port) return l;
        }
        return null;
    }

    private static JTable findTable(java.awt.Container root) {
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof JTable t) return t;
            if (c instanceof java.awt.Container sub) {
                JTable found = findTable(sub);
                if (found != null) return found;
            }
        }
        return null;
    }
}
