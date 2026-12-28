package opensuite.v1;

import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.ui.SettingsWindow;
import opensuite.ui.Theme;
import opensuite.ui.ThemeProfile;
import opensuite.ui.api.Capability;
import opensuite.ui.settings.AppearancePage;

import javax.imageio.ImageIO;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.MenuElement;
import javax.swing.MenuSelectionManager;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static javax.swing.SwingUtilities.invokeAndWait;

/**
 * Candidate-specific Stage B-1 qualification controller driving
 * {@link V1OperationalEntryPoint#runSession} with canonical {@link V1WorkbenchWindow}
 * components (separate from {@code v1-runtime} to keep the production runtime free
 * of stdio test automation and screenshot capture hooks).
 */
public final class V1StageB1Controls {

    private V1StageB1Controls() {}

    public static void main(String[] args) {
        try {
            if (args == null || args.length != 1) {
                throw new SecurityException("V1StageB1Controls requires exactly one approved origin argument.");
            }
            V1OperationalGrant grant = V1OperationalGrant.admitConfinedStageB1(args[0]);
            V1TransportConfig config = V1TransportConfig.restrictedSyntheticLabProfile();
            Settings settings = new Settings();
            V1DefaultAppearance.install(settings, null);
            V1ListenerPolicy.rejectInheritedBroadeningSettings(settings);
            Scope scope = new Scope();
            scope.includeSite(HttpService.parse(grant.approvedOrigin()));

            CountDownLatch stop = new CountDownLatch(1);
            CountDownLatch uiReady = new CountDownLatch(1);
            AtomicReference<V1WorkbenchWindow> winRef = new AtomicReference<>();
            AtomicReference<V1LoopbackProxyAdapter> proxyRef = new AtomicReference<>();
            AtomicReference<V1RepeaterTransportAdapter> repRef = new AtomicReference<>();
            AtomicReference<V1BoundedExchangeStore> storeRef = new AtomicReference<>();
            AtomicReference<Throwable> controllerError = new AtomicReference<>();

            V1OperationalEntryPoint.WindowLauncher wrappedLauncher = (g, s, proxy, rep, store, tok, cfg, onClose) -> {
                V1WorkbenchWindow win = V1OperationalEntryPoint.canonicalWindowLauncher()
                        .launch(g, s, proxy, rep, store, tok, cfg, onClose);
                winRef.set(win);
                proxyRef.set(proxy);
                repRef.set(rep);
                storeRef.set(store);
                uiReady.countDown();
                return win;
            };

            Thread controller = new Thread(() -> {
                try {
                    if (!uiReady.await(10, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Timed out waiting for V1WorkbenchWindow initialization");
                    }
                    runProtocol(winRef.get(), proxyRef.get(), repRef.get(), storeRef.get(), stop);
                } catch (Throwable t) {
                    controllerError.set(t);
                    stop.countDown();
                }
            }, "v1-stage-b1-controller");
            controller.start();

            V1OperationalEntryPoint.runSession(grant, config, scope, settings, null, wrappedLauncher, stop, true);
            controller.join(5000);
            if (controllerError.get() != null) {
                throw controllerError.get();
            }
            verifyTerminalState(storeRef.get(), repRef.get());
            System.out.println("CLOSED " + formatTerminalMetrics(storeRef.get(), repRef.get()));
            System.out.println("JOINED 0");
            System.out.println("JAVA_OK");
            System.exit(0);
        } catch (Throwable t) {
            t.printStackTrace();
            System.exit(1);
        }
    }

    private static void runProtocol(
            V1WorkbenchWindow win,
            V1LoopbackProxyAdapter proxy,
            V1RepeaterTransportAdapter rep,
            V1BoundedExchangeStore store,
            CountDownLatch stop) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("READY 0");
        System.out.flush();
        for (;;) {
            String cmd = in.readLine();
            if (cmd == null) {
                stop.countDown();
                break;
            }
            switch (cmd) {
                case "show" -> {
                    capture(win, "01-boundaries", 0);
                    capture(win, "02-site-map", 1);
                    capture(win, "03-history", 2);
                    invokeAndWait(() -> performTargetCatalogHandoff(win, store));
                }
                case "send" -> {
                    invokeAndWait(() -> {
                        win.shell().selectToolById("repeater");
                        var tab = win.repeaterView().selectedTab();
                        if (tab == null) {
                            throw new IllegalStateException("No selected Repeater tab before send");
                        }
                        tab.methodCombo().setSelectedItem("GET");
                        tab.pathCombo().setSelectedItem("/catalog");
                        tab.sendButton().doClick(0);
                    });
                    waitForRepeaterCompletion(win, 3000L);
                }
                case "refuse" -> {
                    try {
                        invokeAndWait(() -> {
                            var tab = win.repeaterView().selectedTab();
                            tab.sendButton().doClick(0);
                            throw new AssertionError("Expected Repeater send under outbound saturation to throw SecurityException");
                        });
                    } catch (java.lang.reflect.InvocationTargetException ite) {
                        if (!(ite.getCause() instanceof SecurityException)) {
                            throw ite;
                        }
                        invokeAndWait(() -> {
                            var tab = win.repeaterView().selectedTab();
                            if (!tab.statusText().startsWith("Failed:")) {
                                throw new AssertionError("Expected Failed status after saturation refusal, got: " + tab.statusText());
                            }
                        });
                    }
                }
                case "appearance" -> {
                    capture(win, "04-repeater", 4);
                    invokeAndWait(() -> {
                        win.shell().openSettings(null);
                        AppearancePage ap = SettingsWindow.findAppearancePage();
                        if (ap != null) {
                            ap.selectProfile(ThemeProfile.slateTeal());
                            ap.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "15");
                            ap.applyDraft();
                        }
                    });
                    capture(win, "05-appearance", -1);
                    resize(win, 1920, 1080);
                    capture(win, "01-boundaries-wide", 0);
                    capture(win, "02-site-map-wide", 1);
                    capture(win, "03-history-wide", 2);
                    capture(win, "04-repeater-wide", 4);
                    capture(win, "05-appearance-wide", -1);
                }
                case "stats" -> {}
                case "stop" -> {
                    stop.countDown();
                    return;
                }
                default -> throw new IllegalArgumentException("Unknown Stage B-1 command: " + cmd);
            }
            System.out.println("RESULT " + cmd + " " + formatMetrics(store, rep));
            System.out.flush();
        }
    }

    static void performTargetCatalogHandoff(V1WorkbenchWindow win, V1BoundedExchangeStore store) {
        int recordsBefore = store.metrics().currentRecords();
        win.shell().tabsPane().setSelectedIndex(1);
        win.shell().validate();
        var siteMap = win.targetView().siteMapView();
        siteMap.tree().expandRow(0);
        siteMap.tree().setSelectionRow(0);
        var items = siteMap.itemsTable();
        int foundViewRow = -1;
        for (int viewRow = 0; viewRow < items.getRowCount(); viewRow++) {
            int modelRow = items.convertRowIndexToModel(viewRow);
            String method = String.valueOf(items.getModel().getValueAt(modelRow, 1));
            String url = String.valueOf(items.getModel().getValueAt(modelRow, 2));
            if ("GET".equals(method) && "/catalog".equals(url)) {
                foundViewRow = viewRow;
                break;
            }
        }
        if (foundViewRow < 0) {
            throw new IllegalStateException("Expected synthetic GET /catalog exchange not found in Target items table");
        }
        items.setRowSelectionInterval(foundViewRow, foundViewRow);
        Rectangle cell = items.getCellRect(foundViewRow, 0, true);
        int clickX = cell.x + Math.max(1, Math.min(4, cell.width / 2));
        int clickY = cell.y + Math.max(1, Math.min(4, cell.height / 2));
        items.dispatchEvent(new MouseEvent(
                items, MouseEvent.MOUSE_PRESSED, System.currentTimeMillis(),
                0, clickX, clickY, 1, true, MouseEvent.BUTTON3));

        JPopupMenu popup = null;
        for (MenuElement el : MenuSelectionManager.defaultManager().getSelectedPath()) {
            if (el instanceof JPopupMenu jp) {
                popup = jp;
                break;
            }
        }
        if (popup == null) {
            throw new IllegalStateException("Canonical Target HistoryMenu popup did not open on table selection");
        }
        JMenuItem sendToRepeaterItem = null;
        for (Component c : popup.getComponents()) {
            if (c instanceof JMenuItem mi && "Send to Repeater".equals(mi.getText())) {
                sendToRepeaterItem = mi;
                break;
            }
        }
        if (sendToRepeaterItem == null || !sendToRepeaterItem.isEnabled()) {
            MenuSelectionManager.defaultManager().clearSelectedPath();
            throw new IllegalStateException("Enabled 'Send to Repeater' action missing from Target HistoryMenu");
        }
        int tabsBefore = win.repeaterView().openTabs().size();
        boolean starterReused = tabsBefore == 1 && win.repeaterView().openTabs().get(0).unused();
        AtomicInteger invoked = new AtomicInteger(0);
        sendToRepeaterItem.addActionListener(e -> invoked.incrementAndGet());
        sendToRepeaterItem.doClick(0);
        MenuSelectionManager.defaultManager().clearSelectedPath();

        if (invoked.get() != 1) {
            throw new IllegalStateException("Expected Send to Repeater action to fire exactly once, got " + invoked.get());
        }
        if (win.shell().tabsPane().getSelectedIndex() != 4) {
            throw new IllegalStateException("Expected Repeater tool tab (4) selected after Send to Repeater");
        }
        int expectedTabs = starterReused ? 1 : tabsBefore + 1;
        if (win.repeaterView().openTabs().size() != expectedTabs) {
            throw new IllegalStateException("Expected " + expectedTabs + " Repeater tab(s) after Send to Repeater, got "
                    + win.repeaterView().openTabs().size());
        }
        var tab = win.repeaterView().selectedTab();
        if (tab == null || tab.methodCombo() == null || tab.pathCombo() == null) {
            throw new IllegalStateException("Canonical Repeater tab unavailable after Send to Repeater");
        }
        if (!"GET".equals(tab.methodCombo().getSelectedItem())
                || !"/catalog".equals(tab.pathCombo().getSelectedItem())) {
            throw new IllegalStateException("Repeater tab method/path mismatch: "
                    + tab.methodCombo().getSelectedItem() + " " + tab.pathCombo().getSelectedItem());
        }
        String expectedReq = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
        String actualReq = new String(tab.requestEditor().bytes(), StandardCharsets.US_ASCII);
        if (!expectedReq.equals(actualReq)) {
            throw new IllegalStateException("Repeater tab request bytes mismatch after handoff: " + actualReq);
        }
        if (!tab.responseEditor().prettyPane().getText().isEmpty()) {
            throw new IllegalStateException("Copy-only handoff must not pre-populate or auto-send response");
        }
        if (store.metrics().currentRecords() != recordsBefore) {
            throw new IllegalStateException("Copy-only handoff mutated exchange store record count");
        }
    }

    static void waitForRepeaterCompletion(V1WorkbenchWindow win, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + Math.max(100L, timeoutMs);
        while (System.currentTimeMillis() < deadline) {
            boolean[] done = new boolean[1];
            invokeAndWait(() -> {
                var tab = win.repeaterView().selectedTab();
                done[0] = tab != null && !tab.isSending() && !tab.responseEditor().prettyPane().getText().isEmpty();
            });
            if (done[0]) {
                return;
            }
            Thread.sleep(20);
        }
        throw new IllegalStateException("Timed out waiting for canonical Repeater send completion");
    }

    static void verifyTerminalState(V1BoundedExchangeStore store, V1RepeaterTransportAdapter rep) {
        if (store == null || rep == null) {
            throw new IllegalStateException("Terminal store or repeater adapter missing after session close.");
        }
        V1ResourceAccountant acc = rep.accountant();
        V1ResourceAccountant.Telemetry t = acc.telemetry();
        V1TransportConfig cfg = acc.config();
        int usedIn = cfg.maxActiveInbound() - t.availableInbound();
        int usedOut = cfg.maxActiveOutbound() - t.availableOutbound();
        int physicalOps = rep.activePhysicalOperationCount();
        boolean zeroLeaks = acc.verifyZeroLeaks();
        if (usedIn != 0 || usedOut != 0 || t.queuedTasks() != 0
                || t.activeOperations() != 0 || physicalOps != 0 || !zeroLeaks) {
            throw new IllegalStateException("Nonzero terminal resources after shutdown: "
                    + formatTerminalMetrics(store, rep));
        }
    }

    static String formatTerminalMetrics(V1BoundedExchangeStore store, V1RepeaterTransportAdapter rep) {
        V1BoundedExchangeStore.Metrics m = store.metrics();
        V1ResourceAccountant.Telemetry t = rep.accountant().telemetry();
        V1TransportConfig cfg = rep.accountant().config();
        int usedIn = cfg.maxActiveInbound() - t.availableInbound();
        int usedOut = cfg.maxActiveOutbound() - t.availableOutbound();
        return String.format(
                Locale.ROOT,
                "records=%d stored=%d evicted=%d in=%d out=%d queued=%d activeOps=%d physicalOps=%d zeroLeaks=%d peakBuffers=%d discarded=%d",
                m.currentRecords(),
                m.currentBytes(),
                m.totalEvicted(),
                usedIn,
                usedOut,
                t.queuedTasks(),
                t.activeOperations(),
                rep.activePhysicalOperationCount(),
                rep.accountant().verifyZeroLeaks() ? 1 : 0,
                t.peakBufferBytes(),
                t.discardedTaskCount());
    }

    private static String formatMetrics(V1BoundedExchangeStore store, V1RepeaterTransportAdapter rep) {
        V1BoundedExchangeStore.Metrics m = store.metrics();
        V1ResourceAccountant.Telemetry t = rep.accountant().telemetry();
        V1TransportConfig cfg = rep.accountant().config();
        int usedIn = cfg.maxActiveInbound() - t.availableInbound();
        int usedOut = cfg.maxActiveOutbound() - t.availableOutbound();
        return String.format(
                Locale.ROOT,
                "records=%d stored=%d evicted=%d in=%d out=%d queued=%d peakBuffers=%d discarded=%d",
                m.currentRecords(),
                m.currentBytes(),
                m.totalEvicted(),
                usedIn,
                usedOut,
                t.queuedTasks(),
                t.peakBufferBytes(),
                t.discardedTaskCount());
    }

    private static void resize(V1WorkbenchWindow win, int width, int height) throws Exception {
        invokeAndWait(() -> {
            win.shell().setBounds(0, 0, width, height);
            win.shell().validate();
        });
        Thread.sleep(110);
    }

    private static void capture(V1WorkbenchWindow win, String name, int tab) throws Exception {
        invokeAndWait(() -> {
            if (tab >= 0) {
                SettingsWindow.closeActiveWindow();
                win.shell().tabsPane().setSelectedIndex(tab);
                if (tab == 2 && win.proxyView().historyView().table().getRowCount() > 0) {
                    win.proxyView().historyView().table().setRowSelectionInterval(0, 0);
                }
            } else {
                win.shell().openSettings(null);
                AppearancePage ap = SettingsWindow.findAppearancePage();
                if (ap != null) {
                    ap.selectSectionTab(1);
                }
            }
            win.shell().validate();
        });
        Thread.sleep(240);
        BufferedImage image = new BufferedImage(win.shell().getWidth(), win.shell().getHeight(), BufferedImage.TYPE_INT_RGB);
        invokeAndWait(() -> {
            Graphics2D g = image.createGraphics();
            win.shell().paintAll(g);
            var sw = SettingsWindow.activeWindow();
            if (tab < 0 && sw != null && sw.isShowing()) {
                Point fp = win.shell().getLocationOnScreen();
                Point sp = sw.getLocationOnScreen();
                Graphics2D sg = (Graphics2D) g.create(sp.x - fp.x, sp.y - fp.y, sw.getWidth(), sw.getHeight());
                sw.paintAll(sg);
                sg.dispose();
            }
            g.dispose();
        });
        ImageIO.write(image, "png", Path.of("/tmp/" + name + ".png").toFile());
        if (tab < 0) {
            invokeAndWait(SettingsWindow::closeActiveWindow);
        }
    }
}
