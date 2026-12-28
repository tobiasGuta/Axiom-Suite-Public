package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.repeater.RepeaterTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.RepeaterHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.JButton;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.event.ActionListener;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Verifies canonical Repeater shared presentation class identity, deterministic
 * asynchronous send/response correlation, lifecycle safety across tab switch/close,
 * draft edits, cancel, session termination and project epoch transitions, copy-only
 * handoff, bounded UI accounting, and fail-closed capability enforcement.
 */
public final class CanonicalRepeaterTest {

    private static final String ORIGIN = "http://127.0.0.1:48171";
    private static final HttpService ORIGIN_SVC = HttpService.parse(ORIGIN);

    private record PendingCall(RepeaterHost.SendRequest request,
                               Consumer<RepeaterHost.SendOutcome> completion,
                               AtomicBoolean cancelled) {}

    private static final class FakeRepeaterHost implements RepeaterHost {
        final Settings settings = new Settings();
        final CapabilitySet caps;
        final SettingsHost settingsHost;
        final EditorHost editorHost;
        final boolean rawEditable;
        final int maxTabs;
        final int maxHistory;
        final int maxBytes;
        final AtomicLong epoch = new AtomicLong(1L);
        final AtomicBoolean active = new AtomicBoolean(true);
        final AtomicBoolean transitionBlocked = new AtomicBoolean(false);
        final List<Runnable> sessionListeners = new CopyOnWriteArrayList<>();
        final List<PendingCall> calls = new ArrayList<>();

        FakeRepeaterHost(CapabilitySet caps, boolean rawEditable, int maxTabs, int maxHistory, int maxBytes) {
            this.caps = caps;
            this.rawEditable = rawEditable;
            this.maxTabs = maxTabs;
            this.maxHistory = maxHistory;
            this.maxBytes = maxBytes;
            this.settingsHost = SettingsHost.of(settings, caps);
            this.editorHost = new EditorHost() {
                @Override public SettingsHost settingsHost() { return settingsHost; }
            };
        }

        void fireSessionChanged() {
            for (Runnable r : sessionListeners) r.run();
        }

        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public EditorHost editorHost() { return editorHost; }
        @Override public long sessionEpoch() { return epoch.get(); }
        @Override public boolean sessionActive() { return active.get(); }
        @Override public boolean isTransitionBlocked() { return transitionBlocked.get(); }
        @Override public void onSessionChanged(Runnable listener) { if (listener != null) sessionListeners.add(listener); }
        @Override public boolean canEditRawRequest() { return rawEditable; }
        @Override public List<String> allowedMethods() { return rawEditable ? List.of() : List.of("GET", "HEAD"); }
        @Override public List<String> allowedPaths() { return rawEditable ? List.of() : List.of("/catalog", "/status", "/"); }
        @Override public HttpService fixedTarget() { return rawEditable ? null : ORIGIN_SVC; }
        @Override public int maxTabs() { return maxTabs; }
        @Override public int maxHistoryPerTab() { return maxHistory; }
        @Override public int maxRetainedBytes() { return maxBytes; }

        @Override public byte[] composeBoundedRequest(String method, String path) {
            caps.require(Capability.MANUAL_REPEATER);
            String wire = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
            return wire.getBytes(StandardCharsets.US_ASCII);
        }

        @Override public boolean permitsHandoff(HttpService svc, String method, String path) {
            if (!caps.has(Capability.MANUAL_REPEATER)) return false;
            if (rawEditable) return true;
            if (svc != null && !ORIGIN.equals(svc.url())) return false;
            return allowedMethods().contains(method) && allowedPaths().contains(path);
        }

        @Override public CancelHandle send(SendRequest request, Consumer<SendOutcome> completion) {
            caps.require(Capability.MANUAL_REPEATER);
            if (!active.get() || transitionBlocked.get()) return null;
            AtomicBoolean cancelled = new AtomicBoolean(false);
            calls.add(new PendingCall(request, completion, cancelled));
            return new CancelHandle() {
                @Override public void cancel() { cancelled.set(true); }
                @Override public boolean cancelled() { return cancelled.get(); }
            };
        }
    }

    private static HttpMessage okResponse(String body) {
        String raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        return new HttpMessage(raw.getBytes(StandardCharsets.US_ASCII));
    }

    private static HttpExchange exchangeFor(int ordinal, String path, String body) {
        String req = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
        String resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        return new HttpExchange(ordinal, "Repeater", 48172, ORIGIN, "GET", path,
                req, resp, 200, "OK", "text/plain", body.length(), resp.length(), true);
    }

    private static void flushEdt() throws Exception {
        SwingUtilities.invokeAndWait(() -> {});
    }

    private static void expectSecurity(Runnable action, String what) {
        try {
            action.run();
            throw new AssertionError("expected SecurityException for " + what);
        } catch (SecurityException expected) {
        }
    }

    private static String respBytes(RepeaterTabView tab) {
        return new String(tab.responseEditor().bytes(), StandardCharsets.US_ASCII);
    }

    public void run() {
        Harness.suite("canonical Repeater identity, async correlation, and lifecycle");

        Harness.test("desktop RepeaterTool and restricted RepeaterView instantiate shared canonical classes", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                SwingUtilities.invokeAndWait(() -> {
                    RepeaterTool desktop = new RepeaterTool();
                    desktop.init(ctx);
                    desktop.tabs();
                    ctx.sendTo("repeater", ORIGIN_SVC, new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n")), null, null);

                    FakeRepeaterHost labHost = new FakeRepeaterHost(CapabilitySet.laboratory(), false, 6, 4, 24576);
                    RepeaterView labView = new RepeaterView(labHost);
                    try {
                        Expect.isTrue(desktop.canonicalView().getClass() == RepeaterView.class,
                                "desktop RepeaterTool owns canonical RepeaterView");
                        Expect.isTrue(labView.getClass() == desktop.canonicalView().getClass(),
                                "same RepeaterView class across desktop and laboratory modes");
                        RepeaterTabView desktopTab = desktop.canonicalView().selectedTab();
                        Expect.isTrue(desktopTab != null,
                                "desktop RepeaterTab extends canonical RepeaterTabView");
                        Expect.isTrue(labView.selectedTab().getClass() == RepeaterTabView.class,
                                "laboratory tab is canonical RepeaterTabView");
                        Expect.isTrue(labView.selectedTab().editorPair().getClass() == EditorPair.class,
                                "canonical EditorPair inside RepeaterTabView");
                        Expect.isTrue(labView.selectedTab().requestEditor().getClass() == HttpEditor.class,
                                "canonical HttpEditor inside RepeaterTabView");
                        Expect.isTrue(labView.selectedTab().methodCombo() != null && labView.selectedTab().pathCombo() != null,
                                "bounded lab mode exposes method/path selectors");
                        Expect.isTrue(desktopTab.methodCombo() == null && desktopTab.pathCombo() == null,
                                "desktop editable mode does not expose lab bounded combos");
                    } finally {
                        labView.dispose();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("deterministic async correlation across tab switch, close, draft edit, cancel, duplicate and stale callbacks", () -> {
            FakeRepeaterHost host = new FakeRepeaterHost(CapabilitySet.all(), true, 8, 8, 65536);
            RepeaterView[] viewRef = new RepeaterView[1];
            try {
                SwingUtilities.invokeAndWait(() -> viewRef[0] = new RepeaterView(host));
                RepeaterView view = viewRef[0];
                try {
                    RepeaterTabView[] tabs = new RepeaterTabView[2];
                    RepeaterHost.SendToken[] tokens = new RepeaterHost.SendToken[4];

                    // 1. Switch tabs during in-flight send: response lands strictly in originating tab.
                    SwingUtilities.invokeAndWait(() -> {
                        tabs[0] = view.selectedTab();
                        tabs[0].loadRequest(ORIGIN_SVC, new HttpMessage(Bytes.bytes("GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n")),
                                "ex-1");
                        tabs[1] = view.openNewTab(ORIGIN_SVC, new HttpMessage(Bytes.bytes("GET /status HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n")),
                                null, "ex-2");
                        view.tabsPane().setSelectedComponent(tabs[0]);
                        tokens[0] = tabs[0].executeCanonicalSend();
                        Expect.isTrue(tokens[0] != null, "tab 0 send started");
                        view.tabsPane().setSelectedComponent(tabs[1]);
                    });
                    PendingCall call0 = host.calls.get(0);
                    call0.completion().accept(new RepeaterHost.SendOutcome(
                            call0.request().token(), true, false, "200 OK",
                            okResponse("alpha-body"), exchangeFor(1, "/catalog", "alpha-body"),
                            "HTTP/1.1", 12, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        Expect.isTrue(respBytes(tabs[0]).contains("alpha-body"),
                                "originating tab 0 receives its response while tab 1 is active");
                        Expect.equal(tabs[0].statusText(), "200 OK", "tab 0 status updated");
                        Expect.equal(respBytes(tabs[1]), "", "active tab 1 unaffected by tab 0 response");
                        Expect.equal(tabs[1].statusText(), "Ready", "active tab 1 remains Ready");
                    });

                    // 2. Duplicate callback for already-completed operation must be ignored.
                    call0.completion().accept(new RepeaterHost.SendOutcome(
                            call0.request().token(), true, false, "200 OK",
                            okResponse("duplicate-overwrite"), exchangeFor(1, "/catalog", "duplicate-overwrite"),
                            "HTTP/1.1", 15, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        Expect.isTrue(respBytes(tabs[0]).contains("alpha-body"),
                                "duplicate completion ignored");
                        Expect.equal(tabs[0].historyEntries().size(), 1, "history not double-pushed by duplicate callback");
                    });

                    // 3. Closing a tab with a pending send cancels and drops delayed callback.
                    SwingUtilities.invokeAndWait(() -> {
                        view.tabsPane().setSelectedComponent(tabs[1]);
                        tokens[1] = tabs[1].executeCanonicalSend();
                        Expect.isTrue(tokens[1] != null, "tab 1 send started");
                        view.closeTab(tabs[1]);
                    });
                    PendingCall call1 = host.calls.get(1);
                    Expect.isTrue(call1.cancelled().get(), "closing tab cancels pending handle");
                    Expect.isTrue(tabs[1].isClosed(), "closed tab marked closed");
                    call1.completion().accept(new RepeaterHost.SendOutcome(
                            call1.request().token(), true, false, "200 OK",
                            okResponse("closed-tab-body"), exchangeFor(2, "/status", "closed-tab-body"),
                            "HTTP/1.1", 10, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        Expect.equal(respBytes(tabs[1]), "", "closed tab ignores delayed response");
                        Expect.isTrue(respBytes(tabs[0]).contains("alpha-body"),
                                "surviving tab unaffected by closed tab delayed callback");
                    });

                    // 4. Editing draft during in-flight send advances revisionId, cancels old handle, and drops old response.
                    SwingUtilities.invokeAndWait(() -> {
                        long beforeRev = tabs[0].revisionId();
                        tokens[2] = tabs[0].executeCanonicalSend();
                        Expect.isTrue(tokens[2] != null && tokens[2].revisionId() == beforeRev, "send captures pre-edit revisionId");
                        tabs[0].requestEditor().selectView("Raw");
                        tabs[0].requestEditor().rawArea().setText("GET /catalog?v=2 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n");
                        Expect.isTrue(tabs[0].revisionId() > beforeRev, "draft edit advances revisionId");
                    });
                    PendingCall call2 = host.calls.get(2);
                    Expect.isTrue(call2.cancelled().get(), "draft edit cancels superseded send handle");
                    call2.completion().accept(new RepeaterHost.SendOutcome(
                            call2.request().token(), true, false, "200 OK",
                            okResponse("stale-pre-edit"), exchangeFor(3, "/catalog", "stale-pre-edit"),
                            "HTTP/1.1", 8, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        Expect.equal(respBytes(tabs[0]), "", "stale pre-edit response dropped");
                        Expect.isTrue(!tabs[0].statusText().equals("200 OK"), "stale status not applied after draft edit");
                    });

                    // 5. Explicit Cancel followed by delayed callback leaves Cancelled state intact.
                    SwingUtilities.invokeAndWait(() -> {
                        tokens[3] = tabs[0].executeCanonicalSend();
                        Expect.isTrue(tokens[3] != null, "send before cancel started");
                        tabs[0].cancelButton().doClick(0);
                    });
                    PendingCall call3 = host.calls.get(3);
                    Expect.isTrue(call3.cancelled().get(), "Cancel button invokes CancelHandle.cancel()");
                    call3.completion().accept(new RepeaterHost.SendOutcome(
                            call3.request().token(), true, false, "200 OK",
                            okResponse("post-cancel-ghost"), exchangeFor(4, "/catalog", "post-cancel-ghost"),
                            "HTTP/1.1", 9, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        Expect.equal(tabs[0].statusText(), "Cancelled", "status stays Cancelled");
                        Expect.equal(respBytes(tabs[0]), "", "post-cancel response rejected");
                    });
                } finally {
                    SwingUtilities.invokeAndWait(view::dispose);
                }
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("session termination, project epoch transition, same-path distinct exchanges, and copy-only handoff", () -> {
            FakeRepeaterHost host = new FakeRepeaterHost(CapabilitySet.laboratory(), false, 6, 4, 24576);
            RepeaterView[] viewRef = new RepeaterView[1];
            try {
                SwingUtilities.invokeAndWait(() -> viewRef[0] = new RepeaterView(host));
                RepeaterView view = viewRef[0];
                try {
                    // 1. Session termination during in-flight send drops delayed callback and disables Send.
                    SwingUtilities.invokeAndWait(() -> {
                        RepeaterTabView t = view.selectedTab();
                        Expect.isTrue(t.executeCanonicalSend() != null, "send started while session active");
                        host.active.set(false);
                        host.fireSessionChanged();
                    });
                    flushEdt();
                    PendingCall termCall = host.calls.get(0);
                    Expect.isTrue(termCall.cancelled().get(), "session termination cancels in-flight handle");
                    termCall.completion().accept(new RepeaterHost.SendOutcome(
                            termCall.request().token(), true, false, "200 OK",
                            okResponse("post-termination"), exchangeFor(10, "/catalog", "post-termination"),
                            "HTTP/1.1", 5, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        RepeaterTabView t = view.selectedTab();
                        Expect.isTrue(!t.sendButton().isEnabled(), "Send disabled after session termination");
                        Expect.equal(respBytes(t), "", "post-termination callback ignored");
                    });

                    // 2. Project transition (sessionEpoch bump) invalidates prior response, history, and in-flight callbacks.
                    SwingUtilities.invokeAndWait(() -> {
                        host.active.set(true);
                        host.fireSessionChanged();
                        RepeaterTabView t = view.selectedTab();
                        Expect.isTrue(t.executeCanonicalSend() != null, "send started in epoch 1");
                    });
                    PendingCall epoch1Ok = host.calls.get(1);
                    epoch1Ok.completion().accept(new RepeaterHost.SendOutcome(
                            epoch1Ok.request().token(), true, false, "200 OK",
                            okResponse("epoch-1-data"), exchangeFor(11, "/catalog", "epoch-1-data"),
                            "HTTP/1.1", 6, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        RepeaterTabView t = view.selectedTab();
                        Expect.isTrue(respBytes(t).contains("epoch-1-data"), "epoch 1 response visible");
                        Expect.isTrue(t.executeCanonicalSend() != null, "second send started in epoch 1");
                        host.epoch.incrementAndGet();
                        host.fireSessionChanged();
                    });
                    flushEdt();
                    PendingCall epoch1Delayed = host.calls.get(2);
                    Expect.isTrue(epoch1Delayed.cancelled().get(), "project transition cancels epoch 1 send");
                    epoch1Delayed.completion().accept(new RepeaterHost.SendOutcome(
                            epoch1Delayed.request().token(), true, false, "200 OK",
                            okResponse("stale-epoch-1"), exchangeFor(12, "/catalog", "stale-epoch-1"),
                            "HTTP/1.1", 7, 0, ""));
                    flushEdt();
                    SwingUtilities.invokeAndWait(() -> {
                        RepeaterTabView t = view.selectedTab();
                        Expect.equal(t.boundSessionEpoch(), 2L, "tab rebound to epoch 2");
                        Expect.equal(respBytes(t), "", "epoch 1 response cleared on project transition");
                        Expect.equal(t.historyEntries().size(), 0, "epoch 1 history cleared on project transition");
                    });

                    // 3. Two distinct exchanges with identical GET /catalog keep distinct IDs and copy-only handoff never auto-sends.
                    int callsBeforeHandoff = host.calls.size();
                    SwingUtilities.invokeAndWait(() -> {
                        byte[] wire = host.composeBoundedRequest("GET", "/catalog");
                        RepeaterTabView h1 = view.receiveHandoff(ORIGIN_SVC, new HttpMessage(wire), null, "lab-1");
                        RepeaterTabView h2 = view.receiveHandoff(ORIGIN_SVC, new HttpMessage(wire), null, "lab-5");
                        Expect.isTrue(!h1.tabId().equals(h2.tabId()), "same-path exchanges receive distinct tabIds");
                        Expect.equal(h1.originatingExchangeId(), "lab-1", "first exchange preserves lab-1 identity");
                        Expect.equal(h2.originatingExchangeId(), "lab-5", "second exchange preserves lab-5 identity");
                        Expect.equal(respBytes(h1), "", "handoff 1 response empty");
                        Expect.equal(respBytes(h2), "", "handoff 2 response empty");
                        Expect.equal(h2.statusText(), "Ready", "handoff 2 status Ready");
                        Expect.equal(host.calls.size(), callsBeforeHandoff, "copy-only handoff performs zero auto-sends");
                    });
                } finally {
                    SwingUtilities.invokeAndWait(view::dispose);
                }
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("bounded UI tab/history byte accounting and fail-closed direct capability enforcement", () -> {
            FakeRepeaterHost host = new FakeRepeaterHost(CapabilitySet.laboratory(), false, 3, 2, 2048);
            RepeaterView[] viewRef = new RepeaterView[1];
            try {
                SwingUtilities.invokeAndWait(() -> viewRef[0] = new RepeaterView(host));
                RepeaterView view = viewRef[0];
                try {
                    // 1. Bounded tabs & aggregate byte budget eviction.
                    SwingUtilities.invokeAndWait(() -> {
                        byte[] wire = host.composeBoundedRequest("GET", "/catalog");
                        for (int i = 1; i <= 5; i++) {
                            view.receiveHandoff(ORIGIN_SVC, new HttpMessage(wire), null, "ex-" + i);
                        }
                        Expect.isTrue(view.openTabs().size() <= 3,
                                "tab count bounded to maxTabs=3, got " + view.openTabs().size());
                    });
                    for (int i = 0; i < 4; i++) {
                        int idx = i;
                        SwingUtilities.invokeAndWait(() -> view.selectedTab().executeCanonicalSend());
                        PendingCall c = host.calls.get(idx);
                        String body = ("B" + idx).repeat(250);
                        c.completion().accept(new RepeaterHost.SendOutcome(
                                c.request().token(), true, false, "200 OK",
                                okResponse(body), exchangeFor(20 + idx, "/catalog", body),
                                "HTTP/1.1", 4, 0, ""));
                        flushEdt();
                    }
                    SwingUtilities.invokeAndWait(() -> {
                        RepeaterTabView tab = view.selectedTab();
                        Expect.isTrue(tab.historyEntries().size() <= 2,
                                "per-tab history bounded to maxHistoryPerTab=2, got " + tab.historyEntries().size());
                        Expect.isTrue(view.retainedBytes() <= 2048,
                                "aggregate retained UI bytes bounded to 2048, got " + view.retainedBytes());

                        // 2. Direct invocation of disabled lab UI actions throws SecurityException.
                        Expect.isTrue(!tab.gearButton().isEnabled(), "gear button disabled in lab mode");
                        for (ActionListener al : tab.gearButton().getActionListeners()) {
                            expectSecurity(() -> al.actionPerformed(null), "direct gear listener fails closed");
                        }
                        Expect.isTrue(!tab.pencilButton().isEnabled(), "target pencil disabled in lab mode");
                        for (ActionListener al : tab.pencilButton().getActionListeners()) {
                            expectSecurity(() -> al.actionPerformed(null), "direct target pencil fails closed");
                        }

                        JPopupMenu plus = view.buildPlusMenu();
                        for (Component c : plus.getComponents()) {
                            if (c instanceof JMenuItem mi
                                    && ("New WebSocket tab".equals(mi.getText()) || "New tab group".equals(mi.getText()))) {
                                Expect.isTrue(!mi.isEnabled(), mi.getText() + " disabled in lab mode");
                                for (ActionListener al : mi.getActionListeners()) {
                                    expectSecurity(() -> al.actionPerformed(null), "direct " + mi.getText() + " listener fails closed");
                                }
                            }
                        }

                        JPopupMenu tabMenu = view.buildTabMenu(tab);
                        int blockedTabItems = 0;
                        for (Component c : tabMenu.getComponents()) {
                            if (c instanceof javax.swing.JMenu jm && "Add tab to group".equals(jm.getText())) {
                                Expect.isTrue(!jm.isEnabled(), "Add tab to group disabled in lab mode");
                                blockedTabItems++;
                                for (Component sub : jm.getMenuComponents()) {
                                    if (sub instanceof JMenuItem sm) {
                                        Expect.isTrue(!sm.isEnabled(), sm.getText() + " disabled in lab mode");
                                        for (ActionListener al : sm.getActionListeners()) {
                                            expectSecurity(() -> al.actionPerformed(null), "direct " + sm.getText() + " listener fails closed");
                                        }
                                    }
                                }
                            } else if (c instanceof JMenuItem mi
                                    && ("Send all tabs in sequence (separate connections)".equals(mi.getText())
                                        || "Send all tabs in parallel".equals(mi.getText()))) {
                                Expect.isTrue(!mi.isEnabled(), mi.getText() + " disabled in lab mode");
                                blockedTabItems++;
                                for (ActionListener al : mi.getActionListeners()) {
                                    expectSecurity(() -> al.actionPerformed(null), "direct " + mi.getText() + " listener fails closed");
                                }
                            }
                        }
                        Expect.equal(blockedTabItems, 3, "all 3 group/bulk-send tab menu items verified disabled and fail-closed");

                        // 3. Direct RepeaterHost denied methods fail closed independent of UI state.
                        expectSecurity(() -> host.buildTabSettingsMenu(tab.tabId()), "buildTabSettingsMenu denied");
                        expectSecurity(() -> host.configureTarget(tab, ORIGIN_SVC, new byte[0], s -> {}), "configureTarget denied");
                        expectSecurity(host::createWebSocketTab, "createWebSocketTab denied");
                        expectSecurity(() -> host.createTabGroup(tab, tab.tabId()), "createTabGroup denied");
                        expectSecurity(() -> host.sendAllTabs(false), "sendAllTabs denied");
                        expectSecurity(() -> host.saveHistory(tab, List.of()), "saveHistory denied");
                        expectSecurity(() -> host.openDocs(tab), "openDocs denied");

                        // 4. Cross-origin handoff rejected.
                        expectSecurity(() -> view.receiveHandoff(
                                HttpService.parse("http://example.invalid:80"),
                                new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n")),
                                null, "evil-1"), "cross-origin handoff rejected");
                    });
                } finally {
                    SwingUtilities.invokeAndWait(view::dispose);
                }
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    public static void main(String[] args) {
        Theme.install();
        new CanonicalRepeaterTest().run();
        System.exit(Harness.report());
    }
}
