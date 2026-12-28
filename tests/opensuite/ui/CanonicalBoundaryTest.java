package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.EditorOptions;

import javax.swing.JButton;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.awt.Point;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Verifies AX-CANONICAL-UI-01A service abstraction contracts, fail-closed capability gating,
 * single-Settings ownership, and non-regression of canonical UI components.
 */
public final class CanonicalBoundaryTest {

    public void run() {
        Harness.suite("canonical UI service boundary");

        Harness.test("SuiteContext exposes SettingsHost and full CapabilitySet", () -> {
            SuiteContext ctx = new SuiteContext();
            SettingsHost host = ctx;
            Expect.isTrue(host.settings() == ctx.settings(), "SettingsHost exposes same Settings instance");
            Expect.isTrue(ctx.capabilities().has(Capability.PROFILE_PERSISTENCE), "full context has profile persistence");
            Expect.isTrue(ctx.capabilities().has(Capability.RAW_WIRE_EDIT), "full context has raw wire edit");
        });

        Harness.test("CapabilitySet fail-closed invariants hold for laboratory and none", () -> {
            CapabilitySet lab = CapabilitySet.laboratory();
            Expect.isTrue(lab.has(Capability.PROXY_HISTORY), "lab allows proxy history");
            Expect.isTrue(lab.has(Capability.TARGET_SITE_MAP), "lab allows target site map");
            Expect.isTrue(lab.has(Capability.MANUAL_REPEATER), "lab allows manual repeater");
            Expect.isTrue(lab.has(Capability.APPEARANCE_SETTINGS), "lab allows appearance");
            for (Capability forbidden : new Capability[] {
                    Capability.PROFILE_PERSISTENCE, Capability.RAW_WIRE_EDIT, Capability.EMBEDDED_BROWSER,
                    Capability.CONSOLE_LOG, Capability.ACTIVE_SCAN, Capability.EXTENSIONS, Capability.PROJECT_PERSISTENCE
            }) {
                Expect.isTrue(!lab.has(forbidden), "lab denies " + forbidden);
                boolean refused = false;
                try {
                    lab.require(forbidden);
                } catch (SecurityException expected) {
                    refused = true;
                }
                Expect.isTrue(refused, "require fails closed for " + forbidden);
            }
            Expect.isTrue(!CapabilitySet.none().has(Capability.APPEARANCE_SETTINGS), "none denies appearance");
        });

        Harness.test("WorkbenchView.actions gates toolbar buttons by CapabilitySet", () -> {
            AtomicInteger browserClicks = new AtomicInteger();
            AtomicInteger consoleClicks = new AtomicInteger();
            AtomicInteger gearClicks = new AtomicInteger();
            try {
                SwingUtilities.invokeAndWait(() -> {
                    JPanel bar = WorkbenchView.actions(
                            CapabilitySet.laboratory(),
                            browserClicks::incrementAndGet,
                            consoleClicks::incrementAndGet,
                            gearClicks::incrementAndGet);
                    Expect.equal(bar.getComponentCount(), 3, "three action buttons");
                    JButton browser = (JButton) bar.getComponent(0);
                    JButton console = (JButton) bar.getComponent(1);
                    JButton gear = (JButton) bar.getComponent(2);
                    Expect.isTrue(!browser.isEnabled(), "browser disabled in lab mode");
                    Expect.isTrue(!console.isEnabled(), "console disabled in lab mode");
                    Expect.isTrue(gear.isEnabled(), "appearance enabled in lab mode");

                    for (JButton denied : new JButton[] { browser, console }) {
                        boolean refused = false;
                        try {
                            for (var l : denied.getActionListeners()) l.actionPerformed(null);
                        } catch (SecurityException expected) {
                            refused = true;
                        }
                        Expect.isTrue(refused, "direct listener invocation fails closed");
                    }
                    gear.doClick(0);
                });
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            Expect.equal(browserClicks.get(), 0, "browser never invoked");
            Expect.equal(consoleClicks.get(), 0, "console never invoked");
            Expect.equal(gearClicks.get(), 1, "appearance invoked once");
        });

        Harness.test("AppearancePage gates profile persistence via CapabilitySet and shares SettingsHost", () -> {
            Settings settings = new Settings();
            SettingsHost host = SettingsHost.of(settings, CapabilitySet.laboratory());
            Path tmp;
            try {
                tmp = Files.createTempDirectory("canon-ui-01a");
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            try {
                AppearancePage[] ref = new AppearancePage[1];
                SwingUtilities.invokeAndWait(() -> {
                    ThemeManager.apply(ThemeProfile.slateTeal(), host.settings());
                    ref[0] = new AppearancePage(host, tmp, CapabilitySet.laboratory());
                });
                Expect.equal(settings.snapshot().get("ui.theme.profileId"), "slate-teal", "theme profile initialized on owned Settings");
                Expect.equal(settings.snapshot().get("ui.theme"), "custom", "theme mode initialized on owned Settings");
                Expect.equal(settings.snapshot().get("ui.theme.baseMode"), "dark", "theme baseMode initialized on owned Settings");
                boolean refused = false;
                try {
                    SwingUtilities.invokeAndWait(() -> ref[0].saveCustomDraft());
                } catch (Exception ex) {
                    refused = ex.getCause() instanceof SecurityException;
                }
                Expect.isTrue(refused, "saveCustomDraft fails closed without PROFILE_PERSISTENCE");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                try { Files.deleteIfExists(tmp); } catch (Exception ignored) {}
            }
        });

        Harness.test("HttpExchange preserves metadata and EditorOptions decouples editor view keys", () -> {
            String resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            HttpExchange ex = new HttpExchange(1, "Proxy", 48172, "http://127.0.0.1:48171",
                    "GET", "/catalog", "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n",
                    resp, 201, "Created", "application/json", 2, resp.length(), true);
            Expect.equal(ex.statusCode(), 201, "status preserved");
            Expect.equal(ex.mimeType(), "application/json", "mime preserved");
            Expect.isTrue(ex.complete(), "completeness preserved");
            Expect.equal(EditorOptions.REQUEST_VIEWS.length, 8, "request views extracted");
            Expect.equal(EditorOptions.RESPONSE_VIEWS.length, 4, "response views extracted");
            Expect.isTrue(ScalePreference.desired() >= 0.75, "scale preference readable without UiScale");
        });

        Harness.test("HttpEditor and EditorPair are shared canonical superclasses across desktop and lab modes", () -> {
            Expect.isTrue(HttpEditor.class.isAssignableFrom(MessageEditor.class), "MessageEditor extends canonical HttpEditor");
            Expect.isTrue(EditorPair.class.isAssignableFrom(MessagePair.class), "MessagePair extends canonical EditorPair");
            Expect.isTrue(MessageEditor.class.getDeclaredFields().length > 0, "MessageEditor preserves declared views field");
            try {
                Expect.notNull(MessageEditor.class.getDeclaredField("views"), "declared views field present for ExtensionLoaderTest");
            } catch (NoSuchFieldException e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("Restricted HttpEditor preserves Pretty/Raw/Hex bytes, Inspector, theme continuity, and fails closed", () -> {
            Settings settings = new Settings();
            SettingsHost settingsHost = SettingsHost.of(settings, CapabilitySet.laboratory());
            EditorHost labHost = new EditorHost() {
                @Override public SettingsHost settingsHost() { return settingsHost; }
                @Override public List<String> sendSinks() { return List.of("repeater"); }
                @Override public void sendTo(String sink, HttpService svc, HttpMessage req, HttpMessage resp) {
                    if (!"repeater".equals(sink)) throw new SecurityException("denied");
                    capabilities().require(Capability.MANUAL_REPEATER);
                }
            };
            String reqWire = "GET /api/item?id=aGVsbG8= HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nCookie: session=abc\r\nConnection: close\r\n\r\n";
            StringBuilder body = new StringBuilder("{\"id\":1,\"items\":[");
            for (int i = 0; i < 60; i++) body.append(i > 0 ? ",\"row-" : "\"row-").append(i).append('"');
            body.append("]}");
            String respWire = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + body.length() + "\r\nConnection: close\r\n\r\n" + body;
            HttpExchange ex = new HttpExchange(1, "Proxy", 48172, "http://127.0.0.1:48171",
                    "GET", "/api/item?id=aGVsbG8=", reqWire, respWire, 200, "OK", "application/json",
                    body.length(), respWire.length(), true);

            try {
                SwingUtilities.invokeAndWait(() -> {
                    HttpEditor req = new HttpEditor(labHost, HttpEditor.REQUEST, false);
                    HttpEditor resp = new HttpEditor(labHost, HttpEditor.RESPONSE, false);
                    EditorPair pair = new EditorPair(settingsHost, req, resp);
                    pair.setSize(new Dimension(1100, 650));
                    pair.doLayout();
                    pair.show(ex);

                    // Pretty formatting adds whitespace for display while Raw, Hex, and retained bytes stay exact.
                    String pretty = resp.prettyPane().getText();
                    Expect.isTrue(pretty.contains("\n") && pretty.contains("\"items\""), "Pretty view formats JSON body");
                    resp.viewsPane().setSelectedIndex(1);
                    Expect.equal(resp.rawArea().getText(), respWire, "Raw view preserves exact wire bytes");
                    Expect.isTrue(java.util.Arrays.equals(resp.hexView().getData(), respWire.getBytes(StandardCharsets.ISO_8859_1)), "Hex view matches wire bytes");
                    byte[] returned = resp.bytes();
                    returned[0] = 'X';
                    Expect.isTrue(java.util.Arrays.equals(resp.bytes(), respWire.getBytes(StandardCharsets.ISO_8859_1)), "bytes() returns defensive copy");

                    // Inspector sections & read-only Selection
                    Expect.isTrue(resp.inspectorShows().contains("Request attributes"), "Inspector lists Request attributes");
                    Expect.isTrue(resp.inspectorShows().contains("Request query parameters"), "Inspector lists query params");
                    Expect.isTrue(resp.inspectorShows().contains("Request cookies"), "Inspector lists cookies");
                    Expect.isTrue(resp.inspectorShows().contains("Response headers"), "Inspector lists response headers");

                    req.prettyPane().select(17, 25); // "aGVsbG8="
                    Expect.isTrue(resp.inspectorShows().contains("Selection"), "Selection section appears in shared Inspector");
                    Expect.isFalse(req.selectionButtonsShown(), "No Apply/Cancel mutation buttons in read-only lab mode");

                    // Caret, selection, and scroll continuity across theme switches
                    resp.viewsPane().setSelectedIndex(0);
                    JScrollPane respScroll = (JScrollPane) resp.viewsPane().getComponentAt(0);
                    respScroll.setSize(500, 200);
                    respScroll.getViewport().setViewPosition(new Point(0, 40));
                    Point beforeScroll = respScroll.getViewport().getViewPosition();
                    resp.prettyPane().select(4, 15);
                    ThemeManager.apply(ThemeProfile.dark().withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "15"), settings);
                    Expect.equal(resp.prettyPane().getSelectionStart(), 4, "selection start preserved");
                    Expect.equal(resp.prettyPane().getSelectionEnd(), 15, "selection end preserved");
                    Expect.equal(respScroll.getViewport().getViewPosition(), beforeScroll, "scroll position preserved");

                    // Render tab is permanently purged; Pretty, Raw, and Hex tabs remain present
                    Expect.equal(resp.viewsPane().indexOfTab("Render"), -1, "Render tab permanently removed");
                    Expect.isTrue(resp.viewsPane().indexOfTab("Pretty") >= 0
                            && resp.viewsPane().indexOfTab("Raw") >= 0
                            && resp.viewsPane().indexOfTab("Hex") >= 0, "Pretty/Raw/Hex tabs present");

                    boolean denied = false;
                    try { new HttpEditor(labHost, HttpEditor.REQUEST, true); } catch (SecurityException expected) { denied = true; }
                    Expect.isTrue(denied, "editable HttpEditor refused without RAW_WIRE_EDIT");

                    denied = false;
                    try { labHost.openDocs(req, "editor"); } catch (SecurityException expected) { denied = true; }
                    Expect.isTrue(denied, "openDocs refused in lab host");

                    denied = false;
                    try { labHost.openSettings(req, "User interface > Message editor"); } catch (SecurityException expected) { denied = true; }
                    Expect.isTrue(denied, "Message editor settings refused in lab host");
                });
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    public static void main(String[] args) {
        Theme.install();
        new CanonicalBoundaryTest().run();
        System.exit(Harness.report());
    }
}
