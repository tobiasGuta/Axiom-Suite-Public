package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.TargetHost;
import opensuite.ui.theme.FlatTabbedPaneUI;

import javax.swing.Icon;
import javax.swing.JEditorPane;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JViewport;
import javax.swing.SwingUtilities;
import javax.swing.tree.TreeCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Regression tests for all seven bounded Section 15 visual defects from AX-CANONICAL-UI-01C
 * plus HexView narrow-viewport horizontal scroll and ASCII column accessibility.
 */
public final class CanonicalVisualDefectsTest {

    private static final String ORIGIN = "http://127.0.0.1:48171";

    private static EditorHost labEditorHost(SettingsHost sh) {
        return new EditorHost() {
            @Override public SettingsHost settingsHost() { return sh; }
        };
    }

    public void run() {
        Harness.suite("AX-CANONICAL-UI-01C visual defect remediations and HexView scrollability");

        Harness.test("selected site-map tree node maintains >= 4.5:1 text contrast across Light, Dark, and Slate Teal", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings s = new Settings();
                    SettingsHost sh = SettingsHost.of(s, CapabilitySet.laboratory());
                    EditorHost eh = labEditorHost(sh);
                    String resp1 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{\"ok\":1}";
                    HttpExchange ex = new HttpExchange(1, "Proxy", 48172, ORIGIN, "GET", "/catalog",
                            "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n",
                            resp1, 200, "OK", "application/json", 8, resp1.length(), true);
                    TargetHost th = new TargetHost() {
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public EditorHost editorHost() { return eh; }
                        @Override public List<HttpRecord> siteMapRecords() { return List.of(HttpRecord.from(ex)); }
                        @Override public void onSiteMapChanged(Runnable l) {}
                    };
                    EditorPair pair = new EditorPair(sh, new HttpEditor(eh, HttpEditor.REQUEST, false),
                            new HttpEditor(eh, HttpEditor.RESPONSE, false));
                    TargetSiteMapView view = new TargetSiteMapView(th, pair);
                    RowTree tree = view.tree();
                    tree.expandRow(0);
                    tree.setSelectionRow(0);

                    for (ThemeProfile p : new ThemeProfile[]{ ThemeProfile.light(), ThemeProfile.dark(), ThemeProfile.slateTeal() }) {
                        ThemeManager.apply(p, s);
                        TreeCellRenderer r = tree.getCellRenderer();
                        Object node = tree.getPathForRow(0).getLastPathComponent();
                        Component comp = r.getTreeCellRendererComponent(tree, node, true, true, false, 0, true);
                        Color fg = comp.getForeground();
                        double ratio = Ui.contrastRatio(fg, Theme.ACCENT_LIGHT);
                        Expect.isTrue(ratio >= 4.5,
                                "selected tree node contrast on " + p.id() + " must be >= 4.5, got " + ratio);
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("narrow Advisory labels do not overlap values and EmptyState wraps cleanly without clipping", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Issue issue = new Issue("Sample Header Disclosure", Issue.Severity.LOW, Issue.Confidence.FIRM,
                            HttpService.parse(ORIGIN), "/catalog", null,
                            "Synthetic laboratory detail.", "Synthetic background.", "Synthetic remediation.", null, null);
                    JEditorPane pane = Advisory.pane();
                    pane.setText(Advisory.render(issue));
                    pane.setSize(new Dimension(210, 600));
                    pane.doLayout();
                    // Verify nowrap attribute emitted on label cells so "Confidence:" never wraps into column 2.
                    String html = Advisory.render(issue);
                    Expect.isTrue(html.contains("nowrap='nowrap'") && html.contains("white-space:nowrap"),
                            "Advisory metadata labels keep nowrap to prevent narrow-panel overlap");
                    Expect.isTrue(pane.getPreferredSize().height > 80, "Advisory renders positive vertical layout");

                    // Narrow EmptyState wrapping without horizontal clipping.
                    JPanel empty = EmptyState.of(Glyphs.gear(32, Theme.MUTED), 16, "Unavailable in laboratory mode",
                            "Interception, WebSocket inspection, and active scanning are excluded from the restricted laboratory runtime.",
                            300, Theme.CONTENT);
                    JFrame ef = new JFrame("EmptyState narrow check");
                    ef.add(empty, BorderLayout.CENTER);
                    ef.setBounds(0, 0, 220, 260);
                    ef.setVisible(true);
                    try {
                        ef.validate();
                        int panesFound = 0;
                        for (Component c : empty.getComponents()) {
                            if (c instanceof Container cont) {
                                for (Component inner : cont.getComponents()) {
                                    if (inner instanceof javax.swing.JTextPane tp) {
                                        panesFound++;
                                        Expect.isTrue(tp.getPreferredSize().width <= 220,
                                                "EmptyState wrapped text width fits narrow 220px container: " + tp.getPreferredSize().width);
                                        Expect.isTrue(tp.getPreferredSize().height >= 16,
                                                "EmptyState wrapped text has positive height: " + tp.getPreferredSize().height);
                                    }
                                }
                            }
                        }
                        Expect.isTrue(panesFound >= 2, "EmptyState renders responsive wrapped title and body panes");
                    } finally {
                        ef.dispose();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("Ui.showPopup clamps tall context menus within 1366x768 window bounds", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    JFrame f = new JFrame("Popup clamp check");
                    JPanel p = new JPanel();
                    f.setContentPane(p);
                    f.setBounds(0, 0, 1366, 768);
                    f.setVisible(true);
                    try {
                        JPopupMenu menu = new JPopupMenu();
                        for (int i = 0; i < 18; i++) menu.add(new JMenuItem("Action item " + i));
                        Ui.showPopup(menu, p, 1310, 720);
                        Expect.isTrue(menu.isVisible(), "popup opened");
                        Point loc = menu.getLocationOnScreen();
                        Dimension sz = menu.getSize();
                        Rectangle win = f.getBounds();
                        Expect.isTrue(loc.x >= win.x && loc.x + sz.width <= win.x + win.width + 2,
                                "popup horizontally clamped within frame: x=" + loc.x + " w=" + sz.width);
                        Expect.isTrue(loc.y >= win.y && loc.y + sz.height <= win.y + win.height + 2,
                                "popup vertically clamped within frame: y=" + loc.y + " h=" + sz.height);
                        menu.setVisible(false);
                    } finally {
                        f.dispose();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("ProxyView settings tab shows canonical divided gear icon and MIME presentation is consistent across adapters", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings s = new Settings();
                    SettingsHost sh = SettingsHost.of(s, CapabilitySet.laboratory());
                    EditorHost eh = labEditorHost(sh);
                    ProxyHost ph = new ProxyHost() {
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public EditorHost editorHost() { return eh; }
                        @Override public List<HttpRecord> history() { return List.of(); }
                        @Override public void onHistoryChanged(Runnable l) {}
                    };
                    EditorPair pair = new EditorPair(sh, new HttpEditor(eh, HttpEditor.REQUEST, false),
                            new HttpEditor(eh, HttpEditor.RESPONSE, false));
                    ProxyView pv = new ProxyView(ph, pair);
                    JTabbedPane tabs = pv.tabsPane();
                    int settingsIdx = tabs.indexOfTab("Proxy settings");
                    Expect.isTrue(settingsIdx >= 0, "Proxy settings tab present");
                    Expect.isTrue(!tabs.isEnabledAt(settingsIdx), "Proxy settings tab disabled in lab mode");
                    Icon icon = tabs.getIconAt(settingsIdx);
                    Icon disIcon = tabs.getDisabledIconAt(settingsIdx);
                    Expect.isTrue(icon instanceof FlatTabbedPaneUI.Divided, "Proxy settings tab carries Divided gear icon");
                    Expect.isTrue(disIcon instanceof FlatTabbedPaneUI.Divided, "Proxy settings disabled icon carries Divided gear icon");

                    // Consistent MIME presentation between desktop LogEntryRecord and laboratory HttpRecord.
                    byte[] req = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
                    byte[] respJson = ("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                            + "Content-Length: 8\r\n\r\n{\"ok\":1}").getBytes(StandardCharsets.US_ASCII);
                    LogEntry desktopEntry = new LogEntry("Proxy", HttpService.parse(ORIGIN), new HttpMessage(req));
                    desktopEntry.setResponse(new HttpMessage(respJson));
                    LogEntryRecord desktopRec = new LogEntryRecord(desktopEntry);

                    HttpExchange labEx = new HttpExchange(1, "Proxy", 48172, ORIGIN, "GET", "/catalog",
                            new String(req, StandardCharsets.US_ASCII),
                            new String(respJson, StandardCharsets.US_ASCII),
                            200, "OK", "application/json", 8, respJson.length, true);
                    HttpRecord labRec = HttpRecord.from(labEx);

                    Expect.equal(desktopRec.mimeType(), "application/json", "desktop HttpRecord exposes clean actual MIME type");
                    Expect.equal(labRec.mimeType(), "application/json", "lab HttpRecord exposes identical actual MIME type");
                    Expect.equal(desktopEntry.mimeType(), "JSON", "legacy LogEntry.mimeType() category preserved unchanged");
                    Expect.equal(desktopRec.mimeCategory(), "JSON", "LogEntryRecord.mimeCategory() preserved for filters");
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("1366x768 Target with Tree + Issues + Inspector expanded adapts dock transiently and HexView ASCII scrolls cleanly", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings s = new Settings();
                    WorkspaceLayout.writeInspectorWidth(s, 340);
                    SettingsHost sh = SettingsHost.of(s, CapabilitySet.laboratory());
                    EditorHost eh = labEditorHost(sh);
                    String resp5 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 26\r\n\r\n{\"item\":\"alpha\",\"id\":48171}";
                    HttpExchange ex = new HttpExchange(1, "Proxy", 48172, ORIGIN, "GET", "/catalog",
                            "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n",
                            resp5, 200, "OK", "application/json", 26, resp5.length(), true);
                    TargetHost th = new TargetHost() {
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public EditorHost editorHost() { return eh; }
                        @Override public List<HttpRecord> siteMapRecords() { return List.of(HttpRecord.from(ex)); }
                        @Override public void onSiteMapChanged(Runnable l) {}
                    };
                    EditorPair pair = new EditorPair(sh, new HttpEditor(eh, HttpEditor.REQUEST, false),
                            new HttpEditor(eh, HttpEditor.RESPONSE, false));
                    TargetSiteMapView view = new TargetSiteMapView(th, pair);
                    JFrame f = new JFrame("Responsive Target + Hex scroll check");
                    f.add(view);
                    f.setBounds(0, 0, 1366, 768);
                    f.setVisible(true);
                    try {
                        view.setIssuesExpanded(true, true);
                        view.setTreeCollapsed(false);
                        pair.request().openInspector();
                        view.layoutSplitPanes();
                        f.validate();
                        Expect.equal(WorkspaceLayout.readInspectorWidth(s), 340,
                                "adaptive narrow dock width must not mutate persisted WorkspaceLayout");
                        Expect.isTrue(pair.request().getWidth() >= 180 && pair.response().getWidth() >= 180,
                                "both Target editors retain usable widths when all panels expanded at 1366x768");
                        Expect.isTrue(pair.request().searchField().getWidth() >= 60,
                                "editor search field remains usable at narrow 1366x768 layout");

                        // Verify HexView horizontal scroll reaches ASCII column cleanly at narrow 340px viewport.
                        byte[] fixture = new byte[48];
                        byte[] head = "GET /hex HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
                        System.arraycopy(head, 0, fixture, 0, head.length);
                        fixture[19] = 0x00;
                        fixture[20] = (byte) 0xFF;
                        fixture[21] = (byte) 0x80;
                        byte[] tail = "ASCII_END_MARK!".getBytes(StandardCharsets.US_ASCII);
                        System.arraycopy(tail, 0, fixture, 22, tail.length);

                        HexView hv = new HexView(false);
                        hv.setData(fixture);
                        JFrame hf = new JFrame("HexView narrow scroll");
                        hf.add(hv, BorderLayout.CENTER);
                        hf.setBounds(0, 0, 340, 220);
                        hf.setVisible(true);
                        try {
                            hf.validate();
                            JScrollPane sp = hv.scrollPane();
                            JViewport vp = sp.getViewport();
                            Dimension tablePref = hv.table().getPreferredSize();
                            Expect.isTrue(tablePref.width > vp.getWidth(),
                                    "HexView table width (" + tablePref.width + ") exceeds 340px viewport (" + vp.getWidth() + ") so horizontal scroll activates");
                            int maxScrollX = Math.max(0, tablePref.width - vp.getWidth());
                            vp.setViewPosition(new Point(maxScrollX, 0));
                            hf.validate();
                            BufferedImage img = new BufferedImage(hv.getWidth(), hv.getHeight(), BufferedImage.TYPE_INT_RGB);
                            var g = img.createGraphics();
                            hv.paint(g);
                            g.dispose();
                            int bgRgb = hv.table().getBackground().getRGB();
                            int nonBgRight = 0;
                            for (int x = hv.getWidth() / 2; x < hv.getWidth() - 16; x++) {
                                for (int y = 26; y < Math.min(hv.getHeight() - 20, 120); y++) {
                                    if (img.getRGB(x, y) != bgRgb) nonBgRight++;
                                }
                            }
                            Expect.isTrue(nonBgRight > 40,
                                    "horizontally scrolled HexView paints legible ASCII column pixels (" + nonBgRight + ")");
                        } finally {
                            hf.dispose();
                        }
                    } finally {
                        f.dispose();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    public static void main(String[] args) {
        Theme.install();
        new CanonicalVisualDefectsTest().run();
        System.exit(Harness.report());
    }
}
