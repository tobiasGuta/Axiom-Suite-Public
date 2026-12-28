package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.dashboard.DashboardTool;
import opensuite.proxy.ProxyTool;
import opensuite.repeater.RepeaterTool;
import opensuite.scanner.ScannerTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.RepeaterHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.AbstractButton;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Window;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Targeted tests for Milestone 4b Axiom Suite rebrand, disabled-ZAP passive-analysis
 * messaging, daily-driver workbench ergonomics, and Linux HiDPI/narrow layout bounds.
 */
public final class AxiomRebrandAndErgonomicsTest implements Runnable {

    @Override
    public void run() {
        Harness.suite("Axiom Suite rebrand and workbench ergonomics");

        Harness.test("user-visible branding uses Axiom Suite across shell, dialogs, Unbuilt, and Theme", () -> {
            Expect.isTrue(Main.TITLE.startsWith("Axiom Suite "), "Main.TITLE: " + Main.TITLE);
            Expect.isTrue(Restart.cost("the dark theme", true, false, false).startsWith("Axiom Suite restarts"),
                    "Restart.cost uses Axiom Suite");
            String md = Unbuilt.markdown();
            Expect.isTrue(md.contains("Axiom Suite is developed in the open"), "Unbuilt.markdown branded");
            Expect.isFalse(md.contains("Open Suite") || md.contains("OpenSuite"), "Unbuilt.markdown free of Open Suite");

            onEdt(() -> {
                Theme.install();
                Expect.equal(javax.swing.plaf.metal.MetalLookAndFeel.getCurrentTheme().getName(), "Axiom Suite",
                        "MetalTheme palette name");

                ProjectStartupDialog psd = new ProjectStartupDialog(null, Main.TITLE);
                try {
                    List<String> texts = collectTexts(psd.getContentPane());
                    String joined = String.join("\n", texts);
                    Expect.isTrue(joined.contains("Welcome to Axiom Suite"), "startup welcome text");
                    Expect.isFalse(joined.contains("Open Suite"), "startup dialog has no Open Suite text");
                } finally {
                    psd.dispose();
                }

            });
        });

        Harness.test("filterBar, Repeater target label, and ProxyHistory ordinal selection prevent clipping and jump cleanly", () -> {
            onEdt(() -> {
                // 1. Ui.filterBar at narrow 720px keeps trailing search/switch/kebab inside container
                JButton filterBtn = Ui.filterButton();
                filterBtn.setText("Capture filter: this task's traffic | Capturing requests up to 1MB; capturing responses up to 1MB");
                JTextField search = Ui.searchField(16);
                JCheckBox sw = Ui.switchBox("Filter on", true);
                JButton kebab = Glyphs.button(Glyphs.kebab(), "Menu", () -> {});
                JPanel bar = Ui.filterBar(filterBtn, search, sw, kebab);
                JFrame f = new JFrame("FilterBar width check");
                f.setLayout(new BorderLayout());
                f.add(bar, BorderLayout.NORTH);
                f.setBounds(0, 0, 720, 200);
                f.setVisible(true);
                f.validate();
                try {
                    Expect.isTrue(search.getWidth() >= 100, "search field retains width: " + search.getWidth());
                    Expect.isTrue(kebab.getX() + kebab.getWidth() <= bar.getWidth(),
                            "kebab not clipped past filterBar right edge: kebab="
                                    + (kebab.getX() + kebab.getWidth()) + " bar=" + bar.getWidth());
                } finally {
                    f.dispose();
                }

                // 2. RepeaterTabView truncates long target host while preserving full URL tooltip
                Settings s = new Settings();
                SettingsHost sh = SettingsHost.of(s, CapabilitySet.all());
                EditorHost eh = () -> sh;
                RepeaterHost rh = new RepeaterHost() {
                    @Override public SettingsHost settingsHost() { return sh; }
                    @Override public EditorHost editorHost() { return eh; }
                };
                String longHost = "very-long-subdomain-for-ergonomics-testing.internal.example.com";
                RepeaterTabView rtv = new RepeaterTabView(rh, new HttpService(longHost, 8443, true),
                        new HttpMessage("GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
                Expect.isTrue(rtv.targetLabel().getText().length() <= 48,
                        "long target label truncated: " + rtv.targetLabel().getText());
                Expect.isTrue(rtv.targetLabel().getToolTipText().contains(longHost),
                        "full target URL preserved in tooltip");

                // 3. ProxyHistoryView.selectRecordByOrdinal selects an exchange even when filtered out
                byte[] req = "GET /css/app.css HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
                byte[] resp = "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 4\r\n\r\nbody".getBytes(StandardCharsets.US_ASCII);
                LogEntry entry = new LogEntry("proxy", new HttpService("example.com", 443, true), new HttpMessage(req));
                entry.setResponse(new HttpMessage(resp));
                HttpRecord rec = new LogEntryRecord(entry);
                ProxyHost ph = new ProxyHost() {
                    @Override public SettingsHost settingsHost() { return sh; }
                    @Override public EditorHost editorHost() { return eh; }
                    @Override public List<HttpRecord> history() { return List.of(rec); }
                    @Override public void onHistoryChanged(Runnable l) {}
                };
                EditorPair pair = new EditorPair(sh, new HttpEditor(eh, HttpEditor.REQUEST, false),
                        new HttpEditor(eh, HttpEditor.RESPONSE, false));
                ProxyHistoryView hv = new ProxyHistoryView(ph, pair);
                hv.filterSpec().showCss = false;
                hv.filterSpec().extHideOn = true;
                hv.applyFilter();
                Expect.equal(hv.table().getRowCount(), 0, "CSS row hidden initially when filter on");
                Expect.isTrue(hv.selectRecordByOrdinal(entry.number()),
                        "selectRecordByOrdinal locates exchange and disables filter");
                Expect.notNull(hv.selectedRecord(), "selectedRecord populated");
                Expect.equal(hv.selectedRecord().ordinal(), entry.number(), "selected matching ordinal");
            });
        });

        Harness.test("SuiteFrame jumpToProxyExchange and IssuesPanel originating exchange inspection work end-to-end", () -> {
            Path tmpHome;
            try {
                tmpHome = Files.createTempDirectory("ax-ui-ergo");
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            SuiteContext ctx = new SuiteContext();
            String prevReloadOnStartup = ctx.settings().get("ext.reloadOnStartup", null);
            String prevNoConfirmClose = ctx.settings().get("suite.noConfirmClose", null);
            String prevInert = System.getProperty(ProxyTool.INERT_PROPERTY);
            ctx.settings().setBool("ext.reloadOnStartup", false);
            ctx.settings().setBool("suite.noConfirmClose", true);
            System.setProperty(ProxyTool.INERT_PROPERTY, "true");
            SuiteFrame[] sfRef = new SuiteFrame[1];
            LogEntry[] entryRef = new LogEntry[1];
            Issue[] issueRef = new Issue[1];
            try {
                onEdt(() -> {
                    SuiteFrame sf = new SuiteFrame(ctx, Main.TITLE);
                    sfRef[0] = sf;
                    try {
                        Bootstrap.registerTools(ctx, sf, tmpHome);
                    } catch (Exception ex) {
                        throw new RuntimeException(ex);
                    }
                    sf.buildUi();
                    sf.setBounds(0, 0, 1280, 860);
                    sf.validate();

                    // Verify Help menu rebranding
                    JMenuBar mb = sf.shellMenuBar();
                    List<String> menuLabels = new ArrayList<>();
                    for (int i = 0; i < mb.getMenuCount(); i++) {
                        JMenu m = mb.getMenu(i);
                        if (m == null) continue;
                        menuLabels.add(m.getText());
                        for (int j = 0; j < m.getItemCount(); j++) {
                            JMenuItem mi = m.getItem(j);
                            if (mi != null) menuLabels.add(mi.getText());
                        }
                    }
                    String joined = String.join("\n", menuLabels);
                    Expect.isTrue(joined.contains("Axiom Suite documentation"), "Help menu branded");
                    Expect.isTrue(joined.contains("Clean Axiom Suite from computer"), "Clean menu branded");
                    Expect.isFalse(joined.contains("Open Suite"), "Menus free of Open Suite");

                    // Record a proxy exchange and a finding pointing to it
                    byte[] req = "GET /login HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
                    byte[] resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
                    HttpService svc = new HttpService("127.0.0.1", 8080, false);
                    LogEntry entry = new LogEntry("proxy", svc, new HttpMessage(req));
                    entry.setResponse(new HttpMessage(resp));
                    entryRef[0] = entry;
                    ctx.store().replaceAll(List.of(entry));

                    Issue issue = new Issue("Missing HSTS Header", Issue.Severity.LOW, Issue.Confidence.CERTAIN,
                            svc, "/login", "", "Detail", "Background", "Remediation",
                            new HttpMessage(req), new HttpMessage(resp));
                    issue.setPassiveProvenance("AX-HDR-HSTS-001", entry.number(), "RESPONSE_HEADERS",
                            false, 0, 0, 0, 0, "dedupe-hsts-1");
                    issueRef[0] = issue;
                    ctx.addIssue(issue);
                });

                // Second onEdt runs after HistoryPanel.reloaded's invokeLater
                onEdt(() -> {
                    SuiteFrame sf = sfRef[0];
                    LogEntry entry = entryRef[0];
                    Issue issue = issueRef[0];
                    Expect.isTrue(sf.jumpToProxyExchange(entry.number()),
                            "jumpToProxyExchange selects proxy history row");
                    Expect.equal(sf.selectedTool(), "proxy", "selected top-level Proxy tool");

                    // Verify IssuesPanel Inspect exchange button enables and opens dialog
                    IssuesPanel ip = new IssuesPanel(ctx);
                    ip.reload();
                    var tables = find(ip, javax.swing.JTable.class);
                    Expect.isTrue(!tables.isEmpty(), "IssuesPanel has table");
                    tables.get(0).setRowSelectionInterval(0, 0);
                    JButton inspectBtn = findButton(ip, "Inspect exchange");
                    Expect.notNull(inspectBtn, "Inspect exchange button present");
                    Expect.isTrue(inspectBtn.isEnabled(), "Inspect exchange button enabled for finding with exchangeId");

                    // Open originating exchange dialog and dispose immediately
                    IssueMenu.openOriginatingExchange(sf, ctx, issue);
                    for (Window w : Window.getWindows()) {
                        if (w instanceof JDialog d && d.getTitle().contains("Exchange #" + entry.number())) {
                            d.dispose();
                        }
                    }

                    // Verify RepeaterTool handles null service + null request in receiveRequest without NPE
                    for (var tm : ctx.tools()) {
                        if (tm instanceof RepeaterTool rt) {
                            rt.canonicalView().receiveHandoff(null,
                                    new HttpMessage("GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII)),
                                    "null-svc", null);
                        }
                    }
                });
            } finally {
                if (prevReloadOnStartup == null) ctx.settings().remove("ext.reloadOnStartup");
                else ctx.settings().set("ext.reloadOnStartup", prevReloadOnStartup);
                if (prevNoConfirmClose == null) ctx.settings().remove("suite.noConfirmClose");
                else ctx.settings().set("suite.noConfirmClose", prevNoConfirmClose);
                if (prevInert == null) System.clearProperty(ProxyTool.INERT_PROPERTY);
                else System.setProperty(ProxyTool.INERT_PROPERTY, prevInert);
                if (sfRef[0] != null) onEdt(() -> sfRef[0].dispose());
                try { HelpActions.deleteTree(tmpHome); } catch (Exception ignored) {}
            }
        });
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(r);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            if (c instanceof RuntimeException re) throw re;
            if (c instanceof Error err) throw err;
            throw new RuntimeException(c);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static List<String> collectTexts(Component root) {
        List<String> out = new ArrayList<>();
        if (root instanceof JLabel l && l.getText() != null) out.add(l.getText());
        else if (root instanceof AbstractButton b && b.getText() != null) out.add(b.getText());
        else if (root instanceof JTextArea ta && ta.getText() != null) out.add(ta.getText());
        if (root instanceof Container c) {
            for (Component ch : c.getComponents()) out.addAll(collectTexts(ch));
        }
        return out;
    }

    private static <T extends Component> List<T> find(Container root, Class<T> type) {
        List<T> out = new ArrayList<>();
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) out.add(type.cast(c));
            if (c instanceof Container k) out.addAll(find(k, type));
        }
        return out;
    }

    private static JButton findButton(Container root, String text) {
        for (JButton b : find(root, JButton.class)) {
            if (text.equals(b.getText())) return b;
        }
        return null;
    }

    public static void main(String[] args) {
        Theme.install();
        new AxiomRebrandAndErgonomicsTest().run();
        System.exit(Harness.report());
    }
}
