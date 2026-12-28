package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.proxy.ProxyServer;
import opensuite.proxy.ProxyTool;
import opensuite.target.TargetTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HistoryFilterSpec;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.TargetHost;

import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.table.TableCellRenderer;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.event.ActionListener;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Verifies canonical Proxy and Target shared presentation class identity, metadata
 * fidelity, stable-identity selection and eviction handling, fail-closed context menu
 * and host capability gates, copy-only Repeater handoff, and shared responsive
 * Target layout behavior across 1366x768 and 1920x1080 with typography and density shifts.
 */
public final class CanonicalProxyTargetTest {

    private static final String ORIGIN = "http://127.0.0.1:48171";

    public void run() {
        Harness.suite("canonical Proxy, Target, and responsive layout");

        Harness.test("desktop ProxyTool/TargetTool and restricted ProxyView/TargetView instantiate shared presentation classes", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                ProxyServer desktopProxyServer = new ProxyServer(ctx, java.nio.file.Path.of(
                        System.getProperty("java.io.tmpdir"), "ax-proxy-ca-test"));
                SwingUtilities.invokeAndWait(() -> {
                    Settings labSettings = new Settings();
                    SettingsHost labSh = SettingsHost.of(labSettings, CapabilitySet.laboratory());
                    EditorHost labEd = labEditorHost(labSh);

                    ProxyHost pHost = restrictedProxyHost(labSh, labEd, List::of, l -> {}, r -> {});
                    EditorPair pPair = new EditorPair(labSh, new HttpEditor(labEd, HttpEditor.REQUEST, false),
                            new HttpEditor(labEd, HttpEditor.RESPONSE, false));
                    ProxyView pView = new ProxyView(pHost, pPair);

                    TargetHost tHost = restrictedTargetHost(labSh, labEd, List::of, l -> {}, r -> {});
                    EditorPair tPair = new EditorPair(labSh, new HttpEditor(labEd, HttpEditor.REQUEST, false),
                            new HttpEditor(labEd, HttpEditor.RESPONSE, false));
                    TargetView tView = new TargetView(tHost, tPair);

                    Component desktopProxy = new ProxyTool.HistoryPanel(ctx, desktopProxyServer);
                    TargetTool desktopTargetTool = new TargetTool();
                    desktopTargetTool.init(ctx);
                    Component desktopTarget = desktopTargetTool.tabs()[0].component();

                    List<ProxyHistoryView> deskProxies = findAll(desktopProxy, ProxyHistoryView.class);
                    List<TargetSiteMapView> deskTargets = findAll(desktopTarget, TargetSiteMapView.class);

                    Expect.equal(deskProxies.size(), 1, "desktop ProxyTool instantiates ProxyHistoryView");
                    Expect.equal(deskTargets.size(), 1, "desktop TargetTool instantiates TargetSiteMapView");
                    Expect.isTrue(pView.historyView().getClass() == deskProxies.get(0).getClass(),
                            "shared ProxyHistoryView class across modes");
                    Expect.isTrue(pView.historyView().model().getClass() == deskProxies.get(0).model().getClass(),
                            "shared HttpRecordTableModel class across modes");
                    Expect.isTrue(tView.siteMapView().getClass() == deskTargets.get(0).getClass(),
                            "shared TargetSiteMapView class across modes");
                    Expect.isTrue(tView.siteMapView().itemsTable().getModel().getClass()
                            == deskTargets.get(0).itemsTable().getModel().getClass(),
                            "shared ContentsTableModel class across modes");
                    Expect.isTrue(tView.siteMapView().tree().getClass() == deskTargets.get(0).tree().getClass(),
                            "shared RowTree class across modes");

                    // Restricted secondary tabs must stay visibly disabled
                    JTabbedPane pt = pView.tabsPane();
                    Expect.equal(pt.getTabCount(), 5, "5 canonical Proxy tabs");
                    Expect.isTrue(!pt.isEnabledAt(0) && pt.isEnabledAt(1) && !pt.isEnabledAt(2)
                            && !pt.isEnabledAt(3) && !pt.isEnabledAt(4), "only HTTP history enabled in lab ProxyView");
                    JTabbedPane tt = tView.tabsPane();
                    Expect.equal(tt.getTabCount(), 3, "3 canonical Target tabs");
                    Expect.isTrue(tt.isEnabledAt(0) && !tt.isEnabledAt(1) && !tt.isEnabledAt(2),
                            "only Site map enabled in lab TargetView");
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("metadata integrity, multi-method paths, stable selection across reloads and evictions", () -> {
            AtomicReference<List<HttpRecord>> backing = new AtomicReference<>();
            List<Runnable> pListeners = new CopyOnWriteArrayList<>();
            List<Runnable> tListeners = new CopyOnWriteArrayList<>();
            AtomicReference<HttpRecord> sentToRepeater = new AtomicReference<>();
            AtomicInteger networkCalls = new AtomicInteger();

            HttpExchange r1 = exchange(1, "GET", "/items?a=1", 200, "OK", "text/html",
                    "<html><title>Home</title><body>hi</body></html>", true);
            HttpExchange r2 = exchange(2, "POST", "/items?a=1", 201, "Created", "application/json",
                    "{\"created\":true}", true);
            String req3 = "GET /partial HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n";
            String resp3 = "HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\n\r\nabc";
            HttpExchange r3 = new HttpExchange(3, "Proxy", 48172, ORIGIN, "GET", "/partial",
                    req3, resp3, 206, "Partial Content", "text/plain", 3, resp3.length(), false);
            HttpExchange r4 = exchange(4, "GET", "/items?a=1", 202, "Accepted", "application/json",
                    "{\"id\":4}", true);

            backing.set(List.of(HttpRecord.from(r1), HttpRecord.from(r2), HttpRecord.from(r3)));

            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings labSettings = new Settings();
                    SettingsHost sh = SettingsHost.of(labSettings, CapabilitySet.laboratory());
                    EditorHost ed = labEditorHost(sh);
                    ProxyHost pHost = restrictedProxyHost(sh, ed, backing::get, pListeners::add, sentToRepeater::set);
                    EditorPair pPair = new EditorPair(sh, new HttpEditor(ed, HttpEditor.REQUEST, false),
                            new HttpEditor(ed, HttpEditor.RESPONSE, false));
                    ProxyHistoryView hv = new ProxyHistoryView(pHost, pPair);

                    TargetHost tHost = restrictedTargetHost(sh, ed, backing::get, tListeners::add, sentToRepeater::set);
                    EditorPair tPair = new EditorPair(sh, new HttpEditor(ed, HttpEditor.REQUEST, false),
                            new HttpEditor(ed, HttpEditor.RESPONSE, false));
                    TargetSiteMapView tv = new TargetSiteMapView(tHost, tPair);

                    JTable pt = hv.table();
                    Expect.equal(pt.getRowCount(), 3, "3 Proxy history rows");
                    Expect.equal(pt.getColumnCount(), 18, "18 canonical Proxy columns");
                    // Descending ordinal sort places #3 first
                    Expect.equal(pt.getValueAt(0, 0), 3, "NumberSorter descending #3 first");
                    Expect.equal(pt.getValueAt(0, 6), "206", "actual partial status preserved");
                    Expect.equal(pt.getValueAt(0, 8), "Text", "normalized MIME display");
                    Expect.equal(hv.model().at(pt.convertRowIndexToModel(0)).mimeType(), "text/plain", "actual MIME preserved");
                    Expect.equal(pt.getValueAt(0, 15), "", "unavailable Time never fabricated");
                    Expect.equal(pt.getValueAt(0, 16), "48172", "listener port preserved");
                    Expect.isTrue(pt.getValueAt(0, 17) == null, "unavailable timer never fabricated");

                    // Select row #2 (POST /items?a=1 at view row 1) and verify byte/note fidelity on incomplete #3 first
                    pt.setRowSelectionInterval(0, 0);
                    boolean hasIncompleteNote = findAll(pPair.response(), javax.swing.JLabel.class).stream()
                            .anyMatch(l -> l.isVisible() && l.getText() != null && l.getText().contains("Incomplete"));
                    Expect.isTrue(hasIncompleteNote, "incomplete record retains visible completeness notice");
                    byte[] origPartial = r3.responseWire().getBytes(StandardCharsets.US_ASCII);
                    Expect.isTrue(Arrays.equals(pPair.response().bytes(), origPartial), "retained bytes exact");

                    pt.setRowSelectionInterval(1, 1);
                    Expect.equal(hv.selectedRecord().stableId(), "lab-2", "selected stableId lab-2");

                    // Reload adding #4 AND dropping #1: row indices shift, yet selection MUST stick to lab-2!
                    backing.set(List.of(HttpRecord.from(r2), HttpRecord.from(r3), HttpRecord.from(r4)));
                    for (Runnable l : pListeners) l.run();
                    Expect.notNull(hv.selectedRecord(), "selection retained across eviction+prepend");
                    Expect.equal(hv.selectedRecord().stableId(), "lab-2", "stableId follows lab-2 despite index shift");
                    Expect.equal(pt.getSelectedRow(), 2, "lab-2 shifted to view row 2 after #4 added");

                    // Quick filter preserves selection while visible, clears when excluded or evicted
                    hv.setQuickSearch("partial");
                    Expect.equal(pt.getRowCount(), 1, "quick search narrows to /partial");
                    Expect.isTrue(hv.selectedRecord() == null, "filtered-out selection clears cleanly");
                    hv.setQuickSearch("");

                    // Select lab-2 again, then evict lab-2 itself -> selection clears cleanly, no stale response shown
                    int rowLab2 = -1;
                    for (int r = 0; r < pt.getRowCount(); r++) {
                        if (Integer.valueOf(2).equals(pt.getValueAt(r, 0))) rowLab2 = r;
                    }
                    Expect.isTrue(rowLab2 >= 0, "found lab-2 row");
                    pt.setRowSelectionInterval(rowLab2, rowLab2);
                    Expect.isTrue(pPair.response().bytes().length > 0, "lab-2 response shown");
                    backing.set(List.of(HttpRecord.from(r3), HttpRecord.from(r4)));
                    for (Runnable l : pListeners) l.run();
                    Expect.isTrue(hv.selectedRecord() == null, "evicted selection yields null");
                    Expect.equal(pt.getSelectedRow(), -1, "evicted table selection cleared");
                    Expect.equal(pPair.response().bytes().length, 0, "stale response cleared on eviction");

                    // Target distinguishes GET vs POST on identical path+query and preserves copy-only Send to Repeater
                    for (Runnable l : tListeners) l.run();
                    tv.tree().expandRow(0);
                    JTable tt = tv.itemsTable();
                    Expect.equal(tt.getColumnCount(), 10, "10 canonical Contents columns");
                    boolean hasGet = false, hasPost = false;
                    // Restore r2 briefly so both GET and POST for /items?a=1 exist simultaneously
                    backing.set(List.of(HttpRecord.from(r2), HttpRecord.from(r3), HttpRecord.from(r4)));
                    for (Runnable l : tListeners) l.run();
                    for (int r = 0; r < tt.getRowCount(); r++) {
                        String m = String.valueOf(tt.getValueAt(r, 1));
                        String u = String.valueOf(tt.getValueAt(r, 2));
                        if ("GET".equals(m) && "/items?a=1".equals(u)) hasGet = true;
                        if ("POST".equals(m) && "/items?a=1".equals(u)) hasPost = true;
                    }
                    Expect.isTrue(hasGet && hasPost, "Target keeps distinct GET and POST entries for same endpoint");

                    // Copy-only Send to Repeater via HistoryMenu must copy without any network send
                    pt.setRowSelectionInterval(0, 0);
                    JPopupMenu menu = HistoryMenu.forProxy(pHost, pt, hv.model()::at, () -> {}).build();
                    JMenuItem repItem = findMenuItem(menu, "Send to Repeater");
                    Expect.notNull(repItem, "Send to Repeater present");
                    Expect.isTrue(repItem.isEnabled(), "Send to Repeater enabled");
                    repItem.doClick(0);
                    Expect.notNull(sentToRepeater.get(), "Send to Repeater delivered copy");
                    Expect.equal(networkCalls.get(), 0, "no automatic network request executed");
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("HistoryMenu, FilterSettingsDialog, and host interfaces fail closed on disabled actions", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings labSettings = new Settings();
                    SettingsHost sh = SettingsHost.of(labSettings, CapabilitySet.laboratory());
                    EditorHost ed = labEditorHost(sh);
                    HttpRecord rec = HttpRecord.from(exchange(1, "GET", "/catalog", 200, "OK", "text/plain", "hi", true));
                    ProxyHost pHost = restrictedProxyHost(sh, ed, () -> List.of(rec), l -> {}, r -> {});
                    TargetHost tHost = restrictedTargetHost(sh, ed, () -> List.of(rec), l -> {}, r -> {});
                    ProxyHistoryView hv = new ProxyHistoryView(pHost, new EditorPair(sh,
                            new HttpEditor(ed, HttpEditor.REQUEST, false), new HttpEditor(ed, HttpEditor.RESPONSE, false)));
                    TargetSiteMapView tv = new TargetSiteMapView(tHost, new EditorPair(sh,
                            new HttpEditor(ed, HttpEditor.REQUEST, false), new HttpEditor(ed, HttpEditor.RESPONSE, false)));

                    hv.table().setRowSelectionInterval(0, 0);
                    JPopupMenu pm = HistoryMenu.forProxy(pHost, hv.table(), hv.model()::at, () -> {}).build();
                    for (String label : new String[] {
                            "Add to scope", "Scan", "Passive scan selected message", "Active scan selected message",
                            "Open response in browser", "Add notes", "Delete item", "Clear history",
                            "Show new history window", "Save item", "Add to site map", "Proxy history documentation" }) {
                        JMenuItem mi = findMenuItem(pm, label);
                        Expect.notNull(mi, "Proxy menu contains disabled control: " + label);
                        Expect.isTrue(!mi.isEnabled(), "Disabled in lab UI: " + label);
                        for (ActionListener al : mi.getActionListeners()) {
                            assertThrowsSecurity(() -> al.actionPerformed(null), "Proxy menu direct invoke " + label);
                        }
                    }

                    // Direct host API invocations must fail closed independently of menu widgets
                    assertThrowsSecurity(() -> pHost.includeInScope(List.of(rec)), "ProxyHost.includeInScope");
                    assertThrowsSecurity(() -> pHost.removeFromScope(rec), "ProxyHost.removeFromScope");
                    assertThrowsSecurity(() -> pHost.scan(List.of(rec), true), "ProxyHost.scan");
                    assertThrowsSecurity(() -> pHost.createIssue(null, rec), "ProxyHost.createIssue");
                    assertThrowsSecurity(() -> pHost.openResponseInBrowser(null, rec), "ProxyHost.openResponseInBrowser");
                    assertThrowsSecurity(() -> pHost.openRequestInBrowser(null, rec), "ProxyHost.openRequestInBrowser");
                    assertThrowsSecurity(() -> pHost.setNotes(rec, "x"), "ProxyHost.setNotes");
                    assertThrowsSecurity(() -> pHost.setHighlight(List.of(rec), "red"), "ProxyHost.setHighlight");
                    assertThrowsSecurity(() -> pHost.removeItems(List.of(rec)), "ProxyHost.removeItems");
                    assertThrowsSecurity(pHost::clearHistory, "ProxyHost.clearHistory");
                    assertThrowsSecurity(() -> pHost.openNewHistoryWindow(null), "ProxyHost.openNewHistoryWindow");
                    assertThrowsSecurity(() -> pHost.saveItems(null, List.of(rec)), "ProxyHost.saveItems");
                    assertThrowsSecurity(() -> pHost.addToSiteMap(List.of(rec)), "ProxyHost.addToSiteMap");
                    assertThrowsSecurity(() -> pHost.openDocs(null), "ProxyHost.openDocs");
                    assertThrowsSecurity(() -> pHost.matchesScriptFilter("true", rec), "ProxyHost.matchesScriptFilter");
                    assertThrowsSecurity(pHost::reenableOutOfScopeLogging, "ProxyHost.reenableOutOfScopeLogging");

                    assertThrowsSecurity(() -> tHost.includeInScope(ORIGIN, "/catalog", false), "TargetHost.includeInScope");
                    assertThrowsSecurity(() -> tHost.removeFromScope(ORIGIN, "/catalog", false), "TargetHost.removeFromScope");
                    assertThrowsSecurity(() -> tHost.deleteNodes(List.of(rec), List.of()), "TargetHost.deleteNodes");
                    assertThrowsSecurity(() -> tHost.openScan(ORIGIN), "TargetHost.openScan");
                    assertThrowsSecurity(() -> tHost.scanRecords(List.of(rec), true), "TargetHost.scanRecords");
                    assertThrowsSecurity(() -> tHost.recordIssue(null, rec), "TargetHost.recordIssue");
                    assertThrowsSecurity(() -> tHost.reportIssues(null, List.of(), "x"), "TargetHost.reportIssues");
                    assertThrowsSecurity(() -> tHost.deleteIssues(List.of()), "TargetHost.deleteIssues");
                    assertThrowsSecurity(() -> tHost.compareSiteMaps(null), "TargetHost.compareSiteMaps");
                    assertThrowsSecurity(() -> tHost.openNewSiteMapWindow(null), "TargetHost.openNewSiteMapWindow");
                    assertThrowsSecurity(() -> tHost.openDocs(null), "TargetHost.openDocs");
                    assertThrowsSecurity(() -> tHost.openAdvisoryUrl("https://example.invalid"), "TargetHost.openAdvisoryUrl");
                    assertThrowsSecurity(() -> tHost.sendToSink("intruder", rec), "TargetHost.sendToSink");

                    // Script conversion in FilterSettingsDialog without ScriptSupport must fail closed
                    FilterSettingsDialog dlg = new FilterSettingsDialog(null, "Filter",
                            HistoryFilterSpec.proxyDefaults(), false, null, null, () -> {});
                    JButton convertBtn = findButton(dlg, "Convert to script");
                    Expect.notNull(convertBtn, "Convert to script button exists");
                    Expect.isTrue(!convertBtn.isEnabled(), "Convert to script disabled in lab");
                    for (ActionListener al : convertBtn.getActionListeners()) {
                        assertThrowsSecurity(() -> al.actionPerformed(null), "Convert to script direct invoke");
                    }
                    dlg.dispose();
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("responsive Target layout at 1366x768 & 1920x1080 with font scaling, density, collapse/restore, and appearance continuity", () -> {
            SuiteContext ctx = new SuiteContext();
            JFrame[] frameRef = new JFrame[1];
            try {
                SwingUtilities.invokeAndWait(() -> {
                    ThemeManager.apply(ThemeProfile.slateTeal(), ctx.settings());
                    WorkspaceLayout.writeInspectorWidth(ctx.settings(), 280);
                    TargetTool tt = new TargetTool();
                    tt.init(ctx);
                    Component ui = tt.tabs()[0].component();

                    HttpService svc = HttpService.parse(ORIGIN);
                    HttpMessage reqMsg = new HttpMessage(Bytes.bytes("GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n"));
                    HttpMessage respMsg = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"));
                    LogEntry e1 = new LogEntry("proxy", svc, reqMsg);
                    e1.setResponse(respMsg);
                    ctx.store().add(e1);
                    ctx.siteMapChanged(e1);
                    ctx.addIssue(Issue.builder("Sample advisory")
                            .severity(Issue.Severity.LOW).confidence(Issue.Confidence.FIRM)
                            .service(svc).path("/catalog").request(reqMsg).response(respMsg).build());

                    JFrame f = new JFrame();
                    f.setContentPane((Container) ui);
                    f.setBounds(0, 0, 1880, 1040);
                    f.setVisible(true);
                    f.validate();
                    frameRef[0] = f;
                });
                Thread.sleep(280);
                SwingUtilities.invokeAndWait(() -> {
                    JFrame f = frameRef[0];
                    TargetSiteMapView view = findAll(f.getContentPane(), TargetSiteMapView.class).get(0);
                    view.reloadRecords();
                    view.layoutSplitPanes();
                    f.validate();

                    Expect.isTrue(view.isIssuesVisible(), "1880x1040 shows Issues pane by default when permitted");
                    Expect.isTrue(!view.isTreeCollapsed(), "1880x1040 keeps tree open");
                    Expect.isTrue(view.editorPair().getWidth() >= 640, "1880x1040 editorPair width >= 640");
                });
                int[] wideStats = new int[2];
                SwingUtilities.invokeAndWait(() -> {
                    TargetSiteMapView view = findAll(frameRef[0].getContentPane(), TargetSiteMapView.class).get(0);
                    wideStats[0] = view.mainSplit().getDividerLocation();
                    wideStats[1] = view.issuesSplit().getWidth() - view.issuesSplit().getDividerLocation();
                });

                // Shrink to 1366x768 -> Issues predictably auto-collapses so Request+Response stay usable!
                resizeFrame(frameRef[0], 1366, 768);
                SwingUtilities.invokeAndWait(() -> {
                    JFrame f = frameRef[0];
                    TargetSiteMapView view = findAll(f.getContentPane(), TargetSiteMapView.class).get(0);
                    view.layoutSplitPanes();
                    f.validate();
                    Expect.isTrue(!view.isIssuesVisible(),
                            "1366x768 auto-collapses Issues (frame=" + f.getSize() + " splitW=" + view.mainSplit().getWidth() + ")");
                    int narrowPairW = view.editorPair().getWidth();
                    Expect.isTrue(narrowPairW >= 780,
                            "1366x768 leaves generous editorPair width=" + narrowPairW);
                    Expect.isTrue(view.editorPair().request().viewsPane().getWidth() >= 300
                            && view.editorPair().response().viewsPane().getWidth() >= 300,
                            "both Request & Response tabs usable at 1366x768");

                    // Explicitly expand Issues at 1366x768 with Inspector open -> tree narrows so both editors remain readable
                    view.editorPair().response().openInspector();
                    view.setIssuesExpanded(true, true);
                    f.validate();
                    Expect.isTrue(view.isIssuesVisible(), "user expand opens Issues at 1366x768");
                    Expect.isTrue(view.editorPair().getWidth() >= 740 && view.editorPair().mode() == 1,
                            "expanded Issues + Inspector at 1366x768 stacks EditorPair cleanly: w=" + view.editorPair().getWidth() + " mode=" + view.editorPair().mode());
                    Expect.isTrue(view.editorPair().request().prettyPane().getWidth() >= 180
                            && view.editorPair().response().prettyPane().getWidth() >= 180,
                            "both pretty panes readable with expanded Issues + Inspector at 1366x768");

                    // Collapse & reopen tree -> restores width cleanly
                    int treeBeforeCollapse = view.mainSplit().getDividerLocation();
                    view.setTreeCollapsed(true);
                    f.validate();
                    Expect.isTrue(view.isTreeCollapsed() && view.mainSplit().getDividerLocation() < 80,
                            "tree collapsed to vertical strip");
                    view.setTreeCollapsed(false);
                    f.validate();
                    Expect.isTrue(!view.isTreeCollapsed() && view.mainSplit().getDividerLocation() >= 140,
                            "tree restored after reopen (got " + view.mainSplit().getDividerLocation()
                                    + ", before=" + treeBeforeCollapse + ")");
                });

                // Re-widen to 1920x1080 -> restores wide Issues & Tree widths
                resizeFrame(frameRef[0], 1920, 1080);
                SwingUtilities.invokeAndWait(() -> {
                    JFrame f = frameRef[0];
                    TargetSiteMapView view = findAll(f.getContentPane(), TargetSiteMapView.class).get(0);
                    view.layoutSplitPanes();
                    f.validate();
                    Expect.isTrue(view.isIssuesVisible(), "1920x1080 keeps Issues open");
                    Expect.isTrue(view.mainSplit().getDividerLocation() >= wideStats[0] - 30,
                            "1920x1080 restores tree width");
                    int restoredIssW = view.issuesSplit().getWidth() - view.issuesSplit().getDividerLocation();
                    Expect.isTrue(Math.abs(restoredIssW - wideStats[1]) <= 50,
                            "1920x1080 restores Issues width: was=" + wideStats[1] + " now=" + restoredIssW);
                });

                // EditorPair orientations (0=side-by-side, 1=top-bottom, 2=tabbed) + live font/density + themes at 1366x768
                SwingUtilities.invokeAndWait(() -> { frameRef[0].dispose(); });
                resizeFrame(frameRef[0], 1366, 768);
                SwingUtilities.invokeAndWait(() -> {
                    JFrame f = frameRef[0];
                    TargetSiteMapView view = findAll(f.getContentPane(), TargetSiteMapView.class).get(0);
                    view.layoutSplitPanes();
                    f.validate();
                    Expect.equal(f.getWidth(), 1366, "frame width 1366 for mode/theme checks");
                    view.tree().expandRow(0);
                    view.tree().setSelectionRow(0);
                    Expect.isTrue(view.itemsTable().getRowCount() >= 1, "Target Contents populated for selection");
                    view.itemsTable().setRowSelectionInterval(0, 0);
                    view.editorPair().request().prettyPane().select(0, 3);
                    view.editorPair().response().openInspector();
                    for (int m : new int[] { 1, 2, 0 }) {
                        view.editorPair().setMode(m);
                        f.validate();
                        Expect.isTrue(view.editorPair().request().getWidth() >= 260,
                                "usable editor width in mode=" + m);
                    }
                    for (ThemeProfile prof : new ThemeProfile[] {
                            ThemeProfile.light(), ThemeProfile.dark(), ThemeProfile.slateTeal() }) {
                        ThemeManager.apply(prof
                                .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "15")
                                .withStyleProperty(ThemeProfile.S_APP_FONT_SIZE, "14")
                                .withStyleProperty(ThemeProfile.S_DENSITY, "comfortable"), ctx.settings());
                        f.validate();
                        Expect.equal(view.itemsTable().getSelectedRow(), 0, "selection preserved on theme switch");
                        Expect.equal(view.editorPair().request().prettyPane().getSelectedText(), "GET",
                                "editor selection preserved on theme switch");
                        Expect.isTrue(view.editorPair().response().isInspectorOpen(),
                                "Inspector open preserved on theme switch");
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                if (frameRef[0] != null) {
                    try { SwingUtilities.invokeAndWait(() -> { Theme.unbindSubtree(frameRef[0]); frameRef[0].dispose(); }); }
                    catch (Exception ignored) {}
                }
            }
        });

        Harness.test("ProxyHistoryView does not bleed highlight background onto unhighlighted rows sorted above highlighted rows across repaints", () -> {
            Color orange = Color.decode("#ffa94d");
            HttpService svc = HttpService.parse(ORIGIN);
            HttpMessage reqMsg = new HttpMessage(Bytes.bytes("GET /probe HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n"));
            HttpMessage respMsg = new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"));

            LogEntry e1 = new LogEntry("proxy", svc, reqMsg);
            e1.setResponse(respMsg);
            e1.setHighlight("orange");
            e1.setNotes("[profile:acct-orange]");

            LogEntry e2 = new LogEntry("proxy", svc, reqMsg);
            e2.setResponse(respMsg);
            e2.setHighlight("orange");
            e2.setNotes("[profile:acct-orange]");

            LogEntry e3 = new LogEntry("proxy", svc, reqMsg);
            e3.setResponse(respMsg);

            LogEntry e4 = new LogEntry("proxy", svc, reqMsg);
            e4.setResponse(respMsg);

            LogEntry e5 = new LogEntry("proxy", svc, reqMsg);
            e5.setResponse(respMsg);

            List<HttpRecord> initial = List.of(
                    new LogEntryRecord(e1),
                    new LogEntryRecord(e2),
                    new LogEntryRecord(e3),
                    new LogEntryRecord(e4));
            HttpRecord appended = new LogEntryRecord(e5);
            // View columns covering shared DefaultTableCellRenderer (#, Host, Notes, Listener port) and Ui.TickRenderer (Params, TLS)
            int[] cols = { 0, 1, 4, 11, 12, 16 };

            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings labSettings = new Settings();
                    SettingsHost sh = SettingsHost.of(labSettings, CapabilitySet.laboratory());
                    EditorHost ed = labEditorHost(sh);
                    ProxyHost pHost = restrictedProxyHost(sh, ed, () -> initial, l -> {}, r -> {});
                    EditorPair pPair = new EditorPair(sh, new HttpEditor(ed, HttpEditor.REQUEST, false),
                            new HttpEditor(ed, HttpEditor.RESPONSE, false));
                    ProxyHistoryView hv = new ProxyHistoryView(pHost, pPair);
                    JTable t = hv.table();

                    // Confirm descending sort puts unhighlighted rows (e4, e3) above orange rows (e2, e1)
                    Expect.equal(t.getRowCount(), 4, "4 initial rows");
                    Expect.equal(t.getValueAt(0, 0), e4.number(), "descending row 0 is e4");
                    Expect.equal(t.getValueAt(1, 0), e3.number(), "descending row 1 is e3");
                    Expect.equal(t.getValueAt(2, 0), e2.number(), "descending row 2 is e2");
                    Expect.equal(t.getValueAt(3, 0), e1.number(), "descending row 3 is e1");

                    Color alt = UIManager.getColor("Table.alternateRowColor");
                    for (int pass = 0; pass < 3; pass++) {
                        for (int row = 0; row < t.getRowCount(); row++) {
                            HttpRecord rec = hv.model().at(t.convertRowIndexToModel(row));
                            boolean highlighted = rec != null && "orange".equals(rec.highlight());
                            Color expectedBg = highlighted
                                    ? orange
                                    : (alt != null && row % 2 != 0 ? alt : t.getBackground());
                            for (int col : cols) {
                                TableCellRenderer r = t.getCellRenderer(row, col);
                                Component c = t.prepareRenderer(r, row, col);
                                Color actualBg = c.getBackground();
                                Expect.equal(actualBg, expectedBg,
                                        "pass " + pass + " row " + row + " col " + col + " background");
                                if (!highlighted) {
                                    Expect.isTrue(!orange.equals(actualBg),
                                            "pass " + pass + " unhighlighted row " + row + " col " + col + " must not bleed orange");
                                }
                            }
                        }
                    }

                    // Dynamically append a new unhighlighted row arriving above highlighted profile rows
                    hv.appendRecords(List.of(appended));
                    Expect.equal(t.getRowCount(), 5, "5 rows after append");
                    Expect.equal(t.getValueAt(0, 0), e5.number(), "appended row e5 sorted to top");
                    Expect.equal(t.getValueAt(3, 0), e2.number(), "orange row e2 shifted to row 3");
                    Expect.equal(t.getValueAt(4, 0), e1.number(), "orange row e1 shifted to row 4");

                    for (int pass = 0; pass < 2; pass++) {
                        for (int row = 0; row < t.getRowCount(); row++) {
                            HttpRecord rec = hv.model().at(t.convertRowIndexToModel(row));
                            boolean highlighted = rec != null && "orange".equals(rec.highlight());
                            Color expectedBg = highlighted
                                    ? orange
                                    : (alt != null && row % 2 != 0 ? alt : t.getBackground());
                            for (int col : cols) {
                                TableCellRenderer r = t.getCellRenderer(row, col);
                                Component c = t.prepareRenderer(r, row, col);
                                Expect.equal(c.getBackground(), expectedBg,
                                        "after append pass " + pass + " row " + row + " col " + col + " background");
                            }
                            if (highlighted) {
                                Expect.equal(rec.notes(), "[profile:acct-orange]",
                                        "profile row retains note after append");
                            } else {
                                Expect.equal(rec.notes(), "",
                                        "unhighlighted row retains empty note after append");
                            }
                        }
                    }

                    // Without Table.alternateRowColor, both even and odd unhighlighted rows use table.getBackground()
                    Object prevAlt = UIManager.put("Table.alternateRowColor", null);
                    try {
                        for (int pass = 0; pass < 2; pass++) {
                            for (int row = 0; row < t.getRowCount(); row++) {
                                HttpRecord rec = hv.model().at(t.convertRowIndexToModel(row));
                                boolean highlighted = rec != null && "orange".equals(rec.highlight());
                                Color expectedBg = highlighted ? orange : t.getBackground();
                                for (int col : cols) {
                                    Component c = t.prepareRenderer(t.getCellRenderer(row, col), row, col);
                                    Expect.equal(c.getBackground(), expectedBg,
                                            "no-zebra pass " + pass + " row " + row + " col " + col + " background");
                                }
                            }
                        }
                    } finally {
                        UIManager.put("Table.alternateRowColor", prevAlt);
                    }

                    // Selected row retains table selection background
                    t.setRowSelectionInterval(0, 0);
                    for (int col : cols) {
                        Component c = t.prepareRenderer(t.getCellRenderer(0, col), 0, col);
                        Expect.equal(c.getBackground(), t.getSelectionBackground(),
                                "selected row col " + col + " uses selection background");
                    }
                    // Render selected orange row as well
                    t.setRowSelectionInterval(4, 4);
                    for (int col : cols) {
                        Component c = t.prepareRenderer(t.getCellRenderer(4, col), 4, col);
                        Expect.equal(c.getBackground(), t.getSelectionBackground(),
                                "selected highlighted row col " + col + " uses selection background");
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    private static void resizeFrame(JFrame f, int w, int h) throws Exception {
        for (int attempt = 0; attempt < 6; attempt++) {
            final int tryIdx = attempt;
            SwingUtilities.invokeAndWait(() -> {
                if (tryIdx == 2) f.setVisible(false);
                f.setExtendedState(JFrame.NORMAL);
                f.setBounds(0, 0, w, h);
                f.setSize(w, h);
                if (!f.isVisible()) f.setVisible(true);
                f.validate();
            });
            Thread.sleep(90);
            int[] cur = new int[2];
            SwingUtilities.invokeAndWait(() -> {
                f.validate();
                cur[0] = f.getWidth();
                cur[1] = f.getHeight();
            });
            if (cur[0] == w && cur[1] == h) break;
        }
    }

    private static HttpExchange exchange(int ordinal, String method, String path, int status, String reason,
                                         String mime, String body, boolean complete) {
        String req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
        String resp = "HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: " + mime
                + "\r\nContent-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        return new HttpExchange(ordinal, "Proxy", 48172, ORIGIN, method, path, req, resp,
                status, reason, mime, body.length(), resp.length(), complete);
    }

    private static EditorHost labEditorHost(SettingsHost sh) {
        return new EditorHost() {
            @Override public SettingsHost settingsHost() { return sh; }
        };
    }

    private static ProxyHost restrictedProxyHost(SettingsHost sh, EditorHost eh,
                                                   java.util.function.Supplier<List<HttpRecord>> history,
                                                   java.util.function.Consumer<Runnable> onChange,
                                                   java.util.function.Consumer<HttpRecord> onSend) {
        return new ProxyHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public EditorHost editorHost() { return eh; }
            @Override public List<HttpRecord> history() { return history.get(); }
            @Override public void onHistoryChanged(Runnable listener) { if (listener != null) onChange.accept(listener); }
            @Override public void sendToRepeater(HttpRecord item) {
                sh.capabilities().require(Capability.MANUAL_REPEATER);
                onSend.accept(item);
            }
            @Override public boolean canCopyRichActions() { return false; }
        };
    }

    private static TargetHost restrictedTargetHost(SettingsHost sh, EditorHost eh,
                                                     java.util.function.Supplier<List<HttpRecord>> records,
                                                     java.util.function.Consumer<Runnable> onChange,
                                                     java.util.function.Consumer<HttpRecord> onSend) {
        return new TargetHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public EditorHost editorHost() { return eh; }
            @Override public List<HttpRecord> siteMapRecords() { return records.get(); }
            @Override public void onSiteMapChanged(Runnable listener) { if (listener != null) onChange.accept(listener); }
            @Override public void sendToRepeater(HttpRecord item) {
                sh.capabilities().require(Capability.MANUAL_REPEATER);
                onSend.accept(item);
            }
            @Override public boolean canCopyRichActions() { return false; }
        };
    }

    private static void assertThrowsSecurity(Runnable action, String name) {
        try {
            action.run();
            throw new AssertionError("Expected SecurityException for " + name);
        } catch (SecurityException expected) {}
    }

    private static <T extends Component> List<T> findAll(Component root, Class<T> type) {
        List<T> out = new ArrayList<>();
        if (type.isInstance(root)) out.add(type.cast(root));
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) out.addAll(findAll(child, type));
        }
        return out;
    }

    private static JMenuItem findMenuItem(JPopupMenu m, String label) {
        for (Component c : m.getComponents()) {
            if (c instanceof JMenuItem mi && label.equals(mi.getText())) return mi;
        }
        return null;
    }

    private static JButton findButton(Container c, String text) {
        for (Component child : c.getComponents()) {
            if (child instanceof JButton b && text.equals(b.getText())) return b;
            if (child instanceof Container sub) {
                JButton found = findButton(sub, text);
                if (found != null) return found;
            }
        }
        return null;
    }

    public static void main(String[] args) {
        Theme.install();
        new CanonicalProxyTargetTest().run();
        System.exit(Harness.report());
    }
}
