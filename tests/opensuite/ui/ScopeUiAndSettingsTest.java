package opensuite.ui;

import opensuite.core.HttpService;
import opensuite.core.ProjectOptions;
import opensuite.core.Scope;
import opensuite.core.ScopeJson;
import opensuite.core.SuiteContext;
import opensuite.proxy.ListenersPanel;
import opensuite.proxy.ProxyServer;
import opensuite.proxy.ProxyTool;
import opensuite.target.TargetTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.websocket.WebSocketsPanel;

import javax.swing.AbstractButton;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.TableColumn;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.FontMetrics;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Window;
import java.awt.event.InputEvent;
import java.awt.event.MouseEvent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Verifies Target -> Scope modal Add/Edit flows (simple and advanced modes),
 * absence of inline "New rule:" strips, gear-menu JSON Save/Restore/Load round-trips,
 * malformed JSON fail-closed behavior, and button/column width polish regressions.
 */
public final class ScopeUiAndSettingsTest {

    public void run() {
        Harness.suite("Target scope UI, settings gear menu, and polish");

        Harness.test("inline New rule strips absent and modal Add/Edit + double-click work in simple and advanced modes", () -> {
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            target.init(ctx);
            JFrame[] frameRef = new JFrame[1];
            try {
                SwingUtilities.invokeAndWait(() -> {
                    Component scopeComp = target.tabs()[1].component();
                    JFrame f = new JFrame("Scope UI test");
                    f.setContentPane((Container) scopeComp);
                    f.setBounds(0, 0, 1000, 760);
                    f.setVisible(true);
                    f.validate();
                    frameRef[0] = f;

                    ScopeEditor editor = findOne(scopeComp, ScopeEditor.class);
                    JCheckBox advBox = findCheckBox(editor, "Use advanced scope control");
                    Expect.notNull(advBox, "Use advanced scope control checkbox present");
                    Expect.isFalse(advBox.isSelected(), "starts in simple mode");

                    // 1. No inline "New rule:" strip in simple or advanced mode
                    assertNoInlineEntry(editor, "simple");
                    advBox.doClick();
                    f.validate();
                    assertNoInlineEntry(editor, "advanced");
                    advBox.doClick();
                    f.validate();

                    List<JTable> simpleTables = visibleTables(editor);
                    Expect.equal(simpleTables.size(), 2, "two visible tables in simple mode");
                    JTable incTable = simpleTables.get(0);
                    JTable excTable = simpleTables.get(1);
                    List<JButton> incBtns = buttonsForTable(editor, incTable);
                    List<JButton> excBtns = buttonsForTable(editor, excTable);
                    JButton incAdd = findButton(incBtns, "Add");
                    JButton incEdit = findButton(incBtns, "Edit");
                    JButton excAdd = findButton(excBtns, "Add");

                    // 2. Simple mode Add (include)
                    driveModalDialog("Add to include scope", d -> {
                        JTextField prefix = findOne(d, JTextField.class);
                        JCheckBox subs = findCheckBox(d, "Include subdomains");
                        Expect.notNull(prefix, "prefix field present");
                        Expect.notNull(subs, "subdomains checkbox present");
                        prefix.setText("https://app.example.com/v1");
                        subs.setSelected(true);
                        clickOk(d);
                    }, () -> incAdd.doClick());
                    Expect.equal(ctx.scope().include().size(), 1, "1 include rule added");
                    Expect.equal(ctx.scope().include().get(0).prefix, "https://app.example.com/v1", "prefix stored");
                    Expect.isTrue(ctx.scope().include().get(0).subdomains, "subdomains stored");
                    Expect.equal(incTable.getRowCount(), 1, "include table updated");

                    // 3. Simple mode Edit (include) updates in place
                    incTable.setRowSelectionInterval(0, 0);
                    driveModalDialog("Edit include scope", d -> {
                        JTextField prefix = findOne(d, JTextField.class);
                        JCheckBox subs = findCheckBox(d, "Include subdomains");
                        Expect.equal(prefix.getText(), "https://app.example.com/v1", "edit dialog pre-populated");
                        Expect.isTrue(subs.isSelected(), "subdomains pre-populated");
                        prefix.setText("https://app.example.com/v2");
                        subs.setSelected(false);
                        clickOk(d);
                    }, () -> incEdit.doClick());
                    Expect.equal(ctx.scope().include().size(), 1, "edited in place");
                    Expect.equal(ctx.scope().include().get(0).prefix, "https://app.example.com/v2", "updated prefix");
                    Expect.isFalse(ctx.scope().include().get(0).subdomains, "updated subdomains");

                    // 4. Simple mode Add (exclude) + double-click Edit
                    driveModalDialog("Add to exclude scope", d -> {
                        JTextField prefix = findOne(d, JTextField.class);
                        prefix.setText("https://app.example.com/v2/logout");
                        clickOk(d);
                    }, () -> excAdd.doClick());
                    Expect.equal(ctx.scope().exclude().size(), 1, "1 exclude rule added");
                    Expect.equal(excTable.getRowCount(), 1, "exclude table updated");

                    driveModalDialog("Edit exclude scope", d -> {
                        JTextField prefix = findOne(d, JTextField.class);
                        Expect.equal(prefix.getText(), "https://app.example.com/v2/logout", "double-click pre-populated");
                        prefix.setText("https://app.example.com/v2/admin");
                        clickOk(d);
                    }, () -> doubleClickCell(excTable, 0, 1));
                    Expect.equal(ctx.scope().exclude().size(), 1, "exclude edited in place");
                    Expect.equal(ctx.scope().exclude().get(0).prefix, "https://app.example.com/v2/admin", "updated exclude prefix");

                    // 5. Switch to Advanced mode and verify Add / Edit / double-click
                    advBox.doClick();
                    f.validate();
                    List<JTable> advTables = visibleTables(editor);
                    Expect.equal(advTables.size(), 2, "two visible tables in advanced mode");
                    JTable advIncTable = advTables.get(0);
                    JTable advExcTable = advTables.get(1);
                    List<JButton> advIncBtns = buttonsForTable(editor, advIncTable);
                    JButton advIncAdd = findButton(advIncBtns, "Add");
                    JButton advIncEdit = findButton(advIncBtns, "Edit");

                    driveModalDialog("Add to include scope", d -> {
                        JComboBox<?> proto = findOne(d, JComboBox.class);
                        List<JTextField> fields = findAll(d, JTextField.class);
                        Expect.equal(proto.getItemCount(), 3, "Protocol combo has Any, HTTP, HTTPS");
                        Expect.equal(String.valueOf(proto.getItemAt(0)), "Any", "Protocol Any");
                        Expect.equal(String.valueOf(proto.getItemAt(1)), "HTTP", "Protocol HTTP");
                        Expect.equal(String.valueOf(proto.getItemAt(2)), "HTTPS", "Protocol HTTPS");
                        Expect.equal(fields.size(), 3, "Host, Port, File fields");
                        proto.setSelectedItem("HTTPS");
                        fields.get(0).setText("^api\\.example\\.com$");
                        fields.get(1).setText("^8443$");
                        fields.get(2).setText("^/v2");
                        clickOk(d);
                    }, () -> advIncAdd.doClick());
                    Expect.equal(ctx.scope().include().size(), 2, "advanced rule added");
                    Scope.Rule addedAdv = ctx.scope().include().get(1);
                    Expect.isFalse(addedAdv.isPrefix(), "stored as advanced rule");
                    Expect.equal(addedAdv.protocol, "https", "protocol stored");
                    Expect.equal(addedAdv.host, "^api\\.example\\.com$", "host stored");
                    Expect.equal(addedAdv.port, "^8443$", "port stored");
                    Expect.equal(addedAdv.file, "^/v2", "file stored");

                    // Edit advanced rule via Edit button
                    advIncTable.setRowSelectionInterval(1, 1);
                    driveModalDialog("Edit include scope", d -> {
                        JComboBox<?> proto = findOne(d, JComboBox.class);
                        List<JTextField> fields = findAll(d, JTextField.class);
                        Expect.equal(String.valueOf(proto.getSelectedItem()), "HTTPS", "pre-populated protocol");
                        Expect.equal(fields.get(0).getText(), "^api\\.example\\.com$", "pre-populated host");
                        Expect.equal(fields.get(1).getText(), "^8443$", "pre-populated port");
                        Expect.equal(fields.get(2).getText(), "^/v2", "pre-populated file");
                        fields.get(2).setText("^/v3");
                        clickOk(d);
                    }, () -> advIncEdit.doClick());
                    Expect.equal(ctx.scope().include().size(), 2, "edited in place");
                    Expect.equal(ctx.scope().include().get(1).file, "^/v3", "file updated in place");

                    // Double-click prefix exclude rule in advanced mode -> pre-populates equivalent regex fields
                    driveModalDialog("Edit exclude scope", d -> {
                        JComboBox<?> proto = findOne(d, JComboBox.class);
                        List<JTextField> fields = findAll(d, JTextField.class);
                        Expect.equal(String.valueOf(proto.getSelectedItem()), "HTTPS", "derived protocol");
                        Expect.equal(fields.get(0).getText(), "^app\\.example\\.com$", "derived host");
                        Expect.equal(fields.get(2).getText(), "^/v2/admin", "derived file");
                        fields.get(2).setText("^/v2/internal");
                        clickOk(d);
                    }, () -> doubleClickCell(advExcTable, 0, 2));
                    Expect.equal(ctx.scope().exclude().size(), 1, "exclude updated in place");
                    Expect.isFalse(ctx.scope().exclude().get(0).isPrefix(), "converted to advanced rule");
                    Expect.equal(ctx.scope().exclude().get(0).file, "^/v2/internal", "updated file pattern");
                });
            } catch (Exception e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } finally {
                disposeFrame(frameRef[0]);
            }
        });

        Harness.test("Scope gear menu Save -> Restore defaults -> Load JSON round-trip and malformed JSON protection", () -> {
            Path tempDir = null;
            JFrame[] frameRef = new JFrame[1];
            try {
                tempDir = Files.createTempDirectory("ax-scope-json-test");
                SuiteContext ctx = new SuiteContext();
                TargetTool target = new TargetTool();
                target.init(ctx);

                Scope.Rule inc1 = Scope.Rule.prefix("https://example.com/api", true);
                Scope.Rule inc2 = new Scope.Rule("https", "^admin\\.example\\.org$", "^8443$", "^/manage");
                inc2.enabled = false;
                Scope.Rule exc1 = new Scope.Rule("any", "", "", "logout");
                ctx.scope().include().add(inc1);
                ctx.scope().include().add(inc2);
                ctx.scope().exclude().add(exc1);
                ctx.settings().setBool(ProjectOptions.SCOPE_ADVANCED, true);

                AtomicReference<ScopeEditor> editorRef = new AtomicReference<>();
                SwingUtilities.invokeAndWait(() -> {
                    Component scopeComp = target.tabs()[1].component();
                    JFrame f = new JFrame("Scope gear menu test");
                    f.setContentPane((Container) scopeComp);
                    f.setBounds(0, 0, 1000, 760);
                    f.setVisible(true);
                    f.validate();
                    frameRef[0] = f;
                    editorRef.set(findOne(scopeComp, ScopeEditor.class));
                    JPopupMenu menu = target.scopeGearMenu(null);
                    Expect.equal(menu.getComponentCount(), 3, "gear menu has 3 items");
                    Expect.equal(((JMenuItem) menu.getComponent(0)).getText(), "Restore defaults", "menu item 0");
                    Expect.equal(((JMenuItem) menu.getComponent(1)).getText(), "Load settings", "menu item 1");
                    Expect.equal(((JMenuItem) menu.getComponent(2)).getText(), "Save settings", "menu item 2");
                });

                Path exported = tempDir.resolve("target-scope.json");
                target.saveScopeToFile(exported);
                String json = Files.readString(exported, StandardCharsets.UTF_8);
                Expect.isTrue(json.contains("\"target\"") && json.contains("\"scope\"")
                                && json.contains("\"advanced_mode\": true")
                                && json.contains("\"include\"") && json.contains("\"exclude\"")
                                && json.contains("\"enabled\"") && json.contains("\"protocol\"")
                                && json.contains("\"host\"") && json.contains("\"port\"") && json.contains("\"file\""),
                        "exported JSON contains expected target.scope schema");

                // Click Restore defaults in gear menu
                SwingUtilities.invokeAndWait(() -> {
                    JPopupMenu menu = target.scopeGearMenu(null);
                    ((JMenuItem) menu.getComponent(0)).doClick();
                });
                SwingUtilities.invokeAndWait(() -> {});
                Expect.equal(ctx.scope().include().size(), 0, "include cleared by Restore defaults");
                Expect.equal(ctx.scope().exclude().size(), 0, "exclude cleared by Restore defaults");
                Expect.isFalse(ctx.settings().getBool(ProjectOptions.SCOPE_ADVANCED, false), "advanced_mode reset");
                SwingUtilities.invokeAndWait(() -> {
                    JCheckBox advBox = findCheckBox(editorRef.get(), "Use advanced scope control");
                    Expect.isFalse(advBox.isSelected(), "checkbox unchecked after Restore defaults");
                    List<JTable> tables = visibleTables(editorRef.get());
                    Expect.equal(tables.size(), 2, "two visible tables after Restore defaults");
                    Expect.equal(tables.get(0).getRowCount(), 0, "include table cleared after Restore defaults");
                    Expect.equal(tables.get(1).getRowCount(), 0, "exclude table cleared after Restore defaults");
                });

                // Load back from exported JSON
                target.loadScopeFromFile(exported);
                SwingUtilities.invokeAndWait(() -> {});
                Expect.isTrue(ctx.settings().getBool(ProjectOptions.SCOPE_ADVANCED, false), "advanced_mode restored");
                Expect.equal(ctx.scope().include().size(), 2, "2 include rules restored");
                Expect.equal(ctx.scope().exclude().size(), 1, "1 exclude rule restored");
                Expect.equal(ctx.scope().include().get(0).prefix, "https://example.com/api", "prefix preserved");
                Expect.isTrue(ctx.scope().include().get(0).subdomains, "subdomains preserved");
                Expect.isFalse(ctx.scope().include().get(1).enabled, "disabled flag preserved");
                Expect.equal(ctx.scope().include().get(1).host, "^admin\\.example\\.org$", "host regex preserved");
                Expect.equal(ctx.scope().exclude().get(0).file, "logout", "exclude file regex preserved");
                SwingUtilities.invokeAndWait(() -> {
                    JCheckBox advBox = findCheckBox(editorRef.get(), "Use advanced scope control");
                    Expect.isTrue(advBox.isSelected(), "checkbox re-checked after Load settings");
                    List<JTable> tables = visibleTables(editorRef.get());
                    Expect.equal(tables.size(), 2, "two visible tables after Load settings");
                    Expect.equal(tables.get(0).getRowCount(), 2, "include table shows 2 rows");
                    Expect.equal(tables.get(1).getRowCount(), 1, "exclude table shows 1 row");
                });

                // Standard bug-bounty target.scope JSON format with sibling keys & omitted optional fields
                Path bountyFile = tempDir.resolve("bounty-scope.json");
                Files.writeString(bountyFile, """
                        {
                          "proxy": { "intercept": false },
                          "target": {
                            "filter": { "in_scope_only": true },
                            "scope": {
                              "advanced_mode": true,
                              "include": [
                                {
                                  "enabled": true,
                                  "protocol": "https",
                                  "host": "^(.*\\\\.)?hackerone-target\\\\.example$"
                                }
                              ],
                              "exclude": [
                                {
                                  "enabled": true,
                                  "protocol": "any",
                                  "host": "^out\\\\.hackerone-target\\\\.example$",
                                  "port": "",
                                  "file": "^/logout"
                                }
                              ]
                            }
                          }
                        }
                        """, StandardCharsets.UTF_8);
                target.loadScopeFromFile(bountyFile);
                SwingUtilities.invokeAndWait(() -> {});
                Expect.isTrue(ctx.scope().isInScope(new HttpService("api.hackerone-target.example", 443, true), "/profile"),
                        "bug-bounty scope includes subdomain over https");
                Expect.isFalse(ctx.scope().isInScope(new HttpService("out.hackerone-target.example", 443, true), "/logout"),
                        "bug-bounty scope excludes logout path");

                // Malformed / invalid JSON must reject without corrupting existing scope
                String[] badPayloads = {
                        "",
                        "{not json",
                        "{}",
                        "{\"target\":{}}",
                        "{\"target\":{\"scope\":{\"include\":\"not-array\"}}}",
                        "{\"target\":{\"scope\":{\"include\":[{\"protocol\":\"ftp\",\"host\":\"example.com\"}]}}}",
                        "{\"target\":{\"scope\":{\"include\":[{\"host\":\"[unclosed\"}]}}}",
                        "{\"target\":{\"scope\":{\"include\":[{\"host\":\"(a+)+\"}]}}}",
                        "{\"target\":{\"scope\":{\"include\":[{\"host\":\"example.com\"}]}}} trailing"
                };
                for (int i = 0; i < badPayloads.length; i++) {
                    Path badFile = tempDir.resolve("bad-" + i + ".json");
                    Files.writeString(badFile, badPayloads[i], StandardCharsets.UTF_8);
                    boolean threw = false;
                    try {
                        target.loadScopeFromFile(badFile);
                    } catch (IllegalArgumentException expected) {
                        threw = true;
                    }
                    Expect.isTrue(threw, "malformed JSON #" + i + " rejected");
                    Expect.equal(ctx.scope().include().size(), 1, "existing include rules preserved after bad JSON #" + i);
                    Expect.equal(ctx.scope().exclude().size(), 1, "existing exclude rules preserved after bad JSON #" + i);
                    Expect.isTrue(ctx.settings().getBool(ProjectOptions.SCOPE_ADVANCED, false),
                            "advanced_mode preserved after bad JSON #" + i);
                }
            } catch (Exception e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } finally {
                disposeFrame(frameRef[0]);
                if (tempDir != null) {
                    try {
                        try (var walk = Files.walk(tempDir)) {
                            for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
                        }
                    } catch (Exception ignored) {}
                }
            }
        });

        Harness.test("zero Paste URL, Open browser, Remove, Import/export CA, Support HTTP/2 clipping and zero Open Suite WebSocket text", () -> {
            ThemeProfile savedProfile = Theme.activeProfile();
            JFrame[] frames = new JFrame[2];
            try {
                for (ThemeProfile profile : new ThemeProfile[]{ savedProfile, ThemeProfile.v1Default() }) {
                    SwingUtilities.invokeAndWait(() -> {
                        if (profile != savedProfile) Theme.applyLive(profile);
                        SuiteContext ctx = new SuiteContext();
                        TargetTool target = new TargetTool();
                        target.init(ctx);
                        Component scopeComp = target.tabs()[1].component();
                        ScopeEditor editor = findOne(scopeComp, ScopeEditor.class);

                        // Simple and advanced mode button columns
                        for (int pass = 0; pass < 2; pass++) {
                            if (pass == 1) {
                                JCheckBox adv = findCheckBox(editor, "Use advanced scope control");
                                adv.doClick();
                            }
                            for (JButton b : findAll(editor, JButton.class)) {
                                if (b.getText() == null || b.getText().isBlank()) continue;
                                assertButtonDoesNotClip(b, "ScopeEditor(" + profile.id() + ")");
                            }
                        }

                        // WebSocketsPanel empty state text
                        WebSocketsPanel ws = new WebSocketsPanel(ctx);
                        StringBuilder wsText = new StringBuilder();
                        for (JTextPane tp : findAll(ws, JTextPane.class)) wsText.append(tp.getText()).append('\n');
                        for (JLabel lbl : findAll(ws, JLabel.class)) if (lbl.getText() != null) wsText.append(lbl.getText()).append('\n');
                        String combinedWs = wsText.toString();
                        Expect.isTrue(combinedWs.contains("Axiom Suite's browser"),
                                "WebSockets empty state mentions Axiom Suite's browser (" + profile.id() + ")");
                        Expect.isFalse(combinedWs.contains("Open Suite"),
                                "WebSockets empty state contains zero Open Suite references (" + profile.id() + ")");

                        // Proxy -> Intercept "Open browser" button
                        ProxyServer server;
                        try {
                            server = new ProxyServer(ctx, Path.of(System.getProperty("java.io.tmpdir"), "ax-proxy-ui-polish-test"));
                        } catch (Exception ex) {
                            throw new RuntimeException(ex);
                        }
                        ProxyTool.InterceptPanel intercept = new ProxyTool.InterceptPanel(ctx, server);
                        JButton openBrowser = findButton(findAll(intercept, JButton.class), "Open browser");
                        Expect.notNull(openBrowser, "Open browser button present on Intercept toolbar");
                        assertButtonDoesNotClip(openBrowser, "Intercept(" + profile.id() + ")");

                        // Settings -> Tools -> Proxy ListenersPanel buttons and Support HTTP/2 column
                        ListenersPanel listeners = new ListenersPanel(ctx, server);
                        for (String lbl : new String[]{ "Add", "Edit", "Remove", "Start all", "Stop all",
                                "Export CA (DER)", "Export CA (PEM)", "Import / export CA...", "Rotate CA certificate" }) {
                            JButton btn = findButton(findAll(listeners, JButton.class), lbl);
                            Expect.notNull(btn, "ListenersPanel has button " + lbl);
                            assertButtonDoesNotClip(btn, "ListenersPanel(" + profile.id() + ")");
                        }

                        JFrame lf = new JFrame("Listeners layout test");
                        lf.setLayout(new BorderLayout());
                        lf.add(listeners, BorderLayout.CENTER);
                        lf.setBounds(0, 0, 969, 480);
                        lf.setVisible(true);
                        lf.validate();
                        frames[0] = lf;
                        JTable lt = findOne(listeners, JTable.class);
                        TableColumn http2Col = lt.getColumnModel().getColumn(6);
                        FontMetrics hfm = lt.getTableHeader().getFontMetrics(lt.getTableHeader().getFont());
                        int headerW = hfm.stringWidth("Support HTTP/2");
                        Expect.isTrue(http2Col.getPreferredWidth() >= headerW + 10,
                                "Support HTTP/2 preferredWidth (" + http2Col.getPreferredWidth() + ") >= headerW+10 (" + (headerW + 10) + ") on " + profile.id());
                        Expect.isTrue(http2Col.getWidth() >= headerW + 10,
                                "Support HTTP/2 laid-out width (" + http2Col.getWidth() + ") >= headerW+10 (" + (headerW + 10) + ") on " + profile.id());
                        lf.dispose();
                        frames[0] = null;
                    });
                }
            } catch (Exception e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } finally {
                disposeFrame(frames[0]);
                disposeFrame(frames[1]);
                try {
                    SwingUtilities.invokeAndWait(() -> Theme.applyLive(savedProfile));
                } catch (Exception ignored) {}
            }
        });
    }

    private static void assertNoInlineEntry(ScopeEditor editor, String modeName) {
        for (JLabel l : findAll(editor, JLabel.class)) {
            String t = l.getText();
            Expect.isFalse(t != null && t.toLowerCase(java.util.Locale.ROOT).contains("new rule"),
                    "no inline 'New rule' label in " + modeName + " mode");
        }
        Expect.equal(findAll(editor, JTextField.class).size(), 0, "no inline JTextField in " + modeName + " mode");
        Expect.equal(findAll(editor, JComboBox.class).size(), 0, "no inline JComboBox in " + modeName + " mode");
    }

    private static void assertButtonDoesNotClip(JButton b, String where) {
        FontMetrics fm = b.getFontMetrics(b.getFont());
        Insets in = b.getInsets();
        int textW = fm.stringWidth(b.getText());
        int iconW = b.getIcon() == null ? 0 : b.getIcon().getIconWidth() + b.getIconTextGap();
        int needW = in.left + in.right + iconW + textW;
        int prefW = b.getPreferredSize().width;
        Expect.isTrue(prefW >= needW,
                where + " button '" + b.getText() + "' width " + prefW + " >= required " + needW);
    }

    private static void driveModalDialog(String expectedTitle, Consumer<JDialog> driver, Runnable trigger) {
        final Throwable[] failure = new Throwable[1];
        final int[] ticks = {0};
        final Timer[] timerRef = new Timer[1];
        timerRef[0] = new Timer(15, e -> {
            ticks[0]++;
            for (Window w : Window.getWindows()) {
                if (w instanceof JDialog d && d.isVisible() && expectedTitle.equals(d.getTitle())) {
                    timerRef[0].stop();
                    try {
                        driver.accept(d);
                    } catch (Throwable t) {
                        failure[0] = t;
                        d.dispose();
                    }
                    return;
                }
            }
            if (ticks[0] > 200) {
                timerRef[0].stop();
                failure[0] = new AssertionError("Timed out waiting for modal dialog '" + expectedTitle + "'");
                for (Window w : Window.getWindows()) {
                    if (w instanceof JDialog d && d.isVisible()) d.dispose();
                }
            }
        });
        timerRef[0].setRepeats(true);
        timerRef[0].start();
        trigger.run();
        timerRef[0].stop();
        if (failure[0] != null) {
            if (failure[0] instanceof RuntimeException re) throw re;
            if (failure[0] instanceof Error err) throw err;
            throw new AssertionError(failure[0]);
        }
    }

    private static void clickOk(JDialog d) {
        JButton ok = d.getRootPane().getDefaultButton();
        Expect.notNull(ok, "modal dialog has default OK button");
        ok.doClick();
    }

    private static void doubleClickCell(JTable table, int row, int col) {
        Rectangle rect = table.getCellRect(row, col, true);
        MouseEvent dbl = new MouseEvent(table, MouseEvent.MOUSE_CLICKED, System.currentTimeMillis(),
                InputEvent.BUTTON1_DOWN_MASK, rect.x + 4, rect.y + 4, 2, false, MouseEvent.BUTTON1);
        table.dispatchEvent(dbl);
    }

    private static List<JTable> visibleTables(Container root) {
        List<JTable> out = new ArrayList<>();
        for (JTable t : findAll(root, JTable.class)) {
            if (t.isShowing()) out.add(t);
        }
        return out;
    }

    private static List<JButton> buttonsForTable(Container root, JTable table) {
        Container p = table.getParent();
        while (p != null && p != root) {
            List<JButton> btns = findAll(p, JButton.class);
            if (btns.size() >= 5) return btns;
            p = p.getParent();
        }
        return List.of();
    }

    private static JCheckBox findCheckBox(Container root, String text) {
        for (JCheckBox c : findAll(root, JCheckBox.class)) {
            if (text.equals(c.getText())) return c;
        }
        return null;
    }

    private static JButton findButton(List<JButton> buttons, String text) {
        for (JButton b : buttons) {
            if (text.equals(b.getText())) return b;
        }
        return null;
    }

    private static <T extends Component> T findOne(Component root, Class<T> type) {
        List<T> all = findAll(root, type);
        Expect.isTrue(!all.isEmpty(), "expected at least one " + type.getSimpleName());
        return all.get(0);
    }

    private static <T extends Component> List<T> findAll(Component root, Class<T> type) {
        List<T> out = new ArrayList<>();
        if (type.isInstance(root)) out.add(type.cast(root));
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) out.addAll(findAll(child, type));
        }
        return out;
    }

    private static void disposeFrame(JFrame f) {
        if (f != null) {
            try {
                SwingUtilities.invokeAndWait(f::dispose);
            } catch (Exception ignored) {}
        }
    }

    public static void main(String[] args) {
        Theme.install();
        new ScopeUiAndSettingsTest().run();
        System.exit(Harness.report());
    }
}
