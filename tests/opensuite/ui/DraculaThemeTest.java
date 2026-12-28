package opensuite.ui;

import opensuite.comparer.ComparerTool;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.extensions.ExtensionLoader;
import opensuite.extensions.InstalledPanel;
import opensuite.target.IssueDefinitionsPanel;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.SettingsDialogHost;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.InterfacePages;
import opensuite.ui.settings.SettingsPage;
import opensuite.ui.settings.SidePanelSettings;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JEditorPane;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuBar;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.border.LineBorder;
import javax.swing.plaf.basic.BasicSplitPaneUI;
import javax.swing.table.DefaultTableModel;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import javax.swing.text.html.HTMLDocument;
import javax.swing.text.html.HTMLEditorKit;
import opensuite.ui.api.WorkbenchHost;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifies the built-in "Dracula Nocturne" dark theme preset: exact palette & syntax tokens,
 * dark-surface contrast legibility, live Swing & HTTP/JSON editor updates, one-click profile
 * default activation, and persistence across simulated restarts without disturbing V1 defaults.
 */
public final class DraculaThemeTest {

    public void run() {
        Harness.suite("Dracula Nocturne theme preset");

        Harness.test("Dracula Nocturne built-in profile carries all 54 tokens and passes contrast checks", () -> {
            ThemeProfile dracula = ThemeProfile.draculaNocturne();
            Expect.equal(dracula.id(), ThemeProfile.DRACULA_NOCTURNE_ID, "built-in id");
            Expect.equal(dracula.name(), "Dracula Nocturne", "built-in display name");
            Expect.isTrue(dracula.isDark(), "Dracula Nocturne is a dark theme");
            Expect.isTrue(ThemeProfile.isBuiltinId(dracula.id()), "recognized as built-in id");
            Expect.equal(dracula.hexColors().size(), 54, "all 54 tokens defined");

            // Exact requested Dracula Nocturne palette & syntax tokens
            Expect.equal(dracula.hex(ThemeProfile.T_CHROME), "#191A21", "deepest chrome");
            Expect.equal(dracula.hex(ThemeProfile.T_CONTENT), "#21222C", "secondary surface / content");
            Expect.equal(dracula.hex(ThemeProfile.T_BG), "#282A36", "base background");
            Expect.equal(dracula.hex(ThemeProfile.T_SURFACE), "#343746", "elevated/toolbar surface");
            Expect.equal(dracula.hex(ThemeProfile.T_FIELD_BG), "#343746", "input surface");
            Expect.equal(dracula.hex(ThemeProfile.T_SURFACE_2), "#424450", "hover/lighter surface");
            Expect.equal(dracula.hex(ThemeProfile.T_ACCENT_LIGHT), "#44475A", "selection highlight");
            Expect.equal(dracula.hex(ThemeProfile.T_CURRENT_LINE), "#44475A", "current line");
            Expect.equal(dracula.hex(ThemeProfile.T_MUTED), "#6272A4", "muted text");
            Expect.equal(dracula.hex(ThemeProfile.T_BORDER), "#6272A4", "borders");
            Expect.equal(dracula.hex(ThemeProfile.T_TEXT), "#F8F8F2", "primary foreground");
            Expect.equal(dracula.hex(ThemeProfile.T_ACCENT), "#BD93F9", "primary accent");
            Expect.equal(dracula.hex(ThemeProfile.T_OK), "#50FA7B", "green accent");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_NAME), "#8BE9FD", "cyan header/key accent");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_KEY), "#8BE9FD", "cyan code key");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_STRING), "#F1FA8C", "yellow string accent");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_PARAM), "#FFB86C", "orange param accent");
            Expect.equal(dracula.hex(ThemeProfile.T_ERROR_RED), "#FF5555", "red error accent");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_TAG), "#FF79C6", "pink tag accent");
            Expect.equal(dracula.hex(ThemeProfile.T_CODE_START), "#FF79C6", "pink start line accent");
            Expect.equal(dracula.hex(ThemeProfile.T_SEV_HIGH), "#FF5555", "high severity red");
            Expect.equal(dracula.hex(ThemeProfile.T_SEV_MEDIUM), "#FFB86C", "medium severity orange");
            Expect.equal(dracula.hex(ThemeProfile.T_SEV_LOW), "#8BE9FD", "low severity cyan");
            Expect.equal(dracula.hex(ThemeProfile.T_SEV_INFO), "#6272A4", "info severity muted");

            // Registered alongside existing presets without removing them
            Map<String, ThemeProfile> builtins = ThemeManager.builtins();
            Expect.isTrue(builtins.containsKey("light"), "Classic Light preserved");
            Expect.isTrue(builtins.containsKey("dark"), "Classic Dark preserved");
            Expect.isTrue(builtins.containsKey("slate-teal"), "Slate Teal preserved");
            Expect.isTrue(builtins.containsKey(ThemeProfile.V1_DEFAULT_ID), "Slate Teal V1 default preserved");
            Expect.isTrue(builtins.containsKey(ThemeProfile.DRACULA_NOCTURNE_ID), "Dracula Nocturne registered");

            // Contrast legibility on dark surfaces
            List<String> warnings = ThemeManager.checkContrastWarnings(dracula);
            Expect.equal(String.join("; ", warnings), "", "zero contrast warnings on Dracula Nocturne");
            Expect.isTrue(ThemeManager.contrastRatio(dracula.color(ThemeProfile.T_TEXT), dracula.color(ThemeProfile.T_BG)) >= 10.0,
                    "foreground on base background >= 10:1");
            Expect.isTrue(ThemeManager.contrastRatio(dracula.color(ThemeProfile.T_TEXT), dracula.color(ThemeProfile.T_CONTENT)) >= 10.0,
                    "foreground on content surface >= 10:1");
            Expect.isTrue(ThemeManager.contrastRatio(dracula.color(ThemeProfile.T_TEXT), dracula.color(ThemeProfile.T_ACCENT_LIGHT)) >= 4.5,
                    "foreground on selection >= 4.5:1");
            Expect.isTrue(ThemeManager.contrastRatio(dracula.color(ThemeProfile.T_ON_ACCENT), dracula.color(ThemeProfile.T_ACCENT)) >= 4.5,
                    "button text on Dracula purple accent >= 4.5:1");
            Expect.isTrue(ThemeManager.contrastRatio(dracula.color(ThemeProfile.T_MUTED), dracula.color(ThemeProfile.T_CONTENT)) >= 3.0,
                    "muted text on content surface >= 3.0:1");
        });

        Harness.test("Dracula Nocturne updates live Swing components and HTTP/JSON syntax highlighting", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            JFrame[] frameRef = new JFrame[1];
            try {
                MessageEditor[] edRef = new MessageEditor[1];
                JTable[] tableRef = new JTable[1];
                JTabbedPane[] tabsRef = new JTabbedPane[1];
                JButton[] primaryRef = new JButton[1];

                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);
                    MessageEditor ed = new MessageEditor(ctx, MessageEditor.RESPONSE, false);
                    ed.openInspector();
                    ed.setMessage(new HttpService("dracula.test", 443, true), new HttpMessage(Bytes.bytes(
                            "HTTP/1.1 200 OK\r\n"
                                    + "Content-Type: application/json\r\n"
                                    + "X-Theme: dracula\r\n\r\n"
                                    + "{\"token\":\"secret\",\"count\":42}")));
                    DefaultTableModel model = new DefaultTableModel(new Object[]{"Host", "Path"}, 0);
                    model.addRow(new Object[]{"dracula.test", "/api"});
                    JTable t = new JTable(model);
                    Ui.styleTable(t);
                    t.setRowSelectionInterval(0, 0);

                    JTabbedPane tabs = new JTabbedPane();
                    tabs.addTab("Target", t);
                    tabs.addTab("Message", ed);

                    JButton primary = Ui.primaryButton("Scan", "primary");

                    JPanel root = new JPanel(new java.awt.BorderLayout());
                    root.add(primary, java.awt.BorderLayout.NORTH);
                    root.add(tabs, java.awt.BorderLayout.CENTER);

                    JFrame f = new JFrame("Dracula live switch check");
                    f.setContentPane(root);
                    f.setBounds(0, 0, 900, 650);
                    f.setVisible(true);
                    f.validate();

                    frameRef[0] = f;
                    edRef[0] = ed;
                    tableRef[0] = t;
                    tabsRef[0] = tabs;
                    primaryRef[0] = primary;
                });

                onEdt(() -> ThemeManager.apply(ThemeProfile.draculaNocturne(), s));

                onEdt(() -> {
                    Expect.isTrue(Theme.dark, "Theme.dark active");
                    Expect.equal(Theme.hex(Theme.BG), "#282A36", "live Theme.BG");
                    Expect.equal(Theme.hex(Theme.CONTENT), "#21222C", "live Theme.CONTENT");
                    Expect.equal(Theme.hex(Theme.TEXT), "#F8F8F2", "live Theme.TEXT");
                    Expect.equal(Theme.hex(Theme.ACCENT), "#BD93F9", "live Theme.ACCENT");
                    Expect.equal(Theme.hex(Theme.ACCENT_LIGHT), "#44475A", "live Theme.ACCENT_LIGHT");
                    Expect.equal(Theme.hex(Theme.CODE_NAME), "#8BE9FD", "live Theme.CODE_NAME");
                    Expect.equal(Theme.hex(Theme.CODE_STRING), "#F1FA8C", "live Theme.CODE_STRING");
                    Expect.equal(Theme.hex(Theme.CODE_NUMBER), "#BD93F9", "live Theme.CODE_NUMBER");

                    Expect.equal(tableRef[0].getBackground(), new Color(0x21, 0x22, 0x2C), "JTable background updated");
                    Expect.equal(tableRef[0].getSelectionBackground(), new Color(0x44, 0x47, 0x5A), "JTable selection updated");
                    Expect.equal(tableRef[0].getForeground(), new Color(0xF8, 0xF8, 0xF2), "JTable foreground updated");

                    JTextPane pane = edRef[0].prettyPane();
                    Expect.equal(pane.getBackground(), new Color(0x21, 0x22, 0x2C), "prettyPane bg updated");
                    Expect.equal(pane.getForeground(), new Color(0xF8, 0xF8, 0xF2), "prettyPane fg updated");
                    Expect.equal(pane.getSelectionColor(), new Color(0x44, 0x47, 0x5A), "prettyPane selection updated");

                    StyledDocument doc = pane.getStyledDocument();
                    String text = textOf(doc);
                    int hdrPos = text.indexOf("X-Theme:");
                    int keyPos = text.indexOf("\"token\"") + 1;
                    int strPos = text.indexOf("\"secret\"") + 1;
                    int numPos = text.indexOf("42");
                    Expect.equal(StyleConstants.getForeground(doc.getCharacterElement(hdrPos).getAttributes()),
                            new Color(0x8B, 0xE9, 0xFD), "HTTP header colored cyan");
                    Expect.equal(StyleConstants.getForeground(doc.getCharacterElement(keyPos).getAttributes()),
                            new Color(0x8B, 0xE9, 0xFD), "JSON key colored cyan");
                    Expect.equal(StyleConstants.getForeground(doc.getCharacterElement(strPos).getAttributes()),
                            new Color(0xF1, 0xFA, 0x8C), "JSON string colored yellow");
                    Expect.equal(StyleConstants.getForeground(doc.getCharacterElement(numPos).getAttributes()),
                            new Color(0xBD, 0x93, 0xF9), "JSON number colored purple");
                });
            } finally {
                if (frameRef[0] != null) {
                    onEdt(() -> {
                        Theme.unbindSubtree(frameRef[0]);
                        frameRef[0].dispose();
                    });
                }
                onEdt(() -> ThemeManager.apply(prevProfile));
                restoreUi(s, prior);
            }
        });

        Harness.test("one-click activation on Appearance & Display pages persists Dracula Nocturne across restarts", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            Path tempDir = null;
            try {
                tempDir = Files.createTempDirectory("ax-dracula-persist-test");
                final Path dir = tempDir;

                ThemeManager.apply(ThemeProfile.light(), s);

                // 1. One-click quick activation on AppearancePage
                AppearancePage[] pageRef = new AppearancePage[1];
                onEdt(() -> pageRef[0] = new AppearancePage(ctx, dir));
                onEdt(() -> {
                    JButton draculaBtn = findButton(pageRef[0], "Dracula Nocturne");
                    Expect.notNull(draculaBtn, "AppearancePage exposes one-click Dracula Nocturne button");
                    draculaBtn.doClick();
                });

                Expect.equal(ThemeManager.activeProfile().id(), ThemeProfile.DRACULA_NOCTURNE_ID,
                        "active profile is Dracula Nocturne after one-click");
                Expect.equal(pageRef[0].committedProfile().id(), ThemeProfile.DRACULA_NOCTURNE_ID,
                        "committed profile updated immediately");
                Expect.isFalse(pageRef[0].isDirty(), "no uncommitted draft left behind");
                Expect.equal(s.get("ui.theme.profileId", ""), ThemeProfile.DRACULA_NOCTURNE_ID,
                        "profileId persisted in Settings");
                Expect.equal(s.get("ui.accent", ""), "#BD93F9", "Dracula purple accent persisted");

                // 2. Restart resolution via savedProfile and resolveV1StartupProfile
                ThemeProfile restartedDesktop = ThemeManager.savedProfile(s);
                Expect.notNull(restartedDesktop, "savedProfile resolves Dracula Nocturne");
                Expect.equal(restartedDesktop.id(), ThemeProfile.DRACULA_NOCTURNE_ID, "savedProfile id");
                Expect.equal(restartedDesktop.hex(ThemeProfile.T_BG), "#282A36", "savedProfile bg");

                ThemeProfile restartedV1 = ThemeManager.resolveV1StartupProfile(s, dir);
                Expect.equal(restartedV1.id(), ThemeProfile.DRACULA_NOCTURNE_ID, "V1 startup resolves saved Dracula Nocturne");
                Expect.equal(restartedV1.hex(ThemeProfile.T_ACCENT), "#BD93F9", "V1 startup accent");

                // Fresh empty Settings (with no saved theme keys) still defaults V1 startup to slate-teal-v1
                for (String k : ThemeManager.ALLOWED_SETTING_KEYS) s.remove(k);
                ThemeProfile freshV1 = ThemeManager.resolveV1StartupProfile(new Settings(), dir);
                Expect.equal(freshV1.id(), ThemeProfile.V1_DEFAULT_ID, "fresh V1 default remains slate-teal-v1");

                // 3. Display pages (SidePanelSettings & InterfacePages) expose Dracula Nocturne radio and activate cleanly
                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                onEdt(() -> {
                    SettingsPage labDisplay = SidePanelSettings.display(
                            SettingsHost.of(s, CapabilitySet.laboratory()), () -> {});
                    JRadioButton draculaRadio = findRadio(labDisplay, "Dracula Nocturne");
                    Expect.notNull(draculaRadio, "SidePanelSettings.display has Dracula Nocturne radio");
                    Expect.isFalse(draculaRadio.isSelected(), "unchecked while Light active");
                    draculaRadio.doClick();
                    Expect.equal(ThemeManager.activeProfile().id(), ThemeProfile.DRACULA_NOCTURNE_ID,
                            "clicking Dracula Nocturne radio in SidePanelSettings activates it");
                });

                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                onEdt(() -> {
                    SettingsPage desktopDisplay = InterfacePages.display(ctx, null);
                    JRadioButton draculaRadio = findRadio(desktopDisplay, "Dracula Nocturne");
                    Expect.notNull(draculaRadio, "InterfacePages.display has Dracula Nocturne radio");
                    draculaRadio.doClick();
                    Expect.equal(ThemeManager.activeProfile().id(), ThemeProfile.DRACULA_NOCTURNE_ID,
                            "clicking Dracula Nocturne radio in InterfacePages activates it");
                    Expect.equal(s.get("ui.theme.profileId", ""), ThemeProfile.DRACULA_NOCTURNE_ID,
                            "InterfacePages persisted Dracula Nocturne profileId");
                });
            } catch (IOException ex) {
                throw new AssertionError(ex);
            } finally {
                onEdt(() -> ThemeManager.apply(prevProfile));
                restoreUi(s, prior);
                deleteTree(tempDir);
            }
        });

        Harness.test("live switch from Light to Dracula Nocturne eliminates white bleed across all tools, drawers, HTML panes, and title bar", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            JFrame[] frameRef = new JFrame[1];
            try {
                IssueDefinitionsPanel[] defsRef = new IssueDefinitionsPanel[1];
                ComparerTool[] comparerRef = new ComparerTool[1];
                InstalledPanel[] installedRef = new InstalledPanel[1];
                AlertsPanel[] alertsRef = new AlertsPanel[1];
                IssuesPanel[] issuesRef = new IssuesPanel[1];
                JMenuBar[] menuRef = new JMenuBar[1];

                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);

                    // Verify TokenColor tagging on core palette constants in Light mode
                    Expect.isTrue(Theme.BG instanceof Theme.TokenColor, "Theme.BG is TokenColor");
                    Expect.isTrue(Theme.BORDER instanceof Theme.TokenColor, "Theme.BORDER is TokenColor");
                    Expect.isTrue(Theme.ON_ACCENT instanceof Theme.TokenColor, "Theme.ON_ACCENT is TokenColor");

                    IssueDefinitionsPanel defs = new IssueDefinitionsPanel();
                    ComparerTool comparer = new ComparerTool();
                    ToolHost extHost = new ToolHost() {
                        @Override public void toolAdded(ToolModule m) {}
                        @Override public void toolRemoved(ToolModule m) {}
                    };
                    InstalledPanel installed = new InstalledPanel(new ExtensionLoader(ctx, extHost, null));

                    // Pre-populate HTML text before switching live, mimicking an opened tab
                    JTextPane defHtml = findFirst(defs, JTextPane.class);
                    Expect.notNull(defHtml, "IssueDefinitionsPanel HTML pane");
                    defHtml.setText("<html><body style='font-family:sans-serif'><i>Scan engine (ZAP) not installed.</i></body></html>");

                    // Construct detached drawers (as SuiteFrame does before toggleBottom mounts them)
                    AlertsPanel alerts = new AlertsPanel(ctx);
                    IssuesPanel issues = new IssuesPanel(ctx);

                    JTabbedPane tabs = new JTabbedPane();
                    tabs.addTab("Issues", defs);
                    tabs.addTab("Comparer", comparer.tabs()[0].component());
                    tabs.addTab("Installed", installed);

                    JMenuBar menuBar = new JMenuBar();
                    menuBar.add(new JMenu("Axiom Suite"));

                    JFrame f = new JFrame("Dracula complete live audit");
                    TitleBar.install(f, menuBar);
                    f.getContentPane().add(tabs, java.awt.BorderLayout.CENTER);
                    f.setBounds(0, 0, 1000, 700);
                    f.setVisible(true);
                    f.validate();

                    frameRef[0] = f;
                    defsRef[0] = defs;
                    comparerRef[0] = comparer;
                    installedRef[0] = installed;
                    alertsRef[0] = alerts;
                    issuesRef[0] = issues;
                    menuRef[0] = menuBar;
                });

                // Live-switch from Classic Light to Dracula Nocturne while drawers remain detached
                onEdt(() -> ThemeManager.apply(ThemeProfile.draculaNocturne(), s));

                onEdt(() -> {
                    // 1. IssueDefinitionsPanel: background, HTML pane, custom 3-hairline JSplitPane
                    Expect.equal(Theme.hex(defsRef[0].getBackground()), "#282A36", "IssueDefinitionsPanel bg updated");
                    JTextPane defHtml = findFirst(defsRef[0], JTextPane.class);
                    Expect.notNull(defHtml, "IssueDefinitionsPanel HTML pane present");
                    Expect.equal(Theme.hex(defHtml.getBackground()), "#282A36", "IssueDefinitionsPanel HTML pane bg");
                    Expect.equal(Theme.hex(defHtml.getForeground()), "#F8F8F2", "IssueDefinitionsPanel HTML pane fg");
                    if (defHtml.getDocument() instanceof HTMLDocument htmlDoc) {
                        javax.swing.text.AttributeSet bodyStyle = htmlDoc.getStyleSheet().getStyle("body");
                        Expect.notNull(bodyStyle, "HTML body style present");
                    }
                    // Paint defHtml directly to confirm HTMLEditorKit actually paints Dracula #282A36 background, not white
                    BufferedImage htmlImg = new BufferedImage(320, 80, BufferedImage.TYPE_INT_ARGB);
                    Graphics2D hg = htmlImg.createGraphics();
                    defHtml.setSize(320, 80);
                    defHtml.paint(hg);
                    hg.dispose();
                    Expect.equal(Theme.hex(new Color(htmlImg.getRGB(2, 2), true)), "#282A36",
                            "IssueDefinitionsPanel HTML pane paints Dracula #282A36 background");
                    JSplitPane defSplit = findFirst(defsRef[0], JSplitPane.class);
                    Expect.notNull(defSplit, "IssueDefinitionsPanel split pane");
                    Expect.isTrue(defSplit.getUI() instanceof BasicSplitPaneUI, "split UI kept custom BasicSplitPaneUI");
                    Expect.isFalse(defSplit.getUI() instanceof opensuite.ui.theme.FlatSplitPaneUI,
                            "split UI not overwritten by FlatSplitPaneUI");
                    Expect.equal(defSplit.getDividerSize(), 10, "3-hairline divider size preserved");
                    assertNoLightBleed(defsRef[0], "IssueDefinitionsPanel");

                    // 2. ComparerTool
                    JComponent comparerRoot = comparerRef[0].tabs()[0].component();
                    Expect.equal(Theme.hex(comparerRoot.getBackground()), "#282A36", "ComparerTool root bg updated");
                    assertNoLightBleed(comparerRoot, "ComparerTool");

                    // 3. InstalledPanel
                    Expect.equal(Theme.hex(installedRef[0].getBackground()), "#282A36", "InstalledPanel bg updated");
                    JTabbedPane extDetailTabs = findFirst(installedRef[0], JTabbedPane.class);
                    Expect.notNull(extDetailTabs, "InstalledPanel detail tabs");
                    Object ul = extDetailTabs.getClientProperty(opensuite.ui.theme.FlatTabbedPaneUI.UNDERLINE);
                    Expect.isTrue(ul instanceof Color, "UNDERLINE client property is a Color");
                    Expect.equal(Theme.hex(Theme.resolve((Color) ul)), "#6272A4", "UNDERLINE resolves live to Dracula muted");
                    assertNoLightBleed(installedRef[0], "InstalledPanel");

                    // 4. TitleBar & merged JMenuBar
                    TitleBar tb = findFirst(frameRef[0].getContentPane(), TitleBar.class);
                    Expect.notNull(tb, "TitleBar installed");
                    Expect.equal(Theme.hex(tb.getBackground()), "#191A21", "TitleBar uses Dracula chrome #191A21");
                    Expect.isFalse(menuRef[0].isOpaque(), "merged JMenuBar stays non-opaque");
                    if (frameRef[0].getRootPane().getBorder() instanceof LineBorder lb) {
                        Expect.equal(Theme.hex(Theme.resolve(lb.getLineColor())), "#6272A4", "TitleBar root border updated");
                    }

                    // 5. Detached drawers synced via Theme.syncSubtree (as WorkbenchShell.toggleBottom does)
                    Theme.syncSubtree(alertsRef[0]);
                    Theme.syncSubtree(issuesRef[0]);
                    assertNoLightBleed(alertsRef[0], "AlertsPanel (Event log)");
                    assertNoLightBleed(issuesRef[0], "IssuesPanel (All issues)");
                    JTextField issueSearch = findFirst(issuesRef[0], JTextField.class);
                    Expect.notNull(issueSearch, "IssuesPanel search field");
                    Expect.equal(Theme.hex(issueSearch.getBackground()), "#343746", "IssuesPanel search field updated");

                    // 6. Severity/accent contrast checks in Dracula Nocturne
                    Expect.isTrue(ThemeManager.contrastRatio(Ui.contrastTextOn(Theme.SEV_LOW), Theme.SEV_LOW) >= 4.5,
                            "contrastTextOn(SEV_LOW) >= 4.5:1");
                    Expect.isTrue(ThemeManager.contrastRatio(Ui.contrastTextOn(Theme.SEV_MEDIUM), Theme.SEV_MEDIUM) >= 4.5,
                            "contrastTextOn(SEV_MEDIUM) >= 4.5:1");
                    Expect.isTrue(ThemeManager.contrastRatio(Theme.ON_ACCENT, Theme.CONTROL) >= 4.5,
                            "ON_ACCENT on CONTROL >= 4.5:1");
                });
            } finally {
                if (frameRef[0] != null) {
                    onEdt(() -> {
                        Theme.unbindSubtree(frameRef[0]);
                        frameRef[0].dispose();
                    });
                }
                onEdt(() -> ThemeManager.apply(prevProfile));
                restoreUi(s, prior);
            }
        });

        Harness.test("htmlKit isolation prevents dark background bleed on JLabel links; disabled buttons stay legible and Desktop badge stays hidden", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            JFrame[] frameRef = new JFrame[1];
            try {
                // 1. Call Theme.htmlKit() in Dracula Nocturne, switch back to Light, paint HTML JLabel link
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.draculaNocturne(), s);
                    Theme.htmlKit();
                    ThemeManager.apply(ThemeProfile.light(), s);

                    JLabel link = new JLabel("<html><u>https://example.test/link</u></html>");
                    link.setForeground(Theme.ACCENT);
                    link.setSize(220, 28);
                    BufferedImage img = new BufferedImage(220, 28, BufferedImage.TYPE_INT_ARGB);
                    Graphics2D g2 = img.createGraphics();
                    g2.setColor(Theme.BG);
                    g2.fillRect(0, 0, 220, 28);
                    link.paint(g2);
                    g2.dispose();
                    int draculaRgbCount = 0;
                    for (int y = 0; y < 28; y++) {
                        for (int x = 0; x < 220; x++) {
                            if ((img.getRGB(x, y) & 0xFFFFFF) == 0x282A36) draculaRgbCount++;
                        }
                    }
                    Expect.equal(draculaRgbCount, 0, "HTML JLabel link has zero Dracula #282A36 background bleed in Light mode");
                });

                // 2. Disabled Forward / primary button in Dracula Nocturne paints legible text on #343746 surface
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.draculaNocturne(), s);
                    JButton disabledPrimary = Ui.primaryButton("Forward", "Forward");
                    disabledPrimary.setEnabled(false);
                    disabledPrimary.setSize(120, 28);
                    BufferedImage btnImg = new BufferedImage(120, 28, BufferedImage.TYPE_INT_ARGB);
                    Graphics2D bg2 = btnImg.createGraphics();
                    bg2.setColor(Theme.SURFACE);
                    bg2.fillRect(0, 0, 120, 28);
                    disabledPrimary.paint(bg2);
                    bg2.dispose();
                    int surfaceRgb = Theme.SURFACE.getRGB() & 0xFFFFFF;
                    int borderRgb = Theme.BORDER.getRGB() & 0xFFFFFF;
                    int textPixels = 0;
                    for (int y = 4; y < 24; y++) {
                        for (int x = 10; x < 110; x++) {
                            int px = btnImg.getRGB(x, y) & 0xFFFFFF;
                            if (px != surfaceRgb && px != borderRgb) textPixels++;
                        }
                    }
                    Expect.isTrue(textPixels > 15, "disabled primary/Forward button draws legible foreground pixels on #343746");
                });

                // 3. Desktop execution profile keeps profileBadgeLabel hidden and unmounted in status bar
                onEdt(() -> {
                    SettingsHost sh = SettingsHost.of(s, CapabilitySet.all());
                    SettingsDialogHost sdh = new SettingsDialogHost() {
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public List<PageSpec> pages() { return List.of(); }
                    };
                    WorkbenchHost desktopHost = new WorkbenchHost() {
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public SettingsDialogHost settingsDialogHost() { return sdh; }
                        @Override public ExecutionProfile executionProfile() { return ExecutionProfile.DESKTOP; }
                        @Override public String applicationBrand() { return "Axiom Suite"; }
                        @Override public String windowTitle() { return "Axiom Suite"; }
                        @Override public List<ToolDescriptor> tools() { return List.of(); }
                    };
                    WorkbenchShell shell = new WorkbenchShell(desktopHost);
                    frameRef[0] = shell;
                    Expect.equal(shell.profileBadgeLabel().getText(), "Desktop", "metadata preserved");
                    Expect.isFalse(shell.profileBadgeLabel().isVisible(), "Desktop badge hidden in status bar");
                    Expect.isTrue(shell.profileBadgeLabel().getParent() == null, "Desktop badge not mounted in status bar");
                });
            } finally {
                if (frameRef[0] != null) {
                    onEdt(() -> frameRef[0].dispose());
                }
                onEdt(() -> ThemeManager.apply(prevProfile));
                restoreUi(s, prior);
            }
        });

        Harness.test("HttpEditor keeps full width on live switch, Inspector tables fill width, start lines use CODE_START, and submenus match BG", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            JFrame[] frameRef = new JFrame[1];
            try {
                MessageEditor[] reqRef = new MessageEditor[1];
                MessageEditor[] respRef = new MessageEditor[1];

                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);
                    MessageEditor reqEd = new MessageEditor(ctx, MessageEditor.REQUEST, true);
                    reqEd.setMessage(new HttpService("example.test", 443, true), new HttpMessage(Bytes.bytes(
                            "GET /downloads?name=1 HTTP/2\r\nHost: example.test\r\n\r\n")));
                    MessageEditor respEd = new MessageEditor(ctx, MessageEditor.RESPONSE, false);
                    respEd.openInspector();
                    respEd.expandInspectorAll(true);
                    respEd.setMessage(
                            new HttpService("example.test", 443, true),
                            new HttpMessage(Bytes.bytes("HTTP/2 200\r\nContent-Type: text/plain\r\n\r\nok")),
                            new HttpMessage(Bytes.bytes("GET /downloads?name=1 HTTP/2\r\nHost: example.test\r\n\r\n")));

                    JPanel split = new JPanel(new java.awt.GridLayout(1, 2));
                    split.add(reqEd);
                    split.add(respEd);
                    JFrame f = new JFrame("Editor polish check");
                    f.setContentPane(split);
                    f.setBounds(0, 0, 1280, 720);
                    f.setVisible(true);
                    f.validate();
                    f.getContentPane().doLayout();
                    reqRef[0] = reqEd;
                    respRef[0] = respEd;
                    frameRef[0] = f;
                });

                onEdt(() -> ThemeManager.apply(ThemeProfile.draculaNocturne(), s));

                onEdt(() -> {
                    frameRef[0].validate();
                    frameRef[0].getContentPane().doLayout();

                    // 1. PrettyPane viewport reaches full JTabbedPane width (no right-side reserve block)
                    JTabbedPane reqTabs = (JTabbedPane) SwingUtilities.getAncestorOfClass(JTabbedPane.class, reqRef[0].prettyPane());
                    javax.swing.JScrollPane reqScroll = (javax.swing.JScrollPane) SwingUtilities.getAncestorOfClass(
                            javax.swing.JScrollPane.class, reqRef[0].prettyPane());
                    Expect.notNull(reqTabs, "req tabs");
                    Expect.notNull(reqScroll, "req scroll");
                    Expect.isTrue(reqScroll.getWidth() >= reqTabs.getWidth() - 4,
                            "request editor scroll fills full tabbed pane width after live switch (scroll="
                                    + reqScroll.getWidth() + ", tabs=" + reqTabs.getWidth() + ")");

                    // 2. Request & response start lines use CODE_START (#FF79C6), query separators stay CODE_TEXT (#F8F8F2),
                    //    and query params use CODE_PARAM (#FFB86C) across any HTTP method
                    StyledDocument reqDoc = reqRef[0].prettyPane().getStyledDocument();
                    String reqText = textOf(reqDoc);
                    int getPos = reqText.indexOf("GET");
                    int qPos = reqText.indexOf('?');
                    int namePos = reqText.indexOf("name=");
                    int eqPos = reqText.indexOf('=');
                    int h2Pos = reqText.indexOf("HTTP/2");
                    Expect.equal(StyleConstants.getForeground(reqDoc.getCharacterElement(getPos).getAttributes()),
                            new Color(0xFF, 0x79, 0xC6), "GET colored CODE_START pink");
                    Expect.equal(StyleConstants.getForeground(reqDoc.getCharacterElement(qPos).getAttributes()),
                            new Color(0xF8, 0xF8, 0xF2), "query '?' stays CODE_TEXT");
                    Expect.equal(StyleConstants.getForeground(reqDoc.getCharacterElement(namePos).getAttributes()),
                            new Color(0xFF, 0xB8, 0x6C), "query param colored CODE_PARAM orange");
                    Expect.equal(StyleConstants.getForeground(reqDoc.getCharacterElement(eqPos).getAttributes()),
                            new Color(0xF8, 0xF8, 0xF2), "query '=' stays CODE_TEXT");
                    Expect.equal(StyleConstants.getForeground(reqDoc.getCharacterElement(h2Pos).getAttributes()),
                            new Color(0xFF, 0x79, 0xC6), "request HTTP/2 colored CODE_START pink");

                    reqRef[0].setMessage(new HttpService("example.test", 443, true), new HttpMessage(Bytes.bytes(
                            "POST /submit HTTP/1.1\r\nHost: example.test\r\n\r\n")));
                    StyledDocument postDoc = reqRef[0].prettyPane().getStyledDocument();
                    int postPos = textOf(postDoc).indexOf("POST");
                    Expect.equal(StyleConstants.getForeground(postDoc.getCharacterElement(postPos).getAttributes()),
                            new Color(0xFF, 0x79, 0xC6), "POST start line dynamically uses CODE_START pink");

                    StyledDocument respDoc = respRef[0].prettyPane().getStyledDocument();
                    int respStartPos = textOf(respDoc).indexOf("HTTP/2 200");
                    Expect.equal(StyleConstants.getForeground(respDoc.getCharacterElement(respStartPos).getAttributes()),
                            new Color(0xFF, 0x79, 0xC6), "response status line HTTP/2 200 colored CODE_START pink");

                    // 3. Inspector tables use AUTO_RESIZE_SUBSEQUENT_COLUMNS to eliminate dead space on right
                    JTable inspectorTable = findInspectorTable(respRef[0]);
                    Expect.notNull(inspectorTable, "Inspector JTable present");
                    Expect.equal(inspectorTable.getAutoResizeMode(), JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS,
                            "Inspector table auto-resizes columns to full width");
                    Expect.equal(inspectorTable.getColumnModel().getColumn(2).getMaxWidth(), 22,
                            "Inspector action column pinned at 22px");

                    // 4. Submenu JMenu in JPopupMenu paints BG (#282A36) with visible text,
                    //    and top-level JMenu in JMenuBar paints CHROME (#191A21) with visible text
                    javax.swing.JPopupMenu popup = new javax.swing.JPopupMenu();
                    JMenu sub = new JMenu("Record an issue");
                    popup.add(sub);
                    sub.setSize(180, 24);
                    sub.doLayout();
                    BufferedImage subImg = new BufferedImage(180, 24, BufferedImage.TYPE_INT_ARGB);
                    java.awt.Graphics2D sg = subImg.createGraphics();
                    sub.paint(sg);
                    sg.dispose();
                    Expect.equal(Theme.hex(new Color(subImg.getRGB(4, 12), true)), "#282A36",
                            "submenu inside popup paints Theme.BG #282A36, not #191A21");
                    int subTextPx = countBrightTextPixels(subImg, 0x282A36);
                    Expect.isTrue(subTextPx > 15, "submenu text is visibly rendered (lit pixels=" + subTextPx + ")");

                    JMenuBar bar = new JMenuBar();
                    JMenu top = new JMenu("Axiom Suite");
                    bar.add(top);
                    top.setSize(120, 24);
                    top.doLayout();
                    BufferedImage topImg = new BufferedImage(120, 24, BufferedImage.TYPE_INT_ARGB);
                    java.awt.Graphics2D tg = topImg.createGraphics();
                    top.paint(tg);
                    tg.dispose();
                    Expect.equal(Theme.hex(new Color(topImg.getRGB(2, 12), true)), "#191A21",
                            "top-level JMenu in JMenuBar paints Theme.CHROME #191A21");
                    int topTextPx = countBrightTextPixels(topImg, 0x191A21);
                    Expect.isTrue(topTextPx > 15, "top-level JMenu text is visibly rendered (lit pixels=" + topTextPx + ")");
                });
            } finally {
                if (frameRef[0] != null) {
                    onEdt(() -> {
                        Theme.unbindSubtree(frameRef[0]);
                        frameRef[0].dispose();
                    });
                }
                onEdt(() -> ThemeManager.apply(prevProfile));
                restoreUi(s, prior);
            }
        });
    }

    private static void assertNoLightBleed(Component root, String label) {
        if (root instanceof JComponent jc && jc.isOpaque() && jc.getBackground() != null) {
            int rgb = jc.getBackground().getRGB() & 0xFFFFFF;
            Expect.isFalse(rgb == 0xFBFBFB || rgb == 0xFFFFFF,
                    label + " contains stale white/off-white opaque component: " + jc.getClass().getSimpleName()
                            + " (" + Theme.hex(jc.getBackground()) + ")");
        }
        if (root instanceof Container ct) {
            for (Component ch : ct.getComponents()) {
                assertNoLightBleed(ch, label);
            }
        }
    }

    private static int countBrightTextPixels(BufferedImage img, int bgRgb) {
        int n = 0;
        for (int y = 0; y < img.getHeight(); y++) {
            for (int x = 0; x < img.getWidth(); x++) {
                int rgb = img.getRGB(x, y) & 0xFFFFFF;
                if (rgb != bgRgb && Theme.luminance(new Color(rgb)) > 0.4) n++;
            }
        }
        return n;
    }

    private static JTable findInspectorTable(Container root) {
        for (Component c : root.getComponents()) {
            if (c instanceof JTable t && t.getColumnCount() == 3) return t;
            if (c instanceof Container sub) {
                JTable found = findInspectorTable(sub);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static <T extends Component> T findFirst(Container root, Class<T> type) {
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) return type.cast(c);
            if (c instanceof Container sub) {
                T found = findFirst(sub, type);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static JButton findButton(Container root, String text) {
        for (Component c : root.getComponents()) {
            if (c instanceof JButton b && text.equals(b.getText())) return b;
            if (c instanceof Container sub) {
                JButton found = findButton(sub, text);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static JRadioButton findRadio(Container root, String text) {
        for (Component c : root.getComponents()) {
            if (c instanceof JRadioButton r && text.equals(r.getText())) return r;
            if (c instanceof Container sub) {
                JRadioButton found = findRadio(sub, text);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static String textOf(StyledDocument doc) {
        try {
            return doc.getText(0, doc.getLength());
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, String> snapshotUi(Settings s) {
        Map<String, String> prior = new LinkedHashMap<>();
        for (String k : ThemeManager.ALLOWED_SETTING_KEYS) prior.put(k, s.get(k, null));
        return prior;
    }

    private static void restoreUi(Settings s, Map<String, String> prior) {
        for (Map.Entry<String, String> e : prior.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else s.set(e.getKey(), e.getValue());
        }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ignored) {}
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(r);
        } catch (Exception e) {
            if (e.getCause() instanceof AssertionError ae) throw ae;
            if (e.getCause() instanceof RuntimeException re) throw re;
            throw new RuntimeException(e);
        }
    }

    public static void main(String[] args) {
        Theme.install();
        new DraculaThemeTest().run();
        System.exit(Harness.report());
    }
}
