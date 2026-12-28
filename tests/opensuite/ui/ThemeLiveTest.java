package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.Color;
import java.awt.Container;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Verifies AX-THEME-02 native theme foundation: immutable validated {@link ThemeProfile},
 * {@link ThemeManager} appearance-only settings boundaries, live EDT switching across
 * Light/Dark/Custom profiles without restarts or listener accumulation, and preservation
 * of MessageEditor contents, unsaved edits, caret/selection, and selections.
 */
public final class ThemeLiveTest {

    public void run() {
        Harness.suite("native theme live switching");

        Harness.test("invalid schema versions, tokens, and hex colors are rejected atomically", () -> {
            ThemeManager.apply(ThemeProfile.light());
            ThemeProfile before = ThemeManager.activeProfile();

            boolean rejectedSchema = false;
            try {
                ThemeManager.validateProfile(99, "bad-v", "Bad", ThemeProfile.BaseMode.LIGHT, Map.of());
            } catch (IllegalArgumentException e) {
                rejectedSchema = true;
            }
            Expect.isTrue(rejectedSchema, "unknown schemaVersion rejected");

            boolean rejectedToken = false;
            try {
                ThemeManager.validateProfile(ThemeProfile.SCHEMA_VERSION, "bad-tok", "Bad Token",
                        ThemeProfile.BaseMode.LIGHT, Map.of(
                                ThemeProfile.T_ACCENT, "#14B8A6",
                                "scope.bypass", "#FFFFFF"));
            } catch (IllegalArgumentException e) {
                rejectedToken = true;
            }
            Expect.isTrue(rejectedToken, "unknown token key rejected atomically");

            boolean rejectedHex = false;
            try {
                ThemeManager.validateProfile(ThemeProfile.SCHEMA_VERSION, "bad-hex", "Bad Hex",
                        ThemeProfile.BaseMode.LIGHT, Map.of(
                                ThemeProfile.T_BG, "#112233",
                                ThemeProfile.T_ACCENT, "not-a-color"));
            } catch (IllegalArgumentException e) {
                rejectedHex = true;
            }
            Expect.isTrue(rejectedHex, "malformed hex color rejected atomically");
            Expect.equal(ThemeManager.activeProfile(), before, "active profile unchanged after invalid attempts");
        });

        Harness.test("appearance settings allowlist rejects security, routing, scope, and scanner keys", () -> {
            Settings s = new Settings();
            String[] keys = { "ui.theme", "ui.accent", "ui.theme.schemaVersion", "ui.theme.profileId", "ui.theme.baseMode" };
            Map<String, String> prior = new LinkedHashMap<>();
            for (String k : keys) prior.put(k, s.get(k, null));
            try {
                ThemeManager.writeAppearanceSetting(s, "ui.theme", "dark");
                Expect.equal(s.get("ui.theme", ""), "dark", "allowlisted ui.theme written");

                String[] forbidden = {
                        "socks.host", "upstream.proxy", "scope.include", "tls.disableVerify",
                        "scanner.active", "proxy.listener.port", "ui.unlistedFlag"
                };
                for (String key : forbidden) {
                    boolean threw = false;
                    try {
                        ThemeManager.writeAppearanceSetting(s, key, "evil");
                    } catch (IllegalArgumentException e) {
                        threw = true;
                    }
                    Expect.isTrue(threw, "forbidden key rejected: " + key);
                }
                ThemeManager.apply(ThemeProfile.light(), s);
            } finally {
                restoreSettings(s, prior);
            }
        });

        Harness.test("light -> dark -> custom -> light switches update components live without listener growth", () -> {
            Settings s = new Settings();
            String[] keys = { "ui.theme", "ui.accent", "ui.theme.schemaVersion", "ui.theme.profileId", "ui.theme.baseMode" };
            Map<String, String> prior = new LinkedHashMap<>();
            for (String k : keys) prior.put(k, s.get(k, null));
            SuiteContext ctx = new SuiteContext();
            MessageEditor[] edRef = new MessageEditor[1];
            JTable[] tableRef = new JTable[1];
            JPanel[] hostRef = new JPanel[1];
            String[] expectedText = new String[1];
            int[] expectedSel = new int[2];

            try {
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);
                    JPanel host = new JPanel();
                    MessageEditor ed = new MessageEditor(ctx, MessageEditor.REQUEST, true);
                    ed.setMessage(new HttpService("example.invalid", 443, true), new HttpMessage(Bytes.bytes(
                            "GET /api/demo HTTP/1.1\r\nHost: example.invalid\r\n\r\nhello")));
                    JTextPane pane = firstEditableTextPane(ed);
                    Expect.isTrue(pane != null, "editable JTextPane exists in MessageEditor");
                    try {
                        int pos = pane.getDocument().getText(0, pane.getDocument().getLength()).indexOf('\n') + 1;
                        pane.getDocument().insertString(pos, "X-Unsaved: preserved\n", null);
                        pane.select(pos, pos + 9);
                        expectedText[0] = pane.getDocument().getText(0, pane.getDocument().getLength());
                        expectedSel[0] = pane.getSelectionStart();
                        expectedSel[1] = pane.getSelectionEnd();
                    } catch (Exception ex) {
                        throw new RuntimeException(ex);
                    }

                    DefaultTableModel m = new DefaultTableModel(new Object[]{"Col"}, 0);
                    m.addRow(new Object[]{"row1"});
                    JTable t = new JTable(m);
                    Ui.styleTable(t);
                    t.setRowSelectionInterval(0, 0);

                    host.add(ed);
                    host.add(t);
                    host.add(new JTabbedPane());

                    edRef[0] = ed;
                    tableRef[0] = t;
                    hostRef[0] = host;
                });

                // Switch to Dark
                onEdt(() -> ThemeManager.apply(ThemeProfile.dark(), s));
                onEdt(() -> {
                    Expect.isTrue(Theme.dark, "Theme.dark true in Dark profile");
                    Expect.equal(tableRef[0].getBackground(), Theme.CONTENT, "table background refreshed in Dark");
                    Expect.equal(tableRef[0].getSelectedRow(), 0, "table row selection preserved in Dark");
                    JTextPane pane = firstEditableTextPane(edRef[0]);
                    Expect.equal(pane.getText().replace("\r\n", "\n"), expectedText[0].replace("\r\n", "\n"),
                            "unsaved MessageEditor text preserved across Dark switch");
                    Expect.equal(pane.getSelectionStart(), expectedSel[0], "selection start preserved in Dark");
                    Expect.equal(pane.getSelectionEnd(), expectedSel[1], "selection end preserved in Dark");
                });

                // Switch to Custom
                Map<String, String> overrides = new LinkedHashMap<>();
                overrides.put(ThemeProfile.T_BG, "#102A2E");
                overrides.put(ThemeProfile.T_CONTENT, "#16353A");
                overrides.put(ThemeProfile.T_ACCENT, "#14B8A6");
                overrides.put(ThemeProfile.T_TEXT, "#E8F6F8");
                ThemeProfile custom = ThemeManager.customProfile("teal-test", "Teal Test", ThemeProfile.BaseMode.DARK, overrides);
                Expect.equal(custom.baseMode(), ThemeProfile.BaseMode.CUSTOM, "custom baseMode retained");
                Expect.isTrue(custom.isDark(), "dark-surface custom theme reports isDark()");

                onEdt(() -> ThemeManager.apply(custom, s));
                onEdt(() -> {
                    Expect.equal(Theme.ACCENT, new Color(0x14, 0xB8, 0xA6), "custom accent applied");
                    Expect.equal(Theme.BG, new Color(0x10, 0x2A, 0x2E), "custom bg applied");
                    Expect.equal(tableRef[0].getBackground(), new Color(0x16, 0x35, 0x3A), "table updated to custom content");
                    Expect.equal(s.get("ui.theme", ""), "custom", "settings records custom mode");
                });

                // Switch back to Light and repeat 20 cycles to verify no listener growth
                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                int baselineBinds = Theme.boundListenerCount();
                for (int i = 0; i < 20; i++) {
                    ThemeProfile next = (i % 2 == 0) ? ThemeProfile.dark() : ThemeProfile.light();
                    onEdt(() -> ThemeManager.apply(next, s));
                }
                int afterBinds = Theme.boundListenerCount();
                Expect.equal(afterBinds, baselineBinds, "boundListenerCount unchanged after 20 live switches");

                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);
                    Expect.isFalse(Theme.dark, "Theme.dark false restored");
                    Expect.equal(tableRef[0].getBackground(), Theme.CONTENT, "table background restored in Light");
                    JTextPane pane = firstEditableTextPane(edRef[0]);
                    Expect.equal(pane.getSelectionStart(), expectedSel[0], "selection start intact after 20 switches");
                    Expect.equal(pane.getSelectionEnd(), expectedSel[1], "selection end intact after 20 switches");
                    Ui.severityColor(Issue.Severity.HIGH);
                    Expect.equal(ctx.projectFile(), null, "project identity untouched");
                    Expect.isTrue(hostRef[0].getComponentCount() == 3, "component hierarchy intact");
                });
            } finally {
                onEdt(() -> ThemeManager.apply(ThemeProfile.light()));
                restoreSettings(s, prior);
            }
        });
    }

    private static void restoreSettings(Settings s, Map<String, String> prior) {
        for (Map.Entry<String, String> e : prior.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else s.set(e.getKey(), e.getValue());
        }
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

    private static JTextPane firstEditableTextPane(Container root) {
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof JTextPane tp && tp.isEditable()) return tp;
            if (c instanceof Container sub) {
                JTextPane found = firstEditableTextPane(sub);
                if (found != null) return found;
            }
        }
        return null;
    }
}
