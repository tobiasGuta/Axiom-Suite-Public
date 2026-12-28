package opensuite.ui.settings;

import opensuite.core.Settings;
import opensuite.ui.Glyphs;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;
import opensuite.ui.Ui;
import opensuite.ui.api.SettingsHost;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.Objects;

/**
 * Service-independent presentation builders for User interface settings pages
 * ("Side panel" and capability-gated "Display"), shared between the full desktop,
 * offline preview, and restricted laboratory modes without requiring {@code SuiteContext}.
 */
public final class SidePanelSettings extends EditorOptions {

    private SidePanelSettings() {}

    /** Builds the canonical "User interface > Side panel" settings page directly over {@link Settings}. */
    public static SettingsPage sidePanel(Settings s) {
        Objects.requireNonNull(s, "settings");
        SettingsPage p = new SettingsPage();
        JRadioButton[] pos = SettingsPage.radios(s, "sidepanel.position", "right",
                new String[]{ "left", "right" }, "Left", "Right");
        JRadioButton[] mode = SettingsPage.radios(s, "sidepanel.mode", "auto",
                new String[]{ "auto", "collapsed" },
                "Auto-expanded when there is enough space", "Always collapsed");
        JPanel layout = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        layout.setOpaque(false);
        layout.add(SettingsPage.radioGroup("Position", 15, pos));
        layout.add(SettingsPage.groupRule());
        layout.add(SettingsPage.radioGroup("Display mode", 12, mode));
        p.block("Default side panel layout", SettingsPage.Kind.USER,
                "The layout side panels start with, in every tool except Intruder.",
                () -> {
                    s.remove("sidepanel.position");
                    s.remove("sidepanel.mode");
                    pos[1].setSelected(true);
                    mode[0].setSelected(true);
                },
                layout);

        List<String> names = ordered(s, "inspector.order", INSPECTOR_WIDGETS);
        String[] what = { "show", "open", "wrap" };
        CheckTable table = new CheckTable(new CheckTable.Rows() {
            @Override public int count() { return names.size(); }
            @Override public String name(int r) { return names.get(r); }
            @Override public boolean locked(int r) { return "Selection".equals(names.get(r)); }
            @Override public boolean get(int r, int c) {
                return locked(r) || s.getBool(inspectorKey(names.get(r), what[c]), c == 0);
            }
            @Override public void set(int r, int c, boolean v) {
                s.setBool(inspectorKey(names.get(r), what[c]), v);
            }
            @Override public void move(int from, int to) {
                names.add(to, names.remove(from));
                s.set("inspector.order", String.join("|", names));
            }
        }, "Widget", new String[]{ "Show", "Open by default", "Wrap text" }, 83, 205, 120, 179, 150);
        p.block("Inspector widgets", SettingsPage.Kind.USER,
                "How the widgets in the Inspector are shown.",
                () -> {
                    SettingsPage.clearPrefix(s, "inspector.");
                    names.clear();
                    names.addAll(List.of(INSPECTOR_WIDGETS));
                    table.repaint();
                },
                table);
        return p;
    }

    /**
     * Service-independent "User interface > Display" page for restricted profiles where
     * process-relaunch scaling and Swing preference persistence are unavailable, while
     * preserving live Light/Dark/Custom theme & accent switching and Appearance navigation.
     */
    public static SettingsPage display(SettingsHost host, Runnable openAppearance) {
        Objects.requireNonNull(host, "host");
        Settings s = host.settings();
        SettingsPage p = new SettingsPage();
        ThemeProfile curProf = ThemeManager.activeProfile();
        boolean curDracula = ThemeProfile.DRACULA_NOCTURNE_ID.equals(curProf.id());
        boolean curCustom = !curDracula && curProf.baseMode() == ThemeProfile.BaseMode.CUSTOM;
        JRadioButton light = Ui.radio("Light", !curDracula && !curCustom && !Theme.dark);
        JRadioButton dark = Ui.radio("Dark", !curDracula && !curCustom && Theme.dark);
        JRadioButton dracula = Ui.radio("Dracula Nocturne", curDracula);
        JRadioButton customMode = Ui.radio(curCustom ? "Custom (" + curProf.name() + ")" : "Custom", curCustom);
        ButtonGroup g = new ButtonGroup();
        g.add(light);
        g.add(dark);
        g.add(dracula);
        g.add(customMode);

        boolean[] syncing = { false };
        java.awt.event.ItemListener theme = e -> {
            if (syncing[0] || e.getStateChange() != java.awt.event.ItemEvent.SELECTED) return;
            if (customMode.isSelected()) {
                if (openAppearance != null) openAppearance.run();
                return;
            }
            if (dracula.isSelected()) {
                if (ThemeProfile.DRACULA_NOCTURNE_ID.equals(ThemeManager.activeProfile().id())) return;
                ThemeManager.apply(ThemeProfile.draculaNocturne(), s);
                return;
            }
            boolean wantDark = dark.isSelected();
            if (wantDark == Theme.dark && ThemeManager.activeProfile().baseMode() != ThemeProfile.BaseMode.CUSTOM) return;
            ThemeProfile next = (wantDark ? ThemeProfile.dark() : ThemeProfile.light())
                    .withAccent(Theme.ACCENT.equals(Theme.DEFAULT_ACCENT) ? null : Theme.ACCENT);
            ThemeManager.apply(next, s);
        };
        light.addItemListener(theme);
        dark.addItemListener(theme);
        dracula.addItemListener(theme);
        customMode.addItemListener(theme);

        light.setBorder(Ui.pad(0, 2, 0, 0));
        dark.setBorder(Ui.pad(0, 2, 0, 0));
        dracula.setBorder(Ui.pad(0, 2, 0, 0));
        customMode.setBorder(Ui.pad(0, 2, 0, 0));
        JLabel themeLabel = opensuite.ui.Sections.caption("Theme:");
        themeLabel.setPreferredSize(new Dimension(54, 18));
        JButton openAppBtn = Ui.button("Customize in Appearance...");
        openAppBtn.setEnabled(openAppearance != null);
        if (openAppearance != null) openAppBtn.addActionListener(e -> openAppearance.run());
        JPanel themeRow = SettingsPage.line(22, themeLabel, light, 12, dark, 12, dracula, 12, customMode, 14, openAppBtn);
        themeRow.setBorder(Ui.pad(5, 0, 0, 0));
        themeRow.setPreferredSize(new Dimension(themeRow.getPreferredSize().width + 90, 26));

        JButton accent = Ui.button(" ");
        accent.setIcon(new AccentSwatch());
        accent.setText(Theme.hex(Theme.ACCENT));
        accent.setToolTipText("Choose the accent colour");
        JButton accentDefault = Ui.button("Default");
        accentDefault.setEnabled(!Theme.ACCENT.equals(Theme.DEFAULT_ACCENT));
        Theme.bind(accent, () -> {
            syncing[0] = true;
            try {
                ThemeProfile pNow = ThemeManager.activeProfile();
                boolean isDracula = ThemeProfile.DRACULA_NOCTURNE_ID.equals(pNow.id());
                boolean isCustom = !isDracula && pNow.baseMode() == ThemeProfile.BaseMode.CUSTOM;
                customMode.setText(isCustom ? "Custom (" + pNow.name() + ")" : "Custom");
                if (isDracula) dracula.setSelected(true);
                else if (isCustom) customMode.setSelected(true);
                else if (Theme.dark) dark.setSelected(true);
                else light.setSelected(true);
                accent.setText(Theme.hex(Theme.ACCENT));
                accentDefault.setEnabled(!Theme.ACCENT.equals(Theme.DEFAULT_ACCENT));
                accent.repaint();
            } finally {
                syncing[0] = false;
            }
        });
        java.util.function.Consumer<Color> changeAccent = want -> {
            Color target = want == null ? Theme.DEFAULT_ACCENT : want;
            if (target.equals(Theme.ACCENT)) return;
            ThemeProfile next = ThemeManager.withAccent(ThemeManager.activeProfile(), target);
            ThemeManager.apply(next, s);
            if (target.equals(Theme.DEFAULT_ACCENT)) s.remove("ui.accent");
        };
        accent.addActionListener(e -> {
            Color picked = AccentPicker.show(accent, Theme.ACCENT);
            if (picked != null) changeAccent.accept(picked.equals(Theme.DEFAULT_ACCENT) ? null : picked);
        });
        accentDefault.addActionListener(e -> changeAccent.accept(null));
        JPanel accentRow = SettingsPage.line(22, opensuite.ui.Sections.caption("Accent colour:"), 5, accent, 8, accentDefault);
        accentRow.setBorder(Ui.pad(5, 0, 0, 0));

        JTextArea fontInfo = Ui.note("Application font size (" + Theme.APP_FONT_SIZE
                + "px) and HTTP editor typography can be customized live in User interface > Appearance. "
                + "Process-level HiDPI scale relaunch is disabled in disposable laboratory mode.");

        p.block("Appearance", SettingsPage.Kind.USER,
                "The look of the interface. Theme, accent, typography, and density changes apply live via User interface > Appearance.",
                () -> ThemeManager.apply(ThemeProfile.slateTeal(), s),
                themeRow, accentRow, fontInfo);

        JCheckBox mergeBar = SettingsPage.check(s, "ui.mergeTitleBar", !opensuite.core.Os.MAC,
                "Merge top-level menu with system title bar (restart-required)");
        mergeBar.setEnabled(false);
        p.block("Title bar appearance", SettingsPage.Kind.USER,
                "Takes effect at the next application launch. Restarting is disabled inside the disposable laboratory session.",
                null,
                mergeBar);
        return p;
    }

    private static final class AccentSwatch implements Icon {
        @Override public int getIconWidth() { return 12; }
        @Override public int getIconHeight() { return 12; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(Theme.ACCENT);
            g2.fillRoundRect(x, y, 12, 12, 3, 3);
            g2.setColor(Theme.BORDER);
            g2.drawRoundRect(x, y, 11, 11, 3, 3);
            g2.dispose();
        }
    }
}
