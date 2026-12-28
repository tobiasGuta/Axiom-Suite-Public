package opensuite.ui.settings;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.proxy.BrowserFlags;
import opensuite.proxy.BrowserProfiles;
import opensuite.proxy.BrowserSetup;
import opensuite.proxy.EmbeddedBrowser;
import opensuite.ui.OptionsPage;
import opensuite.ui.Ui;

import javax.swing.*;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Set;

/** Settings > Tools pages that no tool owns: Comparer, and the browser's data / running / logging blocks. */
public final class ToolPages {
    private ToolPages() {}

    public static final String COMPARER_SYNC = "comparer.syncViews";

    public static SettingsPage comparer(SuiteContext ctx) {
        Settings s = ctx.settings();
        SettingsPage p = new SettingsPage();
        p.block("Sync Comparer results view", SettingsPage.Kind.USER,
                "Whether the two panes of a new Comparer results window scroll together.",
                () -> s.setBool(COMPARER_SYNC, false),
                SettingsPage.check(s, COMPARER_SYNC, false, "Sync views in new Comparer results windows"));
        return p;
    }

    public static SettingsPage browser(SuiteContext ctx, JComponent existing) {
        Settings s = ctx.settings();
        SettingsPage p = new SettingsPage();

        // Browser profiles block (installation-local dynamic profiles + default launcher target).
        JComboBox<String> activeCombo = Ui.combo(new String[]{ "" });
        activeCombo.setRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(
                    JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                String slug = value == null ? "" : String.valueOf(value);
                String text = slug.isEmpty() ? "Ephemeral (temporary session)" : slug;
                super.getListCellRendererComponent(list, text, index, isSelected, cellHasFocus);
                if (!slug.isEmpty()) {
                    setIcon(BrowserProfiles.swatchIcon(BrowserProfiles.highlightOf(slug), 10));
                    setIconTextGap(8);
                } else {
                    setIcon(null);
                }
                return this;
            }
        });
        DefaultListModel<BrowserProfiles.ProfileInfo> listModel = new DefaultListModel<>();
        JList<BrowserProfiles.ProfileInfo> profileList = new JList<>(listModel);
        profileList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        profileList.setVisibleRowCount(4);
        profileList.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(
                    JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                BrowserProfiles.ProfileInfo info = (BrowserProfiles.ProfileInfo) value;
                Set<String> running = EmbeddedBrowser.runningProfileSlugs();
                String hl = info.highlightColor().isEmpty() ? "" : " [" + info.highlightColor() + "]";
                String status = running.contains(info.slug()) ? " (running)" : "";
                super.getListCellRendererComponent(list, info.slug() + hl + status, index, isSelected, cellHasFocus);
                setIcon(BrowserProfiles.swatchIcon(info.highlightColor(), 10));
                setIconTextGap(8);
                return this;
            }
        });

        boolean[] syncing = { false };
        Runnable refreshProfiles = () -> {
            syncing[0] = true;
            try {
                List<BrowserProfiles.ProfileInfo> all = BrowserProfiles.listProfiles();
                String curSelected = profileList.getSelectedValue() == null ? null : profileList.getSelectedValue().slug();
                listModel.clear();
                for (BrowserProfiles.ProfileInfo info : all) listModel.addElement(info);
                if (curSelected != null) {
                    for (int i = 0; i < all.size(); i++) {
                        if (all.get(i).slug().equals(curSelected)) {
                            profileList.setSelectedIndex(i);
                            break;
                        }
                    }
                }
                String active = BrowserFlags.activeProfile(s);
                DefaultComboBoxModel<String> cm = new DefaultComboBoxModel<>();
                cm.addElement("");
                boolean activeFound = active.isEmpty();
                for (BrowserProfiles.ProfileInfo info : all) {
                    cm.addElement(info.slug());
                    if (info.slug().equals(active)) activeFound = true;
                }
                if (!activeFound) active = "";
                activeCombo.setModel(cm);
                activeCombo.setSelectedItem(active);
            } finally {
                syncing[0] = false;
            }
        };
        refreshProfiles.run();

        activeCombo.addActionListener(e -> {
            if (syncing[0]) return;
            Object sel = activeCombo.getSelectedItem();
            s.set(BrowserFlags.ACTIVE_PROFILE, sel == null ? "" : String.valueOf(sel));
        });

        JScrollPane listScroll = Ui.scroll(profileList);
        listScroll.setPreferredSize(new Dimension(488, 100));

        JButton newBtn = Ui.button("New...", "Create a new persistent browser profile");
        JButton highlightBtn = Ui.button("Highlight...", "Change HTTP history auto-highlight color");
        JButton clearCacheBtn = Ui.button("Clear cache", "Clear cached files for the selected profile");
        JButton deleteBtn = Ui.button("Delete", "Delete the selected profile directory");
        Runnable updateButtons = () -> {
            boolean hasSel = profileList.getSelectedValue() != null;
            highlightBtn.setEnabled(hasSel);
            clearCacheBtn.setEnabled(hasSel);
            deleteBtn.setEnabled(hasSel);
        };
        profileList.addListSelectionListener(e -> updateButtons.run());
        updateButtons.run();

        newBtn.addActionListener(e -> {
            BrowserProfiles.ProfileInfo created = BrowserSetup.showNewProfileDialog(newBtn, false, null);
            if (created != null) {
                refreshProfiles.run();
                for (int i = 0; i < listModel.size(); i++) {
                    if (listModel.get(i).slug().equals(created.slug())) {
                        profileList.setSelectedIndex(i);
                        break;
                    }
                }
            }
        });
        highlightBtn.addActionListener(e -> {
            BrowserProfiles.ProfileInfo info = profileList.getSelectedValue();
            if (info == null) return;
            JComboBox<String> colorCombo = BrowserSetup.highlightCombo(info.highlightColor());
            int res = JOptionPane.showConfirmDialog(highlightBtn, colorCombo,
                    "Highlight color for " + info.slug(), JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (res != JOptionPane.OK_OPTION) return;
            String color = colorCombo.getSelectedItem() == null ? "" : String.valueOf(colorCombo.getSelectedItem());
            try {
                BrowserProfiles.setHighlight(info.slug(), color);
                refreshProfiles.run();
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(highlightBtn, ex.getMessage(),
                        "Highlight color", JOptionPane.WARNING_MESSAGE);
            }
        });
        clearCacheBtn.addActionListener(e -> {
            BrowserProfiles.ProfileInfo info = profileList.getSelectedValue();
            if (info == null) return;
            try {
                BrowserProfiles.clearProfileCache(info.slug());
                JOptionPane.showMessageDialog(clearCacheBtn,
                        "Cleared cache for profile '" + info.slug() + "'.",
                        "Clear cache", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(clearCacheBtn, ex.getMessage(),
                        "Clear cache", JOptionPane.WARNING_MESSAGE);
            }
        });
        deleteBtn.addActionListener(e -> {
            BrowserProfiles.ProfileInfo info = profileList.getSelectedValue();
            if (info == null) return;
            if (EmbeddedBrowser.isProfileRunning(info.slug())) {
                JOptionPane.showMessageDialog(deleteBtn,
                        "Profile '" + info.slug() + "' is currently running. Close its browser window before deleting.",
                        "Delete profile", JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (JOptionPane.showConfirmDialog(deleteBtn,
                    "Delete browser profile '" + info.slug() + "' and all its stored data?",
                    "Delete profile", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
                return;
            }
            try {
                BrowserProfiles.deleteProfile(info.slug());
                if (info.slug().equals(BrowserFlags.activeProfile(s))) {
                    s.set(BrowserFlags.ACTIVE_PROFILE, "");
                }
                refreshProfiles.run();
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(deleteBtn, ex.getMessage(),
                        "Delete profile", JOptionPane.WARNING_MESSAGE);
            }
        });

        JPanel btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnRow.setOpaque(false);
        btnRow.add(newBtn);
        btnRow.add(highlightBtn);
        btnRow.add(clearCacheBtn);
        btnRow.add(deleteBtn);

        p.block("Browser profiles", SettingsPage.Kind.USER,
                "Manage isolated persistent profiles under ~/.opensuite/browser-profiles and choose what Open browser launches by default. Traffic from a named profile is tagged locally without modifying outbound HTTP headers.",
                () -> {
                    s.set(BrowserFlags.ACTIVE_PROFILE, "");
                    refreshProfiles.run();
                },
                opensuite.ui.Sections.caption("Default profile when clicking Open browser"),
                activeCombo,
                opensuite.ui.Sections.gap(10),
                opensuite.ui.Sections.caption("Named persistent profiles"),
                listScroll,
                opensuite.ui.Sections.gap(6),
                btnRow);

        String def = opensuite.proxy.BrowserFlags.defaultDataFolder(), logDef = opensuite.proxy.BrowserFlags.defaultLogFolder();
        JComponent[] data = SettingsPage.path(s, "browser.dataFolder", def, true, "Select folder ...", 364);
        JComponent[] log = SettingsPage.path(s, "browser.logFolder", logDef, true, "Select folder ...", 364);
        for (JComponent[] row : new JComponent[][]{data, log}) Ui.sized(row[1], 124);
        JButton clear = clearButton(s);
        Ui.sized(clear, 87);
        p.block("Browser data", SettingsPage.Kind.USER,
                "Reuse the testing browser profile across launches. Temporary profiles are used by default. Turning this off leaves any previous profile in place.",
                () -> { s.setBool(opensuite.proxy.BrowserFlags.STORE_DATA, false); s.set("browser.dataFolder", def); ((JTextField) data[0]).setText(def); },
                SettingsPage.check(s, opensuite.proxy.BrowserFlags.STORE_DATA, false, "Store browser data"),
                opensuite.ui.Sections.gap(5),
                opensuite.ui.Sections.caption("Browser data folder (we recommend using a dedicated folder)"),
                SettingsPage.line(22, data[0], 5, data[1]),
                opensuite.ui.Sections.gap(15),
                opensuite.ui.Sections.text("Delete every file in the folder given, including files Axiom Suite did not create."),
                opensuite.ui.Sections.gap(5),
                clear);
        JLabel note = opensuite.ui.Sections.caption("Note: Without the sandbox, scanning a hostile website puts your local system at greater risk of compromise");
        p.block("Browser running", SettingsPage.Kind.BOTH,
                "Whether Axiom Suite's browser may run without a sandbox, and whether it may use the GPU.",
                () -> { s.setBool("browser.noSandbox", false); s.setBool("browser.gpu", true); },
                SettingsPage.check(s, "browser.noSandbox", false, "Allow Axiom Suite's browser to run without a sandbox"),
                OptionsPage.indent(note, 17),
                opensuite.ui.Sections.gap(5),
                SettingsPage.check(s, "browser.gpu", true, "Use the GPU"));
        p.block("Browser logging", SettingsPage.Kind.PROJECT,
                "With this on, the exchanges between Axiom Suite and its browser are written to log files in the folder given. Each launch of the browser starts a new pair of files.",
                () -> { s.setBool("browser.log", false); s.set("browser.logFolder", logDef); ((JTextField) log[0]).setText(logDef); },
                SettingsPage.check(s, "browser.log", false, "Log browser communication"),
                opensuite.ui.Sections.gap(5),
                opensuite.ui.Sections.caption("Log folder"),
                SettingsPage.line(22, log[0], 5, log[1]));
        // Axiom Suite's own browser settings.
        if (existing != null) p.addSection(existing);
        return p;
    }

    private static JButton clearButton(Settings s) {
        JButton b = Ui.button("Clear all", "delete the browser data folder's contents");
        b.addActionListener(e -> {
            java.io.File dir = new java.io.File(s.get("browser.dataFolder", System.getProperty("user.home") + "/.opensuite/browser"));
            if (!dir.isDirectory()) { JOptionPane.showMessageDialog(b, "The browser data folder does not exist.", "Clear all", JOptionPane.INFORMATION_MESSAGE); return; }
            if (JOptionPane.showConfirmDialog(b, "Delete all contents of " + dir + "?", "Clear all", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
            try (var walk = java.nio.file.Files.walk(dir.toPath())) {
                walk.sorted(java.util.Comparator.reverseOrder()).filter(pth -> !pth.equals(dir.toPath())).forEach(pth -> pth.toFile().delete());
            } catch (java.io.IOException ex) { JOptionPane.showMessageDialog(b, "Could not clear: " + ex.getMessage()); }
        });
        return b;
    }
}
