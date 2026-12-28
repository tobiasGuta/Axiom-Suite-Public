package opensuite.ui;

import opensuite.core.SuiteContext;
import opensuite.ui.api.SettingsDialogHost;
import opensuite.ui.api.SettingsDialogHost.PageSpec;
import opensuite.ui.api.SettingsDialogHost.ScopeKind;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.settings.InterfacePages;
import opensuite.ui.settings.NetworkPages;
import opensuite.ui.settings.ProjectPages;
import opensuite.ui.settings.SettingsPage;
import opensuite.ui.settings.SuitePages;
import opensuite.ui.settings.ToolPages;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Desktop adapter over the canonical {@link SettingsWindow}, binding {@link SuiteContext},
 * registered tool settings panes, and {@link StateIO} import/export without duplicating
 * the Settings window presentation.
 */
public final class SettingsDialog {

    private SettingsDialog() {}

    /** Registered panes by legacy category name (a tool's name, "Sessions", ...). */
    private static final Map<String, Supplier<JComponent>> PANES = new LinkedHashMap<>();

    /** The categories, for callers that open the dialog at one. */
    public static final String[] CATEGORIES = {
        "General", "Proxy", "Intruder", "Repeater", "Comparer", "Browser", "Scanner",
        "Project", "Sessions", "Suite", "Extensions", "Configuration library",
    };

    /** Claim a category. The supplier is called each time the dialog opens. */
    public static void register(String category, Supplier<JComponent> pane) {
        PANES.put(category, pane);
    }

    /** Every settings page, built (verified by {@code SettingsPagesTest}). */
    public static List<String> buildEveryPage(SuiteContext ctx) {
        List<String> failures = new ArrayList<>();
        for (PageSpec p : new DesktopSettingsDialogHost(ctx).pages()) {
            try {
                JComponent c = p.factory().get();
                if (c == null) failures.add(p.path() + ": built nothing");
            } catch (Throwable t) {
                failures.add(p.path() + ": " + t);
            }
        }
        return failures;
    }

    private static Supplier<JComponent> registered(String category) {
        return () -> {
            Supplier<JComponent> s = PANES.get(category);
            if (s != null) return s.get();
            JPanel p = new JPanel(new BorderLayout());
            p.add(Ui.note("No settings registered for " + category + "."), BorderLayout.NORTH);
            return p;
        };
    }

    public static void open(Window owner, SuiteContext ctx) {
        open(owner, ctx, null);
    }

    /** Open the canonical Settings window, showing {@code category} if given. */
    public static void open(Window owner, SuiteContext ctx, String category) {
        SettingsWindow.open(owner, new DesktopSettingsDialogHost(ctx), category);
    }

    /** Desktop {@link SettingsDialogHost} implementation backed by {@link SuiteContext}. */
    public static final class DesktopSettingsDialogHost implements SettingsDialogHost {
        private final SuiteContext ctx;

        public DesktopSettingsDialogHost(SuiteContext ctx) {
            this.ctx = ctx;
        }

        @Override public SettingsHost settingsHost() { return ctx; }
        @Override public String dialogTitle() { return "Axiom Suite Settings"; }
        @Override public String defaultPagePath() { return "Tools > Proxy"; }
        @Override public boolean canManageGlobalSettings() { return true; }
        @Override public boolean canOpenConfigLibrary() { return true; }

        @Override public List<PageSpec> pages() {
            List<PageSpec> out = new ArrayList<>();
            // Tools
            out.add(new PageSpec("Tools", "Proxy", ScopeKind.BOTH, true, "", registered("Proxy")));
            out.add(new PageSpec("Tools", "Intruder", ScopeKind.BOTH, true, "", registered("Intruder")));
            out.add(new PageSpec("Tools", "Repeater", ScopeKind.BOTH, true, "", registered("Repeater")));
            out.add(new PageSpec("Tools", "Comparer", ScopeKind.BOTH, true, "", () -> ToolPages.comparer(ctx)));
            out.add(new PageSpec("Tools", "Browser", ScopeKind.BOTH, true, "",
                    () -> ToolPages.browser(ctx, PANES.containsKey("Browser") ? PANES.get("Browser").get() : null)));
            out.add(new PageSpec("Tools", "Scanner", ScopeKind.BOTH, true, "", registered("Scanner")));
            // Project
            out.add(new PageSpec("Project", "Scope", ScopeKind.PROJECT, true, "", () -> ProjectPages.scope(ctx)));
            out.add(new PageSpec("Project", "Tasks", ScopeKind.PROJECT, true, "", () -> ProjectPages.tasks(ctx)));
            out.add(new PageSpec("Project", "Automatic backup", ScopeKind.BOTH, true, "", () -> ProjectPages.backup(ctx)));
            out.add(new PageSpec("Project", "Logging", ScopeKind.PROJECT, true, "", () -> ProjectPages.logging(ctx)));
            // Sessions
            out.add(new PageSpec(null, "Sessions", ScopeKind.PROJECT, true, "", registered("Sessions")));
            // Network
            out.add(new PageSpec("Network", "Connections", ScopeKind.BOTH, true, "", () -> NetworkPages.connections(ctx)));
            out.add(new PageSpec("Network", "DNS", ScopeKind.BOTH, true, "", () -> NetworkPages.dns(ctx)));
            out.add(new PageSpec("Network", "TLS", ScopeKind.BOTH, true, "", () -> NetworkPages.tls(ctx)));
            out.add(new PageSpec("Network", "HTTP", ScopeKind.BOTH, true, "", () -> NetworkPages.http(ctx)));
            // User interface
            out.add(new PageSpec("User interface", "Side panel", ScopeKind.USER, true, "", () -> InterfacePages.sidePanel(ctx)));
            out.add(new PageSpec("User interface", "Message editor", ScopeKind.USER, true, "", () -> InterfacePages.messageEditor(ctx)));
            out.add(new PageSpec("User interface", "Hotkeys", ScopeKind.USER, true, "", () -> InterfacePages.hotkeys(ctx)));
            out.add(new PageSpec("User interface", "Display", ScopeKind.USER, true, "", () -> InterfacePages.display(ctx, null)));
            out.add(new PageSpec("User interface", "Appearance", ScopeKind.USER, true, "",
                    () -> new opensuite.ui.settings.AppearancePage(ctx)));
            // Suite
            out.add(new PageSpec("Suite", "REST API", ScopeKind.USER, true, "", () -> SuitePages.restApi(ctx)));
            out.add(new PageSpec("Suite", "Updates", ScopeKind.USER, true, "", () -> SuitePages.updates(ctx)));
            out.add(new PageSpec("Suite", "Performance", ScopeKind.USER, true, "", () -> SuitePages.performance(ctx)));
            out.add(new PageSpec("Suite", "Temporary files location", ScopeKind.USER, true, "", () -> SuitePages.tempFiles(ctx)));
            out.add(new PageSpec("Suite", "Startup behavior", ScopeKind.USER, true, "", () -> SuitePages.startup(ctx)));
            out.add(new PageSpec("Suite", "Shutdown behavior", ScopeKind.USER, true, "", () -> SuitePages.shutdown(ctx)));
            // Extensions
            out.add(new PageSpec("Extensions", "Core extension settings", ScopeKind.USER, true, "", registered("Extensions")));
            return out;
        }

        @Override public JComponent buildConfigLibrary() {
            return registered("Configuration library").get();
        }

        @Override public JPopupMenu buildManageGlobalMenu(Window owner, Map<String, JComponent> builtPages) {
            return manageMenu(owner, ctx, builtPages);
        }

        @Override public JPopupMenu buildSectionGearMenu(Window owner, Map<String, JComponent> builtPages,
                String path, boolean userPage) {
            String kind = userPage ? "user" : "project";
            JPopupMenu m = new JPopupMenu();
            m.add(item("Restore defaults", () -> restoreDefaults(ctx, builtPages, path)));
            m.add(item("Load settings", () -> load(owner, ctx, kind)));
            m.add(item("Save settings", () -> save(owner, ctx, kind)));
            return m;
        }
    }

    private static JPopupMenu manageMenu(Window d, SuiteContext ctx, Map<String, JComponent> built) {
        JPopupMenu m = new JPopupMenu();
        m.add(userSettingsMenu(d, ctx, built));
        m.add(projectSettingsMenu(d, ctx, built));
        return m;
    }

    /** "User settings" as the application menu shows it: Restore defaults, Load, Save. */
    public static JMenu userSettingsMenu(Window d, SuiteContext ctx) {
        return userSettingsMenu(d, ctx, null);
    }

    /** "Project settings" as the Project menu shows it. */
    public static JMenu projectSettingsMenu(Window d, SuiteContext ctx) {
        return projectSettingsMenu(d, ctx, null);
    }

    private static JMenu userSettingsMenu(Window d, SuiteContext ctx, Map<String, JComponent> built) {
        JMenu userMenu = new JMenu("User settings");
        userMenu.setFont(Ui.PLAIN);
        userMenu.add(item("Restore defaults",
                () -> restoreDefaults(ctx, built == null ? SettingsWindow.lastBuiltPages() : built,
                        "User interface", "Suite", "Extensions", "Tools")));
        userMenu.add(item("Load user settings", () -> load(d, ctx, "user")));
        userMenu.add(item("Save user settings", () -> save(d, ctx, "user")));
        return userMenu;
    }

    private static JMenu projectSettingsMenu(Window d, SuiteContext ctx, Map<String, JComponent> given) {
        JMenu projectMenu = new JMenu("Project settings");
        projectMenu.setFont(Ui.PLAIN);
        JMenu restore = new JMenu("Restore defaults");
        restore.setFont(Ui.PLAIN);
        Supplier<Map<String, JComponent>> built = () -> given == null ? SettingsWindow.lastBuiltPages() : given;
        restore.add(item("All", () -> restoreDefaults(ctx, built.get(), "Project", "Network", "Sessions", "Tools")));
        restore.add(item("Target", () -> restoreDefaults(ctx, built.get(), "Project > Scope")));
        restore.add(item("Proxy", () -> restoreDefaults(ctx, built.get(), "Tools > Proxy")));
        restore.add(item("Repeater", () -> restoreDefaults(ctx, built.get(), "Tools > Repeater")));
        restore.add(item("Logger", () -> restoreDefaults(ctx, built.get(), "Project > Logging")));
        restore.add(item("Other project settings", () -> restoreDefaults(ctx, built.get(), "Project", "Network")));
        projectMenu.add(restore);
        projectMenu.add(item("Load project settings", () -> load(d, ctx, "project")));
        projectMenu.add(item("Save project settings", () -> save(d, ctx, "project")));
        return projectMenu;
    }

    private static JMenuItem item(String text, Runnable r) {
        JMenuItem mi = new JMenuItem(text);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> r.run());
        return mi;
    }

    private static void restoreDefaults(SuiteContext ctx, Map<String, JComponent> built, String... prefixes) {
        int n = 0;
        for (Map.Entry<String, JComponent> e : built.entrySet()) {
            for (String p : prefixes) {
                if (e.getKey().startsWith(p) && e.getValue() instanceof SettingsPage sp) {
                    sp.restoreAll();
                    n++;
                    break;
                }
            }
        }
        JOptionPane.showMessageDialog(ctx.frame(), n == 0
                ? "Open a page first. Only pages viewed in this window can be restored here."
                : "Restored defaults for " + n + " page(s).", "Restore defaults", JOptionPane.INFORMATION_MESSAGE);
    }

    private static void save(Window d, SuiteContext ctx, String kind) {
        JFileChooser fc = new opensuite.ui.FileChooser();
        fc.setSelectedFile(new java.io.File("opensuite-" + kind + "-settings.properties"));
        if (fc.showSaveDialog(d) != JFileChooser.APPROVE_OPTION) return;
        try {
            StateIO.SettingsTransferResult res = StateIO.exportSettingsToFile(ctx.settings(), kind, fc.getSelectedFile().toPath());
            StringBuilder msg = new StringBuilder();
            msg.append("Saved ").append(res.settings().size()).append(" ").append(kind).append(" setting(s).");
            if (res.excludedSensitiveOrUnallowlisted() > 0) {
                msg.append("\n").append(res.excludedSensitiveOrUnallowlisted())
                        .append(" sensitive, local-only, or unallowlisted setting(s) (such as credentials, tokens, keys, TLS trust, REST API, and local paths) were excluded from export.");
            }
            if (res.excludedOtherCategory() > 0) {
                msg.append("\n").append(res.excludedOtherCategory())
                        .append(" setting(s) belonging to another settings category were left out.");
            }
            JOptionPane.showMessageDialog(d, msg.toString(), "Save settings", JOptionPane.INFORMATION_MESSAGE);
        } catch (java.io.IOException e) {
            JOptionPane.showMessageDialog(d, "Could not save: " + e.getMessage(), "Save settings", JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Used by {@code ProjectTrustTest}. */
    static Map<String, String> settingsOfKind(Map<String, String> all, String kind) {
        return StateIO.exportableSettings(all, kind);
    }

    private static void load(Window d, SuiteContext ctx, String kind) {
        JFileChooser fc = new opensuite.ui.FileChooser();
        if (fc.showOpenDialog(d) != JFileChooser.APPROVE_OPTION) return;
        try {
            StateIO.SettingsTransferResult res = StateIO.importSettingsFromFile(ctx.settings(), kind, fc.getSelectedFile().toPath());
            ctx.rebindPassiveSettings();
            StringBuilder msg = new StringBuilder();
            msg.append("Loaded ").append(res.settings().size()).append(" ").append(kind).append(" setting(s). Reopen Settings to see them.");
            if (res.excludedSensitiveOrUnallowlisted() > 0) {
                msg.append("\n").append(res.excludedSensitiveOrUnallowlisted())
                        .append(" setting(s) were rejected because they are sensitive, local-only, or not on the safe allowlist.");
            }
            if (res.excludedOtherCategory() > 0) {
                msg.append("\n").append(res.excludedOtherCategory())
                        .append(" setting(s) were left out because they belong to a different settings category.");
            }
            JOptionPane.showMessageDialog(d, msg.toString(), "Load settings", JOptionPane.INFORMATION_MESSAGE);
        } catch (java.io.IOException | IllegalArgumentException e) {
            JOptionPane.showMessageDialog(d, "Could not load: " + e.getMessage(), "Load settings", JOptionPane.ERROR_MESSAGE);
        }
    }

    public static JComponent launcher(SuiteContext ctx, String category, String heading, String note) {
        JPanel page = new JPanel(new BorderLayout());
        page.setBorder(Ui.pad(16, 16, 16, 16));
        page.putClientProperty(LAUNCH_CATEGORY, category);
        page.putClientProperty(LAUNCH_CONTEXT, ctx);
        page.getAccessibleContext().setAccessibleDescription(heading + ". " + note);
        return page;
    }

    private static final String LAUNCH_CATEGORY = "opensuite.settingsLauncher.category";
    private static final String LAUNCH_CONTEXT  = "opensuite.settingsLauncher.context";

    public static void wireLaunchers(JTabbedPane tabs) {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (categoryOf(tabs.getComponentAt(i)) != null) {
                tabs.setIconAt(i, Glyphs.settingsTabIcon(tabs.isEnabledAt(i)));
                tabs.setDisabledIconAt(i, Glyphs.settingsTabIcon(false));
            }
        }
        final int[] previous = { tabs.getSelectedIndex() };
        tabs.addChangeListener(e -> {
            int i = tabs.getSelectedIndex();
            if (i < 0) return;
            Component c = tabs.getComponentAt(i);
            String category = categoryOf(c);
            if (category == null) {
                previous[0] = i;
                return;
            }
            int back = previous[0] >= 0 && previous[0] != i && previous[0] < tabs.getTabCount() ? previous[0] : 0;
            SuiteContext ctx = (SuiteContext) ((JComponent) c).getClientProperty(LAUNCH_CONTEXT);
            SwingUtilities.invokeLater(() -> {
                tabs.setSelectedIndex(back);
                Window w = ctx != null && ctx.frame() instanceof Window win ? win : null;
                open(w, ctx, category);
            });
        });
    }

    private static String categoryOf(Component c) {
        return c instanceof JComponent jc ? (String) jc.getClientProperty(LAUNCH_CATEGORY) : null;
    }
}
