package opensuite.ui;

import opensuite.core.*;
import opensuite.ui.api.SettingsDialogHost;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.WorkbenchHost;
import opensuite.ui.theme.FlatTabbedPaneUI;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Desktop and offline-preview composition root extending the canonical {@link WorkbenchShell}.
 *
 * <p>Binds {@link SuiteContext}, {@link ToolModule} tabs and menus, {@link AlertsPanel},
 * {@link IssuesPanel}, {@link StateIO}, and {@link MemoryUse} without duplicating
 * outer frame chrome, navigation strip, status bar, or keyboard-shortcut presentation.
 */
public class SuiteFrame extends WorkbenchShell implements ToolHost {

    private final SuiteContext ctx;
    private final String baseTitle;
    private final List<ToolModule> modules = new ArrayList<>();
    private final DesktopWorkbenchHost desktopHost;
    private final Timer autosaveTimer;
    private boolean built;
    private AlertsPanel alertsPanel;
    private IssuesPanel issuesPanel;
    private opensuite.session.SessionPanel sessionPanel;
    private ConfigLibraryPanel configLibrary;

    /** The project's name for the title bar: its file name without the ending, or the temporary project. */
    static String projectLabel(java.io.File f) {
        if (f == null) return "Temporary Project";
        String n = f.getName();
        int dot = n.lastIndexOf('.');
        return dot > 0 ? n.substring(0, dot) : n;
    }

    private static String shellTitle(String title, SuiteContext ctx) {
        String brand = PreviewMode.ACTIVE ? "Axiom Suite  •  Offline preview" : "Axiom Suite";
        return brand + " · " + projectLabel(ctx.projectFile());
    }

    public SuiteFrame(SuiteContext ctx, String title) {
        super(shellTitle(title, ctx));
        this.ctx = ctx;
        this.baseTitle = title;
        ctx.setFrame(this);
        ctx.onProjectFile(() -> SwingUtilities.invokeLater(
                () -> setTitle(shellTitle(baseTitle, ctx))));

        SettingsDialog.register("Sessions", () -> {
            if (sessionPanel == null) sessionPanel = new opensuite.session.SessionPanel(ctx);
            sessionPanel.refreshAll();
            return sessionPanel;
        });
        SettingsDialog.register("Configuration library", () -> {
            if (configLibrary == null) configLibrary = new ConfigLibraryPanel();
            configLibrary.reload();
            return configLibrary;
        });

        ctx.store().setAuditCapBytes(ProjectOptions.auditMemoryBytes(ctx.settings()));
        ctx.wsStore().setCapBytes(ProjectOptions.wsMemoryBytes(ctx.settings()));
        Advisory.bind(ctx.settings());
        Advisory.URL_OPENER = AboutDialog::open;

        PlatformAuth.setPrompter((host, schemes) -> {
            PlatformAuth.Login[] typed = new PlatformAuth.Login[1];
            Runnable ask = () -> {
                JTextField user = Ui.field("", 20), domain = Ui.field("", 20);
                JPasswordField password = Ui.passwordField("");
                password.setFont(Ui.PLAIN);
                JPanel form = Ui.vbox(Ui.label(host + " requires credentials (" + schemes + ")."), Box.createVerticalStrut(8),
                        Ui.form("Username:", user, "Password:", password, "Domain (NTLM only):", domain));
                form.setBorder(Ui.pad(10, 10, 10, 10));
                if (JOptionPane.showConfirmDialog(this, form, "Platform authentication",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION
                        && !user.getText().isBlank()) {
                    typed[0] = new PlatformAuth.Login("", user.getText().strip(),
                            new String(password.getPassword()), domain.getText().strip(), "");
                }
            };
            try {
                if (SwingUtilities.isEventDispatchThread()) ask.run();
                else SwingUtilities.invokeAndWait(ask);
            } catch (Exception e) { return null; }
            return typed[0];
        });

        Runnable timeouts = () -> HttpClient.setDefaultTimeouts(
                ctx.settings().getInt("timeout.connect", 120), ctx.settings().getInt("timeout.read", 120));
        timeouts.run();
        ctx.settings().addListener(key -> {
            if (key.startsWith("timeout.")) timeouts.run();
            if (ProjectOptions.AUDIT_MEMORY_MB.equals(key))
                ctx.store().setAuditCapBytes(ProjectOptions.auditMemoryBytes(ctx.settings()));
            if (ProjectOptions.WS_MEMORY_MB.equals(key))
                ctx.wsStore().setCapBytes(ProjectOptions.wsMemoryBytes(ctx.settings()));
        });

        this.desktopHost = new DesktopWorkbenchHost();
        initShell(desktopHost);

        if (Desktop.isDesktopSupported()) {
            Desktop d = Desktop.getDesktop();
            if (d.isSupported(Desktop.Action.APP_QUIT_HANDLER)) d.setQuitHandler((e, r) -> { r.cancelQuit(); confirmExit(); });
            if (d.isSupported(Desktop.Action.APP_ABOUT)) d.setAboutHandler(e -> AboutDialog.show(this));
            if (d.isSupported(Desktop.Action.APP_PREFERENCES)) d.setPreferencesHandler(e -> SettingsDialog.open(this, ctx));
        }

        autosaveTimer = new Timer(30_000, e -> StateIO.autosave(ctx, size -> setStatus(
                "Project saved at " + java.time.LocalTime.now().withNano(0) + ", "
                        + ProjectSizeDialog.human(size) + " on disk")));
        autosaveTimer.setRepeats(true);
        autosaveTimer.start();
    }

    private final class DesktopWorkbenchHost implements WorkbenchHost {
        private final SettingsDialogHost dialogHost = new SettingsDialog.DesktopSettingsDialogHost(ctx);

        @Override public SettingsHost settingsHost() { return ctx; }
        @Override public SettingsDialogHost settingsDialogHost() { return dialogHost; }
        @Override public ExecutionProfile executionProfile() {
            return PreviewMode.ACTIVE ? ExecutionProfile.OFFLINE_PREVIEW : ExecutionProfile.DESKTOP;
        }
        @Override public String windowTitle() { return shellTitle(baseTitle, ctx); }
        @Override public List<ToolDescriptor> tools() { return List.of(); }

        @Override public boolean canOpenSettings() { return true; }
        @Override public boolean canOpenBrowser() { return !PreviewMode.ACTIVE; }
        @Override public boolean canOpenCommandPalette() { return true; }
        @Override public boolean canOpenSearch() { return true; }
        @Override public boolean canViewEventLog() { return true; }
        @Override public boolean canViewAllIssues() { return true; }

        @Override public void openSettings(Window owner, String initialPath) {
            SettingsDialog.open(owner, ctx, initialPath);
        }
        @Override public void openBrowser(Window owner) {
            if (PreviewMode.ACTIVE) throw new SecurityException("Browser disabled in offline preview mode");
            launchBrowser();
        }
        @Override public void openCommandPalette(Component anchor) {
            openPalette(anchor != null ? anchor : consoleActionButton());
        }
        @Override public void openSearch(Window owner) {
            new SearchWindow(ctx).setVisible(true);
        }
        @Override public JComponent eventLogPanel() { return alertsPanel; }
        @Override public String eventLogTooltip() { return ctx.alerts().size() + " events"; }
        @Override public JComponent allIssuesPanel() { return issuesPanel; }
        @Override public String allIssuesTooltip() {
            return PreviewMode.ACTIVE
                    ? ctx.issues().size() + " synthetic preview items"
                    : ctx.issues().size() + " issues";
        }
        @Override public void requestClose() { confirmExit(); }

        @Override public void populateBrandMenu(JMenu suite) {
            addItem(suite, "Search", e -> new SearchWindow(ctx).setVisible(true));
            addItem(suite, "Configuration library", e -> SettingsDialog.open(SuiteFrame.this, ctx, "Configuration library"));
            suite.add(SettingsDialog.userSettingsMenu(SuiteFrame.this, ctx));
            suite.addSeparator();
            addItem(suite, "Save state", e -> StateIO.saveDialog(ctx, SuiteFrame.this));
            addItem(suite, "Restore state", e -> StateIO.restoreDialog(ctx, SuiteFrame.this));
        }

        @Override public List<JMenu> extraMenus() {
            List<JMenu> list = new ArrayList<>();
            JMenu project = new JMenu("Project");
            project.setFont(Ui.PLAIN);
            project.add(SettingsDialog.projectSettingsMenu(SuiteFrame.this, ctx));
            addItem(project, "Rename", e -> renameProject());
            addItem(project, "Save copy", e -> saveProjectCopy());
            addItem(project, "Import project file", e -> StateIO.restoreDialog(ctx, SuiteFrame.this));
            project.addSeparator();
            addItem(project, "Review workspace", e -> ReviewWorkspace.open(SuiteFrame.this, ctx));
            addItem(project, "Project size", e -> ProjectSizeDialog.show(SuiteFrame.this, ctx));
            list.add(project);

            for (ToolModule m : modules) {
                JMenu[] ms = m.menus();
                if (ms == null) continue;
                for (JMenu x : ms) {
                    x.setFont(Ui.PLAIN);
                    x.setText(capitalise(x.getText()));
                    list.add(x);
                }
            }
            return list;
        }

        @Override public TelemetrySnapshot readTelemetry() {
            MemoryUse.Reading m = MemoryUse.latest();
            Runtime rt = Runtime.getRuntime();
            long heapUsed = Math.max(0L, rt.totalMemory() - rt.freeMemory());
            long heapMax = Math.max(1L, rt.maxMemory());
            String label;
            double fraction;
            String tip;
            if (m.whole() && m.machine() > 0) {
                label = "JVM heap: " + memory(heapUsed) + " / " + memory(heapMax)
                        + "  •  Process: " + memory(m.total()) + " / Host: " + memory(m.machine());
                fraction = (double) m.total() / m.machine();
                tip = "<html><b>Resource telemetry</b>"
                        + "<br>JVM heap: " + memory(heapUsed) + " used of " + memory(heapMax) + " max"
                        + "<br>Suite process total: " + memory(m.total()) + " (app " + memory(m.app()) + ")"

                        + "<br>Browsers / helper processes: " + memory(m.others())
                        + (m.data() > 0 ? "<br>Scan data in memory: " + memory(m.data()) : "")
                        + "<br><br>Host RAM: " + memory(m.machine()) + " (" + memory(m.available()) + " available)</html>";
            } else {
                label = "JVM heap: " + memory(heapUsed) + " / " + memory(heapMax);
                fraction = (double) heapUsed / heapMax;
                tip = "<html>JVM heap: " + memory(heapUsed) + " used of " + memory(heapMax) + " max"
 + "</html>";
            }
            return new TelemetrySnapshot(" ", label, fraction, tip, true);
        }

        @Override public void installAdditionalHotkeys(JFrame frame) {
            Hotkeys.install(ctx.settings(), SuiteFrame.this);
        }
    }

    /** A byte count written as "149.8MB" below a gigabyte, "15.61GB" above. */
    static String memory(long bytes) {
        double mb = bytes / (1024.0 * 1024.0);
        if (mb >= 1024) return String.format(java.util.Locale.ROOT, "%.2fGB", mb / 1024.0);
        return String.format(java.util.Locale.ROOT, "%.1fMB", mb);
    }

    /** Register a tool. Call before {@link #buildUi()}; after it, {@link #toolAdded}. */
    public void register(ToolModule m) {
        modules.add(m);
        ctx.registerTool(m);
    }

    /** Build the tab strip and menu bar from everything registered. */
    public void buildUi() {
        for (ToolModule m : modules) m.init(ctx);
        for (ToolModule m : modules) installTab(m);

        alertsPanel = new AlertsPanel(ctx);
        issuesPanel = new IssuesPanel(ctx);

        rebuildMenus();

        ctx.addSendListener(tool -> {
            if (!ctx.hasSink(tool)) return;
            if (SwingUtilities.isEventDispatchThread()) badgeTool(tool);
            else SwingUtilities.invokeLater(() -> badgeTool(tool));
        });
        tabs.addChangeListener(e -> FlatTabbedPaneUI.clearAttention(tabs, tabs.getSelectedIndex()));
        ctx.addCountListener((tool, n) -> SwingUtilities.invokeLater(() -> countTool(tool, n)));
        ctx.addAlertListener(a -> SwingUtilities.invokeLater(() ->
                eventLogButton().setToolTipText(desktopHost.eventLogTooltip())));
        ctx.addIssueListener(new SuiteContext.IssueListener() {
            private void syncTip() {
                SwingUtilities.invokeLater(() -> allIssuesButton().setToolTipText(desktopHost.allIssuesTooltip()));
            }
            @Override public void issueAdded(Issue i) { syncTip(); }
            @Override public void issueUpdated(Issue i) { syncTip(); }
            @Override public void issuesReloaded() { syncTip(); }
        });
        built = true;
    }

    @Override public void toolAdded(ToolModule m) {
        requireBuiltOnEventThread("toolAdded");
        modules.add(m);
        ctx.registerTool(m);
        installTab(m);
        rebuildMenus();
    }

    @Override public void toolRemoved(ToolModule m) {
        requireBuiltOnEventThread("toolRemoved");
        int i = indexOfTool(m.name());
        if (i >= 0) {
            FlatTabbedPaneUI.clearAttention(tabs, i);
            tabs.remove(i);
        }
        modules.remove(m);
        ctx.unregisterTool(m);
        rebuildMenus();
    }

    private void requireBuiltOnEventThread(String call) {
        if (!built) throw new IllegalStateException(call + " before buildUi(); use register while the window is still being built");
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException(call + " must be called on the event thread");
    }

    private void installTab(ToolModule m) {
        if ("scanner".equals(m.name())) {
            SettingsDialog.register("Scanner", () -> {
                JTabbedPane inner = new JTabbedPane();
                inner.setFont(Ui.PLAIN);
                inner.setFocusable(false);
                for (ToolModule.Tab t : m.tabs()) inner.addTab(capitalise(t.title()), t.component());
                SettingsDialog.wireLaunchers(inner);
                return inner;
            });
            return;
        }
        ToolModule.Tab[] mt = m.tabs();
        JComponent comp;
        if (mt.length == 1 && !m.alwaysTabbed()) {
            comp = mt[0].component();
        } else {
            JTabbedPane inner = new JTabbedPane();
            inner.setFont(Ui.PLAIN);
            inner.setFocusable(false);
            for (ToolModule.Tab t : mt) inner.addTab(t.title(), t.component());
            SettingsDialog.wireLaunchers(inner);
            comp = inner;
        }
        tabs.addTab(m.name(), ToolIcons.navigation(m.name()), comp);
    }

    @Override protected void populateViewMenuTail(JMenu view) {
        view.addSeparator();
        JMenu size = new JMenu("Text size");
        size.setFont(Ui.PLAIN);
        int shortcut = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        JMenuItem bigger = new JMenuItem("Increase text size");
        if (Hotkeys.bound(ctx.settings(), "Ctrl+Equals") == null)
            bigger.setAccelerator(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_EQUALS, shortcut));
        bigger.addActionListener(e -> relaunchScaled(currentScale() + 0.25));
        JMenuItem smaller = new JMenuItem("Decrease text size");
        if (Hotkeys.bound(ctx.settings(), "Ctrl+Minus") == null)
            smaller.setAccelerator(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_MINUS, shortcut));
        smaller.addActionListener(e -> relaunchScaled(currentScale() - 0.25));
        JMenuItem reset = new JMenuItem("Reset text size");
        reset.setAccelerator(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_0, shortcut));
        reset.addActionListener(e -> relaunchScaled(1.0));
        for (JMenuItem mi : new JMenuItem[]{ bigger, smaller, reset }) {
            mi.setFont(Ui.PLAIN);
            size.add(mi);
        }
        size.addSeparator();
        for (double f : new double[]{ 1.0, 1.25, 1.5, 2.0 }) {
            final double ff = f;
            JMenuItem mi = new JMenuItem((int) (f * 100) + "%");
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> relaunchScaled(ff));
            size.add(mi);
        }
        view.add(size);
    }

    @Override protected void populateHelpMenu(JMenuBar bar) {
        JMenu help = new JMenu("Help");
        help.setFont(Ui.PLAIN);
        addItem(help, "Axiom Suite documentation", e -> Handbook.open(this, "guide-home"));
        addItem(help, "Getting started", e -> showProxyHelp());
        help.addSeparator();
        addItem(help, "Support Center", e -> AboutDialog.open(Unbuilt.PROJECT_URL + "/issues"));
        addItem(help, "Release notes", e -> AboutDialog.open(Unbuilt.PROJECT_URL + "/releases"));
        addItem(help, "Report bug", e -> AboutDialog.open(Unbuilt.PROJECT_URL + "/issues/new"));
        addItem(help, "Diagnostics", e -> HelpActions.showDiagnostics(this));
        addItem(help, "Health check for browser", e -> {
            opensuite.proxy.ProxyServer server = null;
            for (ToolModule m : modules) if (m instanceof opensuite.proxy.ProxyTool p) { server = p.server(); break; }
            HelpActions.showBrowserHealth(this, server != null && server.anyRunning(), server != null && server.ca() != null);
        });
        help.addSeparator();
        addItem(help, "About", e -> AboutDialog.show(this));
        addItem(help, "Check for updates", e -> AboutDialog.open(Unbuilt.PROJECT_URL + "/releases"));
        addItem(help, "Clean Axiom Suite from computer", e -> HelpActions.cleanFromComputer(this, ctx));
        bar.add(help);
    }

    private void renameProject() {
        if (StateIO.restoreInProgress()) {
            JOptionPane.showMessageDialog(this, "Wait for the current project to finish opening.",
                    "Rename project", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        java.io.File current = ctx.projectFile();
        if (current == null) {
            JOptionPane.showMessageDialog(this,
                    "This session has not been saved as a project. Use Axiom Suite > Save state "
                            + "to save it to a file, then rename it.", "Rename project", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        String name = JOptionPane.showInputDialog(this, "New project name:", RecentProjects.baseName(current));
        if (name == null || name.isBlank()) return;
        name = name.trim();
        if (!StateIO.isProjectName(name)) name += StateIO.EXT;
        java.io.File target = new java.io.File(current.getParentFile(), name);
        if (target.equals(current)) return;
        if (target.exists()) {
            JOptionPane.showMessageDialog(this, "A project called " + target.getName() + " already exists.",
                    "Rename project", JOptionPane.WARNING_MESSAGE);
            return;
        }
        try {
            StateIO.renameProject(ctx, current, target);
            RecentProjects.record(RecentProjects.baseName(target), target);
            ctx.alert("suite", "Project renamed to " + target.getName());
        } catch (java.io.IOException e) {
            JOptionPane.showMessageDialog(this, "Could not rename the project: " + e.getMessage(),
                    "Rename project", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void saveProjectCopy() {
        if (StateIO.restoreInProgress()) {
            JOptionPane.showMessageDialog(this, "Wait for the current project to finish opening.",
                    "Save copy", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        StateIO.SaveOptions opts = StateIO.SaveOptions.fromSettings(ctx);
        JCheckBox inScope = Ui.check("Save in-scope items only", false);
        JCheckBox tasks = Ui.check("Include the scans on the dashboard", true);
        JCheckBox audit = Ui.check("Keep full audit responses", opts.keepAuditBodies);
        java.util.LinkedHashMap<String, JCheckBox> tools = new java.util.LinkedHashMap<>();
        for (LogEntry e : ctx.store().all()) {
            tools.computeIfAbsent(e.tool(), t -> Ui.check(t, true));
        }
        JPanel toolBox = new JPanel();
        toolBox.setLayout(new BoxLayout(toolBox, BoxLayout.Y_AXIS));
        toolBox.setOpaque(false);
        for (JCheckBox b : tools.values()) { b.setAlignmentX(Component.LEFT_ALIGNMENT); toolBox.add(b); }
        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setBorder(Ui.pad(4, 4, 4, 4));
        JLabel lead = Ui.label("Select the contents of the copy.");
        lead.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(lead);
        JLabel privacy = Ui.label("<html>Scope or history filters omit reviews, bookmarks, session cookies, macros,<br>"
                + "saved scope, settings, task cards and all tool state. Included traffic may still<br>"
                + "contain credentials. Tool selection filters HTTP history only."
                + (opts.bodyCapBytes > 0 ? "<br>Body limit " + opts.bodyCapBytes
                    + " bytes. Reviews and bookmarks are omitted even without filters." : "") + "</html>");
        java.awt.event.ItemListener updateTasks = event -> tasks.setEnabled(!inScope.isSelected()
                && tools.values().stream().allMatch(JCheckBox::isSelected));
        inScope.addItemListener(updateTasks);
        for (JCheckBox box : tools.values()) box.addItemListener(updateTasks);
        privacy.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(privacy);
        body.add(Box.createVerticalStrut(10));
        inScope.setAlignmentX(Component.LEFT_ALIGNMENT); body.add(inScope);
        tasks.setAlignmentX(Component.LEFT_ALIGNMENT); body.add(tasks);
        audit.setAlignmentX(Component.LEFT_ALIGNMENT); body.add(audit);
        if (!tools.isEmpty()) {
            body.add(Box.createVerticalStrut(10));
            JLabel th = Ui.label("History from these tools:");
            th.setAlignmentX(Component.LEFT_ALIGNMENT);
            body.add(th);
            toolBox.setBorder(Ui.pad(2, 16, 0, 0));
            toolBox.setAlignmentX(Component.LEFT_ALIGNMENT);
            body.add(toolBox);
        }
        int r = JOptionPane.showOptionDialog(this, body, "Save copy", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, new Object[]{ "Choose file...", "Cancel" }, "Choose file...");
        if (r != 0) return;
        opts.inScopeOnly = inScope.isSelected();
        opts.includeTasks = tasks.isEnabled() && tasks.isSelected();
        opts.keepAuditBodies = audit.isSelected();
        if (!tools.isEmpty()) {
            opts.tools = new java.util.HashSet<>();
            for (var en : tools.entrySet()) if (en.getValue().isSelected()) opts.tools.add(en.getKey());
            if (opts.tools.size() == tools.size()) opts.tools = null;
        }

        JFileChooser fc = new FileChooser();
        fc.setDialogTitle("Save copy");
        java.io.File current = ctx.projectFile();
        fc.setSelectedFile(current != null
                ? new java.io.File(current.getParentFile(), RecentProjects.baseName(current) + "-copy" + StateIO.EXT)
                : new java.io.File(StateIO.defaultProjectFileName()));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        java.io.File f = fc.getSelectedFile();
        if (!StateIO.isProjectName(f.getName())) f = new java.io.File(f.getParentFile(), f.getName() + StateIO.EXT);
        if (f.exists() && JOptionPane.showConfirmDialog(this, "This file already exists. Overwrite it?",
                "Save copy", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
        try {
            StateIO.saveCopy(ctx, f, opts);
            ctx.alert("suite", "Copy saved to " + f.getName() + ", " + ProjectSizeDialog.human(f.length()));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Could not save the copy: " + e.getMessage(),
                    "Save copy", JOptionPane.ERROR_MESSAGE);
        }
    }

    public void launchBrowserPublic() { launchBrowser(); }

    private void launchBrowser() {
        opensuite.proxy.ProxyServer server = null;
        for (ToolModule m : modules) {
            if (m instanceof opensuite.proxy.ProxyTool p) { server = p.server(); break; }
        }
        if (server == null) {
            JOptionPane.showMessageDialog(this, "The proxy is not running, so the browser cannot be launched.",
                    "Open browser", JOptionPane.WARNING_MESSAGE);
            return;
        }
        opensuite.proxy.BrowserSetup.open(this, ctx, server);
    }

    private void openPalette(Component anchor) {
        java.util.Map<String, List<String>> tools = new java.util.LinkedHashMap<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            List<String> subs = new ArrayList<>();
            if (tabs.getComponentAt(i) instanceof JTabbedPane inner)
                for (int j = 0; j < inner.getTabCount(); j++) subs.add(inner.getTitleAt(j));
            tools.put(plainToolTitle(tabs.getTitleAt(i)), subs);
        }
        CommandPalette.show(anchor, ctx, tools, (tool, sub) -> {
            selectTool(tool);
            if (sub != null) {
                int i = indexOfTool(tool);
                if (i >= 0 && tabs.getComponentAt(i) instanceof JTabbedPane inner)
                    for (int j = 0; j < inner.getTabCount(); j++) if (inner.getTitleAt(j).equals(sub)) inner.setSelectedIndex(j);
            }
        });
    }

    public void countTool(String name, int count) {
        int i = indexOfTool(name);
        if (i < 0) return;
        String title = count > 0 ? name + " (" + count + ")" : name;
        if (!title.equals(tabs.getTitleAt(i))) {
            tabs.setTitleAt(i, title);
            FlatTabbedPaneUI.setCountPending(tabs, i, count > 0);
        }
    }

    private int indexOfTool(String name) {
        for (int i = 0; i < tabs.getTabCount(); i++) if (plainToolTitle(tabs.getTitleAt(i)).equals(name)) return i;
        return -1;
    }

    public void badgeTool(String name) {
        FlatTabbedPaneUI.markUnread(tabs, indexOfTool(name));
    }

    private void showProxyHelp() {
        JOptionPane.showMessageDialog(this,
                "1. Set your browser's HTTP and HTTPS proxy to 127.0.0.1 port " + opensuite.proxy.ProxyListener.DEFAULT_PORT + ".\n"
                        + "2. Browse to http://axiom/ (or http://opensuite/ alias) and install the CA certificate (http://axiom/cert/der or /pem).\n"
                        + "3. Trust it for identifying websites, then reload your target.\n\n"
                        + "Traffic appears on the proxy history tab and builds the target site map.",
                "Proxy setup", JOptionPane.INFORMATION_MESSAGE);
    }

    private void addItem(JMenu menu, String label, java.awt.event.ActionListener l) {
        JMenuItem mi = new JMenuItem(Ui.sentence(label));
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(l);
        menu.add(mi);
    }

    public SuiteContext context() { return ctx; }

    public String selectedTool() {
        int i = tabs.getSelectedIndex();
        return i < 0 ? "" : plainToolTitle(tabs.getTitleAt(i));
    }

    /** Jump to the Proxy > HTTP history tab and select the exchange with the given number. */
    public boolean jumpToProxyExchange(int exchangeNumber) {
        for (ToolModule m : modules) {
            if (m instanceof opensuite.proxy.ProxyTool pt) {
                selectTool("proxy");
                int proxyIdx = indexOfTool("proxy");
                if (proxyIdx >= 0 && tabs.getComponentAt(proxyIdx) instanceof JTabbedPane inner) {
                    for (int j = 0; j < inner.getTabCount(); j++) {
                        if ("HTTP history".equals(inner.getTitleAt(j))) {
                            inner.setSelectedIndex(j);
                            break;
                        }
                    }
                }
                return pt.showExchangeInHistory(exchangeNumber);
            }
        }
        return false;
    }

    public void selectTool(String name) {
        int i = indexOfTool(name);
        if (i >= 0) tabs.setSelectedIndex(i);
    }

    public void flashTool(String name) {
        FlatTabbedPaneUI.flash(tabs, indexOfTool(name), 900);
    }

    private double currentScale() {
        String s = System.getProperty("opensuite.scaled");
        if (s != null) try { return Double.parseDouble(s); } catch (Exception ignored) {}
        return UiScale.desired();
    }

    private void relaunchScaled(double scale) {
        if (Math.abs(UiScale.clamp(scale) - currentScale()) < 0.001) return;
        Restart.ask(this, ctx, "the new text size", () -> UiScale.changeTo(scale, Restart.arguments(ctx)), null);
    }

    public void refitAfterScale() {
        if (getExtendedState() == Frame.MAXIMIZED_BOTH) { validate(); repaint(); return; }
        Rectangle screen = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        int w = Math.min(getWidth(), screen.width);
        int h = Math.min(getHeight(), screen.height);
        setSize(w, h);
        validate();
        repaint();
    }

    private void confirmExit() {
        boolean scanning = false;
        for (ScanTask t : ctx.tasks())
            if (t.sites().size() > 0 && t.state() != ScanTask.State.FINISHED) scanning = true;
        boolean unsaved = ctx.projectFile() == null && (!ctx.store().all().isEmpty() || !ctx.issues().isEmpty());
        String risk = ExitPrompt.risk(scanning, unsaved);
        if (risk.isEmpty() || ctx.settings().getBool("suite.noConfirmClose", false)) { exitNow(); return; }
        ExitPrompt.ask(this, risk, this::exitNow);
    }

    private void exitNow() {
        if (StateIO.restoreInProgress()) {
            JOptionPane.showMessageDialog(this, "Wait for the current project to finish opening before exiting.",
                    "Exit", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        AutoBackup.stop();
        java.io.File project = ctx.projectFile();
        if (project != null) {
            setStatus("Saving project " + project.getName() + "...");
            try {
                StateIO.save(ctx, project);
                AutoBackup.onCleanExit(ctx);
            } catch (Exception e) {
                int again = JOptionPane.showConfirmDialog(this,
                        "Could not save the project to " + project.getName() + ":\n" + e.getMessage()
                                + "\n\nExit anyway and discard unsaved work?",
                        "Save project", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
                if (again != JOptionPane.YES_OPTION) { setStatus(" "); return; }
            }
        }
        for (ToolModule m : modules) {
            try { m.shutdown(); }
            catch (Throwable e) { Debug.error("tool '" + m.name() + "' failed to shut down", e); }
        }
        try { opensuite.proxy.EmbeddedBrowser.shutdown(); }
        catch (Throwable e) { Debug.error("the testing browser failed to close", e); }
        try { ctx.wsStore().useStore(null); }
        catch (Throwable e) { Debug.error("could not close websocket store", e); }
        try { ctx.store().useStore(null); }
        catch (Throwable e) { Debug.error("could not close project store", e); }
        StateIO.closeProject(ctx);
        dispose();
        System.exit(0);
    }

    @Override public void dispose() {
        if (autosaveTimer != null) autosaveTimer.stop();
        super.dispose();
    }
}
