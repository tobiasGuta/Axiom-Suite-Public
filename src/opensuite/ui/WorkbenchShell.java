package opensuite.ui;

import opensuite.ui.api.Capability;
import opensuite.ui.api.WorkbenchHost;
import opensuite.ui.api.WorkbenchHost.TelemetrySnapshot;
import opensuite.ui.api.WorkbenchHost.ToolDescriptor;

import javax.swing.*;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical native Swing application shell shared across desktop, offline preview,
 * and restricted disposable laboratory execution profiles.
 *
 * <p>Owns the outer {@link JFrame}, optional merged {@link TitleBar}, menu bar,
 * horizontal navigation strip, top-right utility strip, collapsible bottom
 * drawer, keyboard shortcuts, and unified status bar. All privileged operations
 * are delegated through {@link WorkbenchHost} and fail closed with {@link SecurityException}.
 */
public class WorkbenchShell extends JFrame {

    private WorkbenchHost host;
    protected final JTabbedPane tabs = WorkbenchView.navigation();
    protected final JMenuBar menuBar = new JMenuBar();
    private final JSplitPane centreSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
    private final JPanel bottomDock = new JPanel(new BorderLayout());
    private String bottomShowing;

    // ---- Top-right utility strip ----
    private final JPanel toolsStrip = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
    private JButton browserBtn;
    private JButton consoleBtn;
    private JButton searchBtn;
    private JButton settingsBtn;

    // ---- Unified status bar ----
    private JPanel statusBarPanel;
    private final JLabel profileBadgeLabel = new JLabel();
    private final JLabel sessionSummaryLabel = new JLabel();
    private final JButton eventLogBtn = new JButton("Event log");
    private final JButton issuesBtn = new JButton("All issues");
    private final JLabel statusLabel = new JLabel(" ");
    private final JLabel memoryInfo = new JLabel(ToolIcons.info());
    private final JLabel memoryLabel = new JLabel();
    private final MemoryMeter memoryMeter = new MemoryMeter();
    private final JButton endSessionBtn = Ui.button("End session");
    private Timer telemetryTimer;
    private boolean initialized;

    public WorkbenchShell(WorkbenchHost host) {
        super(Objects.requireNonNull(host, "host").windowTitle());
        initShell(host);
    }

    /** Protected constructor for {@link SuiteFrame} so subclass fields are initialized before {@link #initShell(WorkbenchHost)}. */
    protected WorkbenchShell(String initialTitle) {
        super(initialTitle);
    }

    protected final void initShell(WorkbenchHost host) {
        if (this.initialized) return;
        this.host = Objects.requireNonNull(host, "host");
        this.initialized = true;

        setIconImages(AppIcon.images());
        if (Taskbar.isTaskbarSupported() && Taskbar.getTaskbar().isSupported(Taskbar.Feature.ICON_IMAGE)) {
            Taskbar.getTaskbar().setIconImage(AppIcon.images().stream()
                    .max(java.util.Comparator.comparingInt(java.awt.image.BufferedImage::getWidth))
                    .orElseThrow());
        }
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) {
                WorkbenchShell.this.host.requestClose();
            }
        });

        tabs.setFont(Ui.PLAIN);
        tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        setLayout(new BorderLayout());

        centreSplit.setTopComponent(buildCenter());
        bottomDock.setOpaque(false);
        bottomDock.setVisible(false);
        centreSplit.setBottomComponent(bottomDock);
        centreSplit.setDividerSize(0);
        centreSplit.setBorder(null);
        centreSplit.setResizeWeight(1.0);
        add(centreSplit, BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);

        if (host.mergeTitleBar()) TitleBar.install(this, menuBar);
        else setJMenuBar(menuBar);

        installToolsFromHost();
        rebuildMenus();
        installShellShortcuts();
        host.installAdditionalHotkeys(this);

        host.onTelemetryChanged(() -> {
            if (SwingUtilities.isEventDispatchThread()) refreshTelemetry();
            else SwingUtilities.invokeLater(this::refreshTelemetry);
        });
        telemetryTimer = new Timer(2000, e -> refreshTelemetry());
        telemetryTimer.start();
        refreshTelemetry();
    }

    public WorkbenchHost host() { return host; }
    public JTabbedPane tabsPane() { return tabs; }
    public JMenuBar shellMenuBar() { return menuBar; }
    public JPanel statusBarPanel() { return statusBarPanel; }
    public JButton browserActionButton() { return browserBtn; }
    public JButton consoleActionButton() { return consoleBtn; }
    public JButton searchActionButton() { return searchBtn; }
    public JButton settingsActionButton() { return settingsBtn; }
    public JButton eventLogButton() { return eventLogBtn; }
    public JButton allIssuesButton() { return issuesBtn; }
    public JButton endSessionButton() { return endSessionBtn; }
    public JLabel memoryLabel() { return memoryLabel; }
    public JLabel profileBadgeLabel() { return profileBadgeLabel; }
    public JLabel statusLabel() { return statusLabel; }

    public void openSettings(String initialPath) {
        host.capabilities().require(Capability.APPEARANCE_SETTINGS);
        host.openSettings(this, initialPath);
    }

    public void selectToolById(String id) {
        if (id == null) return;
        for (int i = 0; i < tabs.getTabCount(); i++) {
            String t = tabs.getTitleAt(i);
            if (t != null && plainToolTitle(t).equalsIgnoreCase(id) && tabs.isEnabledAt(i)) {
                tabs.setSelectedIndex(i);
                return;
            }
        }
    }

    public String selectedToolId() {
        int i = tabs.getSelectedIndex();
        return i < 0 ? "" : plainToolTitle(tabs.getTitleAt(i)).toLowerCase(java.util.Locale.ROOT);
    }

    private static final java.util.regex.Pattern TOOL_COUNT = java.util.regex.Pattern.compile(" \\(\\d+\\)$");

    protected static String plainToolTitle(String t) {
        if (t == null) return "";
        return TOOL_COUNT.matcher(t).replaceFirst("");
    }

    protected final void installToolsFromHost() {
        tabs.removeAll();
        List<ToolDescriptor> tools = host.tools();
        if (tools == null) return;
        for (ToolDescriptor td : tools) {
            JComponent comp = td.enabled() && td.component() != null ? td.component() : new JPanel();
            tabs.addTab(td.title(), ToolIcons.navigation(td.id()), comp);
            int idx = tabs.getTabCount() - 1;
            tabs.setEnabledAt(idx, td.enabled());
            if (!td.enabled() && !td.unavailableReason().isEmpty()) {
                tabs.setToolTipTextAt(idx, td.unavailableReason());
            }
        }
    }

    protected final void rebuildMenus() {
        menuBar.removeAll();

        JMenu brand = new JMenu(host.applicationBrand());
        brand.setFont(Ui.PLAIN);
        JMenuItem settingsItem = new JMenuItem("Settings");
        settingsItem.setFont(Ui.PLAIN);
        settingsItem.setEnabled(host.canOpenSettings());
        settingsItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_COMMA,
                Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));
        if (!host.canOpenSettings()) settingsItem.setToolTipText(host.unavailableReason());
        settingsItem.addActionListener(e -> openSettings(null));
        brand.add(settingsItem);
        host.populateBrandMenu(brand);
        if (brand.getItemCount() > 0 && !(brand.getMenuComponent(brand.getMenuComponentCount() - 1) instanceof JSeparator)) {
            brand.addSeparator();
        }
        JMenuItem closeItem = new JMenuItem(host.showEndSessionAction() ? host.endSessionLabel() : "Exit");
        closeItem.setFont(Ui.PLAIN);
        closeItem.addActionListener(e -> host.requestClose());
        brand.add(closeItem);
        menuBar.add(brand);

        List<JMenu> extras = host.extraMenus();
        if (extras != null) {
            for (JMenu m : extras) {
                if (m == null) continue;
                m.setFont(Ui.PLAIN);
                menuBar.add(m);
            }
        }

        JMenu view = new JMenu("View");
        view.setFont(Ui.PLAIN);
        JMenuItem restoreLayout = new JMenuItem("Restore default tab layout");
        restoreLayout.setFont(Ui.PLAIN);
        restoreLayout.addActionListener(e -> {
            if (bottomShowing != null) toggleBottom(bottomShowing, null);
            for (int i = 0; i < tabs.getTabCount(); i++) {
                if (tabs.isEnabledAt(i)) {
                    tabs.setSelectedIndex(i);
                    break;
                }
            }
        });
        view.add(restoreLayout);
        view.addSeparator();
        java.util.TreeMap<String, Integer> byName = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (tabs.isEnabledAt(i)) {
                byName.put(capitalise(plainToolTitle(tabs.getTitleAt(i))), i);
            }
        }
        for (Map.Entry<String, Integer> t : byName.entrySet()) {
            final int idx = t.getValue();
            JMenuItem mi = new JMenuItem(t.getKey());
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> tabs.setSelectedIndex(idx));
            view.add(mi);
        }
        populateViewMenuTail(view);
        menuBar.add(view);

        populateHelpMenu(menuBar);
        menuBar.revalidate();
        menuBar.repaint();
    }

    /** Hook for desktop subclass to append Text size controls under View. */
    protected void populateViewMenuTail(JMenu viewMenu) {}

    /** Hook for desktop subclass to append Help menu. */
    protected void populateHelpMenu(JMenuBar bar) {}

    private JComponent buildCenter() {
        toolsStrip.removeAll();
        toolsStrip.setOpaque(false);

        int mod = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        String shortcutPrefix = opensuite.core.Os.MAC ? "Cmd" : "Ctrl";

        browserBtn = iconButton(ToolIcons.browser(),
                host.canOpenBrowser() ? "Open browser" : host.unavailableReason(),
                host.canOpenBrowser(), () -> host.openBrowser(this));
        consoleBtn = iconButton(ToolIcons.console(),
                host.canOpenCommandPalette() ? "Command palette (" + shortcutPrefix + "+K)" : host.unavailableReason(),
                host.canOpenCommandPalette(), () -> host.openCommandPalette(consoleBtn));
        searchBtn = iconButton(ToolIcons.search(),
                host.canOpenSearch() ? "Search" : host.unavailableReason(),
                host.canOpenSearch(), () -> host.openSearch(this));
        settingsBtn = iconButton(ToolIcons.gear(),
                host.canOpenSettings() ? "Settings" : host.unavailableReason(),
                host.canOpenSettings(), () -> openSettings(null));

        Map<String, JButton> byName = new LinkedHashMap<>();
        byName.put("Open browser", browserBtn);
        byName.put("Open command palette", consoleBtn);
        byName.put("Open search window", searchBtn);

        for (String name : host.titleActionOrder()) {
            JButton b = byName.get(name);
            if (b != null) toolsStrip.add(b);
        }
        toolsStrip.add(settingsBtn);

        return WorkbenchView.center(tabs, toolsStrip);
    }

    private JButton iconButton(Icon icon, String tip, boolean enabled, Runnable action) {
        JButton b = new JButton(icon);
        b.setToolTipText(Ui.tip(tip));
        b.setFocusable(false);
        b.setContentAreaFilled(false);
        b.setEnabled(enabled);
        b.setBorder(BorderFactory.createEmptyBorder(2, 5, 2, 4));
        b.setCursor(enabled ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) : Cursor.getDefaultCursor());
        b.addActionListener(e -> action.run());
        return b;
    }

    private JPanel buildStatusBar() {
        JPanel p = new JPanel(new BorderLayout());
        statusBarPanel = p;
        p.setBackground(Theme.CHROME);
        p.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Ui.pad(0, 13, 0, 14)));
        p.setPreferredSize(new Dimension(10, host.mergeTitleBar() ? Ui.tall(39) : Ui.tall(40)));

        boolean showProfileBadge = host.executionProfile() != WorkbenchHost.ExecutionProfile.DESKTOP;
        profileBadgeLabel.setFont(Ui.BOLD);
        profileBadgeLabel.setText(host.executionProfile().label());
        profileBadgeLabel.setVisible(showProfileBadge);
        sessionSummaryLabel.setFont(Ui.PLAIN);
        sessionSummaryLabel.setBorder(Ui.pad(0, 0, 0, 18));
        statusLabel.setFont(Ui.PLAIN);
        memoryLabel.setFont(Ui.PLAIN);

        linkify(eventLogBtn, host.canViewEventLog(), host.eventLogTooltip(),
                () -> toggleBottom("Event log", host.eventLogPanel()));
        linkify(issuesBtn, host.canViewAllIssues(), host.allIssuesTooltip(),
                () -> toggleBottom("All issues", host.allIssuesPanel()));
        endSessionBtn.setVisible(host.showEndSessionAction());
        endSessionBtn.setText(host.endSessionLabel());
        endSessionBtn.addActionListener(e -> host.requestClose());

        JPanel west = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        west.setOpaque(false);
        if (showProfileBadge) {
            west.add(profileBadgeLabel);
            west.add(Box.createHorizontalStrut(12));
        }
        west.add(sessionSummaryLabel);
        west.add(eventLogBtn);
        west.add(Box.createHorizontalStrut(18));
        west.add(issuesBtn);
        p.add(centred(west), BorderLayout.WEST);

        JPanel east = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        east.setOpaque(false);
        east.add(statusLabel);
        east.add(Box.createHorizontalStrut(14));
        east.add(memoryInfo);
        east.add(Box.createHorizontalStrut(8));
        east.add(memoryLabel);
        east.add(Box.createHorizontalStrut(12));
        east.add(memoryMeter);
        if (host.showEndSessionAction()) {
            east.add(Box.createHorizontalStrut(14));
            east.add(endSessionBtn);
        }
        p.add(centred(east), BorderLayout.EAST);

        Runnable syncTheme = () -> {
            p.setBackground(Theme.CHROME);
            p.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Ui.pad(0, 13, 0, 14)));
            profileBadgeLabel.setForeground(Theme.ACCENT);
            sessionSummaryLabel.setForeground(Theme.MUTED);
            statusLabel.setForeground(Theme.TEXT);
            memoryLabel.setForeground(Theme.TEXT);
            eventLogBtn.setForeground(host.canViewEventLog() ? Theme.TEXT : Theme.DISABLED_TEXT);
            issuesBtn.setForeground(host.canViewAllIssues() ? Theme.TEXT : Theme.DISABLED_TEXT);
        };
        syncTheme.run();
        Theme.bind(p, syncTheme);
        return p;
    }

    /** Open, switch, or close the bottom drawer controlled by status bar links. */
    protected final void toggleBottom(String name, JComponent panel) {
        if (name.equals(bottomShowing)) {
            bottomDock.setVisible(false);
            centreSplit.setDividerSize(0);
            bottomShowing = null;
        } else {
            if (panel == null) return;
            bottomDock.removeAll();
            JPanel head = new JPanel(new BorderLayout());
            head.setOpaque(false);
            head.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 1, 0, Ui.GRID), Ui.pad(4, 10, 4, 6)));
            head.add(Ui.bold(name), BorderLayout.WEST);
            head.add(Glyphs.button(Glyphs.cross(14, Theme.ICON), "Close", () -> toggleBottom(name, panel)), BorderLayout.EAST);
            bottomDock.add(head, BorderLayout.NORTH);
            bottomDock.add(panel, BorderLayout.CENTER);
            bottomDock.setVisible(true);
            Theme.syncSubtree(bottomDock);
            centreSplit.setDividerSize(1);
            centreSplit.setDividerLocation(Math.max(200, centreSplit.getHeight() - 320));
            bottomShowing = name;
        }
        bottomDock.revalidate();
        centreSplit.revalidate();
        repaint();
    }

    private void linkify(JButton b, boolean enabled, String tip, Runnable action) {
        b.setFont(Ui.PLAIN);
        b.setBorder(BorderFactory.createEmptyBorder(1, 2, 1, 2));
        b.setContentAreaFilled(false);
        b.setFocusable(false);
        b.setEnabled(enabled);
        b.setForeground(enabled ? Theme.TEXT : Theme.DISABLED_TEXT);
        b.setToolTipText(tip == null || tip.isEmpty() ? null : tip);
        b.setCursor(enabled ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) : Cursor.getDefaultCursor());
        b.addActionListener(e -> action.run());
    }

    public final void refreshTelemetry() {
        if (host == null) return;
        TelemetrySnapshot snap = host.readTelemetry();
        String summary = host.sessionSummary();
        sessionSummaryLabel.setText(summary == null ? "" : summary);
        sessionSummaryLabel.setVisible(summary != null && !summary.isEmpty());

        if (!snap.statusText().isBlank() || statusLabel.getText().isBlank()) {
            statusLabel.setText(snap.statusText());
        }
        memoryLabel.setText(snap.memoryLabel());
        memoryMeter.setVisible(snap.showMemoryMeter());
        memoryMeter.setFraction(snap.memoryFraction());
        String tip = snap.memoryTooltip().isEmpty() ? null : snap.memoryTooltip();
        memoryLabel.setToolTipText(tip);
        memoryMeter.setToolTipText(tip);
        memoryInfo.setToolTipText(tip);
    }

    public void setStatus(String s) {
        Runnable apply = () -> statusLabel.setText(s == null ? " " : s);
        if (SwingUtilities.isEventDispatchThread()) apply.run();
        else SwingUtilities.invokeLater(apply);
    }

    private void installShellShortcuts() {
        JRootPane rp = getRootPane();
        InputMap im = rp.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW);
        ActionMap am = rp.getActionMap();
        int mod = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();

        im.put(KeyStroke.getKeyStroke(KeyEvent.VK_COMMA, mod), "opensuite.shell.settings");
        am.put("opensuite.shell.settings", new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { openSettings(null); }
        });

        im.put(KeyStroke.getKeyStroke(KeyEvent.VK_K, mod), "opensuite.shell.palette");
        am.put("opensuite.shell.palette", new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { host.openCommandPalette(consoleBtn); }
        });

        im.put(KeyStroke.getKeyStroke(KeyEvent.VK_TAB, KeyEvent.CTRL_DOWN_MASK), "opensuite.shell.nextTab");
        am.put("opensuite.shell.nextTab", new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { cycleEnabledTab(1); }
        });

        im.put(KeyStroke.getKeyStroke(KeyEvent.VK_TAB, KeyEvent.CTRL_DOWN_MASK | KeyEvent.SHIFT_DOWN_MASK),
                "opensuite.shell.prevTab");
        am.put("opensuite.shell.prevTab", new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { cycleEnabledTab(-1); }
        });

        for (int n = 1; n <= 9; n++) {
            final int nth = n - 1;
            String key = "opensuite.shell.alt" + n;
            im.put(KeyStroke.getKeyStroke(KeyEvent.VK_0 + n, KeyEvent.ALT_DOWN_MASK), key);
            am.put(key, new AbstractAction() {
                @Override public void actionPerformed(ActionEvent e) { selectNthEnabledTab(nth); }
            });
        }
    }

    /** Cycles strictly among enabled tool tabs, skipping unavailable tabs in restricted modes. */
    public void cycleEnabledTab(int delta) {
        int count = tabs.getTabCount();
        if (count <= 1) return;
        int cur = tabs.getSelectedIndex();
        if (cur < 0) cur = 0;
        for (int step = 1; step <= count; step++) {
            int idx = Math.floorMod(cur + delta * step, count);
            if (tabs.isEnabledAt(idx)) {
                tabs.setSelectedIndex(idx);
                return;
            }
        }
    }

    public void selectNthEnabledTab(int n) {
        if (n < 0) return;
        int seen = 0;
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (!tabs.isEnabledAt(i)) continue;
            if (seen == n) {
                tabs.setSelectedIndex(i);
                return;
            }
            seen++;
        }
    }

    @Override public synchronized void setExtendedState(int state) {
        if ((state & MAXIMIZED_BOTH) == MAXIMIZED_BOTH && isUndecorated()) {
            setMaximizedBounds(GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds());
        }
        super.setExtendedState(state);
    }

    @Override public void dispose() {
        if (telemetryTimer != null) telemetryTimer.stop();
        Theme.unbindSubtree(this);
        super.dispose();
    }

    protected static String capitalise(String s) {
        return s == null || s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static JComponent centred(JComponent row) {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        p.add(row);
        return p;
    }

    /** Rounded usage meter shown beside the memory telemetry readout. */
    private static final class MemoryMeter extends JComponent {
        private double fraction;

        MemoryMeter() {
            Dimension d = new Dimension(45, 8);
            setPreferredSize(d);
            setMinimumSize(d);
            setMaximumSize(d);
        }

        void setFraction(double f) {
            this.fraction = Math.max(0.0, Math.min(1.0, f));
            repaint();
        }

        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g2.setColor(Theme.SURFACE);
            g2.fillRoundRect(0, 0, w, h, h, h);
            int fill = (int) Math.round(fraction * (w - 1));
            if (fill > 0) {
                g2.setColor(Theme.ACCENT);
                g2.fillRoundRect(0, 0, Math.max(h, fill), h - 1, h, h);
            }
            g2.dispose();
        }
    }
}
