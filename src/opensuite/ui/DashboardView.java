package opensuite.ui;

import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.DashboardHost.EventRow;
import opensuite.ui.api.DashboardHost.EvidenceProvenance;
import opensuite.ui.api.DashboardHost.KeyValue;
import opensuite.ui.api.DashboardHost.SummaryTableData;
import opensuite.ui.api.DashboardHost.TaskCategory;
import opensuite.ui.api.DashboardHost.TaskDescriptor;
import opensuite.ui.api.DashboardHost.TaskDetailSnapshot;
import opensuite.ui.api.DashboardHost.TaskState;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Canonical service-independent Dashboard presentation shared by full desktop,
 * offline preview, and restricted laboratory modes.
 *
 * <p>Renders the task sidebar, task cards, filter/search controls, task detail header,
 * canonical Summary workspace, canonical Event log tab, and capability-gated scan sub-tabs
 * while explicitly preserving provenance boundaries between archived investigations,
 * synthetic fixtures, laboratory observations, and live scan results.
 */
public class DashboardView extends JPanel {

    private static final String ALL_SITES = "All sites";
    private static final int CONFIG_COLUMN = Ui.column(112, Ui.BOLD, "Configuration:");
    private static final int PROGRESS_COLUMN = Ui.column(148, Ui.BOLD, "Site map items added:");

    private final DashboardHost host;
    private final JSplitPane mainSplit;

    // ---- Left sidebar ----
    private final JPanel taskList = new JPanel();
    private JScrollPane taskListScroll;
    private final JTextField searchField;
    private final JButton newScanBtn;
    private final JButton newLiveTaskBtn;
    private final HeaderIconButton pauseAllBtn;
    private final HeaderIconButton globalSettingsBtn;
    private final HeaderIconButton globalHelpBtn;
    private final Set<String> taskFilter = new HashSet<>(List.of(
            "Running", "Paused", "Finished", "Unavailable", "Live task", "Scan", "Intruder attack"));
    private final Map<String, TaskCard> cardsById = new LinkedHashMap<>();
    private String selectedTaskId;
    private javax.swing.Timer cardAnimTimer;
    private int lastTaskFontGrowth = Ui.fontGrowth();

    // ---- Right workspace ----
    private final CardLayout workspaceCards = new CardLayout();
    private final JPanel workspacePanel = new JPanel(workspaceCards);
    private final Map<String, Component> mountedCustomCards = new HashMap<>();
    private final JPanel standardRight = new JPanel(new BorderLayout());
    private final JLabel rightHeader = Ui.heading("Dashboard");
    private final JLabel provenanceBanner = Ui.label("");
    private final JComboBox<String> siteBox = Ui.combo(new String[]{ ALL_SITES });
    private final HeaderIconButton playPauseBtn;
    private final HeaderIconButton taskSettingsBtn;
    private final HeaderIconButton taskHelpBtn;
    private final JTabbedPane taskTabs = new JTabbedPane();
    private boolean siteBoxFilling;

    // ---- Summary tab widgets ----
    private final JPanel summaryTab;
    private final JPanel leftTopExtraSlot = new JPanel(new BorderLayout());
    private final JPanel leftSectionHeadSlot = new JPanel(new BorderLayout());
    private final JPanel leftTableSlot = new JPanel(new BorderLayout());
    private record SummaryHeader(String taskId, String heading, String icon, String action, boolean inventory) {}
    private SummaryHeader summaryHeader;
    private InventoryButton summaryInventory;
    private DefaultTableModel summaryTableModel;
    private JTable summaryTable;
    private String summaryTableSignature = "";
    private List<String[]> summaryIssueBadges = List.of();
    private String summaryEmptyTitle = "No items to show";
    private String summaryEmptyText = "Observed items will appear here.";

    private final JPanel configHeadSlot = new JPanel(new BorderLayout());
    private final JPanel configRowsPanel = new JPanel();
    private final ToggleSwitch cfgCapturing = new ToggleSwitch(false);
    private final JPanel progressHeadSlot = new JPanel(new BorderLayout());
    private final JPanel progressRowsPanel = new JPanel();
    private final JPanel logHeadSlot = new JPanel(new BorderLayout());
    private final JTextArea summaryTaskLog = new JTextArea();

    // ---- Canonical Event log tab ----
    private final DefaultTableModel eventModel = new DefaultTableModel(
            new Object[]{ "Time", "Type", "Source", "Message" }, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final JTable eventTable;
    private final CardLayout eventCards = new CardLayout();
    private final JPanel eventArea = new JPanel(eventCards);
    private final JPanel eventLogTab;
    private String eventSignature = "";

    // ---- Optional host tabs ----
    private Component auditItemsTab;
    private Component issuesTab;
    private Component loggerTab;
    private Component auditLogTab;
    private Component liveCrawlTab;
    private int currentTabMode = -1;

    public DashboardView(DashboardHost host) {
        super(new BorderLayout());
        this.host = Objects.requireNonNull(host, "host");

        // ---- Build left sidebar ----
        newScanBtn = Ui.primaryButton("New scan",
                host.canStartNewScan() ? "Crawl and audit a target" : host.unavailableReason());
        newLiveTaskBtn = Ui.primaryButton("New live task",
                host.canStartLiveTask() ? "Start a live task" : host.unavailableReason());
        newScanBtn.setFocusPainted(false);
        newLiveTaskBtn.setFocusPainted(false);
        newScanBtn.setBorder(Ui.pad(0, 0, 0, 0));
        newLiveTaskBtn.setBorder(Ui.pad(0, 0, 0, 0));
        newScanBtn.setPreferredSize(new Dimension(Ui.column(85, newScanBtn.getFont(), "New scan"), Ui.tall(26)));
        newLiveTaskBtn.setPreferredSize(new Dimension(Ui.column(106, newLiveTaskBtn.getFont(), "New live task"), Ui.tall(26)));
        newScanBtn.setEnabled(host.canStartNewScan());
        newLiveTaskBtn.setEnabled(host.canStartLiveTask());
        newScanBtn.addActionListener(e -> host.newScan());
        newLiveTaskBtn.addActionListener(e -> host.newLiveTask());

        int mark = 21 + Ui.fontGrowth() / 2;
        pauseAllBtn = new HeaderIconButton("pause", mark,
                host.canPauseAllTasks() ? "Pause all tasks" : host.unavailableReason(),
                host.canPauseAllTasks(), host::pauseAllTasks);
        globalSettingsBtn = new HeaderIconButton("gear", mark,
                host.canOpenGlobalSettings() ? "Task settings" : host.unavailableReason(),
                host.canOpenGlobalSettings(), () -> host.openGlobalSettings(this));
        globalHelpBtn = new HeaderIconButton("help", mark,
                host.canOpenHelp() ? "Getting started" : host.unavailableReason(),
                host.canOpenHelp(), host::openHelp);

        searchField = Ui.searchField(14);
        searchField.setColumns(0);
        searchField.setPreferredSize(new Dimension(133 + 11 * Ui.fontGrowth(), Ui.tall(22)));
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { rebuildTasks(); }
            @Override public void removeUpdate(DocumentEvent e) { rebuildTasks(); }
            @Override public void changedUpdate(DocumentEvent e) { rebuildTasks(); }
        });

        JComponent left = buildLeftSidebar();

        // ---- Build right header controls ----
        playPauseBtn = new HeaderIconButton("pause", 17, "Pause or resume the selected task",
                false, () -> host.toggleTaskState(selectedTaskId));
        taskSettingsBtn = new HeaderIconButton("gear", 17, "View the selected task's configuration",
                false, () -> host.openTaskConfig(selectedTaskId, rightHeader));
        taskHelpBtn = new HeaderIconButton("help", 17,
                host.canOpenHelp() ? "Getting started" : host.unavailableReason(),
                host.canOpenHelp(), host::openHelp);

        // ---- Build canonical Summary & Event log tabs ----
        summaryTab = buildSummaryTab();
        eventTable = new JTable(eventModel);
        eventLogTab = buildEventLogTab();

        JComponent right = buildRightWorkspace();
        mainSplit = WorkbenchView.dashboard(host.settings(), left, right);
        add(mainSplit, BorderLayout.CENTER);

        host.onDashboardChanged(() -> {
            if (SwingUtilities.isEventDispatchThread()) refresh();
            else SwingUtilities.invokeLater(this::refresh);
        });
        refresh();
    }

    // ---- Public accessors for callers & verification ----

    public DashboardHost host() { return host; }
    public JSplitPane splitPane() { return mainSplit; }
    public JTabbedPane taskTabs() { return taskTabs; }
    public JTextField taskSearchField() { return searchField; }
    public JButton newScanButton() { return newScanBtn; }
    public JButton newLiveTaskButton() { return newLiveTaskBtn; }
    public JComponent pauseAllButton() { return pauseAllBtn; }
    public JComponent globalSettingsButton() { return globalSettingsBtn; }
    public JComponent playPauseButton() { return playPauseBtn; }
    public JComponent taskSettingsButton() { return taskSettingsBtn; }
    public JTable summaryTable() { return summaryTable; }
    public JTable eventTable() { return eventTable; }
    public String selectedTaskId() { return selectedTaskId; }
    public List<TaskCard> visibleTaskCards() { return List.copyOf(cardsById.values()); }
    public JLabel rightHeaderLabel() { return rightHeader; }
    public JLabel provenanceLabel() { return provenanceBanner; }

    public void selectTask(String taskId) {
        if (taskId != null && !cardsById.containsKey(taskId)) {
            boolean present = false;
            List<TaskDescriptor> current = host.tasks();
            if (current != null) {
                for (TaskDescriptor td : current) {
                    if (taskId.equals(td.id())) { present = true; break; }
                }
            }
            if (!present) return;
        }
        if (Objects.equals(selectedTaskId, taskId)) {
            refreshDetail();
            return;
        }
        selectedTaskId = taskId;
        for (Map.Entry<String, TaskCard> e : cardsById.entrySet()) {
            e.getValue().setSelectedLook(Objects.equals(e.getKey(), selectedTaskId));
        }
        host.onTaskSelected(selectedTaskId);
        refreshDetail();
    }

    public void selectIssuesTab() {
        int idx = taskTabs.indexOfTab("Issues");
        if (idx >= 0 && taskTabs.isEnabledAt(idx)) taskTabs.setSelectedIndex(idx);
    }

    /** Removes a previously mounted custom detail view (e.g. discarded archive on project transition). */
    public void unmountCustomCard(String key) {
        Component c = mountedCustomCards.remove(key);
        if (c != null) {
            workspacePanel.remove(c);
            workspaceCards.show(workspacePanel, "standard");
            workspacePanel.revalidate();
            workspacePanel.repaint();
        }
    }

    public void shutdown() {
        ensureCardAnimation(false);
    }

    public void refresh() {
        rebuildTasks();
    }

    // ---- Left sidebar layout ----

    private JComponent buildLeftSidebar() {
        JPanel left = new JPanel(new BorderLayout());
        left.setBackground(Theme.CONTENT);

        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);
        header.setBorder(Ui.pad(15, 15, 0, 15));
        JLabel tasksTitle = Ui.heading("Tasks");
        tasksTitle.setBorder(Ui.pad(0, 0, Ui.fontGrowth(), 0));

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        btns.setOpaque(false);
        if (host.canStartNewScan()) {
            btns.add(newScanBtn);
            btns.add(Box.createHorizontalStrut(10));
        }
        btns.add(newLiveTaskBtn);

        JPanel marks = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        marks.setOpaque(false);
        marks.add(pauseAllBtn);
        marks.add(Box.createHorizontalStrut(10 + Ui.fontGrowth()));
        marks.add(globalSettingsBtn);
        marks.add(Box.createHorizontalStrut(10 + Ui.fontGrowth()));
        marks.add(globalHelpBtn);

        int oneLine = tasksTitle.getPreferredSize().width + 20 + btns.getPreferredSize().width
                + 20 + marks.getPreferredSize().width;
        Insets headerInsets = header.getInsets();
        if (oneLine <= WorkspaceLayout.defaultDashboardSidebarWidth() - headerInsets.left - headerInsets.right) {
            btns.add(Box.createHorizontalStrut(20));
            btns.add(marks);
        } else {
            marks.setBorder(Ui.pad(13, 1, 0, 0));
            header.add(marks, BorderLayout.SOUTH);
        }
        header.add(new SplitRow(tasksTitle, btns), BorderLayout.CENTER);

        JButton filterBtn = Glyphs.button(Glyphs.funnel(Ui.em(17), Theme.TEXT), "Filter tasks", null);
        filterBtn.setText("Filter");
        filterBtn.setFont(Ui.PLAIN);
        filterBtn.setBorder(null);
        filterBtn.setHorizontalTextPosition(SwingConstants.RIGHT);
        filterBtn.setIconTextGap(5);
        JLabel chevron = new JLabel(new Icon() {
            @Override public int getIconWidth() { return 11; }
            @Override public int getIconHeight() { return 7; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                g2.setColor(Theme.TEXT);
                g2.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
                p.moveTo(x + 0.9, y + 0.9); p.lineTo(x + 5.5, y + 6.0); p.lineTo(x + 10.1, y + 0.9);
                g2.draw(p);
                g2.dispose();
            }
        });
        filterBtn.addActionListener(e -> {
            JPopupMenu m = new JPopupMenu();
            JPanel body = new JPanel();
            body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
            body.setBorder(Ui.pad(8, 10, 8, 10));
            body.add(chipRow("Running", "Paused", "Finished", "Unavailable"));
            body.add(Box.createVerticalStrut(6));
            body.add(chipRow("Live task", "Scan", "Intruder attack"));
            m.add(body);
            Ui.showPopup(m, filterBtn, 0, filterBtn.getHeight());
        });

        JPanel filterRow = new JPanel(new BorderLayout());
        filterRow.setOpaque(false);
        filterRow.setBorder(Ui.pad(Ui.roomy(15), 15, 0, 16));
        JPanel fl = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        fl.setOpaque(false);
        fl.add(filterBtn);
        fl.add(Box.createHorizontalStrut(9));
        fl.add(chevron);
        fl.add(Box.createRigidArea(new Dimension(0, Ui.tall(22))));
        filterRow.add(new SplitRow(fl, searchField), BorderLayout.CENTER);

        JPanel top = new JPanel(new BorderLayout());
        top.setOpaque(false);
        top.add(header, BorderLayout.NORTH);
        top.add(filterRow, BorderLayout.SOUTH);

        taskList.setLayout(new BoxLayout(taskList, BoxLayout.Y_AXIS));
        taskList.setOpaque(false);
        // A long task description must not make the non-scrolling sidebar wider than its viewport.
        JPanel holder = new JPanel(new BorderLayout()) {
            @Override public Dimension getPreferredSize() {
                return new Dimension(0, super.getPreferredSize().height);
            }
        };
        holder.setBackground(Theme.CONTENT);
        holder.setBorder(Ui.pad(22, 7, 8, 7));
        holder.add(taskList, BorderLayout.NORTH);

        JScrollPane listScroll = new JScrollPane(holder);
        this.taskListScroll = listScroll;
        listScroll.setBorder(BorderFactory.createEmptyBorder());
        listScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        listScroll.getVerticalScrollBar().setUnitIncrement(16);

        Theme.bind(left, () -> {
            left.setBackground(Theme.CONTENT);
            holder.setBackground(Theme.CONTENT);
            listScroll.getViewport().setBackground(Theme.CONTENT);
            filterBtn.setIcon(Glyphs.funnel(Ui.em(17), Theme.TEXT));
            filterBtn.setForeground(Theme.TEXT);
        });

        left.add(top, BorderLayout.NORTH);
        left.add(listScroll, BorderLayout.CENTER);
        left.setMinimumSize(new Dimension(280, 100));
        return left;
    }

    private JComponent chipRow(String... names) {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row.setOpaque(false);
        for (String n : names) {
            JToggleButton b = new JToggleButton(n, taskFilter.contains(n));
            b.setFont(Ui.PLAIN);
            b.setFocusable(false);
            b.setMargin(new Insets(2, 10, 2, 10));
            b.addActionListener(e -> {
                if (b.isSelected()) taskFilter.add(n); else taskFilter.remove(n);
                rebuildTasks();
            });
            row.add(b);
        }
        return row;
    }

    private void rebuildTasks() {
        rebuildTasks(false);
    }

    private void rebuildTasks(boolean forceRebuild) {
        List<TaskDescriptor> all = host.tasks();
        if (all == null) all = List.of();
        String q = searchField.getText().trim().toLowerCase(Locale.ROOT);

        List<TaskDescriptor> visible = new ArrayList<>(all.size());
        for (TaskDescriptor t : all) {
            if (!passesFilter(t)) continue;
            if (!q.isEmpty()) {
                String hay = (t.number() + " " + t.title() + " " + t.description() + " " + t.configuration()
                        + " " + t.stateLabel() + " " + t.provenance().badge()).toLowerCase(Locale.ROOT);
                if (!hay.contains(q)) continue;
            }
            visible.add(t);
        }

        if (!forceRebuild && lastTaskFontGrowth == Ui.fontGrowth() && sameVisibleOrder(visible)) {
            boolean animating = false;
            boolean selectionStillPresent = false;
            String firstVisibleId = visible.isEmpty() ? null : visible.get(0).id();
            for (TaskDescriptor t : visible) {
                TaskCard card = cardsById.get(t.id());
                if (!card.descriptor().equals(t)) {
                    card.update(t);
                }
                // Inventory can change without any change to the severity counts.
                if (card.inventory != null) card.inventory.setCount(host.inventoryCount(t.id()));
                if (Objects.equals(t.id(), selectedTaskId)) selectionStillPresent = true;
                if (t.indeterminate() && t.state() == TaskState.RUNNING) animating = true;
            }
            if (!selectionStillPresent && firstVisibleId != null) {
                selectedTaskId = firstVisibleId;
                host.onTaskSelected(selectedTaskId);
                for (Map.Entry<String, TaskCard> e : cardsById.entrySet()) {
                    e.getValue().setSelectedLook(Objects.equals(e.getKey(), selectedTaskId));
                }
            }
            ensureCardAnimation(animating);
            refreshDetail();
            return;
        }

        lastTaskFontGrowth = Ui.fontGrowth();
        Theme.unbindChildren(taskList);
        taskList.removeAll();
        cardsById.clear();

        boolean selectionStillPresent = false;
        String firstVisibleId = null;
        boolean animating = false;

        for (TaskDescriptor t : visible) {
            TaskCard card = new TaskCard(t);
            cardsById.put(t.id(), card);
            card.setAlignmentX(Component.LEFT_ALIGNMENT);
            taskList.add(card);
            taskList.add(Box.createVerticalStrut(Math.max(0, 4 - 2 * Ui.fontGrowth())));
            if (firstVisibleId == null) firstVisibleId = t.id();
            if (Objects.equals(t.id(), selectedTaskId)) selectionStillPresent = true;
            if (t.indeterminate() && t.state() == TaskState.RUNNING) animating = true;
        }

        if (!selectionStillPresent) {
            selectedTaskId = firstVisibleId;
            if (selectedTaskId != null) host.onTaskSelected(selectedTaskId);
        }
        for (Map.Entry<String, TaskCard> e : cardsById.entrySet()) {
            e.getValue().setSelectedLook(Objects.equals(e.getKey(), selectedTaskId));
        }

        taskList.revalidate();
        taskList.repaint();
        if (taskListScroll != null) {
            SwingUtilities.invokeLater(() -> {
                if (taskListScroll != null && taskListScroll.getViewport() != null) {
                    taskListScroll.getViewport().setViewPosition(new Point(0, 0));
                }
            });
        }
        ensureCardAnimation(animating);
        refreshDetail();
    }

    private boolean sameVisibleOrder(List<TaskDescriptor> visible) {
        if (visible.size() != cardsById.size()) return false;
        int i = 0;
        for (String id : cardsById.keySet()) {
            if (!Objects.equals(id, visible.get(i++).id())) return false;
        }
        return true;
    }

    private boolean passesFilter(TaskDescriptor t) {
        String stateWord = t.state().label();
        if (!taskFilter.contains(stateWord)) return false;
        if (t.category() == TaskCategory.ARCHIVE) return true;
        return taskFilter.contains(t.category().chip());
    }

    private void ensureCardAnimation(boolean animating) {
        if (animating) {
            if (cardAnimTimer == null) {
                cardAnimTimer = new javax.swing.Timer(30, e -> taskList.repaint());
                cardAnimTimer.start();
            }
        } else if (cardAnimTimer != null) {
            cardAnimTimer.stop();
            cardAnimTimer = null;
        }
    }

    // ---- Right workspace layout ----

    private JComponent buildRightWorkspace() {
        standardRight.setBackground(Theme.BG);

        rightHeader.setIcon(headerScanIcon());
        rightHeader.setIconTextGap(21 + Ui.fontGrowth() / 2);
        rightHeader.setBorder(Ui.pad(2, 0, 0, 0));

        provenanceBanner.setFont(Ui.PLAIN);
        provenanceBanner.setForeground(Theme.MUTED);
        provenanceBanner.setBorder(Ui.pad(2, 37, 0, 0));

        JPanel titleCol = new JPanel();
        titleCol.setLayout(new BoxLayout(titleCol, BoxLayout.Y_AXIS));
        titleCol.setOpaque(false);
        rightHeader.setAlignmentX(LEFT_ALIGNMENT);
        provenanceBanner.setAlignmentX(LEFT_ALIGNMENT);
        titleCol.add(rightHeader);
        titleCol.add(provenanceBanner);

        JPanel headerControls = new JPanel();
        headerControls.setLayout(new BoxLayout(headerControls, BoxLayout.X_AXIS));
        headerControls.setOpaque(false);
        siteBox.setToolTipText(Ui.tip("Show one site of this scan alone in every tab"));
        siteBox.setVisible(false);
        siteBox.setMaximumSize(new Dimension(Ui.em(190), siteBox.getPreferredSize().height));
        siteBox.addActionListener(e -> {
            if (siteBoxFilling) return;
            Object pick = siteBox.getSelectedItem();
            host.selectSite(pick == null || ALL_SITES.equals(pick) ? null : String.valueOf(pick));
        });
        headerControls.add(siteBox);
        headerControls.add(Box.createHorizontalStrut(14 + Ui.fontGrowth()));
        headerControls.add(playPauseBtn);
        headerControls.add(Box.createHorizontalStrut(10 + Ui.fontGrowth()));
        headerControls.add(taskSettingsBtn);
        headerControls.add(Box.createHorizontalStrut(10 + Ui.fontGrowth()));
        headerControls.add(taskHelpBtn);

        JPanel header = new JPanel(new BorderLayout());
        header.setOpaque(false);
        header.setBorder(Ui.pad(14, 21, 14 + Ui.fontGrowth() / 2, 20 + Ui.fontGrowth() / 2));
        header.add(titleCol, BorderLayout.WEST);
        header.add(headerControls, BorderLayout.EAST);
        header.setPreferredSize(new Dimension(10, Ui.roomy(74)));
        standardRight.add(header, BorderLayout.NORTH);

        taskTabs.setBorder(Ui.pad(0, 0, 0, 0));
        taskTabs.putClientProperty(opensuite.ui.theme.FlatTabbedPaneUI.LEFT_INSET, 20);
        auditItemsTab = host.auditItemsTab();
        issuesTab = host.issuesTab();
        loggerTab = host.loggerTab();
        auditLogTab = host.auditLogTab();
        liveCrawlTab = host.liveCrawlTab();
        applyTabs(1);
        standardRight.add(taskTabs, BorderLayout.CENTER);

        Theme.bind(standardRight, () -> {
            standardRight.setBackground(Theme.BG);
            rightHeader.setForeground(Theme.TEXT);
            rightHeader.setIcon(headerScanIcon());
            provenanceBanner.setForeground(Theme.MUTED);
            summaryTaskLog.setForeground(Theme.TEXT);
            summaryHeader = null;
            rebuildTasks(true);
        });

        workspacePanel.setOpaque(false);
        workspacePanel.add(standardRight, "standard");
        workspaceCards.show(workspacePanel, "standard");
        return workspacePanel;
    }

    /** 0 = summary only (passive crawl), 1 = standard tabs, 2 = standard + live crawl tab. */
    private void applyTabs(int mode) {
        if (mode == currentTabMode) return;
        currentTabMode = mode;
        Component keep = taskTabs.getSelectedComponent();
        taskTabs.removeAll();
        taskTabs.addTab("Summary", summaryTab);
        if (mode > 0) {
            addGatedTab("Audit items", auditItemsTab);
            addGatedTab("Issues", issuesTab);
            taskTabs.addTab("Event log", eventLogTab);
            addGatedTab("Logger", loggerTab);
            addGatedTab("Audit log", auditLogTab);
            if (mode == 2 && liveCrawlTab != null) {
                taskTabs.addTab("Live crawl view", liveCrawlTab);
            }
        }
        if (keep != null && taskTabs.indexOfComponent(keep) >= 0) {
            taskTabs.setSelectedComponent(keep);
        }
    }

    private void addGatedTab(String title, Component comp) {
        boolean enabled = comp != null;
        taskTabs.addTab(title, enabled ? comp : new JPanel());
        int idx = taskTabs.getTabCount() - 1;
        taskTabs.setEnabledAt(idx, enabled);
        if (!enabled) taskTabs.setToolTipTextAt(idx, host.unavailableReason());
    }

    // ---- Summary tab ----

    private JPanel buildSummaryTab() {
        leftTopExtraSlot.setOpaque(false);
        Component extra = host.summaryTopExtra();
        if (extra != null) leftTopExtraSlot.add(extra, BorderLayout.CENTER);

        leftSectionHeadSlot.setOpaque(false);
        leftTableSlot.setOpaque(false);
        JPanel vulnsCard = card();
        vulnsCard.setLayout(new BorderLayout());
        vulnsCard.setBorder(Ui.pad(20, 20, 24, 20));
        vulnsCard.add(leftSectionHeadSlot, BorderLayout.NORTH);
        vulnsCard.add(leftTableSlot, BorderLayout.CENTER);

        JPanel leftCol = new JPanel(new BorderLayout(0, 20));
        leftCol.setOpaque(false);
        leftCol.add(leftTopExtraSlot, BorderLayout.NORTH);
        leftCol.add(vulnsCard, BorderLayout.CENTER);

        configHeadSlot.setOpaque(false);
        configRowsPanel.setOpaque(false);
        configRowsPanel.setLayout(new BoxLayout(configRowsPanel, BoxLayout.Y_AXIS));
        cfgCapturing.setOnToggle(() -> host.toggleTaskState(selectedTaskId));

        progressHeadSlot.setOpaque(false);
        progressRowsPanel.setOpaque(false);
        progressRowsPanel.setLayout(new BoxLayout(progressRowsPanel, BoxLayout.Y_AXIS));

        JPanel stateCard = card();
        stateCard.setLayout(new BorderLayout());
        stateCard.add(Sections.column(0,
                Sections.fill(configHeadSlot),
                Sections.fill(configRowsPanel),
                Sections.gap(28),
                Sections.fill(progressHeadSlot),
                Sections.fill(progressRowsPanel),
                Sections.gap(8)), BorderLayout.CENTER);

        logHeadSlot.setOpaque(false);
        summaryTaskLog.setEditable(false);
        summaryTaskLog.setFont(Theme.FONT);
        summaryTaskLog.setForeground(Theme.TEXT);
        summaryTaskLog.setLineWrap(true);
        summaryTaskLog.setWrapStyleWord(true);
        summaryTaskLog.setOpaque(false);
        summaryTaskLog.setBorder(null);
        if (summaryTaskLog.getCaret() instanceof javax.swing.text.DefaultCaret dc) {
            dc.setUpdatePolicy(javax.swing.text.DefaultCaret.NEVER_UPDATE);
        }
        Theme.bind(summaryTaskLog, () -> {
            summaryTaskLog.setForeground(Theme.TEXT);
            summaryTaskLog.setFont(Theme.FONT);
        });
        JScrollPane logScroll = new JScrollPane(summaryTaskLog);
        logScroll.setBorder(Ui.pad(4, 0, 0, 0));
        logScroll.setOpaque(false);
        logScroll.getViewport().setOpaque(false);

        JPanel logCard = card();
        logCard.setLayout(new BorderLayout());
        logCard.add(logHeadSlot, BorderLayout.NORTH);
        logCard.add(logScroll, BorderLayout.CENTER);

        JPanel rightCol = new JPanel(new BorderLayout(0, 20));
        rightCol.setOpaque(false);
        rightCol.add(stateCard, BorderLayout.NORTH);
        rightCol.add(logCard, BorderLayout.CENTER);

        JPanel holder = new JPanel(new GridLayout(1, 2, 20, 0));
        holder.setBackground(Theme.CONTENT);
        Theme.bind(holder, () -> holder.setBackground(Theme.CONTENT));
        holder.setBorder(Ui.pad(20, 20, 20, 20));
        holder.add(leftCol);
        holder.add(rightCol);
        return holder;
    }

    // ---- Event log tab ----

    private JPanel buildEventLogTab() {
        JPanel chips = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        chips.setOpaque(false);
        JLabel funnel = new JLabel(Glyphs.funnel(16, Theme.ICON));
        chips.add(funnel);
        chips.add(Ui.label("Filter"));
        Map<String, JToggleButton> kinds = new LinkedHashMap<>();
        for (String t : new String[]{ "Critical", "Error", "Info", "Debug" }) {
            JToggleButton b = new JToggleButton(t, !"Debug".equals(t));
            b.setFont(Ui.BOLD);
            b.setFocusable(false);
            b.setMargin(new Insets(2, 10, 2, 10));
            chips.add(b);
            kinds.put(t, b);
        }
        JTextField search = Ui.searchField(14);
        Ui.styleTable(eventTable);
        Ui.distributeWidths(eventTable, 150, 70, 90, 600);
        lightHeader(eventTable);
        javax.swing.table.TableRowSorter<DefaultTableModel> sorter = new NumberSorter<>(eventModel);
        eventTable.setRowSorter(sorter);

        Runnable apply = () -> {
            String q = search.getText().strip().toLowerCase(Locale.ROOT);
            sorter.setRowFilter(new RowFilter<>() {
                @Override public boolean include(Entry<? extends DefaultTableModel, ? extends Integer> row) {
                    JToggleButton kind = kinds.get(String.valueOf(row.getValue(1)));
                    if (kind != null && !kind.isSelected()) return false;
                    if (q.isEmpty()) return true;
                    for (int c = 0; c < row.getValueCount(); c++) {
                        if (String.valueOf(row.getValue(c)).toLowerCase(Locale.ROOT).contains(q)) return true;
                    }
                    return false;
                }
            });
        };
        for (JToggleButton kind : kinds.values()) kind.addActionListener(e -> apply.run());
        search.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { apply.run(); }
            @Override public void removeUpdate(DocumentEvent e) { apply.run(); }
            @Override public void changedUpdate(DocumentEvent e) { apply.run(); }
        });

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        right.add(search);
        JButton kebab = Glyphs.button(Glyphs.kebab(), "Table layout", null);
        kebab.addActionListener(e -> Ui.showPopup(TableColumnMenu.build(eventTable), kebab, 0, kebab.getHeight()));
        right.add(kebab);

        JPanel bar = new JPanel(new BorderLayout());
        bar.setOpaque(false);
        bar.setBorder(Ui.pad(6, 4, 6, 4));
        bar.add(chips, BorderLayout.WEST);
        bar.add(right, BorderLayout.EAST);

        JPanel empty = EmptyState.of("No event log items to show",
                "The event log records session and task lifecycle events without fabricating scan activity.", null);
        eventArea.setOpaque(false);
        eventArea.add(empty, "empty");
        JScrollPane sp = new JScrollPane(eventTable);
        Theme.bind(sp, () -> sp.setBorder(BorderFactory.createLineBorder(Ui.GRID)));
        sp.setBorder(BorderFactory.createLineBorder(Ui.GRID));
        eventArea.add(sp, "table");
        eventCards.show(eventArea, "empty");

        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(bar, BorderLayout.NORTH);
        p.add(eventArea, BorderLayout.CENTER);
        Theme.bind(p, () -> funnel.setIcon(Glyphs.funnel(16, Theme.ICON)));
        return p;
    }

    // ---- Detail synchronization ----

    private void refreshDetail() {
        TaskDetailSnapshot snap = selectedTaskId == null ? null : host.detailFor(selectedTaskId);
        if (snap == null) {
            workspaceCards.show(workspacePanel, "standard");
            rightHeader.setText("Dashboard");
            provenanceBanner.setText("");
            playPauseBtn.setControlEnabled(false, host.unavailableReason());
            taskSettingsBtn.setControlEnabled(false, host.unavailableReason());
            return;
        }

        if (snap.customCardKey() != null && !snap.customCardKey().isEmpty()) {
            Component custom = mountedCustomCards.get(snap.customCardKey());
            if (custom == null) {
                custom = host.customCard(snap.customCardKey());
                if (custom != null) {
                    mountedCustomCards.put(snap.customCardKey(), custom);
                    workspacePanel.add(custom, snap.customCardKey());
                }
            }
            if (custom != null) {
                workspaceCards.show(workspacePanel, snap.customCardKey());
                workspacePanel.revalidate();
                workspacePanel.repaint();
                return;
            }
        }
        workspaceCards.show(workspacePanel, "standard");

        TaskDescriptor t = snap.task();
        rightHeader.setText(t != null && t.number() > 0 ? t.number() + ". " + t.title()
                : (t == null ? "Dashboard" : t.title()));
        provenanceBanner.setText(t == null ? "" : t.provenance().badge());

        boolean canCtrl = t != null && host.canControlTask(t.id()) && t.state() != TaskState.FINISHED && t.state() != TaskState.UNAVAILABLE;
        playPauseBtn.setKind(t != null && t.state() == TaskState.RUNNING ? "pause" : "play");
        playPauseBtn.setControlEnabled(canCtrl, canCtrl ? "Pause or resume the selected task" : host.unavailableReason());

        boolean canCfg = t != null && host.canOpenTaskConfig(t.id());
        taskSettingsBtn.setControlEnabled(canCfg, canCfg ? "View the selected task's configuration" : host.unavailableReason());

        // Site selector (desktop multi-site scans)
        List<String> sites = t == null ? List.of() : host.sitesFor(t.id());
        boolean multiSite = sites != null && sites.size() > 1;
        siteBox.setVisible(multiSite);
        if (multiSite) {
            siteBoxFilling = true;
            try {
                siteBox.removeAllItems();
                siteBox.addItem(ALL_SITES);
                for (String s : sites) siteBox.addItem(s);
                String chosen = host.selectedSite();
                siteBox.setSelectedItem(chosen == null ? ALL_SITES : chosen);
            } finally {
                siteBoxFilling = false;
            }
        }

        applyTabs(snap.summaryOnlyTabs() ? 0 : snap.showLiveCrawlTab() ? 2 : 1);

        // Update Summary left table
        updateSummaryTable(t, snap.leftTable());

        // Update Summary right cards (Configuration, Progress/Metrics, Log)
        Theme.unbindChildren(configHeadSlot);
        configHeadSlot.removeAll();
        boolean cfgActionOk = t != null && snap.configActionLabel() != null && host.canOpenTaskConfig(t.id());
        configHeadSlot.add(sectionHeader(snap.configHeading(), Glyphs.scanMark(Theme.TEXT, 1.2f),
                cfgActionOk ? snap.configActionLabel() : null,
                cfgActionOk ? () -> host.openTaskConfig(t.id(), configHeadSlot) : null), BorderLayout.CENTER);

        Theme.unbindChildren(configRowsPanel);
        configRowsPanel.removeAll();
        for (KeyValue kv : snap.configRows()) {
            configRowsPanel.add(kvRow(Ui.bold(kv.label()), CONFIG_COLUMN, rawLabel(kv.value(), false)));
        }
        if (snap.showCapturingRow()) {
            cfgCapturing.setOn(snap.capturing());
            cfgCapturing.setSwitchEnabled(canCtrl);
            JPanel swWrap = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
            swWrap.setOpaque(false);
            swWrap.add(cfgCapturing);
            configRowsPanel.add(kvRow(Ui.bold("Capturing"), CONFIG_COLUMN, swWrap));
        }

        Theme.unbindChildren(progressHeadSlot);
        progressHeadSlot.removeAll();
        progressHeadSlot.add(sectionHeader(snap.progressHeading(), sectionIcon("pie"), null, null), BorderLayout.CENTER);

        Theme.unbindChildren(progressRowsPanel);
        progressRowsPanel.removeAll();
        for (KeyValue kv : snap.progressRows()) {
            progressRowsPanel.add(kvRow(Ui.bold(kv.label()), PROGRESS_COLUMN, rawLabel(kv.value(), false)));
        }

        Theme.unbindChildren(logHeadSlot);
        logHeadSlot.removeAll();
        logHeadSlot.add(sectionHeader(snap.logHeading(), sectionIcon("clock"), null, null), BorderLayout.NORTH);
        if (!Objects.equals(summaryTaskLog.getText(), snap.logText())) {
            summaryTaskLog.setText(snap.logText());
            summaryTaskLog.setCaretPosition(0);
        }

        // Update Event log table
        updateEventRows(snap.events());

        summaryTab.revalidate();
        summaryTab.repaint();
    }

    private void updateSummaryTable(TaskDescriptor task, SummaryTableData data) {
        String id = task == null ? null : task.id();
        int count = id == null ? -1 : host.inventoryCount(id);
        String action = id != null && data != null && data.actionLabel() != null && host.canOpenSummaryAction(id)
                ? data.actionLabel() : null;
        SummaryHeader next = data == null ? null : new SummaryHeader(id, data.heading(), data.iconKind(), action, count >= 0);
        // Preserve keyboard focus and the measured layout across live count updates.
        if (!Objects.equals(next, summaryHeader)) {
            Theme.unbindChildren(leftSectionHeadSlot);
            leftSectionHeadSlot.removeAll();
            summaryHeader = next;
            summaryInventory = null;
            if (next != null) {
                if (count >= 0) summaryInventory = inventoryButton(id, count, "summary");
                leftSectionHeadSlot.add(sectionHeader(next.heading(), sectionIcon(next.icon()), action,
                        action == null ? null : () -> host.onSummaryAction(id), summaryInventory), BorderLayout.CENTER);
            }
        } else if (summaryInventory != null) {
            summaryInventory.setCount(count);
        }
        if (data == null) return;

        summaryEmptyTitle = data.emptyTitle();
        summaryEmptyText = data.emptyText();
        summaryIssueBadges = data.issueBadges();

        String sig = String.join("|", data.columns()) + "#" + (!data.issueBadges().isEmpty());
        if (!sig.equals(summaryTableSignature) || summaryTable == null) {
            summaryTableSignature = sig;
            Theme.unbindChildren(leftTableSlot);
            leftTableSlot.removeAll();
            summaryTableModel = new DefaultTableModel(data.columns(), 0) {
                @Override public boolean isCellEditable(int r, int c) { return false; }
            };
            summaryTable = new JTable(summaryTableModel);
            Ui.styleTable(summaryTable);
            summaryTable.setRowSorter(new NumberSorter<>(summaryTableModel));
            if (data.widths().length == data.columns().length && data.widths().length > 0) {
                Ui.proportionalWidths(summaryTable, data.widths());
            }
            if (!data.issueBadges().isEmpty()) {
                summaryTable.getColumnModel().getColumn(0).setCellRenderer(new DefaultTableCellRenderer() {
                    @Override public Component getTableCellRendererComponent(JTable t, Object v,
                            boolean sel, boolean foc, int row, int col) {
                        super.getTableCellRendererComponent(t, v, sel, foc, row, col);
                        int mr = t.convertRowIndexToModel(row);
                        if (mr >= 0 && mr < summaryIssueBadges.size()) {
                            String[] badge = summaryIssueBadges.get(mr);
                            setIcon(Ui.issueBadge(badge[0], badge[1]));
                            setIconTextGap(7);
                        } else {
                            setIcon(null);
                        }
                        return this;
                    }
                });
            }
            summaryTable.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) {
                    if (!SwingUtilities.isLeftMouseButton(e)) return;
                    int row = summaryTable.rowAtPoint(e.getPoint());
                    if (row < 0) return;
                    host.onSummaryRowClicked(selectedTaskId, summaryTable.convertRowIndexToModel(row));
                }
            });
            leftTableSlot.add(framed(summaryTable, () -> summaryEmptyTitle, () -> summaryEmptyText), BorderLayout.CENTER);
        }

        summaryTableModel.setRowCount(0);
        for (Object[] r : data.rows()) summaryTableModel.addRow(r);
        leftTableSlot.revalidate();
        leftTableSlot.repaint();
    }

    private void updateEventRows(List<EventRow> rows) {
        String sig = rows.size() + "/" + (rows.isEmpty() ? "" : rows.get(0).time() + rows.get(0).message());
        if (sig.equals(eventSignature)) return;
        eventSignature = sig;
        eventModel.setRowCount(0);
        for (EventRow r : rows) {
            eventModel.addRow(new Object[]{ r.time(), r.type(), r.source(), r.message() });
        }
        eventCards.show(eventArea, rows.isEmpty() ? "empty" : "table");
    }

    // ---- Canonical TaskCard ----

    /** Canonical task card shared between desktop preview and restricted laboratory Dashboard. */
    public final class TaskCard extends JPanel {
        private static final int[] SHADOW = { 0xFE, 0xFC, 0xF9, 0xF7, 0xF7, 0xF4, 0xF0, 0xEB };
        private TaskDescriptor task;
        private boolean selectedLook;
        private JComponent titleComp;
        private JPanel titleRow;
        private HeaderIconButton playPauseBtn;
        private JTextArea descArea;
        private int descWrapWidth;
        private ProgressStrip progressStrip;
        private JLabel capturingLabel;
        private ToggleSwitch capturingSwitch;
        private JLabel statusLabel;
        private SeverityPill highPill, mediumPill, lowPill, infoPill;
        private InventoryButton inventory;
        private JLabel footerLabel;

        TaskCard(TaskDescriptor task) {
            super(new BorderLayout());
            this.task = task;
            setOpaque(false);
            addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) { selectTask(TaskCard.this.task.id()); }
            });
            buildContents(task);
            setSelectedLook(Objects.equals(task.id(), selectedTaskId));
        }

        private void buildContents(TaskDescriptor task) {
            int g = Ui.fontGrowth();
            setBorder(Ui.pad(24 + g / 2, 26, 24 - g / 2, 28 + g / 2));

            titleComp = null;
            titleRow = null;
            playPauseBtn = null;
            descArea = null;
            progressStrip = null;
            capturingLabel = null;
            capturingSwitch = null;
            statusLabel = null;
            highPill = mediumPill = lowPill = infoPill = null;
            inventory = null;
            footerLabel = null;

            boolean running = task.state() == TaskState.RUNNING;
            boolean finished = task.state() == TaskState.FINISHED;
            boolean unavailable = task.state() == TaskState.UNAVAILABLE;

            String headingText = headingFor(task);
            if (task.componentName() != null && !task.componentName().isEmpty()) {
                // Preserves JButton click contract for DashboardPreview / WorkbenchChecks ("offlineTask").
                JButton btn = new JButton(headingText);
                btn.setName(task.componentName());
                btn.getAccessibleContext().setAccessibleName(headingText + ", " + task.stateLabel().toLowerCase(Locale.ROOT));
                btn.setFont(Ui.BOLD);
                btn.setForeground(Theme.TEXT);
                btn.setHorizontalAlignment(SwingConstants.LEFT);
                btn.setBorder(BorderFactory.createEmptyBorder());
                btn.setContentAreaFilled(false);
                btn.setFocusPainted(false);
                btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                btn.addActionListener(e -> selectTask(TaskCard.this.task.id()));
                titleComp = btn;
            } else {
                JLabel title = Ui.bold(headingText);
                title.setToolTipText(headingText);
                title.setForeground(Theme.TEXT);
                titleComp = title;
            }

            JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            controls.setOpaque(false);
            if (!finished && !unavailable && task.canToggleState()) {
                playPauseBtn = new HeaderIconButton(running ? "pause" : "play", 17,
                        running ? "Pause" : "Resume", true, () -> host.toggleTaskState(TaskCard.this.task.id()));
                controls.add(playPauseBtn);
                controls.add(Box.createHorizontalStrut(13 + g));
            }
            if (task.canOpenMenu()) {
                controls.add(new MenuDotsButton(task.id()));
            }

            titleRow = new JPanel(new BorderLayout(6 + 2 * g, 0));
            titleRow.setOpaque(false);
            titleRow.add(titleComp, BorderLayout.CENTER);
            titleRow.add(controls, BorderLayout.EAST);
            int titleH = Math.max(Ui.tall(19), Math.max(titleComp.getPreferredSize().height, controls.getPreferredSize().height));
            titleRow.setPreferredSize(new Dimension(10, titleH));
            titleRow.setMaximumSize(new Dimension(Integer.MAX_VALUE, titleH));

            descWrapWidth = 310 + 10 * g;
            descArea = Sections.text(task.description());
            if (descArea.getCaret() instanceof javax.swing.text.DefaultCaret dc) {
                dc.setUpdatePolicy(javax.swing.text.DefaultCaret.NEVER_UPDATE);
            }
            descArea.setCaretPosition(0);
            descArea.setSize(new Dimension(descWrapWidth, 10));
            descArea.setPreferredSize(new Dimension(descWrapWidth, descArea.getPreferredSize().height));
            descArea.setMaximumSize(new Dimension(descWrapWidth, descArea.getPreferredSize().height));
            descArea.addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) { selectTask(TaskCard.this.task.id()); }
            });

            JPanel head = new JPanel();
            head.setOpaque(false);
            head.setLayout(new BoxLayout(head, BoxLayout.Y_AXIS));
            titleRow.setAlignmentX(LEFT_ALIGNMENT);
            descArea.setAlignmentX(LEFT_ALIGNMENT);
            head.add(titleRow);
            if (task.provenance() != EvidenceProvenance.LIVE_SCAN) {
                JLabel prov = rawLabel(task.provenance().badge(), true);
                prov.setFont(Theme.FONT.deriveFont(Math.max(10f, Theme.APP_FONT_SIZE - 1.5f)));
                prov.setAlignmentX(LEFT_ALIGNMENT);
                head.add(Box.createVerticalStrut(4));
                head.add(prov);
            }
            head.add(Box.createVerticalStrut(10 + g / 2));
            head.add(descArea);

            progressStrip = (task.progress() >= 0 || task.indeterminate()) && !finished && !unavailable
                    ? new ProgressStrip(task) : null;

            int stateGap = 8 + 3 * g;
            JPanel stateRow = new JPanel(new FlowLayout(FlowLayout.LEFT, stateGap, 0));
            stateRow.setBorder(Ui.pad(0, -stateGap, 0, 0));
            stateRow.setOpaque(false);
            if (task.showCapturingToggle() && !finished && !unavailable) {
                capturingLabel = Ui.label(task.canToggleState() ? "Capturing" : task.stateLabel());
                capturingLabel.setForeground(Theme.TEXT);
                stateRow.add(capturingLabel);
                if (task.canToggleState()) {
                    capturingSwitch = new ToggleSwitch(task.capturing());
                    capturingSwitch.setOnToggle(() -> host.toggleTaskState(TaskCard.this.task.id()));
                    stateRow.add(capturingSwitch);
                }
            } else {
                statusLabel = Ui.label(task.stateLabel());
                statusLabel.setIcon(running && !task.showCapturingToggle()
                        ? Glyphs.scanMark(null, 1.2f) : statusIcon(task.state()));
                statusLabel.setIconTextGap(5);
                applyStatusAppearance(statusLabel, task);
                stateRow.add(statusLabel);
            }

            JComponent tail = null;
            if (task.showSeverityPills()) {
                highPill = new SeverityPill(task.high(), Theme.SEV_HIGH);
                mediumPill = new SeverityPill(task.medium(), Theme.SEV_MEDIUM);
                lowPill = new SeverityPill(task.low(), Theme.SEV_LOW);
                infoPill = new SeverityPill(task.info(), Theme.SEV_INFO);
                int count = host.inventoryCount(task.id());
                if (count >= 0) inventory = inventoryButton(task.id(), count, "card");
                tail = issuesRow(task, highPill, mediumPill, lowPill, infoPill, inventory != null);
                if (inventory != null) tail = new SplitRow(tail, inventory);
            } else if (!task.footerText().isEmpty()) {
                JPanel row = new JPanel();
                row.setOpaque(false);
                row.setLayout(new BoxLayout(row, BoxLayout.X_AXIS));
                row.add(Box.createHorizontalGlue());
                footerLabel = rawLabel(task.footerText(), true);
                row.add(footerLabel);
                tail = row;
            }

            JPanel body = new JPanel();
            body.setOpaque(false);
            body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
            head.setAlignmentX(LEFT_ALIGNMENT);
            stateRow.setAlignmentX(LEFT_ALIGNMENT);
            body.add(head);
            if (progressStrip != null) {
                progressStrip.setAlignmentX(LEFT_ALIGNMENT);
                body.add(Box.createVerticalStrut(6));
                body.add(progressStrip);
            }
            body.add(Box.createVerticalStrut(10));
            body.add(stateRow);
            if (tail != null) {
                tail.setAlignmentX(LEFT_ALIGNMENT);
                if (inventory == null) tail.setMaximumSize(new Dimension(Integer.MAX_VALUE, tail.getPreferredSize().height));
                body.add(Box.createVerticalStrut(Ui.roomy(8)));
                body.add(tail);
            }

            add(body, BorderLayout.CENTER);
        }

        void update(TaskDescriptor next) {
            TaskDescriptor old = this.task;
            if (!sameStructure(old, next)) {
                this.task = next;
                Theme.unbindChildren(this);
                removeAll();
                buildContents(next);
                revalidate();
                repaint();
                return;
            }
            this.task = next;

            String headingText = headingFor(next);
            if (titleComp instanceof JButton btn) {
                if (!Objects.equals(btn.getText(), headingText)) btn.setText(headingText);
                btn.getAccessibleContext().setAccessibleName(headingText + ", " + next.stateLabel().toLowerCase(Locale.ROOT));
            } else if (titleComp instanceof JLabel lbl) {
                if (!Objects.equals(lbl.getText(), headingText)) {
                    lbl.setText(headingText);
                    lbl.setToolTipText(headingText);
                }
            }

            if (playPauseBtn != null) {
                boolean running = next.state() == TaskState.RUNNING;
                playPauseBtn.setKind(running ? "pause" : "play");
                playPauseBtn.setControlEnabled(true, running ? "Pause" : "Resume");
            }

            if (!Objects.equals(descArea.getText(), next.description())) {
                descArea.setText(next.description());
                descArea.setCaretPosition(0);
                descArea.setSize(new Dimension(descWrapWidth, 10));
                int h = descArea.getPreferredSize().height;
                descArea.setPreferredSize(new Dimension(descWrapWidth, h));
                descArea.setMaximumSize(new Dimension(descWrapWidth, h));
                descArea.revalidate();
            }

            if (progressStrip != null) {
                progressStrip.setProgress(next.progress(), next.indeterminate());
            }

            if (capturingLabel != null) {
                String capText = next.canToggleState() ? "Capturing" : next.stateLabel();
                if (!Objects.equals(capturingLabel.getText(), capText)) capturingLabel.setText(capText);
                if (capturingSwitch != null) capturingSwitch.setOn(next.capturing());
            } else if (statusLabel != null) {
                if (!Objects.equals(statusLabel.getText(), next.stateLabel())) statusLabel.setText(next.stateLabel());
                if (old.state() != next.state()) {
                    boolean running = next.state() == TaskState.RUNNING;
                    statusLabel.setIcon(running && !next.showCapturingToggle()
                            ? Glyphs.scanMark(null, 1.2f) : statusIcon(next.state()));
                }
                applyStatusAppearance(statusLabel, next);
            }

            if (next.showSeverityPills()) {
                highPill.setCount(next.high());
                mediumPill.setCount(next.medium());
                lowPill.setCount(next.low());
                infoPill.setCount(next.info());
            } else if (footerLabel != null && !Objects.equals(footerLabel.getText(), next.footerText())) {
                footerLabel.setText(next.footerText());
            }
        }

        private static String headingFor(TaskDescriptor t) {
            return t.number() > 0 ? t.number() + ". " + t.title() : t.title();
        }

        private static void applyStatusAppearance(JLabel st, TaskDescriptor task) {
            boolean finished = task.state() == TaskState.FINISHED;
            boolean unavailable = task.state() == TaskState.UNAVAILABLE;
            if (finished && task.note().isEmpty()) st.setForeground(Theme.OK);
            else if (unavailable) st.setForeground(Theme.MUTED);
            else st.setForeground(Theme.TEXT);
            if (!task.caution().isEmpty()) {
                st.setToolTipText(Untrusted.text(task.cautionDetail()));
            } else if (!task.note().isEmpty()) {
                st.setToolTipText(Untrusted.text(task.note()));
            } else {
                st.setToolTipText(null);
            }
        }

        private static boolean sameStructure(TaskDescriptor a, TaskDescriptor b) {
            String an = a.componentName() == null ? "" : a.componentName();
            String bn = b.componentName() == null ? "" : b.componentName();
            if (!an.equals(bn) || a.provenance() != b.provenance() || a.canOpenMenu() != b.canOpenMenu()
                    || a.showSeverityPills() != b.showSeverityPills()) {
                return false;
            }
            boolean aFin = a.state() == TaskState.FINISHED, bFin = b.state() == TaskState.FINISHED;
            boolean aUn = a.state() == TaskState.UNAVAILABLE, bUn = b.state() == TaskState.UNAVAILABLE;
            boolean aPlay = !aFin && !aUn && a.canToggleState();
            boolean bPlay = !bFin && !bUn && b.canToggleState();
            if (aPlay != bPlay) return false;
            boolean aProg = (a.progress() >= 0 || a.indeterminate()) && !aFin && !aUn;
            boolean bProg = (b.progress() >= 0 || b.indeterminate()) && !bFin && !bUn;
            if (aProg != bProg) return false;
            boolean aCap = a.showCapturingToggle() && !aFin && !aUn;
            boolean bCap = b.showCapturingToggle() && !bFin && !bUn;
            if (aCap != bCap || (aCap && a.canToggleState() != b.canToggleState())) return false;
            boolean aFoot = !a.showSeverityPills() && !a.footerText().isEmpty();
            boolean bFoot = !b.showSeverityPills() && !b.footerText().isEmpty();
            return aFoot == bFoot;
        }

        public TaskDescriptor descriptor() { return task; }

        void setSelectedLook(boolean on) {
            this.selectedLook = on;
            repaint();
        }

        @Override public Dimension getMaximumSize() {
            return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
        }

        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            if (!Theme.dark) for (int k = 0; k < 8; k++) {
                int v = SHADOW[k];
                g2.setColor(new Color(v, v, v));
                g2.fillRoundRect(k, k, w - 2 * k, h - 2 * k, 2 * (12 - k), 2 * (12 - k));
            }
            java.awt.geom.RoundRectangle2D card = new java.awt.geom.RoundRectangle2D.Float(8, 8, w - 16, h - 16, 8, 8);
            g2.setColor(selectedLook
                    ? (Theme.dark ? Theme.CONTROL_TINT : new Color(0xEB, 0xF1, 0xF6))
                    : (Theme.dark ? Theme.CARD : new Color(0xFB, 0xFB, 0xFB)));
            g2.fill(card);
            if (Theme.dark) {
                g2.setColor(Ui.GRID);
                g2.draw(card);
            }
            if (selectedLook) {
                g2.clip(card);
                g2.setColor(Theme.CONTROL);
                g2.fillRect(w - 8 - 6, 8, 6, h - 16);
            }
            g2.dispose();
        }
    }

    private final class MenuDotsButton extends JComponent {
        private final String taskId;
        MenuDotsButton(String taskId) {
            this.taskId = taskId;
            Dimension d = new Dimension(11, 17);
            setPreferredSize(d); setMinimumSize(d); setMaximumSize(d);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setToolTipText("Task actions");
            addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) {
                    host.showTaskMenu(taskId, MenuDotsButton.this, 0, getHeight());
                }
            });
        }
        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(Theme.TEXT);
            double cx = getWidth() / 2.0, cy = getHeight() / 2.0;
            for (int i = -1; i <= 1; i++) g2.fill(new java.awt.geom.Ellipse2D.Double(cx - 1.5, cy - 1.5 + i * 5, 3, 3));
            g2.dispose();
        }
    }

    // ---- Shared visual primitives ----

    private static JComponent issuesRow(TaskDescriptor task, SeverityPill high, SeverityPill medium,
                                        SeverityPill low, SeverityPill info, boolean compact) {
        JPanel row = new JPanel();
        row.setOpaque(false);
        row.setLayout(new BoxLayout(row, BoxLayout.X_AXIS));
        row.add(Box.createHorizontalGlue());
        JLabel lbl = Ui.label(task.provenance().isSynthetic() ? "Synthetic:" : "Issues:");
        lbl.setForeground(Theme.MUTED);
        row.add(lbl);
        int gap = compact ? Ui.em(4) : 5 + 2 * Ui.fontGrowth() + Ui.fontGrowth() / 2;
        row.add(Box.createHorizontalStrut(compact ? Ui.em(6) : 6 + 3 * Ui.fontGrowth()));
        row.add(high); row.add(Box.createHorizontalStrut(gap));
        row.add(medium); row.add(Box.createHorizontalStrut(gap));
        row.add(low); row.add(Box.createHorizontalStrut(gap));
        row.add(info);
        return row;
    }

    private InventoryButton inventoryButton(String taskId, int count, String location) {
        InventoryButton button = new InventoryButton(count);
        button.setName("issues.inventory." + location);
        button.addActionListener(e -> host.onInventoryAction(taskId));
        return button;
    }

    private static final class InventoryButton extends JButton {
        private int count = -1;

        InventoryButton(int initial) {
            super("Inventory");
            setFont(Ui.PLAIN);
            setForeground(Theme.MUTED);
            setHorizontalTextPosition(LEFT);
            setIconTextGap(Ui.em(6));
            setBorder(BorderFactory.createEmptyBorder());
            setContentAreaFilled(false);
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setToolTipText("Open Inventory. Total before filters, separate from issue severity counts.");
            setCount(initial);
        }

        @Override public Dimension getPreferredSize() {
            Dimension size = super.getPreferredSize();
            size.height = Math.max(getIcon().getIconHeight(), getFontMetrics(getFont()).getHeight());
            return size;
        }

        void setCount(int next) {
            if (count == next) return;
            count = next;
            setIcon(new CountIcon(this, count, null));
            getAccessibleContext().setAccessibleName(getText() + " (" + count + ")");
        }
    }

    private static final class SeverityPill extends JLabel {
        private int count = -1;
        private final Color bg;

        SeverityPill(int count, Color bg) {
            this.bg = bg;
            setCount(count);
        }

        void setCount(int next) {
            if (next == count) return;
            count = next;
            setIcon(new CountIcon(this, count, bg));
        }

        @Override public Dimension getMaximumSize() { return getPreferredSize(); }
        @Override public Dimension getMinimumSize() {
            // Let BoxLayout reduce padding before a count touches the edge of a narrow card.
            int text = getFontMetrics(Ui.BOLD).stringWidth(Integer.toString(count));
            return new Dimension(text + Ui.em(6), getIcon().getIconHeight());
        }
    }

    /** Inventory uses the same metrics as a severity count with an outline instead of a fill. */
    private static final class CountIcon implements Icon {
        private final String text;
        private final Color severity;
        private final int width, height;

        CountIcon(Component owner, int count, Color severity) {
            text = Integer.toString(count);
            this.severity = severity;
            FontMetrics fm = owner.getFontMetrics(Ui.BOLD);
            width = Math.max(Ui.em(27) + 1, fm.stringWidth(text) + Ui.em(16));
            height = Ui.fontGrowth() > 0 ? Ui.em(15) + 1 : 20;
        }

        @Override public int getIconWidth() { return width; }
        @Override public int getIconHeight() { return height; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            int width = Math.min(this.width, c.getWidth());
            Graphics2D g2 = (Graphics2D) g.create();
            g2.translate(x, y);
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            if (severity == null) {
                boolean hover = c.hasFocus() || c instanceof AbstractButton b && b.getModel().isRollover();
                g2.setColor(hover ? Theme.CONTROL : Theme.MUTED);
                g2.drawRoundRect(0, 0, width - 1, height - 1, height, height);
                g2.setColor(Theme.TEXT);
            } else {
                Color bg = Theme.resolve(severity);
                g2.setColor(bg);
                g2.fillRoundRect(0, 0, width - 1, height - 1, height, height);
                g2.setColor(Ui.contrastTextOn(bg));
            }
            g2.setFont(Ui.BOLD);
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString(text, (width - fm.stringWidth(text)) / 2, (height + fm.getAscent() - fm.getDescent()) / 2);
            g2.dispose();
        }
    }

    /** Keep the two groups intact when the sidebar, font or number of digits changes. */
    private static final class SplitRow extends JPanel {
        private final JComponent first, last;
        private final int gap = Ui.em(12);
        private final int rowGap = Ui.em(5);

        SplitRow(JComponent first, JComponent last) {
            super(null);
            setOpaque(false);
            this.first = first;
            this.last = last;
            add(first);
            add(last);
        }

        private boolean stacked(int width) {
            return width > 0 && first.getPreferredSize().width + gap + last.getPreferredSize().width > width;
        }

        @Override public void setBounds(int x, int y, int w, int h) {
            boolean changed = w != getWidth() && stacked(w) != stacked(getWidth());
            super.setBounds(x, y, w, h);
            // BoxLayout caches the height during the current validation pass.
            if (changed) SwingUtilities.invokeLater(this::revalidate);
        }

        @Override public Dimension getPreferredSize() {
            int a = first.getPreferredSize().height, b = last.getPreferredSize().height;
            return new Dimension(0, stacked(getWidth()) ? a + rowGap + b : Math.max(a, b));
        }

        @Override public Dimension getMinimumSize() { return getPreferredSize(); }

        @Override public void doLayout() {
            int w = getWidth(), h = getHeight();
            int end = Math.min(w, last.getPreferredSize().width);
            if (stacked(w)) {
                int top = first.getPreferredSize().height;
                first.setBounds(0, 0, w, top);
                last.setBounds(w - end, top + rowGap, end, last.getPreferredSize().height);
            } else {
                first.setBounds(0, 0, Math.max(0, w - end - gap), h);
                last.setBounds(w - end, 0, end, h);
            }
        }

        @Override public Dimension getMaximumSize() {
            return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
        }
    }

    private static final class ProgressStrip extends JComponent {
        private static final long ANIM_EPOCH = System.nanoTime();
        private double progress;
        private boolean indeterminate;
        ProgressStrip(TaskDescriptor task) {
            this.progress = task.progress();
            this.indeterminate = task.indeterminate();
            setPreferredSize(new Dimension(220, 9));
            setMinimumSize(new Dimension(40, 9));
            setMaximumSize(new Dimension(Integer.MAX_VALUE, 9));
        }
        void setProgress(double nextProgress, boolean nextIndeterminate) {
            if (Double.compare(progress, nextProgress) == 0 && indeterminate == nextIndeterminate) return;
            this.progress = nextProgress;
            this.indeterminate = nextIndeterminate;
            repaint();
        }
        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g2.setColor(Theme.SURFACE_3);
            g2.fillRoundRect(0, 0, w - 1, h - 1, h, h);
            g2.setColor(Ui.ACCENT);
            if (indeterminate) {
                double phase = (System.nanoTime() - ANIM_EPOCH) / 1_000_000_000.0 * 2.2;
                int segW = Math.max(h * 3, (int) (w * 0.28));
                double frac = (1 - Math.cos(phase)) / 2;
                g2.fillRoundRect((int) Math.round((w - 1 - segW) * frac), 0, segW, h - 1, h, h);
            } else {
                double p = Math.max(0.0, Math.min(1.0, progress));
                int fill = (int) Math.round(p * (w - 1));
                if (fill > 0) g2.fillRoundRect(0, 0, Math.max(h, fill), h - 1, h, h);
            }
            g2.dispose();
        }
    }

    private static final class ToggleSwitch extends JComponent {
        private boolean on;
        private boolean controlEnabled = true;
        private Runnable onToggle;
        ToggleSwitch(boolean on) {
            this.on = on;
            Dimension d = new Dimension(29 + 2 * Ui.fontGrowth(), 17 + Ui.fontGrowth());
            setPreferredSize(d); setMinimumSize(d); setMaximumSize(d);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) {
                    if (!controlEnabled) return;
                    ToggleSwitch.this.on = !ToggleSwitch.this.on;
                    repaint();
                    if (onToggle != null) onToggle.run();
                }
            });
        }
        void setOnToggle(Runnable r) { this.onToggle = r; }
        void setOn(boolean v) { if (on != v) { on = v; repaint(); } }
        void setSwitchEnabled(boolean enabled) {
            this.controlEnabled = enabled;
            setCursor(enabled ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) : Cursor.getDefaultCursor());
            repaint();
        }
        @Override protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g2.setColor(on && controlEnabled ? Theme.CONTROL : Theme.TOGGLE_OFF);
            g2.fillRoundRect(0, 0, w, h, h, h);
            int knob = h - 6;
            int x = on ? w - knob - 3 : 3;
            g2.setColor(controlEnabled ? (on ? Theme.ON_ACCENT : Color.WHITE) : Theme.SURFACE_2);
            g2.fillOval(x, 3, knob, knob);
            g2.dispose();
        }
    }

    private static final class HeaderIconButton extends JComponent {
        private String kind;
        private final int size;
        private boolean controlEnabled;
        private final Runnable onClick;
        private Icon enabledDelegate;
        private Icon disabledDelegate;
        HeaderIconButton(String kind, int size, String tip, boolean enabled, Runnable onClick) {
            this.kind = kind;
            this.size = size;
            this.controlEnabled = enabled;
            this.onClick = onClick;
            Dimension d = new Dimension(size, size);
            setPreferredSize(d); setMinimumSize(d); setMaximumSize(d);
            refreshDelegates();
            setControlEnabled(enabled, tip);
            addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) {
                    if (controlEnabled && HeaderIconButton.this.onClick != null) {
                        HeaderIconButton.this.onClick.run();
                    }
                }
            });
        }
        private void refreshDelegates() {
            if ("gear".equals(kind)) {
                enabledDelegate = Glyphs.gear(size, Theme.color(ThemeProfile.T_TEXT));
                disabledDelegate = Glyphs.gear(size, Theme.color(ThemeProfile.T_DISABLED_TEXT));
            } else if ("help".equals(kind)) {
                enabledDelegate = Glyphs.help(size, Theme.color(ThemeProfile.T_TEXT));
                disabledDelegate = Glyphs.help(size, Theme.color(ThemeProfile.T_DISABLED_TEXT));
            } else {
                enabledDelegate = null;
                disabledDelegate = null;
            }
        }
        void setKind(String k) {
            if (!Objects.equals(k, kind)) {
                kind = k;
                refreshDelegates();
                repaint();
            }
        }
        void setControlEnabled(boolean enabled, String tip) {
            this.controlEnabled = enabled;
            setEnabled(enabled);
            setToolTipText(tip);
            setCursor(enabled ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR) : Cursor.getDefaultCursor());
            repaint();
        }
        @Override protected void paintComponent(Graphics g) {
            Icon delegate = controlEnabled ? enabledDelegate : disabledDelegate;
            if (delegate != null) {
                delegate.paintIcon(this, g, 0, 0);
                return;
            }
            Color ink = controlEnabled ? Theme.TEXT : Theme.DISABLED_TEXT;
            if ("gear".equals(kind)) { Glyphs.gear(size, ink).paintIcon(this, g, 0, 0); return; }
            if ("help".equals(kind)) { Glyphs.help(size, ink).paintIcon(this, g, 0, 0); return; }
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.setColor(ink);
            g2.setStroke(new BasicStroke(Math.max(1.2f, size / 15f)));
            g2.draw(new java.awt.geom.Ellipse2D.Double(0.9, 0.9, size - 1.8, size - 1.8));
            double cx = size / 2.0, cy = size / 2.0, u = size / 21.0;
            if ("play".equals(kind)) {
                java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
                p.moveTo(cx - 2.6 * u, cy - 4.4 * u); p.lineTo(cx + 4.4 * u, cy); p.lineTo(cx - 2.6 * u, cy + 4.4 * u); p.closePath();
                g2.fill(p);
            } else {
                g2.fill(new java.awt.geom.Rectangle2D.Double(cx - 3.6 * u, cy - 4 * u, 2 * u, 8 * u));
                g2.fill(new java.awt.geom.Rectangle2D.Double(cx + 1.6 * u, cy - 4 * u, 2 * u, 8 * u));
            }
            g2.dispose();
        }
    }

    private static Icon headerScanIcon() {
        return new Icon() {
            private double f() { return (17 + Ui.fontGrowth() / 2.0) / 17.0; }
            @Override public int getIconWidth() { return (int) Math.round(16 * f()); }
            @Override public int getIconHeight() { return (int) Math.round(17 * f()); }
            @Override public void paintIcon(Component c, Graphics g, int px, int py) {
                double f = f();
                Graphics2D g2 = (Graphics2D) g.create();
                g2.translate(px, py);
                g2.scale(f, f);
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                g2.setColor(Theme.TEXT);
                g2.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.translate(0, 0.5);
                Glyphs.drawScanMark(g2);
                g2.dispose();
            }
        };
    }

    private static Icon statusIcon(TaskState state) {
        return new Icon() {
            @Override public int getIconWidth() { return 12; }
            @Override public int getIconHeight() { return 12; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.translate(x, y);
                switch (state) {
                    case RUNNING -> {
                        g2.setColor(Ui.ACCENT);
                        g2.fillPolygon(new int[]{ 2, 2, 11 }, new int[]{ 1, 11, 6 }, 3);
                    }
                    case PAUSED -> {
                        g2.setColor(Theme.ICON);
                        g2.fillRect(2, 1, 3, 10);
                        g2.fillRect(7, 1, 3, 10);
                    }
                    case FINISHED -> {
                        g2.setColor(Theme.OK);
                        g2.setStroke(new BasicStroke(2f));
                        g2.drawPolyline(new int[]{ 1, 5, 11 }, new int[]{ 6, 11, 1 }, 3);
                    }
                    case UNAVAILABLE -> {
                        g2.setColor(Theme.MUTED);
                        g2.setStroke(new BasicStroke(1.4f));
                        g2.drawOval(1, 1, 9, 9);
                        g2.drawLine(3, 8, 8, 3);
                    }
                }
                g2.dispose();
            }
        };
    }

    private static JPanel card() {
        JPanel p = new JPanel() {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.dispose();
            }
        };
        p.setBackground(Theme.BG);
        Theme.bind(p, () -> p.setBackground(Theme.BG));
        p.setOpaque(false);
        p.setBorder(Ui.pad(20, 20, 20, 20));
        return p;
    }

    private static JPanel sectionHeader(String title, Icon icon, String linkText, Runnable onLink) {
        return sectionHeader(title, icon, linkText, onLink, null);
    }

    private static JPanel sectionHeader(String title, Icon icon, String linkText, Runnable onLink, InventoryButton inventory) {
        JPanel row = new JPanel(new BorderLayout());
        row.setOpaque(false);
        JLabel h = Ui.bold(title);
        if (icon != null) { h.setIcon(icon); h.setIconTextGap(10); }
        if (inventory == null) {
            row.add(h, BorderLayout.CENTER);
            if (linkText != null) row.add(accentLink(linkText, onLink), BorderLayout.EAST);
            row.setPreferredSize(new Dimension(10, Math.max(Ui.tall(19), row.getPreferredSize().height)));
        } else {
            JPanel actions = new JPanel(new BorderLayout(Ui.em(14), 0));
            actions.setOpaque(false);
            actions.add(inventory, BorderLayout.WEST);
            if (linkText != null) actions.add(accentLink(linkText, onLink), BorderLayout.EAST);
            row = new SplitRow(h, actions);
        }
        JPanel p = new JPanel(new BorderLayout());
        Theme.bind(p, () -> h.setForeground(Theme.TEXT));
        p.setOpaque(false);
        p.add(row, BorderLayout.NORTH);
        JComponent rule = new JComponent() {
            @Override public Dimension getPreferredSize() { return new Dimension(10, 20); }
            @Override protected void paintComponent(Graphics g) { g.setColor(Theme.BORDER); g.fillRect(0, 9, getWidth(), 1); }
        };
        p.add(rule, BorderLayout.CENTER);
        return p;
    }

    private static JLabel accentLink(String text, Runnable onClick) {
        JLabel l = new JLabel(text) {
            @Override protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                FontMetrics fm = g.getFontMetrics(getFont());
                Insets in = getInsets();
                int y = in.top + (getHeight() - in.top - in.bottom - fm.getHeight()) / 2 + fm.getAscent() + 2;
                g.setColor(getForeground());
                g.fillRect(in.left, y, fm.stringWidth(getText()), 1);
            }
        };
        l.setFont(Ui.PLAIN);
        Runnable color = () -> l.setForeground(Theme.dark ? Theme.shade(Theme.ACCENT, 1.45f) : Theme.shade(Theme.ACCENT, 0.8f));
        color.run();
        Theme.bind(l, color);
        l.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        l.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { if (onClick != null) onClick.run(); }
        });
        return l;
    }

    private static JPanel kvRow(JLabel caption, int column, JComponent value) {
        JPanel p = new JPanel(null) {
            private int dynCol() {
                int extra = Math.max(0, (Theme.APP_FONT_SIZE - Theme.DEFAULT_FONT_SIZE) * 14);
                return Math.max(column + extra, caption.getPreferredSize().width + 14);
            }
            @Override public Dimension getPreferredSize() {
                int colW = dynCol();
                int rowH = Math.max(Ui.tall(24), Math.max(caption.getPreferredSize().height, value.getPreferredSize().height) + 6);
                return new Dimension(colW + value.getPreferredSize().width, rowH);
            }
            @Override public Dimension getMaximumSize() {
                return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
            }
            @Override public void doLayout() {
                int colW = dynCol();
                int ch = Math.max(Ui.tall(18), caption.getPreferredSize().height);
                int vh = value.getPreferredSize().height;
                caption.setBounds(0, 0, colW - 8, ch);
                if (value instanceof JLabel) value.setBounds(colW, 0, Math.max(0, getWidth() - colW), ch);
                else value.setBounds(colW + 2, 2, Math.max(0, getWidth() - colW - 2), vh);
            }
        };
        p.setOpaque(false);
        p.setAlignmentX(LEFT_ALIGNMENT);
        caption.setForeground(Theme.TEXT);
        value.setForeground(Theme.TEXT);
        Theme.bind(p, () -> { caption.setForeground(Theme.TEXT); value.setForeground(Theme.TEXT); });
        p.add(caption);
        p.add(value);
        return p;
    }

    private static void lightHeader(JTable t) {
        javax.swing.table.JTableHeader h = t.getTableHeader();
        Runnable style = () -> {
            h.setBackground(Theme.HEADER);
            h.setForeground(Theme.TEXT);
            h.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Ui.GRID));
        };
        style.run();
        Theme.bind(h, style);
        h.setReorderingAllowed(false);
    }

    private static JScrollPane framed(JTable t, java.util.function.Supplier<String> emptyTitle,
                                      java.util.function.Supplier<String> emptyText) {
        JScrollPane sp = new JScrollPane(t) {
            @Override public void paint(Graphics g) {
                super.paint(g);
                String et = emptyTitle == null ? null : emptyTitle.get();
                if (et == null || et.isEmpty() || t.getRowCount() > 0) return;
                String sub = emptyText == null ? "" : emptyText.get();
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Theme.textSmoothing(g2);
                Rectangle v = getViewport().getBounds();
                float k = Theme.FONT_SIZE / 13f;
                int art = Math.round(69 * k), gap1 = Math.round(36 * k), gap2 = Math.round(28 * k);
                Font big = Ui.BOLD.deriveFont((float) Math.round(18 * k));
                FontMetrics fb = g2.getFontMetrics(big), fp = g2.getFontMetrics(Ui.PLAIN);
                int block = art + gap1 + fb.getHeight() + gap2 + fp.getHeight();
                int cx = v.x + v.width / 2, top = v.y + Math.max(8, (v.height - block) / 2);
                if (v.height < block + 16) { g2.dispose(); return; }

                Graphics2D a = (Graphics2D) g2.create();
                a.translate(cx - Math.round(61 * k), top);
                a.scale(k, k);
                a.setColor(Theme.dark ? Theme.BORDER : new Color(0x93, 0xB2, 0xCF));
                a.setStroke(new BasicStroke(3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                a.drawLine(22, 16, 61, 16); a.drawLine(61, 16, 61, 52); a.drawLine(61, 34, 100, 34); a.drawLine(61, 52, 78, 52);
                for (int[] at : new int[][]{ { 0, 0 }, { 78, 18 }, { 56, 37 } }) {
                    a.setColor(Theme.CONTROL);
                    a.fillRoundRect(at[0], at[1], 44, 32, 10, 10);
                    a.setColor(Theme.dark ? Theme.BG : Color.WHITE);
                    a.setStroke(new BasicStroke(2.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    a.drawLine(at[0] + 12, at[1] + 12, at[0] + 32, at[1] + 12);
                    a.drawLine(at[0] + 12, at[1] + 20, at[0] + 26, at[1] + 20);
                }
                a.dispose();

                g2.setColor(Theme.dark ? Theme.TEXT : Color.BLACK);
                g2.setFont(big);
                int y = top + art + gap1 + fb.getAscent();
                g2.drawString(et, cx - fb.stringWidth(et) / 2, y);
                if (sub != null && !sub.isEmpty()) {
                    g2.setColor(Theme.TEXT);
                    g2.setFont(Ui.PLAIN);
                    g2.drawString(sub, cx - fp.stringWidth(sub) / 2, y + gap2);
                }
                g2.dispose();
            }
        };
        t.getModel().addTableModelListener(e -> sp.repaint());
        Runnable style = () -> {
            sp.setBorder(BorderFactory.createLineBorder(Ui.GRID));
            Color ground = Theme.dark ? Theme.CONTENT : Theme.BG;
            t.setBackground(ground);
            sp.getViewport().setBackground(ground);
        };
        style.run();
        Theme.bind(sp, style);
        sp.getVerticalScrollBar().setUnitIncrement(16);
        t.setFillsViewportHeight(true);
        return sp;
    }

    private static JLabel rawLabel(String text, boolean muted) {
        JLabel l = new JLabel(text == null ? "" : text);
        l.setFont(Theme.FONT);
        l.setForeground(muted ? Theme.MUTED : Theme.TEXT);
        Theme.bind(l, () -> {
            l.setFont(Theme.FONT);
            l.setForeground(muted ? Theme.MUTED : Theme.TEXT);
        });
        return l;
    }

    private static Icon sectionIcon(String kind) {
        return new Icon() {
            private int size() { return 16 + Ui.fontGrowth(); }
            @Override public int getIconWidth() { return size(); }
            @Override public int getIconHeight() { return size(); }
            @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                int s = size();
                Graphics2D g = (Graphics2D) gr.create();
                g.translate(x, y);
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                g.scale(s / 16.0, s / 16.0);
                g.setColor(Theme.TEXT);
                g.setStroke(new BasicStroke(1.2f));
                switch (kind == null ? "folder" : kind) {
                    case "warning" -> {
                        g.drawPolygon(new int[]{ 8, 2, 14 }, new int[]{ 2, 13, 13 }, 3);
                        g.drawLine(8, 6, 8, 9);
                        g.fillOval(7, 10, 2, 2);
                    }
                    case "clock" -> {
                        g.drawOval(2, 2, 12, 12);
                        g.drawLine(8, 8, 8, 4); g.drawLine(8, 8, 11, 9);
                    }
                    case "pie" -> {
                        g.drawOval(2, 2, 12, 12);
                        g.drawLine(8, 8, 8, 2); g.drawLine(8, 8, 13, 10);
                    }
                    default -> {
                        g.drawLine(2, 5, 6, 5); g.drawLine(6, 5, 7, 4);
                        g.drawRoundRect(2, 5, 12, 8, 2, 2);
                    }
                }
                g.dispose();
            }
        };
    }
}
