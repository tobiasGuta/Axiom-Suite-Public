package opensuite.ui;

import opensuite.core.Issue;
import opensuite.ui.api.HistoryFilterSpec;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.TargetHost;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import java.awt.*;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;

/**
 * Service-free canonical Target Site map presentation panel shared across
 * desktop preview and restricted laboratory modes. Implements shared responsive
 * width clamping and predictable reversible panel collapse across split orientations.
 */
public class TargetSiteMapView extends JPanel implements Theme.Editor {

    private static final int MIN_TREE_W = 180;
    private static final int MAX_TREE_W = 620;
    private static final int MIN_ISSUES_W = 240;
    private static final int MAX_ISSUES_W = 540;
    private static final int MIN_CENTER_HORIZ_WITH_ISSUES = 960;
    private static final int MIN_CENTER_VERT_WITH_ISSUES = 480;
    private static final int MIN_CENTER_FLOOR = 420;
    private static final int STRIP_W = VerticalTab.WIDTH;

    private final TargetHost host;
    private final SiteTreeData siteData = new SiteTreeData();
    private final Map<SiteTreeData.Node, DefaultMutableTreeNode> treeNodes = new IdentityHashMap<>();
    private final ContentsTableModel itemsModel = new ContentsTableModel();
    private final JTable itemsTable;
    private final HistoryFilterSpec itemsFilter = HistoryFilterSpec.siteMapDefaults();
    private final JButton itemsFilterButton = Ui.filterButton();
    private final EditorPair pair;

    private RowTree tree;
    private DefaultTreeModel treeModel;
    private boolean crawlPathsView;
    private SiteTreeData.Node selectedNode;
    private List<SiteTreeData.Node> selectedNodes = new ArrayList<>();
    private String selectedRecordStableId;
    private String selectedEndpointKey;
    private String shownRecordStableId;
    private String shownRecordRevision;

    private final CardLayout treeCards = new CardLayout();
    private final JPanel treeDock = new JPanel(treeCards);
    private JButton treeCollapseHeaderBtn;

    private final JSplitPane split;
    private final JSplitPane rightmost;
    private final JSplitPane center;

    private final CardLayout issuesCards = new CardLayout();
    private final JPanel issuesDock = new JPanel(issuesCards);
    private final JPanel issuesExpanded = new JPanel(new BorderLayout());
    private JTree issuesTree;
    private DefaultTreeModel issuesTreeModel;
    private JEditorPane issueAdvisory;
    private JTextArea pathToIssue;
    private IssueLogModel issueLogModel;
    private HttpEditor issueReq, issueResp;
    private JTabbedPane issueTabs;
    private VerticalTab issuesCollapsedTab;
    private final Coalescer issuesRefresh = new Coalescer(250, this::refreshIssues);

    private boolean treeCollapsed = false;
    private int savedTreeWidth = -1;
    private boolean issuesCollapsedByUser;
    private boolean issuesAutoCollapsed = false;
    private boolean issuesUserPinnedNarrow = false;
    private int savedIssuesWidth = -1;
    private boolean applyingLayout = false;
    private boolean syncPaused = false;

    public TargetSiteMapView(TargetHost host, EditorPair pair) {
        super(new BorderLayout());
        this.host = host;
        this.pair = pair;
        this.savedTreeWidth = WorkspaceLayout.readTargetTreeWidth(host.settings());
        this.issuesCollapsedByUser = !host.canViewIssues();

        DefaultMutableTreeNode rootTn = new DefaultMutableTreeNode(siteData.root());
        treeNodes.put(siteData.root(), rootTn);
        treeModel = new DefaultTreeModel(rootTn);
        tree = new RowTree(treeModel);
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setConnectors(true);
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree t, Object value,
                    boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                super.getTreeCellRendererComponent(t, value, sel, exp, leaf, row, focus);
                if (value instanceof DefaultMutableTreeNode tn && tn.getUserObject() instanceof SiteTreeData.Node n) {
                    boolean muted = host.hasScope() && n.service != null
                            && !host.isInScope(n.service.url(), n.isHost ? "/" : n.path);
                    if (n.isHost && n.service != null) {
                        setText(n.service.host() + (n.service.defaultPort() ? "" : ":" + n.service.port()));
                        setIcon(SiteIcons.host(n.service.secure(), muted));
                    } else {
                        if (crawlPathsView) setText(n.label.startsWith("?") ? n.path + n.label : n.path);
                        boolean takes = false, under = false;
                        for (SiteTreeData.Node child : n.children.values()) {
                            if (child.label.startsWith("?")) takes = true;
                            else under = true;
                        }
                        if (n.entry != null && n.entry.hasParameters()) takes = true;
                        setIcon(crawlPathsView ? SiteIcons.page(muted) : under ? SiteIcons.folder(muted)
                                : takes ? SiteIcons.parameters(muted) : SiteIcons.page(muted));
                    }
                    boolean unrequested = n.entry != null ? siteData.isLinked(n.entry) : onlySeen(n);
                    if (sel) {
                        Color fg = Ui.contrastTextOn(Theme.ACCENT_LIGHT);
                        setForeground(fg);
                        setTextSelectionColor(fg);
                    } else {
                        setForeground(muted || unrequested ? Theme.MUTED : Theme.TEXT);
                    }
                }
                return this;
            }
        });

        itemsTable = new JTable(itemsModel) {
            @Override public Component prepareRenderer(javax.swing.table.TableCellRenderer r, int row, int col) {
                Component c = super.prepareRenderer(r, row, col);
                int mr = convertRowIndexToModel(row);
                HttpRecord rec = itemsModel.at(mr);
                if (!isRowSelected(row)) {
                    c.setForeground(siteData.isLinked(rec) ? Theme.MUTED : getForeground());
                }
                if (c instanceof JComponent jc && rec != null && convertColumnIndexToModel(col) == 6) {
                    String raw = rec.mimeType();
                    jc.setToolTipText(raw != null && !raw.isEmpty() ? raw : null);
                }
                return c;
            }
        };
        Ui.styleTable(itemsTable);
        Ui.exactWidths(itemsTable, 186, 73, 186, 73, 121, 73, 111, 186, 186, 113);
        Ui.centerCells(itemsTable);
        itemsTable.getColumnModel().getColumn(3).setCellRenderer(new Ui.TickRenderer());

        tree.addTreeSelectionListener(e -> { if (!syncPaused) showTreeSelection(); });
        RowSelection.watch(itemsTable, itemsModel::at, () -> { if (!syncPaused) showItem(); });
        installTreeMenu();
        HistoryMenu.forTarget(host, itemsTable, itemsModel::at, this::reloadRecords).install();

        JPanel contents = buildContentsPanel();
        center = new JSplitPane(JSplitPane.VERTICAL_SPLIT, contents, pair);
        center.setDividerSize(1);
        Ui.balance(center, 0.273);

        buildIssuesPanel();
        rightmost = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, center, issuesDock);
        rightmost.setDividerSize(1);
        rightmost.setContinuousLayout(true);

        buildTreeDock();
        split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeDock, rightmost);
        split.setDividerSize(1);
        split.setContinuousLayout(true);

        installSplitHooks();
        installTableHeaderMenu();
        pair.addModeListener(this::layoutSplitPanes);

        OutOfScopeBanner banner = new OutOfScopeBanner(
                host::showOutOfScopeBanner,
                host::reenableOutOfScopeLogging,
                host::onScopeChanged);
        JPanel top = new JPanel(new BorderLayout());
        top.add(banner, BorderLayout.NORTH);
        JPanel viewRow = new JPanel(new BorderLayout());
        viewRow.setBorder(Ui.pad(4, 4, 0, 8));
        viewRow.add(buildViewSwitch(), BorderLayout.WEST);
        treeCollapseHeaderBtn = Glyphs.button(Glyphs.chevron(14, Theme.MUTED, 3, 1.3f),
                "Collapse site map tree", () -> setTreeCollapsed(true));
        Theme.bind(treeCollapseHeaderBtn, () -> treeCollapseHeaderBtn.setIcon(
                Glyphs.chevron(14, Theme.MUTED, treeCollapsed ? 0 : 3, 1.3f)));
        viewRow.add(treeCollapseHeaderBtn, BorderLayout.EAST);

        JPanel stacked = new JPanel(new BorderLayout());
        stacked.add(viewRow, BorderLayout.NORTH);
        stacked.add(buildItemsFilterBar(), BorderLayout.CENTER);
        top.add(stacked, BorderLayout.CENTER);

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);

        host.onSiteMapChanged(() -> runOnEdt(this::reloadRecords));
        host.onSiteMapRecordsAdded(delta -> runOnEdt(() -> addRecords(delta)));
        host.onScopeChanged(() -> runOnEdt(() -> {
            banner.refresh();
            if (itemsFilter.inScopeOnly) applyItemsFilter();
            else tree.repaint();
        }));
        host.onIssuesChanged(() -> issuesRefresh.request());

        Theme.bind(this, this::refreshTheme);
        applyItemsFilter();
        reloadRecords();
        updateIssuesDockCard();
    }

    private JPanel buildContentsPanel() {
        JScrollPane contentsTable = Ui.scroll(itemsTable);
        contentsTable.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        JTextField contentsSearch = Ui.searchField(22);
        contentsSearch.getDocument().addDocumentListener(new DocumentListener() {
            private void go() {
                String term = contentsSearch.getText().strip();
                TableRowSorter<javax.swing.table.TableModel> sorter;
                if (itemsTable.getRowSorter() instanceof TableRowSorter<?> have) {
                    @SuppressWarnings("unchecked") TableRowSorter<javax.swing.table.TableModel> s = (TableRowSorter<javax.swing.table.TableModel>) have;
                    sorter = s;
                } else {
                    sorter = new NumberSorter<>(itemsTable.getModel());
                    itemsTable.setRowSorter(sorter);
                }
                sorter.setRowFilter(term.isEmpty() ? null : RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(term)));
            }
            @Override public void insertUpdate(DocumentEvent e) { go(); }
            @Override public void removeUpdate(DocumentEvent e) { go(); }
            @Override public void changedUpdate(DocumentEvent e) { go(); }
        });
        JButton contentsMenu = Glyphs.menuButton("Table layout", this::buildTableHeaderMenu);
        JPanel contentsTools = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        contentsTools.setOpaque(false);
        contentsTools.add(contentsSearch);
        contentsTools.add(contentsMenu);
        JPanel contentsHead = new JPanel(new BorderLayout());
        contentsHead.setOpaque(false);
        contentsHead.setBorder(Ui.pad(5, 10, 5, 6));
        contentsHead.add(Ui.bold("Contents"), BorderLayout.WEST);
        contentsHead.add(contentsTools, BorderLayout.EAST);
        JPanel contents = new JPanel(new BorderLayout());
        contents.setOpaque(false);
        contents.add(contentsHead, BorderLayout.NORTH);
        contents.add(contentsTable, BorderLayout.CENTER);
        return contents;
    }

    private void buildTreeDock() {
        JScrollPane treeScroll = new JScrollPane(tree);
        treeScroll.setBorder(BorderFactory.createEmptyBorder());
        treeScroll.setBackground(Theme.CONTENT);
        treeScroll.getViewport().setBackground(Theme.CONTENT);
        tree.setBackground(Theme.CONTENT);
        Theme.bind(treeScroll, () -> {
            tree.setBackground(Theme.CONTENT);
            treeScroll.setBackground(Theme.CONTENT);
            treeScroll.getViewport().setBackground(Theme.CONTENT);
        });
        treeScroll.getVerticalScrollBar().setUnitIncrement(16);

        VerticalTab collapsedTab = new VerticalTab("Site map", Glyphs.chevron(12, Theme.TEXT, 0, 1.3f));
        collapsedTab.setToolTipText("Expand site map tree");
        collapsedTab.addActionListener(e -> { collapsedTab.setSelected(false); setTreeCollapsed(false); });
        JPanel collapsedStrip = new JPanel(new BorderLayout());
        collapsedStrip.setBackground(Theme.BG);
        collapsedStrip.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER));
        collapsedStrip.add(collapsedTab, BorderLayout.NORTH);
        Theme.bind(collapsedStrip, () -> {
            collapsedStrip.setBackground(Theme.BG);
            collapsedStrip.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER));
        });

        treeDock.add(treeScroll, "open");
        treeDock.add(collapsedStrip, "collapsed");
        treeCards.show(treeDock, "open");
    }

    private void buildIssuesPanel() {
        DefaultMutableTreeNode iroot = new DefaultMutableTreeNode("Issues");
        issuesTreeModel = new DefaultTreeModel(iroot);
        issuesTree = new JTree(issuesTreeModel);
        issuesTree.setRootVisible(false);
        issuesTree.setShowsRootHandles(true);
        issuesTree.setFont(Ui.PLAIN);
        issuesTree.setRowHeight(18);
        issuesTree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree t, Object value,
                    boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                super.getTreeCellRendererComponent(t, value, sel, exp, leaf, row, focus);
                Issue.Severity sev = null;
                Issue.Confidence conf = Issue.Confidence.CERTAIN;
                if (value instanceof DefaultMutableTreeNode n) {
                    Object o = n.getUserObject();
                    if (o instanceof IssueType it) sev = it.severity();
                    else if (o instanceof Issue i) {
                        sev = i.falsePositive() ? Issue.Severity.INFORMATION : i.severity();
                        conf = i.confidence();
                    }
                }
                setIcon(sev == null ? null : Ui.issueBadge(sev, conf));
                return this;
            }
        });

        JLabel titleLabel = Ui.bold(" Issues");
        JButton collapseBtn = Glyphs.button(Glyphs.chevron(14, Theme.TEXT, 0, 1.3f),
                "Collapse Issues pane", () -> setIssuesExpanded(false, true));
        collapseBtn.setBorder(Ui.pad(2, 6, 2, 6));
        JPanel headerBar = new JPanel(new BorderLayout());
        Runnable styleHeader = () -> {
            headerBar.setBackground(Theme.BG);
            headerBar.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(2, 4, 2, 2)));
            collapseBtn.setIcon(Glyphs.chevron(14, Theme.TEXT, 0, 1.3f));
        };
        styleHeader.run();
        Theme.bind(headerBar, styleHeader);
        headerBar.add(titleLabel, BorderLayout.WEST);
        headerBar.add(collapseBtn, BorderLayout.EAST);

        if (host.canViewIssues()) {
            issueAdvisory = Advisory.pane();
            issueAdvisory.setEditable(false);
            issueReq = new HttpEditor(host.editorHost(), HttpEditor.REQUEST, false);
            issueResp = new HttpEditor(host.editorHost(), HttpEditor.RESPONSE, false);
            issuesTree.addTreeSelectionListener(e -> showIssue());
            Advisory.clickable(issueAdvisory, host::openAdvisoryUrl);
            issuesTree.addMouseListener(new MouseAdapter() {
                @Override public void mousePressed(MouseEvent e) { pop(e); }
                @Override public void mouseReleased(MouseEvent e) { pop(e); }
                private void pop(MouseEvent e) {
                    if (!e.isPopupTrigger()) return;
                    TreePath at = issuesTree.getPathForLocation(e.getX(), e.getY());
                    if (at == null) return;
                    if (!issuesTree.isPathSelected(at)) issuesTree.setSelectionPath(at);
                    List<Issue> chosen = new ArrayList<>();
                    TreePath[] sel = issuesTree.getSelectionPaths();
                    if (sel != null) for (TreePath p : sel) collectIssues((DefaultMutableTreeNode) p.getLastPathComponent(), chosen);
                    host.showIssueContextMenu(issuesTree, e.getX(), e.getY(), chosen);
                }
            });

            JPanel top = new JPanel(new BorderLayout());
            top.add(headerBar, BorderLayout.NORTH);
            top.add(Ui.scroll(issuesTree), BorderLayout.CENTER);

            JTabbedPane detailTabs = new JTabbedPane();
            detailTabs.setFont(Ui.PLAIN);
            detailTabs.addTab("Advisory", Ui.scroll(issueAdvisory));
            issueTabs = detailTabs;
            detailTabs.addTab("Request", issueReq);
            detailTabs.addTab("Response", issueResp);
            detailTabs.addTab("Path to issue", buildPathToIssue());
            detailTabs.addTab("Log", buildIssueLog());

            JSplitPane panel = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, detailTabs);
            panel.setDividerSize(1);
            Ui.balance(panel, 0.4);
            issuesExpanded.add(panel, BorderLayout.CENTER);
        } else {
            issuesExpanded.add(headerBar, BorderLayout.NORTH);
            issuesExpanded.add(EmptyState.of(ToolIcons.info(), 24,
                    "Security evaluation unavailable",
                    "Scanning engines are excluded in laboratory mode. No vulnerability assessment has been performed.",
                    260, Theme.BG, (JButton[]) null), BorderLayout.CENTER);
        }

        issuesCollapsedTab = new VerticalTab("Issues", Glyphs.chevron(12, Theme.TEXT, 3, 1.3f));
        issuesCollapsedTab.setToolTipText(host.canViewIssues() ? "Show Issues pane" : host.unavailableReason());
        issuesCollapsedTab.addActionListener(e -> {
            issuesCollapsedTab.setSelected(false);
            setIssuesExpanded(true, true);
        });
        JPanel collapsedStrip = new JPanel(new BorderLayout());
        collapsedStrip.setBackground(Theme.BG);
        collapsedStrip.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, Theme.BORDER));
        collapsedStrip.add(issuesCollapsedTab, BorderLayout.NORTH);
        Theme.bind(collapsedStrip, () -> {
            collapsedStrip.setBackground(Theme.BG);
            collapsedStrip.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, Theme.BORDER));
        });

        issuesDock.add(issuesExpanded, "open");
        issuesDock.add(collapsedStrip, "collapsed");
    }

    private void installSplitHooks() {
        var draggingTree = WorkspaceLayout.watchDivider(split);
        split.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> {
            if (applyingLayout || treeCollapsed || !split.isShowing() || !draggingTree.getAsBoolean()) return;
            int total = split.getWidth();
            if (total <= 0) return;
            int maxSafeTree = Math.min(MAX_TREE_W, total - minRightmostSafeWidth() - 1);
            int loc = Math.max(MIN_TREE_W, Math.min(Math.max(MIN_TREE_W, maxSafeTree), split.getDividerLocation()));
            savedTreeWidth = loc;
            if (host.settings() != null) WorkspaceLayout.writeTargetTreeWidth(host.settings(), loc);
            if (split.getDividerLocation() != loc) SwingUtilities.invokeLater(this::layoutSplitPanes);
        });

        var draggingIssues = WorkspaceLayout.watchDivider(rightmost);
        rightmost.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> {
            if (applyingLayout || !isIssuesVisible() || !rightmost.isShowing() || !draggingIssues.getAsBoolean()) return;
            int rw = rightmost.getWidth();
            if (rw <= 0) return;
            int issW = rw - rightmost.getDividerLocation() - rightmost.getDividerSize();
            int maxSafeIss = Math.min(MAX_ISSUES_W, Math.max(MIN_ISSUES_W, rw - MIN_CENTER_FLOOR - 1));
            savedIssuesWidth = Math.max(MIN_ISSUES_W, Math.min(maxSafeIss, issW));
        });

        split.addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) { layoutSplitPanes(); }
        });
        pair.splitPane().addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) {
                if (!applyingLayout) layoutSplitPanes();
            }
        });
    }

    private int requiredCenterWithIssues() {
        if (pair.mode() != 0) return MIN_CENTER_VERT_WITH_ISSUES;
        return MIN_CENTER_HORIZ_WITH_ISSUES;
    }

    private int minRightmostSafeWidth() {
        return isIssuesVisible() ? MIN_CENTER_FLOOR + MIN_ISSUES_W + 1 : MIN_CENTER_FLOOR;
    }

    public boolean isTreeCollapsed() { return treeCollapsed; }

    public boolean isIssuesVisible() { return !issuesCollapsedByUser && !issuesAutoCollapsed; }

    public void setTreeCollapsed(boolean collapsed) {
        if (this.treeCollapsed == collapsed) return;
        if (collapsed && savedTreeWidth <= 0 && split.getWidth() > 0 && split.getDividerLocation() >= MIN_TREE_W) {
            savedTreeWidth = Math.max(MIN_TREE_W, Math.min(MAX_TREE_W, split.getDividerLocation()));
        }
        this.treeCollapsed = collapsed;
        treeCards.show(treeDock, collapsed ? "collapsed" : "open");
        if (treeCollapseHeaderBtn != null) {
            treeCollapseHeaderBtn.setIcon(Glyphs.chevron(14, Theme.MUTED, collapsed ? 0 : 3, 1.3f));
            treeCollapseHeaderBtn.setToolTipText(collapsed ? "Expand site map tree" : "Collapse site map tree");
        }
        layoutSplitPanes();
    }

    public void setIssuesExpanded(boolean expanded, boolean userAction) {
        if (userAction) {
            issuesCollapsedByUser = !expanded;
            issuesAutoCollapsed = false;
            int total = split.getWidth();
            int availRight = total - (treeCollapsed ? STRIP_W : (savedTreeWidth > 0 ? savedTreeWidth : MIN_TREE_W)) - 1;
            issuesUserPinnedNarrow = expanded && total > 0 && availRight < requiredCenterWithIssues() + MIN_ISSUES_W;
        }
        if (!expanded && rightmost.getWidth() > 0 && rightmost.getRightComponent() != null
                && !issuesAutoCollapsed && !issuesUserPinnedNarrow) {
            int curW = rightmost.getWidth() - rightmost.getDividerLocation() - rightmost.getDividerSize();
            if (curW >= MIN_ISSUES_W) savedIssuesWidth = Math.min(MAX_ISSUES_W, curW);
        }
        updateIssuesDockCard();
        layoutSplitPanes();
    }

    private void updateIssuesDockCard() {
        boolean open = isIssuesVisible();
        issuesCards.show(issuesDock, open ? "open" : "collapsed");
        if (open) {
            issuesDock.setMinimumSize(new Dimension(MIN_ISSUES_W, 80));
            issuesDock.setPreferredSize(null);
        } else {
            issuesDock.setMinimumSize(new Dimension(STRIP_W, 80));
            issuesDock.setPreferredSize(new Dimension(STRIP_W, 100));
        }
        if (treeCollapsed) {
            treeDock.setMinimumSize(new Dimension(STRIP_W, 80));
            treeDock.setPreferredSize(new Dimension(STRIP_W, 100));
        } else {
            treeDock.setMinimumSize(new Dimension(MIN_TREE_W, 80));
            treeDock.setPreferredSize(null);
        }
    }

    public void layoutSplitPanes() {
        int totalW = split.getWidth();
        if (totalW <= 0) return;
        applyingLayout = true;
        try {
            int wantedTree = savedTreeWidth > 0 ? savedTreeWidth : WorkspaceLayout.readTargetTreeWidth(host.settings());
            wantedTree = Math.max(MIN_TREE_W, Math.min(MAX_TREE_W, wantedTree));
            int availWithDesiredTree = totalW - (treeCollapsed ? STRIP_W : wantedTree) - 1;
            int minForAutoIssues = requiredCenterWithIssues() + MIN_ISSUES_W;

            if (!issuesCollapsedByUser && host.canViewIssues()) {
                if (availWithDesiredTree < minForAutoIssues && !issuesUserPinnedNarrow) {
                    issuesAutoCollapsed = true;
                } else if (issuesAutoCollapsed && availWithDesiredTree >= minForAutoIssues + 40) {
                    issuesAutoCollapsed = false;
                }
            }
            if (availWithDesiredTree >= minForAutoIssues + 40) issuesUserPinnedNarrow = false;
            updateIssuesDockCard();

            boolean issuesOpen = isIssuesVisible();
            boolean inspOpen = pair.response().isInspectorOpen();
            int minCenterNeeded = MIN_CENTER_FLOOR;
            if (issuesOpen && pair.userPreferredMode() == 0) {
                minCenterNeeded = inspOpen ? 680 : 620;
            }
            int minIssuesAllocated = issuesOpen ? MIN_ISSUES_W : STRIP_W;

            int effectiveTreeW;
            if (treeCollapsed) {
                effectiveTreeW = STRIP_W;
                split.setDividerSize(0);
            } else {
                split.setDividerSize(1);
                int maxTreeSafe = totalW - minCenterNeeded - minIssuesAllocated - 2;
                if (maxTreeSafe >= MIN_TREE_W) effectiveTreeW = Math.min(wantedTree, maxTreeSafe);
                else effectiveTreeW = Math.max(150, Math.min(wantedTree, Math.max(150, maxTreeSafe)));
            }
            split.setDividerLocation(effectiveTreeW);

            int rightmostW = Math.max(0, totalW - effectiveTreeW - (treeCollapsed ? 0 : 1));
            int allocatedIssW = STRIP_W;
            if (issuesOpen) {
                int defaultIss = Math.max(MIN_ISSUES_W, Math.min(MAX_ISSUES_W, (int) Math.round(rightmostW * 0.28)));
                int issW = savedIssuesWidth > 0 ? savedIssuesWidth : defaultIss;
                int maxIssSafe = Math.max(MIN_ISSUES_W, rightmostW - Math.max(MIN_CENTER_FLOOR, minCenterNeeded) - 1);
                allocatedIssW = Math.max(MIN_ISSUES_W, Math.min(Math.min(MAX_ISSUES_W, maxIssSafe), issW));
                rightmost.setDividerSize(1);
                rightmost.setDividerLocation(Math.max(120, rightmostW - allocatedIssW - 1));
            } else {
                rightmost.setDividerSize(0);
                rightmost.setDividerLocation(Math.max(0, rightmostW - STRIP_W));
            }
            int centerW = Math.max(0, rightmostW - allocatedIssW - (issuesOpen ? 1 : 0));
            int editorAreaW = centerW - (inspOpen ? 260 : 40);
            if (pair.userPreferredMode() == 0 && (issuesOpen || !treeCollapsed) && editorAreaW < 680) {
                pair.setAdaptiveModeOverride(1);
            } else {
                pair.setAdaptiveModeOverride(-1);
            }
            split.revalidate();
            rightmost.revalidate();
            pair.adaptDockWidth();
        } finally {
            applyingLayout = false;
        }
    }

    private void installTableHeaderMenu() {
        itemsTable.getTableHeader().addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { pop(e); }
            @Override public void mouseReleased(MouseEvent e) { pop(e); }
            private void pop(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                Ui.showPopup(buildTableHeaderMenu(), e.getComponent(), e.getX(), e.getY());
            }
        });
    }

    private JPopupMenu buildTableHeaderMenu() {
        JPopupMenu m = host.decorateContentsLayoutMenu(itemsTable, TableColumnMenu.build(itemsTable));
        JCheckBoxMenuItem show = new JCheckBoxMenuItem("Show issues pane", isIssuesVisible());
        show.setFont(Ui.PLAIN);
        show.addActionListener(a -> setIssuesExpanded(show.isSelected(), true));
        m.addSeparator();
        m.add(show);
        return m;
    }

    private JComponent buildViewSwitch() {
        return Ui.segmented(i -> { crawlPathsView = i == 1; rebuildTree(); }, "URL view", "Crawl paths view");
    }

    private JComponent buildItemsFilterBar() {
        itemsFilterButton.setText("Site map filter: " + itemsFilter.summary());
        itemsFilterButton.addActionListener(e -> openFilter());
        JButton help = Ui.helpButton("Site map",
                "The site map records every host, folder and request observed by the suite.\n"
                        + "The filter above determines which items are shown in the tree and the contents table.");
        help.setIcon(Glyphs.help(21, Theme.TEXT));
        help.setBorder(null);
        help.setVerticalAlignment(SwingConstants.TOP);
        JPanel bar = new JPanel(new BorderLayout(10, 0));
        bar.setOpaque(false);
        itemsFilterButton.setPreferredSize(new Dimension(itemsFilterButton.getPreferredSize().width, Ui.tall(22)));
        bar.add(itemsFilterButton, BorderLayout.CENTER);
        bar.add(help, BorderLayout.EAST);
        bar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(5, 10, 10, 12)));
        return bar;
    }

    private void openFilter() {
        Window owner = SwingUtilities.getWindowAncestor(itemsTable);
        String sig = host.filterScriptSignature();
        FilterSettingsDialog.ScriptSupport scripts = !host.canScriptFilter() ? null : new FilterSettingsDialog.ScriptSupport() {
            @Override public String signature() { return sig == null ? "boolean matches(HttpRequestResponse requestResponse, Utilities helpers)" : sig; }
            @Override public boolean available() { return host.filterCompilerAvailable(); }
            @Override public List<String> apply(String source) { return host.compileFilterScript(source); }
            @Override public Map<String, String> libraryScripts() { return host.filterLibraryScripts(); }
            @Override public String convertToScript(HistoryFilterSpec spec) { return host.convertFilterToScript(spec); }
        };
        new FilterSettingsDialog(owner, "Site map filter", itemsFilter, true, null, scripts, this::applyItemsFilter).setVisible(true);
    }

    public void applyItemsFilter() {
        host.onFilterApplied(itemsFilter);
        itemsModel.setFilter(r -> itemsFilter.test(r, host::isInScope, r2 -> host.matchesScriptFilter(itemsFilter.script, r2)));
        itemsFilterButton.setText("Site map filter: " + itemsFilter.summary());
        rebuildTree();
    }

    public HistoryFilterSpec filterSpec() { return itemsFilter; }
    public RowTree tree() { return tree; }
    public JTable itemsTable() { return itemsTable; }
    public EditorPair editorPair() { return pair; }
    public JTree issuesTree() { return issuesTree; }
    public JSplitPane mainSplit() { return split; }
    public JSplitPane issuesSplit() { return rightmost; }

    public void reloadRecords() {
        siteData.rebuild(host.siteMapRecords());
        if (treeModel == null || tree == null) {
            refreshIssues();
            return;
        }
        rebuildTree();
    }

    /** Incrementally merge newly added or updated records without rebuilding the entire tree. */
    public void addRecords(List<HttpRecord> added) {
        if (added == null || added.isEmpty()) return;
        if (treeModel == null || tree == null || crawlPathsView) {
            for (HttpRecord r : added) siteData.add(r);
            rebuildTree();
            return;
        }
        Set<SiteTreeData.Node> selectedSet = Collections.newSetFromMap(new IdentityHashMap<>());
        if (selectedNodes != null) {
            for (SiteTreeData.Node n : selectedNodes) selectedSet.add(n);
        }
        boolean selectionAffected = false;
        boolean needsFullRebuild = false;

        DefaultMutableTreeNode rootTn = (DefaultMutableTreeNode) treeModel.getRoot();
        for (HttpRecord r : added) {
            List<SiteTreeData.Node> chain = siteData.addAndTrack(r);
            if (chain.isEmpty()) continue;
            SiteTreeData.Node parentModel = siteData.root();
            DefaultMutableTreeNode parentTn = rootTn;
            for (SiteTreeData.Node node : chain) {
                if (selectedSet.contains(node)) selectionAffected = true;
                boolean vis = nodeVisible(node);
                if (!vis) {
                    if (treeNodes.containsKey(node)) {
                        needsFullRebuild = true;
                    }
                    break;
                }
                DefaultMutableTreeNode tn = treeNodes.get(node);
                if (tn == null) {
                    tn = new DefaultMutableTreeNode(node);
                    treeNodes.put(node, tn);
                    int idx = insertionIndex(parentModel, parentTn, node);
                    treeModel.insertNodeInto(tn, parentTn, idx);
                    if (parentTn == rootTn) {
                        TreePath rootPath = new TreePath(rootTn);
                        if (!tree.isExpanded(rootPath)) tree.expandPath(rootPath);
                    }
                    if (!node.children.isEmpty()) {
                        buildTree(node, tn);
                    }
                } else {
                    treeModel.nodeChanged(tn);
                }
                parentModel = node;
                parentTn = tn;
            }
            if (needsFullRebuild) break;
        }

        if (needsFullRebuild) {
            rebuildTree();
            return;
        }

        if ((selectedNodes == null || selectedNodes.isEmpty()) && tree.getRowCount() > 0) {
            tree.setSelectionRow(0);
        } else if (selectionAffected) {
            refreshSelectedContents();
        }
    }

    private int insertionIndex(SiteTreeData.Node parentModel, DefaultMutableTreeNode parentTn, SiteTreeData.Node target) {
        int idx = 0;
        for (SiteTreeData.Node sibling : parentModel.children.values()) {
            if (sibling == target) return idx;
            DefaultMutableTreeNode existing = treeNodes.get(sibling);
            if (existing != null && existing.getParent() == parentTn) {
                idx++;
            }
        }
        return parentTn.getChildCount();
    }

    private boolean nodeVisible(SiteTreeData.Node n) {
        if (itemsFilter.isEverything() && !itemsFilter.hideEmptyFolders) return true;
        if (n.entry != null && recordPasses(n.entry)) return true;
        for (HttpRecord r : n.entries()) if (recordPasses(r)) return true;
        if (n.entry != null) return false;
        if (itemsFilter.hideEmptyFolders) return false;
        return !itemsFilter.inScopeOnly || n.service == null
                || host.isInScope(n.service.url(), n.isHost ? "/" : n.path);
    }

    private boolean recordPasses(HttpRecord r) {
        return itemsFilter.test(r, host::isInScope, r2 -> host.matchesScriptFilter(itemsFilter.script, r2));
    }

    private static String nodeKey(SiteTreeData.Node n) {
        if (n == null || n.service == null) return "";
        return (n.isHost ? "H:" : "N:") + n.service.url() + "|" + n.path + "|" + n.label;
    }

    public void rebuildTree() {
        if (treeModel == null || tree == null) return;
        syncPaused = true;
        try {
            Set<String> expandedKeys = new HashSet<>();
            for (int i = 0; i < tree.getRowCount(); i++) {
                TreePath p = tree.getPathForRow(i);
                if (tree.isExpanded(p) && ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof SiteTreeData.Node n) {
                    expandedKeys.add(nodeKey(n));
                }
            }
            Set<String> selectedKeys = new LinkedHashSet<>();
            for (SiteTreeData.Node n : selectedNodes) selectedKeys.add(nodeKey(n));

            DefaultMutableTreeNode rootTn = (DefaultMutableTreeNode) treeModel.getRoot();
            rootTn.removeAllChildren();
            treeNodes.clear();
            treeNodes.put(siteData.root(), rootTn);
            buildTree(siteData.root(), rootTn);
            treeModel.reload();
            tree.expandPath(new TreePath(rootTn));

            List<TreePath> reselect = new ArrayList<>();
            collectRestoredPaths(rootTn, expandedKeys, selectedKeys, reselect);
            if (!reselect.isEmpty()) {
                tree.setSelectionPaths(reselect.toArray(new TreePath[0]));
            } else if (tree.getRowCount() > 0) {
                tree.setSelectionRow(0);
            } else {
                selectedNodes = new ArrayList<>();
                selectedNode = null;
                itemsModel.setEntries(List.of());
                pair.clear();
                shownRecordStableId = null;
                shownRecordRevision = null;
            }
        } finally {
            syncPaused = false;
        }
        showTreeSelection();
    }

    private void collectRestoredPaths(DefaultMutableTreeNode parent, Set<String> expandedKeys,
                                      Set<String> selectedKeys, List<TreePath> reselect) {
        for (int i = 0; i < parent.getChildCount(); i++) {
            DefaultMutableTreeNode child = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (child.getUserObject() instanceof SiteTreeData.Node n) {
                String k = nodeKey(n);
                TreePath tp = new TreePath(child.getPath());
                if (expandedKeys.contains(k)) tree.expandPath(tp);
                if (selectedKeys.contains(k)) reselect.add(tp);
            }
            collectRestoredPaths(child, expandedKeys, selectedKeys, reselect);
        }
    }

    private void buildTree(SiteTreeData.Node sm, DefaultMutableTreeNode tn) {
        if (crawlPathsView && sm.isHost) {
            List<SiteTreeData.Node> leaves = new ArrayList<>();
            collectRequested(sm, leaves);
            for (SiteTreeData.Node leaf : leaves) {
                if (!nodeVisible(leaf)) continue;
                DefaultMutableTreeNode c = new DefaultMutableTreeNode(leaf);
                treeNodes.put(leaf, c);
                tn.add(c);
            }
            return;
        }
        for (SiteTreeData.Node child : sm.children.values()) {
            if (!nodeVisible(child)) continue;
            DefaultMutableTreeNode c = new DefaultMutableTreeNode(child);
            treeNodes.put(child, c);
            tn.add(c);
            buildTree(child, c);
        }
    }

    private void collectRequested(SiteTreeData.Node n, List<SiteTreeData.Node> out) {
        for (SiteTreeData.Node c : n.children.values()) {
            if (c.entry != null && !siteData.isLinked(c.entry)) out.add(c);
            collectRequested(c, out);
        }
    }

    private boolean onlySeen(SiteTreeData.Node n) {
        List<HttpRecord> all = n.entries();
        if (all.isEmpty()) return false;
        for (HttpRecord e : all) if (!siteData.isLinked(e)) return false;
        return true;
    }

    private void showTreeSelection() {
        TreePath[] paths = tree.getSelectionPaths();
        selectedNodes = new ArrayList<>();
        if (paths != null) {
            for (TreePath p : paths) {
                DefaultMutableTreeNode tn = (DefaultMutableTreeNode) p.getLastPathComponent();
                if (tn.getUserObject() instanceof SiteTreeData.Node node) selectedNodes.add(node);
            }
        }
        selectedNode = selectedNodes.isEmpty() ? null : selectedNodes.get(selectedNodes.size() - 1);
        refreshSelectedContents();
        refreshIssues();
    }

    private void refreshSelectedContents() {
        List<HttpRecord> union = unionEntries(selectedNodes);
        syncPaused = true;
        try {
            itemsModel.setEntries(union);
            int restoreRow = -1;
            if (selectedRecordStableId != null) {
                int m = itemsModel.indexOfStableId(selectedRecordStableId);
                if (m >= 0) restoreRow = itemsTable.convertRowIndexToView(m);
            }
            if (restoreRow < 0 && selectedEndpointKey != null) {
                int m = itemsModel.indexOfEndpointKey(selectedEndpointKey);
                if (m >= 0) restoreRow = itemsTable.convertRowIndexToView(m);
            }
            if (restoreRow >= 0 && restoreRow < itemsTable.getRowCount()) {
                itemsTable.setRowSelectionInterval(restoreRow, restoreRow);
            } else if (itemsTable.getRowCount() > 0) {
                itemsTable.setRowSelectionInterval(0, 0);
            }
        } finally {
            syncPaused = false;
        }
        showItem();
    }

    private static List<HttpRecord> unionEntries(List<SiteTreeData.Node> nodes) {
        Map<String, HttpRecord> union = new LinkedHashMap<>();
        for (SiteTreeData.Node n : nodes) {
            for (HttpRecord e : n.entries()) {
                if (!e.hasRequest()) continue;
                String k = ContentsTableModel.endpointKey(e);
                union.putIfAbsent(k, e);
            }
        }
        return new ArrayList<>(union.values());
    }

    private void showItem() {
        int row = itemsTable.getSelectedRow();
        HttpRecord chosen = row < 0 ? null : itemsModel.at(itemsTable.convertRowIndexToModel(row));
        if (chosen == null) {
            selectedRecordStableId = null;
            selectedEndpointKey = null;
            if (shownRecordStableId != null || shownRecordRevision != null) {
                shownRecordStableId = null;
                shownRecordRevision = null;
                pair.clear();
            }
            return;
        }
        String id = chosen.stableId();
        String rev = chosen.contentRevision();
        selectedRecordStableId = id;
        selectedEndpointKey = ContentsTableModel.endpointKey(chosen);
        if (Objects.equals(id, shownRecordStableId) && Objects.equals(rev, shownRecordRevision)) {
            return;
        }
        shownRecordStableId = id;
        shownRecordRevision = rev;
        pair.show(chosen);
    }

    private void installTreeMenu() {
        tree.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { maybe(e); }
            @Override public void mouseReleased(MouseEvent e) { maybe(e); }
            private void maybe(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                TreePath p = tree.getPathForLocation(e.getX(), e.getY());
                if (p == null) return;
                if (!tree.isPathSelected(p)) tree.setSelectionPath(p);
                DefaultMutableTreeNode tn = (DefaultMutableTreeNode) p.getLastPathComponent();
                SiteTreeData.Node node = (SiteTreeData.Node) tn.getUserObject();
                List<SiteTreeData.Node> chosen = new ArrayList<>();
                TreePath[] sel = tree.getSelectionPaths();
                if (sel != null) for (TreePath sp : sel) {
                    Object o = ((DefaultMutableTreeNode) sp.getLastPathComponent()).getUserObject();
                    if (o instanceof SiteTreeData.Node n && n.service != null) chosen.add(n);
                }
                Ui.showPopup(chosen.size() > 1 ? buildManyMenu(chosen) : buildNodeMenu(node), tree, e.getX(), e.getY());
            }
        });
    }

    private JPopupMenu buildManyMenu(List<SiteTreeData.Node> nodes) {
        JPopupMenu menu = new JPopupMenu();
        JMenuItem t = new JMenuItem(nodes.size() + " items selected");
        t.setEnabled(false);
        menu.add(t);
        menu.addSeparator();

        gate(addItem(menu, "Add to scope", () -> {
            for (SiteTreeData.Node n : nodes) host.includeInScope(n.service.url(), n.path, n.isHost);
        }), host.canMutateScope());
        gate(addItem(menu, "Remove from scope", () -> {
            for (SiteTreeData.Node n : nodes) host.removeFromScope(n.service.url(), n.path, n.isHost);
        }), host.canMutateScope());

        menu.addSeparator();
        List<Issue> under = collectIssuesUnderNodes(nodes);
        gate(addItem(menu, "Report issues", () -> host.reportIssues(tree, under, "opensuite-report")),
                host.canReportOrDeleteIssues());
        gate(addItem(menu, "Delete issues", () -> host.deleteIssues(under)),
                host.canReportOrDeleteIssues());

        menu.addSeparator();
        List<HttpRecord> ents = new ArrayList<>(), requested = new ArrayList<>();
        for (SiteTreeData.Node n : nodes) {
            for (HttpRecord e : n.entries()) if (!ents.contains(e)) {
                ents.add(e);
                if (!siteData.isLinked(e) && e.hasRequest()) requested.add(e);
            }
        }
        gate(addItem(menu, "Passively scan selected items", () -> host.scanRecords(requested, false)),
                host.canScan() && !requested.isEmpty());
        gate(addItem(menu, "Actively scan selected items", () -> host.scanRecords(requested, true)),
                host.canScan() && !requested.isEmpty());

        menu.addSeparator();
        gate(addItem(menu, "Delete selected items", () -> deleteNodes(nodes)), host.canDeleteNodes());
        addItem(menu, "Copy URLs in selected items", () -> {
            StringBuilder sb = new StringBuilder();
            for (HttpRecord e : ents) sb.append(e.url()).append('\n');
            HttpClipboard.clip(sb.toString().trim());
        });
        gate(addItem(menu, "Save selected items", () -> host.saveItems(tree, requested)),
                host.canSaveItems() && !requested.isEmpty());
        return menu;
    }

    private JPopupMenu buildNodeMenu(SiteTreeData.Node node) {
        JPopupMenu menu = new JPopupMenu();
        String address = node.isHost ? node.service.url() + "/"
                : node.entry != null && node.children.isEmpty() ? node.entry.url() : node.path;
        JLabel t = new JLabel(Ui.truncate(address, 60));
        t.setFont(Ui.BOLD);
        t.setForeground(Theme.TAB_TEXT_ON);
        if (node.service != null) t.setIcon(SiteIcons.host(node.service.secure(), false));
        t.setIconTextGap(Ui.em(8));
        t.setBorder(Ui.pad(5, 10, 5, 14));
        menu.add(t);
        menu.addSeparator();

        boolean inScope = node.service != null && host.isInScope(node.service.url(), node.isHost ? "/" : node.path);
        if (inScope) {
            gate(addItem(menu, "Remove from scope", () -> host.removeFromScope(node.service.url(), node.path, node.isHost)),
                    host.canMutateScope());
        } else {
            gate(addItem(menu, "Add to scope", () -> host.includeInScope(
                    node.service == null ? "" : node.service.url(), node.path, node.isHost)), host.canMutateScope());
        }
        menu.addSeparator();

        String word = node.isHost ? "host" : "branch";
        String url = node.service == null ? null : node.isHost ? node.service.url() : node.service.url() + node.path;
        List<HttpRecord> ents = node.entries();
        List<HttpRecord> requested = new ArrayList<>();
        for (HttpRecord e : ents) if (!siteData.isLinked(e) && e.hasRequest()) requested.add(e);
        HttpRecord le = node.entry;
        boolean single = le != null && node.children.isEmpty();

        addItem(menu, "Expand branch", () -> expandBranch(node));
        addItem(menu, "Expand requested items", () -> expandRequested(node));
        menu.addSeparator();

        if (node.service != null) {
            String hostName = node.service.host();
            List<Issue> hostIssues = new ArrayList<>();
            for (Issue i : host.issues()) if (i.host().equalsIgnoreCase(hostName)) hostIssues.add(i);
            gate(addItem(menu, "Report issues", () -> host.reportIssues(tree, hostIssues, "opensuite-report-" + hostName)),
                    host.canReportOrDeleteIssues());
            gate(addItem(menu, "Delete issues", () -> host.deleteIssues(hostIssues)),
                    host.canReportOrDeleteIssues());
            menu.addSeparator();
        }

        if (url != null) {
            gate(addItem(menu, "Scan", () -> host.openScan(url)), host.canScan());
            gate(addItem(menu, single ? "Passively scan this item" : "Passively scan this " + word,
                    () -> host.scanRecords(requested, false)), host.canScan() && !requested.isEmpty());
            gate(addItem(menu, single ? "Actively scan this item" : "Actively scan this " + word,
                    () -> host.scanRecords(requested, true)), host.canScan() && !requested.isEmpty());
            menu.addSeparator();
        }

        if (single) {
            boolean addedRepeater = false;
            for (String sink : host.extraSendSinks()) {
                if ("repeater".equals(sink)) addedRepeater = true;
                addItem(menu, "Send to " + Ui.sentence(sink), () -> {
                    if ("repeater".equals(sink)) host.sendToRepeater(le);
                    else host.sendToSink(sink, le);
                });
            }
            if (!addedRepeater) {
                JMenuItem sr = addItem(menu, "Send to Repeater", () -> host.sendToRepeater(le));
                sr.setEnabled(host.canSendToRepeater() && le.hasRequest());
                if (!host.canSendToRepeater()) sr.setToolTipText(host.unavailableReason());
            }
            if (le.hasResponse()) {
                gate(addItem(menu, "Show response in browser", () -> host.openResponseInBrowser(tree, le)),
                        host.canOpenInBrowser());
            }
            if (le.hasRequest()) {
                gate(addItem(menu, "Request in browser", () -> host.openRequestInBrowser(tree, le)),
                        host.canOpenInBrowser());
            }
            gate(addItem(menu, "Record an issue", () -> host.recordIssue(tree, le)), host.canRecordIssues());
        }

        HttpRecord rep = le != null ? le : ents.isEmpty() ? null : ents.get(0);
        JMenu ext = host.extensionMenu(tree, single ? List.of(le) : requested);
        if (ext != null) menu.add(ext);
        JMenu eng = rep == null ? null : host.engagementMenu(tree, rep, single);
        if (eng != null) menu.add(eng);
        menu.addSeparator();

        gate(addItem(menu, "Delete " + (single ? "item" : word), () -> deleteNodes(List.of(node))),
                host.canDeleteNodes());
        if (single) {
            addItem(menu, "Copy URL", () -> HttpClipboard.clip(le.url()));
            if (le.hasRequest()) {
                JMenuItem curl = addItem(menu, "Copy as curl command (bash)",
                        () -> HttpClipboard.clip(HttpClipboard.curl(le.service(), le.request())));
                curl.setEnabled(host.canCopyRichActions());
            }
            JMenuItem links = addItem(menu, "Copy links",
                    () -> HttpClipboard.clip(HttpClipboard.linksIn(le.response(), le.url())));
            links.setEnabled(host.canCopyRichActions() && le.hasResponse());
            gate(addItem(menu, "Save item", () -> host.saveItems(tree, List.of(le))), host.canSaveItems());
        } else {
            JMenuItem urls = addItem(menu, "Copy URLs in this " + word, () -> {
                StringBuilder sb = new StringBuilder();
                for (HttpRecord e : ents) sb.append(e.url()).append('\n');
                HttpClipboard.clip(sb.toString().trim());
            });
            JMenuItem links = addItem(menu, "Copy links in this " + word, () -> {
                Set<String> found = new LinkedHashSet<>();
                for (HttpRecord e : ents) if (e.hasResponse()) {
                    String t2 = HttpClipboard.linksIn(e.response(), e.url());
                    if (!t2.isEmpty()) Collections.addAll(found, t2.split("\n"));
                }
                HttpClipboard.clip(String.join("\n", found));
            });
            JMenuItem save = addItem(menu, "Save items", () -> host.saveItems(tree, requested));
            urls.setEnabled(!ents.isEmpty());
            links.setEnabled(host.canCopyRichActions() && !requested.isEmpty());
            save.setEnabled(host.canSaveItems() && !requested.isEmpty());
            if (!host.canSaveItems()) save.setToolTipText(host.unavailableReason());
        }
        menu.addSeparator();

        gate(addItem(menu, "Compare site maps", () -> host.compareSiteMaps(tree)), host.canCompareSiteMaps());
        menu.addSeparator();

        JMenu view = new JMenu("View");
        view.setFont(Ui.PLAIN);
        String[] modes = {"Left/right split", "Top/bottom split", "Tabs"};
        for (int i = 0; i < modes.length; i++) {
            final int mode = i;
            JMenuItem mi = new JMenuItem(modes[i]);
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> pair.setMode(mode));
            view.add(mi);
        }
        menu.add(view);
        gate(addItem(menu, "Show new site map window", () -> host.openNewSiteMapWindow(tree)),
                host.canOpenNewSiteMapWindow());
        menu.addSeparator();
        gate(addItem(menu, "Site map documentation", () -> host.openDocs(tree)), host.canOpenDocs());
        return menu;
    }

    private void deleteNodes(List<SiteTreeData.Node> nodes) {
        List<HttpRecord> gone = new ArrayList<>();
        List<String> keys = new ArrayList<>();
        for (SiteTreeData.Node n : nodes) {
            gone.addAll(n.entries());
            if (n.entry != null) gone.add(n.entry);
            if (n.service != null) {
                String suffix = n.isHost ? "" : (n.path + (n.label != null && n.label.startsWith("?") ? n.label : ""));
                keys.add(n.service.url() + suffix);
            }
        }
        host.deleteNodes(gone, keys);
    }

    static boolean matchesNode(Issue issue, SiteTreeData.Node node) {
        if (node.service == null || !node.service.equals(issue.service())) return false;
        if (node.isHost) return true;
        String path = issue.path();
        if (path == null) return false;
        int query = path.indexOf('?');
        if (query >= 0) path = path.substring(0, query);
        String branch = node.path.isEmpty() ? "/" : node.path;
        if (path.equals(branch)) return true;
        return !node.label.startsWith("?") && !branch.equals("/") && path.startsWith(branch + "/");
    }

    private List<Issue> collectIssuesUnderNodes(List<SiteTreeData.Node> nodes) {
        List<Issue> found = new ArrayList<>();
        for (Issue i : host.issues()) {
            for (SiteTreeData.Node n : nodes) {
                if (matchesNode(i, n)) {
                    found.add(i);
                    break;
                }
            }
        }
        return found;
    }

    private void expandBranch(SiteTreeData.Node node) {
        DefaultMutableTreeNode tn = treeNodes.get(node);
        TreePath sel = tn != null ? new TreePath(tn.getPath()) : tree.getSelectionPath();
        if (sel != null) expandAll(sel);
    }

    private void expandAll(TreePath path) {
        javax.swing.tree.TreeNode n = (javax.swing.tree.TreeNode) path.getLastPathComponent();
        for (int i = 0; i < n.getChildCount(); i++) expandAll(path.pathByAddingChild(n.getChildAt(i)));
        tree.expandPath(path);
    }

    private void expandRequested(SiteTreeData.Node node) {
        DefaultMutableTreeNode tn = treeNodes.get(node);
        if (tn != null) expandRequested(new TreePath(tn.getPath()));
    }

    private boolean expandRequested(TreePath path) {
        DefaultMutableTreeNode tn = (DefaultMutableTreeNode) path.getLastPathComponent();
        SiteTreeData.Node n = (SiteTreeData.Node) tn.getUserObject();
        boolean any = n.entry != null && !siteData.isLinked(n.entry);
        boolean under = false;
        for (int i = 0; i < tn.getChildCount(); i++) under |= expandRequested(path.pathByAddingChild(tn.getChildAt(i)));
        if (under) tree.expandPath(path);
        return any || under;
    }

    private void gate(JMenuItem mi, boolean allowed) {
        mi.setEnabled(allowed);
        if (!allowed) mi.setToolTipText(host.unavailableReason());
    }

    private JMenuItem addItem(JPopupMenu menu, String label, Runnable r) {
        JMenuItem mi = new JMenuItem(Ui.sentence(label));
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> r.run());
        menu.add(mi);
        return mi;
    }

    // ---- Issues pane --------------------------------------------------------

    private record IssueType(String title, int count, Issue.Severity severity) {
        @Override public String toString() { return title + "  [" + count + "]"; }
    }

    private JComponent buildPathToIssue() {
        pathToIssue = Ui.note("");
        pathToIssue.setBorder(Ui.pad(10, 12, 10, 12));
        return Ui.scroll(pathToIssue);
    }

    private JComponent buildIssueLog() {
        issueLogModel = new IssueLogModel();
        JTable t = new JTable(issueLogModel);
        Ui.styleTable(t);
        Ui.distributeWidths(t, 150, 90, 160, 300);
        return Ui.scroll(t);
    }

    private static final class IssueLogModel extends AbstractTableModel {
        private final String[] cols = {"Time", "Source", "Action", "Path"};
        private final DateFormat fmt = new SimpleDateFormat("HH:mm:ss d MMM yyyy");
        private List<Object[]> rows = new ArrayList<>();

        void show(Issue i) {
            rows = new ArrayList<>();
            if (i != null) {
                rows.add(new Object[]{fmt.format(new Date(i.time())), i.source(), "Issue recorded", i.path()});
                if (i.request() != null)
                    rows.add(new Object[]{fmt.format(new Date(i.time())), i.source(), "Request sent", i.request().startLine()});
            }
            fireTableDataChanged();
        }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) { return rows.get(r)[c]; }
    }

    public void refreshIssues() {
        if (!host.canViewIssues() || issuesTreeModel == null) return;
        Map<String, LinkedHashMap<String, Issue>> grouped = new LinkedHashMap<>();
        boolean showAll = selectedNodes == null || selectedNodes.isEmpty();
        if (!showAll) {
            for (SiteTreeData.Node n : selectedNodes) if (n.service == null) { showAll = true; break; }
        }
        List<Issue> list = showAll ? new ArrayList<>(host.issues()) : collectIssuesUnderNodes(selectedNodes);
        list.sort(Comparator.comparingInt(Issue::rank));
        for (Issue i : list) {
            String locKey = i.host() + "\u0000" + i.path() + "\u0000" + (i.param() == null ? "" : i.param());
            grouped.computeIfAbsent(i.displayTitle(), k -> new LinkedHashMap<>()).putIfAbsent(locKey, i);
        }
        DefaultMutableTreeNode root = (DefaultMutableTreeNode) issuesTreeModel.getRoot();
        root.removeAllChildren();
        for (var typeEntry : grouped.entrySet()) {
            Collection<Issue> locs = typeEntry.getValue().values();
            Issue.Severity sev = locs.isEmpty() || locs.iterator().next().falsePositive()
                    ? Issue.Severity.INFORMATION : locs.iterator().next().severity();
            DefaultMutableTreeNode typeNode = new DefaultMutableTreeNode(new IssueType(typeEntry.getKey(), locs.size(), sev));
            for (Issue i : locs) typeNode.add(new DefaultMutableTreeNode(i));
            root.add(typeNode);
        }
        String previouslySelected = selectionKey(issuesTree.getSelectionPath());
        issuesTreeModel.reload();
        if (root.getChildCount() > 0) {
            TreePath restore = findByKey(root, previouslySelected);
            if (restore != null) {
                issuesTree.setSelectionPath(restore);
                issuesTree.scrollPathToVisible(restore);
            } else {
                DefaultMutableTreeNode type0 = (DefaultMutableTreeNode) root.getChildAt(0);
                issuesTree.setSelectionPath(new TreePath(type0.getPath()));
            }
        } else if (issueAdvisory != null) {
            issueAdvisory.setText("");
            issueReq.setMessage(null, new opensuite.core.HttpMessage(new byte[0]));
            issueResp.setMessage(null, new opensuite.core.HttpMessage(new byte[0]));
            if (pathToIssue != null) pathToIssue.setText("");
            if (issueLogModel != null) issueLogModel.show(null);
        }
    }

    private void showIssue() {
        TreePath path = issuesTree.getSelectionPath();
        if (path == null) return;
        DefaultMutableTreeNode tn = (DefaultMutableTreeNode) path.getLastPathComponent();
        Issue i = issueFor(tn);
        if (i == null) return;
        String html = host.renderAdvisoryHtml(i);
        issueAdvisory.setText(html == null || html.isEmpty() ? Advisory.render(i) : html);
        issueAdvisory.setCaretPosition(0);
        issueReq.setMessage(i.service(), i.request() == null ? new opensuite.core.HttpMessage(new byte[0]) : i.request().copy());
        issueResp.setMessage(i.service(), i.response() == null ? new opensuite.core.HttpMessage(new byte[0]) : i.response().copy(), i.request());
        issueResp.markIssue(i, false);
        issueReq.markIssue(i, true);
        if (i.evidenceSection() != null) issueTabs.setSelectedComponent(i.requestEvidence() ? issueReq : issueResp);
        if (pathToIssue != null) {
            pathToIssue.setText(i.request() == null
                    ? "No path available\n\nThis issue was detected passively. No altered requests were sent to find it, so there is no chain of requests to show."
                    : "The issue was detected in this request:\n\n" + i.request().startLine()
                      + "\n\nHost: " + (i.service() == null ? i.host() : i.service().url())
                      + (i.param() == null ? "" : "\nParameter: " + i.param()));
            pathToIssue.setCaretPosition(0);
        }
        if (issueLogModel != null) issueLogModel.show(i);
    }

    private static Issue issueFor(DefaultMutableTreeNode node) {
        if (node == null) return null;
        if (node.getUserObject() instanceof Issue i) return i;
        if (node.getUserObject() instanceof IssueType && node.getChildCount() > 0) {
            DefaultMutableTreeNode first = (DefaultMutableTreeNode) node.getChildAt(0);
            if (first.getUserObject() instanceof Issue i) return i;
        }
        return null;
    }

    private static String selectionKey(TreePath path) {
        if (path == null) return null;
        Object last = path.getLastPathComponent();
        if (!(last instanceof DefaultMutableTreeNode tn)) return null;
        Object o = tn.getUserObject();
        if (o instanceof Issue i) return "issue\0" + i.dedupeKey();
        if (o instanceof IssueType t) return "type\0" + t.title();
        return null;
    }

    private static TreePath findByKey(DefaultMutableTreeNode root, String key) {
        if (key == null) return null;
        for (int t = 0; t < root.getChildCount(); t++) {
            DefaultMutableTreeNode typeNode = (DefaultMutableTreeNode) root.getChildAt(t);
            if (key.equals(selectionKey(new TreePath(typeNode.getPath())))) return new TreePath(typeNode.getPath());
            for (int c = 0; c < typeNode.getChildCount(); c++) {
                DefaultMutableTreeNode leaf = (DefaultMutableTreeNode) typeNode.getChildAt(c);
                if (key.equals(selectionKey(new TreePath(leaf.getPath())))) return new TreePath(leaf.getPath());
            }
        }
        return null;
    }

    private static void collectIssues(DefaultMutableTreeNode tn, List<Issue> out) {
        if (tn.getUserObject() instanceof Issue i) { if (!out.contains(i)) out.add(i); return; }
        for (int c = 0; c < tn.getChildCount(); c++) collectIssues((DefaultMutableTreeNode) tn.getChildAt(c), out);
    }

    @Override
    public void refreshTheme() {
        layoutSplitPanes();
        revalidate();
        repaint();
    }

    @Override
    public void applyWorkspaceLayout(opensuite.core.Settings settings) {
        this.savedTreeWidth = WorkspaceLayout.readTargetTreeWidth(settings != null ? settings : host.settings());
        layoutSplitPanes();
    }

    private static void runOnEdt(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }
}
