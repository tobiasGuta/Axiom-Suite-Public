package opensuite.ui;

import opensuite.core.Issue;
import opensuite.core.SuiteContext;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * The "All issues" panel that the status bar link slides open at the bottom
 * of the window: every issue the suite has recorded, with the advisory of
 * the selected one beside it.
 */
public final class IssuesPanel extends JPanel {

    private final SuiteContext ctx;
    private List<Issue> rows = new ArrayList<>();
    private long loadedProjectEpoch = -1L;
    private final JButton inspect = Ui.button("Inspect exchange", "Inspect the originating HTTP exchange for the selected issue");
    private final AbstractTableModel model = new AbstractTableModel() {
        private final String[] cols = {"Time", "Source", "Issue type", "Host", "Path", "Severity", "Confidence"};
        private final java.text.DateFormat fmt = new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy");
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            Issue i = rows.get(r);
            return switch (c) {
                case 0 -> fmt.format(new java.util.Date(i.time()));
                case 1 -> i.source();
                case 2 -> i.displayTitle();
                case 3 -> i.service() == null ? "" : i.service().url();
                case 4 -> i.path();
                case 5 -> i.severityLabel();
                default -> i.confidence().label();
            };
        }
    };
    private final JTable table = new JTable(model);
    private final JEditorPane advisory = Advisory.pane();

    public IssuesPanel(SuiteContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        Ui.styleTable(table);
        Ui.distributeWidths(table, 140, 90, 260, 200, 200, 80, 80);
        Ui.severityColumn(table, 5);
        Ui.severityIconColumn(table, 2, 5, 6);
        advisory.setEditable(false);
        Advisory.clickable(advisory);
        IssueMenu.install(table, ctx, r -> rows.get(table.convertRowIndexToModel(r)));
        inspect.setEnabled(false);
        inspect.addActionListener(e -> {
            if (ctx.projectEpoch() != loadedProjectEpoch) { reloadFromContext(true); return; }
            int r = table.getSelectedRow();
            if (r < 0) return;
            Issue sel = rows.get(table.convertRowIndexToModel(r));
            if (sel != null && sel.exchangeId() > 0) IssueMenu.openOriginatingExchange(table, ctx, sel);
        });
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            Issue sel = r < 0 ? null : rows.get(table.convertRowIndexToModel(r));
            inspect.setEnabled(sel != null && sel.exchangeId() > 0);
            advisory.setText(sel == null ? "" : Advisory.render(sel));
            advisory.setCaretPosition(0);
        });
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e)) {
                    if (ctx.projectEpoch() != loadedProjectEpoch) { reloadFromContext(true); return; }
                    int r = table.rowAtPoint(e.getPoint());
                    if (r < 0) return;
                    Issue sel = rows.get(table.convertRowIndexToModel(r));
                    if (sel != null && sel.exchangeId() > 0) IssueMenu.openOriginatingExchange(table, ctx, sel);
                }
            }
        });
        JButton filter = Ui.filterButton();
        filter.setText("Filter: Showing all issues");
        JTextField search = Ui.searchField(16);
        javax.swing.table.TableRowSorter<AbstractTableModel> sorter = new opensuite.ui.NumberSorter<>(model);
        table.setRowSorter(sorter);

        final java.util.Set<String> enabledKinds = new java.util.HashSet<>(java.util.List.of("FINDING", "LEAD", "HYGIENE", "INVENTORY"));
        final java.util.Set<Issue.Severity> enabledSevs = java.util.EnumSet.allOf(Issue.Severity.class);
        final boolean[] hideDismissed = { false };
        final Runnable applyFilter = () -> {
            String q = search.getText().strip().toLowerCase(java.util.Locale.ROOT);
            boolean allKinds = enabledKinds.size() == 4;
            boolean allSevs = enabledSevs.size() == Issue.Severity.values().length;
            if (allKinds && allSevs && !hideDismissed[0] && q.isEmpty()) {
                sorter.setRowFilter(null);
                filter.setText("Filter: Showing all issues");
                return;
            }
            sorter.setRowFilter(new RowFilter<>() {
                @Override public boolean include(Entry<? extends AbstractTableModel, ? extends Integer> e) {
                    Issue i = rows.get(e.getIdentifier());
                    if (i != null) {
                        if (hideDismissed[0] && i.isDismissed()) return false;
                        if (!enabledKinds.contains(i.kind())) return false;
                        if (!enabledSevs.contains(i.severity())) return false;
                    }
                    if (q.isEmpty()) return true;
                    for (int c = 0; c < e.getValueCount(); c++) {
                        Object v = e.getValue(c);
                        if (v != null && v.toString().toLowerCase(java.util.Locale.ROOT).contains(q)) return true;
                    }
                    return false;
                }
            });
            List<String> parts = new ArrayList<>();
            if (!allKinds) {
                List<String> kNames = new ArrayList<>();
                if (enabledKinds.contains("FINDING")) kNames.add("Findings");
                if (enabledKinds.contains("LEAD")) kNames.add("Leads");
                if (enabledKinds.contains("INVENTORY")) kNames.add("Inventory");
                if (enabledKinds.contains("HYGIENE")) kNames.add("Hygiene");
                parts.add(kNames.isEmpty() ? "None" : String.join(", ", kNames));
            }
            if (!allSevs) parts.add(enabledSevs.size() + " sev");
            if (hideDismissed[0]) parts.add("Active only");
            filter.setText(parts.isEmpty() ? "Filter: Search active" : "Filter: " + String.join(" · ", parts));
        };
        filter.addActionListener(e -> {
            JPopupMenu menu = new JPopupMenu();
            for (String[] kd : new String[][]{ {"FINDING", "Findings"}, {"LEAD", "Leads"}, {"HYGIENE", "Hygiene"}, {"INVENTORY", "Inventory"} }) {
                final String code = kd[0];
                JCheckBoxMenuItem mi = new JCheckBoxMenuItem(kd[1], enabledKinds.contains(code));
                mi.setFont(Ui.PLAIN);
                mi.addActionListener(ev -> {
                    if (mi.isSelected()) enabledKinds.add(code); else enabledKinds.remove(code);
                    applyFilter.run();
                });
                menu.add(mi);
            }
            menu.addSeparator();
            for (Issue.Severity s : Issue.Severity.values()) {
                JCheckBoxMenuItem mi = new JCheckBoxMenuItem(s.label(), enabledSevs.contains(s));
                mi.setFont(Ui.PLAIN);
                mi.addActionListener(ev -> {
                    if (mi.isSelected()) enabledSevs.add(s); else enabledSevs.remove(s);
                    applyFilter.run();
                });
                menu.add(mi);
            }
            menu.addSeparator();
            JCheckBoxMenuItem hide = new JCheckBoxMenuItem("Hide dismissed (FP / Suppressed)", hideDismissed[0]);
            hide.setFont(Ui.PLAIN);
            hide.addActionListener(ev -> { hideDismissed[0] = hide.isSelected(); applyFilter.run(); });
            menu.add(hide);
            JMenuItem all = new JMenuItem("Show all");
            all.setFont(Ui.PLAIN);
            all.addActionListener(ev -> {
                enabledKinds.addAll(java.util.List.of("FINDING", "LEAD", "HYGIENE", "INVENTORY"));
                enabledSevs.addAll(java.util.EnumSet.allOf(Issue.Severity.class));
                hideDismissed[0] = false;
                applyFilter.run();
            });
            menu.add(all);
            Ui.showPopup(menu, filter, 0, filter.getHeight());
        });
        search.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { applyFilter.run(); }
        });
        JPanel bar = Ui.filterBar(filter, inspect, search, Glyphs.menuButton("Table layout", () -> TableLayoutMenu.build(table)));
        add(bar, BorderLayout.NORTH);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, Ui.scroll(table), Ui.scroll(advisory));
        split.setDividerSize(1);
        Ui.balance(split, 0.6);
        add(split, BorderLayout.CENTER);
        // A finding at a time would rebuild this whole table once per finding.
        // Through a coalescer a burst costs one rebuild; and while this panel
        // is not on screen it costs nothing at all, because it is built with
        // the window and sits hidden behind the status bar link until asked for.
        ctx.addIssueListener(new SuiteContext.IssueListener() {
            @Override public void issueAdded(Issue i) { refresh.request(); }
            @Override public void issueUpdated(Issue i) { refresh.request(); }
            @Override public void issuesReloaded() {
                if (SwingUtilities.isEventDispatchThread()) {
                    reloadFromContext(true);
                } else {
                    SwingUtilities.invokeLater(() -> reloadFromContext(true));
                }
            }
        });
        reloadFromContext(true);
    }

    /** Collapses a burst of findings into one rebuild. */
    private final Coalescer refresh = new Coalescer(250, this::reloadIfShowing);

    /** Set while hidden, so the panel catches up the moment it is shown. */
    private boolean stale;

    private void reloadIfShowing() {
        if (!isShowing()) { stale = true; return; }
        reloadFromContext(false);
    }

    @Override public void addNotify() {
        super.addNotify();
        if (stale || ctx.projectEpoch() != loadedProjectEpoch) {
            stale = false;
            reloadFromContext(ctx.projectEpoch() != loadedProjectEpoch);
        }
    }

    public void reload() {
        reloadFromContext(false);
    }

    private void reloadFromContext(boolean clearSelection) {
        loadedProjectEpoch = ctx.projectEpoch();
        stale = false;
        rows = new ArrayList<>(ctx.issues());
        model.fireTableDataChanged();
        if (clearSelection || table.getSelectedRow() < 0) {
            table.clearSelection();
            advisory.setText("");
            inspect.setEnabled(false);
        }
    }
}
