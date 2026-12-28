package opensuite.ui;

import opensuite.ui.api.HistoryFilterSpec;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.util.List;
import java.util.Map;

/**
 * Service-free canonical Proxy HTTP history view shared across desktop preview
 * and restricted laboratory runtimes.
 */
public class ProxyHistoryView extends JPanel {

    private static final int QUICK_SEARCH_DEBOUNCE_MS = 120;

    private final ProxyHost host;
    private final HttpRecordTableModel model = new HttpRecordTableModel();
    private final JTable table = new JTable(model) {
        @Override public Component prepareRenderer(javax.swing.table.TableCellRenderer r, int row, int col) {
            if (r instanceof javax.swing.table.DefaultTableCellRenderer dcr) {
                dcr.setBackground(null);
            }
            Component c = super.prepareRenderer(r, row, col);
            int mr = convertRowIndexToModel(row);
            HttpRecord rec = model.at(mr);
            if (!isRowSelected(row)) {
                Color tint = rec == null ? null : highlightColor(rec.highlight());
                if (tint != null) {
                    c.setBackground(tint);
                } else {
                    Color alt = UIManager.getColor("Table.alternateRowColor");
                    c.setBackground(alt != null && row % 2 != 0 ? alt : getBackground());
                }
            }
            if (c instanceof JComponent jc && rec != null && convertColumnIndexToModel(col) == 8) {
                String raw = rec.mimeType();
                jc.setToolTipText(raw != null && !raw.isEmpty() ? raw : null);
            }
            return c;
        }
    };
    private final EditorPair pair;
    private final HistoryFilterSpec filterSpec = HistoryFilterSpec.proxyDefaults();
    private final JButton filterButton = Ui.filterButton();
    private final JTextField urlSearch = Ui.searchField(22);
    private final JCheckBox filterOn = Ui.switchBox("Filter on", true);
    private final Timer quickSearchDebounce;
    private boolean suppressQuickSearchDebounce;
    private boolean selectionSyncPaused;
    private String selectedStableId;
    private String shownStableId;
    private String shownContentRevision;

    public ProxyHistoryView(ProxyHost host, EditorPair pair) {
        super(new BorderLayout());
        this.host = host;
        this.pair = pair;
        this.quickSearchDebounce = new Timer(QUICK_SEARCH_DEBOUNCE_MS, e -> applyFilter());
        this.quickSearchDebounce.setRepeats(false);

        Ui.styleTable(table);
        table.moveColumn(15, 14);
        table.moveColumn(17, 16);
        Ui.exactWidths(table, 40, 172, 54, 206, 54, 54, 82, 56, 68, 68, 137, 103, 40, 109, 109, 82, 82, 82);
        if (Ui.fontGrowth() > 0) {
            int[] at13 = { 49, 204, 66, 246, 66, 68, 98, 66, 82, 82, 164, 122, 49, 131, 131, 98, 98, 100 };
            for (int i = 0; i < at13.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(at13[i]);
        }
        Ui.centerCells(table);
        TableRowSorter<HttpRecordTableModel> sorter = new NumberSorter<>(model);
        table.setRowSorter(sorter);
        sorter.setSortKeys(List.of(new RowSorter.SortKey(0, SortOrder.DESCENDING)));

        OutOfScopeBanner banner = new OutOfScopeBanner(
                host::showOutOfScopeBanner,
                host::reenableOutOfScopeLogging,
                host::onScopeChanged);
        JPanel top = new JPanel(new BorderLayout());
        top.add(banner, BorderLayout.NORTH);
        top.add(buildFilterBar(), BorderLayout.CENTER);
        add(top, BorderLayout.NORTH);

        JScrollPane tableScroll = Ui.scrollPlain(table);
        Theme.bind(tableScroll, () -> tableScroll.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER)));
        JSplitPane split = WorkbenchView.proxy(host.settings(), tableScroll, pair);
        add(split, BorderLayout.CENTER);

        RowSelection.watch(table, model::at, () -> {
            if (!selectionSyncPaused) showSelected();
        });
        HistoryMenu.forProxy(host, table, model::at, this::reloadRecords).install();

        host.onHistoryChanged(() -> runOnEdt(this::reloadRecords));
        host.onHistoryRecordsAdded(batch -> runOnEdt(() -> appendRecords(batch)));
        host.onScopeChanged(() -> runOnEdt(() -> {
            banner.refresh();
            applyFilter();
        }));
        filterSpec.prepare();
        reloadRecords();
    }

    private JPanel buildFilterBar() {
        filterButton.setText("Filter settings: " + filterSpec.summary());
        filterButton.addActionListener(e -> openFilter());
        urlSearch.setToolTipText("Quick search of the URL only");
        urlSearch.getDocument().addDocumentListener(new DocumentListener() {
            private void go() {
                filterSpec.urlSearch = urlSearch.getText();
                if (!suppressQuickSearchDebounce) {
                    quickSearchDebounce.restart();
                }
            }
            @Override public void insertUpdate(DocumentEvent e) { go(); }
            @Override public void removeUpdate(DocumentEvent e) { go(); }
            @Override public void changedUpdate(DocumentEvent e) { go(); }
        });
        urlSearch.addActionListener(e -> {
            quickSearchDebounce.stop();
            filterSpec.urlSearch = urlSearch.getText();
            applyFilter();
        });
        filterOn.setToolTipText("Apply the filter settings to the history");
        filterOn.addActionListener(e -> applyFilter());

        JButton help = Glyphs.button(Glyphs.help(), "About the history", () -> JOptionPane.showMessageDialog(this,
                "All requests that have passed through the proxy, newest first.\nClick the filter bar to configure which items are shown.",
                "HTTP history", JOptionPane.INFORMATION_MESSAGE));
        JButton kebab = Glyphs.menuButton("Table layout and custom columns", () -> {
            JPopupMenu base = TableColumnMenu.build(table, true, host.canCustomColumns(), null, host.unavailableReason());
            return host.decorateTableLayoutMenu(table, base);
        });
        if (Ui.fontGrowth() > 0) {
            int h = urlSearch.getPreferredSize().height;
            for (JComponent c : new JComponent[] { help, kebab }) {
                c.setPreferredSize(new Dimension(c.getPreferredSize().width, Math.min(h, c.getPreferredSize().height)));
            }
        }
        return Ui.filterBar(filterButton, urlSearch, filterOn, help, kebab);
    }

    private void openFilter() {
        Window owner = SwingUtilities.getWindowAncestor(this);
        String sig = host.filterScriptSignature();
        FilterSettingsDialog.ScriptSupport scripts = !host.canScriptFilter() ? null : new FilterSettingsDialog.ScriptSupport() {
            @Override public String signature() { return sig == null ? "boolean matches(HttpRequestResponse requestResponse, Utilities helpers)" : sig; }
            @Override public boolean available() { return host.filterCompilerAvailable(); }
            @Override public List<String> apply(String source) { return host.compileFilterScript(source); }
            @Override public Map<String, String> libraryScripts() { return host.filterLibraryScripts(); }
            @Override public String convertToScript(HistoryFilterSpec spec) { return host.convertFilterToScript(spec); }
        };
        new FilterSettingsDialog(owner, "HTTP history filter", filterSpec, false, null, scripts, this::applyFilter).setVisible(true);
    }

    public JTable table() { return table; }
    public HttpRecordTableModel model() { return model; }
    public EditorPair editorPair() { return pair; }
    public HistoryFilterSpec filterSpec() { return filterSpec; }
    public JTextField quickSearchField() { return urlSearch; }
    public JCheckBox filterSwitch() { return filterOn; }
    public JButton filterButton() { return filterButton; }

    public HttpRecord selectedRecord() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) return null;
        int modelRow = table.convertRowIndexToModel(viewRow);
        return model.at(modelRow);
    }

    public void reloadRecords() {
        String keepId = selectedStableId;
        selectionSyncPaused = true;
        try {
            model.setRecords(host.history());
            restoreSelectionByStableId(keepId);
        } finally {
            selectionSyncPaused = false;
        }
    }

    public void appendRecords(List<HttpRecord> additions) {
        if (additions == null || additions.isEmpty()) return;
        model.appendRecords(additions);
        if (selectedStableId != null) {
            HttpRecord cur = selectedRecord();
            if (cur == null || !selectedStableId.equals(cur.stableId())) {
                restoreSelectionByStableId(selectedStableId);
            }
        }
    }

    public void applyFilter() {
        quickSearchDebounce.stop();
        filterSpec.prepare();
        host.onFilterApplied(filterSpec);
        String keepId = selectedStableId;
        selectionSyncPaused = true;
        try {
            if (filterOn.isSelected()) {
                model.setFilter(r -> filterSpec.test(r, host::isInScope, r2 -> host.matchesScriptFilter(filterSpec.script, r2)));
                filterButton.setText("Filter settings: " + filterSpec.summary());
            } else {
                model.setFilter(null);
                filterButton.setText("Filter settings: Showing all items");
            }
            restoreSelectionByStableId(keepId);
        } finally {
            selectionSyncPaused = false;
        }
    }

    public void setQuickSearch(String query) {
        String next = query == null ? "" : query;
        quickSearchDebounce.stop();
        suppressQuickSearchDebounce = true;
        try {
            urlSearch.setText(next);
        } finally {
            suppressQuickSearchDebounce = false;
        }
        filterSpec.urlSearch = next;
        applyFilter();
    }

    public void setFilterEnabled(boolean enabled) {
        if (filterOn.isSelected() != enabled) filterOn.setSelected(enabled);
        applyFilter();
    }

    /** Select and scroll to the record with the given exchange ordinal, disabling the view filter if needed. */
    public boolean selectRecordByOrdinal(int ordinal) {
        int modelRow = model.indexOfOrdinal(ordinal);
        if (modelRow < 0 && filterOn.isSelected()) {
            setFilterEnabled(false);
            modelRow = model.indexOfOrdinal(ordinal);
        }
        if (modelRow < 0) return false;
        int viewRow = table.convertRowIndexToView(modelRow);
        if (viewRow < 0) return false;
        table.setRowSelectionInterval(viewRow, viewRow);
        table.scrollRectToVisible(table.getCellRect(viewRow, 0, true));
        showSelected();
        return true;
    }

    private void restoreSelectionByStableId(String stableId) {
        if (stableId == null) return;
        int modelRow = model.indexOfStableId(stableId);
        int viewRow = modelRow < 0 ? -1 : table.convertRowIndexToView(modelRow);
        if (viewRow >= 0 && viewRow < table.getRowCount()) {
            if (table.getSelectedRow() != viewRow) table.setRowSelectionInterval(viewRow, viewRow);
            showSelected();
        } else {
            selectedStableId = null;
            shownStableId = null;
            shownContentRevision = null;
            table.clearSelection();
            pair.clear();
        }
    }

    private void showSelected() {
        HttpRecord rec = selectedRecord();
        if (rec == null) {
            selectedStableId = null;
            if (shownStableId != null || shownContentRevision != null) {
                shownStableId = null;
                shownContentRevision = null;
                pair.clear();
            }
            return;
        }
        String id = rec.stableId();
        String rev = rec.contentRevision();
        selectedStableId = id;
        if (id != null && id.equals(shownStableId) && java.util.Objects.equals(rev, shownContentRevision)) {
            return;
        }
        shownStableId = id;
        shownContentRevision = rev;
        pair.show(rec);
    }

    private static void runOnEdt(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }

    private static Color highlightColor(String name) {
        if (name == null || name.isBlank()) return null;
        return switch (name) {
            case "red" -> Color.decode("#ff6b6b");
            case "orange" -> Color.decode("#ffa94d");
            case "yellow" -> Color.decode("#ffe066");
            case "green" -> Color.decode("#8ce99a");
            case "cyan" -> Color.decode("#66d9e8");
            case "blue" -> Color.decode("#74c0fc");
            case "pink" -> Color.decode("#faa2c1");
            case "magenta" -> Color.decode("#e599f7");
            case "grey" -> Color.decode("#ced4da");
            default -> null;
        };
    }
}
