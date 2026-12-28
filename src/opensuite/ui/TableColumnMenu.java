package opensuite.ui;

import javax.swing.*;
import javax.swing.table.TableColumn;
import javax.swing.table.TableColumnModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Service-free table layout menu providing column visibility toggles and
 * "Restore default layout", shared across desktop and restricted runtimes.
 */
public final class TableColumnMenu {

    private TableColumnMenu() {}

    static final String HIDDEN = "opensuite.table.hidden";
    static final String DEFAULT = "opensuite.table.default";

    public static JPopupMenu build(JTable table) {
        return build(table, false, false, null, null);
    }

    public static JPopupMenu build(JTable table, boolean offerCustomColumns, boolean customEnabled,
                                   Runnable onCustomColumn, String unavailableTip) {
        JPopupMenu m = new JPopupMenu();
        m.add(buildLayoutSubmenu(table));
        if (offerCustomColumns) {
            JMenuItem custom = new JMenuItem("Add custom column");
            custom.setFont(Ui.PLAIN);
            custom.setIcon(Glyphs.plus(14, Theme.MUTED));
            custom.setEnabled(customEnabled);
            if (!customEnabled && unavailableTip != null) custom.setToolTipText(unavailableTip);
            if (onCustomColumn != null) custom.addActionListener(e -> onCustomColumn.run());
            m.add(custom);
        }
        return m;
    }

    public static JMenu buildLayoutSubmenu(JTable table) {
        JMenu layout = new JMenu("Table layout");
        layout.setFont(Ui.PLAIN);
        layout.setIcon(Glyphs.copy(14, Theme.MUTED));
        rememberDefault(table);
        List<TableColumn> hidden = hidden(table);
        List<TableColumn> all = new ArrayList<>();
        TableColumnModel cm = table.getColumnModel();
        for (int i = 0; i < cm.getColumnCount(); i++) all.add(cm.getColumn(i));
        all.addAll(hidden);
        for (TableColumn col : all) {
            String name = String.valueOf(col.getHeaderValue());
            if (name.isBlank()) name = "(column " + (col.getModelIndex() + 1) + ")";
            JCheckBoxMenuItem item = new JCheckBoxMenuItem(name, !hidden.contains(col));
            item.setFont(Ui.PLAIN);
            item.addActionListener(e -> {
                if (item.isSelected()) {
                    hidden.remove(col);
                    cm.addColumn(col);
                } else if (cm.getColumnCount() > 1) {
                    hidden.add(col);
                    cm.removeColumn(col);
                }
            });
            layout.add(item);
        }
        layout.addSeparator();
        JMenuItem restore = new JMenuItem("Restore default layout");
        restore.setFont(Ui.PLAIN);
        restore.addActionListener(e -> restoreDefault(table));
        layout.add(restore);
        return layout;
    }

    @SuppressWarnings("unchecked")
    public static List<TableColumn> hidden(JTable t) {
        Object o = t.getClientProperty(HIDDEN);
        if (o instanceof List<?> l) return (List<TableColumn>) l;
        List<TableColumn> l = new ArrayList<>();
        t.putClientProperty(HIDDEN, l);
        return l;
    }

    public static void rememberDefault(JTable t) {
        if (t.getClientProperty(DEFAULT) != null) return;
        List<TableColumn> cols = new ArrayList<>();
        TableColumnModel cm = t.getColumnModel();
        for (int i = 0; i < cm.getColumnCount(); i++) cols.add(cm.getColumn(i));
        t.putClientProperty(DEFAULT, cols);
    }

    @SuppressWarnings("unchecked")
    public static void restoreDefault(JTable t) {
        Object o = t.getClientProperty(DEFAULT);
        if (!(o instanceof List<?> def)) return;
        TableColumnModel cm = t.getColumnModel();
        while (cm.getColumnCount() > 0) cm.removeColumn(cm.getColumn(0));
        for (TableColumn c : (List<TableColumn>) def) cm.addColumn(c);
        hidden(t).clear();
    }
}
