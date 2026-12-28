package opensuite.ui;

import opensuite.ui.api.HttpRecord;

import javax.swing.table.AbstractTableModel;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.function.Predicate;

/**
 * Canonical 18-column HTTP history table model operating directly on service-independent
 * {@link HttpRecord} snapshots and predicates without fabricating unavailable metadata.
 */
public final class HttpRecordTableModel extends AbstractTableModel {

    public static final String[] COLUMNS = {
        "#", "Host", "Method", "URL", "Params", "Edited", "Status code",
        "Length", "MIME type", "Extension", "Title", "Notes", "TLS", "IP", "Time",
        "Cookies", "Start response timer", "Listener port"
    };

    private final List<HttpRecord> all = new ArrayList<>();
    private final List<HttpRecord> shown = new ArrayList<>();
    private final DateFormat fmt = new SimpleDateFormat("HH:mm:ss d MMM yyyy");
    private Predicate<HttpRecord> filter = r -> true;

    public synchronized void setFilter(Predicate<HttpRecord> filter) {
        this.filter = filter == null ? r -> true : filter;
        reapply();
    }

    public synchronized void setRecords(List<HttpRecord> records) {
        all.clear();
        if (records != null) all.addAll(records);
        reapply();
    }

    /** Appends newly arrived records incrementally, evaluating the active filter only on additions. */
    public synchronized int appendRecords(List<HttpRecord> additions) {
        if (additions == null || additions.isEmpty()) return 0;
        int firstInserted = shown.size();
        int addedVisible = 0;
        for (HttpRecord r : additions) {
            if (r == null) continue;
            all.add(r);
            if (filter.test(r)) {
                shown.add(r);
                addedVisible++;
            }
        }
        if (addedVisible > 0) {
            fireTableRowsInserted(firstInserted, firstInserted + addedVisible - 1);
        }
        return addedVisible;
    }

    public synchronized void reapply() {
        shown.clear();
        for (HttpRecord r : all) {
            if (filter.test(r)) shown.add(r);
        }
        fireTableDataChanged();
    }

    public synchronized void clear() {
        all.clear();
        shown.clear();
        fireTableDataChanged();
    }

    public synchronized HttpRecord at(int modelRow) {
        return (modelRow >= 0 && modelRow < shown.size()) ? shown.get(modelRow) : null;
    }

    public synchronized int indexOfStableId(String stableId) {
        if (stableId == null) return -1;
        for (int i = 0; i < shown.size(); i++) {
            if (stableId.equals(shown.get(i).stableId())) return i;
        }
        return -1;
    }

    public synchronized int indexOfOrdinal(int ordinal) {
        if (ordinal <= 0) return -1;
        for (int i = 0; i < shown.size(); i++) {
            if (shown.get(i).ordinal() == ordinal) return i;
        }
        return -1;
    }

    @Override public synchronized int getRowCount() { return shown.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int c) { return COLUMNS[c]; }

    @Override public Class<?> getColumnClass(int c) {
        if (c == 4 || c == 5 || c == 12) return Boolean.class;
        if (c == 0) return Integer.class;
        if (c == 16) return Long.class;
        return String.class;
    }

    @Override public synchronized Object getValueAt(int row, int col) {
        HttpRecord r = shown.get(row);
        return switch (col) {
            case 0 -> r.ordinal();
            case 1 -> nz(r.origin());
            case 2 -> nz(r.method());
            case 3 -> nz(r.pathAndQuery());
            case 4 -> r.hasParameters();
            case 5 -> r.edited();
            case 6 -> r.statusCode() <= 0 ? "" : String.valueOf(r.statusCode());
            case 7 -> r.responseLength() <= 0 ? "" : String.valueOf(r.responseLength());
            case 8 -> nz(r.displayMimeType());
            case 9 -> nz(r.fileExtension());
            case 10 -> nz(r.title());
            case 11 -> nz(r.notes());
            case 12 -> r.tls();
            case 13 -> nz(r.remoteIp());
            case 14 -> r.timestampMillis() < 0 ? "" : fmt.format(new Date(r.timestampMillis()));
            case 15 -> nz(r.cookies());
            case 16 -> r.durationMillis() <= 0 ? null : r.durationMillis();
            case 17 -> r.listenerPort() <= 0 ? "" : String.valueOf(r.listenerPort());
            default -> "";
        };
    }

    private static String nz(String s) { return s == null ? "" : s; }
}
