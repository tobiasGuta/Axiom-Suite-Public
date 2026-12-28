package opensuite.ui;

import opensuite.ui.api.HttpRecord;

import javax.swing.table.AbstractTableModel;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.function.Predicate;

/**
 * Canonical 10-column Target Contents table model shared by desktop and
 * restricted laboratory views without fabricating missing timestamps or lengths.
 */
public final class ContentsTableModel extends AbstractTableModel {

    public static final String[] COLUMNS = {
        "Host", "Method", "URL", "Params", "Status code",
        "Length", "MIME type", "Title", "Notes", "Time requested"
    };

    private final SimpleDateFormat stamp = new SimpleDateFormat("HH:mm:ss d MMM yyyy");
    private List<HttpRecord> all = new ArrayList<>();
    private List<HttpRecord> entries = new ArrayList<>();
    private Predicate<HttpRecord> filter = e -> true;

    public synchronized void setEntries(List<HttpRecord> e) {
        this.all = e == null ? new ArrayList<>() : new ArrayList<>(e);
        reapply();
    }

    public synchronized void setFilter(Predicate<HttpRecord> f) {
        this.filter = f == null ? e -> true : f;
        reapply();
    }

    public synchronized void reapply() {
        entries = new ArrayList<>();
        for (HttpRecord e : all) if (filter.test(e)) entries.add(e);
        fireTableDataChanged();
    }

    public synchronized HttpRecord at(int r) {
        return (r >= 0 && r < entries.size()) ? entries.get(r) : null;
    }

    public synchronized int indexOfStableId(String stableId) {
        if (stableId == null) return -1;
        for (int i = 0; i < entries.size(); i++) {
            if (stableId.equals(entries.get(i).stableId())) return i;
        }
        return -1;
    }

    public synchronized int indexOfEndpointKey(String endpointKey) {
        if (endpointKey == null) return -1;
        for (int i = 0; i < entries.size(); i++) {
            if (endpointKey.equals(endpointKey(entries.get(i)))) return i;
        }
        return -1;
    }

    public static String endpointKey(HttpRecord r) {
        if (r == null) return null;
        return r.origin() + "|" + r.method() + " " + r.pathAndQuery();
    }

    @Override public synchronized int getRowCount() { return entries.size(); }
    @Override public int getColumnCount() { return COLUMNS.length; }
    @Override public String getColumnName(int c) { return COLUMNS[c]; }
    @Override public Class<?> getColumnClass(int c) { return c == 3 ? Boolean.class : String.class; }

    @Override public synchronized Object getValueAt(int r, int c) {
        HttpRecord e = entries.get(r);
        return switch (c) {
            case 0 -> nz(e.origin());
            case 1 -> !e.hasRequest() || e.linkedOnly() ? "" : nz(e.method());
            case 2 -> nz(e.pathAndQuery());
            case 3 -> e.hasParameters();
            case 4 -> e.statusCode() <= 0 ? "" : String.valueOf(e.statusCode());
            case 5 -> e.responseLength() <= 0 ? "" : String.valueOf(e.responseLength());
            case 6 -> nz(e.displayMimeType());
            case 7 -> nz(e.title());
            case 8 -> nz(e.notes());
            default -> e.timestampMillis() < 0 || e.linkedOnly() ? "" : stamp.format(new Date(e.timestampMillis()));
        };
    }

    private static String nz(String s) { return s == null ? "" : s; }
}
