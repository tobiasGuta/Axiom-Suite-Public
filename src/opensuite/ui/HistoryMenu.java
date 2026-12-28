package opensuite.ui;

import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.TargetHost;

import javax.swing.*;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * Service-free canonical context menu for Proxy HTTP history and Target Contents
 * tables. Every restricted operation stays disabled in UI when unavailable AND
 * invokes the fail-closed host service boundary directly so bypassed invocations fail closed.
 */
public final class HistoryMenu {

    public interface Adapter {
        String unavailableReason();
        boolean isInScope(HttpRecord first);
        boolean canMutateScope();
        void includeInScope(List<HttpRecord> items);
        void removeFromScope(HttpRecord item);
        boolean canScan();
        void scan(List<HttpRecord> items, boolean active);
        boolean canSendToRepeater();
        void sendToRepeater(HttpRecord item);
        List<String> extraSendSinks();
        boolean sinkTakesSingleItem(String sink);
        void sendToSink(String sink, List<HttpRecord> items, boolean requestOnly, boolean responseOnly);
        boolean isEngagementSink(String sink);
        String engagementLabel(String sink);
        boolean canRecordIssues();
        void createIssue(Component anchor, HttpRecord item);
        void addToExistingIssue(Component anchor, HttpRecord item);
        boolean canOpenInBrowser();
        void openResponseInBrowser(Component anchor, HttpRecord item);
        void openRequestInBrowser(Component anchor, HttpRecord item);
        JMenu extensionMenu(Component anchor, List<HttpRecord> sel);
        JMenu engagementMenu(Component anchor, HttpRecord first);
        boolean canMutateAnnotations();
        void setNotes(HttpRecord item, String notes);
        void setHighlight(List<HttpRecord> items, String color);
        boolean isFullHistoryTable();
        boolean canMutateHistory();
        void removeItems(List<HttpRecord> items);
        void clearHistory();
        boolean canOpenNewHistoryWindow();
        void openNewHistoryWindow(Component anchor);
        boolean canCopyRichActions();
        boolean canSaveItems();
        void saveItems(Component anchor, List<HttpRecord> items);
        boolean canAddToSiteMap();
        void addToSiteMap(List<HttpRecord> items);
        boolean canOpenDocs();
        void openDocs(Component anchor);
        KeyStroke hotkeyFor(String label, String fallback);
        void installHotkeys(JTable table, java.util.function.Supplier<JPopupMenu> menu);
    }

    private final Adapter host;
    private final JTable table;
    private final IntFunction<HttpRecord> resolver;
    private final Runnable refreshCallback;

    private HistoryMenu(Adapter host, JTable table, IntFunction<HttpRecord> resolver, Runnable refreshCallback) {
        this.host = host;
        this.table = table;
        this.resolver = resolver;
        this.refreshCallback = refreshCallback;
    }

    public static HistoryMenu forProxy(ProxyHost host, JTable table, IntFunction<HttpRecord> resolver, Runnable onRefresh) {
        return new HistoryMenu(proxyAdapter(host), table, resolver, onRefresh);
    }

    public static HistoryMenu forTarget(TargetHost host, JTable table, IntFunction<HttpRecord> resolver, Runnable onRefresh) {
        return new HistoryMenu(targetAdapter(host), table, resolver, onRefresh);
    }

    public void install() {
        host.installHotkeys(table, this::build);
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { maybe(e); }
            @Override public void mouseReleased(MouseEvent e) { maybe(e); }
            private void maybe(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = table.rowAtPoint(e.getPoint());
                if (row >= 0 && !table.isRowSelected(row)) table.setRowSelectionInterval(row, row);
                Ui.showPopup(build(), table, e.getX(), e.getY());
            }
        });
    }

    private List<HttpRecord> selected() {
        List<HttpRecord> out = new ArrayList<>();
        for (int r : table.getSelectedRows()) {
            HttpRecord rec = resolver.apply(table.convertRowIndexToModel(r));
            if (rec != null) out.add(rec);
        }
        return out;
    }

    public JPopupMenu build() {
        JPopupMenu menu = new JPopupMenu();
        List<HttpRecord> sel = selected();
        if (sel.isEmpty()) return menu;
        HttpRecord first = sel.get(0);
        boolean single = sel.size() == 1;

        JLabel title = new JLabel(Ui.truncate(first.url(), 60));
        title.setFont(Ui.BOLD);
        title.setForeground(Theme.TEXT);
        title.setBorder(Ui.pad(3, 29, 3, 10));
        title.setAlignmentX(Component.CENTER_ALIGNMENT);
        title.setMaximumSize(new Dimension(Integer.MAX_VALUE, title.getPreferredSize().height));
        menu.add(title);
        menu.addSeparator();

        boolean inScope = single && host.isInScope(first);
        if (inScope) {
            gate(addK(menu, "Remove from scope", null, () -> host.removeFromScope(first), null), host.canMutateScope());
        } else {
            gate(addK(menu, single ? "Add to scope" : "Add selection to scope", null,
                    () -> host.includeInScope(sel), Glyphs.plusRing(17, Theme.TEXT)), host.canMutateScope());
        }

        menu.addSeparator();
        gate(addK(menu, "Scan", null, () -> host.scan(sel, true), null), host.canScan());
        gate(addK(menu, "Passive scan selected message", null, () -> host.scan(sel, false), null), host.canScan());
        gate(addK(menu, "Active scan selected message", null, () -> host.scan(sel, true), null), host.canScan());

        menu.addSeparator();
        boolean addedRepeater = false;
        for (String tool : host.extraSendSinks()) {
            String label = "Send to " + capitalise(tool);
            String hk = switch (tool) {
                case "intruder" -> "Ctrl+I";
                case "repeater" -> "Ctrl+R";
                default -> null;
            };
            if ("repeater".equals(tool)) addedRepeater = true;
            if (host.sinkTakesSingleItem(tool)) {
                if (first.request() != null)
                    addK(menu, label + " (request)", hk, () -> host.sendToSink(tool, List.of(first), true, false), null);
                if (first.response() != null)
                    addK(menu, label + " (response)", null, () -> host.sendToSink(tool, List.of(first), false, true), null);
            } else {
                addK(menu, label, hk, () -> {
                    if ("repeater".equals(tool) && single) host.sendToRepeater(first);
                    else host.sendToSink(tool, sel, false, false);
                }, null);
            }
        }
        if (!addedRepeater) {
            JMenuItem sendRep = addK(menu, "Send to Repeater", "Ctrl+R", () -> host.sendToRepeater(first), null);
            sendRep.setEnabled(host.canSendToRepeater() && single && first.hasRequest());
            if (!host.canSendToRepeater()) sendRep.setToolTipText(host.unavailableReason());
        }

        menu.addSeparator();
        JMenu record = sub("Record an issue");
        gate(addK(record, "Create a new issue", null, () -> host.createIssue(table, first), null), host.canRecordIssues());
        gate(addK(record, "Add to existing issue", null, () -> host.addToExistingIssue(table, first), null), host.canRecordIssues());
        if (!host.canRecordIssues()) {
            record.setEnabled(false);
            record.setToolTipText(host.unavailableReason());
        }
        menu.add(record);

        menu.addSeparator();
        if (first.hasResponse()) {
            gate(addK(menu, "Open response in browser", null, () -> host.openResponseInBrowser(table, first), null),
                    host.canOpenInBrowser());
        }
        JMenu inBrowser = sub("Request in browser");
        gate(addK(inBrowser, "In original session", null, () -> host.openRequestInBrowser(table, first), null),
                host.canOpenInBrowser());
        gate(addK(inBrowser, "In current browser session", null, () -> host.openRequestInBrowser(table, first), null),
                host.canOpenInBrowser());
        if (!host.canOpenInBrowser()) {
            inBrowser.setEnabled(false);
            inBrowser.setToolTipText(host.unavailableReason());
        }
        menu.add(inBrowser);

        menu.addSeparator();
        JMenu ext = host.extensionMenu(table, sel);
        if (ext != null) menu.add(ext);
        JMenu eng = host.engagementMenu(table, first);
        if (eng != null) {
            menu.add(eng);
        } else {
            JMenu disabledEng = sub("Engagement tools");
            disabledEng.setEnabled(false);
            disabledEng.setToolTipText(host.unavailableReason());
            menu.add(disabledEng);
        }

        menu.addSeparator();
        gate(addK(menu, "Add notes", null, () -> {
            if (!host.canMutateAnnotations()) {
                host.setNotes(first, "");
                return;
            }
            String v = JOptionPane.showInputDialog(table, "Notes:", first.notes());
            if (v != null) {
                host.setNotes(first, v);
                if (refreshCallback != null) refreshCallback.run();
            }
        }, Glyphs.note(17, Theme.TEXT)), host.canMutateAnnotations());

        JMenu highlight = sub("Highlight");
        String hostText = Untrusted.text(first.service() == null ? first.origin() : first.service().host());
        for (String[] c : new String[][] {
                {"", "none"}, {"#ff6b6b", "red"}, {"#ffa94d", "orange"}, {"#ffe066", "yellow"}, {"#8ce99a", "green"},
                {"#66d9e8", "cyan"}, {"#74c0fc", "blue"}, {"#faa2c1", "pink"}, {"#e599f7", "magenta"}, {"#ced4da", "grey"}}) {
            JMenuItem mi = new JMenuItem(hostText);
            mi.setFont(Ui.PLAIN);
            if (!c[0].isEmpty()) { mi.setOpaque(true); mi.setBackground(Color.decode(c[0])); }
            else mi.setBorder(BorderFactory.createDashedBorder(Theme.BORDER));
            mi.addActionListener(e -> {
                host.setHighlight(sel, c[1].equals("none") ? "" : c[1]);
                if (refreshCallback != null) refreshCallback.run();
            });
            gate(mi, host.canMutateAnnotations());
            highlight.add(mi);
        }
        if (!host.canMutateAnnotations()) {
            highlight.setEnabled(false);
            highlight.setToolTipText(host.unavailableReason());
        }
        menu.add(highlight);

        if (host.isFullHistoryTable()) {
            menu.addSeparator();
            gate(addK(menu, single ? "Delete item" : "Delete selected items", null, () -> {
                host.removeItems(sel);
                if (refreshCallback != null) refreshCallback.run();
            }, Glyphs.trash(17, Theme.TEXT)), host.canMutateHistory());
            menu.addSeparator();
            gate(addK(menu, "Clear history", null, () -> {
                if (!host.canMutateHistory() || JOptionPane.showConfirmDialog(table, "Clear the entire history?",
                        "Clear history", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.OK_OPTION) {
                    host.clearHistory();
                    if (refreshCallback != null) refreshCallback.run();
                }
            }, null), host.canMutateHistory());
            menu.addSeparator();
            gate(addK(menu, "Show new history window", null, () -> host.openNewHistoryWindow(table), null),
                    host.canOpenNewHistoryWindow());
        }

        menu.addSeparator();
        addK(menu, single ? "Copy URL" : "Copy selected URLs", null, () -> {
            StringBuilder sb = new StringBuilder();
            for (HttpRecord rec : sel) sb.append(rec.url()).append('\n');
            HttpClipboard.clip(sb.toString().trim());
        }, Glyphs.copy(17, Theme.TEXT));
        JMenuItem curl = addK(menu, "Copy as curl command (bash)", null,
                () -> HttpClipboard.clip(HttpClipboard.curl(first.service(), first.request())), Glyphs.copy(17, Theme.TEXT));
        curl.setEnabled(host.canCopyRichActions() && first.request() != null);
        if (first.hasResponse()) {
            JMenuItem links = addK(menu, "Copy links in response", null,
                    () -> HttpClipboard.clip(HttpClipboard.linksIn(first.response(), first.url())), Glyphs.copy(17, Theme.TEXT));
            links.setEnabled(host.canCopyRichActions());
        }
        gate(addK(menu, single ? "Save item" : "Save selected items", null,
                () -> host.saveItems(table, sel), Glyphs.save(17, Theme.TEXT)), host.canSaveItems());

        menu.addSeparator();
        gate(addK(menu, "Add to site map", null, () -> host.addToSiteMap(sel), Glyphs.siteMap(17, Theme.TEXT)),
                host.canAddToSiteMap());
        menu.addSeparator();
        gate(addK(menu, "Proxy history documentation", null, () -> host.openDocs(table), null), host.canOpenDocs());
        return menu;
    }

    private void gate(JMenuItem mi, boolean allowed) {
        mi.setEnabled(allowed);
        if (!allowed) mi.setToolTipText(host.unavailableReason());
    }

    private static JMenu sub(String text) {
        JMenu m = new JMenu(text);
        m.setFont(Ui.PLAIN);
        return m;
    }

    private JMenuItem addK(JComponent menu, String label, String hotkey, Runnable action, Icon mark) {
        JMenuItem mi = mark == null ? new JMenuItem(label) : new GutterMenuItem(label, mark);
        mi.setFont(Ui.PLAIN);
        KeyStroke stroke = host.hotkeyFor(label, hotkey);
        if (stroke != null) mi.setAccelerator(stroke);
        mi.addActionListener(e -> action.run());
        menu.add(mi);
        return mi;
    }

    private static String capitalise(String s) {
        return s == null || s.isEmpty() ? "" : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static Adapter proxyAdapter(ProxyHost h) {
        return new Adapter() {
            @Override public String unavailableReason() { return h.unavailableReason(); }
            @Override public boolean isInScope(HttpRecord first) { return h.isInScope(first); }
            @Override public boolean canMutateScope() { return h.canMutateScope(); }
            @Override public void includeInScope(List<HttpRecord> items) { h.includeInScope(items); }
            @Override public void removeFromScope(HttpRecord item) { h.removeFromScope(item); }
            @Override public boolean canScan() { return h.canScan(); }
            @Override public void scan(List<HttpRecord> items, boolean active) { h.scan(items, active); }
            @Override public boolean canSendToRepeater() { return h.canSendToRepeater(); }
            @Override public void sendToRepeater(HttpRecord item) { h.sendToRepeater(item); }
            @Override public List<String> extraSendSinks() { return h.extraSendSinks(); }
            @Override public boolean sinkTakesSingleItem(String sink) { return h.sinkTakesSingleItem(sink); }
            @Override public void sendToSink(String s, List<HttpRecord> items, boolean reqOnly, boolean respOnly) {
                h.sendToSink(s, items, reqOnly, respOnly);
            }
            @Override public boolean isEngagementSink(String sink) { return h.isEngagementSink(sink); }
            @Override public String engagementLabel(String sink) { return h.engagementLabel(sink); }
            @Override public boolean canRecordIssues() { return h.canRecordIssues(); }
            @Override public void createIssue(Component a, HttpRecord i) { h.createIssue(a, i); }
            @Override public void addToExistingIssue(Component a, HttpRecord i) { h.addToExistingIssue(a, i); }
            @Override public boolean canOpenInBrowser() { return h.canOpenInBrowser(); }
            @Override public void openResponseInBrowser(Component a, HttpRecord i) { h.openResponseInBrowser(a, i); }
            @Override public void openRequestInBrowser(Component a, HttpRecord i) { h.openRequestInBrowser(a, i); }
            @Override public JMenu extensionMenu(Component a, List<HttpRecord> sel) { return h.extensionMenu(a, sel); }
            @Override public JMenu engagementMenu(Component a, HttpRecord f) { return h.engagementMenu(a, f); }
            @Override public boolean canMutateAnnotations() { return h.canMutateAnnotations(); }
            @Override public void setNotes(HttpRecord item, String notes) { h.setNotes(item, notes); }
            @Override public void setHighlight(List<HttpRecord> items, String c) { h.setHighlight(items, c); }
            @Override public boolean isFullHistoryTable() { return true; }
            @Override public boolean canMutateHistory() { return h.canMutateHistory(); }
            @Override public void removeItems(List<HttpRecord> items) { h.removeItems(items); }
            @Override public void clearHistory() { h.clearHistory(); }
            @Override public boolean canOpenNewHistoryWindow() { return h.canOpenNewHistoryWindow(); }
            @Override public void openNewHistoryWindow(Component a) { h.openNewHistoryWindow(a); }
            @Override public boolean canCopyRichActions() { return h.canCopyRichActions(); }
            @Override public boolean canSaveItems() { return h.canSaveItems(); }
            @Override public void saveItems(Component a, List<HttpRecord> items) { h.saveItems(a, items); }
            @Override public boolean canAddToSiteMap() { return h.canAddToSiteMap(); }
            @Override public void addToSiteMap(List<HttpRecord> items) { h.addToSiteMap(items); }
            @Override public boolean canOpenDocs() { return h.canOpenDocs(); }
            @Override public void openDocs(Component a) { h.openDocs(a); }
            @Override public KeyStroke hotkeyFor(String label, String fb) { return h.hotkeyFor(label, fb); }
            @Override public void installHotkeys(JTable t, java.util.function.Supplier<JPopupMenu> m) { h.installTableHotkeys(t, m); }
        };
    }

    private static Adapter targetAdapter(TargetHost h) {
        return new Adapter() {
            @Override public String unavailableReason() { return h.unavailableReason(); }
            @Override public boolean isInScope(HttpRecord first) { return h.isInScope(first); }
            @Override public boolean canMutateScope() { return h.canMutateScope(); }
            @Override public void includeInScope(List<HttpRecord> items) {
                for (HttpRecord r : items) h.includeInScope(r.origin(), r.path(), false);
            }
            @Override public void removeFromScope(HttpRecord item) { h.removeFromScope(item.origin(), item.path(), false); }
            @Override public boolean canScan() { return h.canScan(); }
            @Override public void scan(List<HttpRecord> items, boolean active) { h.scanRecords(items, active); }
            @Override public boolean canSendToRepeater() { return h.canSendToRepeater(); }
            @Override public void sendToRepeater(HttpRecord item) { h.sendToRepeater(item); }
            @Override public List<String> extraSendSinks() { return h.extraSendSinks(); }
            @Override public boolean sinkTakesSingleItem(String sink) { return false; }
            @Override public void sendToSink(String s, List<HttpRecord> items, boolean reqOnly, boolean respOnly) {
                for (HttpRecord r : items) h.sendToSink(s, r);
            }
            @Override public boolean isEngagementSink(String sink) { return false; }
            @Override public String engagementLabel(String sink) { return sink; }
            @Override public boolean canRecordIssues() { return h.canRecordIssues(); }
            @Override public void createIssue(Component a, HttpRecord i) { h.recordIssue(a, i); }
            @Override public void addToExistingIssue(Component a, HttpRecord i) { h.attachIssue(a, i); }
            @Override public boolean canOpenInBrowser() { return h.canOpenInBrowser(); }
            @Override public void openResponseInBrowser(Component a, HttpRecord i) { h.openResponseInBrowser(a, i); }
            @Override public void openRequestInBrowser(Component a, HttpRecord i) { h.openRequestInBrowser(a, i); }
            @Override public JMenu extensionMenu(Component a, List<HttpRecord> sel) { return h.extensionMenu(a, sel); }
            @Override public JMenu engagementMenu(Component a, HttpRecord f) { return h.engagementMenu(a, f, true); }
            @Override public boolean canMutateAnnotations() { return false; }
            @Override public void setNotes(HttpRecord item, String notes) { throw new SecurityException("Notes mutation unavailable"); }
            @Override public void setHighlight(List<HttpRecord> items, String c) { throw new SecurityException("Highlight mutation unavailable"); }
            @Override public boolean isFullHistoryTable() { return false; }
            @Override public boolean canMutateHistory() { return false; }
            @Override public void removeItems(List<HttpRecord> items) { throw new SecurityException("History deletion unavailable"); }
            @Override public void clearHistory() { throw new SecurityException("History clearing unavailable"); }
            @Override public boolean canOpenNewHistoryWindow() { return false; }
            @Override public void openNewHistoryWindow(Component a) { throw new SecurityException("Detached history window unavailable"); }
            @Override public boolean canCopyRichActions() { return h.canCopyRichActions(); }
            @Override public boolean canSaveItems() { return h.canSaveItems(); }
            @Override public void saveItems(Component a, List<HttpRecord> items) { h.saveItems(a, items); }
            @Override public boolean canAddToSiteMap() { return false; }
            @Override public void addToSiteMap(List<HttpRecord> items) { throw new SecurityException("Site map promotion unavailable"); }
            @Override public boolean canOpenDocs() { return h.canOpenDocs(); }
            @Override public void openDocs(Component a) { h.openDocs(a); }
            @Override public KeyStroke hotkeyFor(String label, String fb) { return null; }
            @Override public void installHotkeys(JTable t, java.util.function.Supplier<JPopupMenu> m) {}
        };
    }
}
