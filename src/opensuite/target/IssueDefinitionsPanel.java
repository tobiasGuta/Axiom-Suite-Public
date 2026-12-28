package opensuite.target;

import opensuite.core.Issue;
import opensuite.analysis.api.PassiveRule;
import opensuite.ui.Theme;
import opensuite.ui.Ui;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/** Native passive rule catalogue for the current project. */
public class IssueDefinitionsPanel extends JPanel {


    private final Model model = new Model();
    private final JTextPane detail = new JTextPane();
    private final Supplier<List<Issue>> raised;
    private JTable table;
    private final Supplier<List<PassiveRule>> rules;

    public IssueDefinitionsPanel() { this(List::of, List::of); }

    /** @param raised the issues found so far; a rule's typical severity is the highest it has actually been raised at */
    public IssueDefinitionsPanel(Supplier<List<Issue>> raised, Supplier<List<PassiveRule>> rules) {
        super(new BorderLayout());
        this.rules = rules;
        this.raised = raised == null ? List::of : raised;
        setBackground(Theme.BG);

        JLabel title = Ui.heading("Issue definitions");
        JLabel note = Ui.label("Passive rules registered for this project.");
        note.setForeground(Theme.TEXT);
        JPanel head = new JPanel(null) {
            @Override public Dimension getPreferredSize() { return new Dimension(400, 69); }
            @Override public void doLayout() {
                title.setBounds(10, 8, 400, Ui.tall(22));
                note.setBounds(10, 37, Math.max(0, getWidth() - 20), 18);
            }
        };
        head.setOpaque(false);
        head.add(title);
        head.add(note);

        table = new JTable(model);
        Ui.styleTable(table);
        Ui.exactWidths(table, 307, 100, 190);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        javax.swing.table.TableRowSorter<Model> sorter = new opensuite.ui.NumberSorter<>(model);
        // Severities sort by weight.
        sorter.setComparator(1, java.util.Comparator.comparingInt(IssueDefinitionsPanel::weight));
        sorter.setComparator(2, String.CASE_INSENSITIVE_ORDER);
        sorter.setSortKeys(List.of(new RowSorter.SortKey(2, SortOrder.ASCENDING)));
        table.setRowSorter(sorter);
        table.getSelectionModel().addListSelectionListener(e -> showDetail());

        detail.setEditorKit(Theme.htmlKit());
        detail.setEditable(false);
        detail.setFont(Ui.PLAIN);
        detail.setBorder(Ui.pad(8, 14, 8, 13));
        detail.setBackground(Theme.BG);
        detail.setForeground(Theme.TEXT);
        detail.addHyperlinkListener(e -> {
            if (e.getEventType() == javax.swing.event.HyperlinkEvent.EventType.ACTIVATED && e.getURL() != null)
                opensuite.ui.AboutDialog.open(e.getURL().toString());
        });

        JScrollPane left = Ui.scroll(table), right = Ui.scroll(detail);
        left.setBorder(BorderFactory.createEmptyBorder());
        right.setBorder(BorderFactory.createEmptyBorder());
        left.setMinimumSize(new Dimension(120, 60));
        left.getVerticalScrollBar().setPreferredSize(new Dimension(8, 0));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right) {
            @Override public void updateUI() {
                setUI(new javax.swing.plaf.basic.BasicSplitPaneUI() {
                    @Override public javax.swing.plaf.basic.BasicSplitPaneDivider createDefaultDivider() {
                        return new javax.swing.plaf.basic.BasicSplitPaneDivider(this) {
                            // Three hairlines down its length mark this divider.
                            @Override public void paint(Graphics g) {
                                g.setColor(Theme.BG);
                                g.fillRect(0, 0, getWidth(), getHeight());
                                g.setColor(Theme.BORDER);
                                for (int x : new int[]{ 2, 5, 8 }) g.fillRect(x, 0, 1, getHeight());
                            }
                        };
                    }
                });
                setDividerSize(10);
                setBorder(BorderFactory.createEmptyBorder());
            }
        };
        split.setContinuousLayout(true);
        split.setDividerLocation(514);

        JPanel body = new JPanel(new BorderLayout());
        body.setOpaque(false);
        body.setBorder(BorderFactory.createCompoundBorder(Ui.pad(0, 10, 10, 10), BorderFactory.createMatteBorder(1, 1, 1, 1, Theme.BORDER)));
        body.add(split, BorderLayout.CENTER);

        add(head, BorderLayout.NORTH);
        add(body, BorderLayout.CENTER);

        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) != 0
                    && isShowing()) load();
        });
    }

    private void load() {
        var defs = new ArrayList<Def>();
        for (var rule : rules.get())
            defs.add(new Def(rule.name(), "passive", rule.id(), "", ""));
        model.set(defs, raised.get());
        if (table.getRowCount() > 0) table.setRowSelectionInterval(0, 0);
    }

    private Def selected() {
        int r = table.getSelectedRow();
        return r < 0 ? null : model.at(table.convertRowIndexToModel(r));
    }

    private void showDetail() {
        Def d = selected();
        if (d == null) { detail.setText(""); return; }
        detail.setText(describe(d, model.severityOf(d)));
        detail.setCaretPosition(0);
    }

    private static final int TITLE_GAP = 5, FIRST_GAP = 15, HEAD_GAP = 18, TEXT_GAP = 6;

    /** The definition as the right-hand pane shows it, with its headings in order. */
    static String describe(Def d, String severity) {
        // Spacing: heading, then its text 27px on, the next heading 40px after that.
        String h = "<p style='margin:" + HEAD_GAP + "px 0 0 0'><b>", t = "<p style='margin:" + TEXT_GAP + "px 0 0 0'>", l = "<ul style='margin:" + TEXT_GAP + "px 0 0 18px;padding:0'>";
        StringBuilder b = new StringBuilder("<html><body style='font-family:sans-serif;font-size:10px;margin:0'>");
        b.append("<p style='font-size:11px;margin:" + TITLE_GAP + "px 0 0 0'><b>").append(esc(d.name)).append("</b></p>");
        b.append("<p style='margin:" + FIRST_GAP + "px 0 0 0'><b>").append("Description</b></p>").append(t)
         .append("A passive scan rule reviews captured traffic without sending additional requests.")
         .append("</p>");
        if (number(d.cwe) > 0 || number(d.wasc) > 0) {
            b.append(h).append("Vulnerability classifications</b></p>").append(l);
            if (number(d.cwe) > 0) b.append("<li><a href='https://cwe.mitre.org/data/definitions/").append(number(d.cwe)).append(".html'>CWE-").append(number(d.cwe)).append("</a></li>");
            if (number(d.wasc) > 0) b.append("<li>WASC-").append(number(d.wasc)).append("</li>");
            b.append("</ul>");
        }
        b.append(h).append("Typical severity</b></p>").append(t).append(esc(severity)).append("</p>");
        b.append(h).append("Rule ID</b></p>").append(t).append(esc(d.id)).append("</p>");
        return b.append("</body></html>").toString();
    }

    /** Highest observed severity, with numeric IDs supported for historical records. */
    static String typicalSeverity(String id, List<Issue> raised) {
        long want = number(id);
        Issue.Severity top = null;
        if (id != null && !id.isBlank() && raised != null) for (Issue i : raised) {
            if ((id.equals(i.ruleId()) || (want > 0 && i.moduleId() == want)) && (top == null || i.severity().ordinal() < top.ordinal())) top = i.severity();
        }
        return top == null ? "Varies" : top.label();
    }

    static long number(String s) {
        try { return s == null ? -1 : Long.parseLong(s.trim()); } catch (NumberFormatException e) { return -1; }
    }

    /** Heavier first: High, Medium, Low, Information, then rules with nothing to go on. */
    static int weight(String severity) {
        for (Issue.Severity s : Issue.Severity.values()) if (s.label().equalsIgnoreCase(severity)) return s.ordinal();
        return Issue.Severity.values().length;
    }

    private static String nz(String s) { return s == null ? "" : s; }
    private static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    record Def(String name, String type, String id, String cwe, String wasc) {}

    private static final class Model extends AbstractTableModel {
        private final String[] cols = {"Name", "Typical severity", "Rule ID"};
        private List<Def> rows = new ArrayList<>();
        private List<Issue> seen = List.of();
        void set(List<Def> d, List<Issue> raised) { rows = d; seen = raised == null ? List.of() : raised; fireTableDataChanged(); }
        Def at(int r) { return r >= 0 && r < rows.size() ? rows.get(r) : null; }
        String severityOf(Def d) { return typicalSeverity(d.id, seen); }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return String.class; }
        @Override public Object getValueAt(int r, int c) {
            Def d = rows.get(r);
            return switch (c) { case 0 -> d.name; case 1 -> severityOf(d); default -> d.id; };
        }
    }
}
