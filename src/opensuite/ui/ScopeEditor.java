package opensuite.ui;

import opensuite.core.ProjectOptions;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.util.List;

/**
 * The include and exclude tables of the target scope.
 *
 * <p>By default each table lists URL prefixes, with "include subdomains" on the
 * include side, and Add opens a small prefix dialog.
 * Ticking "Use advanced scope control" shows the same rules as protocol, host,
 * port and file regexes instead, which is where a rule that cannot be said as
 * a prefix is written. The choice is a project setting.
 */
public class ScopeEditor extends JPanel {

    private final SuiteContext ctx;
    private final Scope scope;
    private final String advancedKey;
    private final CardLayout cards = new CardLayout();
    /** As tall as the card on show, not as the taller of the two. */
    private final JPanel body = new JPanel(cards) {
        @Override public Dimension getPreferredSize() {
            for (Component c : getComponents()) if (c.isVisible()) return c.getPreferredSize();
            return super.getPreferredSize();
        }
    };
    private final JCheckBox advanced;
    private final RulePanel simpleInclude, simpleExclude, advancedInclude, advancedExclude;

    public ScopeEditor(SuiteContext ctx, Scope scope) {
        this(ctx, scope, ProjectOptions.SCOPE_ADVANCED, false);
    }

    /**
     * An editor for a scope other than the target's: {@code advancedKey} is the
     * setting that remembers its own "advanced" tick, and with {@code single}
     * there is one table of URLs and nothing to exclude.
     */
    public ScopeEditor(SuiteContext ctx, Scope scope, String advancedKey, boolean single) {
        super();
        this.ctx = ctx;
        this.scope = scope;
        this.advancedKey = advancedKey;
        setLayout(new BorderLayout());
        setOpaque(false);

        advanced = Ui.check("Use advanced scope control", ctx.settings().getBool(advancedKey, false));
        advanced.setToolTipText("edit the rules as protocol, host, port and file regexes");
        advanced.setAlignmentX(LEFT_ALIGNMENT);
        advanced.addActionListener(e -> {
            ctx.settings().setBool(advancedKey, advanced.isSelected());
            showMode();
        });
        advanced.setBorder(Ui.pad(0, 2, 0, 0));
        advanced.setPreferredSize(new Dimension(advanced.getPreferredSize().width + 2, 20));

        simpleInclude = new RulePanel(scope.include(), true, false);
        simpleExclude = new RulePanel(scope.exclude(), false, false);
        advancedInclude = new RulePanel(scope.include(), true, true);
        advancedExclude = new RulePanel(scope.exclude(), false, true);
        body.setOpaque(false);
        body.add(single ? simpleInclude : tables(simpleInclude, simpleExclude), "simple");
        body.add(single ? advancedInclude : tables(advancedInclude, advancedExclude), "advanced");
        add(Sections.column(0, advanced, Sections.gap(20 + Ui.fontGrowth()), body), BorderLayout.CENTER);   // measured: 22 at 13px
        showMode();

        ctx.addScopeListener(() -> SwingUtilities.invokeLater(this::refresh));
        ctx.settings().addListener(k -> {
            if (k == null || advancedKey.equals(k)) SwingUtilities.invokeLater(this::refresh);
        });
    }

    private static JPanel tables(RulePanel include, RulePanel exclude) {
        return Sections.column(0,
                Sections.caption("Include in scope"), Sections.gap(10), include,
                Sections.gap(20),
                Sections.caption("Exclude from scope"), Sections.gap(10), exclude);
    }

    private void showMode() {
        cards.show(body, advanced.isSelected() ? "advanced" : "simple");
        revalidate();
        repaint();
    }

    public void refresh() {
        boolean adv = ctx.settings().getBool(advancedKey, false);
        if (advanced.isSelected() != adv) {
            advanced.setSelected(adv);
            showMode();
        }
        for (RulePanel p : new RulePanel[]{simpleInclude, simpleExclude, advancedInclude, advancedExclude}) p.model.fireTableDataChanged();
        repaint();
    }

    /**
     * The prefix dialog: "Specify a prefix for URLs you want to match", a
     * prefix field, "Include subdomains" on the include side, Paste URL, OK and
     * Cancel. Returns the rule, or null when cancelled or not a URL.
     */
    public static Scope.Rule prefixDialog(Component parent, boolean include, Scope.Rule editing) {
        String title = (editing == null ? "Add to " : "Edit ") + (include ? "include" : "exclude") + " scope";
        JTextField prefix = Ui.field(editing == null ? "" : editing.prefix);
        JCheckBox subdomains = Ui.check("Include subdomains", editing != null && editing.subdomains);
        JButton paste = Ui.button("Paste URL", "fill the prefix from the clipboard");
        paste.addActionListener(e -> {
            try {
                Object t = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                        .getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                if (t != null) prefix.setText(String.valueOf(t).trim());
            } catch (Exception ignore) {}
        });

        JPanel form = new JPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setBorder(Ui.pad(12, 16, 8, 16));
        JLabel lead = Ui.label("Specify a prefix for URLs you want to match.");
        lead.setAlignmentX(LEFT_ALIGNMENT);
        form.add(lead);
        form.add(Box.createVerticalStrut(12));
        JPanel row = Ui.form("Prefix:", prefix);
        row.setAlignmentX(LEFT_ALIGNMENT);
        form.add(row);
        form.add(Box.createVerticalStrut(10));
        subdomains.setAlignmentX(LEFT_ALIGNMENT);
        form.add(subdomains);
        form.add(Box.createVerticalStrut(12));
        JPanel pasteRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        pasteRow.setOpaque(false);
        pasteRow.add(paste);
        pasteRow.setAlignmentX(LEFT_ALIGNMENT);
        form.add(pasteRow);

        Window owner = parent == null ? null : SwingUtilities.getWindowAncestor(parent);
        final JDialog d = new JDialog(owner, title, Dialog.ModalityType.APPLICATION_MODAL);
        final Scope.Rule[] result = new Scope.Rule[1];
        JButton ok = Ui.primaryButton("OK", "add the prefix");
        JButton cancel = Ui.button("Cancel");
        ok.addActionListener(e -> {
            String p = Scope.normalisePrefix(prefix.getText());
            if (p == null) {
                JOptionPane.showMessageDialog(d, "Enter a valid HTTP/HTTPS URL prefix such as https://example.com/app.",
                        title, JOptionPane.WARNING_MESSAGE);
                return;
            }
            Scope.Rule candidate = Scope.Rule.prefix(p, subdomains.isSelected());
            java.util.List<String> errs = candidate == null ? java.util.List.of("Invalid prefix rule") : candidate.validate(include);
            if (!errs.isEmpty()) {
                JOptionPane.showMessageDialog(d, String.join("\n", errs), title, JOptionPane.WARNING_MESSAGE);
                return;
            }
            Scope.Rule r = editing == null ? new Scope.Rule() : editing;
            r.prefix = p;
            r.subdomains = subdomains.isSelected();
            r.enabled = editing == null || editing.enabled;
            result[0] = r;
            d.dispose();
        });
        cancel.addActionListener(e -> d.dispose());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 6));
        buttons.add(ok); buttons.add(cancel);
        JPanel root = new JPanel(new BorderLayout());
        root.add(form, BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);
        d.setContentPane(root);
        d.getRootPane().setDefaultButton(ok);
        d.getRootPane().registerKeyboardAction(e -> d.dispose(),
                KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        d.pack();
        d.setLocationRelativeTo(owner);
        d.setVisible(true);
        return result[0];
    }

    private class RulePanel extends JPanel {
        private final List<Scope.Rule> rules;
        private final boolean include;
        private final boolean advancedMode;
        private final Model model;
        private final JTable table;
        private final JButton addBtn = Ui.button("Add", "add the item");

        RulePanel(List<Scope.Rule> rules, boolean include, boolean advancedMode) {
            super(new BorderLayout(0, 5));
            setOpaque(false);
            this.rules = rules;
            this.include = include;
            this.advancedMode = advancedMode;
            this.model = new Model();
            this.table = new JTable(model);
            Ui.styleTable(table);
            // 540px in all: Enabled 60 and Include subdomains 120, the rest to the prefix.
            if (advancedMode) Ui.exactWidths(table, 60, 80, 190, 60, 150);
            else Ui.exactWidths(table, 60, 358, 120);

            JButton edit = Ui.button("Edit", "edit the selected item");
            JButton remove = Ui.button("Remove", "remove the selected item");
            JButton pasteUrl = Ui.button("Paste URL", "add the URL on the clipboard as an item");
            JButton load = Ui.button("Load ...", "add every URL listed in a file, one per line");
            // Ensure button column fits "Paste URL" and "Load ..." without clipping at any font scale.
            JButton[] actionBtns = { addBtn, edit, remove, pasteUrl, load };
            int minNatural = 0;
            for (JButton b : actionBtns) {
                minNatural = Math.max(minNatural, b.getPreferredSize().width);
            }
            Ui.sizedAlike(97, actionBtns);
            int minBtnW = minNatural + 4;
            for (JButton b : actionBtns) {
                Dimension d = b.getPreferredSize();
                if (d.width < minBtnW) {
                    b.setPreferredSize(new Dimension(minBtnW, d.height));
                }
            }
            add(Sections.besideTable(Ui.buttonColumn(addBtn, edit, remove, pasteUrl, load),
                    Sections.withArrow(Ui.scroll(table), 540, 150)), BorderLayout.CENTER);
            pasteUrl.addActionListener(e -> {
                String text;
                try {
                    text = String.valueOf(java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                            .getData(java.awt.datatransfer.DataFlavor.stringFlavor));
                } catch (Exception ex) { text = ""; }
                if (!addUrl(text)) {
                    JOptionPane.showMessageDialog(this, "The clipboard does not contain a URL.",
                            "Paste URL", JOptionPane.INFORMATION_MESSAGE);
                }
            });
            load.addActionListener(e -> {
                JFileChooser fc = new opensuite.ui.FileChooser();
                fc.setDialogTitle("Load URLs");
                if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
                int n = 0;
                try {
                    for (String line : java.nio.file.Files.readAllLines(fc.getSelectedFile().toPath())) {
                        if (addUrl(line)) n++;
                    }
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(this, "Could not read the file: " + ex.getMessage(),
                            "Load URLs", JOptionPane.WARNING_MESSAGE);
                    return;
                }
                if (n == 0) JOptionPane.showMessageDialog(this, "No URLs were found in the file.",
                        "Load URLs", JOptionPane.INFORMATION_MESSAGE);
            });

            addBtn.addActionListener(e -> {
                Scope.Rule r = advancedMode
                        ? AddScopeUrlDialog.show(this, include, null)
                        : prefixDialog(this, include, null);
                if (r == null) return;
                rules.add(r);
                changed();
            });
            edit.addActionListener(e -> editSelected());
            table.addMouseListener(new java.awt.event.MouseAdapter() {
                @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                    if (SwingUtilities.isLeftMouseButton(e) && e.getClickCount() == 2) {
                        int row = table.rowAtPoint(e.getPoint());
                        int col = table.columnAtPoint(e.getPoint());
                        if (row >= 0 && col >= 0 && !table.isCellEditable(row, col)) {
                            table.setRowSelectionInterval(row, row);
                            editSelected();
                        }
                    }
                }
            });
            remove.addActionListener(e -> removeSelected());
        }

        private void editSelected() {
            int i = table.getSelectedRow();
            if (i < 0 || i >= rules.size()) return;
            Scope.Rule r = rules.get(i);
            if (advancedMode) {
                if (AddScopeUrlDialog.show(this, include, r) != null) {
                    changed();
                    if (i < table.getRowCount()) table.setRowSelectionInterval(i, i);
                }
            } else {
                if (!r.isPrefix()) {
                    JOptionPane.showMessageDialog(this,
                            "This rule matches by regex. Select \"Use advanced scope control\" to edit it.",
                            "Edit rule", JOptionPane.INFORMATION_MESSAGE);
                    return;
                }
                if (prefixDialog(this, include, r) != null) {
                    changed();
                    if (i < table.getRowCount()) table.setRowSelectionInterval(i, i);
                }
            }
        }

        /** Turn a URL into a prefix rule and add it. */
        private boolean addUrl(String text) {
            String p = Scope.normalisePrefix(text);
            if (p == null) return false;
            for (Scope.Rule r : rules) if (p.equals(r.prefix)) { r.enabled = true; changed(); return true; }
            rules.add(Scope.Rule.prefix(p, false));
            changed();
            return true;
        }

        private void changed() {
            ScopeEditor.this.refresh();
            ctx.scopeChanged();
        }

        private void removeSelected() {
            int[] sel = table.getSelectedRows();
            for (int i = sel.length - 1; i >= 0; i--) rules.remove(sel[i]);
            ScopeEditor.this.refresh();
            ctx.scopeChanged();
        }

        private class Model extends AbstractTableModel {
            private final String[] advancedCols = {"Enabled", "Protocol", "Host / IP range", "Port", "File"};
            private final String[] includeCols = {"Enabled", "Prefix", "Include subdomains"};
            private String[] cols() { return advancedMode ? advancedCols : includeCols; }
            @Override public int getRowCount() { return rules.size(); }
            @Override public int getColumnCount() { return cols().length; }
            @Override public String getColumnName(int c) { return cols()[c]; }
            @Override public Class<?> getColumnClass(int c) {
                if (c == 0) return Boolean.class;
                if (!advancedMode && c == 2) return Boolean.class;
                return String.class;
            }
            @Override public boolean isCellEditable(int r, int c) {
                if (c == 0) return true;
                return !advancedMode && c == 2 && rules.get(r).isPrefix();
            }

            @Override public Object getValueAt(int r, int c) {
                Scope.Rule x = rules.get(r);
                if (!advancedMode) {
                    return switch (c) {
                        case 0 -> x.enabled;
                        case 1 -> x.describe();
                        default -> x.isPrefix() && x.subdomains;
                    };
                }
                return switch (c) {
                    case 0 -> x.enabled;
                    case 1 -> x.isPrefix() ? "" : x.protocol;
                    case 2 -> x.isPrefix() ? x.prefix + (x.subdomains ? " (and subdomains)" : "") : Scope.display(x.host);
                    case 3 -> x.isPrefix() ? "" : Scope.display(x.port);
                    default -> x.isPrefix() ? "" : Scope.display(x.file);
                };
            }

            @Override public void setValueAt(Object v, int r, int c) {
                if (c == 0) { rules.get(r).enabled = Boolean.TRUE.equals(v); ctx.scopeChanged(); }
                else if (!advancedMode && c == 2) { rules.get(r).subdomains = Boolean.TRUE.equals(v); ctx.scopeChanged(); }
            }
        }
    }
}
