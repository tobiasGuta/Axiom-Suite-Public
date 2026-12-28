package opensuite.scanner;

import opensuite.analysis.DefaultPassiveRules;
import static opensuite.analysis.AnalysisStats.percent;
import opensuite.analysis.PassiveEngine;
import opensuite.analysis.PassiveProfile;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.RuleLibrary;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.ui.Theme;
import opensuite.ui.Ui;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The passive scan-rule tab.
 */
public class ScannerTool implements ToolModule {


    private SuiteContext ctx;
    private PassiveRuleRegistry boundNativeRegistry;
    private Runnable boundNativeListener;

    @Override public String name() { return "scanner"; }
    @Override public boolean alwaysTabbed() { return true; }

    @Override public void init(SuiteContext ctx) { this.ctx = ctx; }

    @Override public void shutdown() {
        unbindNativeListener();
    }

    private void unbindNativeListener() {
        if (boundNativeRegistry != null && boundNativeListener != null) {
            boundNativeRegistry.removeChangeListener(boundNativeListener);
        }
        boundNativeRegistry = null;
        boundNativeListener = null;
    }

    @Override public Tab[] tabs() {
        return new Tab[]{
            new Tab("native passive", buildNativeRules()),
        };
    }

    private JComponent buildNativeRules() {
        PassiveEngine engine = ctx == null ? null : ctx.passiveEngine();
        PassiveRuleRegistry registry;
        if (engine != null) {
            registry = engine.registry();
        } else {
            registry = DefaultPassiveRules.createDefaultRegistry();
            if (ctx != null) registry.bindSettings(ctx.settings());
        }

        List<PassiveRule> allRules = new ArrayList<>(registry.rules());
        JLabel nativeSummary = Ui.label("");
        JTextField nativeFilter = Ui.field("");
        String[] profileIds = { PassiveProfile.PENTEST, PassiveProfile.COMPLIANCE, PassiveProfile.CUSTOM };
        String[] profileLabels = {
                PassiveProfile.label(PassiveProfile.PENTEST),
                PassiveProfile.label(PassiveProfile.COMPLIANCE),
                PassiveProfile.label(PassiveProfile.CUSTOM)
        };
        JComboBox<String> profileBox = Ui.combo(profileLabels);
        boolean[] updatingProfile = { false };

        Runnable syncProfileBox = () -> {
            updatingProfile[0] = true;
            try {
                String cur = PassiveProfile.normalize(registry.profile());
                int idx = PassiveProfile.COMPLIANCE.equals(cur) ? 1 : (PassiveProfile.CUSTOM.equals(cur) ? 2 : 0);
                profileBox.setSelectedIndex(idx);
            } finally {
                updatingProfile[0] = false;
            }
        };
        syncProfileBox.run();

        AbstractTableModel nativeModel = new AbstractTableModel() {
            private final String[] cols = {"Enabled", "ID", "Rule", "Kind", "Category", "Severity", "Source"};
            @Override public int getRowCount() { return allRules.size(); }
            @Override public int getColumnCount() { return cols.length; }
            @Override public String getColumnName(int c) { return cols[c]; }
            @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }
            @Override public boolean isCellEditable(int r, int c) { return c == 0; }
            @Override public Object getValueAt(int r, int c) {
                PassiveRule rule = allRules.get(r);
                return switch (c) {
                    case 0 -> registry.isEnabled(rule.id());
                    case 1 -> rule.id();
                    case 2 -> rule.name();
                    case 3 -> rule.variesByEvidence() ? "Mixed" : switch (rule.kind()) {
                        case "LEAD" -> "Lead";
                        case "INVENTORY" -> "Inventory";
                        case "HYGIENE" -> "Hygiene";
                        default -> "Finding";
                    };
                    case 4 -> rule.category();
                    case 5 -> rule.variesByEvidence() ? "By evidence" : rule.defaultSeverity().label();
                    default -> rule.ruleSource();
                };
            }
            @Override public void setValueAt(Object v, int r, int c) {
                if (c != 0 || !(v instanceof Boolean on)) return;
                PassiveRule rule = allRules.get(r);
                registry.setEnabled(rule.id(), on);
                if (ctx != null) registry.saveToSettings(ctx.settings());
                syncProfileBox.run();
                fireTableRowsUpdated(r, r);
                nativeSummary.setText(registry.enabledCount() + " of " + allRules.size() + " native rules enabled");
            }
        };

        JTable nativeTable = new JTable(nativeModel);
        Ui.styleTable(nativeTable);
        nativeTable.setRowHeight(Math.max(nativeTable.getRowHeight(), 20));
        TableRowSorter<AbstractTableModel> nativeSorter = new opensuite.ui.NumberSorter<>(nativeModel);
        nativeTable.setRowSorter(nativeSorter);
        nativeTable.getColumnModel().getColumn(0).setCellEditor(new DefaultCellEditor(new JCheckBox()));
        DefaultTableCellRenderer nativeDim = new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v,
                    boolean sel, boolean focus, int row, int col) {
                Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                boolean on = registry.isEnabled(allRules.get(t.convertRowIndexToModel(row)).id());
                if (!sel) c.setForeground(on ? Theme.TEXT : Theme.MUTED);
                return c;
            }
        };
        for (int col : new int[]{1, 2, 3, 4, 5, 6}) nativeTable.getColumnModel().getColumn(col).setCellRenderer(nativeDim);
        Ui.distributeWidths(nativeTable, 55, 155, 250, 68, 120, 72, 70);

        Runnable updateSummary = () -> {
            int shown = nativeTable.getRowCount();
            nativeSummary.setText(registry.enabledCount() + " of " + allRules.size() + " native rules enabled"
                    + (shown != allRules.size() ? ", " + shown + " shown" : ""));
        };
        Runnable applyNativeFilter = () -> {
            String q = nativeFilter.getText().trim().toLowerCase(Locale.ROOT);
            if (q.isEmpty()) {
                nativeSorter.setRowFilter(null);
            } else {
                nativeSorter.setRowFilter(new RowFilter<>() {
                    @Override public boolean include(Entry<? extends AbstractTableModel, ? extends Integer> e) {
                        PassiveRule r = allRules.get(e.getIdentifier());
                        return r.id().toLowerCase(Locale.ROOT).contains(q)
                                || r.name().toLowerCase(Locale.ROOT).contains(q)
                                || r.kind().toLowerCase(Locale.ROOT).contains(q)
                                || r.category().toLowerCase(Locale.ROOT).contains(q)
                                || r.ruleSource().toLowerCase(Locale.ROOT).contains(q);
                    }
                });
            }
            updateSummary.run();
        };
        nativeFilter.getDocument().addDocumentListener(new SimpleDoc(applyNativeFilter));
        updateSummary.run();

        profileBox.addActionListener(e -> {
            if (updatingProfile[0]) return;
            int idx = profileBox.getSelectedIndex();
            if (idx < 0 || idx >= profileIds.length) return;
            String picked = profileIds[idx];
            registry.applyProfile(picked);
            if (ctx != null) registry.saveToSettings(ctx.settings());
            nativeModel.fireTableDataChanged();
            updateSummary.run();
        });

        JCheckBox inScopeOnly = Ui.check("Only analyze defined Target Scope",
                ctx != null && ctx.settings().getBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, false));
        inScopeOnly.setToolTipText("When enabled, native passive analysis stays silent until at least one Target Scope include rule is added. Exclude rules are always respected.");
        inScopeOnly.addActionListener(e -> {
            if (ctx != null) ctx.settings().setBool(PassiveProfile.SETTING_IN_SCOPE_ONLY, inScopeOnly.isSelected());
        });

        JTextArea note = Ui.note(
            "Axiom Suite's " + DefaultPassiveRules.builtinRuleCount() + " built-in native passive rules run automatically in-process on "
            + "in-scope Proxy, Repeater, and Content Discovery traffic. "
            + "The default Pentest (High-Signal) profile disables repetitive hygiene/header rules while keeping "
            + "high-confidence Findings and pentester Leads active.");
        note.setBorder(Ui.pad(8, 10, 4, 10));

        JPanel profileRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        profileRow.setOpaque(false);
        profileRow.add(Ui.label("Profile:"));
        profileRow.add(profileBox);
        JButton resetPentest = Ui.button("Reset to Pentest", "Restore the default Pentest (High-Signal) profile");
        profileRow.add(resetPentest);
        if (engine != null) {
            JButton stats = Ui.button("Rule statistics", "Activity since the project was opened");
            stats.addActionListener(e -> showStats(stats, engine));
            profileRow.add(stats);
        }

        JPanel scopeRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        scopeRow.setOpaque(false);
        scopeRow.add(inScopeOnly);


        JPanel filterRow = new JPanel(new BorderLayout(8, 0));
        filterRow.setOpaque(false);
        filterRow.setBorder(Ui.pad(4, 10, 6, 10));
        JButton clearNative = Ui.button("Clear", "Clear the native rule filter");
        clearNative.addActionListener(e -> { nativeFilter.setText(""); applyNativeFilter.run(); });
        filterRow.add(Ui.row(Ui.label("Filter:"), nativeFilter, clearNative), BorderLayout.WEST);
        filterRow.add(nativeSummary, BorderLayout.EAST);

        JPanel head = new JPanel();
        head.setLayout(new BoxLayout(head, BoxLayout.Y_AXIS));
        head.setOpaque(false);
        for (JComponent c : new JComponent[]{ note, profileRow, scopeRow, filterRow }) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            head.add(c);
        }

        JButton enVis = Ui.button("Enable visible", "Enable all native rules matching the filter");
        JButton disVis = Ui.button("Disable visible", "Disable all native rules matching the filter");
        JButton reloadRules = Ui.button("Reload rules", "Reload bundled and user JSON rules from ~/.opensuite/rules");
        JButton openRulesDir = Ui.button("Rules folder", "Open ~/.opensuite/rules to add or edit custom JSON rules");

        unbindNativeListener();
        Runnable registryRefresh = () -> SwingUtilities.invokeLater(() -> {
            List<PassiveRule> fresh = new ArrayList<>(registry.rules());
            allRules.clear();
            allRules.addAll(fresh);
            syncProfileBox.run();
            nativeModel.fireTableDataChanged();
            updateSummary.run();
        });
        registry.addChangeListener(registryRefresh);
        boundNativeRegistry = registry;
        boundNativeListener = registryRefresh;

        JButton edit = Ui.primaryButton("ACheck", "Write and test local passive rules");
        edit.setText("ACheck");
        edit.addActionListener(e -> new ACheckDialog(edit, ctx, registry).setVisible(true));
        JButton rollback = Ui.button("Roll back", "Review the previous approved rule set");
        var dirPath = opensuite.analysis.declarative.DeclarativeRuleLoader.defaultUserRulesDir();
        List<JButton> actions = List.of(edit, reloadRules, rollback);
        reloadRules.addActionListener(e -> review(reloadRules, registry, actions, () -> RuleLibrary.reload(dirPath)));
        rollback.addActionListener(e -> review(rollback, registry, actions, () -> RuleLibrary.rollback(dirPath)));
        openRulesDir.addActionListener(e -> {
            java.nio.file.Path dir = opensuite.analysis.declarative.DeclarativeRuleLoader.defaultUserRulesDir();
            try {
                java.nio.file.Files.createDirectories(dir);
                if (java.awt.Desktop.isDesktopSupported()
                        && java.awt.Desktop.getDesktop().isSupported(java.awt.Desktop.Action.OPEN)) {
                    java.awt.Desktop.getDesktop().open(dir.toFile());
                    return;
                }
            } catch (Exception ignored) {}
            JOptionPane.showMessageDialog(nativeTable,
                    "Custom JSON rule files folder:\n" + dir.toAbsolutePath(),
                    "Rules folder", JOptionPane.INFORMATION_MESSAGE);
        });

        enVis.addActionListener(e -> {
            for (int vr = 0; vr < nativeTable.getRowCount(); vr++) {
                registry.setEnabled(allRules.get(nativeTable.convertRowIndexToModel(vr)).id(), true);
            }
            if (ctx != null) registry.saveToSettings(ctx.settings());
            syncProfileBox.run();
            nativeModel.fireTableDataChanged();
            updateSummary.run();
        });
        disVis.addActionListener(e -> {
            for (int vr = 0; vr < nativeTable.getRowCount(); vr++) {
                registry.setEnabled(allRules.get(nativeTable.convertRowIndexToModel(vr)).id(), false);
            }
            if (ctx != null) registry.saveToSettings(ctx.settings());
            syncProfileBox.run();
            nativeModel.fireTableDataChanged();
            updateSummary.run();
        });
        resetPentest.addActionListener(e -> {
            registry.applyProfile(PassiveProfile.PENTEST);
            if (ctx != null) registry.saveToSettings(ctx.settings());
            syncProfileBox.run();
            nativeModel.fireTableDataChanged();
            updateSummary.run();
        });
        JPanel buttons = new JPanel(new BorderLayout(8, 0));
        buttons.setOpaque(false);
        buttons.setBorder(Ui.pad(4, 10, 8, 10));
        buttons.add(Ui.row(enVis, disVis), BorderLayout.WEST);
        buttons.add(Ui.row(openRulesDir, reloadRules, rollback, edit), BorderLayout.EAST);

        JPanel root = new JPanel(new BorderLayout());
        root.setOpaque(false);
        root.add(head, BorderLayout.NORTH);
        root.add(Ui.scroll(nativeTable), BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);
        return root;
    }

    private void review(Component parent, PassiveRuleRegistry registry, List<JButton> actions,
                        java.util.concurrent.Callable<RuleLibrary.Plan> prepare) {
        actions.forEach(b -> b.setEnabled(false));
        new SwingWorker<RuleLibrary.Plan, Void>() {
            @Override protected RuleLibrary.Plan doInBackground() throws Exception { return prepare.call(); }
            @Override protected void done() {
                try {
                    RuleLibrary.Plan plan = get();
                    if (!parent.isShowing() || !ACheckDialog.confirm(parent, plan)) return;
                    applying = true;
                    new SwingWorker<Void, Void>() {
                        @Override protected Void doInBackground() throws Exception {
                            plan.apply(registry, ctx == null ? null : ctx.settings());
                            return null;
                        }
                        @Override protected void done() {
                            try { get(); }
                            catch (Exception error) { ACheckDialog.message(parent, "Rules unchanged", error.toString(), false); }
                            finally { actions.forEach(b -> b.setEnabled(true)); }
                        }
                    }.execute();
                    return;
                } catch (Exception error) {
                    ACheckDialog.message(parent, "Rules unchanged", error.toString(), false);
                } finally {
                    // The staging worker owns the buttons until the apply worker takes over.
                    if (!applying) actions.forEach(b -> b.setEnabled(true));
                }
            }
            private boolean applying;
        }.execute();
    }

    private void showStats(Component parent, PassiveEngine engine) {
        var stats = engine.stats();
        var decisions = new java.util.HashMap<String, java.util.Map<String, Integer>>();
        for (var issue : ctx.issues()) {
            if (issue.ruleId() != null)
                decisions.computeIfAbsent(issue.ruleId(), id -> new java.util.HashMap<>())
                        .merge(issue.triageState(), 1, Integer::sum);
        }
        String[] columns = {"Rule", "Calls", "Omitted", "Errors", "Late", "Limited", "Added", "Duplicates", "Mean ms",
                "Confirmed", "False positives", "Suppressed", "Confirmed %", "False positive %", "Duplicate %", "Mean allocated KiB"};
        var model = new javax.swing.table.DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int column) { return false; }
            @Override public Class<?> getColumnClass(int col) {
                return col == 0 ? String.class : (col == 8 || col >= 12) ? Double.class : col > 8 ? Integer.class : Long.class;
            }
        };
        for (var rule : engine.registry().rules()) {
            var c = stats.ruleTotals(rule.id());
            var d = decisions.getOrDefault(rule.id(), java.util.Map.of());
            int confirmed = d.getOrDefault("CONFIRMED", 0);
            int rejected = d.getOrDefault("FALSE_POSITIVE", 0);
            int reviewed = confirmed + rejected;
            model.addRow(new Object[]{rule.name(), c.calls(), c.omitted(), c.failures(), c.late(), c.limited(), c.results(),
                    c.duplicates(), Math.round(c.averageMillis() * 1000) / 1000d, confirmed, rejected, d.getOrDefault("SUPPRESSED", 0),
                    percent(confirmed, reviewed), percent(rejected, reviewed), c.duplicatePercent(), c.allocatedKiB()});
        }
        JTable table = new JTable(model);
        Ui.styleTable(table);
        table.setAutoCreateRowSorter(true);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        for (int col = 0; col < columns.length; col++)
            table.getColumnModel().getColumn(col).setPreferredWidth(col == 0 ? 310 :
                    Math.max(80, table.getFontMetrics(table.getFont()).stringWidth(columns[col]) + 36));
        table.setPreferredScrollableViewportSize(new Dimension(Math.min(960, parent.getGraphicsConfiguration()
                .getBounds().width * 3 / 4), table.getRowHeight() * 14));
        JOptionPane.showMessageDialog(parent, new Object[]{
                "Review percentages use confirmed and false positive decisions in this project. Open and suppressed items are excluded.",
                "Session metrics include duplicates as a share of results and memory allocated per call. Blank means no measurement.",
                "Omitted means skipped for binary content. Limited means a rule budget ran out. Late means the exchange deadline passed.",
                Ui.scroll(table)}, "Native rule statistics", JOptionPane.PLAIN_MESSAGE);
    }

    private static final class SimpleDoc implements javax.swing.event.DocumentListener {
        private final Runnable action;
        SimpleDoc(Runnable action) { this.action = action; }
        @Override public void insertUpdate(javax.swing.event.DocumentEvent e)  { action.run(); }
        @Override public void removeUpdate(javax.swing.event.DocumentEvent e)  { action.run(); }
        @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { action.run(); }
    }
}
