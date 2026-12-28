package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;

import javax.swing.*;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * What can be done with chosen findings, the same wherever they are listed:
 * report them, mark them as false positives or as real again, delete them.
 */
public final class IssueMenu {
    private IssueMenu() {}

    /** Mark what a finding points at: the evidence in the response, the payload and parameter in the request. */
    public static void markEvidence(Issue i, MessageEditor request, MessageEditor response) {
        if (i == null) return;
        if (response != null) response.markIssue(i, false);
        if (request != null) request.markIssue(i, true);
    }

    /** Give a table of findings the menu; {@code at} turns a view row into its finding. */
    public static void install(JTable table, SuiteContext ctx, IntFunction<Issue> at) {
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { pop(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { pop(e); }
            private void pop(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = table.rowAtPoint(e.getPoint());
                if (row < 0) return;
                if (!table.isRowSelected(row)) table.setRowSelectionInterval(row, row);
                List<Issue> chosen = new ArrayList<>();
                for (int r : table.getSelectedRows()) {
                    Issue i = at.apply(r);
                    if (i != null && !chosen.contains(i)) chosen.add(i);
                }
                show(table, e.getX(), e.getY(), ctx, chosen);
            }
        });
    }

    public static void show(Component on, int x, int y, SuiteContext ctx, List<Issue> chosen) {
        if (chosen == null || chosen.isEmpty()) return;
        JPopupMenu m = new JPopupMenu();
        String many = chosen.size() == 1 ? "issue" : "issues";
        add(m, "Report selected " + many, () -> opensuite.report.Export.reportDialog(ctx.frame(), chosen, "opensuite-report"));
        if (chosen.size() == 1) {
            Issue sel = chosen.get(0);
            add(m, "Notes and evidence", () -> ReviewWorkspace.edit(on, ctx, sel));
            if (sel.isLead() || sel.isInventory())
                add(m, "Create finding from observation", () -> ManualIssue.promote(on, ctx, sel));
            LogEntry orig = sel.exchangeId() > 0 ? ctx.store().byNumber(sel.exchangeId()) : null;
            HttpMessage repReq = orig != null && orig.request() != null ? orig.request() : sel.request();
            HttpMessage repResp = orig != null && orig.response() != null ? orig.response() : sel.response();
            if (repReq != null && ctx != null && ctx.hasSink("repeater")) {
                var repSvc = orig != null && orig.service() != null ? orig.service() : sel.service();
                add(m, "Send to Repeater", () -> ctx.sendTo("repeater", repSvc, repReq.copy(),
                        repResp == null ? null : repResp.copy(), sel.title()));
            }
            if (sel.exchangeId() > 0) {
                add(m, "Inspect originating exchange (#" + sel.exchangeId() + ")", () -> openOriginatingExchange(on, ctx, sel));
                if (ctx != null && ctx.frame() instanceof SuiteFrame sf && orig != null && "proxy".equalsIgnoreCase(orig.tool())) {
                    add(m, "Show in Proxy HTTP history (#" + sel.exchangeId() + ")",
                            () -> sf.jumpToProxyExchange((int) sel.exchangeId()));
                }
            }
        }
        m.addSeparator();
        JMenu triage = new JMenu("Triage");
        triage.setFont(Ui.PLAIN);
        for (opensuite.analysis.api.TriageState state : opensuite.analysis.api.TriageState.values()) {
            JMenuItem ti = new JMenuItem(state.label());
            ti.setFont(Ui.PLAIN);
            boolean allMatch = chosen.stream().allMatch(i -> state.name().equals(i.triageState()));
            ti.setEnabled(!allMatch);
            ti.addActionListener(e -> ctx.updateIssuesTriage(chosen, state));
            triage.add(ti);
        }
        m.add(triage);
        m.addSeparator();
        add(m, "Delete selected " + many, () -> ctx.removeIssuesWhere(chosen::contains));
        m.show(on, x, y);
    }

    private static void add(JPopupMenu m, String label, Runnable r) {
        JMenuItem mi = new JMenuItem(label);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> r.run());
        m.add(mi);
    }

    public static void openOriginatingExchange(Component parent, SuiteContext ctx, Issue issue) {
        if (ctx == null || issue == null) return;
        LogEntry orig = issue.ruleId() == null || issue.ruleId().isBlank() ? ctx.store().byNumber(issue.exchangeId()) : null;
        HttpMessage req = orig != null && orig.request() != null ? orig.request().copy()
                : (issue.request() == null ? null : issue.request().copy());
        HttpMessage resp = orig != null && orig.response() != null ? orig.response().copy()
                : (issue.response() == null ? null : issue.response().copy());
        var svc = orig != null && orig.service() != null ? orig.service() : issue.service();
        if (req == null && resp == null) {
            JOptionPane.showMessageDialog(parent,
                    "Originating exchange #" + issue.exchangeId() + " is no longer available in history.",
                    "Originating exchange", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JDialog dlg = new JDialog(SwingUtilities.getWindowAncestor(parent),
                "Exchange #" + issue.exchangeId() + ": " + issue.title(),
                java.awt.Dialog.ModalityType.MODELESS);
        dlg.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        MessageEditor reqEditor = new MessageEditor(ctx, HttpEditor.REQUEST, false);
        MessageEditor respEditor = new MessageEditor(ctx, HttpEditor.RESPONSE, false);
        if (orig != null) {
            reqEditor.showRequest(orig);
            respEditor.showResponse(orig);
        } else {
            reqEditor.setMessage(svc, req == null ? new HttpMessage(new byte[0]) : req);
            respEditor.setMessage(svc, resp == null ? new HttpMessage(new byte[0]) : resp, req);
        }
        markEvidence(issue, reqEditor, respEditor);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqEditor, respEditor);
        split.setResizeWeight(0.5);
        JLabel meta = new JLabel(issue.evidenceLocationSummary());
        meta.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
        dlg.getContentPane().setLayout(new java.awt.BorderLayout());
        dlg.getContentPane().add(meta, java.awt.BorderLayout.NORTH);
        dlg.getContentPane().add(split, java.awt.BorderLayout.CENTER);
        dlg.setSize(960, 600);
        dlg.setLocationRelativeTo(parent);
        dlg.setVisible(true);
    }
}
