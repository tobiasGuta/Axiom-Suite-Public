package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.SuiteContext;

import javax.swing.*;
import java.awt.*;

/** A small dialog for noting a finding by hand, attached to the chosen request. */
public final class ManualIssue {
    private ManualIssue() {}

    public static void record(Component parent, SuiteContext ctx, HttpService svc,
                              HttpMessage req, HttpMessage resp) {
        boolean request = !(parent instanceof HttpEditor editor) || editor.message().isRequest();
        int[] range = parent instanceof HttpEditor editor ? editor.selectedEvidenceRange() : null;
        create(parent, ctx, svc, req, resp, null, request, range);
    }

    public static void promote(Component parent, SuiteContext ctx, Issue origin) {
        boolean side = origin.requestEvidence();
        create(parent, ctx, origin.service(), origin.request(), origin.response(), origin, side,
                origin.evidenceRange(side ? origin.request() : origin.response(), side));
    }

    private static void create(Component parent, SuiteContext ctx, HttpService svc, HttpMessage req,
                               HttpMessage resp, Issue origin, boolean request, int[] range) {
        long epoch = ctx.projectEpoch();
        JTextField title = new JTextField(origin == null ? "" : origin.title(), 30);
        JComboBox<Issue.Severity> sev = new JComboBox<>(Issue.Severity.values());
        sev.setSelectedItem(Issue.Severity.MEDIUM);
        JComboBox<Issue.Confidence> conf = new JComboBox<>(Issue.Confidence.values());
        conf.setSelectedItem(Issue.Confidence.FIRM);
        JTextArea detail = new JTextArea(6, 30);
        detail.setLineWrap(true);
        detail.setWrapStyleWord(true);

        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        int row = 0;
        addRow(p, c, row++, "Title", title);
        addRow(p, c, row++, "Severity", sev);
        addRow(p, c, row++, "Confidence", conf);
        c.gridx = 0; c.gridy = row; c.anchor = GridBagConstraints.NORTHWEST;
        p.add(Ui.label("Detail"), c);
        c.gridx = 1; c.gridy = row; c.weightx = 1;
        p.add(new JScrollPane(detail), c);

        HttpMessage selected = request ? req : resp;
        if (range != null && (selected == null || range[1] > selected.length()
                || (range[0] < selected.bodyOffset() && range[1] > selected.bodyOffset()))) {
            c.gridy = ++row;
            p.add(Ui.label("Saving the whole exchange. Select within the headers or body to mark a range."), c);
            range = null;
        }
        if (range != null) {
            c.gridy = ++row;
            p.add(Ui.label((request ? "Request" : "Response") + " selection, bytes " + range[0] + " to " + range[1]), c);
        }
        int r = JOptionPane.showConfirmDialog(parent, p, "Record an issue",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (r != JOptionPane.OK_OPTION) return;
        String t = title.getText().trim();
        if (t.isEmpty() || ctx.projectEpoch() != epoch || ctx.isTransitionBlocked()) return;

        Issue.Builder b = Issue.builder(t)
                .severity((Issue.Severity) sev.getSelectedItem())
                .confidence((Issue.Confidence) conf.getSelectedItem())
                .service(svc)
                .detail(detail.getText().trim())
                .dedupe(Issue.Dedupe.PATH);
        if (req != null) { b.path(req.path()); b.request(req.copy()); }
        if (resp != null) b.response(resp.copy());
        Issue issue = b.build();
        Issue.Review data = origin == null ? Issue.Review.EMPTY : origin.review();
        if (origin != null) data = data.change(data.notes(), data.labels(), false, false, data.items(),
                "Created from " + origin.kind() + " dated " + java.time.Instant.ofEpochMilli(origin.time()));
        issue.initializeManual(data, request, range == null ? -1 : range[0], range == null ? -1 : range[1]);
        if (!ctx.addIssue(issue)) JOptionPane.showMessageDialog(parent, "The issue could not be saved.");
    }

    public static void bookmark(Component parent, SuiteContext ctx, HttpService svc, HttpMessage req, HttpMessage resp,
                                boolean request, int[] range) {
        long epoch = ctx.projectEpoch();
        String title = JOptionPane.showInputDialog(parent, "Bookmark name", "Bookmark exchange", JOptionPane.PLAIN_MESSAGE);
        if (title == null || title.isBlank() || ctx.projectEpoch() != epoch || ctx.isTransitionBlocked()) return;
        var issue = Issue.builder(title.strip()).service(svc).path(req == null ? "/" : req.path())
                .severity(Issue.Severity.INFORMATION).confidence(Issue.Confidence.TENTATIVE)
                .request(req == null ? null : req.copy().freeze()).response(resp == null ? null : resp.copy().freeze()).build();
        issue.setKind("INVENTORY");
        issue.initializeManual(Issue.Review.EMPTY.change("", "", true, true, java.util.List.of(), "Bookmarked exchange"),
                request, range == null ? -1 : range[0], range == null ? -1 : range[1]);
        if (ctx.addIssue(issue)) ReviewWorkspace.edit(parent, ctx, issue);
    }

    public static void attach(Component parent, SuiteContext ctx, HttpService svc, HttpMessage req, HttpMessage resp,
                              boolean request, int[] range) {
        var issues = java.util.List.copyOf(ctx.issues());
        if (issues.isEmpty()) {
            JOptionPane.showMessageDialog(parent, "Create an issue first.");
            return;
        }
        JComboBox<String> choices = new JComboBox<>();
        int index = 0;
        for (Issue i : issues) choices.addItem(++index + ". " + i.title() + "   " + i.host() + " " + i.path());
        choices.setPreferredSize(new Dimension(500, choices.getPreferredSize().height));
        JTextField description = new JTextField(32);
        String selection = range == null ? "Whole exchange (no exact selection)" :
                (request ? "Request" : "Response") + " bytes " + range[0] + " to " + range[1];
        if (JOptionPane.showConfirmDialog(parent, new Object[]{choices, selection, "Evidence description", description,
                "The full exchange is kept in this project and may contain sensitive data."},
                "Add to existing issue", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;
        var selected = issues.get(choices.getSelectedIndex());
        var previous = selected.review();
        try {
            var item = new Issue.Attachment(System.currentTimeMillis(), description.getText(), svc, req, resp, request,
                    range == null ? -1 : range[0], range == null ? -1 : range[1], null);
            if (ctx.updateReview(selected, previous, previous.attach(item)))
                ctx.alert("review", "Attached evidence to the selected issue.");
            else JOptionPane.showMessageDialog(parent, "The issue changed or is no longer available. Evidence was not saved.");
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(parent, ex.getMessage());
        }
    }

    private static void addRow(JPanel p, GridBagConstraints c, int row, String label, JComponent field) {
        c.gridx = 0; c.gridy = row; c.weightx = 0;
        p.add(Ui.label(label), c);
        c.gridx = 1; c.gridy = row; c.weightx = 1;
        p.add(field, c);
    }
}
