package opensuite.ui;

import opensuite.core.Issue;
import opensuite.core.Issue.Attachment;
import opensuite.core.SuiteContext;

import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageInputStream;
import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Local, project-scoped review. Never indexes message bodies or sends traffic. */
public final class ReviewWorkspace {
    private ReviewWorkspace() {}

    public static void open(Component parent, SuiteContext ctx) {
        long epoch = ctx.projectEpoch();
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(parent), "Review workspace",
                Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        var search = Ui.field("");
        var view = Ui.combo(new String[]{"All items", "Review queue", "Bookmarks", "With attachments"});
        var rows = new ArrayList<Issue>();
        var model = new AbstractTableModel() {
            final String[] columns = {"Created", "Kind", "Title", "Host", "State", "Tags", "Files", "Queue", "Bookmark"};
            public int getColumnCount() { return columns.length; }
            public String getColumnName(int c) { return columns[c]; }
            public int getRowCount() { return rows.size(); }
            public Class<?> getColumnClass(int c) {
                return switch (c) { case 0 -> Date.class; case 6 -> Integer.class; case 7,8 -> Boolean.class; default -> String.class; };
            }
            public Object getValueAt(int r, int c) {
                var issue = rows.get(r);
                var data = issue.review();
                return switch (c) {
                    case 0 -> new Date(issue.time());
                    case 1 -> issue.kind();
                    case 2 -> issue.title();
                    case 3 -> issue.host();
                    case 4 -> issue.triageState();
                    case 5 -> data.labels();
                    case 6 -> data.items().size();
                    case 7 -> data.queued();
                    default -> data.bookmarked();
                };
            }
        };
        var table = new JTable(model);
        Ui.styleTable(table);
        Ui.distributeWidths(table, 130, 85, 224, 135, 110, 120, 50, 54, 88);
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        JButton open = Ui.button("Notes and evidence");
        JButton finding = Ui.button("Create finding");
        JLabel count = Ui.label("");
        Runnable reload = () -> {
            if (ctx.projectEpoch() != epoch) { dialog.dispose(); return; }
            String q = search.getText().strip().toLowerCase(Locale.ROOT);
            rows.clear();
            for (var issue : ctx.issues()) {
                var data = issue.review();
                if (view.getSelectedIndex() == 1 && !data.queued()
                        || view.getSelectedIndex() == 2 && !data.bookmarked()
                        || view.getSelectedIndex() == 3 && data.items().isEmpty()) continue;
                if (q.isEmpty() || matches(issue, q)) rows.add(issue);
            }
            model.fireTableDataChanged();
            count.setText(rows.size() == 1 ? "1 item" : rows.size() + " items");
            if (!rows.isEmpty()) table.setRowSelectionInterval(0, 0);
            else { open.setEnabled(false); finding.setEnabled(false); }
        };
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            open.setEnabled(r >= 0);
            finding.setEnabled(r >= 0 && (rows.get(table.convertRowIndexToModel(r)).isLead()
                    || rows.get(table.convertRowIndexToModel(r)).isInventory()));
        });
        open.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r < 0 || ctx.projectEpoch() != epoch) return;
            var issue = rows.get(table.convertRowIndexToModel(r));
            edit(table, ctx, issue);
            reload.run();
            int index = rows.indexOf(issue);
            if (index >= 0) {
                int next = table.convertRowIndexToView(index);
                table.setRowSelectionInterval(next, next);
            }
        });
        finding.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r < 0 || ctx.projectEpoch() != epoch) return;
            ManualIssue.promote(table, ctx, rows.get(table.convertRowIndexToModel(r)));
            reload.run();
        });
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2 && table.rowAtPoint(e.getPoint()) >= 0) open.doClick();
            }
        });
        var debounce = new javax.swing.Timer(150, e -> reload.run());
        debounce.setRepeats(false);
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void changedUpdate(DocumentEvent e) { debounce.restart(); }
            public void insertUpdate(DocumentEvent e) { debounce.restart(); }
            public void removeUpdate(DocumentEvent e) { debounce.restart(); }
        });
        view.addActionListener(e -> reload.run());
        JPanel bar = new JPanel(new BorderLayout(8, 0));
        bar.add(view, BorderLayout.WEST);
        bar.add(search);
        search.putClientProperty("JTextField.placeholderText", "Search titles, hosts, paths, notes, tags or evidence descriptions");
        bar.add(count, BorderLayout.EAST);
        JPanel body = new JPanel(new BorderLayout(8, 8));
        body.setBorder(Ui.pad(12, 12, 12, 12));
        body.add(bar, BorderLayout.NORTH);
        body.add(Ui.scroll(table));
        body.add(actions(finding, open), BorderLayout.SOUTH);
        dialog.setContentPane(body);
        reload.run();
        Rectangle screen = parent.getGraphicsConfiguration().getBounds();
        dialog.setSize(Math.min(1110, screen.width * 9 / 10), Math.min(620, screen.height * 4 / 5));
        dialog.setLocationRelativeTo(parent);
        dialog.setVisible(true);
        debounce.stop();
    }

    static boolean matches(Issue i, String q) {
        var data = i.review();
        return (i.title() + " " + i.host() + " " + i.path() + " " + i.comment() + " " + data.notes()
                + " " + data.labels()).toLowerCase(Locale.ROOT).contains(q)
                || data.items().stream().anyMatch(item -> item.description().toLowerCase(Locale.ROOT).contains(q));
    }

    private static JPanel actions(JComponent... components) {
        var bar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        for (var c : components) bar.add(c);
        return bar;
    }

    public static void edit(Component parent, SuiteContext ctx, Issue issue) {
        var before = issue.review();
        var items = new ArrayList<>(before.items());
        var pin = Ui.check("Bookmark", before.bookmarked());
        var pending = Ui.check("In review queue", before.queued());
        var tags = Ui.field(before.labels());
        var notes = new JTextArea(before.notes(), 7, 44);
        notes.setLineWrap(true);
        notes.setWrapStyleWord(true);
        notes.setFont(Theme.FONT);
        var list = new JList<String>();
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        Runnable rebuild = () -> {
            list.setListData(items.stream().map(a -> new Date(a.time()) + "    "
                    + (a.screenshot() ? "PNG" : a.service().url()) + "    " + a.description()).toArray(String[]::new));
            if (!items.isEmpty()) list.setSelectedIndex(items.size() - 1);
        };
        var original = Ui.button("Original exchange");
        original.setEnabled(issue.request() != null || issue.response() != null);
        original.addActionListener(e -> inspect(list, issue.service(), issue.request(), issue.response(),
                issue.requestEvidence(), issue.evidenceRange(issue.requestEvidence() ? issue.request() : issue.response(), issue.requestEvidence())));
        var view = Ui.button("View");
        var describe = Ui.button("Describe");
        var remove = Ui.button("Remove");
        var add = Ui.button("Attach PNG");
        Runnable enable = () -> {
            for (var b : List.of(view, describe, remove)) b.setEnabled(list.getSelectedIndex() >= 0);
        };
        list.addListSelectionListener(e -> enable.run());
        view.addActionListener(e -> {
            var a = items.get(list.getSelectedIndex());
            if (!a.screenshot()) inspect(list, a.service(), a.request(), a.response(), a.requestSide(),
                    a.start() < 0 ? null : new int[]{a.start(), a.end()});
            else try {
                var image = new JLabel(new ImageIcon(decode(a.png())));
                var pane = Ui.scroll(image);
                pane.setPreferredSize(new Dimension(760, 470));
                JOptionPane.showMessageDialog(list, pane, "Screenshot", JOptionPane.PLAIN_MESSAGE);
            } catch (IOException ex) { JOptionPane.showMessageDialog(list, "Invalid or oversized screenshot."); }
        });
        describe.addActionListener(e -> {
            int n = list.getSelectedIndex();
            var a = items.get(n);
            String next = JOptionPane.showInputDialog(list, "Description", a.description());
            if (next != null) try {
                items.set(n, a.describe(next));
                rebuild.run();
                list.setSelectedIndex(n);
            } catch (IllegalArgumentException ex) { JOptionPane.showMessageDialog(list, ex.getMessage()); }
        });
        remove.addActionListener(e -> { items.remove(list.getSelectedIndex()); rebuild.run(); });
        add.addActionListener(e -> {
            var chooser = new opensuite.ui.FileChooser();
            chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("PNG screenshot", "png"));
            if (chooser.showOpenDialog(list) != JFileChooser.APPROVE_OPTION) return;
            try (var in = Files.newInputStream(chooser.getSelectedFile().toPath())) {
                byte[] png = in.readNBytes(Attachment.MAX_BYTES + 1);
                decode(png);
                var item = new Attachment(System.currentTimeMillis(), chooser.getSelectedFile().getName(),
                        null, null, null, false, -1, -1, png);
                if (items.size() >= 100 || items.stream().mapToLong(Attachment::bytes).sum() + item.bytes() > 32L * 1024 * 1024)
                    throw new IOException();
                items.add(item);
                rebuild.run();
            } catch (IOException | IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(list, "Check PNG format and size. Limit 8 MiB per file and 32 MiB per review.");
            }
        });
        rebuild.run();
        enable.run();
        var panel = new JPanel(new BorderLayout(6, 6));
        var fields = new JPanel(new BorderLayout(6, 6));
        fields.add(Ui.label("Tags"), BorderLayout.WEST);
        fields.add(tags);
        fields.add(actions(pin, pending), BorderLayout.EAST);
        panel.add(fields, BorderLayout.NORTH);
        var tabs = new JTabbedPane();
        tabs.addTab("Notes", Ui.scroll(notes));
        var evidence = new JPanel(new BorderLayout(6, 6));
        evidence.add(Ui.scroll(list));
        evidence.add(actions(original, add, view, describe, remove), BorderLayout.SOUTH);
        tabs.addTab("Evidence", evidence);
        var log = new JTextArea("Created " + new Date(issue.time()) + "\n" + String.join("\n", before.activity()));
        log.setEditable(false);
        tabs.addTab("Activity", Ui.scroll(log));
        panel.add(tabs);
        boolean limited = opensuite.core.ProjectOptions.bodyCapBytes(ctx.settings()) > 0;
        panel.add(Ui.label(limited
                ? "Body limit enabled. Private reviews and bookmarks will be lost on reload."
                : "Private notes and attachments stay in full projects. Reports and reduced exports omit them."), BorderLayout.SOUTH);
        panel.setPreferredSize(new Dimension(660, 320));
        while (JOptionPane.showConfirmDialog(parent, panel, "Review · " + issue.title(),
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            try {
                var changes = new ArrayList<String>();
                if (!notes.getText().equals(before.notes())) changes.add("Edited notes");
                if (!tags.getText().equals(before.labels())) changes.add("Edited tags");
                if (pin.isSelected() != before.bookmarked()) changes.add(pin.isSelected() ? "Bookmarked" : "Removed bookmark");
                if (pending.isSelected() != before.queued()) changes.add(pending.isSelected() ? "Queued" : "Left queue");
                if (!items.equals(before.items())) changes.add("Updated attachments");
                if (changes.isEmpty()) return;
                var next = before.change(notes.getText(), tags.getText(), pin.isSelected(), pending.isSelected(),
                        items, String.join(", ", changes));
                if (!ctx.updateReview(issue, before, next)) JOptionPane.showMessageDialog(parent, "The issue changed. Reopen it to edit.");
                return;
            } catch (IllegalArgumentException ex) { JOptionPane.showMessageDialog(parent, ex.getMessage()); }
        }
    }

    static java.awt.image.BufferedImage decode(byte[] png) throws IOException {
        if (png.length > Attachment.MAX_BYTES) throw new IOException();
        var reader = ImageIO.getImageReadersByFormatName("png").next();
        try (var input = new MemoryCacheImageInputStream(new ByteArrayInputStream(png))) {
            reader.setInput(input, true, true);
            if ((long) reader.getWidth(0) * reader.getHeight(0) > 12_000_000) throw new IOException();
            return reader.read(0);
        } finally { reader.dispose(); }
    }

    private static void inspect(Component parent, opensuite.core.HttpService svc, opensuite.core.HttpMessage req,
                                opensuite.core.HttpMessage resp, boolean requestSide, int[] selection) {
        var tabs = new JTabbedPane();
        for (boolean side : new boolean[]{true, false}) {
            var msg = side ? req : resp;
            if (msg == null) continue;
            String label = side ? "Request" : "Response";
            var text = new JTextArea(new String(msg.raw(), java.nio.charset.StandardCharsets.ISO_8859_1));
            text.setFont(Theme.EDITOR_FONT);
            text.setEditable(false);
            text.setLineWrap(true);
            text.setCaretPosition(0);
            var scroll = Ui.scroll(text);
            tabs.addTab(label, scroll);
            if (side == requestSide && selection != null) {
                tabs.setSelectedComponent(scroll);
                try {
                    text.getHighlighter().addHighlight(selection[0], selection[1],
                            new javax.swing.text.DefaultHighlighter.DefaultHighlightPainter(Theme.ACCENT));
                    text.setCaretPosition(selection[0]);
                } catch (javax.swing.text.BadLocationException ignored) { /* invalid spans stay unmarked */ }
            }
        }
        tabs.setPreferredSize(new Dimension(790, 460));
        JOptionPane.showMessageDialog(parent, tabs, "Raw exchange · " + svc, JOptionPane.PLAIN_MESSAGE);
    }
}
