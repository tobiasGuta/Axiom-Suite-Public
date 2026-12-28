package opensuite.scanner;

import opensuite.analysis.ACheck;
import opensuite.analysis.RuleLibrary;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.core.HttpService;
import opensuite.core.SuiteContext;
import opensuite.ui.Glyphs;
import opensuite.ui.Handbook;
import opensuite.ui.LineGutter;
import opensuite.ui.Theme;
import opensuite.ui.Ui;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.text.DefaultHighlighter;
import java.awt.*;
import java.awt.event.*;
import java.io.IOException;
import java.net.URI;
import java.nio.file.*;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.*;

/** A local, unregistered draft and two independent test cases. */
final class ACheckDialog extends JDialog {
    private static final String TEMPLATE = """
            {
              "schemaVersion": 1,
              "revision": 1,
              "rule": {
                "id": "LOCAL-BUILD-LABEL",
                "name": "Build label",
                "kind": "INVENTORY",
                "target": "RESPONSE_BODY",
                "regex": "Build label",
                "redact": true
              }
            }""";

    private final SuiteContext context;
    private final PassiveRuleRegistry registry;
    private final Path directory = DeclarativeRuleLoader.defaultUserRulesDir();
    private final JTextArea definition = editor(TEMPLATE, "ACheck definition");
    private final JButton run = Ui.primaryButton("Run tests", "Run both cases locally (Ctrl+Enter)");
    private final JButton apply = Ui.button("Install", "Review the change after both tests pass");
    private final JLabel status = plainLabel();
    private final JLabel summary = plainLabel();
    private final JTabbedPane cases = new JTabbedPane();
    private final Sample positive = new Sample(true);
    private final Sample negative = new Sample(false);
    private final JPanel body = new JPanel(new BorderLayout(0, 12));
    private String saved = TEMPLATE;
    private boolean working;
    private int generation;

    ACheckDialog(Component parent, SuiteContext context, PassiveRuleRegistry registry) {
        super(SwingUtilities.getWindowAncestor(parent), "ACheck", ModalityType.DOCUMENT_MODAL);
        this.context = context;
        this.registry = registry;
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent e) { closeEditor(); }
        });
        body.setBorder(Ui.pad(14, 16, 14, 16));
        JButton create = Ui.button("New");
        JButton open = Ui.button("Import...");
        JButton export = Ui.button("Export...");
        JButton library = Ui.button("Installed...");
        create.addActionListener(e -> { if (canReplace()) load(TEMPLATE); });
        open.addActionListener(e -> importDraft());
        export.addActionListener(e -> exportDraft());
        library.addActionListener(e -> installed());
        JLabel title = Ui.heading("ACheck");
        title.setText("ACheck");
        title.setIcon(Glyphs.scanMark(Theme.ACCENT, 1.6f));
        title.setIconTextGap(8);
        JLabel subtitle = Ui.label("Local tests only. No requests are sent.");
        subtitle.setForeground(Theme.MUTED);
        JPanel top = bar(Ui.row(title, Box.createHorizontalStrut(8), subtitle), Ui.row(create, open, export, library));
        top.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                Ui.pad(0, 0, 12, 0)));
        body.add(top, BorderLayout.NORTH);

        JPanel left = column();
        JButton help = Ui.button("Format", "View the ACheck file format");
        help.addActionListener(e -> showFormat());
        JButton guide = Ui.button("Guide", "Read the ACheck guide and examples inside Axiom Suite");
        guide.setIcon(Glyphs.book(14, Theme.TEXT));
        guide.addActionListener(e -> Handbook.open(this, "guide-acheck"));
        left.add(bar(Ui.bold("Definition"), Ui.row(help, guide)), BorderLayout.NORTH);
        left.setBorder(Ui.pad(0, 0, 0, 10));
        left.add(codePane(definition), BorderLayout.CENTER);
        JLabel mask = Ui.label("Version 1    /    Masked evidence");
        mask.setForeground(Theme.MUTED);
        left.add(mask, BorderLayout.SOUTH);
        JPanel right = column();
        right.setBorder(Ui.pad(0, 10, 0, 0));
        JButton history = Ui.button("Load exchange...", "Copy a saved exchange into the selected test case");
        history.setEnabled(context != null);
        history.addActionListener(e -> history());
        right.add(bar(Ui.bold("Test cases"), history), BorderLayout.NORTH);
        cases.addTab("Should match", positive.panel);
        cases.addTab("Should not match", negative.panel);
        right.add(cases, BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        left.setMinimumSize(new Dimension(Ui.em(250), 0));
        right.setMinimumSize(new Dimension(Ui.em(340), 0));
        split.setBorder(null);
        Ui.balance(split, .45);
        body.add(split, BorderLayout.CENTER);
        JPanel bottom = column();
        summary.setFont(Theme.FONT_BOLD);
        status.setForeground(Theme.MUTED);
        bottom.add(summary, BorderLayout.NORTH);
        JButton close = Ui.button("Close");
        close.addActionListener(e -> closeEditor());
        run.addActionListener(e -> testDraft());
        apply.addActionListener(e -> publish());
        bottom.add(bar(status, Ui.row(close, apply, run)), BorderLayout.CENTER);
        bottom.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER),
                Ui.pad(10, 0, 0, 0)));
        body.add(bottom, BorderLayout.SOUTH);
        watch(definition);
        invalidateResults();
        getRootPane().registerKeyboardAction(e -> run.doClick(), KeyStroke.getKeyStroke(KeyEvent.VK_ENTER,
                InputEvent.CTRL_DOWN_MASK), JComponent.WHEN_IN_FOCUSED_WINDOW);
        getRootPane().registerKeyboardAction(e -> closeEditor(), KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        setContentPane(body);
        Rectangle bounds = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        setMinimumSize(new Dimension(Math.min(bounds.width, Ui.em(795)), Math.min(bounds.height, Ui.em(510))));
        setSize(Math.min(bounds.width, Ui.em(1000)), Math.min(bounds.height, Ui.em(655)));
        setLocationRelativeTo(parent);
        addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) {
                subtitle.setVisible(top.getWidth() > top.getComponent(1).getPreferredSize().width
                        + title.getPreferredSize().width + subtitle.getPreferredSize().width + 52);
            }
        });
    }

    private static JLabel plainLabel() {
        JLabel l = Ui.label("");
        l.putClientProperty("html.disable", Boolean.TRUE);
        return l;
    }

    private static JPanel column() {
        JPanel p = new JPanel(new BorderLayout(0, 8));
        p.setOpaque(false);
        return p;
    }

    private static JPanel bar(JComponent start, JComponent end) {
        JPanel p = new JPanel(new BorderLayout(8, 0));
        p.setOpaque(false);
        p.add(start, BorderLayout.CENTER);
        p.add(end, BorderLayout.EAST);
        return p;
    }

    private static JScrollPane codePane(JTextArea area) {
        JScrollPane pane = Ui.scroll(area);
        pane.setRowHeaderView(new LineGutter(area));
        return pane;
    }

    private static JTextArea editor(String text, String name) {
        JTextArea area = new JTextArea(text);
        area.setFont(Theme.EDITOR_FONT);
        area.setMargin(new Insets(10, 10, 10, 10));
        area.setTabSize(2);
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        area.setCaretPosition(0);
        area.getAccessibleContext().setAccessibleName(name);
        return area;
    }

    private final class Sample {
        final JPanel panel = column();
        final JTextField origin = Ui.field("https://example.invalid");
        final JTextArea request = editor("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n", "Sample request");
        final JTextArea response;
        final JTabbedPane sides = new JTabbedPane();
        final JLabel result = plainLabel();
        final JLabel reason = plainLabel();
        final JLabel evidence = plainLabel();
        final JButton next = Ui.button("Next match");
        final boolean expected;
        List<ACheck.Match> hits = List.of();
        int selected;
        Sample(boolean expected) {
            this.expected = expected;
            response = editor("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                    + (expected ? "Build label: sample" : "Welcome"), "Sample response");
            panel.setBorder(Ui.pad(10, 0, 0, 0));
            JPanel service = new JPanel(new BorderLayout(8, 0));
            service.setOpaque(false);
            service.add(Ui.label("Origin"), BorderLayout.WEST);
            service.add(origin, BorderLayout.CENTER);
            panel.add(service, BorderLayout.NORTH);
            sides.addTab("Request", codePane(request));
            sides.addTab("Response", codePane(response));
            sides.setSelectedIndex(1);
            panel.add(sides, BorderLayout.CENTER);
            JPanel report = column();
            report.setBorder(Ui.pad(4, 0, 0, 0));
            report.add(bar(result, next), BorderLayout.NORTH);
            result.setFont(Theme.FONT_BOLD);
            report.add(evidence, BorderLayout.CENTER);
            report.add(reason, BorderLayout.SOUTH);
            panel.add(report, BorderLayout.SOUTH);
            next.addActionListener(e -> {
                if (!hits.isEmpty()) showHit((selected + 1) % hits.size());
            });
            watch(origin);
            watch(request);
            watch(response);
        }
        void clear() {
            hits = List.of();
            next.setVisible(false);
            reason.setText(" ");
            result.setForeground(Theme.MUTED);
            result.setIcon(null);
            result.setText("Ready to test");
            evidence.setText("Select a case to edit its request or response.");
            evidence.setForeground(Theme.MUTED);
            request.getHighlighter().removeAllHighlights();
            response.getHighlighter().removeAllHighlights();
        }
        CaseInput input() {
            return new CaseInput(origin.getText().trim(), request.getText(), response.getText());
        }
        boolean display(ACheck.Preview preview, ACheck draft) {
            hits = preview.matches();
            boolean pass = preview.complete() && expected == !hits.isEmpty();
            String verdict = !preview.complete() ? "Incomplete" : pass ? "Pass" : "Failed";
            result.setText(verdict + "   /   " + hits.size() + (hits.size() == 1 ? " match" : " matches")
                    + "   /   " + String.format(Locale.ROOT, "%.2f ms", preview.micros() / 1000.0));
            result.setForeground(pass ? Theme.TEXT : Theme.ERROR_RED);
            result.setIcon(pass ? Glyphs.tick(14, Theme.ACCENT) : Glyphs.cross(14, Theme.ERROR_RED));
            next.setVisible(hits.size() > 1);
            reason.setText(hits.isEmpty() ? " " : draft.rule().kind() + "   /   "
                    + (!draft.rule().spec().matchType().equals("PARAM_NAME")
                    ? "Masked excerpt   [REDACTED]" : "Parameter mode   " + draft.rule().spec().parameterMode()));
            if (!hits.isEmpty()) showHit(0);
            else evidence.setText(expected ? "Expected a match. Check the definition and sample." : "No evidence matched.");
            if (!preview.complete()) evidence.setText(preview.limitation());
            return pass;
        }
        void showHit(int index) {
            selected = index;
            ACheck.Match hit = hits.get(index);
            sides.setSelectedIndex(hit.request() ? 0 : 1);
            JTextArea target = hit.request() ? request : response;
            target.getHighlighter().removeAllHighlights();
            var f = hit.finding();
            String location = f.evidence().section().label() + "   /   ";
            if (hit.start() >= 0 && hit.end() <= target.getDocument().getLength()) {
                try {
                    target.getHighlighter().addHighlight(hit.start(), hit.end(),
                            new DefaultHighlighter.DefaultHighlightPainter(Theme.ACCENT_LIGHT));
                    target.setCaretPosition(hit.start());
                    location += "bytes " + hit.start() + "-" + (hit.end() - 1);
                } catch (javax.swing.text.BadLocationException ignored) { location += "range unavailable"; }
            } else location += "no exact highlight";
            evidence.setText(location + "   /   " + f.severity().label() + "   /   " + f.confidence().label());
        }
    }

    private record CaseInput(String origin, String request, String response) {
        ACheck.Preview evaluate(ACheck check) {
            URI uri;
            try { uri = URI.create(origin); }
            catch (IllegalArgumentException e) { throw new IllegalArgumentException("Enter a valid HTTP or HTTPS origin."); }
            boolean tls = "https".equalsIgnoreCase(uri.getScheme());
            if ((!tls && !"http".equalsIgnoreCase(uri.getScheme())) || uri.getHost() == null
                    || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                    || !(uri.getPath().isEmpty() || uri.getPath().equals("/")) || uri.getPort() > 65535 || uri.getPort() == 0)
                throw new IllegalArgumentException("Use an HTTP or HTTPS origin without a path or credentials.");
            if (request.isBlank() || response.isBlank())
                throw new IllegalArgumentException("Provide both a request and a response for each case.");
            if (!ISO_8859_1.newEncoder().canEncode(request) || !ISO_8859_1.newEncoder().canEncode(response))
                throw new IllegalArgumentException("Use the raw byte view (Latin-1) for sample messages.");
            return check.preview(new HttpService(uri.getHost(), uri.getPort() < 0 ? (tls ? 443 : 80) : uri.getPort(), tls),
                    request.getBytes(ISO_8859_1), response.getBytes(ISO_8859_1));
        }
    }

    private void watch(javax.swing.text.JTextComponent editor) {
        editor.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { invalidateResults(); }
            public void removeUpdate(DocumentEvent e) { invalidateResults(); }
            public void changedUpdate(DocumentEvent e) { invalidateResults(); }
        });
    }

    private void invalidateResults() {
        generation++;
        positive.clear();
        negative.clear();
        apply.setEnabled(false);
        summary.setText("Draft");
        cases.setIconAt(0, null);
        cases.setIconAt(1, null);
        status.setText("Run both tests before installing. Only the definition is saved.");
    }

    private void testDraft() {
        if (working) return;
        invalidateResults();
        int version = generation;
        String json = definition.getText();
        CaseInput yes = positive.input(), no = negative.input();
        record Results(ACheck draft, ACheck.Preview yes, ACheck.Preview no) {}
        background(() -> {
            var draft = ACheck.parse(json);
            return new Results(draft, yes.evaluate(draft), no.evaluate(draft));
        }, results -> {
            if (version != generation) return;
            boolean good = positive.display(results.yes(), results.draft());
            boolean negativePassed = negative.display(results.no(), results.draft());
            cases.setIconAt(0, positive.result.getIcon());
            cases.setIconAt(1, negative.result.getIcon());
            int passed = (good ? 1 : 0) + (negativePassed ? 1 : 0);
            summary.setText(passed + " of 2 tests passed");
            status.setText(passed == 2 ? "Review the highlighted evidence before installing."
                    : "Check the selected case. Installation requires two passing tests.");
            cases.setSelectedIndex(good && !negativePassed ? 1 : 0);
            apply.setEnabled(passed == 2);
        });
    }

    private void history() {
        if (working || context == null) return;
        String reply = JOptionPane.showInputDialog(this, "Enter the exchange number from HTTP history.\n"
                + "This replaces the selected test case with a local copy, including headers and cookies.",
                "Load exchange", JOptionPane.PLAIN_MESSAGE);
        if (reply == null) return;
        Sample sample = cases.getSelectedIndex() == 0 ? positive : negative;
        int version = generation;
        long epoch = context.projectEpoch();
        background(() -> {
            long id;
            try { id = Long.parseLong(reply.trim()); }
            catch (NumberFormatException ex) { throw new IOException("Enter a numeric exchange ID."); }
            var entry = context.store().byNumber(id);
            if (entry == null || entry.service() == null || !entry.hasRequest() || !entry.hasResponse())
                throw new IOException("No complete exchange with that number in this project.");
            if (!context.evaluateScope(opensuite.core.Scope.Operation.PASSIVE_COLLECTION,
                    entry.service(), entry.requestPath()).allowed()
                    || (context.settings().getBool(opensuite.analysis.PassiveProfile.SETTING_IN_SCOPE_ONLY, false)
                    && context.scope().isEmpty())) throw new IOException("This exchange is outside passive scope.");
            long rev = entry.effectiveContentVersion();
            var req = entry.request();
            var resp = entry.responseForScanning();
            if (req == null || resp == null || entry.bodyDropped() || entry.bodyTruncated())
                throw new IOException("This exchange is incomplete.");
            if (req.length() > ACheck.MAX_MESSAGE || resp.length() > ACheck.MAX_MESSAGE)
                throw new IOException("Each message must fit within 4 MiB.");
            var copy = new CaseInput(entry.service().url(), new String(req.raw(), ISO_8859_1), new String(resp.raw(), ISO_8859_1));
            if (entry.effectiveContentVersion() != rev || context.store().byNumber(id) != entry)
                throw new IOException("Exchange changed. Load it again.");
            return copy;
        }, copy -> {
            if (epoch != context.projectEpoch() || version != generation) return;
            sample.origin.setText(copy.origin());
            sample.request.setText(copy.request());
            sample.response.setText(copy.response());
            sample.request.setCaretPosition(0);
            sample.response.setCaretPosition(0);
        });
    }

    private void showFormat() {
        message(this, "ACheck format", """
                A .acheck file contains a single JSON definition.
                Keep schemaVersion at 1. Increase revision when replacing an installed check.
                Choose a unique id, a name, a kind and redact set to true.

                Kinds
                INVENTORY, LEAD, FINDING or HYGIENE

                Text checks
                Set regex and target. Targets are RESPONSE_BODY, RESPONSE_HEADER,
                REQUEST_HEADER, REQUEST_PATH and REQUEST_URL.

                Parameter checks
                Use matchType PARAM_NAME and choose a parameterMode.
                NAME uses paramNames. VALUE uses paramValueRegex.
                BOTH requires both conditions. EITHER accepts either one.

                Local cases
                Use raw HTTP bytes (Latin-1). Change the origin for URL checks.
                The local editor shows the original text. Export saves only the definition.
                Install adds a rule to Native passive. Its checkbox controls enablement.
                """, false);
    }

    private void installed() {
        if (working) return;
        background(() -> RuleLibrary.installed(directory), files -> {
            if (files.isEmpty()) {
                message(this, "Installed AChecks", "No AChecks installed yet. Run the two cases to install a definition.", false);
                return;
            }
            var choice = Ui.combo(files.keySet().toArray(String[]::new));
            int action = JOptionPane.showOptionDialog(this, choice, "Installed AChecks", JOptionPane.DEFAULT_OPTION,
                    JOptionPane.PLAIN_MESSAGE, null, new String[]{"Edit", "Remove", "Cancel"}, "Edit");
            String id = (String) choice.getSelectedItem();
            if (action == 0 && canReplace()) load(files.get(id));
            if (action == 1) change(() -> RuleLibrary.remove(directory, id), null);
        });
    }

    private void publish() {
        if (!apply.isEnabled() || working) return;
        String json = definition.getText();
        change(() -> RuleLibrary.publish(directory, json), json);
    }

    private void change(Callable<RuleLibrary.Plan> task, String document) {
        int version = generation;
        background(task, plan -> {
            if (version != generation || !confirm(this, plan)) return;
            background(() -> {
                plan.apply(registry, context == null ? null : context.settings());
                return true;
            }, done -> {
                if (document != null) saved = document;
                if (version != generation) return;
                apply.setEnabled(false);
                summary.setText(document == null ? "ACheck removed" : "ACheck installed");
                status.setText("Check enablement in Native passive. Changes apply to future exchanges.");
            });
        });
    }

    static boolean confirm(Component parent, RuleLibrary.Plan plan) {
        if (!plan.errors().isEmpty()) {
            message(parent, "Rules unchanged", String.join("\n", plan.errors()), false);
            return false;
        }
        return message(parent, "Review rule changes", (plan.changes().isEmpty()
                ? "Reload the current definitions?" : String.join("\n", plan.changes()))
                + "\n\n" + plan.rules().size() + " rules after applying. The active profile controls enablement.", true);
    }

    static boolean message(Component parent, String title, String text, boolean confirm) {
        JTextArea area = editor(text, title);
        area.setEditable(false);
        area.setWrapStyleWord(true);
        area.setColumns(54);
        area.setRows(Math.min(15, Math.max(4, area.getLineCount() + 2)));
        var scroll = Ui.scroll(area);
        if (confirm) return JOptionPane.showOptionDialog(parent, scroll, title, JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, new String[]{"Apply", "Cancel"}, "Cancel") == 0;
        JOptionPane.showMessageDialog(parent, scroll, title, JOptionPane.PLAIN_MESSAGE);
        return false;
    }

    private boolean canReplace() {
        return !working && (saved.equals(definition.getText()) ||
                JOptionPane.showConfirmDialog(this, "Discard unsaved changes to the definition?", "ACheck",
                        JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION);
    }

    private void closeEditor() { if (canReplace()) dispose(); }

    private void load(String text) {
        saved = text;
        definition.setText(text);
        definition.setCaretPosition(0);
        invalidateResults();
    }

    private JFileChooser chooser() {
        JFileChooser choose = new JFileChooser();
        choose.setFileFilter(new FileNameExtensionFilter("ACheck (*.acheck)", "acheck"));
        choose.setAcceptAllFileFilterUsed(false);
        return choose;
    }

    private void importDraft() {
        if (!canReplace()) return;
        var choose = chooser();
        if (choose.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path file = choose.getSelectedFile().toPath();
        int version = generation;
        background(() -> {
            if (!file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".acheck"))
                throw new IOException("Choose a .acheck document.");
            try (var in = Files.newInputStream(file)) {
                byte[] data = in.readNBytes(DeclarativeRuleLoader.MAX_USER_FILE_BYTES + 1);
                if (data.length > DeclarativeRuleLoader.MAX_USER_FILE_BYTES) throw new IOException("File exceeds 512 KiB.");
                return UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString();
            }
        }, draft -> { if (generation == version) load(draft); });
    }

    private void exportDraft() {
        if (working) return;
        String json = definition.getText();
        background(() -> ACheck.parse(json), draft -> {
            if (!definition.getText().equals(json)) return;
            var choose = chooser();
            choose.setSelectedFile(new java.io.File(draft.rule().id() + ".acheck"));
            if (choose.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
            String name = choose.getSelectedFile().getAbsolutePath();
            Path out = Path.of(name.toLowerCase(Locale.ROOT).endsWith(".acheck") ? name : name + ".acheck");
            if (Files.exists(out) && JOptionPane.showConfirmDialog(this, "Replace the selected file?", "Export ACheck",
                    JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
            background(() -> Files.writeString(out, json, UTF_8), path -> {
                saved = json;
                status.setText("Definition exported. Test messages stayed in the editor.");
            });
        });
    }

    private <T> void background(Callable<T> operation, Consumer<T> success) {
        if (working) return;
        working = true;
        run.setEnabled(false);
        setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception { return operation.call(); }
            @Override protected void done() {
                working = false;
                run.setEnabled(true);
                setCursor(Cursor.getDefaultCursor());
                if (!isDisplayable()) return;
                try {
                    success.accept(get());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } catch (java.util.concurrent.ExecutionException failure) {
                    Throwable error = failure.getCause();
                    String reason = error.getMessage();
                    if (reason == null || error instanceof StackOverflowError) reason = "Check the file and expression complexity.";
                    summary.setText("Could not complete the action");
                    status.setText(reason);
                    message(ACheckDialog.this, "ACheck", reason, false);
                }
            }
        }.execute();
    }
}
