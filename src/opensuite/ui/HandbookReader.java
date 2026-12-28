package opensuite.ui;

import opensuite.ui.Handbook.Chapter;
import opensuite.ui.theme.FlatTabbedPaneUI;

import javax.swing.*;
import javax.swing.event.HyperlinkEvent;
import javax.swing.text.BadLocationException;
import javax.swing.text.html.HTMLDocument;
import javax.swing.text.html.HTML;
import javax.swing.text.SimpleAttributeSet;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.*;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Chapter selection, local links and reading positions belong to this window. */
final class HandbookReader extends JPanel {
    private final List<Chapter> chapters;
    private final JList<Chapter> contents;
    private final JEditorPane page = new JEditorPane() {
        @Override protected void paintComponent(Graphics g) {
            Graphics2D copy = (Graphics2D) g.create();
            try {
                copy.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
                super.paintComponent(copy);
            } finally { copy.dispose(); }
        }
    };
    private final JScrollPane scroll = new JScrollPane(page);
    private final JTextField search = Ui.searchField(16);
    private final JLabel results = Ui.label("");
    private final JLabel title = Ui.bold("");
    private final ArrayDeque<Position> history = new ArrayDeque<>();
    private final JButton back = Glyphs.button(Glyphs.chevron(16, Theme.ICON, 3), "Back", this::back);
    private final Map<String, Dimension> imageSizes = new HashMap<>();
    private Chapter current;
    private record Position(Chapter chapter, int y) {}

    HandbookReader(List<Chapter> chapters) {
        super(new BorderLayout());
        this.chapters = chapters;
        contents = new JList<>(chapters.toArray(Chapter[]::new));
        contents.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        contents.getAccessibleContext().setAccessibleName("Handbook chapters");
        contents.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> list, Object value, int i,
                                                                     boolean selected, boolean focus) {
                super.getListCellRendererComponent(list, value, i, selected, focus);
                setBorder(Ui.pad(7, 13, 7, 16));
                if (selected) setFont(Ui.BOLD);
                return this;
            }
        });
        contents.addListSelectionListener(e -> {
            Chapter target = contents.getSelectedValue();
            if (!e.getValueIsAdjusting() && target != null && target != current) navigate(target.id());
        });
        JPanel sidebar = new JPanel(new BorderLayout());
        sidebar.setBackground(Theme.CONTENT);
        sidebar.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Theme.BORDER));
        JLabel heading = Ui.bold("Contents");
        heading.setIcon(Glyphs.book(17, Theme.ICON));
        heading.setIconTextGap(7);
        heading.setBorder(Ui.pad(12, 14, 12, 14));
        sidebar.add(heading, BorderLayout.NORTH);
        JScrollPane list = new JScrollPane(contents);
        list.setBorder(null);
        list.getViewport().setBackground(Theme.CONTENT);
        contents.setVisibleRowCount(chapters.size());
        sidebar.add(list);
        add(sidebar, BorderLayout.WEST);

        JPanel body = new JPanel(new BorderLayout());
        JPanel bar = new JPanel(new BorderLayout(8, 0));
        bar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(8, 10, 8, 14)));
        bar.add(back, BorderLayout.WEST);
        bar.add(title);
        search.setToolTipText("Find in this chapter");
        search.getAccessibleContext().setAccessibleName("Find in this chapter");
        results.setForeground(Theme.MUTED);
        search.addActionListener(e -> find(false));
        search.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void changedUpdate(javax.swing.event.DocumentEvent e) { results.setText(""); }
            public void insertUpdate(javax.swing.event.DocumentEvent e) { results.setText(""); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { results.setText(""); }
        });
        bar.add(Ui.row(results, search,
                Glyphs.button(Glyphs.chevron(14, Theme.ICON, 2), "Previous match", () -> find(true)),
                Glyphs.button(Glyphs.chevron(14, Theme.ICON, 1), "Next match", () -> find(false))), BorderLayout.EAST);
        body.add(bar, BorderLayout.NORTH);
        int mod = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        registerKeyboardAction(e -> { search.requestFocusInWindow(); search.selectAll(); },
                KeyStroke.getKeyStroke(KeyEvent.VK_F, mod), WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
        search.registerKeyboardAction(e -> find(true), KeyStroke.getKeyStroke(KeyEvent.VK_ENTER,
                InputEvent.SHIFT_DOWN_MASK), WHEN_FOCUSED);

        page.setEditable(false);
        page.setBorder(Ui.pad(0, 34, 0, 34));
        page.getAccessibleContext().setAccessibleName("Handbook article");
        page.addHyperlinkListener(e -> {
            if (e.getEventType() != HyperlinkEvent.EventType.ACTIVATED) return;
            String link = e.getDescription();
            if (link.startsWith("#source-")) showSource(link.substring("#source-".length()));
            else if (link.startsWith("#")) navigate(link.substring(1));
            else if (link.startsWith("https://") || link.startsWith("http://")) AboutDialog.open(link);
        });
        scroll.getViewport().addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) { fitDiagrams(); }
        });
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(18);
        body.add(scroll);
        add(body);
        Theme.bind(this, () -> {
            if (current != null) render(null, scroll.getVerticalScrollBar().getValue());
        });
    }

    void navigate(String anchor) {
        for (Chapter chapter : chapters) {
            if (!chapter.id().equals(anchor) && !chapter.html().contains("id=\"" + anchor + "\"")) continue;
            if (current != null) {
                history.push(new Position(current, scroll.getVerticalScrollBar().getValue()));
                if (history.size() > 100) history.removeLast();
            }
            current = chapter;
            render(anchor, 0);
            return;
        }
    }

    private void back() {
        if (history.isEmpty()) return;
        Position previous = history.pop();
        current = previous.chapter();
        render(null, previous.y());
    }

    private void render(String anchor, int y) {
        contents.setSelectedValue(current, true);
        title.setText(current.title());
        back.setEnabled(!history.isEmpty());
        results.setText("");
        var kit = Theme.htmlKit();
        var css = kit.getStyleSheet();
        String border = Theme.hex(Theme.BORDER);
        String surface = Theme.hex(Theme.BG);
        int size = Math.max(12, Theme.APP_FONT_SIZE);
        css.addRule("body { margin: 18px 0; background-color: " + Theme.hex(Theme.CONTENT)
                + "; font-family: sans-serif; font-size: " + size + "pt; }");
        css.addRule("h1 { margin: 0 0 10px 0; font-size: 165%; }");
        css.addRule("h2 { margin: 20px 0 6px 0; font-size: 130%; }");
        css.addRule("h3 { margin: 16px 0 4px 0; font-size: 110%; }");
        css.addRule("p { margin: 6px 0 8px 0; }");
        css.addRule("table { border-spacing: 0; width: 100%; margin-top: 8px; }");
        css.addRule("a { color: " + Theme.hex(FlatTabbedPaneUI.attentionInk(Theme.ACCENT, Theme.CONTENT)) + "; }");
        for (String cell : List.of("th", "td"))
            css.addRule(cell + " { text-align: left; vertical-align: top; padding: 5px 7px; border-bottom: 1px solid " + border + "; }");
        css.addRule("th { background-color: " + Theme.hex(Theme.HEADER) + "; }");
        css.addRule("pre { padding: 12px; margin: 9px 0; border: 1px solid " + border + "; }");
        for (String tag : List.of("pre", "code"))
            css.addRule(tag + " { background-color: " + surface + "; font-family: monospace; font-size: " + size + "pt; }");
        page.setEditorKit(kit);
        page.setBackground(Theme.CONTENT);
        page.setText("<html><body>" + diagrams(current.html()) + "</body></html>");
        fitDiagrams();
        page.setCaretPosition(0);
        HTMLDocument document = (HTMLDocument) page.getDocument();
        SwingUtilities.invokeLater(() -> {
            if (page.getDocument() != document) return;
            var element = anchor == null ? null : document.getElement(anchor);
            if (element == null) scroll.getVerticalScrollBar().setValue(y);
            else {
                try {
                    var bounds = page.modelToView2D(element.getStartOffset());
                    if (bounds != null) scroll.getVerticalScrollBar().setValue((int) bounds.getY() - 12);
                } catch (BadLocationException ignored) { }
            }
        });
    }

    private void showSource(String name) {
        String source = current.sources().get(name);
        if (source == null) return;
        JEditorPane text = new JEditorPane();
        text.setEditable(false);
        text.setEditorKit(Theme.htmlKit());
        text.setText("<html><body><pre>" + source + "</pre></body></html>");
        text.setCaretPosition(0);
        JScrollPane view = new JScrollPane(text);
        view.setPreferredSize(new Dimension(Math.min(800, getWidth() * 4 / 5), Math.min(520, getHeight() * 3 / 4)));
        JOptionPane.showMessageDialog(this, view, "Mermaid source", JOptionPane.PLAIN_MESSAGE);
    }

    private String diagrams(String html) {
        return Pattern.compile("<img src=\"([\\w-]+)\">").matcher(html).replaceAll(match -> {
            var image = Handbook.class.getResource("/opensuite/diagrams/" + match.group(1) + ".png");
            if (image == null) return "Diagram unavailable.";
            imageSizes.computeIfAbsent(image.toExternalForm(), key -> {
                ImageIcon icon = new ImageIcon(image);
                return new Dimension(icon.getIconWidth(), icon.getIconHeight());
            });
            return Matcher.quoteReplacement("<img src=\"" + image + "\">");
        });
    }

    // The PNGs are rendered at twice the Mermaid layout size. Preserve the aspect ratio
    // and keep text at its designed scale whenever the reading pane is wide enough.
    private void fitDiagrams() {
        int width = scroll.getViewport().getExtentSize().width;
        if (width <= 0 || !(page.getDocument() instanceof HTMLDocument doc)) return;
        int available = Math.max(1, width - page.getInsets().left - page.getInsets().right);
        for (var it = doc.getIterator(HTML.Tag.IMG); it.isValid(); it.next()) {
            Dimension image = imageSizes.get(it.getAttributes().getAttribute(HTML.Attribute.SRC));
            if (image == null || image.width <= 0) continue;
            int w = Math.min(available, image.width / 2);
            if (Integer.toString(w).equals(it.getAttributes().getAttribute(HTML.Attribute.WIDTH))) continue;
            int h = Math.round((float) w * image.height / image.width);
            SimpleAttributeSet attrs = new SimpleAttributeSet();
            attrs.addAttribute(HTML.Attribute.WIDTH, Integer.toString(w));
            attrs.addAttribute(HTML.Attribute.HEIGHT, Integer.toString(h));
            doc.setCharacterAttributes(it.getStartOffset(), 1, attrs, false);
        }
    }

    private void find(boolean reverse) {
        String query = search.getText();
        if (query.isEmpty()) { search.requestFocusInWindow(); return; }
        try {
            var doc = page.getDocument();
            String text = doc.getText(0, doc.getLength());
            var matches = Pattern.compile(query, Pattern.LITERAL | Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE)
                    .matcher(text);
            int first = -1, last = -1, target = -1, number = 0, total = 0;
            while (matches.find()) {
                int at = matches.start();
                if (first < 0) first = at;
                last = at;
                total++;
                if (reverse ? at < page.getSelectionStart() : target < 0 && at >= page.getSelectionEnd()) {
                    target = at;
                    number = total;
                }
            }
            if (first < 0) { results.setText("No matches"); return; }
            if (target < 0) { target = reverse ? last : first; number = reverse ? total : 1; }
            page.select(target, target + query.length());
            page.getCaret().setSelectionVisible(true);
            results.setText(number + " of " + total);
        } catch (BadLocationException ignored) { }
    }
}
