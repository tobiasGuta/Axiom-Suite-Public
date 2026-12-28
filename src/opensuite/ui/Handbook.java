package opensuite.ui;

import opensuite.core.ToolModule;

import javax.swing.*;
import java.awt.*;
import java.awt.event.HierarchyEvent;
import java.awt.event.KeyEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Desktop reader and proxy share one generated, offline handbook. */
public final class Handbook extends JPanel implements ToolModule {
    public static final String RESOURCE = "/opensuite/axiom-handbook.html";
    private HandbookReader reader;

    public Handbook() {
        super(new BorderLayout());
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing() && reader == null)
                showChapter("guide-home");
        });
    }

    @Override public String name() { return "handbook"; }
    @Override public Tab[] tabs() { return new Tab[]{new Tab(name(), this)}; }

    private void showChapter(String anchor) {
        if (reader == null) {
            try {
                reader = new HandbookReader(chapters());
                add(reader);
            } catch (IOException error) {
                removeAll();
                add(new JLabel("Cannot read the bundled handbook. " + error.getMessage(), SwingConstants.CENTER));
            }
            revalidate();
            repaint();
        }
        if (reader != null) reader.navigate(anchor);
    }

    /** A modal editor blocks the workbench. Give it an owned copy so the draft stays intact. */
    public static void open(Window owner, String anchor) {
        if (owner instanceof SuiteFrame frame) {
            JTabbedPane tabs = frame.tabsPane();
            for (int i = 0; i < tabs.getTabCount(); i++) {
                if (tabs.getComponentAt(i) instanceof Handbook guide) {
                    guide.showChapter(anchor);
                    tabs.setSelectedIndex(i);
                    return;
                }
            }
        }
        JDialog dialog = new JDialog(owner, "Axiom Suite handbook", Dialog.ModalityType.DOCUMENT_MODAL);
        Handbook guide = new Handbook();
        guide.showChapter(anchor);
        dialog.setContentPane(guide);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialog.getRootPane().registerKeyboardAction(e -> dialog.dispose(), KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        Rectangle screen = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        dialog.setSize(Math.min(1080, screen.width), Math.min(760, screen.height));
        dialog.setLocationRelativeTo(owner);
        dialog.setVisible(true);
    }

    record Chapter(String id, String title, String html, Map<String, String> sources) {
        @Override public String toString() { return title; }
    }

    // Swing lacks HTML details/summary. Keep diagram source outside the reading and search text.
    private static final Pattern FIGURE = Pattern.compile(
            "<figure [^>]*data-diagram=\"([\\w-]+)\"><img [^>]*><figcaption>(.*?)</figcaption>"
            + "<details><summary>Mermaid source</summary><pre>(.*?)</pre></details></figure>", Pattern.DOTALL);

    // Read only the wrappers emitted by tools/build-handbook.py, never a user or traffic document.
    static List<Chapter> chapters() throws IOException {
        String source;
        try (var stream = Handbook.class.getResourceAsStream(RESOURCE)) {
            if (stream == null) throw new IOException("Missing " + RESOURCE);
            source = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
        List<Chapter> chapters = new ArrayList<>();
        int start = source.indexOf("<nav ");
        int end = source.indexOf("</nav>");
        if (start < 0 || end < start) throw new IOException("Missing contents.");
        Matcher links = Pattern.compile("<a href=\"#(guide-[\\w-]+)\">([^<]+)</a>").matcher(source).region(start, end);
        while (links.find()) {
            String id = links.group(1);
            String tag = "<article id=\"" + id + "\">";
            int at = source.indexOf(tag, end);
            int stop = source.indexOf("</article>", at);
            if (at < 0 || stop < 0) throw new IOException("Missing chapter " + id);
            Map<String, String> sources = new HashMap<>();
            String html = FIGURE.matcher(source.substring(at + tag.length(), stop)).replaceAll(figure -> {
                String name = figure.group(1);
                sources.put(name, figure.group(3));
                return Matcher.quoteReplacement("<p align=\"center\"><img src=\"" + name + "\"></p>"
                        + "<p align=\"center\">" + figure.group(2) + " &nbsp; "
                        + "<a href=\"#source-" + name + "\">View Mermaid source</a></p>");
            }).replace("<a href=\"#contents\">Back to contents</a>", "")
                    .replaceAll("</?(?:span|thead|tbody)\\b[^>]*>", "");
            chapters.add(new Chapter(id, links.group(2).replace("&amp;", "&"), html, Map.copyOf(sources)));
        }
        if (chapters.isEmpty()) throw new IOException("No chapters found.");
        return List.copyOf(chapters);
    }
}
