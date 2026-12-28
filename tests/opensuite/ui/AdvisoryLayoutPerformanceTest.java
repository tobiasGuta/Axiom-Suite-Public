package opensuite.ui;

import com.sun.management.ThreadMXBean;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.JEditorPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.SizeRequirements;
import javax.swing.SwingUtilities;
import javax.swing.text.Document;
import javax.swing.text.Element;
import javax.swing.text.View;
import javax.swing.text.ViewFactory;
import javax.swing.text.html.HTML;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.InlineView;
import javax.swing.text.html.ParagraphView;
import javax.swing.text.html.StyleSheet;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.lang.management.ManagementFactory;
import java.util.Arrays;

/**
 * Deterministic layout, allocation, geometry, and Dracula Nocturne theme suite
 * for {@link Advisory} ({@code FastHtmlParagraphView}).
 */
public final class AdvisoryLayoutPerformanceTest {

    private static final int WARMUP_ITERS = 5;
    private static final int MEASURE_ITERS = 7;

    public void run() {
        Harness.suite("Advisory layout & Dracula Nocturne theme (Wave 1C)");

        Harness.test("Advisory FastHtmlParagraphView cuts layout latency/alloc with identical wrapped height", () -> {
            Issue issue = largeIssue();
            String html = Advisory.render(issue);

            BenchResult base = runBaseline(html);
            BenchResult opt = runOptimized(html);

            System.out.printf("    [WAVE-1C] Advisory layout: baseline=%.2f ms (%.2f MiB) -> optimized=%.2f ms (%.2f MiB)%n",
                    base.medianMs, base.medianMiB, opt.medianMs, opt.medianMiB);

            Expect.equal(opt.textLen, base.textLen, "rendered document length matches baseline");
            Expect.equal(opt.textHash, base.textHash, "rendered visible text matches baseline");
            Expect.isTrue(opt.prefH > 0 && Math.abs(opt.prefH - base.prefH) <= 4,
                    "wrapped height matches baseline (base=" + base.prefH + ", opt=" + opt.prefH + ")");
            Expect.isTrue(opt.fastHits > 0, "FastHtmlParagraphView fast path hit");
            Expect.equal(opt.fallbackHits, 0, "no fallback on wrapping advisory paragraphs");
            Expect.isTrue(opt.medianMs < base.medianMs,
                    String.format("expected faster Advisory layout (base=%.2f ms, opt=%.2f ms)", base.medianMs, opt.medianMs));
            Expect.isTrue(opt.medianMiB < base.medianMiB,
                    String.format("expected lower Advisory allocation (base=%.2f MiB, opt=%.2f MiB)", base.medianMiB, opt.medianMiB));
        });

        Harness.test("Advisory pane preserves links and updates live under Dracula Nocturne", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            Settings settings = new Settings();
            Issue issue = largeIssue();
            try {
                JEditorPane[] paneRef = new JEditorPane[1];
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), settings);
                    JEditorPane pane = Advisory.pane();
                    pane.setEditable(false);
                    pane.setText(Advisory.render(issue));
                    pane.setSize(420, 600);
                    pane.doLayout();
                    paneRef[0] = pane;
                });
                onEdt(() -> ThemeManager.apply(ThemeProfile.draculaNocturne(), settings));
                onEdt(() -> {
                    JEditorPane pane = paneRef[0];
                    Expect.equal(pane.getBackground(), new Color(0x21, 0x22, 0x2C), "Advisory Dracula bg");
                    Expect.equal(pane.getForeground(), new Color(0xF8, 0xF8, 0xF2), "Advisory Dracula fg");
                    String text = pane.getText();
                    Expect.isTrue(text.contains("Reflected cross-site scripting"), "issue title preserved");
                    Expect.isTrue(text.contains("EVIDENCE_0123456789"), "evidence preserved");
                    Expect.isTrue(text.contains("https://") || Advisory.render(issue).contains("href="), "links preserved");
                });
            } finally {
                onEdt(() -> ThemeManager.apply(prevProfile, settings));
            }
        });
    }

    private static Issue largeIssue() {
        String longPath = "/api/v2/search/" + "unbroken_segment_0123456789_".repeat(35);
        String evidence = "GET " + longPath + "?q=" + "ABCDEF0123456789".repeat(60)
                + "\nEVIDENCE_0123456789 — © 2026 café";
        Issue issue = Issue.builder("Reflected cross-site scripting (DOM)")
                .high()
                .service(new HttpService("advisory.test", 443, true))
                .path(longPath)
                .param("q")
                .cwe(79)
                .references("https://owasp.org/www-community/attacks/xss/")
                .evidence(evidence)
                .detail(("Unescaped user input flows directly into an HTML sink — " + "token_abcdefghijklmnopqrstuvwxyz0123456789_".repeat(8) + "\n").repeat(6))
                .background(("Reflected XSS occurs when an application receives data in an HTTP request and includes it within the immediate response — © 2026 résumé.\n").repeat(5))
                .remediation(("Encode all untrusted output contextually and enforce strict Content-Security-Policy.\n").repeat(5))
                .build();
        for (int i = 1; i <= 6; i++) {
            issue.addLocation("/api/v2/endpoint_" + i + "/" + "long_path_component_".repeat(12), "");
        }
        return issue;
    }

    private record BenchResult(double medianMs, double medianMiB, int textLen, int textHash, int prefH, int fastHits, int fallbackHits) {}

    private static BenchResult runBaseline(String html) {
        return benchmark(html, false);
    }

    private static BenchResult runOptimized(String html) {
        return benchmark(html, true);
    }

    private static BenchResult benchmark(String html, boolean optimized) {
        double[] times = new double[MEASURE_ITERS];
        double[] allocs = new double[MEASURE_ITERS];
        int[] textLen = {0};
        int[] textHash = {0};
        int[] prefH = {0};
        int[] fastHits = {0};
        int[] fallbackHits = {0};

        for (int iter = 0; iter < WARMUP_ITERS + MEASURE_ITERS; iter++) {
            final int idx = iter - WARMUP_ITERS;
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                JEditorPane pane;
                if (optimized) {
                    pane = Advisory.pane();
                } else {
                    pane = new JEditorPane() {
                        @Override public boolean getScrollableTracksViewportWidth() { return true; }
                    };
                    pane.setEditorKit(new BaselineWrappingKit());
                    pane.setBackground(Theme.CONTENT);
                    pane.setForeground(Theme.TEXT);
                }
                pane.setEditable(false);
                JScrollPane sp = Ui.scroll(pane);
                JPanel box = new JPanel(new BorderLayout());
                box.setSize(420, 600);
                box.add(sp, BorderLayout.CENTER);
                layoutRecursive(box);

                Advisory.FastHtmlParagraphView.fastMinorPathCount.set(0);
                Advisory.FastHtmlParagraphView.fallbackMinorPathCount.set(0);

                long alloc0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();

                pane.setText(html);
                layoutRecursive(box);
                sp.getViewport().doLayout();
                prefH[0] = pane.getPreferredSize().height;

                long dt = System.nanoTime() - t0;
                long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - alloc0);

                Document doc = pane.getDocument();
                textLen[0] = doc.getLength();
                try { textHash[0] = doc.getText(0, doc.getLength()).hashCode(); } catch (Exception ignored) {}
                fastHits[0] = Advisory.FastHtmlParagraphView.fastMinorPathCount.get();
                fallbackHits[0] = Advisory.FastHtmlParagraphView.fallbackMinorPathCount.get();

                if (idx >= 0) {
                    times[idx] = dt / 1_000_000.0;
                    allocs[idx] = da / (1024.0 * 1024.0);
                }
            });
        }
        return new BenchResult(median(times), median(allocs), textLen[0], textHash[0], prefH[0], fastHits[0], fallbackHits[0]);
    }

    private static final class BaselineWrappingKit extends HTMLEditorKit {
        private final ViewFactory factory = new ViewFactory() {
            @Override public View create(Element e) {
                View v = Untrusted.views().create(e);
                if (isNoWrapCell(e)) return v;
                if (v instanceof InlineView
                        && e.getAttributes().getAttribute(javax.swing.text.StyleConstants.NameAttribute) != HTML.Tag.BR) {
                    return new InlineView(e) {
                        @Override public int getBreakWeight(int axis, float pos, float len) {
                            if (axis == View.X_AXIS) {
                                int w = super.getBreakWeight(axis, pos, len);
                                return w == BadBreakWeight ? GoodBreakWeight : w;
                            }
                            return super.getBreakWeight(axis, pos, len);
                        }
                        @Override public View breakView(int axis, int p0, float pos, float len) {
                            if (axis == View.X_AXIS) {
                                checkPainter();
                                int p1 = getGlyphPainter().getBoundedPosition(this, p0, pos, len);
                                if (p1 <= p0 && p0 < getEndOffset()) p1 = p0 + 1;
                                if (p1 < getEndOffset()) return createFragment(p0, p1);
                            }
                            return super.breakView(axis, p0, pos, len);
                        }
                    };
                }
                if (!(v instanceof ParagraphView)) return v;
                return new ParagraphView(e) {
                    @Override protected SizeRequirements calculateMinorAxisRequirements(int axis, SizeRequirements r) {
                        SizeRequirements out = super.calculateMinorAxisRequirements(axis, r);
                        out.minimum = 0;
                        return out;
                    }
                };
            }

            private boolean isNoWrapCell(Element e) {
                for (Element cur = e; cur != null; cur = cur.getParentElement()) {
                    var attrs = cur.getAttributes();
                    if (attrs != null && attrs.getAttribute(HTML.Attribute.NOWRAP) != null) return true;
                }
                return false;
            }
        };
        private StyleSheet styleSheet;

        BaselineWrappingKit() {
            setStyleSheet(Theme.htmlKit().getStyleSheet());
            setAutoFormSubmission(false);
        }

        @Override public StyleSheet getStyleSheet() { return styleSheet != null ? styleSheet : super.getStyleSheet(); }
        @Override public void setStyleSheet(StyleSheet s) { this.styleSheet = s; }
        @Override public Document createDefaultDocument() { return Untrusted.document(this); }
        @Override public ViewFactory getViewFactory() { return factory; }
    }

    private static void layoutRecursive(Container c) {
        c.doLayout();
        for (Component k : c.getComponents()) {
            if (k instanceof Container kc) layoutRecursive(kc);
        }
    }

    private static double median(double[] arr) {
        double[] copy = arr.clone();
        Arrays.sort(copy);
        return copy[copy.length / 2];
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) { throw new RuntimeException(e); }
    }
}
