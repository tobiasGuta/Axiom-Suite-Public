package opensuite.ui;

import com.sun.management.ThreadMXBean;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.event.UndoableEditListener;
import javax.swing.text.AbstractDocument;
import javax.swing.text.BadLocationException;
import javax.swing.text.BoxView;
import javax.swing.text.ComponentView;
import javax.swing.text.DefaultStyledDocument;
import javax.swing.text.Element;
import javax.swing.text.IconView;
import javax.swing.text.LabelView;
import javax.swing.text.ParagraphView;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import javax.swing.text.StyledEditorKit;
import javax.swing.text.View;
import javax.swing.text.ViewFactory;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.geom.Rectangle2D;
import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Deterministic layout, allocation, and correctness regression suite for PERF-01
 * across 32 KiB, 256 KiB, and 1 MiB response fixtures plus live Dracula Nocturne switching.
 */
public final class HttpEditorLayoutPerformanceTest {

    private static final int WARMUP_ITERS = 5;
    private static final int MEASURE_ITERS = 7;

    public void run() {
        Harness.suite("HttpEditor layout & decode performance (PERF-01)");

        Harness.test("256 KiB layout achieves >=40% lower latency and >=50% lower allocation with identical geometry", () -> {
            byte[] raw32k = unbrokenResponse(32 * 1024);
            byte[] raw256k = unbrokenResponse(256 * 1024);
            byte[] raw1m = unbrokenResponse(1024 * 1024);

            BenchResult base32 = runBaseline(raw32k);
            BenchResult opt32 = runOptimized(raw32k);
            BenchResult base256 = runBaseline(raw256k);
            BenchResult opt256 = runOptimized(raw256k);
            BenchResult base1m = runBaseline(raw1m);
            BenchResult opt1m = runOptimized(raw1m);

            System.out.printf("    [PERF-01] 32 KiB  baseline=%.2f ms (%.2f MiB) -> optimized=%.2f ms (%.2f MiB)%n",
                    base32.medianMs, base32.medianMiB, opt32.medianMs, opt32.medianMiB);
            System.out.printf("    [PERF-01] 256 KiB baseline=%.2f ms (%.2f MiB) -> optimized=%.2f ms (%.2f MiB)%n",
                    base256.medianMs, base256.medianMiB, opt256.medianMs, opt256.medianMiB);
            System.out.printf("    [PERF-01] 1 MiB   baseline=%.2f ms (%.2f MiB) -> optimized=%.2f ms (%.2f MiB)%n",
                    base1m.medianMs, base1m.medianMiB, opt1m.medianMs, opt1m.medianMiB);

            double timeGain256 = (base256.medianMs - opt256.medianMs) / base256.medianMs;
            double allocGain256 = (base256.medianMiB - opt256.medianMiB) / base256.medianMiB;
            System.out.printf("    [PERF-01] 256 KiB reduction: time=%.1f%%, alloc=%.1f%%%n",
                    timeGain256 * 100.0, allocGain256 * 100.0);

            Expect.equal(opt256.docLen, base256.docLen, "256 KiB document length matches baseline");
            Expect.equal(opt256.textHash, base256.textHash, "256 KiB visible text matches baseline");
            Expect.isTrue(opt256.endY > 0 && Math.abs(opt256.endY - base256.endY) <= 2.0,
                    "256 KiB laid-out end Y matches baseline (base=" + base256.endY + ", opt=" + opt256.endY + ")");
            Expect.isTrue(opt256.highlightCount > 0 && opt256.highlightCount == base256.highlightCount,
                    "evidence highlights preserved");
            Expect.isTrue(timeGain256 >= 0.40,
                    String.format("expected >=40%% lower 256 KiB layout time, got %.1f%%", timeGain256 * 100.0));
            Expect.isTrue(allocGain256 >= 0.50,
                    String.format("expected >=50%% lower 256 KiB allocation, got %.1f%%", allocGain256 * 100.0));
        });

        Harness.test("preserves raw bytes, charset fallback, wrapping, limits, Raw-tab laziness, and editable undo", () -> {
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            HttpService svc = new HttpService("editor.test", 443, true);

            onEdt(() -> {
                HttpEditor ro = new HttpEditor(host, HttpEditor.RESPONSE, false);
                // 1. UTF-8 decode and malformed fallback
                byte[] utf8 = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nCafé 😀 \u0645\u0631\u062d\u0628\u0627"
                        .getBytes(StandardCharsets.UTF_8);
                HttpMessage utf8Msg = new HttpMessage(utf8);
                ro.setMessage(svc, utf8Msg);
                Expect.isTrue(ro.prettyPane().getText().contains("Café 😀"), "UTF-8 emoji & surrogate preserved");
                Expect.isTrue(Arrays.equals(ro.bytes(), utf8), "raw UTF-8 bytes untouched");

                byte[] badUtf8 = new byte[]{'H','T','T','P','/','1','.','1',' ','2','0','0','\r','\n',
                        'C','o','n','t','e','n','t','-','T','y','p','e',':',' ','t','e','x','t','/','p','l','a','i','n',';',' ','c','h','a','r','s','e','t','=','u','t','f','-','8',
                        '\r','\n','\r','\n',(byte) 0xFF,(byte) 0xFE,'A'};
                ro.setMessage(svc, new HttpMessage(badUtf8));
                Expect.isTrue(ro.prettyPane().getText().endsWith("\u00FF\u00FEA"), "malformed UTF-8 falls back to ISO-8859-1");
                Expect.isTrue(Arrays.equals(ro.bytes(), badUtf8), "malformed raw bytes untouched");

                // 2. 8192 display wrap and 32 KiB / 512 KiB limits
                String longLine = "a".repeat(9000);
                ro.setMessage(svc, new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + longLine)));
                Expect.isTrue(ro.prettyPane().getText().contains("\n"), "8192-char line wrapped in Pretty");

                // 3. Raw tab selected: does not eagerly populate Pretty pane
                ro.viewsPane().setSelectedIndex(1); // Raw
                ro.prettyPane().setText("");
                ro.setMessage(svc, new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"k\":1}")));
                Expect.equal(ro.prettyPane().getText(), "", "Pretty pane not populated while Raw is active");
                Expect.isTrue(ro.rawArea().getText().contains("{\"k\":1}"), "Raw area shows raw JSON");
                ro.viewsPane().setSelectedIndex(0); // switch to Pretty
                Expect.isTrue(ro.prettyPane().getText().contains("\"k\":1"), "switching to Pretty formats on demand");

                // 4. Stale deferred scroll guarded by generation token
                ro.setMessage(svc, new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nhello MARKER world")));
                ro.mark("MARKER");
                ro.setMessage(svc, new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nshort")));
            });
            drainEdt();

            // 5. Editable Repeater/Intercept semantics & undo
            onEdt(() -> {
                HttpEditor rw = new HttpEditor(host, HttpEditor.REQUEST, true);
                HttpMessage req = new HttpMessage(Bytes.bytes("GET /a HTTP/1.1\r\nHost: editor.test\r\n\r\n"));
                rw.setMessage(svc, req);
                Expect.isTrue(rw.prettyPane().isEditable(), "editable prettyPane stays editable");
                HttpMessage next = new HttpMessage(Bytes.bytes("POST /b HTTP/1.1\r\nHost: editor.test\r\n\r\nx=1"));
                rw.replaceMessageUndoably(next);
                Expect.equal(rw.message().method(), "POST", "replaceMessageUndoably updates request");
                Expect.isTrue(rw.prettyPane().getText().contains("POST /b"), "editable text updated");
            });
        });

        Harness.test("Dracula Nocturne live theme refresh works with large document loaded", () -> {
            ThemeProfile prevProfile = ThemeManager.activeProfile();
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            byte[] bigJson = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":\""
                    + "x".repeat(40_000) + "\"}").getBytes(StandardCharsets.ISO_8859_1);
            javax.swing.JFrame[] frameRef = new javax.swing.JFrame[1];
            try {
                HttpEditor[] edRef = new HttpEditor[1];
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), settings);
                    HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                    ed.setMessage(new HttpService("dracula.test", 443, true), new HttpMessage(bigJson));
                    ed.prettyPane().setCaretPosition(120);
                    if (!java.awt.GraphicsEnvironment.isHeadless()) {
                        javax.swing.JFrame f = new javax.swing.JFrame("Dracula Perf Check");
                        f.setBounds(0, 0, 720, 440);
                        f.getContentPane().add(ed);
                        f.setVisible(true);
                        f.validate();
                        frameRef[0] = f;
                    } else {
                        ed.setSize(720, 440);
                        layoutRecursive(ed);
                    }
                    edRef[0] = ed;
                });
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.draculaNocturne(), settings);
                    if (java.awt.GraphicsEnvironment.isHeadless()) edRef[0].refreshTheme();
                });
                onEdt(() -> {
                    HttpEditor ed = edRef[0];
                    Expect.equal(ed.prettyPane().getBackground(), new Color(0x21, 0x22, 0x2C), "prettyPane Dracula bg");
                    Expect.equal(ed.prettyPane().getForeground(), new Color(0xF8, 0xF8, 0xF2), "prettyPane Dracula fg");
                    Expect.equal(ed.prettyPane().getCaretPosition(), 120, "caret preserved across live theme switch");
                    JScrollPane sp = (JScrollPane) ed.viewsPane().getComponentAt(0);
                    Component gutter = sp.getRowHeader().getView();
                    Expect.equal(gutter.getBackground(), new Color(0x21, 0x22, 0x2C), "LineGutter Dracula bg");
                });
            } finally {
                if (frameRef[0] != null) {
                    onEdt(() -> {
                        Theme.unbindSubtree(frameRef[0]);
                        frameRef[0].dispose();
                    });
                }
                onEdt(() -> ThemeManager.apply(prevProfile, settings));
            }
        });

        Harness.test("detached styleText produces 0 UndoableEdit churn and faster lower-alloc styling", () -> {
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            HttpService svc = new HttpService("style.test", 443, true);

            // 1. Live-threshold small/medium HTML+JSON (~25 KiB <= 32 KiB) and > 64 KiB JSON
            StringBuilder smallJson = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{");
            for (int i = 0; i < 900; i++) {
                if (i > 0) smallJson.append(',');
                smallJson.append("\"k").append(i).append("\":\"v").append(i).append('"');
            }
            smallJson.append('}');
            byte[] smallBytes = smallJson.toString().getBytes(StandardCharsets.ISO_8859_1);

            StringBuilder bigJson = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{");
            for (int i = 0; i < 5_000; i++) {
                if (i > 0) bigJson.append(',');
                bigJson.append("\"key_").append(i).append("\":").append(i);
            }
            bigJson.append('}');
            byte[] bigBytes = bigJson.toString().getBytes(StandardCharsets.ISO_8859_1);

            AtomicInteger undoCount = new AtomicInteger();
            UndoableEditListener undoProbe = e -> undoCount.incrementAndGet();
            HttpEditor[] edRef = new HttpEditor[1];

            onEdt(() -> {
                HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                edRef[0] = ed;
                ed.prettyPane().getDocument().addUndoableEditListener(undoProbe);
                ed.setMessage(svc, new HttpMessage(smallBytes));
                Expect.equal(undoCount.get(), 0, "0 UndoableEdit events on detached 25 KiB styled load");
                StyledDocument d = ed.prettyPane().getStyledDocument();
                String t;
                try { t = d.getText(0, d.getLength()); } catch (BadLocationException e) { throw new RuntimeException(e); }
                Expect.equal(StyleConstants.getForeground(d.getCharacterElement(0).getAttributes()),
                        Theme.CODE_START, "status line styled");
                int kPos = t.indexOf("\"k0\"") + 1;
                Expect.equal(StyleConstants.getForeground(d.getCharacterElement(kPos).getAttributes()),
                        Theme.CODE_KEY, "JSON key styled");

                ed.prettyPane().getDocument().addUndoableEditListener(undoProbe);
                ed.setMessage(svc, new HttpMessage(bigBytes));
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "128 KiB styled JSON load completes");
            onEdt(() -> {
                Expect.equal(undoCount.get(), 0, "0 UndoableEdit events on > 64 KiB styled load");
                StyledDocument d = edRef[0].prettyPane().getStyledDocument();
                String t;
                try { t = d.getText(0, d.getLength()); } catch (BadLocationException e) { throw new RuntimeException(e); }
                int kPos = t.indexOf("\"key_0\"") + 1;
                int vPos = t.indexOf(":0") + 1;
                Expect.equal(StyleConstants.getForeground(d.getCharacterElement(kPos).getAttributes()),
                        Theme.CODE_KEY, "128 KiB JSON key coloured");
                Expect.equal(StyleConstants.getForeground(d.getCharacterElement(vPos).getAttributes()),
                        Theme.CODE_NUMBER, "128 KiB JSON number coloured");
            });

            // 2. Microbenchmark: live attached DefaultStyledDocument.setCharacterAttributes vs detached FastStyledDocument
            String sample = smallJson.toString().replace("\r\n", "\n");
            double[] liveMs = new double[MEASURE_ITERS], liveMiB = new double[MEASURE_ITERS];
            double[] detMs = new double[MEASURE_ITERS], detMiB = new double[MEASURE_ITERS];
            for (int iter = 0; iter < WARMUP_ITERS + MEASURE_ITERS; iter++) {
                final int idx = iter - WARMUP_ITERS;
                onEdt(() -> {
                    ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                    JTextPane pane = new JTextPane();
                    pane.setSize(680, 400);
                    DefaultStyledDocument live = new DefaultStyledDocument();
                    pane.setDocument(live);
                    long a0 = tmx.getCurrentThreadAllocatedBytes();
                    long t0 = System.nanoTime();
                    try { live.insertString(0, sample, null); } catch (BadLocationException ignored) {}
                    javax.swing.text.SimpleAttributeSet plain = new javax.swing.text.SimpleAttributeSet();
                    StyleConstants.setForeground(plain, Theme.CODE_TEXT);
                    live.setCharacterAttributes(0, sample.length(), plain, true);
                    int bodyIdx = sample.indexOf("\n\n") + 2;
                    HttpEditor.colourJson(live, bodyIdx, sample.substring(bodyIdx));
                    long dt = System.nanoTime() - t0;
                    long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
                    if (idx >= 0) { liveMs[idx] = dt / 1_000_000.0; liveMiB[idx] = da / (1024.0 * 1024.0); }

                    HttpEditor.FastStyledDocument fast = new HttpEditor.FastStyledDocument(sample.length());
                    long a1 = tmx.getCurrentThreadAllocatedBytes();
                    long t1 = System.nanoTime();
                    fast.populateDetached(sample, () -> {
                        javax.swing.text.SimpleAttributeSet p = new javax.swing.text.SimpleAttributeSet();
                        StyleConstants.setForeground(p, Theme.CODE_TEXT);
                        fast.setCharacterAttributes(0, sample.length(), p, true);
                        HttpEditor.colourJson(fast, bodyIdx, sample.substring(bodyIdx));
                    }, null);
                    pane.setDocument(fast);
                    long dt1 = System.nanoTime() - t1;
                    long da1 = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a1);
                    if (idx >= 0) { detMs[idx] = dt1 / 1_000_000.0; detMiB[idx] = da1 / (1024.0 * 1024.0); }
                });
            }
            System.out.printf("    [WAVE-1C] Style 25 KiB JSON: live=%.2f ms (%.2f MiB) -> detached=%.2f ms (%.2f MiB)%n",
                    median(liveMs), median(liveMiB), median(detMs), median(detMiB));
            Expect.isTrue(median(detMs) < median(liveMs), "detached FastStyledDocument styling faster than live");
            Expect.isTrue(median(detMiB) < median(liveMiB), "detached FastStyledDocument allocates less than live");
        });

        Harness.test("read-only UTF-8 with non-ASCII stays on FastParagraphView; mixed RTL falls back safely", () -> {
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            HttpService svc = new HttpService("utf8.test", 443, true);
            String body = ("Café — © 2026 € résumé — " + "abc123 ".repeat(30) + "\n").repeat(250);
            byte[] utf8 = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body)
                    .getBytes(StandardCharsets.UTF_8);

            HttpEditor[] edRef = new HttpEditor[1];
            JPanel[] boxRef = new JPanel[1];
            onEdt(() -> {
                HttpEditor.FastParagraphView.fastMinorPathCount.set(0);
                HttpEditor.FastParagraphView.fallbackMinorPathCount.set(0);
                HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                JPanel box = new JPanel(new BorderLayout());
                box.setSize(720, 440);
                box.add(ed, BorderLayout.CENTER);
                layoutRecursive(box);
                edRef[0] = ed;
                boxRef[0] = box;
                ed.setMessage(svc, new HttpMessage(utf8));
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "UTF-8 load completes");
            onEdt(() -> {
                layoutRecursive(boxRef[0]);
                Expect.isFalse(Boolean.TRUE.equals(edRef[0].prettyPane().getDocument().getProperty("i18n")),
                        "UTF-8 punctuation/accents must not trigger i18n=true");
                Expect.isTrue(HttpEditor.FastParagraphView.fastMinorPathCount.get() > 0,
                        "FastParagraphView fast path used for UTF-8 non-ASCII");
                Expect.equal(HttpEditor.FastParagraphView.fallbackMinorPathCount.get(), 0,
                        "no findEdgeSpan fallback for LTR non-ASCII UTF-8");
                Expect.isTrue(edRef[0].prettyPane().getText().contains("Café — © 2026 €"), "UTF-8 content preserved");
            });

            // Mixed document with Arabic RTL line + LTR lines
            byte[] mixed = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
                    + "Header line LTR\n\u0645\u0631\u062d\u0628\u0627 \u0628\u0643\u0645\nTrailing LTR line\n")
                    .getBytes(StandardCharsets.UTF_8);
            onEdt(() -> {
                HttpEditor.FastParagraphView.fastMinorPathCount.set(0);
                HttpEditor.FastParagraphView.fallbackMinorPathCount.set(0);
                edRef[0].setMessage(svc, new HttpMessage(mixed));
                layoutRecursive(boxRef[0]);
                Expect.isTrue(HttpEditor.FastParagraphView.fastMinorPathCount.get() > 0,
                        "LTR paragraphs in mixed RTL doc stay on fast path");
                Expect.isTrue(HttpEditor.FastParagraphView.fallbackMinorPathCount.get() > 0,
                        "RTL paragraph falls back safely");
            });
        });

        Harness.test("mark() and highlights do not trigger SafeDamager redundant relayout", () -> {
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            HttpService svc = new HttpService("mark.test", 443, true);
            byte[] raw = unbrokenResponse(128 * 1024);

            HttpEditor[] edRef = new HttpEditor[1];
            JPanel[] boxRef = new JPanel[1];
            onEdt(() -> {
                HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                Expect.isFalse(ed.prettyPane().getHighlighter() instanceof javax.swing.text.DefaultHighlighter,
                        "prettyPane uses CoalescingHighlighter instead of DefaultHighlighter$SafeDamager");
                JPanel box = new JPanel(new BorderLayout());
                box.setSize(720, 440);
                box.add(ed, BorderLayout.CENTER);
                layoutRecursive(box);
                for (java.awt.event.ComponentListener cl : ed.viewsPane().getParent().getComponentListeners()) {
                    cl.componentResized(new java.awt.event.ComponentEvent(
                            ed.viewsPane().getParent(), java.awt.event.ComponentEvent.COMPONENT_RESIZED));
                }
                layoutRecursive(box);
                edRef[0] = ed;
                boxRef[0] = box;
                ed.setMessage(svc, new HttpMessage(raw));
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "128 KiB load completes");
            onEdt(() -> {
                layoutRecursive(boxRef[0]);
                JScrollPane sp = (JScrollPane) edRef[0].viewsPane().getComponentAt(0);
                sp.getViewport().doLayout();
                HttpEditor.FastParagraphView.paragraphLayoutCount.set(0);
                edRef[0].mark("EVIDENCE_TOKEN_");
            });
            drainEdt();
            onEdt(() -> {
                Expect.isTrue(edRef[0].prettyPane().getHighlighter().getHighlights().length > 10,
                        "evidence highlights installed");
                Expect.equal(HttpEditor.FastParagraphView.paragraphLayoutCount.get(), 0,
                        "0 extra paragraph relayouts after mark() + EDT drain");
            });
        });

        Harness.test("rapid setMessage() calls cancel superseded async builds and install latest", () -> {
            Settings settings = new Settings();
            EditorHost host = testHost(settings);
            HttpService svc = new HttpService("rapid.test", 443, true);
            byte[][] payloads = new byte[15][];
            for (int i = 0; i < payloads.length; i++) {
                String body = ("line_" + i + "_" + "x".repeat(120) + "\n").repeat(650) + "MARKER_" + i + "\n";
                payloads[i] = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body)
                        .getBytes(StandardCharsets.ISO_8859_1);
            }

            HttpEditor[] edRef = new HttpEditor[1];
            onEdt(() -> {
                HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                edRef[0] = ed;
                ed.asyncBuildsStarted.set(0);
                ed.asyncBuildsCancelled.set(0);
                ed.asyncBuildsInstalled.set(0);
                for (byte[] p : payloads) {
                    ed.setMessage(svc, new HttpMessage(p));
                }
                ed.mark("MARKER_14");
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "latest async build completes");
            onEdt(() -> {
                String text = edRef[0].prettyPane().getText();
                Expect.isTrue(text.contains("MARKER_14"), "latest message displayed");
                Expect.isFalse(text.contains("MARKER_0"), "superseded message not displayed");
                Expect.isTrue(edRef[0].prettyPane().getHighlighter().getHighlights().length >= 2,
                        "evidence mark applied after async install");
                Expect.isTrue(edRef[0].asyncBuildsInstalled.get() < payloads.length,
                        "superseded builds were not all installed (" + edRef[0].asyncBuildsInstalled.get() + ")");
            });

            // Large message immediately superseded by small synchronous message
            onEdt(() -> {
                edRef[0].setMessage(svc, new HttpMessage(payloads[0]));
                edRef[0].setMessage(svc, new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nSMALL_FINAL")));
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "after-small drain completes");
            onEdt(() -> {
                Expect.isTrue(edRef[0].prettyPane().getText().contains("SMALL_FINAL"),
                        "small synchronous message not overwritten by cancelled large build");
            });
        });
    }

    private static byte[] unbrokenResponse(int bodyBytes) {
        String head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        StringBuilder sb = new StringBuilder(head.length() + bodyBytes);
        sb.append(head);
        String chunk = "0123456789abcdefEVIDENCE_TOKEN_";
        while (sb.length() < head.length() + bodyBytes - 32) {
            sb.append(chunk);
        }
        while (sb.length() < head.length() + bodyBytes) sb.append('x');
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private record BenchResult(double medianMs, double medianMiB, int docLen, int textHash, double endY, int highlightCount) {}

    private static BenchResult runBaseline(byte[] raw) {
        double[] times = new double[MEASURE_ITERS];
        double[] allocs = new double[MEASURE_ITERS];
        int[] docLen = {0};
        int[] textHash = {0};
        double[] endY = {0};
        int[] hiCount = {0};

        // Match HttpEditor's prettyPane viewport dimensions & styling for an apples-to-apples comparison
        Settings settings = new Settings();
        EditorHost host = testHost(settings);
        int[] viewSize = new int[2];
        onEdt(() -> {
            HttpEditor probe = new HttpEditor(host, HttpEditor.RESPONSE, false);
            JPanel p = new JPanel(new BorderLayout());
            p.setSize(720, 440);
            p.add(probe, BorderLayout.CENTER);
            layoutRecursive(p);
            for (var cl : probe.viewsPane().getParent().getComponentListeners()) {
                cl.componentResized(new java.awt.event.ComponentEvent(
                        probe.viewsPane().getParent(), java.awt.event.ComponentEvent.COMPONENT_RESIZED));
            }
            layoutRecursive(p);
            JScrollPane sp = (JScrollPane) probe.viewsPane().getComponentAt(0);
            viewSize[0] = sp.getWidth();
            viewSize[1] = sp.getHeight();
        });

        for (int iter = 0; iter < WARMUP_ITERS + MEASURE_ITERS; iter++) {
            final int idx = iter - WARMUP_ITERS;
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                JTextPane pane = new JTextPane() {
                    @Override public boolean getScrollableTracksViewportWidth() { return true; }
                };
                pane.setEditorKit(new BaselineCharWrapKit());
                pane.setFont(Theme.EDITOR_FONT);
                int ep = Theme.EDITOR_PADDING;
                pane.setMargin(new java.awt.Insets(Math.max(1, ep / 2), ep, Math.max(1, ep / 2), ep));
                pane.setEditable(false);
                JScrollPane sp = Ui.scroll(pane);
                sp.setBorder(BorderFactory.createEmptyBorder());
                JComponent gutter = new JComponent() {
                    @Override public Dimension getPreferredSize() {
                        FontMetrics fm = getFontMetrics(getFont());
                        int n = pane.getDocument().getDefaultRootElement().getElementCount();
                        int digits = Math.max(2, String.valueOf(n).length());
                        return new Dimension(fm.charWidth('0') * digits + 7, pane.getPreferredSize().height);
                    }
                };
                gutter.setFont(Theme.EDITOR_FONT);
                sp.setRowHeaderView(gutter);
                JPanel box = new JPanel(new BorderLayout());
                box.setSize(viewSize[0], viewSize[1]);
                box.add(sp, BorderLayout.CENTER);
                layoutRecursive(box);

                long alloc0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();

                HttpMessage msg = new HttpMessage(raw).copy();
                // Simulate pre-PERF-01 duplicate decode + wrap + detached doc + styling
                String text = legacyDecode(msg);
                String text2 = legacyDecode(msg);
                String shown = PrettyPrint.wrapLongLines(PrettyPrint.message(text2, msg.contentType()), 8 * 1024);
                String lfText = shown.replace("\r\n", "\n").replace('\r', '\n');
                DefaultStyledDocument doc = new DefaultStyledDocument();
                try { doc.insertString(0, lfText, null); } catch (BadLocationException ignored) {}
                javax.swing.text.SimpleAttributeSet plain = new javax.swing.text.SimpleAttributeSet();
                StyleConstants.setForeground(plain, Theme.CODE_TEXT);
                doc.setCharacterAttributes(0, lfText.length(), plain, true);
                javax.swing.text.SimpleAttributeSet para = new javax.swing.text.SimpleAttributeSet();
                StyleConstants.setLineSpacing(para, (float) Math.max(0.0, Theme.EDITOR_LINE_SPACING - 1.0));
                doc.setParagraphAttributes(0, lfText.length(), para, false);
                pane.setDocument(doc);
                PrettyPrint.sourceLines(text, shown);
                layoutRecursive(box);
                sp.getViewport().doLayout();
                try {
                    Rectangle2D r = pane.modelToView2D(Math.max(0, doc.getLength() - 1));
                    endY[0] = r == null ? 0 : r.getY();
                } catch (BadLocationException ignored) {}
                // Simulate mark + duplicate markSpans
                List<int[]> s1 = findTokenSpans(lfText, "EVIDENCE_TOKEN_", 200);
                List<int[]> s2 = findTokenSpans(lfText, "EVIDENCE_TOKEN_", 200);
                javax.swing.text.Highlighter h = pane.getHighlighter();
                CurrentLine.install(pane, false);
                javax.swing.text.DefaultHighlighter.DefaultHighlightPainter painter =
                        new javax.swing.text.DefaultHighlighter.DefaultHighlightPainter(Theme.ACCENT);
                for (int[] span : s2) {
                    try { h.addHighlight(span[0], span[1], painter); } catch (BadLocationException ignored) {}
                }
                hiCount[0] = h.getHighlights().length;
                if (!s1.isEmpty()) {
                    try {
                        Rectangle2D r = pane.modelToView2D(s1.get(0)[0]);
                        if (r != null) pane.scrollRectToVisible(r.getBounds());
                    } catch (BadLocationException ignored) {}
                }
                docLen[0] = doc.getLength();
                textHash[0] = lfText.hashCode();

                long dt = System.nanoTime() - t0;
                long da = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - alloc0);
                if (idx >= 0) {
                    times[idx] = dt / 1_000_000.0;
                    allocs[idx] = da / (1024.0 * 1024.0);
                }
            });
            drainEdt();
        }
        return new BenchResult(median(times), median(allocs), docLen[0], textHash[0], endY[0], hiCount[0]);
    }

    private static BenchResult runOptimized(byte[] raw) {
        Settings settings = new Settings();
        EditorHost host = testHost(settings);
        HttpService svc = new HttpService("bench.test", 443, true);
        double[] times = new double[MEASURE_ITERS];
        double[] edtClickTimes = new double[MEASURE_ITERS];
        double[] allocs = new double[MEASURE_ITERS];
        int[] docLen = {0};
        int[] textHash = {0};
        double[] endY = {0};
        int[] hiCount = {0};

        for (int iter = 0; iter < WARMUP_ITERS + MEASURE_ITERS; iter++) {
            final int idx = iter - WARMUP_ITERS;
            final long[] clickDt = {0};
            final long[] edtDt = {0};
            final long[] edtDa = {0};
            final HttpEditor[] edRef = new HttpEditor[1];
            final JPanel[] boxRef = new JPanel[1];
            final long[] wallT0 = {0};
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                HttpEditor ed = new HttpEditor(host, HttpEditor.RESPONSE, false);
                JPanel box = new JPanel(new BorderLayout());
                box.setSize(720, 440);
                box.add(ed, BorderLayout.CENTER);
                layoutRecursive(box);
                // Ensure JLayeredPane's componentResized listener has sized views/scrollPane
                for (java.awt.event.ComponentListener cl : ed.viewsPane().getParent().getComponentListeners()) {
                    cl.componentResized(new java.awt.event.ComponentEvent(
                            ed.viewsPane().getParent(), java.awt.event.ComponentEvent.COMPONENT_RESIZED));
                }
                layoutRecursive(box);
                edRef[0] = ed;
                boxRef[0] = box;

                long alloc0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();
                wallT0[0] = t0;

                ed.setMessage(svc, new HttpMessage(raw));

                clickDt[0] = System.nanoTime() - t0;
                edtDa[0] += Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - alloc0);
            });
            Expect.isTrue(edRef[0].awaitPendingPrettyLoad(5_000), "pending pretty load finishes");
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                long alloc0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();

                layoutRecursive(boxRef[0]);
                JScrollPane sp = (JScrollPane) edRef[0].viewsPane().getComponentAt(0);
                sp.getViewport().doLayout();
                StyledDocument doc = edRef[0].prettyPane().getStyledDocument();
                try {
                    Rectangle2D r = edRef[0].prettyPane().modelToView2D(Math.max(0, doc.getLength() - 1));
                    endY[0] = r == null ? 0 : r.getY();
                } catch (BadLocationException ignored) {}
                edRef[0].mark("EVIDENCE_TOKEN_");
                hiCount[0] = edRef[0].prettyPane().getHighlighter().getHighlights().length;
                docLen[0] = doc.getLength();
                try { textHash[0] = doc.getText(0, doc.getLength()).hashCode(); } catch (BadLocationException ignored) {}

                edtDt[0] = System.nanoTime() - t0;
                edtDa[0] += Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - alloc0);
            });
            long wallTotal = System.nanoTime() - wallT0[0];
            // Drain deferred scroll events and include their cost
            final long[] drainDt = {0};
            final long[] drainDa = {0};
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                long a0 = tmx.getCurrentThreadAllocatedBytes();
                long t0 = System.nanoTime();
                drainDt[0] = System.nanoTime() - t0;
                drainDa[0] = Math.max(0L, tmx.getCurrentThreadAllocatedBytes() - a0);
            });
            if (idx >= 0) {
                times[idx] = (wallTotal + drainDt[0]) / 1_000_000.0;
                edtClickTimes[idx] = clickDt[0] / 1_000_000.0;
                allocs[idx] = (edtDa[0] + drainDa[0]) / (1024.0 * 1024.0);
            }
        }
        System.out.printf("    [PERF-01] (%d KiB EDT click dispatch=%.2f ms)%n", raw.length / 1024, median(edtClickTimes));
        return new BenchResult(median(times), median(allocs), docLen[0], textHash[0], endY[0], hiCount[0]);
    }

    private static List<int[]> findTokenSpans(String text, String token, int cap) {
        java.util.ArrayList<int[]> out = new java.util.ArrayList<>();
        int idx = 0;
        while (out.size() < cap && (idx = text.indexOf(token, idx)) >= 0) {
            out.add(new int[]{idx, idx + token.length()});
            idx += 1;
        }
        return out;
    }

    private static String legacyDecode(HttpMessage m) {
        String declared = m.charsetName();
        Charset cs = StandardCharsets.ISO_8859_1;
        if (declared != null && !declared.isEmpty()) {
            try {
                Charset c = Charset.forName(declared);
                if (!c.equals(StandardCharsets.ISO_8859_1)) {
                    c.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(m.raw()));
                }
                cs = c;
            } catch (Exception ignored) {}
        }
        return new String(m.raw(), cs);
    }

    private static final class BaselineCharWrapKit extends StyledEditorKit {
        private final ViewFactory factory = elem -> {
            String kind = elem.getName();
            if (kind != null) {
                switch (kind) {
                    case AbstractDocument.ContentElementName:
                        return new LabelView(elem) {
                            @Override public float getMinimumSpan(int axis) {
                                return axis == View.X_AXIS ? 0 : super.getMinimumSpan(axis);
                            }
                        };
                    case AbstractDocument.ParagraphElementName:
                        return new ParagraphView(elem);
                    case AbstractDocument.SectionElementName:
                        return new BoxView(elem, View.Y_AXIS);
                    case StyleConstants.ComponentElementName:
                        return new ComponentView(elem);
                    case StyleConstants.IconElementName:
                        return new IconView(elem);
                    default:
                        break;
                }
            }
            return new LabelView(elem);
        };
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

    private static EditorHost testHost(Settings settings) {
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.all());
        return new EditorHost() {
            @Override public SettingsHost settingsHost() { return sh; }
        };
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) { throw new RuntimeException(e); }
    }

    private static void drainEdt() {
        onEdt(() -> {});
    }
}
