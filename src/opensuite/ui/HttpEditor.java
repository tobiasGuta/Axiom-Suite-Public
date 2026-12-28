package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Param;
import opensuite.core.Settings;
import opensuite.ui.api.Capability;
import opensuite.ui.api.EditorHost;
import opensuite.ui.settings.EditorOptions;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.UndoableEditListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.text.*;
import java.awt.*;
import java.awt.event.*;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The canonical request/response viewer and editor shared across offline preview,
 * restricted laboratory, and full desktop modes: a Pretty (syntax-highlighted) /
 * Raw / Hex tab set, an Inspector panel docked on the right with
 * collapsible parameter, header, and selection sections, and a search bar along the bottom.
 *
 * <p>Views are gated by a bitmask: {@link #REQUEST} (1) for requests, {@link #RESPONSE} (2)
 * for responses. Formatting and syntax colouring are strictly presentation-only and never
 * mutate the underlying retained message bytes.
 */
public class HttpEditor extends JPanel implements Theme.Editor {

    public static final int REQUEST  = 1;
    public static final int RESPONSE = 2;

    public interface ActionProvider { void contribute(JPopupMenu menu); }

    private static final int MAX_DECORATE_CHARS = 512 * 1024;
    private static final int MAX_LIVE_STYLE_CHARS = 32 * 1024;
    private static final int ASYNC_FORMAT_BYTES = 64 * 1024;
    private static final int MAX_DISPLAY_LINE_CHARS = 8 * 1024;
    private static final int INSPECTOR_AUTO_OPEN_WIDTH = 820;
    private static final Pattern JSON_NUMBER_PATTERN =
            Pattern.compile("(?<![\\w\"])-?\\d+(\\.\\d+)?([eE][+-]?\\d+)?");
    private static final ExecutorService PRETTY_WORKER = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "opensuite-editor-format");
        t.setDaemon(true);
        return t;
    });
    private static final ConcurrentHashMap<Long, AttributeSet> STYLE_CACHE = new ConcurrentHashMap<>();

    private final JLabel titleLabel = new JLabel();
    private final JPanel titleBar = new JPanel(new BorderLayout());

    /** Hide the Request/Response heading, for a host that draws its own. */
    public void setTitleVisible(boolean visible) { titleBar.setVisible(visible); }

    /** The heading above the views, where the default ("Request" or "Response") does not fit. */
    public void setTitle(String text) { titleLabel.setText(text); }

    /** Put a control (such as a layout switch) at the right end of the heading row. */
    public void setTitleTrailing(JComponent c) { titleBar.add(c, BorderLayout.EAST); titleBar.revalidate(); }

    private final int flags;
    private final boolean editable;
    private EditorHost host;

    protected final EditorHost host() { return host; }

    protected final void setHost(EditorHost next) {
        this.host = Objects.requireNonNull(next, "EditorHost");
        refreshHostControls();
        watchSettings(this);
        if (extViews != null && extViews.isEmpty()) extViews = null;
        viewSignature = null;
        applyViewSettings();
        if (inspector != null) inspector.rebuild();
        placeDock();
        applyWorkspaceLayout(settings());
    }

    private HttpMessage message = new HttpMessage(new byte[0]);
    private HttpService service;
    private HttpMessage relatedRequest;
    private java.nio.charset.Charset charsetOverride;
    private int tabRowReserve;

    private static final class ReserveTabUI extends opensuite.ui.theme.FlatTabbedPaneUI {
        private int reserve;

        ReserveTabUI(int initialReserve) {
            this.reserve = initialReserve;
        }

        @Override protected void installDefaults() {
            super.installDefaults();
            tabPane.setBackground(Theme.CONTENT);
            tabInsets = new Insets(8, 14, 7, 13);
            apply();
        }

        @Override protected boolean fillsSelectedTab() { return false; }
        @Override protected int labelInset() { return 15; }

        void setReserve(int r) {
            if (r == reserve) return;
            reserve = r;
            apply();
            if (tabPane != null) { tabPane.revalidate(); tabPane.repaint(); }
        }

        private void apply() {
            if (contentBorderInsets == null) return;
            contentBorderInsets = new Insets(contentBorderInsets.top, contentBorderInsets.left,
                    contentBorderInsets.bottom, -reserve);
        }
    }

    private final JTabbedPane views = new JTabbedPane() {
        @Override public void updateUI() { setUI(new ReserveTabUI(tabRowReserve)); }
    };
    private boolean wrapLines = true;

    private final JTextPane prettyPane = new JTextPane() {
        @Override public boolean getScrollableTracksViewportWidth() { return wrapLines; }
    };

    private static final class CharWrapLabelView extends LabelView {
        private final MonospaceGlyphPainter monoPainter;

        CharWrapLabelView(Element elem, MonospaceGlyphPainter monoPainter) {
            super(elem);
            this.monoPainter = monoPainter;
        }

        @Override public float getMinimumSpan(int axis) {
            return axis == View.X_AXIS ? 0 : super.getMinimumSpan(axis);
        }

        @Override protected void checkPainter() {
            if (getGlyphPainter() == null) {
                super.checkPainter();
                if (monoPainter != null && getDocument() instanceof FastStyledDocument doc
                        && !Boolean.TRUE.equals(doc.getProperty("i18n"))) {
                    monoPainter.setDelegate(getGlyphPainter());
                    setGlyphPainter(monoPainter);
                }
            }
        }
    }

    private static final class MonospaceGlyphPainter extends GlyphView.GlyphPainter {
        private GlyphView.GlyphPainter delegate;
        private Font cachedFont;
        private FontMetrics cachedFm;
        private float monoWidth;
        private float height;
        private float ascent;
        private float descent;
        private boolean uniformAscii;

        void setDelegate(GlyphView.GlyphPainter d) {
            if (this.delegate == null) this.delegate = d;
        }

        private void sync(GlyphView v) {
            Font f = v.getFont();
            Container c = v.getContainer();
            FontMetrics fm = c != null ? c.getFontMetrics(f) : Toolkit.getDefaultToolkit().getFontMetrics(f);
            if (f == cachedFont && fm == cachedFm) return;
            cachedFont = f;
            cachedFm = fm;
            height = fm.getHeight();
            ascent = fm.getAscent();
            descent = fm.getDescent();
            int w = fm.charWidth('0');
            boolean ok = w > 0 && fm.charWidth('\n') == 0;
            if (ok) {
                char[] probe = new char[0x7F - 0x20];
                for (int ch = 0x20; ch <= 0x7E; ch++) {
                    if (fm.charWidth(ch) != w) { ok = false; break; }
                    probe[ch - 0x20] = (char) ch;
                }
                if (ok) {
                    if (fm.charsWidth(probe, 0, probe.length) != probe.length * w) ok = false;
                    else {
                        double sbW = f.getStringBounds(probe, 0, probe.length, fm.getFontRenderContext()).getWidth();
                        if (Math.abs(sbW - (double) (probe.length * w)) > 0.01) ok = false;
                    }
                }
            }
            uniformAscii = ok;
            monoWidth = w;
        }

        private boolean canUseMonoFastPath(GlyphView v) {
            if (!uniformAscii) return false;
            if (!(v.getDocument() instanceof FastStyledDocument fdoc)) return false;
            if (!fdoc.isLinePlainAscii(v.getStartOffset())) return false;
            Element parent = v.getElement().getParentElement();
            return parent != null && StyleConstants.getAlignment(parent.getAttributes()) == StyleConstants.ALIGN_LEFT;
        }

        @Override public float getSpan(GlyphView v, int p0, int p1, TabExpander e, float x) {
            sync(v);
            if (!canUseMonoFastPath(v)) return delegate.getSpan(v, p0, p1, e, x);
            int paraEnd = v.getElement().getParentElement().getEndOffset();
            int visible = Math.max(0, (p1 - p0) - (p1 >= paraEnd ? 1 : 0));
            return visible * monoWidth;
        }

        @Override public float getHeight(GlyphView v) {
            sync(v);
            return height;
        }

        @Override public float getAscent(GlyphView v) {
            sync(v);
            return ascent;
        }

        @Override public float getDescent(GlyphView v) {
            sync(v);
            return descent;
        }

        @Override public void paint(GlyphView v, Graphics g, Shape a, int p0, int p1) {
            delegate.paint(v, g, a, p0, p1);
        }

        @Override public Shape modelToView(GlyphView v, int pos, Position.Bias bias, Shape a) throws BadLocationException {
            return delegate.modelToView(v, pos, bias, a);
        }

        @Override public int viewToModel(GlyphView v, float x, float y, Shape a, Position.Bias[] biasReturn) {
            return delegate.viewToModel(v, x, y, a, biasReturn);
        }

        @Override public int getBoundedPosition(GlyphView v, int p0, float x, float len) {
            sync(v);
            if (!canUseMonoFastPath(v)) return delegate.getBoundedPosition(v, p0, x, len);
            int p1 = v.getEndOffset();
            if (len <= 0f) return p0;
            int paraEnd = v.getElement().getParentElement().getEndOffset();
            boolean hasTrailingNl = p1 >= paraEnd;
            int visible = Math.max(0, (p1 - p0) - (hasTrailingNl ? 1 : 0));
            int fit = Math.min(visible, (int) (len / monoWidth));
            while (fit < visible && x + (fit + 1) * monoWidth <= x + len) fit++;
            while (fit > 0 && x + fit * monoWidth > x + len) fit--;
            return fit >= visible ? p1 : (p0 + fit);
        }

        @Override public GlyphView.GlyphPainter getPainter(GlyphView v, int p0, int p1) {
            Document doc = v.getDocument();
            if (doc instanceof FastStyledDocument && !Boolean.TRUE.equals(doc.getProperty("i18n"))) {
                return this;
            }
            return delegate.getPainter(v, p0, p1);
        }

        @Override public int getNextVisualPositionFrom(GlyphView v, int pos, Position.Bias b, Shape a,
                int direction, Position.Bias[] biasRet) throws BadLocationException {
            return delegate.getNextVisualPositionFrom(v, pos, b, a, direction, biasRet);
        }
    }

    static final class FastParagraphView extends ParagraphView {
        static final AtomicInteger fastMinorPathCount = new AtomicInteger();
        static final AtomicInteger fallbackMinorPathCount = new AtomicInteger();
        static final AtomicInteger paragraphLayoutCount = new AtomicInteger();

        private final boolean readOnly;
        private final BooleanSupplier wrapEnabled;

        FastParagraphView(Element elem, boolean readOnly, BooleanSupplier wrapEnabled) {
            super(elem);
            this.readOnly = readOnly;
            this.wrapEnabled = wrapEnabled;
        }

        @Override protected void layout(int width, int height) {
            paragraphLayoutCount.incrementAndGet();
            super.layout(width, height);
        }

        private boolean canUseFastMinorRequirements(int axis) {
            if (axis != View.X_AXIS || !readOnly || !wrapEnabled.getAsBoolean()) return false;
            if (firstLineIndent != 0 || layoutPool == null) return false;
            if (!(getContainer() instanceof JTextComponent tc) || tc.isEditable()) return false;
            Document doc = getDocument();
            if (doc == null) return false;
            if (Boolean.TRUE.equals(doc.getProperty("i18n")) && doc instanceof AbstractDocument ad) {
                Element bidiRoot = ad.getBidiRootElement();
                if (bidiRoot != null) {
                    int start = getStartOffset();
                    int end = getEndOffset();
                    int idx = bidiRoot.getElementIndex(start);
                    Element run = bidiRoot.getElement(idx);
                    if (run == null || run.getEndOffset() < end
                            || StyleConstants.getBidiLevel(run.getAttributes()) != 0) {
                        return false;
                    }
                }
            }
            int count = getLayoutViewCount();
            for (int i = 0; i < count; i++) {
                if (!(getLayoutView(i) instanceof CharWrapLabelView)) return false;
            }
            return true;
        }

        @Override protected SizeRequirements calculateMinorAxisRequirements(int axis, SizeRequirements r) {
            if (!canUseFastMinorRequirements(axis)) {
                fallbackMinorPathCount.incrementAndGet();
                return super.calculateMinorAxisRequirements(axis, r);
            }
            fastMinorPathCount.incrementAndGet();
            if (r == null) r = new SizeRequirements();
            int chars = Math.max(0, getEndOffset() - getStartOffset() - 1);
            int cw = 8;
            if (getContainer() instanceof JTextComponent tc) {
                Font f = tc.getFont();
                if (f != null) cw = Math.max(1, tc.getFontMetrics(f).charWidth('0'));
            }
            long pref = (long) chars * cw;
            r.minimum = 0;
            r.preferred = (int) Math.min(Integer.MAX_VALUE / 2, pref);
            r.maximum = Integer.MAX_VALUE;
            r.alignment = 0.5f;
            return r;
        }
    }

    private static final class CharWrapKit extends StyledEditorKit {
        private final ViewFactory factory;

        CharWrapKit(boolean readOnly, BooleanSupplier wrapEnabled) {
            MonospaceGlyphPainter monoPainter = readOnly ? new MonospaceGlyphPainter() : null;
            this.factory = elem -> {
                String kind = elem.getName();
                if (kind != null) {
                    switch (kind) {
                        case AbstractDocument.ContentElementName:
                            return new CharWrapLabelView(elem, monoPainter);
                        case AbstractDocument.ParagraphElementName:
                            return new FastParagraphView(elem, readOnly, wrapEnabled);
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
        }

        @Override public Document createDefaultDocument() { return new FastStyledDocument(256); }
        @Override public ViewFactory getViewFactory() { return factory; }
    }

    static final class FastStyledDocument extends DefaultStyledDocument {
        private boolean building;
        private boolean suppressEvents;
        private int stagedLength;
        private AttributeSet stagedDefaultCharAttrs;
        private AttributeSet stagedParaAttrs;
        private int[] spanStarts;
        private int[] spanEnds;
        private AttributeSet[] spanAttrs;
        private int spanCount;
        private boolean allPlainAscii;
        private boolean[] linePlainAscii;

        FastStyledDocument(int initialCapacity) {
            super(new GapContent(Math.max(256, initialCapacity + 16)), new StyleContext());
        }

        @Override public int getLength() {
            return building ? stagedLength : super.getLength();
        }

        @Override protected void fireInsertUpdate(DocumentEvent e) {
            if (!suppressEvents) super.fireInsertUpdate(e);
        }

        @Override protected void fireRemoveUpdate(DocumentEvent e) {
            if (!suppressEvents) super.fireRemoveUpdate(e);
        }

        @Override protected void fireChangedUpdate(DocumentEvent e) {
            if (!suppressEvents) super.fireChangedUpdate(e);
        }

        @Override protected void fireUndoableEditUpdate(javax.swing.event.UndoableEditEvent e) {
            if (!suppressEvents) super.fireUndoableEditUpdate(e);
        }

        @Override protected void insertUpdate(DefaultDocumentEvent chng, AttributeSet attr) {
            allPlainAscii = false;
            linePlainAscii = null;
            super.insertUpdate(chng, attr);
        }

        @Override protected void removeUpdate(DefaultDocumentEvent chng) {
            allPlainAscii = false;
            linePlainAscii = null;
            super.removeUpdate(chng);
        }

        @Override public void setCharacterAttributes(int offset, int length, AttributeSet s, boolean replace) {
            if (!building) {
                super.setCharacterAttributes(offset, length, s, replace);
                return;
            }
            if (length <= 0 || s == null) return;
            if (replace && offset == 0 && length == stagedLength) {
                stagedDefaultCharAttrs = s;
                return;
            }
            int end = Math.min(stagedLength, offset + length);
            int start = Math.max(0, offset);
            if (end <= start) return;
            if (spanStarts == null) {
                spanStarts = new int[256];
                spanEnds = new int[256];
                spanAttrs = new AttributeSet[256];
            } else if (spanCount == spanStarts.length) {
                int cap = spanStarts.length * 2;
                spanStarts = Arrays.copyOf(spanStarts, cap);
                spanEnds = Arrays.copyOf(spanEnds, cap);
                spanAttrs = Arrays.copyOf(spanAttrs, cap);
            }
            spanStarts[spanCount] = start;
            spanEnds[spanCount] = end;
            spanAttrs[spanCount] = s;
            spanCount++;
        }

        @Override public void setParagraphAttributes(int offset, int length, AttributeSet s, boolean replace) {
            if (!building) {
                super.setParagraphAttributes(offset, length, s, replace);
                return;
            }
            if (s != null) stagedParaAttrs = s;
        }

        boolean isLinePlainAscii(int offset) {
            if (allPlainAscii) return true;
            if (linePlainAscii == null) return false;
            int idx = getDefaultRootElement().getElementIndex(offset);
            return idx >= 0 && idx < linePlainAscii.length && linePlainAscii[idx];
        }

        void populateDetached(String text, Runnable styleCollector, BooleanSupplier cancelled) {
            String contentText = text == null ? "" : text;
            int textLen = contentText.length();
            spanCount = 0;
            stagedDefaultCharAttrs = null;
            stagedParaAttrs = null;
            allPlainAscii = false;
            linePlainAscii = null;

            building = true;
            stagedLength = textLen;
            try {
                if (styleCollector != null) styleCollector.run();
            } finally {
                building = false;
            }
            if (cancelled != null && cancelled.getAsBoolean()) {
                clearStaging();
                return;
            }

            normalizeSpans();
            if (cancelled != null && cancelled.getAsBoolean()) {
                clearStaging();
                return;
            }

            boolean complex = needsComplexLayout(contentText);
            suppressEvents = true;
            try {
                int prevLen = super.getLength();
                if (prevLen > 0) {
                    if (Boolean.TRUE.equals(getProperty("i18n"))) {
                        try { super.remove(0, prevLen); } catch (BadLocationException ignored) {}
                    } else {
                        writeLock();
                        try { getContent().remove(0, prevLen); }
                        catch (BadLocationException ignored) {}
                        finally { writeUnlock(); }
                    }
                }
                if (complex) {
                    try { super.insertString(0, contentText, null); } catch (BadLocationException ignored) {}
                } else {
                    putProperty("i18n", Boolean.FALSE);
                    if (textLen > 0) {
                        writeLock();
                        try { getContent().insertString(0, contentText); }
                        catch (BadLocationException ignored) {}
                        finally { writeUnlock(); }
                    }
                }

                writeLock();
                try {
                    SimpleAttributeSet paraBase = new SimpleAttributeSet();
                    paraBase.setResolveParent(getStyle(StyleContext.DEFAULT_STYLE));
                    if (stagedParaAttrs != null) paraBase.addAttributes(stagedParaAttrs);
                    AttributeSet defChar = stagedDefaultCharAttrs != null ? stagedDefaultCharAttrs : SimpleAttributeSet.EMPTY;
                    boolean simpleDef = isSimpleForegroundOnly(defChar);

                    int paraCount = 1;
                    for (int i = 0; i < textLen; i++) {
                        if (contentText.charAt(i) == '\n') paraCount++;
                    }
                    boolean[] asciiLines = new boolean[paraCount];
                    boolean allAscii = true;
                    BranchElement root = (BranchElement) getDefaultRootElement();
                    Element[] paragraphs = new Element[paraCount];
                    List<Element> leafBuf = new ArrayList<>(16);

                    int lineStart = 0;
                    int si = 0;
                    for (int p = 0; p < paraCount; p++) {
                        int nl = (p < paraCount - 1) ? contentText.indexOf('\n', lineStart) : -1;
                        int lineEnd = nl >= 0 ? (nl + 1) : (textLen + 1);
                        int contentEnd = nl >= 0 ? nl : textLen;
                        boolean lineAscii = true;
                        for (int ci = lineStart; ci < contentEnd; ci++) {
                            char c = contentText.charAt(ci);
                            if (c < 0x20 || c > 0x7E) { lineAscii = false; break; }
                        }
                        asciiLines[p] = lineAscii;
                        if (!lineAscii) allAscii = false;

                        BranchElement para = (BranchElement) createBranchElement(root, paraBase);
                        leafBuf.clear();
                        int pos = lineStart;
                        while (si < spanCount && spanEnds[si] <= lineStart) si++;
                        int k = si;
                        while (k < spanCount && spanStarts[k] < lineEnd) {
                            int s0 = Math.max(pos, spanStarts[k]);
                            int s1 = Math.min(lineEnd, spanEnds[k]);
                            if (pos < s0) {
                                leafBuf.add(createLeafElement(para, defChar, pos, s0));
                                pos = s0;
                            }
                            if (s0 < s1) {
                                AttributeSet runAttr = mergedAttr(defChar, simpleDef, spanAttrs[k]);
                                leafBuf.add(createLeafElement(para, runAttr, s0, s1));
                                pos = s1;
                            }
                            if (spanEnds[k] <= lineEnd) {
                                k++;
                                si = k;
                            } else {
                                break;
                            }
                        }
                        if (pos < lineEnd) {
                            leafBuf.add(createLeafElement(para, defChar, pos, lineEnd));
                        }
                        para.replace(0, 0, leafBuf.toArray(new Element[0]));
                        paragraphs[p] = para;
                        lineStart = lineEnd;
                    }
                    root.replace(0, root.getElementCount(), paragraphs);
                    this.linePlainAscii = asciiLines;
                    this.allPlainAscii = allAscii;
                } finally {
                    writeUnlock();
                }
            } finally {
                suppressEvents = false;
                clearStaging();
            }
        }

        private void clearStaging() {
            spanStarts = null;
            spanEnds = null;
            spanAttrs = null;
            spanCount = 0;
            stagedDefaultCharAttrs = null;
            stagedParaAttrs = null;
        }

        private static boolean isSimpleForegroundOnly(AttributeSet def) {
            if (def == null || def.getAttributeCount() == 0) return true;
            return def.getAttributeCount() == 1 && def.isDefined(StyleConstants.Foreground);
        }

        private static AttributeSet mergedAttr(AttributeSet defChar, boolean simpleDef, AttributeSet spanAttr) {
            if (simpleDef && spanAttr.isDefined(StyleConstants.Foreground)) return spanAttr;
            SimpleAttributeSet merged = new SimpleAttributeSet(defChar);
            merged.addAttributes(spanAttr);
            return merged;
        }

        private void normalizeSpans() {
            if (spanCount <= 1) return;
            boolean sortedDisjoint = true;
            for (int i = 1; i < spanCount; i++) {
                if (spanStarts[i] < spanEnds[i - 1]) { sortedDisjoint = false; break; }
            }
            if (sortedDisjoint) return;

            int[] order = new int[spanCount];
            for (int i = 0; i < spanCount; i++) order[i] = i;
            int[] tmp = new int[spanCount];
            mergeSortOrder(order, tmp, 0, spanCount);

            boolean disjointAfterSort = true;
            for (int i = 1; i < spanCount; i++) {
                if (spanStarts[order[i]] < spanEnds[order[i - 1]]) { disjointAfterSort = false; break; }
            }
            int[] outStarts = new int[spanCount];
            int[] outEnds = new int[spanCount];
            AttributeSet[] outAttrs = new AttributeSet[spanCount];
            if (disjointAfterSort) {
                for (int i = 0; i < spanCount; i++) {
                    int idx = order[i];
                    outStarts[i] = spanStarts[idx];
                    outEnds[i] = spanEnds[idx];
                    outAttrs[i] = spanAttrs[idx];
                }
                spanStarts = outStarts;
                spanEnds = outEnds;
                spanAttrs = outAttrs;
                return;
            }
            // Rare fallback when spans overlap: later original index wins.
            int outCount = 0;
            for (int i = 0; i < spanCount; i++) {
                int idx = order[i];
                int s = spanStarts[idx], e = spanEnds[idx];
                AttributeSet a = spanAttrs[idx];
                if (outCount == 0 || s >= outEnds[outCount - 1]) {
                    if (outCount == outStarts.length) {
                        int cap = outStarts.length * 2;
                        outStarts = Arrays.copyOf(outStarts, cap);
                        outEnds = Arrays.copyOf(outEnds, cap);
                        outAttrs = Arrays.copyOf(outAttrs, cap);
                    }
                    outStarts[outCount] = s;
                    outEnds[outCount] = e;
                    outAttrs[outCount] = a;
                    outCount++;
                } else {
                    int prevEnd = outEnds[outCount - 1];
                    if (s > outStarts[outCount - 1]) {
                        outEnds[outCount - 1] = s;
                        if (outCount == outStarts.length) {
                            int cap = outStarts.length * 2;
                            outStarts = Arrays.copyOf(outStarts, cap);
                            outEnds = Arrays.copyOf(outEnds, cap);
                            outAttrs = Arrays.copyOf(outAttrs, cap);
                        }
                        outStarts[outCount] = s;
                        outEnds[outCount] = e;
                        outAttrs[outCount] = a;
                        outCount++;
                    } else {
                        outEnds[outCount - 1] = e;
                        outAttrs[outCount - 1] = a;
                    }
                    if (prevEnd > e) {
                        if (outCount == outStarts.length) {
                            int cap = outStarts.length * 2;
                            outStarts = Arrays.copyOf(outStarts, cap);
                            outEnds = Arrays.copyOf(outEnds, cap);
                            outAttrs = Arrays.copyOf(outAttrs, cap);
                        }
                        outStarts[outCount] = e;
                        outEnds[outCount] = prevEnd;
                        outAttrs[outCount] = outAttrs[Math.max(0, outCount - 2)];
                        outCount++;
                    }
                }
            }
            spanStarts = outStarts;
            spanEnds = outEnds;
            spanAttrs = outAttrs;
            spanCount = outCount;
        }

        private void mergeSortOrder(int[] order, int[] tmp, int lo, int hi) {
            if (hi - lo <= 1) return;
            int mid = (lo + hi) >>> 1;
            mergeSortOrder(order, tmp, lo, mid);
            mergeSortOrder(order, tmp, mid, hi);
            int i = lo, j = mid, k = lo;
            while (i < mid && j < hi) {
                int oi = order[i], oj = order[j];
                int cmp = Integer.compare(spanStarts[oi], spanStarts[oj]);
                if (cmp == 0) cmp = Integer.compare(oi, oj);
                tmp[k++] = cmp <= 0 ? order[i++] : order[j++];
            }
            while (i < mid) tmp[k++] = order[i++];
            while (j < hi) tmp[k++] = order[j++];
            System.arraycopy(tmp, lo, order, lo, hi - lo);
        }

        static boolean needsComplexLayout(String text) {
            int n = text.length();
            for (int i = 0; i < n; i++) {
                char c = text.charAt(i);
                if (c < 0x0300) continue;
                if (isComplexChar(c)) return true;
            }
            return false;
        }

        private static boolean isComplexChar(char c) {
            if (c >= 0xD800 && c <= 0xDFFF) return true;
            if (c >= 0x0300 && c <= 0x036F) return true;
            if (c >= 0x0590 && c <= 0x08FF) return true;
            if (c >= 0x0900 && c <= 0x109F) return true;
            if (c >= 0x1100 && c <= 0x11FF) return true;
            if (c >= 0x1780 && c <= 0x18AF) return true;
            if (c >= 0x200C && c <= 0x200F) return true;
            if (c >= 0x202A && c <= 0x202E) return true;
            if (c >= 0x2066 && c <= 0x2069) return true;
            if (c >= 0xFE00 && c <= 0xFE0F) return true;
            if (c >= 0xFB1D && c <= 0xFDFF) return true;
            if (c >= 0xFE70 && c <= 0xFEFF) return true;
            return false;
        }
    }

    private static final class CoalescingHighlighter extends LayeredHighlighter {
        private static final Highlighter.Highlight[] EMPTY = new Highlighter.Highlight[0];
        private JTextComponent component;
        private final ArrayList<HighlightEntry> entries = new ArrayList<>();

        private static final class HighlightEntry implements Highlighter.Highlight {
            Position p0;
            Position p1;
            Highlighter.HighlightPainter painter;
            final boolean layered;

            HighlightEntry(Position p0, Position p1, Highlighter.HighlightPainter painter) {
                this.p0 = p0;
                this.p1 = p1;
                this.painter = painter;
                this.layered = painter instanceof LayeredHighlighter.LayerPainter;
            }

            @Override public int getStartOffset() { return p0.getOffset(); }
            @Override public int getEndOffset() { return p1.getOffset(); }
            @Override public Highlighter.HighlightPainter getPainter() { return painter; }
        }

        @Override public void install(JTextComponent c) {
            this.component = c;
            entries.clear();
        }

        @Override public void deinstall(JTextComponent c) {
            this.component = null;
            entries.clear();
        }

        @Override public Object addHighlight(int p0, int p1, Highlighter.HighlightPainter p) throws BadLocationException {
            if (p0 < 0) throw new BadLocationException("Invalid start offset", p0);
            if (p1 < p0) throw new BadLocationException("Invalid end offset", p1);
            if (component == null) return null;
            Document doc = component.getDocument();
            HighlightEntry entry = new HighlightEntry(doc.createPosition(p0), doc.createPosition(p1), p);
            entries.add(entry);
            component.repaint();
            return entry;
        }

        @Override public void removeHighlight(Object tag) {
            if (entries.remove(tag) && component != null) component.repaint();
        }

        @Override public void removeAllHighlights() {
            if (!entries.isEmpty()) {
                entries.clear();
                if (component != null) component.repaint();
            }
        }

        @Override public void changeHighlight(Object tag, int p0, int p1) throws BadLocationException {
            if (p0 < 0) throw new BadLocationException("Invalid start offset", p0);
            if (p1 < p0) throw new BadLocationException("Invalid end offset", p1);
            if (component == null || !(tag instanceof HighlightEntry entry)) return;
            Document doc = component.getDocument();
            entry.p0 = doc.createPosition(p0);
            entry.p1 = doc.createPosition(p1);
            component.repaint();
        }

        @Override public Highlighter.Highlight[] getHighlights() {
            return entries.isEmpty() ? EMPTY : entries.toArray(new Highlighter.Highlight[0]);
        }

        @Override public void paint(Graphics g) {
            if (component == null || entries.isEmpty()) return;
            Rectangle alloc = null;
            int n = entries.size();
            for (int i = 0; i < n; i++) {
                HighlightEntry e = entries.get(i);
                if (!e.layered) {
                    if (alloc == null) {
                        alloc = component.getBounds();
                        Insets in = component.getInsets();
                        alloc.x = in.left;
                        alloc.y = in.top;
                        alloc.width -= in.left + in.right;
                        alloc.height -= in.top + in.bottom;
                    }
                    e.painter.paint(g, e.getStartOffset(), e.getEndOffset(), alloc, component);
                }
            }
        }

        @Override public void paintLayeredHighlights(Graphics g, int p0, int p1, Shape viewBounds,
                JTextComponent editor, View view) {
            for (int i = entries.size() - 1; i >= 0; i--) {
                HighlightEntry e = entries.get(i);
                if (!e.layered) continue;
                int s0 = e.getStartOffset();
                int s1 = e.getEndOffset();
                if ((p0 < s0 && p1 > s0) || (p0 >= s0 && p0 < s1)) {
                    ((LayeredHighlighter.LayerPainter) e.painter).paintLayer(
                            g, Math.max(s0, p0), Math.min(s1, p1), viewBounds, editor, view);
                }
            }
        }
    }

    private static final class ThemeSnapshot {
        final Color codeText;
        final Color codeStart;
        final Color codeName;
        final Color codeKey;
        final Color codeString;
        final Color codeNumber;
        final Color codeParam;
        final Color codeValue;
        final Color codeTag;
        final Color codeComment;
        final float lineSpacing;
        final AttributeSet plainAttr;
        final AttributeSet paraAttr;

        private ThemeSnapshot() {
            this.codeText = Theme.CODE_TEXT;
            this.codeStart = Theme.CODE_START;
            this.codeName = Theme.CODE_NAME;
            this.codeKey = Theme.CODE_KEY;
            this.codeString = Theme.CODE_STRING;
            this.codeNumber = Theme.CODE_NUMBER;
            this.codeParam = Theme.CODE_PARAM;
            this.codeValue = Theme.CODE_VALUE;
            this.codeTag = Theme.CODE_TAG;
            this.codeComment = Theme.CODE_COMMENT;
            this.lineSpacing = (float) Math.max(0.0, Theme.EDITOR_LINE_SPACING - 1.0);
            this.plainAttr = cachedStyle(this.codeText, false);
            SimpleAttributeSet pa = new SimpleAttributeSet();
            StyleConstants.setLineSpacing(pa, this.lineSpacing);
            this.paraAttr = pa;
        }

        static ThemeSnapshot capture() { return new ThemeSnapshot(); }

        boolean matchesCurrent() {
            return codeText.equals(Theme.CODE_TEXT)
                    && codeStart.equals(Theme.CODE_START)
                    && codeName.equals(Theme.CODE_NAME)
                    && codeKey.equals(Theme.CODE_KEY)
                    && codeString.equals(Theme.CODE_STRING)
                    && codeNumber.equals(Theme.CODE_NUMBER)
                    && codeParam.equals(Theme.CODE_PARAM)
                    && codeValue.equals(Theme.CODE_VALUE)
                    && codeTag.equals(Theme.CODE_TAG)
                    && codeComment.equals(Theme.CODE_COMMENT)
                    && Float.compare(lineSpacing, (float) Math.max(0.0, Theme.EDITOR_LINE_SPACING - 1.0)) == 0;
        }
    }

    private final JTextArea rawArea = new JTextArea();
    private final HexView hexView;

    private final JTextField searchField = Ui.field("");
    private final JLabel matchLabel = Ui.label("0 highlights");
    private final JLabel selectionLabel = Ui.label("");

    private final Inspector inspector;

    public boolean selectionButtonsShown() {
        return inspector.selectionBody != null && inspector.selectionBody.buttons.isVisible();
    }

    public List<String> inspectorShows() {
        return inspector.titles.isEmpty() ? List.of(inspector.card) : List.copyOf(inspector.titles);
    }

    public void openInspector() {
        if (inspectorBtn != null && flyout != null) {
            inspectorDecided = true;
            inspectorBtn.setSelected(true);
            if (notesBtn != null) notesBtn.setSelected(false);
            if (actionsBtn != null) actionsBtn.setSelected(false);
            show("Inspector", inspector);
        }
    }

    public void expandInspectorAll(boolean open) {
        if (inspector != null) inspector.expandAll(open);
    }

    public boolean isInspectorOpen() {
        return flyout.isVisible();
    }

    private final JPanel flyout = new JPanel(new BorderLayout());
    private final JTextArea notesArea = new JTextArea();
    private VerticalTab inspectorBtn, notesBtn, actionsBtn;
    private JComponent customActionsComponent;
    private JButton stripGear;

    private final List<ActionProvider> providers = new ArrayList<>();
    private boolean updating;
    private Runnable changeListener;
    private final DocumentListener editListener = new DocumentListener() {
        public void insertUpdate(DocumentEvent e)  { onEdit(); }
        public void removeUpdate(DocumentEvent e)  { onEdit(); }
        public void changedUpdate(DocumentEvent e) {}
    };
    private final JLabel noteLabel = new JLabel();

    public HttpEditor(EditorHost host, int flags, boolean editable) {
        super(new BorderLayout());
        this.host = Objects.requireNonNull(host, "EditorHost");
        if (editable) host.capabilities().require(Capability.RAW_WIRE_EDIT);
        this.flags = flags;
        this.editable = editable;
        this.hexView = new HexView(editable);
        this.inspector = new Inspector();

        prettyPane.setEditorKit(new CharWrapKit(!editable, () -> wrapLines));
        prettyPane.setHighlighter(new CoalescingHighlighter());
        prettyPane.setFont(Theme.EDITOR_FONT);
        prettyPane.setEditable(editable);
        prettyPane.setBackground(Theme.CONTENT);
        int ep = Theme.EDITOR_PADDING;
        Insets editorInsets = new Insets(Math.max(1, ep / 2), ep, Math.max(1, ep / 2), ep);
        prettyPane.setMargin(editorInsets);
        rawArea.setMargin(editorInsets);

        rawArea.setFont(Theme.EDITOR_FONT);
        rawArea.setEditable(editable);
        rawArea.setLineWrap(true);
        rawArea.setWrapStyleWord(false);
        rawArea.setTabSize(4);
        rawArea.setBackground(Theme.CONTENT);

        views.setFont(Ui.PLAIN);
        views.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        JScrollPane prettyScroll = Ui.scroll(prettyPane);
        prettyScroll.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_ALWAYS);
        prettyScroll.setBorder(BorderFactory.createEmptyBorder());
        prettyGutter = new LineGutter(prettyPane);
        prettyScroll.setRowHeaderView(prettyGutter);
        JScrollPane rawScroll = Ui.scroll(rawArea);
        rawScroll.setBorder(BorderFactory.createEmptyBorder());
        rawGutter = new LineGutter(rawArea);
        rawScroll.setRowHeaderView(rawGutter);
        prettyView = prettyScroll;
        rawView = rawScroll;

        applyViewSettings();

        Supplier<JPopupMenu> menuForHotkeys = this::buildMenu;
        host.installHotkeys(this, menuForHotkeys,
                () -> { searchField.requestFocusInWindow(); searchField.selectAll(); },
                () -> highlightMatches(1),
                () -> highlightMatches(-1));

        views.addChangeListener(e -> {
            if (rebuildingViews) return;
            onViewChanged();
        });
        watchSettings(this);

        noteLabel.setFont(Ui.PLAIN);
        noteLabel.setForeground(Theme.MUTED);
        noteLabel.setBorder(Ui.pad(3, 8, 3, 8));
        noteLabel.setVisible(false);

        final JComponent icons = buildToolbar();
        final JLayeredPane layer = new JLayeredPane();
        layer.setLayout(null);
        layer.add(views, JLayeredPane.DEFAULT_LAYER);
        layer.add(icons, JLayeredPane.PALETTE_LAYER);
        layer.addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) {
                int w = layer.getWidth(), h = layer.getHeight();
                views.setBounds(0, 0, w, h);
                views.doLayout();
                Dimension d = icons.getPreferredSize();
                int reserve = d.width + 8;
                if (reserve != tabRowReserve) {
                    tabRowReserve = reserve;
                    views.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, reserve));
                    if (views.getUI() instanceof ReserveTabUI u) u.setReserve(reserve);
                    views.setBounds(0, 0, w, h);
                    views.doLayout();
                }
                int rowH = views.getTabCount() > 0 ? views.getUI().getTabBounds(views, 0).height : d.height;
                icons.setBounds(w - d.width - 4, Math.max(0, (rowH - 3 - d.height) / 2 + 1), d.width, d.height);
            }
        });

        titleLabel.setText((flags & RESPONSE) != 0 && (flags & REQUEST) == 0 ? "Response" : "Request");
        titleLabel.setFont(Ui.HEADING);
        titleBar.setOpaque(true);
        titleBar.setBackground(Theme.CONTENT);
        titleBar.setBorder(Ui.pad(0, 15, 2, 10));
        if (Ui.fontGrowth() > 0) views.putClientProperty(opensuite.ui.theme.FlatTabbedPaneUI.LABEL_SHIFT, -1);
        titleBar.add(titleLabel, BorderLayout.WEST);
        titleBar.setPreferredSize(new Dimension(10, Ui.roomy(40)));
        JPanel top = new JPanel(new BorderLayout());
        top.setBackground(Theme.CONTENT);
        top.add(titleBar, BorderLayout.NORTH);
        top.add(noteLabel, BorderLayout.SOUTH);
        JComponent editorSide = new JPanel(new BorderLayout());
        editorSide.add(top, BorderLayout.NORTH);
        editorSide.add(layer, BorderLayout.CENTER);
        CurrentLine.install(prettyPane);
        CurrentLine.install(rawArea);

        JPanel column = new JPanel(new BorderLayout());
        column.add(editorSide, BorderLayout.CENTER);
        footer = buildFooter();
        viewLayer = layer;
        column.setBackground(Theme.CONTENT);
        editorSide.setBackground(Theme.CONTENT);
        column.add(footer, BorderLayout.SOUTH);
        add(column, BorderLayout.CENTER);
        Theme.bind(column, () -> {
            titleBar.setBackground(Theme.CONTENT);
            titleLabel.setForeground(Theme.TEXT);
            top.setBackground(Theme.CONTENT);
            editorSide.setBackground(Theme.CONTENT);
            column.setBackground(Theme.CONTENT);
        });

        if ((flags & RESPONSE) != 0) { dock = buildRightDock(); add(dock, BorderLayout.EAST); placeDock(); }

        prettyPane.getDocument().addDocumentListener(editListener);
        rawArea.getDocument().addDocumentListener(editListener);
        rawArea.addCaretListener(e -> selectionChanged());
        prettyPane.addCaretListener(e -> selectionChanged());

        installPopup(prettyPane);
        installPopup(rawArea);
        installEncodeAsYouType(prettyPane);
        installEncodeAsYouType(rawArea);

        EditorKeys.install(rawArea);
        EditorKeys.install(prettyPane);
        refreshHostControls();
    }

    private void refreshHostControls() {
        if (hideHeaders != null) {
            boolean canMsgSettings = host.canOpenSettings("User interface > Message editor");
            hideHeaders.setEnabled(canMsgSettings);
            hideHeaders.setToolTipText(Ui.tip(canMsgSettings ? "Hide headers" : "Unavailable in laboratory mode"));
        }
        if (stripGear != null) {
            boolean canSideSettings = host.canOpenSettings("User interface > Side panel");
            stripGear.setEnabled(canSideSettings);
            stripGear.setToolTipText(Ui.tip(canSideSettings ? "Side panel settings" : "Unavailable in laboratory mode"));
        }
    }

    private static Icon boxed(Icon icon, int w, int h) {
        return new Icon() {
            @Override public int getIconWidth() { return w; }
            @Override public int getIconHeight() { return h; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                icon.paintIcon(c, g, x + (w - icon.getIconWidth()) / 2, y + (h - icon.getIconHeight()) / 2);
            }
        };
    }

    private JComponent dock;
    private JComponent footer, viewLayer;
    private boolean hideWhenEmpty;
    private HttpEditor paired;
    private final List<Runnable> messageListeners = new ArrayList<>();
    private final List<Runnable> selectionListeners = new ArrayList<>();

    public void addSelectionListener(Runnable listener) { selectionListeners.add(listener); }

    public void setHideWhenEmpty(boolean on) { hideWhenEmpty = on; applyHideWhenEmpty(); }

    private void applyHideWhenEmpty() {
        boolean show = !hideWhenEmpty || message.length() > 0;
        if (viewLayer != null && viewLayer.isVisible() != show) {
            viewLayer.setVisible(show);
            footer.setVisible(show);
            revalidate();
            repaint();
        }
    }

    public void pairWith(HttpEditor request) {
        paired = request;
        request.messageListeners.add(inspector::rebuild);
        request.addSelectionListener(inspector::selectionChanged);
        inspector.rebuild();
    }

    public JComponent detachDock() {
        if (dock == null) return null;
        remove(dock);
        dockDetached = true;
        revalidate();
        return dock;
    }
    private boolean dockDetached;

    public void setInspectorOnly() {
        inspectorOnly = true;
        if (notesBtn != null) notesBtn.setVisible(false);
        if (stripWrap != null && flyout != null) stripWrap.setVisible(!flyout.isVisible());
    }
    private boolean inspectorOnly;

    public void setHeaderless() {
        headerless = true;
        if (hideHeaders != null) hideHeaders.setVisible(false);
        viewSignature = null;
        applyViewSettings();
    }
    private boolean headerless;
    private JButton hideHeaders;
    private Runnable sendFrameToRepeater;

    public void setSendToRepeater(Runnable send) { this.sendFrameToRepeater = send; }

    public void setCustomActionsVisible(boolean visible) {
        if (actionsBtn != null) actionsBtn.setVisible(visible && host.capabilities().has(Capability.EXTENSIONS));
    }

    private JToggleButton wrapToggle;
    private boolean showNewlines;

    private JComponent buildToolbar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        bar.setOpaque(false);
        JButton hide = cell(boxed(eyeOffIcon()), 28, "Hide headers", () -> host.openSettings(this, "User interface > Message editor"));
        hideHeaders = hide;
        final Icon wrapSelectedIcon = Glyphs.scaled(Glyphs.wrap(14, Theme.color(ThemeProfile.T_ON_ACCENT)));
        final Icon wrapUnselectedIcon = Glyphs.scaled(Glyphs.wrap(14, Theme.color(ThemeProfile.T_TEXT)));
        wrapToggle = new JToggleButton((Icon) null, true) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int box = 18 + Ui.fontGrowth();
                int x = (getWidth() - box) / 2, y = (getHeight() - box) / 2;
                if (isSelected()) {
                    g2.setColor(Theme.CONTROL);
                    g2.fillRoundRect(x, y, box, box, 7, 7);
                }
                Icon mark = isSelected() ? wrapSelectedIcon : wrapUnselectedIcon;
                mark.paintIcon(this, g2, x + (box - mark.getIconWidth()) / 2, y + (box - mark.getIconHeight()) / 2);
                g2.dispose();
            }
        };
        wrapToggle.setPreferredSize(new Dimension(28 + Ui.fontGrowth(), Ui.tall(22)));
        wrapToggle.setToolTipText("Word wrap");
        wrapToggle.setFocusable(false);
        wrapToggle.setBorder(BorderFactory.createEmptyBorder());
        wrapToggle.setContentAreaFilled(false);
        wrapToggle.setOpaque(false);
        wrapToggle.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        wrapToggle.addActionListener(e -> {
            boolean on = wrapToggle.isSelected();
            wrapLines = on;
            rawArea.setLineWrap(on);
            View root = prettyPane.getUI().getRootView(prettyPane);
            if (root != null) root.preferenceChanged(null, true, true);
            prettyPane.revalidate();
            prettyPane.repaint();
        });
        rawArea.setLineWrap(true);
        rawArea.setWrapStyleWord(false);
        JButton nl = cell(boxed(textGlyph("\\n", false, false)), 28, "Show line endings", () -> { showNewlines = !showNewlines; refreshViews(); });
        JButton menu = cell(Glyphs.hamburger(14, Theme.TEXT), 26, "Actions", null);
        menu.addActionListener(e -> Ui.showPopup(buildMenu(), menu, 0, menu.getHeight()));
        bar.add(hide);
        bar.add(wrapToggle);
        bar.add(nl);
        bar.add(menu);
        return bar;
    }

    private static JButton cell(Icon icon, int width, String tip, Runnable action) {
        JButton b = Glyphs.button(icon, tip, action);
        b.setBorder(BorderFactory.createEmptyBorder());
        b.setPreferredSize(new Dimension(width + Ui.fontGrowth(), Ui.tall(22)));
        return b;
    }

    private static Icon boxed(Icon icon) {
        return new Icon() {
            @Override public int getIconWidth() { return icon.getIconWidth(); }
            @Override public int getIconHeight() { return icon.getIconHeight(); }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                int left = x + icon.getIconWidth() / 2 - 8, top = y + icon.getIconHeight() / 2 - 9;
                g.setColor(Theme.BG);
                for (int dx : new int[]{ 0, 16 }) for (int dy : new int[]{ 0, 17 }) g.fillRect(left + dx, top + dy, 1, 1);
                icon.paintIcon(c, g, x, y);
            }
        };
    }

    private static Icon eyeOffIcon() {
        return new Icon() {
            private int cachedRgb;
            private Icon cached;
            @Override public int getIconWidth() { return 18; }
            @Override public int getIconHeight() { return 16; }
            @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                int rgb = Theme.TEXT.getRGB();
                if (cached == null || rgb != cachedRgb) {
                    cachedRgb = rgb;
                    java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(18, 16, java.awt.image.BufferedImage.TYPE_INT_ARGB);
                    Graphics2D g = img.createGraphics();
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                    g.setColor(Theme.TEXT);
                    g.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    java.awt.geom.Path2D eye = new java.awt.geom.Path2D.Double();
                    eye.moveTo(2, 8); eye.curveTo(4.5, 1.5, 13.5, 1.5, 16, 8); eye.curveTo(13.5, 14.5, 4.5, 14.5, 2, 8); eye.closePath();
                    g.draw(eye);
                    g.fill(new java.awt.geom.Ellipse2D.Double(9 - 1.9, 8 - 1.9, 3.8, 3.8));
                    g.draw(new java.awt.geom.Line2D.Double(2.5, 1.5, 16, 15));
                    g.dispose();
                    cached = new ImageIcon(img);
                }
                cached.paintIcon(c, gr, x, y);
            }
        };
    }

    private boolean inspectorDecided;

    public void keepInspectorClosed() { inspectorDecided = true; }

    private void autoOpenInspector() {
        if (inspectorDecided || !isShowing() || getWidth() < 300) return;
        inspectorDecided = true;
        if (settings() != null && "collapsed".equals(settings().get("sidepanel.mode", "auto"))) return;
        int room = dockDetached && dock != null && dock.getParent() != null ? dock.getParent().getWidth() : getWidth();
        if (room >= (dockDetached ? 900 : INSPECTOR_AUTO_OPEN_WIDTH) && !inspectorBtn.isSelected()
                && !notesBtn.isSelected() && !actionsBtn.isSelected()) {
            inspectorBtn.setSelected(true);
            show("Inspector", inspector);
        }
    }

    private int adaptiveDockMaxWidth;
    private int requestedInspectorWidth;

    /**
     * Temporarily caps the Inspector flyout width when surrounding panels (such as
     * Target's Site map and Issues panes at 1366x768) need room for readable editors,
     * without mutating the user's persisted {@link WorkspaceLayout} preference.
     */
    public void setAdaptiveDockMaxWidth(int maxWidth) {
        int next = Math.max(0, maxWidth);
        if (next == adaptiveDockMaxWidth) return;
        adaptiveDockMaxWidth = next;
        resizeInspector();
    }

    @Override public void applyWorkspaceLayout(Settings overrideSettings) {
        Settings s = overrideSettings != null ? overrideSettings : settings();
        requestedInspectorWidth = WorkspaceLayout.readInspectorWidth(s);
        resizeInspector();
    }

    // Keep the requested width, including a live preview, when the dock temporarily shrinks.
    private void resizeInspector() {
        int parentW = dock != null && dock.getParent() != null ? dock.getParent().getWidth() : getWidth();
        int clamped = WorkspaceLayout.clampInspectorWidth(requestedInspectorWidth, parentW);
        if (adaptiveDockMaxWidth > 0) clamped = Math.min(clamped, Math.max(180, adaptiveDockMaxWidth));
        flyout.setPreferredSize(new Dimension(clamped, 10));
        flyout.revalidate();
        if (dock != null) dock.revalidate();
    }

    private JComponent buildRightDock() {
        flyout.setVisible(false);
        requestedInspectorWidth = WorkspaceLayout.readInspectorWidth(settings());
        flyout.setPreferredSize(new Dimension(requestedInspectorWidth, 10));
        notesArea.setFont(Theme.EDITOR_FONT);

        inspectorBtn = new VerticalTab("Inspector", VerticalTab.inspectorMark());
        notesBtn = new VerticalTab("Notes", VerticalTab.notesMark());
        actionsBtn = new VerticalTab("Custom actions", VerticalTab.actionsMark());
        actionsBtn.setVisible(false);
        inspectorBtn.addActionListener(e -> {
            if (inspectorBtn.isSelected()) { notesBtn.setSelected(false); actionsBtn.setSelected(false); show("Inspector", inspector); }
            else hideFlyout();
        });
        notesBtn.addActionListener(e -> {
            if (notesBtn.isSelected()) { inspectorBtn.setSelected(false); actionsBtn.setSelected(false); show("Notes", notesPanel()); }
            else hideFlyout();
        });
        actionsBtn.addActionListener(e -> {
            if (actionsBtn.isSelected()) {
                inspectorBtn.setSelected(false);
                notesBtn.setSelected(false);
                JComponent actions = ensureCustomActionsPanel();
                if (actions == null) {
                    actionsBtn.setSelected(false);
                    host.capabilities().require(Capability.EXTENSIONS);
                    return;
                }
                show("Custom actions", actions);
            } else {
                hideFlyout();
            }
        });

        JPanel strip = new JPanel();
        strip.setLayout(new BoxLayout(strip, BoxLayout.Y_AXIS));
        strip.setBackground(Theme.BG);
        strip.add(inspectorBtn);
        strip.add(notesBtn);
        strip.add(actionsBtn);
        stripWrap = new JPanel(new BorderLayout());
        stripWrap.setBackground(Theme.BG);
        stripWrap.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, Theme.BORDER));
        stripWrap.add(strip, BorderLayout.NORTH);
        stripGear = Glyphs.button(Glyphs.gear(18, Theme.TEXT), "Side panel settings",
                () -> host.openSettings(this, "User interface > Side panel"));
        stripGear.setBorder(BorderFactory.createEmptyBorder());
        JPanel gearWrap = new JPanel(new FlowLayout(FlowLayout.CENTER, 0, 0));
        gearWrap.setOpaque(false);
        gearWrap.setBorder(Ui.pad(0, 0, 14, 0));
        gearWrap.add(stripGear);
        stripWrap.add(gearWrap, BorderLayout.SOUTH);

        JPanel dock = new JPanel(new BorderLayout());
        dock.add(flyout, BorderLayout.CENTER);
        dock.add(stripWrap, BorderLayout.EAST);

        addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) { autoOpenInspector(); }
        });
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing()) {
                SwingUtilities.invokeLater(this::autoOpenInspector);
            }
        });
        return dock;
    }

    private JComponent ensureCustomActionsPanel() {
        if (!host.capabilities().has(Capability.EXTENSIONS)) return null;
        if (customActionsComponent == null) {
            customActionsComponent = host.createCustomActionsPanel(this);
        }
        return customActionsComponent;
    }

    private void show(String title, JComponent content) {
        flyout.removeAll();
        flyout.setBackground(Theme.BG);
        boolean onLeft = BorderLayout.WEST.equals(dockSide());
        flyout.setBorder(BorderFactory.createMatteBorder(0, onLeft ? 0 : 1, 0, onLeft ? 1 : 0, Theme.BORDER));
        JPanel head = new JPanel(new BorderLayout());
        head.setBackground(Theme.BG);
        head.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(0, 10, 0, 4)));
        head.setPreferredSize(new Dimension(10, Ui.roomy(39)));
        JLabel titleLbl = Ui.heading(title);
        head.add(titleLbl, BorderLayout.WEST);
        JButton close = headMark(Glyphs.cross(16, Theme.TEXT), "Close this panel", null);
        close.addActionListener(e -> { inspectorBtn.setSelected(false); notesBtn.setSelected(false); actionsBtn.setSelected(false); hideFlyout(); });
        JPanel headRight = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        headRight.setOpaque(false);
        JComponent width = LayoutIcons.createDockSide(onLeft ? 0 : 1, i -> {
            sideChosen = i == 0 ? BorderLayout.WEST : BorderLayout.EAST;
            placeDock();
        });
        headRight.add(width);
        headRight.add(Box.createHorizontalStrut(6));
        if (content == inspector) {
            headRight.add(headMark(spreadIcon(true), "Expand all sections", () -> inspector.expandAll(true)));
            headRight.add(headMark(spreadIcon(false), "Collapse all sections", () -> inspector.expandAll(false)));
        }
        headRight.add(close);
        JPanel rightWrap = new JPanel(new GridBagLayout());
        rightWrap.setOpaque(false);
        rightWrap.add(headRight);
        head.add(rightWrap, BorderLayout.EAST);
        flyout.add(head, BorderLayout.NORTH);
        flyout.add(content, BorderLayout.CENTER);
        flyout.setVisible(true);
        if (inspectorOnly && stripWrap != null) stripWrap.setVisible(false);
        if (content == inspector) inspector.rebuild();
        revalidate();
        if (dock != null) dock.revalidate();
        repaint();
    }

    private static JButton headMark(Icon icon, String tip, Runnable action) {
        JButton b = Glyphs.button(icon, tip, action);
        b.setBorder(BorderFactory.createEmptyBorder());
        b.setPreferredSize(new Dimension(27 + Ui.fontGrowth(), Ui.tall(22)));
        return b;
    }

    private static Icon spreadIcon(boolean apart) {
        return new Icon() {
            private int cachedRgb;
            private Icon cached;
            @Override public int getIconWidth() { return 16; }
            @Override public int getIconHeight() { return 16; }
            @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                int rgb = Theme.TEXT.getRGB();
                if (cached == null || rgb != cachedRgb) {
                    cachedRgb = rgb;
                    java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(16, 16, java.awt.image.BufferedImage.TYPE_INT_ARGB);
                    Graphics2D g = img.createGraphics();
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.setColor(Theme.TEXT);
                    double cx = 8;
                    java.util.function.BiConsumer<Double, Double> head = (tip, base) -> {
                        java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
                        p.moveTo(cx, tip); p.lineTo(cx - 3, base); p.lineTo(cx + 3, base); p.closePath();
                        g.fill(p);
                    };
                    if (apart) {
                        g.fill(new java.awt.geom.Rectangle2D.Double(1.5, 0.5, 13, 1.5));
                        g.fill(new java.awt.geom.Rectangle2D.Double(1.5, 14, 13, 1.5));
                        head.accept(4.0, 7.0);
                        head.accept(12.0, 9.0);
                    } else {
                        g.fill(new java.awt.geom.Rectangle2D.Double(1.5, 7.25, 13, 1.5));
                        head.accept(5.0, 2.0);
                        head.accept(11.0, 14.0);
                    }
                    g.dispose();
                    cached = new ImageIcon(img);
                }
                cached.paintIcon(c, gr, x, y);
            }
        };
    }

    private JComponent notesPanel() {
        JPanel p = new JPanel(new BorderLayout());
        p.setOpaque(false);
        p.add(Ui.scroll(notesArea), BorderLayout.CENTER);
        return p;
    }

    private static Icon textGlyph(String text, boolean bold, boolean italic) {
        return new Icon() {
            private int cachedRgb;
            private Icon cached;
            @Override public int getIconWidth() { return 18; }
            @Override public int getIconHeight() { return 18; }
            @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                int rgb = Theme.TEXT.getRGB();
                if (cached == null || rgb != cachedRgb) {
                    cachedRgb = rgb;
                    java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(18, 18, java.awt.image.BufferedImage.TYPE_INT_ARGB);
                    Graphics2D g = img.createGraphics();
                    Theme.textSmoothing(g);
                    g.setFont(new Font("Dialog", (bold ? Font.BOLD : 0) | (italic ? Font.ITALIC : 0), 12));
                    g.setColor(Theme.TEXT);
                    FontMetrics fm = g.getFontMetrics();
                    g.drawString(text, (18 - fm.stringWidth(text)) / 2f, 9 + (fm.getAscent() - fm.getDescent()) / 2f);
                    if ("S".equals(text)) g.drawLine(3, 9, 15, 9);
                    g.dispose();
                    cached = new ImageIcon(img);
                }
                cached.paintIcon(c, gr, x, y);
            }
        };
    }

    public static JPanel searchBar(JTextField field, Runnable onHelp, Consumer<JButton> onSettings,
                                   Runnable onPrev, Runnable onNext, JComponent... counts) {
        JPanel p = new JPanel(new BorderLayout(6, 0));
        p.setBackground(Theme.CONTENT);
        final boolean usual = Ui.fontGrowth() > 0;
        p.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Ui.pad(0, usual ? 3 : 2, 0, 0)));
        p.setPreferredSize(new Dimension(10, usual ? 48 : 46));
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        left.setOpaque(false);
        JButton help = footMark(Glyphs.help(usual ? 21 : 20, Theme.TEXT), "Help", onHelp);
        JButton gear = footMark(Glyphs.gear(20, Theme.TEXT), "Settings", null);
        if (usual) {
            help.setPreferredSize(new Dimension(25, 23));
            gear.setPreferredSize(new Dimension(24, 23));
        }
        gear.addActionListener(e -> onSettings.accept(gear));
        left.add(help);
        left.add(gear);
        left.add(Box.createHorizontalStrut(2));
        left.add(stepButton(3, "Previous match", onPrev));
        left.add(Box.createHorizontalStrut(3));
        left.add(stepButton(0, "Next match", onNext));
        p.add(vcentre(left), BorderLayout.WEST);
        field.setColumns(0);
        field.setMinimumSize(new Dimension(64, field.getPreferredSize().height));
        field.putClientProperty("JTextField.placeholderText", "Search");
        final boolean isUsual = usual;
        Runnable syncSearch = () -> {
            p.setBackground(Theme.CONTENT);
            p.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER),
                    Ui.pad(0, isUsual ? 3 : 2, 0, 0)));
            help.setIcon(Glyphs.help(isUsual ? 21 : 20, Theme.TEXT));
            gear.setIcon(Glyphs.gear(20, Theme.TEXT));
            field.setBackground(Theme.BG);
            field.setForeground(Theme.TEXT);
            field.setCaretColor(Theme.TEXT);
            field.setBorder(new opensuite.ui.theme.RoundedBorder(Theme.FIELD_BORDER, Theme.CONTROL, Theme.RADIUS * 2, new Insets(3, 8, 3, 26)) {
                @Override public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
                    super.paintBorder(c, g, x, y, w, h);
                    Glyphs.searchLeft(14, Theme.TEXT).paintIcon(c, g, x + w - 21, y + (h - 14) / 2);
                }
            });
            for (JComponent cnt : counts) {
                cnt.setForeground(Theme.TEXT);
                for (Component k : cnt.getComponents()) {
                    if (k instanceof JLabel l) l.setForeground(Theme.TEXT);
                }
            }
        };
        syncSearch.run();
        Theme.bind(p, syncSearch);
        p.add(vcentre(field), BorderLayout.CENTER);
        JPanel right = new JPanel();
        right.setLayout(new BoxLayout(right, BoxLayout.X_AXIS));
        right.setOpaque(false);
        right.add(Box.createHorizontalStrut(6));
        for (int i = 0; i < counts.length; i++) {
            if (i > 0) {
                right.add(Box.createHorizontalStrut(i == 1 ? 5 : 6));
                JComponent rule = new JComponent() {
                    @Override protected void paintComponent(Graphics g) { g.setColor(Theme.BORDER); g.fillRect(0, 0, 1, getHeight()); }
                };
                rule.setPreferredSize(new Dimension(1, 10));
                rule.setMaximumSize(new Dimension(1, Short.MAX_VALUE));
                right.add(rule);
                right.add(Box.createHorizontalStrut(6));
            }
            counts[i].setForeground(Theme.TEXT);
            for (Component k : counts[i].getComponents()) if (k instanceof JLabel l && l.getForeground() != Theme.MUTED) l.setForeground(Theme.TEXT);
            right.add(counts[i] instanceof JLabel ? counts[i] : vcentre(counts[i]));
        }
        right.add(Box.createHorizontalStrut(6));
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private static JButton footMark(Icon icon, String tip, Runnable action) {
        JButton b = Glyphs.button(icon, tip, action);
        b.setBorder(BorderFactory.createEmptyBorder());
        b.setPreferredSize(new Dimension(Ui.fontGrowth() > 0 ? 27 : 26, 23));
        return b;
    }

    private static JButton stepButton(int dir, String tip, Runnable action) {
        boolean usual = Ui.fontGrowth() > 0;
        JButton b = new JButton(Glyphs.arrow(usual ? 18 : 15, Theme.TEXT, dir));
        b.setToolTipText(Ui.tip(tip));
        b.setFocusable(false);
        b.setBorder(BorderFactory.createEmptyBorder());
        b.setPreferredSize(new Dimension(usual ? 25 : 23, usual ? 25 : 23));
        b.addActionListener(e -> action.run());
        return b;
    }

    private static JComponent vcentre(JComponent c) {
        JPanel p = new JPanel(new GridBagLayout());
        p.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.weightx = 1;
        p.add(c, gc);
        return p;
    }

    private void hideFlyout() {
        flyout.setVisible(false);
        if (stripWrap != null) stripWrap.setVisible(true);
        revalidate();
        repaint();
    }

    private JPanel buildFooter() {
        matchLabel.setText("0 highlights");
        selectionLabel.setForeground(Theme.MUTED);
        JPanel counts = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        counts.setOpaque(false);
        counts.add(matchLabel);
        counts.add(selectionLabel);
        JPanel p = searchBar(searchField,
                () -> JOptionPane.showMessageDialog(this,
                        "Pretty, Raw and Hex are views of the same message; edits can be made in any of them.\nSearch applies to the current view. Use the arrows to step through matches.",
                        "Message editor", JOptionPane.INFORMATION_MESSAGE),
                this::showSearchOptions,
                () -> highlightMatches(-1), () -> highlightMatches(1), counts);
        searchField.setToolTipText("search this message");
        installHoverDecode(prettyPane);
        installHoverDecode(rawArea);

        searchField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e)  { if (!suppressingSearch) highlightMatches(0); }
            public void removeUpdate(DocumentEvent e)  { if (!suppressingSearch) highlightMatches(0); }
            public void changedUpdate(DocumentEvent e) { if (!suppressingSearch) highlightMatches(0); }
        });
        return p;
    }

    private void showSearchOptions(JButton from) {
        JPopupMenu menu = new JPopupMenu();
        JPanel box = new JPanel();
        box.setLayout(new BoxLayout(box, BoxLayout.Y_AXIS));
        box.setBackground(Theme.CONTENT);
        box.setBorder(Ui.pad(4, 6, 4, 10));
        Settings st = settings();
        String[][] options = {
                {"editor.search.caseSensitive", "Case sensitive"},
                {"editor.search.regex", "Regex"},
                {"editor.search.autoScroll", "Auto-scroll to match when text changes"}};
        for (String[] o : options) {
            JCheckBox tick = Ui.check(o[1], st != null && st.getBool(o[0], false));
            tick.setOpaque(false);
            tick.setEnabled(st != null);
            tick.addActionListener(e -> {
                if (st == null) return;
                st.setBool(o[0], tick.isSelected());
                highlightMatches(0);
            });
            box.add(tick);
        }
        menu.add(box);
        menu.show(from, 0, -menu.getPreferredSize().height);
    }

    // ---------------- content ----------------

    public void setMessage(HttpService svc, HttpMessage m) { setMessage(svc, m, null); }

    public void setCharset(java.nio.charset.Charset charset) {
        this.charsetOverride = charset;
        if (message != null) loadActiveFromMessage();
    }

    public void setMessage(HttpService svc, HttpMessage m, HttpMessage related) {
        this.service = svc;
        this.message = m == null ? new HttpMessage(new byte[0]) : (!editable ? m.copy() : m);
        this.relatedRequest = related == null ? null : (!editable ? related.copy() : related);
        this.marks = List.of();
        evidenceBytes = null;
        loadActiveFromMessage();
        refreshViews();
        offerExtViews();
        final long gen = scrollGeneration;
        SwingUtilities.invokeLater(() -> {
            if (gen == scrollGeneration) scrollToFirstMatch();
        });
    }

    public void setNote(String text) {
        noteLabel.setText(text == null ? "" : text);
        noteLabel.setVisible(text != null && !text.isEmpty());
        noteLabel.getParent().revalidate();
    }

    public HttpMessage message() {
        if (editable && !takingExtEdits) takeExtEdits(extViewOf(views.getSelectedComponent()));
        return message;
    }

    public HttpService service() { return service; }
    public byte[] bytes() { return message.raw(); }
    public JTabbedPane viewsPane() { return views; }
    public JTextPane prettyPane() { return prettyPane; }
    public JTextArea rawArea() { return rawArea; }
    public HexView hexView() { return hexView; }
    public JTextField searchField() { return searchField; }
    public void findMatch(int direction) { highlightMatches(direction); }
    public JComponent dockComponent() { return dock; }

    protected final HttpEditor requestSourceEditor() { return paired != null ? paired : this; }

    protected final void replaceMessageUndoably(HttpMessage m) {
        if (!editable) return;
        host.capabilities().require(Capability.RAW_WIRE_EDIT);
        Component shown = views.getSelectedComponent();
        if (!(shown == prettyView || shown == rawView || shown == null)) { setMessage(service, m); return; }
        JTextComponent t = activeText();
        updating = true;
        docGeneration++;
        scrollGeneration++;
        invalidateMarkCache();
        try {
            EditorKeys.asOneEdit(t, () -> {
                t.setText(textOf(m));
                if (t == prettyPane) applySyntax();
            });
        } finally {
            updating = false;
        }
        t.setCaretPosition(0);
        message = m.copy();
        messageChanged();
    }

    private java.nio.charset.Charset charsetOf(HttpMessage m) {
        if (charsetOverride != null) return charsetOverride;
        if (m == null) return java.nio.charset.StandardCharsets.ISO_8859_1;
        String declared = m.charsetName();
        if (declared == null || declared.isEmpty()) return java.nio.charset.StandardCharsets.ISO_8859_1;
        try {
            java.nio.charset.Charset cs = java.nio.charset.Charset.forName(declared);
            if (cs.equals(java.nio.charset.StandardCharsets.ISO_8859_1)) return cs;
            cs.newDecoder()
              .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
              .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
              .decode(java.nio.ByteBuffer.wrap(m.raw()));
            return cs;
        } catch (Exception notValidInThatCharset) {
            return java.nio.charset.StandardCharsets.ISO_8859_1;
        }
    }

    private String decodedTextOf(HttpMessage m) {
        return decodedTextOf(m, charsetOverride);
    }

    private static String decodedTextOf(HttpMessage m, Charset override) {
        if (m == null) return "";
        byte[] raw = m.raw();
        if (raw.length == 0) return "";
        if (override != null) return new String(raw, override);
        String declared = m.charsetName();
        if (declared == null || declared.isEmpty()) return new String(raw, StandardCharsets.ISO_8859_1);
        try {
            Charset cs = Charset.forName(declared);
            if (cs.equals(StandardCharsets.ISO_8859_1)) return new String(raw, cs);
            return cs.newDecoder()
                     .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                     .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                     .decode(java.nio.ByteBuffer.wrap(raw))
                     .toString();
        } catch (Exception notValidInThatCharset) {
            return new String(raw, StandardCharsets.ISO_8859_1);
        }
    }

    private String textOf(HttpMessage m) {
        return decodedTextOf(m);
    }

    private String prettyTextOf(HttpMessage m) {
        return prettyTextOf(m, decodedTextOf(m));
    }

    private String prettyTextOf(HttpMessage m, String text) {
        Settings st = settings();
        boolean prettyByDefault = st == null || st.getBool("editor.display.prettyByDefault", true);
        return prettyTextOf(m, text, editable, prettyByDefault);
    }

    private static String prettyTextOf(HttpMessage m, String text, boolean editable, boolean prettyByDefault) {
        if (editable || m == null) return text;
        String shown = text;
        if (prettyByDefault) {
            try { shown = PrettyPrint.message(text, m.contentType()); }
            catch (RuntimeException | StackOverflowError e) { shown = text; }
        }
        return PrettyPrint.wrapLongLines(shown, MAX_DISPLAY_LINE_CHARS);
    }

    private long docGeneration = 0;
    private long scrollGeneration = 0;
    private final AtomicLong prettyLoadGen = new AtomicLong(0);
    private final AtomicReference<Runnable> latestPrettyWork = new AtomicReference<>();
    private final AtomicBoolean prettyWorkerQueued = new AtomicBoolean(false);
    private final Object prettyLock = new Object();
    private long completedPrettyGen = 0;
    private volatile boolean prettyLoadPending;
    private final DefaultStyledDocument detachedPlaceholder = new DefaultStyledDocument(new StyleContext());
    final AtomicInteger asyncBuildsStarted = new AtomicInteger();
    final AtomicInteger asyncBuildsCancelled = new AtomicInteger();
    final AtomicInteger asyncBuildsInstalled = new AtomicInteger();

    private boolean suppressingSearch = false;
    private List<int[]> cachedMarkSpans;
    private long cachedMarkDocGen = -1;
    private JTextComponent cachedMarkTarget;
    private List<String> cachedMarkTerms = List.of();

    private void invalidateMarkCache() {
        cachedMarkSpans = null;
        cachedMarkTarget = null;
    }

    boolean awaitPendingPrettyLoad(long timeoutMs) {
        if (SwingUtilities.isEventDispatchThread()) {
            return !prettyLoadPending;
        }
        long target = prettyLoadGen.get();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1, timeoutMs));
        synchronized (prettyLock) {
            while (completedPrettyGen < target) {
                long remNs = deadline - System.nanoTime();
                if (remNs <= 0) return false;
                try {
                    prettyLock.wait(Math.max(1L, remNs / 1_000_000L));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        try {
            SwingUtilities.invokeAndWait(() -> {});
        } catch (Exception e) {
            return false;
        }
        synchronized (prettyLock) {
            return completedPrettyGen >= prettyLoadGen.get();
        }
    }

    private List<String> marks = List.of();
    private int[] evidenceBytes;
    private boolean hasMarks() { return evidenceBytes != null || !marks.isEmpty(); }

    /** Native passive issues use verified byte ranges. Legacy checks retain text search. */
    public void markIssue(opensuite.core.Issue issue, boolean request) {
        setNote("");
        if (issue.ruleId() == null || issue.ruleId().isBlank()) {
            mark(request && !issue.attack().isEmpty() ? issue.attack() : issue.evidence());
            return;
        }
        mark();
        if (request != issue.requestEvidence()) return;
        int[] range = issue.evidenceRange(message, request);
        if (range != null) {
            evidenceBytes = range;
            hexView.markBytes(range[0], range[1]);
            if (views.getSelectedComponent() != prettyView && views.getSelectedComponent() != rawView
                    && views.getSelectedComponent() != hexView) views.setSelectedComponent(rawView);
            if (!prettyLoadPending) displayEvidence();
            return;
        }
        var source = issue.evidenceSource();
        if (source == null) {
            setNote("Exact evidence unavailable in this copy. " + issue.evidenceLocationSummary());
            return;
        }
        HttpMessage expected = message;
        setNote("Loading evidence from the originating exchange...");
        new SwingWorker<HttpMessage, Void>() {
            @Override protected HttpMessage doInBackground() { return source.get(); }
            @Override protected void done() {
                if (message != expected || issue.evidenceSource() != source) return;
                try {
                    HttpMessage original = get();
                    if (issue.evidenceRange(original, request) != null) {
                        setMessage(service, original, relatedRequest);
                        markIssue(issue, request);
                        return;
                    }
                } catch (Exception failure) {
                    if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
                }
                setNote("Original evidence unavailable or changed. " + issue.evidenceLocationSummary());
            }
        }.execute();
    }

    private void displayEvidence() {
        if (views.getSelectedComponent() == hexView) {
            hexView.markBytes(evidenceBytes[0], evidenceBytes[1]);
            matchLabel.setText("1 evidence match");
            return;
        }
        if (markSpans(activeText()).isEmpty()) {
            if (views.getSelectedComponent() == prettyView) views.setSelectedComponent(rawView);
            else if (views.indexOfComponent(hexView) >= 0) views.setSelectedComponent(hexView);
            return;
        }
        highlightMatches(0);
        scheduleScrollToFirstMark(activeText());
    }

    /** Map only verified character boundaries. Formatting may insert or remove whitespace. */
    private List<int[]> mappedEvidence(JTextComponent target) {
        byte[] raw = message.raw();
        Charset cs = charsetOf(message);
        int begin = evidenceBytes[0], end = evidenceBytes[1];
        String before = new String(raw, 0, begin, cs);
        String match = new String(raw, begin, end - begin, cs);
        String original = new String(raw, cs);
        if (match.isEmpty() || !original.startsWith(before) || !original.startsWith(match, before.length())
                || before.getBytes(cs).length != begin || match.getBytes(cs).length != end - begin) return List.of();
        String shown;
        try { shown = target.getDocument().getText(0, target.getDocument().getLength()); }
        catch (BadLocationException e) { return List.of(); }
        if (original.equals(shown)) return List.of(new int[]{before.length(), before.length() + match.length()});
        int first = -1, j = 0;
        for (int k = 0; k < before.length() + match.length(); k++) {
            char c = original.charAt(k);
            if (Character.isWhitespace(c)) continue;
            while (j < shown.length() && Character.isWhitespace(shown.charAt(j))) j++;
            if (j >= shown.length() || shown.charAt(j) != c) return List.of();
            if (first < 0 && k >= before.length()) first = j;
            j++;
        }
        return first < 0 ? List.of() : List.of(new int[]{first, j});
    }

    private static Color markHighlight() {
        return new Color(Theme.ACCENT.getRed(), Theme.ACCENT.getGreen(), Theme.ACCENT.getBlue(), 120);
    }

    public void mark(String... terms) {
        List<String> keep = new ArrayList<>();
        if (terms != null) for (String t : terms) if (t != null && !t.isBlank() && !keep.contains(t)) keep.add(t);
        marks = keep;
        evidenceBytes = null;
        hexView.markBytes(-1, -1);
        scrollGeneration++;
        invalidateMarkCache();
        if (!searchField.getText().isEmpty()) {
            suppressingSearch = true;
            try { searchField.setText(""); }
            finally { suppressingSearch = false; }
        }
        JTextComponent a = activeText();
        if (prettyLoadPending && a == prettyPane) {
            return;
        }
        highlightMatches(0);
        scheduleScrollToFirstMark(a);
    }

    private void scheduleScrollToFirstMark(JTextComponent a) {
        List<int[]> found = markSpans(a);
        if (!found.isEmpty()) {
            final int pos = found.get(0)[0];
            final long gen = scrollGeneration;
            final JTextComponent target = a;
            SwingUtilities.invokeLater(() -> {
                if (gen != scrollGeneration || activeText() != target || pos > target.getDocument().getLength()) return;
                try {
                    java.awt.geom.Rectangle2D r = target.modelToView2D(pos);
                    if (r != null) {
                        Rectangle view = r.getBounds();
                        view.y = Math.max(0, view.y - target.getVisibleRect().height / 3);
                        view.height = target.getVisibleRect().height;
                        target.scrollRectToVisible(view);
                    }
                } catch (BadLocationException | RuntimeException ignored) { }
            });
        }
    }

    static Pattern loose(String mark) {
        StringBuilder p = new StringBuilder();
        boolean gap = false;
        for (int i = 0; i < mark.length(); i++) {
            char c = mark.charAt(i);
            if (Character.isWhitespace(c)) { if (!gap) { p.append("\\s*"); gap = true; } continue; }
            if (c == '<' && !gap && i > 0) p.append("\\s*");
            p.append(Pattern.quote(String.valueOf(c)));
            gap = false;
            if (c == '>' && i < mark.length() - 1) { p.append("\\s*"); gap = true; }
        }
        return Pattern.compile(p.toString());
    }

    private List<int[]> markSpans(JTextComponent a) {
        if (!hasMarks()) return List.of();
        if (cachedMarkSpans != null && cachedMarkTarget == a && cachedMarkDocGen == docGeneration && cachedMarkTerms.equals(marks)) {
            return cachedMarkSpans;
        }
        if (evidenceBytes != null) {
            cachedMarkTarget = a;
            cachedMarkDocGen = docGeneration;
            cachedMarkTerms = List.of();
            cachedMarkSpans = mappedEvidence(a);
            return cachedMarkSpans;
        }
        List<int[]> out = new ArrayList<>();
        String text;
        try { text = a.getDocument().getText(0, a.getDocument().getLength()); }
        catch (BadLocationException e) { return out; }
        for (String t : marks) {
            if (t.length() > 4000) continue;
            try {
                Matcher m = loose(t).matcher(text);
                int n = 0;
                while (m.find() && n++ < 200) if (m.end() > m.start()) out.add(new int[]{m.start(), m.end()});
            } catch (RuntimeException | StackOverflowError ignored) { }
        }
        out.sort(java.util.Comparator.comparingInt(x -> x[0]));
        List<int[]> cached = List.copyOf(out);
        cachedMarkSpans = cached;
        cachedMarkTarget = a;
        cachedMarkDocGen = docGeneration;
        cachedMarkTerms = List.copyOf(marks);
        return cached;
    }

    private void paintMarks(JTextComponent a, Highlighter h) {
        DefaultHighlighter.DefaultHighlightPainter painter = new DefaultHighlighter.DefaultHighlightPainter(markHighlight());
        for (int[] span : markSpans(a)) {
            try { h.addHighlight(span[0], span[1], painter); }
            catch (BadLocationException ignored) { }
        }
    }

    public void highlight(String term) {
        searchField.setText(term == null ? "" : term);
        if (term == null || term.isEmpty()) return;
        int pos = activeText().getText().toLowerCase(Locale.ROOT).indexOf(term.toLowerCase(Locale.ROOT));
        if (pos >= 0) try { activeText().setCaretPosition(pos); } catch (RuntimeException ignored) {}
    }

    public void setChangeListener(Runnable r) { this.changeListener = r; }
    public void addActionProvider(ActionProvider p) { providers.add(p); }

    private JTextComponent activeText() {
        return views.getSelectedComponent() == prettyScroll() ? prettyPane : rawArea;
    }

    private String ownSelectedText() { return selectedTextOf(activeText()); }

    static String selectedTextOf(JTextComponent c) {
        int from = c.getSelectionStart(), to = c.getSelectionEnd(), length = c.getDocument().getLength();
        if (to <= from || to > length) return "";
        try { return c.getDocument().getText(from, to - from); }
        catch (BadLocationException e) { return ""; }
    }

    private HttpEditor selectionOwner() {
        if (paired == null) return this;
        if (paired.activeText().isFocusOwner()) return paired;
        if (activeText().isFocusOwner()) return this;
        return !paired.ownSelectedText().isEmpty() ? paired : this;
    }

    private String selectedText() { return selectionOwner().ownSelectedText(); }

    private void replaceSelection(String text) {
        if (!editable) return;
        host.capabilities().require(Capability.RAW_WIRE_EDIT);
        JTextComponent a = activeText();
        int start = a.getSelectionStart(), end = a.getSelectionEnd();
        if (start == end) return;
        a.replaceSelection(text);
        a.select(start, Math.min(a.getDocument().getLength(), start + text.length()));
        a.requestFocusInWindow();
    }

    private Component prettyScroll() { return prettyView; }

    private JScrollPane prettyView, rawView;
    private boolean rebuildingViews;
    private String viewSignature;

    private static final class ExtView {
        final EditorHost.ExtensionTabHandle tab;
        final String caption;
        final JComponent component;
        boolean on;
        ExtView(EditorHost.ExtensionTabHandle tab, String caption, JComponent component) {
            this.tab = tab; this.caption = caption; this.component = component;
        }
    }
    private List<ExtView> extViews;
    private Component lastView;
    private boolean takingExtEdits;

    private List<ExtView> extViews() {
        if (extViews != null) return extViews;
        if (headerless || !host.capabilities().has(Capability.EXTENSIONS)) return List.of();
        List<ExtView> made = new ArrayList<>();
        boolean request = (flags & RESPONSE) == 0;
        for (EditorHost.ExtensionTabHandle t : host.createExtensionTabs(request, editable)) {
            if (t == null) continue;
            try {
                String caption = t.caption();
                JComponent c = t.component();
                if (caption == null || caption.isBlank() || c == null) continue;
                made.add(new ExtView(t, caption, c));
            } catch (RuntimeException e) {
                host.diagnostic("an extension's editor tab could not be made", e);
            }
        }
        extViews = made;
        return made;
    }

    private ExtView extViewOf(Component c) {
        if (c == null || extViews == null) return null;
        for (ExtView v : extViews) if (v.component == c) return v;
        return null;
    }

    private void offerExtViews() {
        List<ExtView> all = extViews();
        if (all.isEmpty()) return;
        boolean changed = false;
        for (ExtView v : all) {
            boolean on;
            try { on = v.tab.enabledFor(service, message.copy()); }
            catch (RuntimeException e) { on = false; }
            if (on != v.on) { v.on = on; changed = true; }
        }
        if (changed) { viewSignature = null; applyViewSettings(); }
        ExtView shown = extViewOf(views.getSelectedComponent());
        if (shown != null) shown.tab.setMessage(service, message.copy());
    }

    private void takeExtEdits(ExtView v) {
        if (!editable || v == null || takingExtEdits) return;
        takingExtEdits = true;
        try {
            HttpMessage m = v.tab.edited();
            if (m != null) { message = m; loadActiveFromMessage(); refreshViews(); }
        } catch (RuntimeException e) {
            host.diagnostic("an extension's editor tab failed to hand back its edits", e);
        } finally { takingExtEdits = false; }
    }

    private final java.util.Map<String, PartsView> partsViews = new java.util.HashMap<>();

    Settings hostSettings() { return host.settings(); }
    private Settings settings() { return host.settings(); }

    private String viewPrefix() { return (flags & RESPONSE) != 0 ? "editor.response." : "editor.request."; }

    private void applyViewSettings() {
        Settings st = settings();
        boolean response = (flags & RESPONSE) != 0;
        String[] all = response ? EditorOptions.RESPONSE_VIEWS : EditorOptions.REQUEST_VIEWS;
        List<String> order = st == null ? List.of(all) : EditorOptions.ordered(st, viewPrefix() + "order", all);
        List<String> shown = new ArrayList<>();
        StringBuilder sig = new StringBuilder();
        for (String v : order) {
            if (headerless && !v.equals("Pretty") && !v.equals("Raw") && !v.equals("Hex")) continue;
            boolean def = EditorOptions.viewShownByDefault(v);
            boolean on = "Raw".equals(v) || (st == null ? def : st.getBool(EditorOptions.viewKey(viewPrefix(), v, "show"), def));
            boolean wrap = st != null && st.getBool(EditorOptions.viewKey(viewPrefix(), v, "wrap"), false);
            if (on) { shown.add(v); sig.append(v).append(wrap ? "+|" : "|"); }
        }
        List<ExtView> ext = new ArrayList<>();
        for (ExtView v : extViews()) if (v.on) { ext.add(v); sig.append("ext:").append(System.identityHashCode(v)).append('|'); }
        if (sig.toString().equals(viewSignature)) return;
        viewSignature = sig.toString();
        String was = views.getSelectedIndex() >= 0 ? views.getTitleAt(views.getSelectedIndex()) : null;
        rebuildingViews = true;
        try {
            views.removeAll();
            for (String v : shown) {
                switch (v) {
                    case "Pretty" -> views.addTab(v, prettyView);
                    case "Raw" -> views.addTab(v, rawView);
                    case "Hex" -> views.addTab(v, hexView);
                    default -> {
                        PartsView pv = partsViews.computeIfAbsent(v, PartsView::new);
                        pv.setWrap(st != null && st.getBool(EditorOptions.viewKey(viewPrefix(), v, "wrap"), false));
                        views.addTab(v, pv);
                    }
                }
            }
            for (ExtView v : ext) views.addTab(Untrusted.text(v.caption), v.component);
            int keep = was == null ? -1 : views.indexOfTab(was);
            if (views.getTabCount() > 0) views.setSelectedIndex(keep >= 0 ? keep : 0);
        } finally { rebuildingViews = false; }
        if (was != null) onViewChanged();
    }

    private final class PartsView extends JPanel {
        private final String kind;
        private final javax.swing.table.DefaultTableModel model = new javax.swing.table.DefaultTableModel(new Object[] { "Name", "Value" }, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        private final JTable table = new JTable(model);
        private boolean wrap;

        PartsView(String kind) {
            super(new BorderLayout());
            this.kind = kind;
            Ui.styleTable(table);
            table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
            table.getColumnModel().getColumn(0).setPreferredWidth(220);
            table.getColumnModel().getColumn(1).setPreferredWidth(600);
            JScrollPane sp = Ui.scroll(table);
            sp.setBorder(null);
            add(sp, BorderLayout.CENTER);
            table.addComponentListener(new ComponentAdapter() {
                @Override public void componentResized(ComponentEvent e) { fitRows(); }
            });
        }

        void setWrap(boolean on) {
            wrap = on;
            table.getColumnModel().getColumn(1).setCellRenderer(on ? new WrapCell() : null);
            fitRows();
        }

        void fill(HttpMessage m) {
            model.setRowCount(0);
            if (m == null || m.length() == 0) return;
            List<String[]> rows = switch (kind) {
                case "Headers" -> inspector.headerRows(m);
                case "Query params" -> m.isRequest() ? inspector.rows(m, Param.Type.URL) : List.<String[]>of();
                case "Body params" -> m.isRequest() ? inspector.rows(m, Param.Type.BODY, Param.Type.JSON, Param.Type.XML, Param.Type.MULTIPART) : List.<String[]>of();
                case "Cookies" -> m.isRequest() ? inspector.rows(m, Param.Type.COOKIE) : List.<String[]>of();
                default -> inspector.attributeRows(m, m.isRequest());
            };
            for (String[] r : rows) model.addRow(new Object[] { r[0], r[1] });
            fitRows();
        }

        private void fitRows() {
            int plain = Theme.FONT_SIZE + 7;
            if (!wrap) { if (table.getRowHeight() != plain) table.setRowHeight(plain); return; }
            int w = table.getColumnModel().getColumn(1).getWidth();
            if (w <= 0) return;
            JTextArea probe = new WrapCell();
            for (int r = 0; r < table.getRowCount(); r++) {
                probe.setText(String.valueOf(model.getValueAt(r, 1)));
                probe.setSize(w, Short.MAX_VALUE);
                int h = Math.max(plain, probe.getPreferredSize().height);
                if (table.getRowHeight(r) != h) table.setRowHeight(r, h);
            }
        }
    }

    private static final class WrapCell extends JTextArea implements javax.swing.table.TableCellRenderer {
        WrapCell() {
            setLineWrap(true);
            setWrapStyleWord(false);
            setFont(Ui.PLAIN);
            setBorder(Ui.pad(1, 4, 1, 4));
        }
        @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
            setText(v == null ? "" : String.valueOf(v));
            setBackground(sel ? t.getSelectionBackground() : t.getBackground());
            setForeground(sel ? t.getSelectionForeground() : t.getForeground());
            return this;
        }
    }

    private static final java.util.Set<HttpEditor> LIVE =
            java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));
    private static final java.util.Set<Settings> WATCHED =
            java.util.Collections.synchronizedSet(java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>()));

    private static void watchSettings(HttpEditor e) {
        Settings st = e.settings();
        if (st == null) return;
        LIVE.add(e);
        if (!WATCHED.add(st)) return;
        st.addListener(key -> {
            if (key == null || !(key.startsWith("editor.request.") || key.startsWith("editor.response.")
                    || key.startsWith("inspector.") || key.startsWith("sidepanel."))) return;
            SwingUtilities.invokeLater(() -> {
                List<HttpEditor> all;
                synchronized (LIVE) { all = new ArrayList<>(LIVE); }
                for (HttpEditor ed : all) {
                    if (ed.settings() != st) continue;
                    if (key.startsWith("editor.")) ed.applyViewSettings();
                    else if (key.startsWith("inspector.")) ed.inspector.rebuild();
                    else ed.placeDock();
                }
            });
        });
    }

    public String dockSide() {
        if (sideChosen != null) return sideChosen;
        Settings st = settings();
        return st != null && "left".equals(st.get("sidepanel.position", "right")) ? BorderLayout.WEST : BorderLayout.EAST;
    }

    private void placeDock() {
        if (dock == null || stripWrap == null) return;
        boolean left = BorderLayout.WEST.equals(dockSide());
        dock.remove(stripWrap);
        dock.add(stripWrap, left ? BorderLayout.WEST : BorderLayout.EAST);
        stripWrap.setBorder(BorderFactory.createMatteBorder(0, left ? 0 : 1, 0, left ? 1 : 0, Theme.BORDER));
        flyout.setBorder(BorderFactory.createMatteBorder(0, left ? 0 : 1, 0, left ? 1 : 0, Theme.BORDER));
        Container hostContainer = dock.getParent();
        if (hostContainer != null && hostContainer.getLayout() instanceof BorderLayout) {
            hostContainer.remove(dock);
            hostContainer.add(dock, dockSide());
            hostContainer.revalidate();
            hostContainer.repaint();
        }
    }
    private JPanel stripWrap;
    private String sideChosen;
    private LineGutter prettyGutter, rawGutter;

    private HttpMessage loadedPrettyMessage;

    private boolean isHighlightEnabled() {
        Settings st = settings();
        return st == null || st.getBool((flags & REQUEST) != 0 ? "editor.display.highlightRequest" : "editor.display.highlightResponse", true);
    }

    private boolean isPrettyByDefault() {
        Settings st = settings();
        return st == null || st.getBool("editor.display.prettyByDefault", true);
    }

    private void completePrettyGen(long gen) {
        synchronized (prettyLock) {
            if (gen > completedPrettyGen) completedPrettyGen = gen;
            prettyLock.notifyAll();
        }
    }

    private void loadActiveFromMessage() {
        updating = true;
        final long gen = prettyLoadGen.incrementAndGet();
        prettyLoadPending = false;
        loadedPrettyMessage = null;
        docGeneration++;
        scrollGeneration++;
        invalidateMarkCache();
        try {
            Component shown = views.getSelectedComponent();
            if (shown == prettyView || shown == null) {
                if (!editable && message != null && message.length() > ASYNC_FORMAT_BYTES) {
                    clearPrettyForAsyncLoad();
                    scheduleAsyncPrettyLoad(gen);
                    EditorKeys.forgetHistory(rawArea);
                    rawArea.setCaretPosition(0);
                    return;
                }
                String text = decodedTextOf(message);
                String pretty = prettyTextOf(message, text);
                String prettyText = lf(pretty);
                int[] lineNumbers = PrettyPrint.sourceLines(text, pretty);
                installPrettySync(prettyText, lineNumbers);
                loadedPrettyMessage = message;
                completePrettyGen(gen);
            } else {
                String text = decodedTextOf(message);
                rawArea.setText(text);
                completePrettyGen(gen);
            }
            EditorKeys.forgetHistory(prettyPane);
            EditorKeys.forgetHistory(rawArea);
            prettyPane.setCaretPosition(0);
            rawArea.setCaretPosition(0);
        } finally {
            updating = false;
        }
    }

    private void clearPrettyForAsyncLoad() {
        prettyLoadPending = true;
        Document cur = prettyPane.getDocument();
        if (cur instanceof FastStyledDocument && cur.getLength() == 0) {
            prettyPane.getHighlighter().removeAllHighlights();
            CurrentLine.install(prettyPane, false);
        } else {
            showDocument(new FastStyledDocument(16));
        }
        if (prettyGutter != null) prettyGutter.setNumbers(null);
        EditorKeys.forgetHistory(prettyPane);
        prettyPane.setCaretPosition(0);
    }

    private void scheduleAsyncPrettyLoad(final long gen) {
        final HttpMessage msgSnap = message;
        final Charset csSnap = charsetOverride;
        final boolean prettyByDef = isPrettyByDefault();
        final boolean hlEnabled = isHighlightEnabled();
        final ThemeSnapshot themeSnap = ThemeSnapshot.capture();
        final EditorHost diagHost = host;

        latestPrettyWork.set(() -> {
            if (prettyLoadGen.get() != gen) {
                asyncBuildsCancelled.incrementAndGet();
                return;
            }
            asyncBuildsStarted.incrementAndGet();
            String text = decodedTextOf(msgSnap, csSnap);
            if (prettyLoadGen.get() != gen) {
                asyncBuildsCancelled.incrementAndGet();
                return;
            }
            String pretty = prettyTextOf(msgSnap, text, false, prettyByDef);
            if (prettyLoadGen.get() != gen) {
                asyncBuildsCancelled.incrementAndGet();
                return;
            }
            String prettyText = lf(pretty);
            int[] lineNumbers = PrettyPrint.sourceLines(text, pretty);
            if (prettyLoadGen.get() != gen) {
                asyncBuildsCancelled.incrementAndGet();
                return;
            }
            FastStyledDocument prepared = new FastStyledDocument(prettyText.length());
            prepared.populateDetached(prettyText, () -> {
                if (prettyText.length() <= MAX_DECORATE_CHARS) {
                    styleText(prepared, prettyText, msgSnap, hlEnabled, themeSnap, diagHost);
                }
            }, () -> prettyLoadGen.get() != gen);
            if (prettyLoadGen.get() != gen) {
                asyncBuildsCancelled.incrementAndGet();
                return;
            }
            SwingUtilities.invokeLater(() -> installPreparedPretty(gen, msgSnap, prepared, lineNumbers, themeSnap));
        });

        if (prettyWorkerQueued.compareAndSet(false, true)) {
            PRETTY_WORKER.execute(() -> {
                try {
                    Runnable work;
                    while ((work = latestPrettyWork.getAndSet(null)) != null) {
                        work.run();
                    }
                } finally {
                    prettyWorkerQueued.set(false);
                    if (latestPrettyWork.get() != null && prettyWorkerQueued.compareAndSet(false, true)) {
                        PRETTY_WORKER.execute(() -> {
                            try {
                                Runnable more;
                                while ((more = latestPrettyWork.getAndSet(null)) != null) {
                                    more.run();
                                }
                            } finally {
                                prettyWorkerQueued.set(false);
                            }
                        });
                    }
                }
            });
        }
    }

    private void installPreparedPretty(long gen, HttpMessage msgSnap, FastStyledDocument prepared,
            int[] lineNumbers, ThemeSnapshot themeSnap) {
        if (prettyLoadGen.get() != gen) {
            asyncBuildsCancelled.incrementAndGet();
            return;
        }
        Component cur = views.getSelectedComponent();
        if (cur != prettyView && cur != null) {
            prettyLoadPending = false;
            completePrettyGen(gen);
            return;
        }
        if (!themeSnap.matchesCurrent()) {
            loadActiveFromMessage();
            return;
        }
        updating = true;
        docGeneration++;
        invalidateMarkCache();
        try {
            showDocument(prepared);
            if (prettyGutter != null) prettyGutter.setNumbers(lineNumbers);
            EditorKeys.forgetHistory(prettyPane);
            prettyPane.setCaretPosition(0);
            loadedPrettyMessage = msgSnap;
        } finally {
            updating = false;
            prettyLoadPending = false;
        }
        asyncBuildsInstalled.incrementAndGet();
        if (evidenceBytes != null) displayEvidence();
        else if (!marks.isEmpty()) {
            highlightMatches(0);
            scheduleScrollToFirstMark(prettyPane);
        } else if (!searchField.getText().isEmpty()) {
            highlightMatches(0);
            scrollToFirstMatch();
        }
        completePrettyGen(gen);
    }

    private void installPrettySync(String prettyText, int[] lineNumbers) {
        HttpMessage msgSnap = message;
        boolean hlEnabled = isHighlightEnabled();
        ThemeSnapshot themeSnap = ThemeSnapshot.capture();
        boolean forceNewDoc = !editable && prettyText.length() > MAX_LIVE_STYLE_CHARS;
        StyledDocument current = prettyPane.getStyledDocument();
        boolean canReuse = !forceNewDoc && current instanceof FastStyledDocument fdoc
                && !(!editable && Boolean.TRUE.equals(fdoc.getProperty("i18n"))
                && !FastStyledDocument.needsComplexLayout(prettyText));

        if (canReuse) {
            FastStyledDocument fdoc = (FastStyledDocument) current;
            detachPrettyDocument(fdoc);
            fdoc.populateDetached(prettyText, () -> {
                if (prettyText.length() <= MAX_DECORATE_CHARS) {
                    styleText(fdoc, prettyText, msgSnap, hlEnabled, themeSnap, host);
                }
            }, null);
            showDocument(fdoc);
        } else {
            FastStyledDocument fresh = new FastStyledDocument(prettyText.length());
            fresh.populateDetached(prettyText, () -> {
                if (prettyText.length() <= MAX_DECORATE_CHARS) {
                    styleText(fresh, prettyText, msgSnap, hlEnabled, themeSnap, host);
                }
            }, null);
            showDocument(fresh);
        }
        if (prettyGutter != null) prettyGutter.setNumbers(lineNumbers);
    }

    private void detachPrettyDocument(FastStyledDocument fdoc) {
        fdoc.removeDocumentListener(editListener);
        prettyPane.setDocument(detachedPlaceholder);
    }

    private static String lf(String text) {
        if (text == null || text.indexOf('\r') < 0) return text;
        return text.replace("\r\n", "\n").replace('\r', '\n');
    }

    private void onEdit() {
        if (updating || !editable) return;
        docGeneration++;
        invalidateMarkCache();
        message.setRaw(activeText().getText().getBytes(charsetOf(message)));
        if (activeText() == prettyPane) SwingUtilities.invokeLater(this::reSyntax);
        messageChanged();
    }

    private void messageChanged() {
        inspector.rebuild();
        for (Runnable r : messageListeners) r.run();
        updateSelectionLabel();
        if (changeListener != null) changeListener.run();
    }

    private void reSyntax() {
        updating = true;
        try { applySyntax(); } finally { updating = false; }
    }

    private void onViewChanged() {
        Component selected = views.getSelectedComponent();
        ExtView left = extViewOf(lastView);
        lastView = selected;
        if (left != null && left.component != selected) takeExtEdits(left);
        ExtView chosen = extViewOf(selected);
        if (chosen != null) chosen.tab.setMessage(service, message.copy());
        updating = true;
        final long gen = prettyLoadGen.incrementAndGet();
        prettyLoadPending = false;
        scrollGeneration++;
        invalidateMarkCache();
        try {
            if (selected == prettyView) {
                if (!editable && message != null && message.length() > ASYNC_FORMAT_BYTES) {
                    if (loadedPrettyMessage != message || prettyPane.getDocument().getLength() == 0) {
                        clearPrettyForAsyncLoad();
                        scheduleAsyncPrettyLoad(gen);
                        refreshViews();
                        return;
                    }
                    completePrettyGen(gen);
                } else {
                    String rawText = decodedTextOf(message);
                    String text = prettyTextOf(message, rawText);
                    String prettyText = lf(text);
                    if (!prettyPane.getText().equals(prettyText)) {
                        docGeneration++;
                        installPrettySync(prettyText, PrettyPrint.sourceLines(rawText, text));
                        EditorKeys.forgetHistory(prettyPane);
                        prettyPane.setCaretPosition(0);
                    } else {
                        if (prettyGutter != null) prettyGutter.setNumbers(PrettyPrint.sourceLines(rawText, text));
                    }
                    loadedPrettyMessage = message;
                    completePrettyGen(gen);
                }
            } else if (selected == rawView) {
                completePrettyGen(gen);
                String text = decodedTextOf(message);
                if (!rawArea.getText().equals(text)) {
                    docGeneration++;
                    rawArea.setText(text);
                    rawArea.setCaretPosition(0);
                    EditorKeys.forgetHistory(rawArea);
                }
            } else {
                completePrettyGen(gen);
            }
        } finally {
            updating = false;
        }
        refreshViews();
        if (evidenceBytes != null && (selected == rawView || selected == prettyView || selected == hexView)) displayEvidence();
        else if (!marks.isEmpty()) highlightMatches(0);
    }

    private void refreshViews() {
        hexView.setData(message.raw());
        if (views.getSelectedComponent() instanceof PartsView pv) pv.fill(message);
        inspector.rebuild();
        for (Runnable r : messageListeners) r.run();
        applyHideWhenEmpty();
        updateSelectionLabel();
    }

    private void selectionChanged() {
        updateSelectionLabel();
        inspector.selectionChanged();
        for (Runnable listener : selectionListeners) listener.run();
    }

    private void updateSelectionLabel() {
        JTextComponent a = activeText();
        int n = Math.abs(a.getSelectionEnd() - a.getSelectionStart());
        selectionLabel.setText(n > 0 ? "Selection: " + n + " (0x" + Integer.toHexString(n) + ")" : "");
        selectionLabel.setBorder(n > 0 ? BorderFactory.createCompoundBorder(
                BorderFactory.createCompoundBorder(Ui.pad(0, 9, 0, 0), BorderFactory.createMatteBorder(0, 1, 0, 0, Ui.GRID)),
                Ui.pad(0, 9, 0, 0)) : null);
    }

    // ---------------- syntax highlighting ----------------

    @Override public void refreshTheme() {
        int ep = Theme.EDITOR_PADDING;
        Insets editorInsets = new Insets(Math.max(1, ep / 2), ep, Math.max(1, ep / 2), ep);
        Point prettyPos = prettyView != null ? prettyView.getViewport().getViewPosition() : null;
        Point rawPos = rawView != null ? rawView.getViewport().getViewPosition() : null;
        int rawDot = rawArea.getCaretPosition();
        int rawMark = rawArea.getCaret() != null ? rawArea.getCaret().getMark() : rawDot;

        prettyPane.setFont(Theme.EDITOR_FONT);
        prettyPane.setMargin(editorInsets);
        prettyPane.setBackground(Theme.CONTENT);
        prettyPane.setForeground(Theme.CODE_TEXT);
        prettyPane.setCaretColor(Theme.TEXT);
        prettyPane.setSelectionColor(Theme.ACCENT_LIGHT);
        prettyPane.setSelectedTextColor(Theme.TEXT);
        rawArea.setFont(Theme.EDITOR_FONT);
        rawArea.setMargin(editorInsets);
        rawArea.setBackground(Theme.CONTENT);
        rawArea.setForeground(Theme.TEXT);
        rawArea.setCaretColor(Theme.TEXT);
        rawArea.setSelectionColor(Theme.ACCENT_LIGHT);
        rawArea.setSelectedTextColor(Theme.TEXT);
        notesArea.setFont(Theme.EDITOR_FONT);
        titleLabel.setFont(Ui.HEADING);
        noteLabel.setFont(Ui.PLAIN);
        noteLabel.setForeground(Theme.MUTED);
        selectionLabel.setFont(Ui.PLAIN);
        selectionLabel.setForeground(Theme.MUTED);
        views.setFont(Ui.PLAIN);
        views.setBackground(Theme.CONTENT);

        int rawLen = rawArea.getDocument().getLength();
        if (rawArea.getCaret() != null) {
            int crMark = Math.max(0, Math.min(rawLen, rawMark));
            int crDot = Math.max(0, Math.min(rawLen, rawDot));
            rawArea.getCaret().setDot(crMark);
            if (crDot != crMark) rawArea.getCaret().moveDot(crDot);
        }

        if (stripWrap != null) {
            boolean left = BorderLayout.WEST.equals(dockSide());
            stripWrap.setBackground(Theme.BG);
            stripWrap.setBorder(BorderFactory.createMatteBorder(0, left ? 0 : 1, 0, left ? 1 : 0, Theme.BORDER));
            for (Component c : stripWrap.getComponents()) {
                if (c instanceof JPanel jp) jp.setBackground(Theme.BG);
            }
        }
        if (flyout != null) {
            boolean left = BorderLayout.WEST.equals(dockSide());
            flyout.setBackground(Theme.BG);
            flyout.setBorder(BorderFactory.createMatteBorder(0, left ? 0 : 1, 0, left ? 1 : 0, Theme.BORDER));
            if (flyout.getComponentCount() > 0 && flyout.getComponent(0) instanceof JPanel head) {
                head.setBackground(Theme.BG);
                head.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(0, 10, 0, 4)));
            }
        }
        if (prettyGutter != null) prettyGutter.refreshTheme();
        if (rawGutter != null) rawGutter.refreshTheme();
        if (hexView != null) hexView.refreshTheme();
        if (inspector != null) {
            inspector.setBackground(Theme.BG);
            inspector.rebuild();
        }
        StyledDocument doc = prettyPane.getStyledDocument();
        String docText = textOf(doc);
        if (prettyLoadPending) {
            loadActiveFromMessage();
        } else if (docText != null && docText.length() <= MAX_DECORATE_CHARS) {
            int dot = prettyPane.getCaretPosition();
            int mark = prettyPane.getCaret() != null ? prettyPane.getCaret().getMark() : dot;
            if (!editable && doc instanceof FastStyledDocument fdoc) {
                ThemeSnapshot snap = ThemeSnapshot.capture();
                boolean hlEnabled = isHighlightEnabled();
                HttpMessage msgSnap = message;
                detachPrettyDocument(fdoc);
                fdoc.populateDetached(docText, () -> styleText(fdoc, docText, msgSnap, hlEnabled, snap, host), null);
                showDocument(fdoc);
                if (hasMarks() || !searchField.getText().isEmpty()) highlightMatches(0);
            } else {
                styleText(doc, docText);
            }
            int len = doc.getLength();
            int clampedMark = Math.max(0, Math.min(len, mark));
            int clampedDot = Math.max(0, Math.min(len, dot));
            if (prettyPane.getCaret() != null) {
                prettyPane.getCaret().setDot(clampedMark);
                if (clampedDot != clampedMark) prettyPane.getCaret().moveDot(clampedDot);
            }
        }
        if (prettyPos != null && prettyView != null) prettyView.getViewport().setViewPosition(prettyPos);
        if (rawPos != null && rawView != null) rawView.getViewport().setViewPosition(rawPos);
        revalidate();
        repaint();
    }

    private void applySyntax() {
        StyledDocument doc = prettyPane.getStyledDocument();
        String text = textOf(doc);
        if (text == null || text.length() > MAX_DECORATE_CHARS) return;
        if (!editable && text.length() > MAX_LIVE_STYLE_CHARS) { styleDetached(text); return; }
        styleText(doc, text);
    }

    private static String textOf(StyledDocument doc) {
        try { return doc.getText(0, doc.getLength()); }
        catch (BadLocationException e) { return null; }
    }

    private void styleDetached(String text) {
        showDocument(styledDocument(text));
    }

    private StyledDocument styledDocument(String text) {
        FastStyledDocument styled = new FastStyledDocument(text.length());
        ThemeSnapshot snap = ThemeSnapshot.capture();
        boolean hlEnabled = isHighlightEnabled();
        HttpMessage msgSnap = message;
        styled.populateDetached(text, () -> {
            if (text.length() <= MAX_DECORATE_CHARS) {
                styleText(styled, text, msgSnap, hlEnabled, snap, host);
            }
        }, null);
        return styled;
    }

    private static void migrateUndoListeners(AbstractDocument from, StyledDocument to) {
        if (!(to instanceof AbstractDocument target)) return;
        UndoableEditListener[] existing = target.getUndoableEditListeners();
        for (UndoableEditListener l : from.getUndoableEditListeners()) {
            from.removeUndoableEditListener(l);
            boolean present = false;
            for (UndoableEditListener ex : existing) {
                if (ex == l) { present = true; break; }
            }
            if (!present) target.addUndoableEditListener(l);
        }
    }

    private void showDocument(StyledDocument styled) {
        Document old = prettyPane.getDocument();
        if (old != null && old != styled && old != detachedPlaceholder) {
            old.removeDocumentListener(editListener);
        }
        if (editable && old instanceof AbstractDocument oldAd && old != styled && old != detachedPlaceholder) {
            migrateUndoListeners(oldAd, styled);
        }
        styled.removeDocumentListener(editListener);
        prettyPane.setDocument(styled);
        styled.addDocumentListener(editListener);
        prettyPane.getHighlighter().removeAllHighlights();
        CurrentLine.install(prettyPane, false);
        prettyPane.setCaretPosition(0);
    }

    private void styleText(StyledDocument doc, String text) {
        styleText(doc, text, message, isHighlightEnabled(), ThemeSnapshot.capture(), host);
    }

    private static void styleText(StyledDocument doc, String text, HttpMessage msg,
            boolean highlightEnabled, ThemeSnapshot snap, EditorHost diagHost) {
        doc.setCharacterAttributes(0, text.length(), snap.plainAttr, true);
        doc.setParagraphAttributes(0, text.length(), snap.paraAttr, false);

        if (!highlightEnabled) return;

        int bodyStart = text.indexOf("\r\n\r\n");
        int sep = 4;
        if (bodyStart < 0) { bodyStart = text.indexOf("\n\n"); sep = 2; }
        int headerEnd = bodyStart < 0 ? text.length() : bodyStart;

        boolean isRequest = msg != null && msg.isRequest();
        String contentType = msg != null ? msg.contentType() : "";

        int pos = 0;
        boolean first = true;
        while (pos < headerEnd) {
            int eol = text.indexOf('\n', pos);
            if (eol < 0 || eol > headerEnd) eol = headerEnd;
            int lineEnd = eol;
            if (first) {
                int trimEnd = lineEnd;
                while (trimEnd > pos && text.charAt(trimEnd - 1) == '\r') trimEnd--;
                int q = text.indexOf('?', pos);
                if (isRequest && q > pos && q < trimEnd) {
                    style(doc, pos, q - pos, snap.codeStart, false);
                    int sp = text.indexOf(' ', q);
                    int qEnd = sp > q && sp < trimEnd ? sp : trimEnd;
                    colourPairs(doc, text, q + 1, qEnd, '&', snap);
                    if (sp > q && sp + 1 < trimEnd) {
                        style(doc, sp + 1, trimEnd - (sp + 1), snap.codeStart, false);
                    }
                } else if (trimEnd > pos) {
                    style(doc, pos, trimEnd - pos, snap.codeStart, false);
                }
                first = false;
            } else {
                int colon = text.indexOf(':', pos);
                if (colon > pos && colon < lineEnd) {
                    style(doc, pos, colon - pos, snap.codeName, false);
                    if (text.regionMatches(true, pos, "Cookie", 0, colon - pos) && colon - pos == 6)
                        colourPairs(doc, text, colon + 1, lineEnd, ';', snap);
                }
            }
            pos = eol + 1;
        }

        if (bodyStart >= 0) {
            int bodyFrom = bodyStart + sep;
            String body = text.substring(Math.min(bodyFrom, text.length()));
            if (contentType.contains("x-www-form-urlencoded")) colourPairs(doc, text, bodyFrom, text.length(), '&', snap);
            else colourBody(doc, bodyFrom, body, contentType, (d, b, s) -> colourJson(d, b, s, snap), diagHost, snap);
        }
    }

    interface JsonColourer { void colour(StyledDocument doc, int base, String body); }

    static void colourBody(StyledDocument doc, int base, String body, String ct) {
        colourBody(doc, base, body, ct, HttpEditor::colourJson, null, ThemeSnapshot.capture());
    }

    static void colourBody(StyledDocument doc, int base, String body, String ct, JsonColourer json) {
        colourBody(doc, base, body, ct, json, null, ThemeSnapshot.capture());
    }

    private static void colourBody(StyledDocument doc, int base, String body, String ct,
            JsonColourer json, EditorHost diagHost, ThemeSnapshot snap) {
        try {
            if (ct.contains("json") || looksJson(body)) json.colour(doc, base, body);
            else if (ct.contains("xml") || ct.contains("html") || body.trim().startsWith("<")) colourMarkup(doc, base, body, snap);
        } catch (StackOverflowError e) {
            if (diagHost != null) diagHost.diagnostic("syntax colouring aborted; body shown uncoloured: " + e, null);
        }
    }

    private static boolean looksJson(String s) { String t = s.trim(); return t.startsWith("{") || t.startsWith("["); }

    static void colourJson(StyledDocument doc, int base, String body) {
        colourJson(doc, base, body, ThemeSnapshot.capture());
    }

    private static void colourJson(StyledDocument doc, int base, String body, ThemeSnapshot snap) {
        List<Span> strings = jsonStringSpans(body);
        for (Span span : strings) {
            int after = span.end();
            while (after < body.length() && Character.isWhitespace(body.charAt(after))) after++;
            boolean key = after < body.length() && body.charAt(after) == ':';
            style(doc, base + span.start(), span.end() - span.start(), key ? snap.codeKey : snap.codeString, false);
        }
        Matcher num = JSON_NUMBER_PATTERN.matcher(body);
        int si = 0;
        while (num.find()) {
            while (si < strings.size() && strings.get(si).end() <= num.start()) si++;
            if (si < strings.size() && strings.get(si).start() <= num.start()) continue;
            style(doc, base + num.start(), num.end() - num.start(), snap.codeNumber, false);
        }
    }

    record Span(int start, int end) {}

    static List<Span> jsonStringSpans(String body) {
        ArrayList<Span> out = new ArrayList<>();
        int n = body.length();
        int i = 0;
        while (i < n) {
            if (body.charAt(i) != '"') { i++; continue; }
            int start = i;
            i++;
            boolean closed = false;
            while (i < n) {
                char c = body.charAt(i);
                if (c == '\\') { i += 2; continue; }
                i++;
                if (c == '"') { closed = true; break; }
            }
            if (!closed) break;
            out.add(new Span(start, i));
        }
        return out;
    }

    static void colourPairs(StyledDocument doc, String text, int from, int to, char separator) {
        colourPairs(doc, text, from, to, separator, ThemeSnapshot.capture());
    }

    private static void colourPairs(StyledDocument doc, String text, int from, int to, char separator, ThemeSnapshot snap) {
        int i = from;
        to = Math.min(to, text.length());
        while (i < to) {
            int end = text.indexOf(separator, i);
            if (end < 0 || end > to) end = to;
            int start = i;
            while (start < end && Character.isWhitespace(text.charAt(start))) start++;
            int stop = end;
            while (stop > start && Character.isWhitespace(text.charAt(stop - 1))) stop--;
            int eq = text.indexOf('=', start);
            if (eq < 0 || eq >= stop) {
                style(doc, start, stop - start, snap.codeParam, false);
            } else {
                style(doc, start, eq - start, snap.codeParam, false);
                style(doc, eq + 1, stop - eq - 1, snap.codeValue, false);
            }
            i = end + 1;
        }
    }

    static void colourMarkup(StyledDocument doc, int base, String body) {
        colourMarkup(doc, base, body, ThemeSnapshot.capture());
    }

    private static void colourMarkup(StyledDocument doc, int base, String body, ThemeSnapshot snap) {
        int n = body.length();
        int i = 0;
        while (i < n) {
            int lt = body.indexOf('<', i);
            if (lt < 0) break;
            if (body.startsWith("<!--", lt)) {
                int end = body.indexOf("-->", lt);
                end = end < 0 ? n : end + 3;
                style(doc, base + lt, end - lt, snap.codeComment, false);
                i = end;
                continue;
            }
            if (lt + 1 < n && (body.charAt(lt + 1) == '!' || body.charAt(lt + 1) == '?')) {
                int end = body.indexOf('>', lt);
                end = end < 0 ? n : end + 1;
                style(doc, base + lt, end - lt, snap.codeComment, false);
                i = end;
                continue;
            }
            int j = lt + 1;
            if (j < n && body.charAt(j) == '/') j++;
            int nameStart = j;
            while (j < n && (Character.isLetterOrDigit(body.charAt(j)) || body.charAt(j) == '-' || body.charAt(j) == ':' || body.charAt(j) == '_')) j++;
            if (j == nameStart) { i = lt + 1; continue; }
            style(doc, base + nameStart, j - nameStart, snap.codeTag, false);
            while (j < n && body.charAt(j) != '>') {
                char c = body.charAt(j);
                if (Character.isWhitespace(c) || c == '/') { j++; continue; }
                int an = j;
                while (j < n && !Character.isWhitespace(body.charAt(j)) && body.charAt(j) != '=' && body.charAt(j) != '>' && body.charAt(j) != '/') j++;
                if (j > an) style(doc, base + an, j - an, snap.codeParam, false);
                else { j++; continue; }
                if (j < n && body.charAt(j) == '=') {
                    j++;
                    int vs = j;
                    if (j < n && (body.charAt(j) == '"' || body.charAt(j) == '\'')) {
                        char quote = body.charAt(j);
                        int close = body.indexOf(quote, j + 1);
                        j = close < 0 ? n : close + 1;
                        style(doc, base + vs + 1, Math.max(0, j - vs - 2), snap.codeValue, false);
                    } else {
                        while (j < n && !Character.isWhitespace(body.charAt(j)) && body.charAt(j) != '>') j++;
                        style(doc, base + vs, j - vs, snap.codeValue, false);
                    }
                }
            }
            i = j + 1;
        }
    }

    private static AttributeSet cachedStyle(Color c, boolean bold) {
        long key = ((long) c.getRGB() << 1) | (bold ? 1L : 0L);
        return STYLE_CACHE.computeIfAbsent(key, k -> {
            SimpleAttributeSet a = new SimpleAttributeSet();
            StyleConstants.setForeground(a, c);
            if (bold) StyleConstants.setBold(a, true);
            return a;
        });
    }

    private static void style(StyledDocument doc, int off, int len, Color c, boolean bold) {
        if (c == null || off < 0 || len <= 0 || off + len > doc.getLength()) return;
        doc.setCharacterAttributes(off, len, cachedStyle(c, bold), false);
    }

    // ---------------- search ----------------

    private int lastMatchPos = -1;

    private void highlightMatches(int direction) {
        JTextComponent a = activeText();
        Highlighter h = a.getHighlighter();
        h.removeAllHighlights();
        CurrentLine.install(a, false);
        paintMarks(a, h);
        String term = searchField.getText();
        if (term.isEmpty()) {
            int count = markSpans(a).size();
            matchLabel.setText(count == 0 ? "0 highlights" : count + (count == 1 ? " evidence match" : " evidence matches"));
            return;
        }

        Settings st = settings();
        boolean caseSensitive = st != null && st.getBool("editor.search.caseSensitive", false);
        boolean regex = st != null && st.getBool("editor.search.regex", false);
        String text;
        try { text = a.getDocument().getText(0, a.getDocument().getLength()); }
        catch (BadLocationException e) { text = a.getText(); }
        List<int[]> found = findAll(text, term, caseSensitive, regex);
        List<Integer> positions = new ArrayList<>();
        java.util.Map<Integer, Integer> ends = new java.util.HashMap<>();
        DefaultHighlighter.DefaultHighlightPainter searchPainter =
                new DefaultHighlighter.DefaultHighlightPainter(Theme.HIGHLIGHT);
        for (int[] m : found) {
            positions.add(m[0]);
            ends.put(m[0], m[1]);
            try { h.addHighlight(m[0], m[1], searchPainter); }
            catch (BadLocationException ignored) {}
        }
        int count = found.size();
        matchLabel.setText(count + (count == 1 ? " highlight" : " highlights"));

        if (!positions.isEmpty() && direction != 0) {
            int idx = positions.indexOf(lastMatchPos);
            idx = (idx + direction + positions.size()) % positions.size();
            lastMatchPos = positions.get(idx);
            a.setCaretPosition(lastMatchPos);
            a.select(lastMatchPos, ends.get(lastMatchPos));
            a.requestFocusInWindow();
        } else if (!positions.isEmpty()) {
            lastMatchPos = positions.get(0);
        }
    }

    private void scrollToFirstMatch() {
        Settings st = settings();
        if (st == null || !st.getBool("editor.search.autoScroll", false) || searchField.getText().isEmpty()) return;
        highlightMatches(0);
        if (lastMatchPos < 0) return;
        JTextComponent a = activeText();
        try {
            java.awt.geom.Rectangle2D r = a.modelToView2D(Math.min(lastMatchPos, a.getDocument().getLength()));
            if (r != null) a.scrollRectToVisible(r.getBounds());
        } catch (BadLocationException ignored) {}
    }

    static List<int[]> findAll(String text, String term, boolean caseSensitive, boolean regex) {
        List<int[]> out = new ArrayList<>();
        if (text == null || term == null || term.isEmpty()) return out;
        if (regex) {
            try {
                Matcher m = Pattern.compile(term, caseSensitive ? 0 : Pattern.CASE_INSENSITIVE).matcher(text);
                while (m.find()) {
                    if (m.end() > m.start()) out.add(new int[]{ m.start(), m.end() });
                    else if (m.end() >= text.length()) break;
                    else m.region(m.end() + 1, text.length());
                }
            } catch (java.util.regex.PatternSyntaxException e) {
                return out;
            } catch (StackOverflowError e) {
                return out;
            }
            return out;
        }
        String hay = caseSensitive ? text : text.toLowerCase(Locale.ROOT);
        String want = caseSensitive ? term : term.toLowerCase(Locale.ROOT);
        for (int i = hay.indexOf(want); i >= 0; i = hay.indexOf(want, i + 1)) out.add(new int[]{ i, i + want.length() });
        return out;
    }

    static List<String[]> selectionDecodings(String selection) {
        List<String[]> out = new ArrayList<>();
        if (selection == null) return out;
        String sel = selection.strip();
        if (sel.length() < 3 || sel.length() > 4096) return out;
        try {
            if (sel.matches("(?s).*%[0-9A-Fa-f]{2}.*")) {
                String d = Convert.urlDecode(sel);
                if (!d.equals(sel)) out.add(new String[]{"URL-decoded", d});
            }
            if (sel.matches("(?s).*&(#\\d+|#[xX][0-9A-Fa-f]+|[A-Za-z]+);.*")) {
                String d = Convert.htmlDecode(sel);
                if (!d.equals(sel)) out.add(new String[]{"HTML-decoded", d});
            }
            if (sel.length() >= 8 && sel.length() % 4 != 1 && sel.matches("[A-Za-z0-9+/_-]+={0,2}")) {
                boolean url = sel.indexOf('-') >= 0 || sel.indexOf('_') >= 0;
                String d = url ? Convert.base64UrlDecode(sel) : Convert.base64Decode(sel);
                if (!d.isEmpty() && d.chars().allMatch(c -> c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F)))
                    out.add(new String[]{url ? "Base64 URL-decoded" : "Base64-decoded", d});
            }
        } catch (RuntimeException ignored) { }
        return out;
    }

    static String hoverDecode(String selection) {
        List<String[]> decodings = selectionDecodings(selection);
        return decodings.isEmpty() ? null : decodings.get(0)[1];
    }

    static final String[] SELECTION_CODECS = {"URL encoding", "HTML encoding", "Base64", "Base64 URL"};

    static String detectSelectionCodec(String selection) {
        List<String[]> decodings = selectionDecodings(selection);
        for (String[] d : decodings) {
            if (d[0].equals("Base64-decoded")) return "Base64";
            if (d[0].equals("Base64 URL-decoded")) return "Base64 URL";
        }
        if (!decodings.isEmpty() && decodings.get(0)[0].equals("HTML-decoded")) return "HTML encoding";
        return "URL encoding";
    }

    static List<String> selectionChain(String selection) {
        List<String> out = new ArrayList<>();
        String text = selection == null ? "" : selection;
        while (out.size() < 4) {
            String codec = detectSelectionCodec(text);
            String decoded = decodeSelection(text, codec);
            if (decoded.equals(text)) break;
            out.add(codec);
            text = decoded;
        }
        if (out.isEmpty()) out.add("URL encoding");
        return out;
    }

    static String selectionBadge(int length) {
        return length + " (0x" + Integer.toHexString(length) + ")";
    }

    static String decodeSelection(String text, String codec) {
        if (text == null) return "";
        try {
            return switch (codec) {
                case "URL encoding" -> Convert.urlDecode(text.replace('+', ' '));
                case "HTML encoding" -> Convert.htmlDecode(text);
                case "Base64" -> text.matches("[A-Za-z0-9+/]+={0,2}") && text.length() % 4 != 1 ? Convert.base64Decode(text) : text;
                case "Base64 URL" -> text.matches("[A-Za-z0-9_-]+={0,2}") && text.length() % 4 != 1 ? Convert.base64UrlDecode(text) : text;
                default -> text;
            };
        } catch (RuntimeException e) {
            return text;
        }
    }

    static String encodeSelection(String text, String codec) {
        if (text == null) text = "";
        return switch (codec) {
            case "URL encoding" -> Convert.urlEncodeKey(text);
            case "HTML encoding" -> Convert.htmlEncodeKey(text);
            case "Base64" -> Convert.base64Encode(text);
            case "Base64 URL" -> Convert.base64UrlEncode(text);
            default -> text;
        };
    }

    static List<String[]> selectionRows(String selection) {
        List<String[]> out = new ArrayList<>();
        if (selection == null || selection.isEmpty()) return out;
        out.add(new String[]{"Selection", selectionDisplay(selection)});
        if (selection.length() == 1) {
            int code = selection.charAt(0);
            out.add(new String[]{"Code point", code + " (0x" + Integer.toHexString(code) + ")"});
        } else {
            for (String[] d : selectionDecodings(selection)) out.add(new String[]{d[0], selectionDisplay(d[1])});
        }
        return out;
    }

    static String selectionDisplay(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\r' -> b.append("\\r");
                case '\n' -> b.append("\\n");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7F) b.append(String.format("\\x%02x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.toString();
    }

    private void installHoverDecode(JTextComponent area) {
        area.addMouseMotionListener(new MouseMotionAdapter() {
            @Override public void mouseMoved(MouseEvent e) {
                String tip = null;
                Settings st = settings();
                boolean hidden = st != null && st.getBool("editor.display.hideDecodedOnHover", false);
                int from = area.getSelectionStart(), to = area.getSelectionEnd();
                if (!hidden && to > from) {
                    int at = area.viewToModel2D(e.getPoint());
                    if (at >= from && at <= to) {
                        String decoded = hoverDecode(selectedTextOf(area));
                        if (decoded != null) tip = "<html><b>Decoded:</b> " + Ui.escapeHtml(Ui.truncate(decoded, 300)) + "</html>";
                    }
                }
                if (!Objects.equals(tip, area.getToolTipText())) area.setToolTipText(tip);
            }
        });
    }

    // ---------------- inspector ----------------

    private final class Inspector extends JPanel {
        private final JPanel stack = new JPanel();
        private final CardLayout cards = new CardLayout();
        private final JPanel holder = new JPanel(cards);
        private final List<Runnable> toggles = new ArrayList<>();
        private final List<JComponent> bodies = new ArrayList<>();
        private SelectionBody selectionBody;
        private JLabel selectionCount;
        final List<String> titles = new ArrayList<>();
        String card = "empty";
        private boolean listEmpty;
        private final java.util.Map<String, Boolean> opened = new java.util.HashMap<>();
        private boolean wrapValues;

        Inspector() {
            super(new BorderLayout());
            setBackground(Theme.BG);
            stack.setLayout(new BoxLayout(stack, BoxLayout.Y_AXIS));
            stack.setBackground(Theme.BG);
            JScrollPane sp = new JScrollPane(stack);
            sp.setBorder(BorderFactory.createEmptyBorder());
            sp.getViewport().setBackground(Theme.BG);
            Theme.bind(stack, () -> {
                stack.setBackground(Theme.BG);
                sp.getViewport().setBackground(Theme.BG);
            });
            sp.getVerticalScrollBar().setUnitIncrement(16);
            holder.setOpaque(false);
            holder.add(sp, "stack");

            Runnable docsAction = host.canOpenDocs() ? () -> host.openDocs(HttpEditor.this, "inspector") : null;
            JPanel none = EmptyState.of(boxed(EmptyState.art(0.7), 97, 100), 32, "Inspector",
                    "The Inspector breaks the current message into its parts, such as parameters, cookies and headers, which can be read and edited there without touching the raw text.",
                    250, Theme.BG, EmptyState.learnMore(docsAction));
            none.setBorder(Ui.pad(0, 0, 12, 0));
            holder.add(none, "empty");

            JPanel noneWs = EmptyState.of(boxed(EmptyState.art(0.7), 97, 100), 32, "Inspector",
                    "The message inspector decodes data in WebSocket messages on the spot. Select the characters to decode.",
                    250, Theme.BG, EmptyState.learnMore(docsAction));
            noneWs.setBorder(Ui.pad(0, 0, 12, 0));
            holder.add(noneWs, "emptyWebSocket");
            add(holder, BorderLayout.CENTER);
        }

        void expandAll(boolean open) {
            for (int i = 0; i < bodies.size(); i++) {
                if (bodies.get(i).isVisible() != open) toggles.get(i).run();
            }
        }

        void selectionChanged() {
            HttpEditor owner = selectionOwner();
            String sel = owner.ownSelectedText();
            boolean have = !sel.isEmpty(), shown = selectionBody != null;
            if (have != shown) { rebuild(); return; }
            if (!have) return;
            selectionBody.setSelection(sel, owner);
            if (selectionCount != null) selectionCount.setText(selectionBadge(sel.length()));
        }

        void rebuild() {
            titles.clear();
            Theme.unbindChildren(stack);
            stack.removeAll();
            toggles.clear();
            bodies.clear();
            selectionBody = null;
            selectionCount = null;
            HttpMessage req = message.isRequest() ? message : relatedRequest;
            if (paired != null && (req == null || req.length() == 0 || message.length() == 0)) req = paired.message;
            HttpMessage resp = message.isRequest() ? null : message;
            listEmpty = paired != null && paired.editable;
            Settings st = settings();
            String[] all = EditorOptions.INSPECTOR_WIDGETS;
            boolean haveReq = req != null && req.length() > 0, haveResp = resp != null && resp.length() > 0;
            for (String widget : st == null ? List.of(all) : EditorOptions.ordered(st, "inspector.order", all)) {
                if ("Selection".equals(widget)) {
                    String sel = selectedText();
                    if (!sel.isEmpty()) addSelectionSection(sel);
                    continue;
                }
                if (headerless) continue;
                if (st != null && !st.getBool(EditorOptions.inspectorKey(widget, "show"), true)) continue;
                switch (widget) {
                    case "Request attributes" -> { if (haveReq) addSection(widget, attributeRows(req, true)); }
                    case "Request query parameters" -> { if (haveReq) addIfAny(widget, rows(req, Param.Type.URL)); }
                    case "Request body parameters" -> { if (haveReq) addIfAny(widget, rows(req, Param.Type.BODY, Param.Type.JSON, Param.Type.XML, Param.Type.MULTIPART)); }
                    case "Request cookies" -> { if (haveReq) addIfAny(widget, rows(req, Param.Type.COOKIE)); }
                    case "Request headers" -> { if (haveReq) addIfAny(widget, headerRows(req)); }
                    case "Response headers" -> { if (haveResp) addIfAny(widget, headerRows(resp)); }
                    default -> { }
                }
            }
            card = stack.getComponentCount() > 0 ? "stack" : headerless ? "emptyWebSocket" : "empty";
            cards.show(holder, card);
            stack.revalidate();
            stack.repaint();
        }

        private List<String[]> attributeRows(HttpMessage m, boolean req) {
            List<String[]> out = new ArrayList<>();
            if (req) {
                out.add(new String[]{"Method", m.method()});
                out.add(new String[]{"Path", m.path()});
            } else {
                out.add(new String[]{"Status code", String.valueOf(m.statusCode())});
                out.add(new String[]{"Status", m.statusText()});
            }
            return out;
        }

        private void addIfAny(String titleText, List<String[]> data) {
            if (!data.isEmpty() || (listEmpty && titleText.startsWith("Request"))) addSection(titleText, data);
        }

        private void addSection(String titleText, List<String[]> data) {
            Settings st = settings();
            wrapValues = st != null && st.getBool(EditorOptions.inspectorKey(titleText, "wrap"), false);
            final JComponent body = buildTable(data, "Request attributes".equals(titleText));
            Boolean left = opened.get(titleText);
            boolean open = left != null ? left : st != null && st.getBool(EditorOptions.inspectorKey(titleText, "open"), false);
            addSection(titleText, body, data.size(), open);
        }

        private void addSelectionSection(String sel) {
            HttpEditor owner = selectionOwner();
            SelectionBody body = new SelectionBody(owner);
            body.setSelection(sel, owner);
            selectionBody = body;
            selectionCount = addSection("Selection", body, sel.length(), true);
            selectionCount.setText(selectionBadge(sel.length()));
        }

        private JLabel addSection(String titleText, JComponent body, int count, boolean open) {
            body.setVisible(open);
            titles.add(titleText);

            JLabel chevron = new JLabel(Glyphs.chevron(22, Theme.TEXT, open ? 2 : 1, 1.3f));
            JLabel title = new JLabel(titleText);
            title.setFont(Theme.INSPECTOR_FONT);
            title.setForeground(Theme.TEXT);

            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            right.setOpaque(false);
            JLabel pill = countPill(count);
            right.add(pill);
            right.add(Box.createHorizontalStrut(19));
            right.add(chevron);

            JPanel header = new JPanel(new BorderLayout());
            header.setBackground(Theme.BG);
            header.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(0, 10, 0, 7)));
            header.setPreferredSize(new Dimension(10, Math.max(Ui.tall(30),
                    Theme.INSPECTOR_FONT.getSize() + 19 + Theme.INSPECTOR_SPACING)));
            header.add(title, BorderLayout.WEST);
            JPanel rightWrap = new JPanel(new GridBagLayout());
            rightWrap.setOpaque(false);
            rightWrap.add(right);
            header.add(rightWrap, BorderLayout.EAST);
            header.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            Runnable toggle = () -> {
                boolean show = !body.isVisible();
                body.setVisible(show);
                opened.put(titleText, show);
                chevron.setIcon(Glyphs.chevron(22, Theme.TEXT, show ? 2 : 1, 1.3f));
                stack.revalidate();
            };
            toggles.add(toggle);
            bodies.add(body);
            header.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) { toggle.run(); }
            });

            header.setAlignmentX(LEFT_ALIGNMENT);
            body.setAlignmentX(LEFT_ALIGNMENT);
            header.setMaximumSize(new Dimension(Integer.MAX_VALUE, header.getPreferredSize().height));
            if (stack.getComponentCount() > 0 && Theme.INSPECTOR_SPACING > 0) {
                stack.add(Box.createVerticalStrut(Theme.INSPECTOR_SPACING));
            }
            stack.add(header);
            stack.add(body);
            return pill;
        }

        private final class SelectionBody extends JPanel {
            private final JTextArea selectedArea = valueArea();
            private final JPanel steps = new JPanel();
            private final List<String> codecs = new ArrayList<>();
            private final List<JTextArea> results = new ArrayList<>();
            private final JButton cancel = Ui.button("Cancel");
            private final JButton apply = Ui.primaryButton("Apply changes", null);
            private final JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            private HttpEditor owner;
            private String selected = "";
            private String baseline = "";
            private boolean updating;

            SelectionBody(HttpEditor owner) {
                super();
                this.owner = owner;
                setBackground(Theme.BG);
                setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Ui.GRID), Ui.pad(0, 10, 8, 10)));
                setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));

                add(row(band(Ui.bold("Selected text"), null)));
                add(selectedArea);

                steps.setLayout(new BoxLayout(steps, BoxLayout.Y_AXIS));
                steps.setOpaque(false);
                steps.setAlignmentX(LEFT_ALIGNMENT);
                add(steps);

                buttons.setOpaque(false);
                buttons.setBorder(Ui.pad(8, 0, 0, 0));
                buttons.add(cancel);
                buttons.add(apply);
                Ui.sameSize(cancel, apply);
                add(row(buttons));

                cancel.addActionListener(e -> reset());
                apply.addActionListener(e -> apply());
                apply.setEnabled(false);
                cancel.setEnabled(false);
                buttons.setVisible(canEdit());
            }

            private boolean canEdit() {
                return owner != null && owner.editable && owner.host.capabilities().has(Capability.RAW_WIRE_EDIT);
            }

            private JTextArea valueArea() {
                JTextArea a = new JTextArea() {
                    @Override public Dimension getMaximumSize() {
                        return new Dimension(Integer.MAX_VALUE, getPreferredSize().height);
                    }
                };
                a.setFont(Ui.MONO);
                a.setLineWrap(true);
                a.setWrapStyleWord(false);
                a.setEditable(false);
                a.setBackground(Theme.CONTENT);
                a.setForeground(Theme.TEXT);
                a.setBorder(Ui.pad(9, 16, 9, 8));
                a.setAlignmentX(LEFT_ALIGNMENT);
                a.addComponentListener(new ComponentAdapter() {
                    @Override public void componentResized(ComponentEvent e) { a.revalidate(); }
                });
                return a;
            }

            private JPanel band(JComponent left, JComponent right) {
                JPanel p = new JPanel(new BorderLayout(6, 0));
                p.setBackground(Theme.SURFACE);
                p.setBorder(Ui.pad(5, 10, 5, 4));
                p.add(left, BorderLayout.WEST);
                if (right != null) p.add(right, BorderLayout.EAST);
                return p;
            }

            private <T extends JComponent> T row(T row) {
                row.setAlignmentX(LEFT_ALIGNMENT);
                row.setMaximumSize(new Dimension(Integer.MAX_VALUE, row.getPreferredSize().height));
                return row;
            }

            void setSelection(String sel, HttpEditor owner) {
                this.owner = owner;
                selected = sel == null ? "" : sel;
                buttons.setVisible(canEdit());
                codecs.clear();
                codecs.addAll(selectionChain(selected));
                rebuildSteps();
            }

            private JLabel chooser(int index) {
                JLabel l = new JLabel(codecs.get(index), Glyphs.chevron(14, Theme.TEXT, 1), SwingConstants.LEFT);
                l.setFont(Ui.BOLD);
                l.setForeground(Theme.TEXT);
                l.setHorizontalTextPosition(SwingConstants.LEFT);
                l.setIconTextGap(8);
                l.setBorder(Ui.pad(0, 8, 0, 0));
                l.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                l.addMouseListener(new MouseAdapter() {
                    @Override public void mousePressed(MouseEvent e) {
                        JPopupMenu menu = new JPopupMenu();
                        for (String codec : SELECTION_CODECS) {
                            JMenuItem item = new JMenuItem(codec);
                            item.setFont(Ui.PLAIN);
                            item.addActionListener(a -> { codecs.set(index, codec); rebuildSteps(); });
                            menu.add(item);
                        }
                        menu.show(l, 0, l.getHeight());
                    }
                });
                return l;
            }

            private void rebuildSteps() {
                steps.removeAll();
                results.clear();
                for (int i = 0; i < codecs.size(); i++) {
                    int index = i;
                    JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
                    left.setOpaque(false);
                    left.add(Ui.bold("Decoded from:"));
                    left.add(chooser(index));

                    JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
                    actions.setOpaque(false);
                    if (i > 0) actions.add(Glyphs.button(Glyphs.minusRing(17, Theme.TEXT), "Remove this decoding step", () -> removeStep(index)));
                    actions.add(Glyphs.button(Glyphs.plusRing(17, Theme.TEXT), "Add a decoding step", () -> addStep(index)));

                    steps.add(Box.createVerticalStrut(8));
                    steps.add(row(band(left, actions)));
                    JTextArea result = valueArea();
                    results.add(result);
                    steps.add(result);
                }
                JTextArea last = results.get(results.size() - 1);
                last.setEditable(canEdit());
                last.getDocument().addDocumentListener(new DocumentListener() {
                    public void insertUpdate(DocumentEvent e) { changed(); }
                    public void removeUpdate(DocumentEvent e) { changed(); }
                    public void changedUpdate(DocumentEvent e) { changed(); }
                });
                reset();
                steps.revalidate();
                steps.repaint();
            }

            private void addStep(int after) {
                codecs.add(after + 1, detectSelectionCodec(results.get(after).getText()));
                rebuildSteps();
            }

            private void removeStep(int index) {
                if (codecs.size() <= 1) return;
                codecs.remove(index);
                rebuildSteps();
            }

            private String encodedText(String text) {
                for (int i = codecs.size() - 1; i >= 0; i--) text = encodeSelection(text, codecs.get(i));
                return text;
            }

            private void reset() {
                updating = true;
                selectedArea.setText(selected);
                String text = selected;
                for (int i = 0; i < codecs.size(); i++) {
                    text = decodeSelection(text, codecs.get(i));
                    results.get(i).setText(text);
                }
                baseline = text;
                updating = false;
                apply.setEnabled(false);
                cancel.setEnabled(false);
                revalidate();
            }

            private void changed() {
                if (updating) return;
                String typed = results.get(results.size() - 1).getText();
                boolean edited = !typed.equals(baseline) && canEdit();
                updating = true;
                selectedArea.setText(edited ? encodedText(typed) : selected);
                updating = false;
                apply.setEnabled(edited);
                cancel.setEnabled(edited);
                revalidate();
            }

            private void apply() {
                if (!canEdit()) throw new SecurityException("Read-only editor cannot apply Inspector edits");
                owner.replaceSelection(encodedText(results.get(results.size() - 1).getText()));
            }
        }

        private JLabel countPill(int n) {
            JLabel l = new JLabel(String.valueOf(n)) {
                @Override protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(Theme.SURFACE);
                    g2.fillRoundRect(0, 0, getWidth(), getHeight(), getHeight(), getHeight());
                    g2.dispose();
                    super.paintComponent(g);
                }
            };
            l.setFont(Ui.PLAIN);
            l.setForeground(Theme.TEXT);
            l.setHorizontalAlignment(SwingConstants.CENTER);
            l.setBorder(BorderFactory.createEmptyBorder(1, 9, 0, 9));
            l.setVerticalAlignment(SwingConstants.TOP);
            l.setOpaque(false);
            return l;
        }

        private JComponent buildTable(List<String[]> data, boolean attributes) {
            JPanel col = new JPanel();
            col.setLayout(new BoxLayout(col, BoxLayout.Y_AXIS));
            col.setBackground(Theme.BG);
            col.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Ui.GRID));
            if (attributes) {
                JPanel proto = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
                proto.setOpaque(false);
                proto.add(Ui.label("Protocol"));
                JToggleButton h1 = new JToggleButton("HTTP/1"), h2 = new JToggleButton("HTTP/2");
                h1.setFont(Ui.PLAIN); h2.setFont(Ui.PLAIN);
                h1.setFocusable(false); h2.setFocusable(false);
                ButtonGroup g = new ButtonGroup(); g.add(h1); g.add(h2);
                boolean http2 = message != null && message.startLine().contains("HTTP/2");
                (http2 ? h2 : h1).setSelected(true);
                proto.add(h1); proto.add(h2);
                proto.setAlignmentX(LEFT_ALIGNMENT);
                proto.setMaximumSize(new Dimension(Integer.MAX_VALUE, proto.getPreferredSize().height));
                col.add(proto);
            }
            if (data.isEmpty()) {
                JPanel empty = new JPanel();
                empty.setLayout(new BoxLayout(empty, BoxLayout.Y_AXIS));
                empty.setOpaque(false);
                empty.setBorder(Ui.pad(14, 0, 14, 0));
                JLabel l = Ui.label("It's empty in here");
                l.setForeground(Theme.MUTED);
                l.setAlignmentX(CENTER_ALIGNMENT);
                JButton add = Ui.button("Add");
                add.setEnabled(editable);
                add.setAlignmentX(CENTER_ALIGNMENT);
                add.addActionListener(e -> addRow());
                empty.add(l); empty.add(Box.createVerticalStrut(8)); empty.add(add);
                empty.setAlignmentX(LEFT_ALIGNMENT);
                empty.setMaximumSize(new Dimension(Integer.MAX_VALUE, empty.getPreferredSize().height));
                col.add(empty);
                return col;
            }
            AbstractTableModel m = new AbstractTableModel() {
                public int getRowCount() { return data.size(); }
                public int getColumnCount() { return 3; }
                public String getColumnName(int c) { return c == 0 ? "Name" : c == 1 ? "Value" : ""; }
                public Object getValueAt(int r, int c) { return c < 2 ? data.get(r)[c] : ">"; }
            };
            JTable t = new JTable(m);
            Ui.styleTable(t);
            t.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
            t.putClientProperty(Ui.KEEP_WIDTHS, Boolean.TRUE);
            t.setRowHeight(20);
            t.getColumnModel().getColumn(0).setMinWidth(50);
            t.getColumnModel().getColumn(0).setPreferredWidth(90);
            t.getColumnModel().getColumn(1).setMinWidth(60);
            t.getColumnModel().getColumn(1).setPreferredWidth(180);
            t.getColumnModel().getColumn(2).setMinWidth(22);
            t.getColumnModel().getColumn(2).setMaxWidth(22);
            t.getColumnModel().getColumn(2).setPreferredWidth(22);
            t.getColumnModel().getColumn(2).setCellRenderer(new javax.swing.table.DefaultTableCellRenderer() {
                @Override public Component getTableCellRendererComponent(JTable tb, Object v, boolean sel, boolean f, int r, int c) {
                    super.getTableCellRendererComponent(tb, "", sel, f, r, c);
                    setIcon(Glyphs.chevron(12, Theme.MUTED, 0));
                    setHorizontalAlignment(CENTER);
                    return this;
                }
            });
            t.getColumnModel().getColumn(2).setHeaderRenderer(new javax.swing.table.DefaultTableCellRenderer() {
                @Override public Component getTableCellRendererComponent(JTable tb, Object v, boolean sel, boolean f, int r, int c) {
                    super.getTableCellRendererComponent(tb, "", sel, f, r, c);
                    setIcon(Glyphs.kebab(12, Theme.MUTED));
                    setHorizontalAlignment(CENTER);
                    return this;
                }
            });
            t.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) {
                    int r = t.rowAtPoint(e.getPoint());
                    if (r >= 0 && (e.getClickCount() == 2 || t.columnAtPoint(e.getPoint()) == 2)) drill(data.get(r));
                }
            });
            int h = data.size() * 20 + t.getTableHeader().getPreferredSize().height + 2;
            JScrollPane sp = new JScrollPane(t);
            sp.setBorder(null);
            sp.setPreferredSize(new Dimension(240, h));
            sp.setMaximumSize(new Dimension(Integer.MAX_VALUE, h));
            if (wrapValues) {
                t.getColumnModel().getColumn(1).setCellRenderer(new WrapCell());
                int head = t.getTableHeader().getPreferredSize().height + 2;
                t.addComponentListener(new ComponentAdapter() {
                    @Override public void componentResized(ComponentEvent e) {
                        int w = t.getColumnModel().getColumn(1).getWidth();
                        if (w <= 0) return;
                        JTextArea probe = new WrapCell();
                        int total = head;
                        for (int r = 0; r < t.getRowCount(); r++) {
                            probe.setText(data.get(r)[1]);
                            probe.setSize(w, Short.MAX_VALUE);
                            int rh = Math.max(20, probe.getPreferredSize().height);
                            if (t.getRowHeight(r) != rh) t.setRowHeight(r, rh);
                            total += rh;
                        }
                        if (sp.getPreferredSize().height != total) {
                            sp.setPreferredSize(new Dimension(240, total));
                            sp.setMaximumSize(new Dimension(Integer.MAX_VALUE, total));
                            stack.revalidate();
                        }
                    }
                });
            }
            sp.setAlignmentX(LEFT_ALIGNMENT);
            col.add(sp);
            JPanel foot = new JPanel(new FlowLayout(FlowLayout.RIGHT, 2, 2));
            foot.setOpaque(false);
            JButton del = Glyphs.button(Glyphs.trash(14, Theme.MUTED), "Delete the selected row", () -> {
                if (editable) { int r = t.getSelectedRow(); if (r >= 0) { data.remove(r); m.fireTableDataChanged(); } }
            });
            JButton down = Glyphs.button(Glyphs.chevron(14, Theme.MUTED, 1), "Move down", () -> moveRow(t, m, data, 1));
            JButton up = Glyphs.button(Glyphs.chevron(14, Theme.MUTED, 2), "Move up", () -> moveRow(t, m, data, -1));
            JButton add = Glyphs.button(Glyphs.plus(14, Theme.MUTED), "Add a row", this::addRow);
            if (!editable) { del.setEnabled(false); down.setEnabled(false); up.setEnabled(false); add.setEnabled(false); }
            foot.add(del); foot.add(down); foot.add(up); foot.add(add);
            foot.setAlignmentX(LEFT_ALIGNMENT);
            foot.setMaximumSize(new Dimension(Integer.MAX_VALUE, foot.getPreferredSize().height));
            col.add(foot);
            return col;
        }

        private void moveRow(JTable t, AbstractTableModel m, List<String[]> data, int d) {
            if (!editable) return;
            int r = t.getSelectedRow(), to = r + d;
            if (r < 0 || to < 0 || to >= data.size()) return;
            data.add(to, data.remove(r));
            m.fireTableDataChanged();
            t.setRowSelectionInterval(to, to);
        }

        private void addRow() {
            if (!editable) {
                JOptionPane.showMessageDialog(this, "This message is read-only. Send it to Repeater to edit it.", "Inspector", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            JTextField name = Ui.field(""), value = Ui.field("");
            JPanel f = Ui.form("Name:", name, "Value:", value);
            if (JOptionPane.showConfirmDialog(this, f, "Add", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION && !name.getText().isBlank()) {
                String line = name.getText().strip() + ": " + value.getText();
                views.setSelectedComponent(rawView);
                rawArea.insert(line + "\n", Math.max(0, rawArea.getText().indexOf("\n") + 1));
            }
        }

        private void drill(String[] row) {
            JPanel p = new JPanel(new BorderLayout(0, 6));
            p.setBorder(Ui.pad(8, 8, 8, 8));
            JTextArea v = new JTextArea(row[1], 6, 50);
            v.setFont(Ui.MONO);
            v.setLineWrap(true);
            v.setEditable(false);
            String decoded;
            try { decoded = java.net.URLDecoder.decode(row[1], java.nio.charset.StandardCharsets.UTF_8); } catch (Exception e) { decoded = row[1]; }
            JTextArea d = new JTextArea(decoded, 6, 50);
            d.setFont(Ui.MONO);
            d.setLineWrap(true);
            d.setEditable(false);
            p.add(Ui.vbox(Ui.bold(row[0]), Ui.scroll(v), Ui.label("URL-decoded:"), Ui.scroll(d)), BorderLayout.CENTER);
            JOptionPane.showMessageDialog(this, p, row[0], JOptionPane.PLAIN_MESSAGE);
        }

        private List<String[]> rows(HttpMessage m, Param.Type... types) {
            List<String[]> out = new ArrayList<>();
            java.util.Set<Param.Type> want = new java.util.HashSet<>(java.util.Arrays.asList(types));
            for (Param p : m.parameters()) if (want.contains(p.type())) out.add(new String[]{p.name(), p.value()});
            return out;
        }

        private List<String[]> headerRows(HttpMessage m) {
            List<String[]> out = new ArrayList<>();
            for (String line : m.headerLines()) {
                int c = line.indexOf(':');
                if (c < 0) out.add(new String[]{line, ""});
                else out.add(new String[]{line.substring(0, c).trim(), line.substring(c + 1).trim()});
            }
            return out;
        }
    }

    // ---------------- context menu ----------------

    private void installPopup(JComponent c) {
        c.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e)  { maybe(e); }
            @Override public void mouseReleased(MouseEvent e) { maybe(e); }
            private void maybe(MouseEvent e) {
                if (e.isPopupTrigger()) Ui.showPopup(buildMenu(), e.getComponent(), e.getX(), e.getY());
            }
        });
    }

    private boolean showsRequest(HttpMessage shown) {
        if ((flags & REQUEST) == 0) return false;
        if ((flags & RESPONSE) == 0) return true;
        return shown.isRequest();
    }

    /** Only map byte-exact selections. A pretty-printed duplicate must never select the first match by mistake. */
    public int[] selectedEvidenceRange() {
        if (views.getSelectedComponent() != rawView && views.getSelectedComponent() != prettyView) return null;
        var text = activeText();
        if (message == null || text == null || text.getSelectionStart() == text.getSelectionEnd()) return null;
        int start = text.getSelectionStart(), end = text.getSelectionEnd();
        Charset cs = charsetOf(message);
        byte[] bytes = message.raw();
        String original = new String(bytes, cs), shown;
        try { shown = text.getDocument().getText(0, text.getDocument().getLength()); }
        catch (javax.swing.text.BadLocationException invalid) { return null; }
        if (!java.util.Arrays.equals(bytes, original.getBytes(cs))) return null;
        if (!shown.equals(original)) {
            String match = shown.substring(start, end);
            int pos = original.indexOf(match);
            if (pos < 0 || original.indexOf(match, pos + 1) >= 0) return null;
            start = pos;
            end = pos + match.length();
        }
        int from = original.substring(0, start).getBytes(cs).length;
        int to = original.substring(0, end).getBytes(cs).length;
        if (to > bytes.length || to <= from || !original.substring(start, end).equals(new String(bytes, from, to - from, cs)))
            return null;
        return new int[]{from, to};
    }

    public JPopupMenu buildMenu() {
        JPopupMenu menu = new JPopupMenu();
        boolean haveRequest = (flags & REQUEST) != 0 || relatedRequest != null;
        boolean haveMessage = message != null && message.length() > 0;
        boolean isRequest = haveMessage && message.isRequest();
        HttpMessage req = !haveMessage ? relatedRequest : isRequest ? message : relatedRequest;
        HttpMessage pairedResp = relatedResponse == null ? null : relatedResponse.get();
        HttpMessage resp = haveMessage && !isRequest ? message
                : pairedResp != null && pairedResp.length() > 0 && !pairedResp.isRequest() ? pairedResp : null;
        int mask = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();

        if (service != null && req != null && host.hasScannerSink()) {
            addItem(menu, "Scan", null, e -> host.scanMessage(service, req.copy(), resp == null ? null : resp.copy(), true));
            addItem(menu, "Passive scan selected message", null, e -> host.scanMessage(service, req.copy(), resp == null ? null : resp.copy(), false));
            addItem(menu, "Active scan selected message", null, e -> host.scanMessage(service, req.copy(), resp == null ? null : resp.copy(), true));
            menu.addSeparator();
        }

        boolean anySend = false;
        List<String> sinks = host.sendSinks();
        if (!sinks.isEmpty()) {
            List<String> ordered = new ArrayList<>();
            List<String> offered = headerless ? List.of("repeater", "comparer", "decoder")
                    : List.of("intruder", "repeater", "comparer", "decoder");
            for (String t : offered) if (sinks.contains(t)) ordered.add(t);
            if (!headerless) for (String t : sinks) if (!ordered.contains(t) && !host.isEngagementSink(t) && !t.equals("scanner")) ordered.add(t);
            for (String t : ordered) {
                JMenuItem mi = headerless && t.equals("repeater") ? frameRepeaterItem() : sendItem(t);
                if (mi == null) continue;
                mi.setText("Send to " + capitalise(t));
                KeyStroke ks = host.hotkeyFor("Send to " + capitalise(t));
                if (ks != null) mi.setAccelerator(ks);
                menu.add(mi);
                anySend = true;
            }
        }
        if (anySend) menu.addSeparator();

        if (service != null && haveMessage && host.canRecordIssue()) {
            JMenu record = sub("Record an issue");
            addItem(record, "Create a new issue", null, e -> host.recordIssue(this, service, req, resp));
            if (host.canManageEvidence()) {
                addItem(record, "Add to existing issue", null, e ->
                        host.saveEvidence(this, service, req, resp, isRequest, selectedEvidenceRange(), false));
                addItem(record, "Bookmark exchange", null, e ->
                        host.saveEvidence(this, service, req, resp, isRequest, selectedEvidenceRange(), true));
            }
            menu.add(record);
            menu.addSeparator();
        }

        boolean browser = false;
        if (host.canOpenInBrowser()) {
            if (resp != null && service != null) {
                addItem(menu, "Open response in browser", null, e -> openResponseInBrowser());
                browser = true;
            }
            if (req != null && service != null) {
                JMenu inBrowser = sub("Request in browser");
                addItem(inBrowser, "In original session", null, e -> host.openRequestInBrowser(this, service, req));
                addItem(inBrowser, "In current browser session", null, e -> host.openRequestInBrowser(this, service, req));
                menu.add(inBrowser);
                browser = true;
            }
        }
        if (browser) menu.addSeparator();

        if (haveMessage) {
            JTextComponent t = activeText();
            int s0 = t == null ? 0 : t.getSelectionStart(), s1 = t == null ? 0 : t.getSelectionEnd();
            JMenu extensions = host.extensionMenu(toolDocs == null ? "" : toolDocs, service, message(), s0, s1);
            if (extensions != null) { menu.add(extensions); menu.addSeparator(); }
        }

        List<String> eng = new ArrayList<>();
        for (String tool : sinks) if (host.isEngagementSink(tool)) eng.add(tool);
        if (!eng.isEmpty() && service != null && haveRequest) {
            JMenu sub = sub("Engagement tools");
            for (String t : eng) { JMenuItem mi = sendItem(t); if (mi != null) { mi.setText(host.engagementLabel(t)); sub.add(mi); } }
            menu.add(sub);
            menu.addSeparator();
        }

        boolean canEditWire = editable && host.capabilities().has(Capability.RAW_WIRE_EDIT);
        boolean editsRequest = (flags & REQUEST) != 0 && canEditWire;
        if (editsRequest) addItem(menu, "Change request method", null, e -> toggleMethod());
        if (canEditWire) addItem(menu, "Cut", KeyStroke.getKeyStroke(KeyEvent.VK_X, mask), e -> activeText().cut());
        if (editsRequest) addItem(menu, "Paste host / URL as request", null, e -> pasteUrlAsRequest());
        addItem(menu, "Copy", KeyStroke.getKeyStroke(KeyEvent.VK_C, mask), e -> {
            String sel = activeText().getSelectedText();
            clip(sel == null || sel.isEmpty() ? activeText().getText() : sel);
        });
        if (haveMessage) addItem(menu, "Copy prettified", host.hotkeyFor("Copy prettified"), e -> clip(prettified()));
        addItem(menu, "Save selected text to file", null, e -> copyToFile());
        if (canEditWire) {
            addItem(menu, "Paste", KeyStroke.getKeyStroke(KeyEvent.VK_V, mask), e -> activeText().paste());
            addItem(menu, "Paste text from file", null, e -> pasteFromFile());
            JCheckBoxMenuItem asYouType = new JCheckBoxMenuItem("URL-encode as you type", urlEncodeAsYouType);
            asYouType.setFont(Ui.PLAIN);
            asYouType.addActionListener(e -> urlEncodeAsYouType = asYouType.isSelected());
            menu.add(asYouType);

            String sel = activeText().getSelectedText();
            JMenu convert = new JMenu("Convert selection");
            convert.setFont(Ui.PLAIN);
            convert.setEnabled(sel != null && !sel.isEmpty());

            JMenu url = sub("URL");
            conv(url, "URL-decode", Convert::urlDecode);
            conv(url, "URL-encode key characters", Convert::urlEncodeKey);
            conv(url, "URL-encode key characters (Unicode)", Convert::urlEncodeKeyU);
            conv(url, "URL-encode all characters", Convert::urlEncodeAll);
            conv(url, "URL-encode all characters (Unicode)", Convert::urlEncodeAllU);
            convert.add(url);

            JMenu html = sub("HTML");
            conv(html, "HTML-decode", Convert::htmlDecode);
            conv(html, "HTML-encode key characters", Convert::htmlEncodeKey);
            conv(html, "HTML-encode all characters (numeric entities)", Convert::htmlEncodeAll);
            conv(html, "HTML-encode all characters (hex entities)", Convert::htmlEncodeHex);
            convert.add(html);

            JMenu b64 = sub("Base64");
            conv(b64, "Base64-decode", Convert::base64Decode);
            conv(b64, "Base64-encode", Convert::base64Encode);
            convert.add(b64);

            JMenu b64u = sub("Base64 URL");
            conv(b64u, "Base64 URL-decode", Convert::base64UrlDecode);
            conv(b64u, "Base64 URL-encode", Convert::base64UrlEncode);
            convert.add(b64u);

            JMenu str = sub("Construct string");
            conv(str, "Create string in JavaScript", Convert::constructJs);
            conv(str, "Create string in Microsoft SQL Server", Convert::constructMssql);
            conv(str, "Create string in Oracle", Convert::constructOracle);
            conv(str, "Create string in MySQL", Convert::constructMysql);
            convert.add(str);

            menu.add(convert);
        }
        if (editsRequest && host.canConvertBodyEncoding()) {
            JMenu encoding = sub("Change body encoding");
            addItem(encoding, "Form URL-encoded", null, e -> changeBodyEncoding(EditorHost.BodyEncodingKind.FORM));
            addItem(encoding, "Multipart", null, e -> changeBodyEncoding(EditorHost.BodyEncodingKind.MULTIPART));
            addItem(encoding, "JSON", null, e -> changeBodyEncoding(EditorHost.BodyEncodingKind.JSON));
            menu.add(encoding);
        }
        menu.addSeparator();

        if (historySaver != null) addItem(menu, "Save entire history", null, e -> historySaver.run());
        if (service != null && haveMessage) {
            addItem(menu, "Copy URL", null, e -> clip(service.url() + (req != null ? req.requestTarget() : "")));
            if (req != null && host.canFormatShellAndLinks()) addItem(menu, "Copy as curl command (bash)", null, e -> clip(host.copyAsCurl(service, req)));
        }
        if (resp != null && service != null && host.canFormatShellAndLinks()) {
            String base = service.url() + (req != null ? req.requestTarget() : "/");
            addItem(menu, "Copy links in response", null, e -> clip(host.copyLinksInResponse(resp, base)));
        }
        if (haveMessage) addItem(menu, "Save item", null, e -> saveItem(req, resp));
        if (service != null && req != null && host.canAddToSiteMap()) {
            menu.addSeparator();
            addItem(menu, "Add to site map", null, e -> host.addToSiteMap(service, req, resp));
        }

        if (host.canOpenDocs()) {
            menu.addSeparator();
            addItem(menu, "Message editor documentation", null, e -> host.openDocs(this, "editor"));
            if (toolDocs != null) addItem(menu, toolDocs + " documentation", null, e -> host.openDocs(this, toolDocs));
        }

        if (!providers.isEmpty()) {
            menu.addSeparator();
            for (ActionProvider p : providers) p.contribute(menu);
        }
        for (Component c : menu.getComponents()) {
            if (c instanceof JMenuItem mi && !(c instanceof JMenu) && MENU_ICONS.containsKey(mi.getText())) {
                mi.setIcon(MENU_ICONS.get(mi.getText()).apply(15, Theme.ICON));
            }
        }
        return menu;
    }

    private Runnable historySaver;
    private Consumer<HttpService> targetSetter;
    private String toolDocs;
    private boolean urlEncodeAsYouType;

    public void setHistorySaver(Runnable saver) { this.historySaver = saver; }
    public void setTargetSetter(Consumer<HttpService> setter) { this.targetSetter = setter; }
    public void setToolDocs(String toolName) { this.toolDocs = toolName; }

    private String prettified() {
        String text = textOf(message);
        try { return PrettyPrint.message(text, message.contentType()); }
        catch (RuntimeException | StackOverflowError e) { return text; }
    }

    private void pasteUrlAsRequest() {
        if (!editable) return;
        host.capabilities().require(Capability.RAW_WIRE_EDIT);
        String text;
        try { text = String.valueOf(Toolkit.getDefaultToolkit().getSystemClipboard().getData(java.awt.datatransfer.DataFlavor.stringFlavor)).strip(); }
        catch (Exception e) { return; }
        HttpMessage made = requestFor(text);
        if (made == null) {
            JOptionPane.showMessageDialog(this, "The clipboard does not hold a host or a URL.", "Paste host / URL as request", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        HttpService svc = HttpService.parse(text.contains("://") ? text : "http://" + text);
        setMessage(svc, made);
        if (targetSetter != null) targetSetter.accept(svc);
        if (changeListener != null) changeListener.run();
    }

    static HttpMessage requestFor(String text) {
        if (text == null || text.isBlank() || text.matches("(?s).*\\s.*")) return null;
        String url = text.contains("://") ? text : "http://" + text;
        java.net.URI u;
        try { u = java.net.URI.create(url); } catch (IllegalArgumentException e) { return null; }
        if (u.getHost() == null || u.getScheme() == null || !u.getScheme().matches("(?i)https?")) return null;
        String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
        if (u.getRawQuery() != null) path += "?" + u.getRawQuery();
        boolean tls = u.getScheme().equalsIgnoreCase("https");
        String host = u.getHost() + (u.getPort() < 0 || u.getPort() == (tls ? 443 : 80) ? "" : ":" + u.getPort());
        return new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"));
    }

    private void saveItem(HttpMessage req, HttpMessage resp) {
        JFileChooser fc = new FileChooser();
        fc.setDialogTitle("Save item");
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try (java.io.OutputStream out = java.nio.file.Files.newOutputStream(fc.getSelectedFile().toPath())) {
            if (req != null) out.write(req.raw());
            if (req != null && resp != null) out.write(Bytes.bytes("\n\n"));
            if (resp != null) out.write(resp.raw());
        } catch (java.io.IOException ex) {
            JOptionPane.showMessageDialog(this, "Could not write the file: " + ex.getMessage(), "Save item", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void installEncodeAsYouType(JTextComponent c) {
        c.addKeyListener(new KeyAdapter() {
            @Override public void keyTyped(KeyEvent e) {
                char ch = e.getKeyChar();
                if (!urlEncodeAsYouType || !c.isEditable() || ch < 0x20 || ch == 0x7f || ch == KeyEvent.CHAR_UNDEFINED
                        || e.isControlDown() || e.isAltDown() || e.isMetaDown()) return;
                String encoded = Convert.urlEncodeKey(String.valueOf(ch));
                if (encoded.equals(String.valueOf(ch))) return;
                e.consume();
                c.replaceSelection(encoded);
            }
        });
    }

    private JMenuItem frameRepeaterItem() {
        if (sendFrameToRepeater == null) return null;
        JMenuItem mi = new JMenuItem("Send to repeater");
        mi.setFont(Ui.PLAIN);
        Runnable send = sendFrameToRepeater;
        mi.addActionListener(e -> send.run());
        return mi;
    }

    private JMenuItem sendItem(String t) {
        boolean haveRequest = (flags & REQUEST) != 0 || relatedRequest != null;
        boolean haveMessage = message != null && message.length() > 0;
        if (host.sinkTakesSingleItem(t)) {
            if (!haveMessage) return null;
            JMenuItem mi = new JMenuItem("Send to " + t);
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> {
                HttpMessage own = message.copy();
                boolean asRequest = showsRequest(own);
                host.sendTo(t, service, asRequest ? own : null, asRequest ? null : own);
            });
            return mi;
        }
        if (service == null || !haveRequest) return null;
        JMenuItem mi = new JMenuItem("Send to " + t);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> {
            HttpMessage own = message.copy();
            boolean asRequest = showsRequest(own);
            HttpMessage req = asRequest ? own : (relatedRequest == null ? null : relatedRequest.copy());
            HttpMessage resp = asRequest ? null : own;
            host.sendTo(t, service, req, resp);
        });
        return mi;
    }

    private void openResponseInBrowser() {
        host.openResponseInBrowser(this, service,
                relatedRequest != null ? relatedRequest : (message.isRequest() ? message : null),
                message.isRequest() ? (relatedResponse == null ? null : relatedResponse.get()) : message);
    }

    private static final java.util.Map<String, java.util.function.BiFunction<Integer, Color, Icon>> MENU_ICONS = java.util.Map.ofEntries(
            java.util.Map.entry("Change request method", Glyphs::swap),
            java.util.Map.entry("Cut", Glyphs::scissors),
            java.util.Map.entry("Paste host / URL as request", Glyphs::clipboard),
            java.util.Map.entry("Copy", Glyphs::copy),
            java.util.Map.entry("Copy prettified", Glyphs::copy),
            java.util.Map.entry("Save selected text to file", Glyphs::save),
            java.util.Map.entry("Paste", Glyphs::clipboard),
            java.util.Map.entry("Paste text from file", Glyphs::clipboard),
            java.util.Map.entry("Save entire history", Glyphs::save),
            java.util.Map.entry("Copy URL", Glyphs::copy),
            java.util.Map.entry("Copy as curl command (bash)", Glyphs::copy),
            java.util.Map.entry("Copy links in response", Glyphs::copy),
            java.util.Map.entry("Save item", Glyphs::save));

    private Supplier<HttpMessage> relatedResponse;

    public void setRelatedResponse(Supplier<HttpMessage> response) { relatedResponse = response; }

    private static void clip(String s) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new java.awt.datatransfer.StringSelection(s), null);
    }

    private void addItem(JComponent menu, String label, KeyStroke ks, ActionListener l) {
        JMenuItem mi = new JMenuItem(label);
        mi.setFont(Ui.PLAIN);
        if (ks != null) mi.setAccelerator(ks);
        mi.addActionListener(l);
        menu.add(mi);
    }

    private JMenu sub(String label) {
        JMenu m = new JMenu(label);
        m.setFont(Ui.PLAIN);
        return m;
    }

    private void conv(JMenu parent, String label, java.util.function.Function<String, String> fn) {
        JMenuItem mi = new JMenuItem(label);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> {
            JTextComponent t = activeText();
            String s = t.getSelectedText();
            if (s == null || s.isEmpty()) return;
            try { t.replaceSelection(fn.apply(s)); } catch (Exception ex) { }
        });
        parent.add(mi);
    }

    private void toggleMethod() {
        if (!editable) return;
        host.capabilities().require(Capability.RAW_WIRE_EDIT);
        String method = message.method();
        if ("GET".equalsIgnoreCase(method)) {
            String q = message.query();
            message.setMethod("POST");
            message.setRequestTarget(message.path());
            message.setBody(Bytes.bytes(q));
            message.setHeader("Content-Type", "application/x-www-form-urlencoded");
            message.updateContentLength();
        } else {
            String body = message.bodyText();
            message.setMethod("GET");
            String target = message.path();
            if (!body.isBlank()) target += "?" + body;
            message.setRequestTarget(target);
            message.setBody(new byte[0]);
            message.removeHeader("Content-Type");
            message.removeHeader("Content-Length");
        }
        loadActiveFromMessage();
        refreshViews();
        if (changeListener != null) changeListener.run();
    }

    private void changeBodyEncoding(EditorHost.BodyEncodingKind to) {
        if (!editable) return;
        if (!host.convertBodyEncoding(message, to)) return;
        loadActiveFromMessage();
        refreshViews();
        if (changeListener != null) changeListener.run();
    }

    private void copyToFile() {
        JFileChooser fc = new FileChooser();
        fc.setDialogTitle("Save selected text to file");
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        String sel = activeText().getSelectedText();
        byte[] data = sel == null || sel.isEmpty() ? bytes() : sel.getBytes(charsetOf(message));
        try { java.nio.file.Files.write(fc.getSelectedFile().toPath(), data); }
        catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not write the file: " + ex.getMessage(),
                    "Save selected text to file", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void pasteFromFile() {
        if (!editable) return;
        host.capabilities().require(Capability.RAW_WIRE_EDIT);
        JFileChooser fc = new FileChooser();
        fc.setDialogTitle("Paste text from file");
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            byte[] data = java.nio.file.Files.readAllBytes(fc.getSelectedFile().toPath());
            activeText().replaceSelection(new String(data, charsetOf(message)));
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Could not read the file: " + ex.getMessage(),
                    "Paste text from file", JOptionPane.ERROR_MESSAGE);
        }
    }

    public void selectView(String name) {
        int i = views.indexOfTab(name);
        if (i < 0) i = views.indexOfTab(capitalise(name));
        if (i >= 0 && views.isEnabledAt(i)) views.setSelectedIndex(i);
    }

    private static String capitalise(String s) {
        return s == null || s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
