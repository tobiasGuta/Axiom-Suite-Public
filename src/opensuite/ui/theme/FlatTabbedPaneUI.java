package opensuite.ui.theme;

import opensuite.ui.Theme;
import opensuite.ui.Ui;

import javax.swing.*;
import javax.swing.plaf.ComponentUI;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import java.awt.*;
import java.awt.event.MouseEvent;
import java.awt.event.MouseMotionAdapter;

/**
 * Tabs as a row of labels on the page background. The selected tab carries a
 * short accent underline and full-strength text; the others are muted and
 * brighten under the pointer. The tab row is closed by one hairline. Titles
 * are shown with a leading capital so the strip reads as a set of headings.
 */
public class FlatTabbedPaneUI extends BasicTabbedPaneUI {

    private int hover = -1;

    /** Store activity on the page, independent of its title, index and current UI delegate. */
    private enum Mark { UNREAD, COUNT, FLASH }

    private static JComponent pageAt(JTabbedPane pane, int index) {
        return index >= 0 && index < pane.getTabCount()
                && pane.getComponentAt(index) instanceof JComponent page ? page : null;
    }

    private static void mark(JTabbedPane pane, int index, Mark key, Object value) {
        JComponent page = pageAt(pane, index);
        if (page == null || page.getClientProperty(key) == value) return;
        if (value != null && (pane.getSelectedIndex() == index || !pane.isEnabledAt(index))) return;
        page.putClientProperty(key, value);
        pane.repaint();
    }

    public static void markUnread(JTabbedPane pane, int index) {
        mark(pane, index, Mark.UNREAD, Boolean.TRUE);
    }

    public static void setCountPending(JTabbedPane pane, int index, boolean pending) {
        mark(pane, index, Mark.COUNT, pending ? Boolean.TRUE : null);
    }

    public static void clearAttention(JTabbedPane pane, int index) {
        for (Mark key : Mark.values()) mark(pane, index, key, null);
    }

    public static void flash(JTabbedPane pane, int index, int durationMs) {
        JComponent page = pageAt(pane, index);
        if (page == null || index == pane.getSelectedIndex() || !pane.isEnabledAt(index)) return;
        if (page.getClientProperty(Mark.FLASH) instanceof Timer running) {
            running.restart();
            return;
        }
        Timer timer = new Timer(durationMs, e -> {
            if (page.getClientProperty(Mark.FLASH) == e.getSource())
                mark(pane, pane.indexOfComponent(page), Mark.FLASH, null);
        });
        timer.setRepeats(false);
        mark(pane, index, Mark.FLASH, timer);
        timer.start();
    }

    protected final boolean hasAttention(int index) {
        JComponent page = pageAt(tabPane, index);
        return page != null && (page.getClientProperty(Mark.UNREAD) != null
                || page.getClientProperty(Mark.COUNT) != null || page.getClientProperty(Mark.FLASH) != null);
    }

    /** Preserve the accent hue as far as the actual tab strip's contrast allows. */
    public static Color attentionInk(Color accent, Color strip) {
        if (Ui.contrastRatio(accent, strip) >= 4.5) return accent;
        Color end = Ui.contrastRatio(Color.BLACK, strip) >= 4.5 ? Color.BLACK : Color.WHITE;
        for (int step = 1; step < 16; step++) {
            float f = step / 16f;
            Color ink = new Color(
                    Math.round(accent.getRed() + (end.getRed() - accent.getRed()) * f),
                    Math.round(accent.getGreen() + (end.getGreen() - accent.getGreen()) * f),
                    Math.round(accent.getBlue() + (end.getBlue() - accent.getBlue()) * f));
            if (Ui.contrastRatio(ink, strip) >= 4.5) return ink;
        }
        return end;
    }

    /**
     * Held so they can be taken off again. Swing calls uninstallUI whenever a
     * pane's UI is replaced (a theme switch, or any setUI), and that nulls
     * tabPane. A listener left attached to the pane then fires against a null
     * tabPane and throws on the event thread, once per mouse move, until the
     * interface stops repainting.
     */
    private java.awt.event.MouseMotionListener hoverMotion;
    private java.awt.event.MouseListener hoverExit;

    public static ComponentUI createUI(JComponent c) { return new FlatTabbedPaneUI(); }

    @Override protected void installDefaults() {
        super.installDefaults();
        tabPane.setOpaque(true);
        tabPane.setBackground(Theme.BG);
    }

    @Override protected void installListeners() {
        super.installListeners();
        hoverMotion = new MouseMotionAdapter() {
            @Override public void mouseMoved(MouseEvent e) {
                JTabbedPane p = tabPane;
                if (p == null) return;
                int i = tabForCoordinate(p, e.getX(), e.getY());
                if (i != hover) { hover = i; p.repaint(); }
            }
        };
        hoverExit = new java.awt.event.MouseAdapter() {
            @Override public void mouseExited(MouseEvent e) {
                JTabbedPane p = tabPane;
                if (p == null) return;
                hover = -1;
                p.repaint();
            }
        };
        tabPane.addMouseMotionListener(hoverMotion);
        tabPane.addMouseListener(hoverExit);
    }

    @Override protected void uninstallListeners() {
        if (tabPane != null) {
            if (hoverMotion != null) tabPane.removeMouseMotionListener(hoverMotion);
            if (hoverExit != null) tabPane.removeMouseListener(hoverExit);
        }
        hoverMotion = null;
        hoverExit = null;
        hover = -1;
        super.uninstallListeners();
    }

    /** Never stretch a row of tabs to fill the width; tabs keep their natural size. */
    @Override protected boolean shouldPadTabRun(int p, int run) { return false; }

    @Override protected int getTabLabelShiftX(int p, int i, boolean s) { return 0; }
    /** Client property (Integer): pixels to move every tab's label down by; negative moves it up. */
    public static final String LABEL_SHIFT = "opensuite.tabs.labelShift";

    @Override protected int getTabLabelShiftY(int p, int i, boolean s) {
        return tabPane.getClientProperty(LABEL_SHIFT) instanceof Integer shift ? shift : 0;
    }
    /** Client property: how far the first tab starts from the left edge of the strip. */
    public static final String LEFT_INSET = "opensuite.tabs.leftInset";

    @Override protected Insets getTabAreaInsets(int placement) {
        Insets in = super.getTabAreaInsets(placement);
        if (tabPane.getClientProperty(LEFT_INSET) instanceof Integer left) return new Insets(in.top, in.left + left, in.bottom, in.right);
        return in;
    }

    @Override protected int calculateTabHeight(int p, int i, int fontHeight) {
        return Math.max(Theme.TAB_HEIGHT, fontHeight + tabInsets.top + tabInsets.bottom + 3);
    }

    /**
     * The strip takes the pane's own background. Scrolling tabs are drawn in a
     * viewport of their own, which would otherwise keep the viewport default.
     */
    @Override protected void paintTabArea(Graphics g, int tabPlacement, int selectedIndex) {
        Color stripBg = tabPane.getBackground();
        for (Component ch : tabPane.getComponents()) {
            if (ch instanceof JViewport vp) {
                vp.setBackground(stripBg);
                if (vp.getView() instanceof JComponent view) view.setBackground(stripBg);
            }
        }
        Rectangle clip = g.getClipBounds();
        if (clip != null) {
            g.setColor(stripBg);
            g.fillRect(clip.x, clip.y, clip.width, clip.height);
        }
        super.paintTabArea(g, tabPlacement, selectedIndex);
    }

    /** How far into its tab a plain label starts. */
    protected int labelInset() { return 15; }

    /** Whether the selected tab is filled with the page colour on a strip of another colour. */
    protected boolean fillsSelectedTab() { return true; }

    /** Marks a tab icon whose tab is parted from the one before it by a vertical line. */
    public interface Divided {}

    @Override protected void paintTabBackground(Graphics g, int p, int i, int x, int y, int w, int h, boolean sel) {
        // On a strip that is not the page colour (the white top-level row), the
        // selected tab is filled with the page colour so it joins the page below.
        if (sel && fillsSelectedTab() && !Theme.BG.equals(tabPane.getBackground())) {
            g.setColor(Theme.BG);
            g.fillRect(x, y, w, h);
        }
        if (tabPane.getIconAt(i) instanceof Divided) {
            g.setColor(Theme.BORDER);
            g.fillRect(x + 5, y + 5, 1, 24);
        }
        Color custom = tabPane.getBackgroundAt(i);
        if (custom != null && !custom.equals(tabPane.getBackground())) {
            // Explicit per-tab backgrounds use the themed tint.
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(Theme.ACCENT_LIGHT);
            g2.fillRoundRect(x + 2, y + 3, w - 4, h - 6, 8, 8);
            g2.dispose();
        }
    }

    /** Client property (Color): the bar under the chosen tab, where it is not the accent. */
    public static final String UNDERLINE = "opensuite.tabs.underline";

    @Override protected void paintTabBorder(Graphics g, int p, int i, int x, int y, int w, int h, boolean sel) {
        if (sel) {
            g.setColor(tabPane.getClientProperty(UNDERLINE) instanceof Color c ? Theme.resolve(c) : Theme.ACCENT);
            int thick = Math.max(1, Theme.TAB_INDICATOR_THICKNESS);
            g.fillRect(x, y + h - thick, w, thick);
        }
    }

    @Override protected void paintText(Graphics g, int p, Font font, FontMetrics fm, int i, String title,
                                       Rectangle r, boolean sel) {
        String shown = title == null || title.isEmpty() ? "" : Character.toUpperCase(title.charAt(0)) + title.substring(1);
        Graphics2D g2 = (Graphics2D) g.create();
        opensuite.ui.Theme.textSmoothing(g2);
        g2.setFont(font);
        Color fg = tabPane.getForegroundAt(i);
        boolean pending = !sel && tabPane.isEnabledAt(i) && hasAttention(i);
        if (!tabPane.isEnabledAt(i)) fg = Theme.DISABLED_TEXT;
        else if (sel) fg = Theme.TAB_TEXT_ON;
        else if (pending) fg = attentionInk(Theme.ACCENT, tabPane.getBackground());
        else if (fg == null || fg instanceof javax.swing.plaf.UIResource) fg = Theme.TAB_TEXT;
        g2.setColor(fg);
        // A plain label starts a fixed distance into its tab rather than being
        // centred, so a row of tabs keeps one pitch whatever the label widths.
        int x = tabPane.getIconAt(i) == null && tabPane.getTabComponentAt(i) == null && i < rects.length
                ? rects[i].x + labelInset() : r.x + (r.width - fm.stringWidth(shown)) / 2;
        g2.drawString(shown, x, r.y + fm.getAscent());
        if (pending) {
            // Use the existing trailing inset so a delivery never moves neighbouring tabs.
            Rectangle tab = rects[i];
            int inset = getTabInsets(p, i).right;
            int size = Math.min(Math.max(2, inset - 2), Math.max(3, fm.getHeight() / 3));
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.fillOval(tab.x + tab.width - (inset + size) / 2, r.y + (fm.getHeight() - size) / 2, size, size);
        }
        g2.dispose();
    }

    @Override protected void paintContentBorder(Graphics g, int p, int sel) {
        // The hairline under the tab row runs the full width, even when a right
        // inset keeps the end of the row clear for the suite's tool icons.
        int w = tabPane.getWidth();
        Insets ins = tabPane.getInsets();
        // It sits in the row just under the tabs (the content border), so it is
        // drawn the same whether the tabs wrap or scroll in their own viewport.
        int y = ins.top + calculateTabAreaHeight(p, runCount, maxTabHeight);
        g.setColor(Theme.BORDER);
        g.fillRect(0, y, w, 1);
    }

    @Override protected void paintFocusIndicator(Graphics g, int p, Rectangle[] rects, int i, Rectangle ir, Rectangle tr, boolean sel) {}

    @Override protected int calculateTabWidth(int p, int i, FontMetrics fm) {
        // Measure the capitalised title so the label is never clipped.
        String t = tabPane.getTitleAt(i);
        int base = super.calculateTabWidth(p, i, fm);
        if (t != null && !t.isEmpty()) {
            String shown = Character.toUpperCase(t.charAt(0)) + t.substring(1);
            base += Math.max(0, fm.stringWidth(shown) - fm.stringWidth(t));
        }
        return base;
    }
}
