package opensuite.ui.theme;

import opensuite.ui.Theme;

import javax.swing.*;
import javax.swing.plaf.ComponentUI;
import javax.swing.plaf.basic.BasicScrollBarUI;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;

/** A thin scrollbar: no arrow buttons, a rounded thumb that darkens under the pointer. */
public class FlatScrollBarUI extends BasicScrollBarUI {

    public static ComponentUI createUI(JComponent c) { return new FlatScrollBarUI(); }

    @Override protected void configureScrollBarColors() {
        thumbColor = Theme.SURFACE_3;
        thumbHighlightColor = Theme.SURFACE_3;
        thumbDarkShadowColor = Theme.SURFACE_3;
        thumbLightShadowColor = Theme.SURFACE_3;
        trackColor = Theme.BG;
    }

    @Override protected JButton createDecreaseButton(int o) { return zero(); }
    @Override protected JButton createIncreaseButton(int o) { return zero(); }

    private static JButton zero() {
        JButton b = new JButton();
        Dimension d = new Dimension(0, 0);
        b.setPreferredSize(d); b.setMinimumSize(d); b.setMaximumSize(d);
        b.setFocusable(false);
        return b;
    }

    @Override protected void paintTrack(Graphics g, JComponent c, Rectangle r) {
        g.setColor(Theme.BG);
        g.fillRect(r.x, r.y, r.width, r.height);
    }

    @Override public Dimension getPreferredSize(JComponent c) {
        int w = Math.max(6, Theme.SCROLLBAR_WIDTH);
        return scrollbar.getOrientation() == JScrollBar.VERTICAL
                ? new Dimension(w, 48)
                : new Dimension(48, w);
    }

    @Override protected void paintThumb(Graphics g, JComponent c, Rectangle r) {
        if (r.isEmpty() || !scrollbar.isEnabled()) return;
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setColor(isThumbRollover() || isDragging ? Theme.SCROLL_THUMB_HOVER : Theme.SCROLL_THUMB);
        int inset = Theme.SCROLLBAR_WIDTH <= 8 ? 1 : 2;
        int tw = Math.max(2, r.width - inset * 2);
        int th = Math.max(2, r.height - inset * 2);
        int arc = Math.min(8, Math.min(tw, th));
        g2.fill(new RoundRectangle2D.Float(r.x + inset, r.y + inset, tw, th, arc, arc));
        g2.dispose();
    }

    @Override protected Dimension getMinimumThumbSize() { return new Dimension(10, 28); }
}
