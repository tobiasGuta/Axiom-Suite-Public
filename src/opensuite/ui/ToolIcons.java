package opensuite.ui;

import javax.swing.*;
import java.awt.*;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;

/** Vector glyphs for the workbench navigation and top-right tool strip. */
final class ToolIcons {
    private ToolIcons() {}

    /** Paths use a 16-unit grid. Swing supplies the device transform, including fractional HiDPI scales. */
    record TabIcon(Shape shape) implements Icon {
        @Override public int getIconWidth() { return Math.max(15, 16 + Ui.fontGrowth()); }
        @Override public int getIconHeight() { return getIconWidth(); }

        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            paint(g, x, y, Theme.ICON);
        }

        void paint(Graphics g, int x, int y, Color ink) {
            Graphics2D pen = (Graphics2D) g.create();
            try {
                pen.translate(x, y);
                double scale = getIconWidth() / 16.0;
                pen.scale(scale, scale);
                pen.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                pen.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                pen.setColor(ink);
                pen.setStroke(new BasicStroke(1.45f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                pen.draw(shape);
            } finally {
                pen.dispose();
            }
        }
    }

    /** Resolve once from the tool ID so counts, title changes and reordering do not change the glyph. */
    static Icon navigation(String id) {
        Path2D p = new Path2D.Double();
        switch (id.toLowerCase(java.util.Locale.ROOT)) {
            case "dashboard" -> {
                box(p, 1.5, 1.5, 5, 7);
                box(p, 9.5, 1.5, 5, 4);
                box(p, 1.5, 11.5, 5, 3);
                box(p, 9.5, 8.5, 5, 6);
            }
            case "target" -> {
                p.append(new Ellipse2D.Double(2.5, 2.5, 11, 11), false);
                p.append(new Ellipse2D.Double(6.5, 6.5, 3, 3), false);
                line(p, 8, 1, 8, 4);
                line(p, 8, 12, 8, 15);
                line(p, 1, 8, 4, 8);
                line(p, 12, 8, 15, 8);
            }
            case "proxy" -> {
                line(p, 1.5, 4.5, 14.5, 4.5);
                line(p, 11.5, 1.5, 14.5, 4.5, 11.5, 7.5);
                line(p, 14.5, 11.5, 1.5, 11.5);
                line(p, 4.5, 8.5, 1.5, 11.5, 4.5, 14.5);
            }
            case "intruder" -> {
                line(p, 9.5, 1, 2.5, 9, 7.5, 9, 6.5, 15, 13.5, 7, 8.5, 7);
                p.closePath();
            }
            case "repeater" -> {
                line(p, 1.5, 7, 1.5, 6);
                p.quadTo(1.5, 3.5, 4, 3.5);
                p.lineTo(13.5, 3.5);
                line(p, 11, 1, 13.5, 3.5, 11, 6);
                line(p, 14.5, 9, 14.5, 10);
                p.quadTo(14.5, 12.5, 12, 12.5);
                p.lineTo(2.5, 12.5);
                line(p, 5, 10, 2.5, 12.5, 5, 15);
            }
            case "decoder" -> {
                line(p, 4.5, 4.5, 1, 8, 4.5, 11.5);
                line(p, 9.5, 2, 6.5, 14);
                line(p, 11.5, 4.5, 15, 8, 11.5, 11.5);
            }
            case "comparer" -> {
                box(p, 1.5, 2.5, 13, 11);
                line(p, 8, 2.5, 8, 13.5);
                line(p, 4, 6, 5.5, 6);
                line(p, 10.5, 10, 12, 10);
            }
            case "logger" -> {
                box(p, 2.5, 1.5, 11, 13);
                line(p, 5.5, 5, 10.5, 5);
                line(p, 5.5, 8, 10.5, 8);
                line(p, 5.5, 11, 8.5, 11);
            }
            case "handbook" -> {
                p.moveTo(8, 3.5);
                p.curveTo(6, 2, 3, 2, 1, 2.8);
                p.lineTo(1, 13);
                p.curveTo(3, 12.2, 6, 12.2, 8, 13.7);
                p.curveTo(10, 12.2, 13, 12.2, 15, 13);
                p.lineTo(15, 2.8);
                p.curveTo(13, 2, 10, 2, 8, 3.5);
                p.lineTo(8, 13.7);
            }
            case "extensions" -> {
                line(p, 1.5, 3.5, 5, 3.5);
                p.curveTo(4, 0, 10, 0, 9, 3.5);
                p.lineTo(12.5, 3.5);
                p.lineTo(12.5, 7);
                p.curveTo(16, 6, 16, 12, 12.5, 11);
                p.lineTo(12.5, 14.5);
                p.lineTo(9, 14.5);
                p.curveTo(10, 11, 4, 11, 5, 14.5);
                p.lineTo(1.5, 14.5);
                p.lineTo(1.5, 11);
                p.curveTo(5, 12, 5, 6, 1.5, 7);
                p.closePath();
            }
            default -> { // Plug for a tool contributed by an extension.
                line(p, 3.5, 5.5, 12.5, 5.5, 12.5, 8);
                p.curveTo(12.5, 14, 3.5, 14, 3.5, 8);
                p.closePath();
                line(p, 5.5, 1.5, 5.5, 5.5);
                line(p, 10.5, 1.5, 10.5, 5.5);
                line(p, 8, 12.5, 8, 15);
            }
        }
        return new TabIcon(p);
    }

    private static void line(Path2D p, double x, double y, double... points) {
        p.moveTo(x, y);
        for (int i = 0; i < points.length; i += 2) p.lineTo(points[i], points[i + 1]);
    }

    private static void box(Path2D p, double x, double y, double w, double h) {
        p.append(new RoundRectangle2D.Double(x, y, w, h, 2, 2), false);
    }

    private static final int SZ = 18;

    private interface Draw { void paint(Graphics2D g); }

    private static Icon make(Draw d) {
        return new Icon() {
            private BufferedImage cached;
            private int cachedRgb;
            @Override public int getIconWidth() { return SZ; }
            @Override public int getIconHeight() { return SZ; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                int rgb = Theme.TEXT.getRGB();
                if (cached == null || cachedRgb != rgb) {
                    BufferedImage img = new BufferedImage(SZ, SZ, BufferedImage.TYPE_INT_ARGB);
                    Graphics2D ig = img.createGraphics();
                    ig.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    ig.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                    ig.setColor(Theme.TEXT);
                    ig.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    d.paint(ig);
                    ig.dispose();
                    cached = img;
                    cachedRgb = rgb;
                }
                g.drawImage(cached, x, y, null);
            }
        };
    }

    /** A globe: a circle with a narrow meridian and the equator. */
    static Icon browser() {
        return make(g -> {
            g.draw(new java.awt.geom.Ellipse2D.Double(1, 1, 16, 16));
            g.draw(new java.awt.geom.Ellipse2D.Double(5.5, 1, 7, 16));
            g.draw(new java.awt.geom.Line2D.Double(1, 9, 17, 9));
        });
    }

    /** A console prompt: a chevron and an underscore. */
    static Icon console() {
        return make(g -> {
            g.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
            p.moveTo(2, 4); p.lineTo(8, 9); p.lineTo(2, 14);
            g.draw(p);
            g.draw(new java.awt.geom.Line2D.Double(10, 14.5, 16, 14.5));
        });
    }

    /** A magnifier. */
    static Icon search() {
        return make(g -> {
            g.draw(new java.awt.geom.Ellipse2D.Double(2, 2, 10, 10));
            g.draw(new java.awt.geom.Line2D.Double(11, 11, 16, 16));
        });
    }

    /** An information mark: a circle with a dot and a stem. */
    static Icon info() {
        return make(g -> {
            g.draw(new java.awt.geom.Ellipse2D.Double(1, 1, 16, 16));
            g.fill(new java.awt.geom.Ellipse2D.Double(8.1, 4.6, 1.8, 1.8));
            g.draw(new java.awt.geom.Line2D.Double(9, 8.3, 9, 13));
        });
    }

    /** The settings cog. */
    static Icon gear() {
        return new Icon() {
            private Icon cached;
            private int cachedRgb;
            @Override public int getIconWidth() { return SZ; }
            @Override public int getIconHeight() { return SZ; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                int rgb = Theme.TEXT.getRGB();
                if (cached == null || cachedRgb != rgb) {
                    cached = Glyphs.gear(SZ, Theme.TEXT);
                    cachedRgb = rgb;
                }
                cached.paintIcon(c, g, x, y);
            }
        };
    }
}
