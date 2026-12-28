package opensuite.ui;

import javax.swing.Icon;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Flat icons for the site map tree, drawn so they need no files: a padlock
 * for a host, closed for https and open for http, a folder for a path and a
 * page for a request. Cached per kind, colour, font growth, and device scale.
 */
public final class SiteIcons {
    private SiteIcons() {}

    private static final int MAX_RASTER_CACHE = 128;
    private static final Map<String, Icon> CACHE = new ConcurrentHashMap<>();
    private record RasterKey(String kind, int size, int rgb, int state, int fontGrowth, int scaleX100, int scaleY100) {}
    private static final Map<RasterKey, BufferedImage> RASTER_CACHE =
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override protected boolean removeEldestEntry(Map.Entry<RasterKey, BufferedImage> eldest) {
                    return size() > MAX_RASTER_CACHE;
                }
            };
    private static volatile int cacheEpoch = 1;

    /** Clears shared rasterized site-icon caches on theme, accent, or scale changes. */
    public static void clearCache() {
        synchronized (RASTER_CACHE) {
            cacheEpoch++;
            RASTER_CACHE.clear();
        }
    }

    private interface Draw { void paint(Graphics2D g); }

    /** An icon drawn in a box 16 units square as it is painted, so it stays sharp and grows with the font. */
    private static Icon cached(String kind, int state, String colorToken, boolean muted, Draw d) {
        String key = kind + ":" + state;
        return CACHE.computeIfAbsent(key, k -> new Icon() {
            private BufferedImage lastImg;
            private int lastRgb;
            private int lastGrowth = Integer.MIN_VALUE;
            private int lastScaleX;
            private int lastScaleY;
            private int lastEpoch;

            private int logicalSize(int growth) {
                return (int) Math.round(16 * ((16 + growth) / 16.0));
            }

            @Override public int getIconWidth() { return logicalSize(Ui.fontGrowth()); }
            @Override public int getIconHeight() { return logicalSize(Ui.fontGrowth()); }

            @Override public void paintIcon(java.awt.Component c, java.awt.Graphics gr, int x, int y) {
                int growth = Ui.fontGrowth();
                int logical = logicalSize(growth);
                Color base = Theme.activeProfile().color(colorToken);
                int rgb = muted ? ((110 << 24) | (base.getRGB() & 0x00FFFFFF)) : base.getRGB();
                long packedScale = Glyphs.extractScale(c, gr);
                int sx = (int) (packedScale >>> 32);
                int sy = (int) packedScale;
                int ep = cacheEpoch;
                BufferedImage img = lastImg;
                if (img == null || ep != lastEpoch || rgb != lastRgb || growth != lastGrowth
                        || sx != lastScaleX || sy != lastScaleY) {
                    RasterKey rKey = new RasterKey(kind, logical, rgb, state, growth, sx, sy);
                    synchronized (RASTER_CACHE) {
                        img = RASTER_CACHE.get(rKey);
                    }
                    if (img == null) {
                        int imgW = sx == 100 ? logical : Math.max(logical, (int) Math.ceil(logical * (sx / 100.0)));
                        int imgH = sy == 100 ? logical : Math.max(logical, (int) Math.ceil(logical * (sy / 100.0)));
                        BufferedImage rendered = new BufferedImage(Math.max(1, imgW), Math.max(1, imgH), BufferedImage.TYPE_INT_ARGB);
                        Graphics2D g = rendered.createGraphics();
                        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                        if (imgW != 16 || imgH != 16) {
                            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
                            g.scale(imgW / 16.0, imgH / 16.0);
                        }
                        g.setStroke(new BasicStroke(1.25f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        g.setColor(new Color(rgb, true));
                        d.paint(g);
                        g.dispose();
                        synchronized (RASTER_CACHE) {
                            BufferedImage existing = RASTER_CACHE.get(rKey);
                            if (existing != null) {
                                img = existing;
                            } else {
                                RASTER_CACHE.put(rKey, rendered);
                                img = rendered;
                            }
                        }
                    }
                    lastImg = img;
                    lastRgb = rgb;
                    lastGrowth = growth;
                    lastScaleX = sx;
                    lastScaleY = sy;
                    lastEpoch = ep;
                }
                if (sx == 100 && sy == 100 && img.getWidth() == logical && img.getHeight() == logical) {
                    gr.drawImage(img, x, y, null);
                } else {
                    gr.drawImage(img, x, y, logical, logical, null);
                }
            }
        });
    }

    /**
     * A host: a padlock in outline, closed and dark for https, open and red
     * for http so the plain-text site stands out. Muted when out of scope.
     */
    public static Icon host(boolean secure, boolean muted) {
        int state = (secure ? 2 : 0) | (muted ? 1 : 0);
        return cached("host", state, secure ? ThemeProfile.T_TEXT : ThemeProfile.T_SEV_HIGH, muted, g -> {
            java.awt.geom.Path2D.Double shackle = new java.awt.geom.Path2D.Double();
            if (secure) {
                shackle.moveTo(5.0, 7.2); shackle.lineTo(5.0, 5.0);
                shackle.curveTo(5.0, 1.2, 11.0, 1.2, 11.0, 5.0); shackle.lineTo(11.0, 7.2);
            } else {
                // Open: the shackle is lifted and its left end hangs free.
                shackle.moveTo(11.0, 7.2); shackle.lineTo(11.0, 4.4);
                shackle.curveTo(11.0, 0.6, 5.0, 0.6, 5.0, 4.4); shackle.lineTo(5.0, 5.2);
            }
            g.draw(shackle);
            g.draw(new RoundRectangle2D.Double(2.6, 7.2, 10.8, 7.6, 2.6, 2.6));
            g.fill(new java.awt.geom.Ellipse2D.Double(7.1, 9.6, 1.8, 1.8));
            g.draw(new java.awt.geom.Line2D.Double(8.0, 10.8, 8.0, 12.4));
        });
    }

    /** A path segment with pages under it: a folder in outline. */
    public static Icon folder(boolean muted) {
        return cached("folder", muted ? 1 : 0, ThemeProfile.T_TEXT, muted, g -> {
            java.awt.geom.Path2D.Double f = new java.awt.geom.Path2D.Double();
            f.moveTo(1.6, 4.4); f.quadTo(1.6, 2.8, 3.2, 2.8); f.lineTo(6.2, 2.8); f.lineTo(7.8, 4.6);
            f.lineTo(12.8, 4.6); f.quadTo(14.4, 4.6, 14.4, 6.2); f.lineTo(14.4, 11.6); f.quadTo(14.4, 13.2, 12.8, 13.2);
            f.lineTo(3.2, 13.2); f.quadTo(1.6, 13.2, 1.6, 11.6); f.closePath();
            g.draw(f);
        });
    }

    /** A request: a page in outline with a folded corner. */
    public static Icon page(boolean muted) {
        return cached("page", muted ? 1 : 0, ThemeProfile.T_TEXT, muted, g -> {
            java.awt.geom.Path2D.Double pg = new java.awt.geom.Path2D.Double();
            pg.moveTo(4.6, 1.6); pg.lineTo(9.4, 1.6); pg.lineTo(13.0, 5.2); pg.lineTo(13.0, 12.8);
            pg.quadTo(13.0, 14.4, 11.4, 14.4); pg.lineTo(4.6, 14.4); pg.quadTo(3.0, 14.4, 3.0, 12.8);
            pg.lineTo(3.0, 3.2); pg.quadTo(3.0, 1.6, 4.6, 1.6); pg.closePath();
            g.draw(pg);
            java.awt.geom.Path2D.Double fold = new java.awt.geom.Path2D.Double();
            fold.moveTo(9.4, 1.8); fold.lineTo(9.4, 5.2); fold.lineTo(12.8, 5.2);
            g.draw(fold);
        });
    }

    /** A request that takes parameters: a cog. */
    public static Icon parameters(boolean muted) {
        return cached("params", muted ? 1 : 0, ThemeProfile.T_TEXT, muted, g -> {
            java.awt.geom.Path2D.Double cog = new java.awt.geom.Path2D.Double();
            double cx = 8, cy = 8;
            for (int i = 0; i < 32; i++) {
                // Eight teeth: two points out, two points in, round the wheel.
                double a = Math.PI * 2 * i / 32 - Math.PI / 32;
                double r = (i % 4 < 2) ? 6.6 : 5.0;
                double x = cx + r * Math.cos(a), y = cy + r * Math.sin(a);
                if (i == 0) cog.moveTo(x, y); else cog.lineTo(x, y);
            }
            cog.closePath();
            g.draw(cog);
            g.draw(new java.awt.geom.Ellipse2D.Double(5.8, 5.8, 4.4, 4.4));
        });
    }
}
