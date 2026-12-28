package opensuite.ui;

import com.sun.management.ThreadMXBean;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.Icon;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Area;
import java.awt.geom.Ellipse2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.lang.management.ManagementFactory;
import java.util.List;

/**
 * Deterministic performance, allocation, HiDPI scale, and live Dracula Nocturne
 * theme-switch pixel-equivalence regression suite for PERF-05.
 */
public final class GlyphPaintPerformanceTest {

    private static final int PAINT_ITERS = 500;

    public void run() {
        Harness.suite("Glyphs & SiteIcons raster cache and delegate reuse (PERF-05)");

        Harness.test("500 paints across Light/Dracula Nocturne and 1x/2x scales achieve >=90% lower steady-state allocation", () -> {
            ThemeProfile previous = Theme.activeProfile();
            try {
                onEdt(() -> {
                    ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                    Icon tabGearOn = Glyphs.settingsTabIcon(true);
                    Icon tabGearOff = Glyphs.settingsTabIcon(false);
                    Icon wrapSel = Glyphs.scaled(Glyphs.wrap(14, Theme.color(ThemeProfile.T_ON_ACCENT)));
                    Icon wrapUnsel = Glyphs.scaled(Glyphs.wrap(14, Theme.color(ThemeProfile.T_TEXT)));
                    Icon siteFolder = SiteIcons.folder(false);
                    Icon siteHostMuted = SiteIcons.host(false, true);

                    DashboardHost dashHost = new DashboardHost() {
                        final SettingsHost sh = SettingsHost.of(new Settings(), CapabilitySet.all());
                        @Override public SettingsHost settingsHost() { return sh; }
                        @Override public void onDashboardChanged(Runnable l) {}
                        @Override public List<TaskDescriptor> tasks() { return List.of(); }
                        @Override public TaskDetailSnapshot detailFor(String taskId) { return null; }
                    };
                    DashboardView dashView = new DashboardView(dashHost);
                    EditorHost edHost = new EditorHost() {
                        final SettingsHost sh = SettingsHost.of(new Settings(), CapabilitySet.all());
                        @Override public SettingsHost settingsHost() { return sh; }
                    };
                    HttpEditor editor = new HttpEditor(edHost, HttpEditor.RESPONSE, false);

                    try {
                        Theme.applyLive(ThemeProfile.light());
                        double[] scales = { 1.0, 2.0 };
                        ThemeProfile[] profiles = { ThemeProfile.light(), ThemeProfile.draculaNocturne() };

                        for (ThemeProfile profile : profiles) {
                            Theme.applyLive(profile);
                            for (double scale : scales) {
                                int dim = (int) Math.ceil(36 * scale);
                                BufferedImage canvas = new BufferedImage(dim, dim, BufferedImage.TYPE_INT_ARGB);
                                Graphics2D g = canvas.createGraphics();
                                g.scale(scale, scale);

                                // Baseline: uncached per-paint gear rasterization (mimics pre-PERF-05 SettingsTabIcon)
                                for (int i = 0; i < 50; i++) paintUncachedGear(g, Theme.TEXT);
                                long baseStart = tmx.getCurrentThreadAllocatedBytes();
                                for (int i = 0; i < PAINT_ITERS; i++) paintUncachedGear(g, Theme.TEXT);
                                long baseAlloc = tmx.getCurrentThreadAllocatedBytes() - baseStart;

                                // Warm up cached path for this (theme, scale)
                                paintAllCached(g, tabGearOn, tabGearOff, wrapSel, wrapUnsel, siteFolder,
                                        siteHostMuted, dashView, editor);

                                long optStart = tmx.getCurrentThreadAllocatedBytes();
                                for (int i = 0; i < PAINT_ITERS; i++) {
                                    tabGearOn.paintIcon(dashView, g, 0, 0);
                                }
                                long gearAlloc = tmx.getCurrentThreadAllocatedBytes() - optStart;

                                long suiteStart = tmx.getCurrentThreadAllocatedBytes();
                                for (int i = 0; i < PAINT_ITERS; i++) {
                                    paintAllCached(g, tabGearOn, tabGearOff, wrapSel, wrapUnsel, siteFolder,
                                            siteHostMuted, dashView, editor);
                                }
                                long suiteAlloc = tmx.getCurrentThreadAllocatedBytes() - suiteStart;
                                g.dispose();

                                double gearReduction = (baseAlloc - gearAlloc) / (double) baseAlloc;
                                double perIconReduction = (baseAlloc - (suiteAlloc / 7.0)) / (double) baseAlloc;
                                System.out.printf("    [PERF-05] %s %.1fx: uncachedGear=%.2f MiB -> cachedGear=%.4f MiB (%.1f%%), 7-iconAvg=%.4f MiB (%.1f%%)%n",
                                        profile.id(), scale,
                                        baseAlloc / (1024.0 * 1024.0),
                                        gearAlloc / (1024.0 * 1024.0), gearReduction * 100.0,
                                        (suiteAlloc / 7.0) / (1024.0 * 1024.0), perIconReduction * 100.0);

                                Expect.isTrue(gearReduction >= 0.90,
                                        String.format("expected >=90%% lower gear allocation at %s %.1fx, got %.1f%%",
                                                profile.id(), scale, gearReduction * 100.0));
                                Expect.isTrue(perIconReduction >= 0.90,
                                        String.format("expected >=90%% lower average icon allocation at %s %.1fx, got %.1f%%",
                                                profile.id(), scale, perIconReduction * 100.0));
                            }
                        }
                    } finally {
                        dashView.shutdown();
                    }
                });
            } finally {
                onEdt(() -> Theme.applyLive(previous));
            }
        });

        Harness.test("pixel-equivalent rendering across Light <-> Dracula Nocturne live switches and 1x/2x scales", () -> {
            ThemeProfile previous = Theme.activeProfile();
            try {
                onEdt(() -> {
                    Theme.applyLive(ThemeProfile.light());

                    Icon retainedGear = Glyphs.gear(18, Theme.color(ThemeProfile.T_TEXT));
                    Icon retainedTabIcon = Glyphs.settingsTabIcon(true);
                    Icon retainedHelp = Glyphs.help(17, Theme.color(ThemeProfile.T_TEXT));
                    Icon retainedWrap = Glyphs.scaled(Glyphs.wrap(14, Theme.color(ThemeProfile.T_ON_ACCENT)));
                    Icon retainedFolder = SiteIcons.folder(false);
                    Icon retainedHttpHost = SiteIcons.host(false, true);

                    // 1. Light baseline
                    BufferedImage lightGear1 = renderIcon(retainedGear, 1.0);
                    BufferedImage lightTab1 = renderIcon(retainedTabIcon, 1.0);
                    BufferedImage lightHelp1 = renderIcon(retainedHelp, 1.0);
                    BufferedImage lightWrap1 = renderIcon(retainedWrap, 1.0);
                    BufferedImage lightFolder1 = renderIcon(retainedFolder, 1.0);
                    BufferedImage lightHost2 = renderIcon(retainedHttpHost, 2.0);
                    Expect.equal(lightGear1.getRGB(0, 0) >>> 24, 0, "transparent corner background preserved");

                    // 2. Live switch to Dracula Nocturne (must NOT stick to light colors!)
                    Theme.applyLive(ThemeProfile.draculaNocturne());

                    BufferedImage dracGear1 = renderIcon(retainedGear, 1.0);
                    BufferedImage dracTab1 = renderIcon(retainedTabIcon, 1.0);
                    BufferedImage dracHelp1 = renderIcon(retainedHelp, 1.0);
                    BufferedImage dracWrap1 = renderIcon(retainedWrap, 1.0);
                    BufferedImage dracFolder1 = renderIcon(retainedFolder, 1.0);
                    BufferedImage dracHost2 = renderIcon(retainedHttpHost, 2.0);

                    Expect.isFalse(imagesEqual(lightGear1, dracGear1),
                            "gear icon updates color live on Dracula Nocturne switch");
                    Expect.isFalse(imagesEqual(lightFolder1, dracFolder1),
                            "SiteIcons.folder updates color live on Dracula Nocturne switch");

                    // Compare retained icons against freshly constructed icons in Dracula Nocturne
                    Expect.isTrue(imagesEqual(dracGear1, renderIcon(Glyphs.gear(18, Theme.TEXT), 1.0)),
                            "Dracula gear pixel-equivalent to fresh render");
                    Expect.isTrue(imagesEqual(dracTab1, renderIcon(Glyphs.settingsTabIcon(true), 1.0)),
                            "Dracula SettingsTabIcon pixel-equivalent to fresh render");
                    Expect.isTrue(imagesEqual(dracHelp1, renderIcon(Glyphs.help(17, Theme.TEXT), 1.0)),
                            "Dracula help pixel-equivalent to fresh render");
                    Expect.isTrue(imagesEqual(dracWrap1, renderIcon(Glyphs.scaled(Glyphs.wrap(14, Theme.ON_ACCENT)), 1.0)),
                            "Dracula wrap pixel-equivalent to fresh render");
                    Expect.isTrue(imagesEqual(dracFolder1, renderIcon(SiteIcons.folder(false), 1.0)),
                            "Dracula SiteIcons.folder pixel-equivalent to fresh render");
                    Expect.isTrue(imagesEqual(dracHost2, renderIcon(SiteIcons.host(false, true), 2.0)),
                            "Dracula 2x SiteIcons.host pixel-equivalent to fresh render");

                    // 3. Switch back to Light -> must match original Light pixels bit-for-bit
                    Theme.applyLive(ThemeProfile.light());

                    Expect.isTrue(imagesEqual(lightGear1, renderIcon(retainedGear, 1.0)),
                            "Light gear matches original pixels after round-trip");
                    Expect.isTrue(imagesEqual(lightTab1, renderIcon(retainedTabIcon, 1.0)),
                            "Light SettingsTabIcon matches original pixels after round-trip");
                    Expect.isTrue(imagesEqual(lightHelp1, renderIcon(retainedHelp, 1.0)),
                            "Light help matches original pixels after round-trip");
                    Expect.isTrue(imagesEqual(lightWrap1, renderIcon(retainedWrap, 1.0)),
                            "Light wrap matches original pixels after round-trip");
                    Expect.isTrue(imagesEqual(lightFolder1, renderIcon(retainedFolder, 1.0)),
                            "Light SiteIcons.folder matches original pixels after round-trip");
                    Expect.isTrue(imagesEqual(lightHost2, renderIcon(retainedHttpHost, 2.0)),
                            "Light 2x SiteIcons.host matches original pixels after round-trip");
                });
            } finally {
                onEdt(() -> Theme.applyLive(previous));
            }
        });
    }

    private static void paintAllCached(Graphics2D g, Icon tabGearOn, Icon tabGearOff,
                                       Icon wrapSel, Icon wrapUnsel, Icon siteFolder, Icon siteHostMuted,
                                       DashboardView dashView, HttpEditor editor) {
        tabGearOn.paintIcon(dashView, g, 0, 0);
        tabGearOff.paintIcon(dashView, g, 0, 0);
        wrapSel.paintIcon(editor, g, 0, 0);
        wrapUnsel.paintIcon(editor, g, 0, 0);
        siteFolder.paintIcon(dashView, g, 0, 0);
        siteHostMuted.paintIcon(dashView, g, 0, 0);
        dashView.globalSettingsButton().paint(g);
    }

    private static void paintUncachedGear(Graphics2D target, Color c) {
        int s = 18;
        BufferedImage img = new BufferedImage(s, s, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g.setColor(c);
        double cx = s / 2.0, cy = s / 2.0, ro = s * 0.47, rb = s * 0.34, hub = s * 0.19, tw = s * 0.21;
        Area body = new Area(new Ellipse2D.Double(cx - rb, cy - rb, 2 * rb, 2 * rb));
        for (int i = 0; i < 8; i++) {
            Area tooth = new Area(new RoundRectangle2D.Double(
                    cx - tw / 2, cy - ro, tw, ro - rb + s * 0.08, s * 0.08, s * 0.08));
            tooth.transform(java.awt.geom.AffineTransform.getRotateInstance(i * 2 * Math.PI / 8, cx, cy));
            body.add(tooth);
        }
        g.setStroke(new BasicStroke(Math.max(1.3f, s / 13f), BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(body);
        g.draw(new Ellipse2D.Double(cx - hub, cy - hub, 2 * hub, 2 * hub));
        g.dispose();
        target.drawImage(img, 0, 0, null);
    }

    private static BufferedImage renderIcon(Icon icon, double scale) {
        int w = Math.max(1, (int) Math.ceil(icon.getIconWidth() * scale));
        int h = Math.max(1, (int) Math.ceil(icon.getIconHeight() * scale));
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.scale(scale, scale);
        Component dummy = new JPanel();
        icon.paintIcon(dummy, g, 0, 0);
        g.dispose();
        return img;
    }

    private static boolean imagesEqual(BufferedImage a, BufferedImage b) {
        if (a.getWidth() != b.getWidth() || a.getHeight() != b.getHeight()) return false;
        for (int y = 0; y < a.getHeight(); y++) {
            for (int x = 0; x < a.getWidth(); x++) {
                if (a.getRGB(x, y) != b.getRGB(x, y)) return false;
            }
        }
        return true;
    }

    private static void onEdt(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(task);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException re) throw re;
            if (cause instanceof Error err) throw err;
            throw new AssertionError(cause);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
