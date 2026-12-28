package opensuite.ui;

import opensuite.core.Settings;

import javax.swing.*;
import java.awt.*;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.List;
import java.util.Locale;

/**
 * Bounded workspace layout preferences for key split panes and docked Inspector width.
 *
 * <p>Kept separate from portable {@link ThemeProfile} color/typography profiles,
 * persisted only through allowlisted {@code ui.layout.*} keys in {@link Settings},
 * and always clamped against current window/container dimensions so essential panels
 * remain accessible.
 */
public final class WorkspaceLayout {

    private WorkspaceLayout() {}

    public static final String KEY_DASHBOARD_SIDEBAR = "ui.layout.dashboardSidebar";
    public static final String KEY_PROXY_SPLIT       = "ui.layout.proxySplit";
    public static final String KEY_MESSAGE_PAIR      = "ui.layout.messagePairSplit";
    public static final String KEY_INSPECTOR_WIDTH   = "ui.layout.repeaterInspector";
    public static final String KEY_TARGET_TREE       = "ui.layout.targetTree";

    public static final List<String> ALL_KEYS = List.of(
            KEY_DASHBOARD_SIDEBAR, KEY_PROXY_SPLIT, KEY_MESSAGE_PAIR, KEY_INSPECTOR_WIDTH, KEY_TARGET_TREE);

    private static final String CLIENT_SPEC = "opensuite.workspaceLayoutSpec";
    private static final String CLIENT_APPLYING = "opensuite.workspaceLayoutApplying";

    public static int defaultDashboardSidebarWidth() { return 400; }
    public static double defaultProxySplitRatio() { return Ui.fontGrowth() > 0 ? 0.3146 : 0.3125; }
    public static double defaultMessagePairRatio() { return 0.50; }
    public static int defaultInspectorWidth() { return 314 + 15 * Ui.fontGrowth(); }
    public static int defaultTargetTreeWidth() { return 291 + 23 * Ui.fontGrowth(); }

    public static int clampDashboardWidth(int requested, int totalWidth) {
        return clampPixel(requested, 240, 700, 240, 360, totalWidth);
    }

    public static int clampTargetTreeWidth(int requested, int totalWidth) {
        return clampPixel(requested, 180, 620, 180, 400, totalWidth);
    }

    public static int clampInspectorWidth(int requested, int parentWidth) {
        int clamped = Math.max(220, Math.min(560, requested));
        if (parentWidth > 0) {
            int maxAllowed = Math.max(220, Math.min(560, parentWidth - 360));
            clamped = Math.min(clamped, maxAllowed);
        }
        return clamped;
    }

    public static double clampRatio(double requested, double minR, double maxR,
                                    int minFirstPx, int minSecondPx, int totalSize, int dividerSize) {
        double r = Double.isNaN(requested) || Double.isInfinite(requested) ? (minR + maxR) / 2.0 : requested;
        r = Math.max(minR, Math.min(maxR, r));
        int avail = totalSize - Math.max(0, dividerSize);
        if (avail > minFirstPx + minSecondPx && avail > 0) {
            int px = (int) Math.round(avail * r);
            px = Math.max(minFirstPx, Math.min(avail - minSecondPx, px));
            r = px / (double) avail;
        }
        return Math.max(minR, Math.min(maxR, r));
    }

    public static int readDashboardWidth(Settings s) {
        return readBoundedInt(s, KEY_DASHBOARD_SIDEBAR, defaultDashboardSidebarWidth(), 240, 700);
    }

    public static int readTargetTreeWidth(Settings s) {
        return readBoundedInt(s, KEY_TARGET_TREE, defaultTargetTreeWidth(), 180, 620);
    }

    public static int readInspectorWidth(Settings s) {
        return readBoundedInt(s, KEY_INSPECTOR_WIDTH, defaultInspectorWidth(), 220, 560);
    }

    public static double readProxySplitRatio(Settings s) {
        return readBoundedDouble(s, KEY_PROXY_SPLIT, defaultProxySplitRatio(), 0.15, 0.80);
    }

    public static double readMessagePairRatio(Settings s) {
        return readBoundedDouble(s, KEY_MESSAGE_PAIR, defaultMessagePairRatio(), 0.20, 0.80);
    }

    public static void writeDashboardWidth(Settings s, int width) {
        int v = Math.max(240, Math.min(700, width));
        if (s != null) ThemeManager.writeAppearanceSetting(s, KEY_DASHBOARD_SIDEBAR, String.valueOf(v));
    }

    public static void writeTargetTreeWidth(Settings s, int width) {
        int v = Math.max(180, Math.min(620, width));
        if (s != null) ThemeManager.writeAppearanceSetting(s, KEY_TARGET_TREE, String.valueOf(v));
    }

    public static void writeInspectorWidth(Settings s, int width) {
        int v = Math.max(220, Math.min(560, width));
        if (s != null) ThemeManager.writeAppearanceSetting(s, KEY_INSPECTOR_WIDTH, String.valueOf(v));
    }

    public static void writeProxySplitRatio(Settings s, double ratio) {
        double v = Math.max(0.15, Math.min(0.80, ratio));
        if (s != null) ThemeManager.writeAppearanceSetting(s, KEY_PROXY_SPLIT, String.format(Locale.ROOT, "%.3f", v));
    }

    public static void writeMessagePairRatio(Settings s, double ratio) {
        double v = Math.max(0.20, Math.min(0.80, ratio));
        if (s != null) ThemeManager.writeAppearanceSetting(s, KEY_MESSAGE_PAIR, String.format(Locale.ROOT, "%.3f", v));
    }

    /** Attaches a fixed-width sidebar split pane with clamping and persistence across user drags and resizes. */
    public static void attachPixelSplit(Settings settings, String key, JSplitPane split,
                                        int defaultPx, int minPx, int maxPx, int minFirst, int minSecond) {
        if (split == null) return;
        Spec spec = new Spec(settings, key, false, defaultPx, minPx, maxPx, minFirst, minSecond);
        split.putClientProperty(CLIENT_SPEC, spec);
        installSplitHooks(split, spec);
        applyToSplit(split, spec);
    }

    /** Attaches a proportional split pane with clamping and persistence across user drags and resizes. */
    public static void attachRatioSplit(Settings settings, String key, JSplitPane split,
                                        double defaultRatio, double minR, double maxR, int minFirst, int minSecond) {
        if (split == null) return;
        split.setContinuousLayout(true);
        double initial = readBoundedDouble(settings, key, defaultRatio, minR, maxR);
        split.setResizeWeight(initial);
        Spec spec = new Spec(settings, key, true, defaultRatio, minR, maxR, minFirst, minSecond);
        split.putClientProperty(CLIENT_SPEC, spec);
        installSplitHooks(split, spec);
        applyToSplit(split, spec);
    }

    /** Look and feel changes replace the divider, including its mouse listeners. */
    static java.util.function.BooleanSupplier watchDivider(JSplitPane split) {
        class DragState extends java.awt.event.MouseAdapter {
            boolean active;
            @Override public void mousePressed(java.awt.event.MouseEvent e) { active = true; }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { active = false; }
            void bind() {
                active = false;
                if (split.getUI() instanceof javax.swing.plaf.basic.BasicSplitPaneUI ui && ui.getDivider() != null) {
                    ui.getDivider().removeMouseListener(this);
                    ui.getDivider().addMouseListener(this);
                }
            }
        }
        DragState drag = new DragState();
        drag.bind();
        split.addPropertyChangeListener("UI", e -> drag.bind());
        return () -> drag.active;
    }

    private static void installSplitHooks(JSplitPane split, Spec spec) {
        java.util.function.BooleanSupplier dragging = watchDivider(split);
        split.addComponentListener(new ComponentAdapter() {
            @Override public void componentResized(ComponentEvent e) {
                if (split.getClientProperty(CLIENT_SPEC) instanceof Spec current) applyToSplit(split, current);
            }
        });
        split.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, e -> {
            if (Boolean.TRUE.equals(split.getClientProperty(CLIENT_APPLYING)) || !split.isShowing()) return;
            if (!dragging.getAsBoolean()) return;
            int total = dimOf(split);
            if (total <= 0) return;
            int loc = split.getDividerLocation();
            if (spec.isRatio) {
                int avail = total - split.getDividerSize();
                if (avail <= 0) return;
                double clamped = clampRatio(loc / (double) avail, spec.minVal, spec.maxVal,
                        spec.minFirst, spec.minSecond, total, split.getDividerSize());
                if (spec.settings != null) {
                    ThemeManager.writeAppearanceSetting(spec.settings, spec.key,
                            String.format(Locale.ROOT, "%.3f", clamped));
                }
            } else {
                int clamped = clampPixel(loc, (int) spec.minVal, (int) spec.maxVal,
                        spec.minFirst, spec.minSecond, total);
                if (spec.settings != null) {
                    ThemeManager.writeAppearanceSetting(spec.settings, spec.key, String.valueOf(clamped));
                }
            }
        });
    }

    /** Re-applies current bounded workspace preferences across all open windows on EDT. */
    public static void applyAll(Settings settings) {
        Runnable task = () -> {
            for (Window w : Window.getWindows()) {
                if (!w.isDisplayable()) continue;
                applySubtree(w, settings);
                w.validate();
                w.repaint();
            }
        };
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }

    /** Removes persisted workspace layout preferences and immediately restores defaults across open windows. */
    public static void restoreDefaults(Settings settings) {
        if (settings != null) {
            for (String k : ALL_KEYS) settings.remove(k);
        }
        applyAll(settings);
    }

    private static void applySubtree(Component root, Settings overrideSettings) {
        if (root instanceof JSplitPane sp && sp.getClientProperty(CLIENT_SPEC) instanceof Spec spec) {
            Settings s = overrideSettings != null ? overrideSettings : spec.settings;
            Spec effective = (s == spec.settings) ? spec
                    : new Spec(s, spec.key, spec.isRatio, spec.defaultVal, spec.minVal, spec.maxVal, spec.minFirst, spec.minSecond);
            if (s != spec.settings) sp.putClientProperty(CLIENT_SPEC, effective);
            applyToSplit(sp, effective);
        } else if (root instanceof Theme.Editor me) {
            me.applyWorkspaceLayout(overrideSettings);
        }
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                applySubtree(child, overrideSettings);
            }
        }
    }

    private static void applyToSplit(JSplitPane split, Spec spec) {
        int total = dimOf(split);
        split.putClientProperty(CLIENT_APPLYING, Boolean.TRUE);
        try {
            if (spec.isRatio) {
                double ratio = readBoundedDouble(spec.settings, spec.key, spec.defaultVal, spec.minVal, spec.maxVal);
                double clamped = clampRatio(ratio, spec.minVal, spec.maxVal,
                        spec.minFirst, spec.minSecond, total, split.getDividerSize());
                split.setResizeWeight(clamped);
                if (total > 0) {
                    int avail = total - split.getDividerSize();
                    int px = (int) Math.round(avail * clamped);
                    split.setDividerLocation(Math.max(0, px));
                }
            } else {
                int target = readBoundedInt(spec.settings, spec.key, (int) spec.defaultVal,
                        (int) spec.minVal, (int) spec.maxVal);
                int clamped = clampPixel(target, (int) spec.minVal, (int) spec.maxVal,
                        spec.minFirst, spec.minSecond, total);
                split.setDividerLocation(clamped);
            }
        } finally {
            split.putClientProperty(CLIENT_APPLYING, Boolean.FALSE);
        }
    }

    private static int dimOf(JSplitPane sp) {
        return sp.getOrientation() == JSplitPane.VERTICAL_SPLIT ? sp.getHeight() : sp.getWidth();
    }

    private static int clampPixel(int requested, int minV, int maxV, int minFirst, int minSecond, int totalWidth) {
        int v = Math.max(minV, Math.min(maxV, requested));
        if (totalWidth > 0) {
            int maxSafe = totalWidth - minSecond - 1;
            if (maxSafe >= minFirst) {
                v = Math.max(minFirst, Math.min(v, maxSafe));
            } else {
                v = Math.max(120, totalWidth / 3);
            }
        }
        return v;
    }

    private static int readBoundedInt(Settings s, String key, int def, int min, int max) {
        if (s == null) return def;
        String raw = s.get(key, null);
        if (raw == null || raw.isBlank()) return def;
        try {
            return Math.max(min, Math.min(max, Integer.parseInt(raw.strip())));
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static double readBoundedDouble(Settings s, String key, double def, double min, double max) {
        if (s == null) return def;
        String raw = s.get(key, null);
        if (raw == null || raw.isBlank()) return def;
        try {
            double v = Double.parseDouble(raw.strip());
            if (Double.isNaN(v) || Double.isInfinite(v)) return def;
            return Math.max(min, Math.min(max, v));
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private record Spec(Settings settings, String key, boolean isRatio,
                        double defaultVal, double minVal, double maxVal, int minFirst, int minSecond) {}
}
