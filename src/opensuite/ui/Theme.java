package opensuite.ui;

import opensuite.ui.theme.*;

import javax.swing.*;
import javax.swing.border.Border;
import javax.swing.plaf.ColorUIResource;
import javax.swing.plaf.FontUIResource;
import javax.swing.plaf.metal.DefaultMetalTheme;
import javax.swing.plaf.metal.MetalLookAndFeel;
import java.awt.*;
import java.awt.event.InputEvent;

/**
 * The suite's visual theme: a flat interface, light or dark, with one orange accent.
 *
 * <p>Everything here is plain Swing. The cross-platform look and feel is the
 * base, so the interface is identical on every desktop, and the parts of it
 * that look dated (bevelled buttons, boxed tabs, chunky scrollbars) are
 * replaced with flat delegates from {@code opensuite.ui.theme}. Colours and
 * fonts live in this one class so the whole interface changes together.
 */
public final class Theme {
    /** Allow appearance-only distributions to refresh editors without loading their tool stack. */
    public interface Editor {
        void refreshTheme();
        void applyWorkspaceLayout(opensuite.core.Settings settings);
    }
    private Theme() {}

    // ---- palette ----
    // Not final: the dark variant is chosen at install() time (before any UI is
    // built, so the Ui constants that copy these capture the right values). A
    // theme change relaunches the app, exactly as a scale change does.
    /** Page background: a shade off white, so tables, editors and fields stand out on it. */
    public static Color BG         = new Color(0xFB, 0xFB, 0xFB);
    /** Content surfaces that sit on the page: tables, trees, lists, editors, combo boxes. */
    public static Color CONTENT    = new Color(0xFF, 0xFF, 0xFF);
    /** Label and text colour of a disabled control: dimmed, but still easy to read. */
    public static Color DISABLED_TEXT = new Color(0x4B, 0x4B, 0x4B);
    /** Raised surfaces: toolbars, table headers, cards, the status bar. */
    public static Color SURFACE    = new Color(0xEE, 0xEE, 0xEE);
    /** Hover and pressed state of surfaces and secondary buttons. */
    public static Color SURFACE_2  = new Color(0xE4, 0xE4, 0xE4);
    public static Color SURFACE_3  = new Color(0xD8, 0xD8, 0xD8);
    /** Hairlines and outlines. */
    public static Color BORDER     = new Color(0xDF, 0xDF, 0xDF);
    public static Color TEXT       = new Color(0x2B, 0x2B, 0x2B);
    public static Color MUTED      = new Color(0x6B, 0x6B, 0x6B);
    /** The accent the application ships with: the logo's blue. */
    public static final Color DEFAULT_ACCENT = new Color(0x26, 0x63, 0x9C);
    /** The accent, used on primary buttons and the active tab; the user may choose it in Settings. */
    public static Color ACCENT       = new Color(0x26, 0x63, 0x9C);
    public static Color ACCENT_DARK  = new Color(0x1E, 0x4F, 0x7D);
    /** A lighter shade of the accent, for the line under a chosen pill tab. */
    public static Color ACCENT_BRIGHT = new Color(0x30, 0x7C, 0xC3);
    /** The text drawn on the accent: white, or near-black when the accent is pale. */
    public static Color ON_ACCENT    = Color.WHITE;
    /** Row selection: a light blue selection that stays legible against the accent. */
    public static Color ACCENT_LIGHT = new Color(0xCA, 0xDA, 0xF0);
    /**
     * The colour of switched-on controls: check marks, radio dots, toggles,
     * filter chips, selection bars. A saturated blue.
     */
    public static Color CONTROL      = new Color(0x26, 0x63, 0x9C);
    /** The tint behind a selected card or list row, sampled from the same frames. */
    public static Color CONTROL_TINT = new Color(0xEA, 0xEF, 0xF5);
    /** The fill of an unselected segment in a segmented control. */
    public static Color SEGMENT_OFF  = new Color(0xDF, 0xDF, 0xDF);
    /**
     * Tab titles. An unselected tab stays near-black rather than
     * greying it out: the selected tab is marked by its underline, not by the
     * others fading.
     */
    public static Color TAB_TEXT     = new Color(0x2B, 0x2B, 0x2B);
    public static Color TAB_TEXT_ON  = new Color(0x00, 0x00, 0x00);
    public static Color ACCENT_FAINT = new Color(0xFA, 0xFA, 0xFA);

    // ---- the rest of the palette: everything a tool used to hard-code ----
    /** Cards and other raised panels that sit on the page. */
    public static Color CARD        = new Color(0xFF, 0xFF, 0xFF);
    /** Table headers. */
    public static Color HEADER      = new Color(0xEE, 0xEE, 0xEE);
    /** Strokes of small drawn icons (play, pause, dots, section glyphs). */
    public static Color ICON        = new Color(0x55, 0x55, 0x55);
    /** The track of a switched-off toggle. */
    public static Color TOGGLE_OFF  = new Color(0xB8, 0xBC, 0xC2);
    public static Color SCROLL_THUMB       = new Color(0xDF, 0xDF, 0xDF);
    public static Color SCROLL_THUMB_HOVER = new Color(0xC9, 0xC9, 0xC9);
    /** Success: a finished task, a running service. */
    public static Color OK          = new Color(0x3A, 0x9A, 0x4B);
    /** The search-match highlight in message views. */
    public static Color HIGHLIGHT   = new Color(0xFF, 0xF1, 0x76);
    /** Message syntax colouring: header names and markup tags, the start line, JSON keys, strings, numbers. */
    public static Color CODE_NAME   = new Color(0x00, 0x00, 0x75);
    /** Message text that carries no syntax colour. */
    public static Color CODE_TEXT    = new Color(0x14, 0x14, 0x14);
    /** Parameter, cookie and attribute names. */
    public static Color CODE_PARAM   = new Color(0x00, 0x00, 0xC0);
    /** Parameter, cookie and attribute values. */
    public static Color CODE_VALUE   = new Color(0xA0, 0x10, 0x10);
    /** Markup tag names. */
    public static Color CODE_TAG     = new Color(0xB0, 0x00, 0xC0);
    /** Declarations and comments in markup. */
    public static Color CODE_COMMENT = new Color(0x00, 0x5A, 0x00);
    /** The band behind the line the caret is on. */
    public static Color CURRENT_LINE = new Color(0xF0, 0xF0, 0xF0);
    public static Color CODE_START  = new Color(0x8A, 0x1F, 0x1F);
    public static Color CODE_KEY    = new Color(0x9A, 0x4A, 0x0A);
    public static Color CODE_STRING = new Color(0x00, 0x5A, 0x00);
    public static Color CODE_NUMBER = new Color(0x0B, 0x72, 0x85);
    /** Hex view: the offset column and the text column. */
    public static Color HEX_OFFSET  = new Color(0x88, 0x88, 0x88);
    public static Color HEX_ASCII   = new Color(0x33, 0x55, 0x88);
    /** Comparer: backgrounds of deleted, added and modified runs. */
    public static Color DIFF_DELETED  = new Color(0xF7, 0xC9, 0xC9);
    public static Color DIFF_ADDED    = new Color(0xCB, 0xE8, 0xCB);
    public static Color DIFF_MODIFIED = new Color(0xC7, 0xDC, 0xF5);

    /** Fill of text inputs and combo boxes: a shade off the page. */
    public static Color FIELD        = new Color(0xFB, 0xFB, 0xFB);
    /** Outline of text inputs and combo boxes. */
    public static Color FIELD_BORDER = new Color(0xC9, 0xC9, 0xC9);
    /** The fill of an input that can be typed in or chosen from: a shade off the content white. */
    public static Color FIELD_BG = new Color(0xFB, 0xFB, 0xFB);
    /** Outline of an ordinary (grey) button. */
    public static Color BUTTON_BORDER = new Color(0xDF, 0xDF, 0xDF);
    /** Window chrome: the menu bar, the status bar and secondary panels. */
    public static Color CHROME       = new Color(0xFB, 0xFB, 0xFB);
    /** High-contrast error text across light and dark themes. */
    public static Color ERROR_RED    = new Color(0xCC, 0x00, 0x00);
    /** Severity badge colours (paired with clear text labels and glyphs). */
    public static Color SEV_HIGH     = new Color(0xD5, 0x1F, 0x3D);
    public static Color SEV_MEDIUM   = new Color(0xFF, 0x66, 0x33);
    public static Color SEV_LOW      = new Color(0x26, 0x64, 0x9D);
    public static Color SEV_INFO     = new Color(0xB0, 0xAF, 0xAF);

    /** Whether the dark palette is active (set by {@link #configure}). */
    public static boolean dark = false;

    /** The default interface font size. */
    public static final int DEFAULT_FONT_SIZE = 11;
    public static final int FONT_SIZE = baseFontSize();

    // ---- dynamic typography and component dimension tokens ----
    public static int APP_FONT_SIZE = FONT_SIZE;
    public static Font FONT      = new Font("Dialog", Font.PLAIN, FONT_SIZE);
    public static Font FONT_BOLD = new Font("Dialog", Font.BOLD, FONT_SIZE);
    public static Font EDITOR_FONT = new Font(Font.MONOSPACED, Font.PLAIN, FONT_SIZE);
    public static double EDITOR_LINE_SPACING = 1.0;
    public static int EDITOR_PADDING = 4;
    public static Font INSPECTOR_FONT = FONT;
    public static Font TABLE_HEADER_FONT = FONT;
    public static int TABLE_ROW_HEIGHT = FONT_SIZE + 7;
    public static int TABLE_HEADER_HEIGHT = FONT_SIZE > DEFAULT_FONT_SIZE ? 26 : 25;
    public static boolean TABLE_SHOW_GRID = false;
    public static int TAB_HEIGHT = FONT_SIZE + 21;
    public static int TAB_PADDING = 15;
    public static int TAB_INDICATOR_THICKNESS = 3;
    public static int BUTTON_HEIGHT = FONT_SIZE + 11;
    public static int BUTTON_CORNER_RADIUS = 4;
    public static int BUTTON_BORDER_THICKNESS = 1;
    public static int SCROLLBAR_WIDTH = 10;
    public static int INSPECTOR_SPACING = 8;
    public static int COMPONENT_PADDING = 6;
    /** Corner radius shared by buttons, fields and cards. */
    public static int RADIUS = 4;

    private static volatile ThemeProfile activeProfile = ThemeProfile.light();
    private static final java.util.Map<Component, Runnable> LIVE_BINDS = new java.util.WeakHashMap<>();

    /** Active immutable {@link ThemeProfile}. */
    public static ThemeProfile activeProfile() { return activeProfile; }

    /** Resolves a theme palette token or delegates to the active profile. */
    public static Color color(String token) {
        return new TokenColor(token, activeProfile.color(token));
    }

    /** A theme palette colour tagged with its semantic token key for live theme rebinding. */
    public static final class TokenColor extends Color {
        public final String token;
        public TokenColor(String token, Color c) {
            super(c.getRGB(), true);
            this.token = token;
        }
    }

    /** Resolves {@code c} to its current live theme colour when tagged as a {@link TokenColor}. */
    public static Color resolve(Color c) {
        return c instanceof TokenColor tc ? color(tc.token) : c;
    }

    private static TokenColor tok(ThemeProfile profile, String token) {
        return new TokenColor(token, profile.color(token));
    }

    /**
     * Binds at most one live-refresh callback per {@code owner} component.
     * Weakly keyed so disposed windows/tabs do not leak and repeated refreshes never accumulate.
     */
    public static void bind(Component owner, Runnable refresh) {
        if (owner == null || refresh == null) return;
        synchronized (LIVE_BINDS) {
            LIVE_BINDS.put(owner, refresh);
        }
    }

    /** Current number of live-bound UI components (for qualification checks). */
    public static int boundListenerCount() {
        synchronized (LIVE_BINDS) {
            return LIVE_BINDS.size();
        }
    }

    /** Detaches live theme callbacks for {@code root} and all descendants. */
    public static void unbindSubtree(Component root) {
        if (root == null) return;
        synchronized (LIVE_BINDS) {
            unbindSubtreeLocked(root);
        }
    }

    /** Detaches live theme callbacks for all descendants of {@code parent}, keeping {@code parent} bound. */
    public static void unbindChildren(Container parent) {
        if (parent == null) return;
        synchronized (LIVE_BINDS) {
            for (Component child : parent.getComponents()) {
                unbindSubtreeLocked(child);
            }
        }
    }

    private static void unbindSubtreeLocked(Component c) {
        LIVE_BINDS.remove(c);
        if (c instanceof Container ct) {
            for (Component child : ct.getComponents()) {
                unbindSubtreeLocked(child);
            }
        }
    }

    /** Read the saved theme preference (system property wins, then prefs). */
    public static boolean darkPreferred() {
        String flag = System.getProperty("opensuite.theme");
        if (flag != null) return flag.equalsIgnoreCase("dark");
        try { return "dark".equalsIgnoreCase(
                java.util.prefs.Preferences.userRoot().node("opensuite.v1").get("ui.theme", "light")); }
        catch (Exception e) { return false; }
    }

    /** Point the palette at the light or dark colours. Call before install(). */
    public static void configure(boolean darkMode) {
        ThemeProfile base = darkMode ? ThemeProfile.dark() : ThemeProfile.light();
        Color accent = chosenAccent();
        configure(accent != null ? base.withAccent(accent) : base);
    }

    /** Apply all colors from a validated {@link ThemeProfile} to the active static palette fields. */
    public static void configure(ThemeProfile profile) {
        java.util.Objects.requireNonNull(profile, "profile");
        activeProfile = profile;
        dark               = profile.isDark();
        BG                 = tok(profile, ThemeProfile.T_BG);
        CONTENT            = tok(profile, ThemeProfile.T_CONTENT);
        CHROME             = tok(profile, ThemeProfile.T_CHROME);
        CARD               = tok(profile, ThemeProfile.T_CARD);
        HEADER             = tok(profile, ThemeProfile.T_HEADER);
        FIELD              = tok(profile, ThemeProfile.T_FIELD);
        FIELD_BG           = tok(profile, ThemeProfile.T_FIELD_BG);
        SURFACE            = tok(profile, ThemeProfile.T_SURFACE);
        SURFACE_2          = tok(profile, ThemeProfile.T_SURFACE_2);
        SURFACE_3          = tok(profile, ThemeProfile.T_SURFACE_3);
        BORDER             = tok(profile, ThemeProfile.T_BORDER);
        FIELD_BORDER       = tok(profile, ThemeProfile.T_FIELD_BORDER);
        BUTTON_BORDER      = tok(profile, ThemeProfile.T_BUTTON_BORDER);
        TOGGLE_OFF         = tok(profile, ThemeProfile.T_TOGGLE_OFF);
        SCROLL_THUMB       = tok(profile, ThemeProfile.T_SCROLL_THUMB);
        SCROLL_THUMB_HOVER = tok(profile, ThemeProfile.T_SCROLL_THUMB_HOVER);
        SEGMENT_OFF        = tok(profile, ThemeProfile.T_SEGMENT_OFF);
        TEXT               = tok(profile, ThemeProfile.T_TEXT);
        MUTED              = tok(profile, ThemeProfile.T_MUTED);
        DISABLED_TEXT      = tok(profile, ThemeProfile.T_DISABLED_TEXT);
        TAB_TEXT           = tok(profile, ThemeProfile.T_TAB_TEXT);
        TAB_TEXT_ON        = tok(profile, ThemeProfile.T_TAB_TEXT_ON);
        ICON               = tok(profile, ThemeProfile.T_ICON);
        ACCENT             = tok(profile, ThemeProfile.T_ACCENT);
        ACCENT_DARK        = tok(profile, ThemeProfile.T_ACCENT_DARK);
        ACCENT_BRIGHT      = tok(profile, ThemeProfile.T_ACCENT_BRIGHT);
        ON_ACCENT          = tok(profile, ThemeProfile.T_ON_ACCENT);
        ACCENT_LIGHT       = tok(profile, ThemeProfile.T_ACCENT_LIGHT);
        ACCENT_FAINT       = tok(profile, ThemeProfile.T_ACCENT_FAINT);
        CONTROL            = tok(profile, ThemeProfile.T_CONTROL);
        CONTROL_TINT       = tok(profile, ThemeProfile.T_CONTROL_TINT);
        OK                 = tok(profile, ThemeProfile.T_OK);
        ERROR_RED          = tok(profile, ThemeProfile.T_ERROR_RED);
        CODE_NAME          = tok(profile, ThemeProfile.T_CODE_NAME);
        CODE_TEXT          = tok(profile, ThemeProfile.T_CODE_TEXT);
        CODE_PARAM         = tok(profile, ThemeProfile.T_CODE_PARAM);
        CODE_VALUE         = tok(profile, ThemeProfile.T_CODE_VALUE);
        CODE_TAG           = tok(profile, ThemeProfile.T_CODE_TAG);
        CODE_COMMENT       = tok(profile, ThemeProfile.T_CODE_COMMENT);
        CODE_START         = tok(profile, ThemeProfile.T_CODE_START);
        CODE_KEY           = tok(profile, ThemeProfile.T_CODE_KEY);
        CODE_STRING        = tok(profile, ThemeProfile.T_CODE_STRING);
        CODE_NUMBER        = tok(profile, ThemeProfile.T_CODE_NUMBER);
        HIGHLIGHT          = tok(profile, ThemeProfile.T_HIGHLIGHT);
        CURRENT_LINE       = tok(profile, ThemeProfile.T_CURRENT_LINE);
        HEX_OFFSET         = tok(profile, ThemeProfile.T_HEX_OFFSET);
        HEX_ASCII          = tok(profile, ThemeProfile.T_HEX_ASCII);
        DIFF_DELETED       = tok(profile, ThemeProfile.T_DIFF_DELETED);
        DIFF_ADDED         = tok(profile, ThemeProfile.T_DIFF_ADDED);
        DIFF_MODIFIED      = tok(profile, ThemeProfile.T_DIFF_MODIFIED);
        SEV_HIGH           = tok(profile, ThemeProfile.T_SEV_HIGH);
        SEV_MEDIUM         = tok(profile, ThemeProfile.T_SEV_MEDIUM);
        SEV_LOW            = tok(profile, ThemeProfile.T_SEV_LOW);
        SEV_INFO           = tok(profile, ThemeProfile.T_SEV_INFO);

        ThemeProfile.StyleSpec st = profile.style();
        String appFam = ThemeProfile.resolveInstalledFontFamily(st.appFontFamily(), "Dialog");
        String edFam = ThemeProfile.resolveInstalledFontFamily(st.editorFontFamily(), Font.MONOSPACED);
        APP_FONT_SIZE = st.appFontSize();
        FONT = deriveWeightedFont(appFam, st.appFontWeight(), APP_FONT_SIZE);
        FONT_BOLD = new Font(appFam, Font.BOLD, APP_FONT_SIZE);
        EDITOR_FONT = new Font(edFam, Font.PLAIN, st.editorFontSize());
        EDITOR_LINE_SPACING = st.editorLineSpacing();
        EDITOR_PADDING = st.editorPadding();
        INSPECTOR_FONT = deriveWeightedFont(appFam, st.appFontWeight(), st.inspectorFontSize());
        TABLE_HEADER_FONT = new Font(appFam, st.tableHeaderBold() ? Font.BOLD : Font.PLAIN, st.tableHeaderFontSize());
        TABLE_ROW_HEIGHT = st.tableRowHeight();
        TABLE_HEADER_HEIGHT = st.tableHeaderHeight();
        TABLE_SHOW_GRID = st.tableShowGrid();
        TAB_HEIGHT = st.tabHeight();
        TAB_PADDING = st.tabPadding();
        TAB_INDICATOR_THICKNESS = st.tabIndicatorThickness();
        BUTTON_HEIGHT = st.buttonHeight();
        BUTTON_CORNER_RADIUS = st.buttonCornerRadius();
        RADIUS = BUTTON_CORNER_RADIUS;
        BUTTON_BORDER_THICKNESS = st.buttonBorderThickness();
        SCROLLBAR_WIDTH = st.scrollbarWidth();
        INSPECTOR_SPACING = st.inspectorSpacing();
        COMPONENT_PADDING = st.componentPadding();
        Ui.syncFromTheme();
        Glyphs.clearCache();
        SiteIcons.clearCache();
    }

    public static Font deriveWeightedFont(String family, ThemeProfile.FontWeight weight, int size) {
        if (weight == ThemeProfile.FontWeight.BOLD) return new Font(family, Font.BOLD, size);
        Font base = new Font(family, Font.PLAIN, size);
        if (weight == ThemeProfile.FontWeight.MEDIUM) {
            return base.deriveFont(java.util.Collections.singletonMap(
                    java.awt.font.TextAttribute.WEIGHT, java.awt.font.TextAttribute.WEIGHT_MEDIUM));
        }
        return base;
    }

    /**
     * Switches the active theme live on the Swing Event Dispatch Thread without
     * restarting the JVM, preserving open windows, tabs, selections, and editor text.
     */
    public static void applyLive(ThemeProfile profile) {
        java.util.Objects.requireNonNull(profile, "profile");
        Runnable task = () -> {
            Font prevPlain = Ui.PLAIN;
            Font prevBold = Ui.BOLD;
            Font prevHeading = Ui.HEADING;
            Font prevMono = Ui.MONO;
            configure(profile);
            installLookAndFeelDefaults();
            java.util.List<Runnable> callbacks;
            synchronized (LIVE_BINDS) {
                callbacks = new java.util.ArrayList<>(LIVE_BINDS.values());
            }
            java.util.IdentityHashMap<javax.swing.text.JTextComponent, int[]> caretStates = new java.util.IdentityHashMap<>();
            for (Window w : Window.getWindows()) {
                if (!w.isDisplayable()) continue;
                snapshotCarets(w, caretStates);
                SwingUtilities.updateComponentTreeUI(w);
                refreshComponentTree(w, prevPlain, prevBold, prevHeading, prevMono);
            }
            for (Runnable r : callbacks) {
                try { r.run(); } catch (RuntimeException ignored) {}
            }
            restoreCarets(caretStates);
            for (Window w : Window.getWindows()) {
                if (!w.isDisplayable()) continue;
                w.validate();
                w.repaint();
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
        } else {
            try { SwingUtilities.invokeAndWait(task); }
            catch (Exception e) { throw new RuntimeException("Failed to apply theme on EDT", e); }
        }
    }

    private static void snapshotCarets(Component root, java.util.Map<javax.swing.text.JTextComponent, int[]> out) {
        if (root instanceof javax.swing.text.JTextComponent tc && tc.getCaret() != null) {
            out.put(tc, new int[]{ tc.getCaret().getMark(), tc.getCaret().getDot() });
        }
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                snapshotCarets(child, out);
            }
        }
    }

    private static void restoreCarets(java.util.Map<javax.swing.text.JTextComponent, int[]> states) {
        for (java.util.Map.Entry<javax.swing.text.JTextComponent, int[]> e : states.entrySet()) {
            javax.swing.text.JTextComponent tc = e.getKey();
            int len = tc.getDocument() != null ? tc.getDocument().getLength() : 0;
            int mark = Math.max(0, Math.min(len, e.getValue()[0]));
            int dot = Math.max(0, Math.min(len, e.getValue()[1]));
            try {
                if (mark == dot) {
                    tc.setCaretPosition(dot);
                } else {
                    tc.setCaretPosition(mark);
                    tc.moveCaretPosition(dot);
                }
            } catch (RuntimeException ignored) {}
        }
    }

    /**
     * Synchronizes a detached or newly attached component subtree with the active theme.
     * Useful when panels were constructed upfront (e.g. collapsible bottom drawers or cached
     * Settings pages) while detached from any displayable window during a live theme switch.
     */
    public static void syncSubtree(Component root) {
        if (root == null) return;
        Runnable sync = () -> {
            java.util.List<Runnable> callbacks = new java.util.ArrayList<>();
            synchronized (LIVE_BINDS) {
                for (java.util.Map.Entry<Component, Runnable> e : LIVE_BINDS.entrySet()) {
                    Component owner = e.getKey();
                    if (owner != null && e.getValue() != null
                            && (owner == root || SwingUtilities.isDescendingFrom(owner, root))) {
                        callbacks.add(e.getValue());
                    }
                }
            }
            java.util.IdentityHashMap<javax.swing.text.JTextComponent, int[]> caretStates = new java.util.IdentityHashMap<>();
            snapshotCarets(root, caretStates);
            SwingUtilities.updateComponentTreeUI(root);
            refreshComponentTree(root, Ui.PLAIN, Ui.BOLD, Ui.HEADING, Ui.MONO);
            for (Runnable r : callbacks) {
                try { r.run(); } catch (RuntimeException ignored) {}
            }
            restoreCarets(caretStates);
            root.revalidate();
            root.repaint();
        };
        if (SwingUtilities.isEventDispatchThread()) {
            sync.run();
        } else {
            try { SwingUtilities.invokeAndWait(sync); }
            catch (Exception e) { throw new RuntimeException("Failed to sync subtree on EDT", e); }
        }
    }

    private static void refreshComponentTree(Component root, Font prevPlain, Font prevBold,
                                             Font prevHeading, Font prevMono) {
        if (root instanceof JComponent jc && !(root instanceof Theme.Editor) && !(root instanceof HexView) && !(root instanceof LineGutter)) {
            Font cur = jc.getFont();
            if (cur != null) {
                if (cur.equals(prevPlain)) jc.setFont(Ui.PLAIN);
                else if (cur.equals(prevBold)) jc.setFont(Ui.BOLD);
                else if (cur.equals(prevHeading)) jc.setFont(Ui.HEADING);
                else if (cur.equals(prevMono)) jc.setFont(Ui.MONO);
            }
        }
        if (!(root instanceof Theme.Editor) && !(root instanceof HexView) && !(root instanceof LineGutter)) {
            Color bg = root.getBackground();
            if (bg instanceof TokenColor) {
                Color next = resolve(bg);
                if (next != bg) root.setBackground(next);
            }
            Color fg = root.getForeground();
            if (fg instanceof TokenColor) {
                Color next = resolve(fg);
                if (next != fg) root.setForeground(next);
            }
            if (root instanceof JComponent jc) {
                javax.swing.border.Border curBorder = jc.getBorder();
                javax.swing.border.Border nextBorder = remapBorder(curBorder);
                if (nextBorder != curBorder) jc.setBorder(nextBorder);
            }
        }
        if (root instanceof JViewport vp && vp.getBackground() instanceof TokenColor) {
            Color next = resolve(vp.getBackground());
            if (next != vp.getBackground()) vp.setBackground(next);
        }
        if (root instanceof JTable t && !(SwingUtilities.getAncestorOfClass(HexView.class, t) != null)) {
            t.setRowHeight(TABLE_ROW_HEIGHT);
            t.setShowHorizontalLines(TABLE_SHOW_GRID);
            t.setShowVerticalLines(TABLE_SHOW_GRID);
            t.setIntercellSpacing(TABLE_SHOW_GRID ? new Dimension(1, 1) : new Dimension(0, 0));
            if (t.getGridColor() instanceof TokenColor) t.setGridColor(resolve(t.getGridColor()));
            if (t.getSelectionBackground() instanceof TokenColor) t.setSelectionBackground(resolve(t.getSelectionBackground()));
            if (t.getSelectionForeground() instanceof TokenColor) t.setSelectionForeground(resolve(t.getSelectionForeground()));
            if (t.getTableHeader() != null) {
                t.getTableHeader().setFont(TABLE_HEADER_FONT);
                t.getTableHeader().revalidate();
                t.getTableHeader().repaint();
            }
        } else if (root instanceof JScrollPane sp) {
            sp.getVerticalScrollBar().revalidate();
            sp.getHorizontalScrollBar().revalidate();
        } else if (root instanceof JEditorPane ep && !ep.isEditable()
                && ep.getEditorKit() instanceof javax.swing.text.html.HTMLEditorKit kit) {
            applyHtmlRules(kit.getStyleSheet());
            if (ep.getDocument() instanceof javax.swing.text.html.HTMLDocument doc) {
                applyHtmlRules(doc.getStyleSheet());
            }
            ep.updateUI();
        }
        if (root instanceof Theme.Editor me) me.refreshTheme();
        else if (root instanceof HexView hv) hv.refreshTheme();
        else if (root instanceof LineGutter lg) lg.refreshTheme();
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                refreshComponentTree(child, prevPlain, prevBold, prevHeading, prevMono);
            }
        }
    }

    private static javax.swing.border.Border remapBorder(javax.swing.border.Border b) {
        if (b == null || b instanceof javax.swing.plaf.UIResource) return b;
        if (b instanceof javax.swing.border.CompoundBorder cb) {
            javax.swing.border.Border out = remapBorder(cb.getOutsideBorder());
            javax.swing.border.Border in = remapBorder(cb.getInsideBorder());
            if (out == cb.getOutsideBorder() && in == cb.getInsideBorder()) return b;
            return new javax.swing.border.CompoundBorder(out, in);
        }
        if (b instanceof javax.swing.border.LineBorder lb && lb.getLineColor() instanceof TokenColor) {
            Color next = resolve(lb.getLineColor());
            return next == lb.getLineColor() ? b
                    : new javax.swing.border.LineBorder(next, lb.getThickness(), lb.getRoundedCorners());
        }
        if (b instanceof javax.swing.border.MatteBorder mb && mb.getMatteColor() instanceof TokenColor) {
            Color next = resolve(mb.getMatteColor());
            return next == mb.getMatteColor() ? b
                    : new javax.swing.border.MatteBorder(mb.getBorderInsets(), next);
        }
        if (b instanceof javax.swing.border.TitledBorder tb) {
            javax.swing.border.Border in = remapBorder(tb.getBorder());
            Color tc = tb.getTitleColor();
            Color nextTc = tc instanceof TokenColor ? resolve(tc) : tc;
            if (in == tb.getBorder() && nextTc == tc) return b;
            return new javax.swing.border.TitledBorder(
                    in, tb.getTitle(), tb.getTitleJustification(), tb.getTitlePosition(),
                    tb.getTitleFont(), nextTc);
        }
        return b;
    }

    /** Read the accent chosen in Settings, or null for the default. A system property wins, then prefs. */
    public static Color chosenAccent() {
        String v = System.getProperty("opensuite.accent");
        if (v == null) {
            try { v = java.util.prefs.Preferences.userRoot().node("opensuite.v1").get("ui.accent", null); }
            catch (Exception e) { v = null; }
        }
        return parseAccent(v);
    }

    /** A colour written as #RRGGBB, or null if it is not one. */
    public static Color parseAccent(String v) {
        if (v == null || !v.strip().matches("#?[0-9A-Fa-f]{6}")) return null;
        String h = v.strip();
        return new Color(Integer.parseInt(h.startsWith("#") ? h.substring(1) : h, 16));
    }

    /** The colour as #RRGGBB. */
    public static String hex(Color c) { return String.format("#%06X", c.getRGB() & 0xFFFFFF); }

    /** Point the accent and its shades at {@code c}, or at the default when it is null. */
    public static void useAccent(Color c) {
        if (c == null) c = DEFAULT_ACCENT;
        ACCENT = new TokenColor(ThemeProfile.T_ACCENT, c);
        ACCENT_DARK = new TokenColor(ThemeProfile.T_ACCENT_DARK, shade(c, 0.8f));
        ACCENT_BRIGHT = new TokenColor(ThemeProfile.T_ACCENT_BRIGHT, shade(c, 1.25f));
        ON_ACCENT = new TokenColor(ThemeProfile.T_ON_ACCENT,
                luminance(c) > 0.179 ? new Color(0x14, 0x14, 0x14) : Color.WHITE);
        activeProfile = activeProfile.withAccent(c);
        Ui.syncFromTheme();
        Glyphs.clearCache();
        SiteIcons.clearCache();
    }

    /** {@code c} lighter (factor over 1) or darker (under 1), keeping its hue. */
    public static Color shade(Color c, float factor) {
        float[] hsl = new float[3];
        float r = c.getRed() / 255f, g = c.getGreen() / 255f, b = c.getBlue() / 255f;
        float max = Math.max(r, Math.max(g, b)), min = Math.min(r, Math.min(g, b)), l = (max + min) / 2;
        float s = 0, h = 0;
        if (max != min) {
            float d = max - min;
            s = l > 0.5f ? d / (2 - max - min) : d / (max + min);
            if (max == r) h = (g - b) / d + (g < b ? 6 : 0);
            else if (max == g) h = (b - r) / d + 2;
            else h = (r - g) / d + 4;
            h /= 6;
        }
        hsl[0] = h; hsl[1] = s; hsl[2] = Math.max(0f, Math.min(1f, l * factor));
        float q = hsl[2] < 0.5f ? hsl[2] * (1 + s) : hsl[2] + s - hsl[2] * s, p = 2 * hsl[2] - q;
        return new Color(Math.round(hue(p, q, h + 1f / 3) * 255), Math.round(hue(p, q, h) * 255), Math.round(hue(p, q, h - 1f / 3) * 255));
    }

    private static float hue(float p, float q, float t) {
        if (t < 0) t += 1;
        if (t > 1) t -= 1;
        if (t < 1f / 6) return p + (q - p) * 6 * t;
        if (t < 1f / 2) return q;
        if (t < 2f / 3) return p + (q - p) * (2f / 3 - t) * 6;
        return p;
    }

    /** Relative luminance, 0 for black to 1 for white. */
    public static double luminance(Color c) {
        double[] v = { c.getRed() / 255.0, c.getGreen() / 255.0, c.getBlue() / 255.0 };
        for (int i = 0; i < 3; i++) v[i] = v[i] <= 0.03928 ? v[i] / 12.92 : Math.pow((v[i] + 0.055) / 1.055, 2.4);
        return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
    }

    /**
     * The interface font size: Settings > User interface > Display > Font size,
     * read once at startup (a change takes effect on the next launch, as a
     * scale or theme change does).
     */
    public static int baseFontSize() {
        int size = chosenFontSize();
        // macOS takes no fractional interface scale from Java, so there the scale enlarges the text.
        return opensuite.core.Os.MAC ? Math.max(9, Math.min(32, (int) Math.round(size * ScalePreference.desired()))) : size;
    }

    private static int chosenFontSize() {
        String flag = System.getProperty("opensuite.fontSize");
        try {
            String v = flag != null ? flag
                    : java.util.prefs.Preferences.userRoot().node("opensuite.v1").get("ui.fontSize", null);
            if (v != null) return Math.max(9, Math.min(24, Integer.parseInt(v.trim())));
        } catch (Exception ignored) {}
        int desktop = desktopFontSize();
        return desktop > 0 ? desktop : DEFAULT_FONT_SIZE;
    }

    /**
     * The desktop's own interface font size in pixels, or 0 when the desktop
     * does not say. The suite follows it (a 10 point font at 96 dpi is 13
     * pixels), so on a real desktop it draws at the desktop's size; only a bare
     * display with no desktop settings falls back to the smaller default.
     */
    static int desktopFontSize() {
        try {
            Toolkit tk = Toolkit.getDefaultToolkit();
            Object dpiValue = tk.getDesktopProperty("gnome.Xft/DPI");
            double dpi = dpiValue instanceof Integer i && i > 0 ? i / 1024.0 : 96.0;
            return pixelSize(String.valueOf(tk.getDesktopProperty("gnome.Gtk/FontName")), dpi);
        } catch (RuntimeException | Error e) {
            return 0;
        }
    }

    /** "Noto Sans 10" at 96 dpi is 13 pixels; 0 when the name carries no size. */
    static int pixelSize(String fontName, double dpi) {
        if (fontName == null) return 0;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d+(?:\\.\\d+)?)\\s*$").matcher(fontName.trim());
        if (!m.find()) return 0;
        double px = Double.parseDouble(m.group(1)) * dpi / 72.0;
        return px < 9 || px > 24 ? 0 : (int) Math.floor(px + 0.4);
    }

    /** Client property that marks a button as the primary action of its panel. */
    public static final String PRIMARY = "opensuite.primary";

    /** Install the theme. Call once, before any component is created. */
    /** How text is smoothed: what the desktop asks for (subpixel on an LCD), or plain smoothing when it does not say. */
    private static Object textAa = RenderingHints.VALUE_TEXT_ANTIALIAS_ON;
    private static Object lcdContrast;

    /**
     * Read the desktop's text smoothing. Forcing plain
     * greyscale instead made every label look lighter and thinner
     * on a desktop that uses subpixel rendering.
     * {@code -Dopensuite.textSmoothing=grey|lcd} overrides it.
     */
    static void readTextSmoothing() {
        Object aa = null;
        String flag = System.getProperty("opensuite.textSmoothing", "");
        if (flag.equalsIgnoreCase("lcd")) aa = RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB;
        else if (flag.equalsIgnoreCase("grey") || flag.equalsIgnoreCase("gray")) aa = RenderingHints.VALUE_TEXT_ANTIALIAS_ON;
        else {
            try {
                if (Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints") instanceof java.util.Map<?, ?> hints) {
                    aa = hints.get(RenderingHints.KEY_TEXT_ANTIALIASING);
                    lcdContrast = hints.get(RenderingHints.KEY_TEXT_LCD_CONTRAST);
                }
            } catch (RuntimeException ignored) {}
        }
        if (aa == null || aa == RenderingHints.VALUE_TEXT_ANTIALIAS_OFF || aa == RenderingHints.VALUE_TEXT_ANTIALIAS_DEFAULT)
            aa = RenderingHints.VALUE_TEXT_ANTIALIAS_ON;
        textAa = aa;
    }

    /** Smooth text drawn by hand the way every label and field is smoothed. */
    public static void textSmoothing(Graphics g) {
        if (!(g instanceof Graphics2D g2)) return;
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, textAa);
        if (lcdContrast != null) g2.setRenderingHint(RenderingHints.KEY_TEXT_LCD_CONTRAST, lcdContrast);
    }

    /**
     * On a Mac, Command does whatever Control does in every field, list, table
     * and tree: the look and feel binds copy, paste, select all and the rest to
     * Control only. Control keeps its bindings.
     */
    static void commandKeys(UIDefaults d) {
        for (Object k : new java.util.ArrayList<>(d.keySet())) {
            if (!(k instanceof String key) || !key.endsWith("InputMap") || !(d.get(key) instanceof InputMap m) || m.keys() == null) continue;
            for (KeyStroke ks : m.keys()) {
                int mod = ks.getModifiers();
                if (ks.getKeyCode() == java.awt.event.KeyEvent.VK_UNDEFINED || (mod & InputEvent.CTRL_DOWN_MASK) == 0
                        || (mod & InputEvent.META_DOWN_MASK) != 0) continue;
                // 0x2 is the old-style Control bit, which a keystroke reports alongside the new one.
                KeyStroke cmd = KeyStroke.getKeyStroke(ks.getKeyCode(), (mod & ~(InputEvent.CTRL_DOWN_MASK | 0x2)) | InputEvent.META_DOWN_MASK, ks.isOnKeyRelease());
                if (m.get(cmd) == null) m.put(cmd, m.get(ks));
            }
        }
    }

    public static void install() {
        opensuite.core.Settings startupSettings = new opensuite.core.Settings();
        ThemeProfile saved = System.getProperty("opensuite.theme") == null
                ? ThemeManager.savedProfile(startupSettings) : null;
        ThemeProfile chosen;
        if (saved == null) {
            ThemeProfile base = darkPreferred() ? ThemeProfile.dark() : ThemeProfile.light();
            Color accent = chosenAccent();
            if (accent != null) base = base.withAccent(accent);
            chosen = ThemeManager.applyFontSettings(base, startupSettings);
        } else {
            chosen = saved;
        }
        String fontFlag = System.getProperty("opensuite.fontSize");
        if (fontFlag != null && !fontFlag.isBlank()) {
            try {
                int n = Math.max(9, Math.min(24, Integer.parseInt(fontFlag.strip())));
                chosen = chosen.withStyleProperty(ThemeProfile.S_APP_FONT_SIZE, String.valueOf(n));
            } catch (IllegalArgumentException ignored) {}
        }
        configure(chosen);
        installLookAndFeelDefaults();
    }

    /** Applies the active palette to MetalLookAndFeel and UIManager defaults (safe for live re-runs). */
    public static void installLookAndFeelDefaults() {
        MetalLookAndFeel.setCurrentTheme(new Palette());
        try { UIManager.setLookAndFeel(new MetalLookAndFeel()); } catch (Exception ignored) {}
        if (opensuite.core.Os.MAC) commandKeys(UIManager.getLookAndFeelDefaults());
        readTextSmoothing();
        UIManager.put(RenderingHints.KEY_TEXT_ANTIALIASING, textAa);
        if (lcdContrast != null) UIManager.put(RenderingHints.KEY_TEXT_LCD_CONTRAST, lcdContrast);

        UIDefaults d = UIManager.getDefaults();
        ColorUIResource bg = new ColorUIResource(BG), surface = new ColorUIResource(SURFACE),
                border = new ColorUIResource(BORDER), text = new ColorUIResource(TEXT),
                muted = new ColorUIResource(MUTED), sel = new ColorUIResource(ACCENT_LIGHT),
                content = new ColorUIResource(CONTENT), disabledText = new ColorUIResource(DISABLED_TEXT);
        FontUIResource font = new FontUIResource(FONT);

        for (String k : new String[]{"Button.font", "ToggleButton.font", "Label.font", "CheckBox.font",
                "RadioButton.font", "ComboBox.font", "TextField.font", "TextArea.font", "TabbedPane.font",
                "Table.font", "TableHeader.font", "Tree.font", "List.font", "Menu.font", "MenuItem.font",
                "MenuBar.font", "ToolTip.font", "ProgressBar.font", "TitledBorder.font", "OptionPane.font",
                "CheckBoxMenuItem.font", "RadioButtonMenuItem.font", "PopupMenu.font", "Spinner.font",
                "PasswordField.font", "EditorPane.font", "TextPane.font", "FormattedTextField.font"}) {
            d.put(k, font);
        }

        // Surfaces
        d.put("Panel.background", bg);
        d.put("Viewport.background", content);
        d.put("ScrollPane.background", content);
        d.put("ScrollPane.border", BorderFactory.createEmptyBorder());
        d.put("SplitPane.background", bg);
        d.put("TabbedPane.background", bg);
        d.put("TabbedPane.contentAreaColor", bg);
        d.put("OptionPane.background", bg);
        d.put("Label.foreground", text);
        d.put("control", bg);

        // Tabs: text with an accent underline, no boxes.
        d.put("TabbedPaneUI", FlatTabbedPaneUI.class.getName());
        d.put("TabbedPane.foreground", muted);
        d.put("TabbedPane.selectedForeground", text);
        int tabV = Math.max(3, COMPONENT_PADDING + 1);
        d.put("TabbedPane.tabInsets", new Insets(tabV, TAB_PADDING, Math.max(2, tabV - 1), TAB_PADDING));
        d.put("TabbedPane.tabAreaInsets", new Insets(0, 0, 0, 0));
        d.put("TabbedPane.contentBorderInsets", new Insets(1, 0, 0, 0));
        d.put("TabbedPane.selectedTabPadInsets", new Insets(0, 0, 0, 0));
        d.put("TabbedPane.tabRunOverlay", 0);

        // Buttons: flat, rounded, with a filled accent variant.
        d.put("ButtonUI", FlatButtonUI.class.getName());
        d.put("ToggleButtonUI", FlatButtonUI.class.getName());
        d.put("Button.foreground", text);
        d.put("ToggleButton.foreground", text);
        d.put("Button.disabledText", disabledText);
        d.put("ToggleButton.disabledText", disabledText);
        // The padding lives in the border so the flat shape keeps its size.
        int btnPadV = Math.max(1, COMPONENT_PADDING / 2);
        int btnPadH = Math.max(8, COMPONENT_PADDING * 3 + 3);
        d.put("Button.border", new javax.swing.plaf.BorderUIResource.EmptyBorderUIResource(btnPadV, btnPadH, btnPadV, btnPadH));
        d.put("ToggleButton.border", new javax.swing.plaf.BorderUIResource.EmptyBorderUIResource(btnPadV, btnPadH, btnPadV, btnPadH));
        d.put("Button.font", new FontUIResource(FONT_BOLD));
        d.put("ToggleButton.font", new FontUIResource(FONT_BOLD));
        d.put("Button.margin", new Insets(0, 0, 0, 0));
        d.put("ToggleButton.margin", new Insets(0, 0, 0, 0));

        // Inputs
        Border fieldBorder = new RoundedBorder(FIELD_BORDER, CONTROL, RADIUS * 2,
                new Insets(Math.max(1, COMPONENT_PADDING / 2), Math.max(4, COMPONENT_PADDING),
                        Math.max(1, COMPONENT_PADDING / 2), Math.max(4, COMPONENT_PADDING)));
        d.put("TextField.border", fieldBorder);
        d.put("PasswordField.border", fieldBorder);
        d.put("FormattedTextField.border", fieldBorder);
        // An input you can use is a shade off white with a firm outline; one
        // you cannot is white with the page's hairline.
        d.put("TextArea.background", content);
        d.put("TextField.selectionBackground", sel);
        d.put("TextArea.selectionBackground", sel);
        d.put("TextField.selectionForeground", text);
        d.put("TextArea.selectionForeground", text);
        d.put("TextField.caretForeground", text);
        // Every text component, including the styled panes the message views
        // and advisories use, takes the page colours; otherwise they keep the
        // look and feel's white, which the dark theme cannot carry.
        for (String k : new String[]{"TextPane", "EditorPane", "TextArea", "TextField",
                "PasswordField", "FormattedTextField"}) {
            d.put(k + ".background", content);
            d.put(k + ".foreground", text);
            d.put(k + ".caretForeground", text);
            d.put(k + ".selectionBackground", sel);
            d.put(k + ".selectionForeground", text);
            // A read-only viewer keeps the page colour: the request and
            // response editors are not editable, and they are drawn
            // on white like any other page. Only a genuinely disabled field is
            // greyed, which is what disabledBackground covers.
            d.put(k + ".inactiveBackground", content);
            d.put(k + ".inactiveForeground", text);
            d.put(k + ".disabledBackground", surface);
        }
        for (String k : new String[]{"TextField", "PasswordField", "FormattedTextField"}) {
            d.put(k + ".background", new ColorUIResource(FIELD_BG));
            d.put(k + ".inactiveBackground", new ColorUIResource(FIELD));
            d.put(k + ".disabledBackground", content);
        }
        d.put("List.background", content);
        d.put("List.foreground", text);
        d.put("Tree.foreground", text);
        d.put("Tree.textForeground", text);
        d.put("Tree.textBackground", content);
        d.put("Table.focusCellForeground", text);
        d.put("Spinner.background", content);
        d.put("Spinner.foreground", text);
        // A menu item that cannot be chosen is a mid grey that still reads (78, 80, 83 as measured), not washed out.
        ColorUIResource menuOff = dark ? disabledText : new ColorUIResource(new Color(0x4E, 0x50, 0x53));
        for (String k : new String[]{ "MenuItem", "Menu", "CheckBoxMenuItem", "RadioButtonMenuItem" }) d.put(k + ".disabledForeground", menuOff);
        d.put("Label.disabledForeground", disabledText);
        d.put("ComboBox.disabledForeground", disabledText);
        d.put("CheckBox.disabledText", disabledText);
        d.put("RadioButton.disabledText", disabledText);
        d.put("ComboBoxUI", FlatComboBoxUI.class.getName());
        d.put("ComboBox.background", new ColorUIResource(FIELD_BG));
        d.put("ComboBox.disabledBackground", content);
        d.put("ComboBox.foreground", text);
        d.put("ComboBox.selectionBackground", sel);
        d.put("ComboBox.selectionForeground", text);
        d.put("ComboBox.border", new RoundedBorder(FIELD_BORDER, CONTROL, RADIUS * 2, new Insets(2, 6, 2, 2)));
        d.put("ComboBox.squareButton", Boolean.FALSE);
        d.put("ComboBox.padding", new Insets(0, 0, 0, 0));
        d.put("CheckBox.icon", new CheckIcon(false));
        d.put("RadioButton.icon", new CheckIcon(true));
        // A radio or tick box starts at its own left edge and is 22px tall, the
        // height of a field, so a row of either lines up with the controls beside it.
        d.put("RadioButton.margin", new javax.swing.plaf.InsetsUIResource(0, 0, 0, 0));
        d.put("CheckBox.margin", new javax.swing.plaf.InsetsUIResource(0, 0, 0, 0));
        d.put("RadioButton.border", new javax.swing.plaf.BorderUIResource.EmptyBorderUIResource(3, 0, 3, 0));
        d.put("CheckBox.border", new javax.swing.plaf.BorderUIResource.EmptyBorderUIResource(3, 0, 3, 0));
        d.put("CheckBox.foreground", text);
        d.put("RadioButton.foreground", text);

        // Scrollbars: thin, no arrow buttons.
        d.put("ScrollBarUI", FlatScrollBarUI.class.getName());
        d.put("ScrollBar.width", SCROLLBAR_WIDTH);
        d.put("ScrollBar.background", bg);
        d.put("ScrollBar.track", bg);

        // Tables and trees
        d.put("TableUI", opensuite.ui.theme.FlatTableUI.class.getName());
        d.put("Table.background", content);
        d.put("Table.foreground", text);
        d.put("Table.gridColor", border);
        d.put("Table.selectionBackground", sel);
        d.put("Table.selectionForeground", text);
        // Zebra striping (Settings > Display > Table appearance), on by default as
        // every standard cell renderer honours this colour.
        boolean zebra = true;
        try { zebra = !"off".equals(java.util.prefs.Preferences.userRoot().node("opensuite.v1").get("ui.zebra", "on")); }
        catch (Exception ignored) {}
        if (zebra) d.put("Table.alternateRowColor", new ColorUIResource(ACCENT_FAINT));
        // Cells share the header's left padding, so a column's title and values line up.
        d.put("Table.focusCellHighlightBorder", BorderFactory.createEmptyBorder(1, 4, 1, 4));
        d.put("Table.cellNoFocusBorder", BorderFactory.createEmptyBorder(1, 4, 1, 4));
        d.put("Table.focusSelectedCellHighlightBorder", BorderFactory.createEmptyBorder(1, 4, 1, 4));
        // The sort mark is a thin chevron beside the title, not a filled triangle.
        boolean usual = APP_FONT_SIZE > DEFAULT_FONT_SIZE;
        d.put("Table.ascendingSortIcon", usual ? Glyphs.sortMark(TEXT, true) : Glyphs.chevron(12, TEXT, 2, 1.2f));
        d.put("Table.descendingSortIcon", usual ? Glyphs.sortMark(TEXT, false) : Glyphs.chevron(12, TEXT, 1, 1.2f));
        d.put("TableHeader.background", new ColorUIResource(HEADER));
        d.put("TableHeader.foreground", text);
        d.put("TableHeader.cellBorder", BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 1, BORDER),
                // At the usual 13px a title stands 1px lower in its 25px than at the fallback size.
                APP_FONT_SIZE > DEFAULT_FONT_SIZE ? BorderFactory.createEmptyBorder(5, 3, 3, 2) : BorderFactory.createEmptyBorder(4, 3, 4, 2)));
        d.put("TableHeader.font", new FontUIResource(TABLE_HEADER_FONT));
        d.put("Tree.background", content);
        d.put("Tree.selectionBackground", sel);
        d.put("Tree.selectionForeground", text);
        d.put("Tree.selectionBorderColor", sel);
        d.put("Tree.rowHeight", 20);
        d.put("Tree.expandedIcon", Glyphs.chevron(12, MUTED, 1));
        d.put("Tree.collapsedIcon", Glyphs.chevron(12, MUTED, 0));
        d.put("Tree.leftChildIndent", 10);
        d.put("Tree.rightChildIndent", 12);
        d.put("Tree.paintLines", Boolean.FALSE);
        d.put("Tree.lineTypeDashed", Boolean.FALSE);
        d.put("List.selectionBackground", sel);
        d.put("List.selectionForeground", text);

        // Split panes: a plain hairline divider.
        d.put("SplitPaneUI", FlatSplitPaneUI.class.getName());
        d.put("SplitPane.dividerSize", 1);
        d.put("SplitPaneDivider.border", BorderFactory.createEmptyBorder());
        d.put("SplitPane.border", BorderFactory.createEmptyBorder());
        d.put("SplitPane.background", bg);

        // Menus
        d.put("MenuBar.gradient", null);
        d.put("MenuBar.background", new ColorUIResource(CHROME));
        d.put("MenuBar.border", BorderFactory.createMatteBorder(0, 0, 1, 0, BORDER));
        d.put("MenuUI", FlatMenuUI.class.getName());
        d.put("Menu.background", bg);
        d.put("Menu.foreground", text);
        d.put("Menu.selectionBackground", sel);
        d.put("Menu.selectionForeground", text);
        d.put("Menu.border", new MenuBorder());
        // Menu rows: 22px tall with a 28px gutter, shortcuts in the text colour
        // joined by a plus, and a thin chevron on rows that open a submenu.
        for (String k : new String[]{"MenuItem", "CheckBoxMenuItem", "RadioButtonMenuItem", "Menu"}) {
            d.put(k + ".acceleratorForeground", text);
            d.put(k + ".acceleratorSelectionForeground", text);
            d.put(k + ".acceleratorDelimiter", "+");
            d.put(k + ".acceleratorFont", font);
            // Swing rounds a row's height up to an odd number unless told not to; the rows are 22px.
            d.put(k + ".evenHeight", Boolean.TRUE);
        }
        d.put("Menu.arrowIcon", new MenuChevron());
        d.put("MenuItem.background", bg);
        d.put("MenuItem.selectionBackground", sel);
        d.put("MenuItem.selectionForeground", text);
        d.put("MenuItem.border", BorderFactory.createEmptyBorder(3, 24, 3, 0));
        // A ticked row shows a bare tick in the gutter and its text on the same edge as every other row.
        d.put("CheckBoxMenuItem.border", BorderFactory.createEmptyBorder(3, 24, 3, 0));
        d.put("RadioButtonMenuItem.border", BorderFactory.createEmptyBorder(3, 24, 3, 0));
        d.put("PopupMenuSeparatorUI", MenuRule.class.getName());
        Untrusted.install(d);   // text from elsewhere is shown as written, never drawn as a page
        d.put("CheckBoxMenuItem.checkIcon", new MenuTick());
        d.put("RadioButtonMenuItem.checkIcon", new MenuTick());
        d.put("CheckBoxMenuItem.background", bg);
        d.put("RadioButtonMenuItem.background", bg);
        d.put("CheckBoxMenuItem.selectionBackground", sel);
        d.put("RadioButtonMenuItem.selectionBackground", sel);
        d.put("CheckBoxMenuItem.selectionForeground", text);
        d.put("RadioButtonMenuItem.selectionForeground", text);
        d.put("PopupMenu.background", bg);
        d.put("PopupMenu.border", BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER), BorderFactory.createEmptyBorder(3, 0, 3, 0)));
        d.put("Separator.foreground", border);
        d.put("Separator.background", bg);

        // Progress, tooltips, dialogs
        d.put("ProgressBarUI", "javax.swing.plaf.basic.BasicProgressBarUI");
        d.put("ProgressBar.foreground", new ColorUIResource(ACCENT));
        d.put("ProgressBar.background", new ColorUIResource(SURFACE_2));
        d.put("ProgressBar.selectionForeground", bg);
        d.put("ProgressBar.selectionBackground", text);
        d.put("ProgressBar.border", BorderFactory.createEmptyBorder());
        d.put("ToolTip.background", new ColorUIResource(TEXT));
        d.put("ToolTip.foreground", bg);
        d.put("ToolTip.border", BorderFactory.createEmptyBorder(5, 8, 5, 8));
        d.put("OptionPane.messageForeground", text);
        // Every message and question window alike: its content clear of the frame,
        // its buttons one size, together at the right with the answer that goes ahead last.
        d.put("OptionPane.border", BorderFactory.createEmptyBorder(Ui.em(14), Ui.em(16), Ui.em(12), Ui.em(16)));
        d.put("OptionPane.buttonAreaBorder", BorderFactory.createEmptyBorder(Ui.em(14), 0, 0, 0));
        d.put("OptionPane.buttonOrientation", SwingConstants.RIGHT);
        d.put("OptionPane.sameSizeButtons", Boolean.TRUE);
        d.put("OptionPane.buttonMinimumWidth", Ui.em(84));
        d.put("OptionPane.isYesLast", Boolean.TRUE);
        fitOptionWindows();
        d.put("OptionPane.informationIcon", new DialogIcon(DialogIcon.Kind.INFO));
        d.put("OptionPane.questionIcon", new DialogIcon(DialogIcon.Kind.QUESTION));
        d.put("OptionPane.warningIcon", new DialogIcon(DialogIcon.Kind.WARNING));
        d.put("OptionPane.errorIcon", new DialogIcon(DialogIcon.Kind.ERROR));
        d.put("TitledBorder.titleColor", text);
        d.put("TabbedPane.focus", new Color(0, 0, 0, 0));
    }

    /**
     * An HTML editor kit whose page colours follow the theme. A plain
     * {@code JEditorPane} renders HTML in black on white whatever the look and
     * feel says, which the dark theme cannot carry; every HTML pane (the
     * response render, advisories, issue definitions) takes this kit. A page
     * that brings its own styles still overrides these, as a render should.
     */
    public static javax.swing.text.html.HTMLEditorKit htmlKit() {
        javax.swing.text.html.HTMLEditorKit kit = new InstanceStyleHtmlKit();
        javax.swing.text.html.StyleSheet ss = new javax.swing.text.html.StyleSheet();
        ss.addStyleSheet(kit.getStyleSheet());
        applyHtmlRules(ss);
        kit.setStyleSheet(ss);
        return kit;
    }

    /**
     * An {@code HTMLEditorKit} whose {@link StyleSheet} lives per instance instead of
     * overwriting Swing's JVM-wide {@code DEFAULT_STYLES_KEY} shared with {@code BasicHTML}
     * ({@code JLabel("<html>...")} links).
     */
    private static final class InstanceStyleHtmlKit extends javax.swing.text.html.HTMLEditorKit {
        private javax.swing.text.html.StyleSheet styleSheet;
        @Override public javax.swing.text.html.StyleSheet getStyleSheet() {
            return styleSheet != null ? styleSheet : super.getStyleSheet();
        }
        @Override public void setStyleSheet(javax.swing.text.html.StyleSheet s) {
            this.styleSheet = s;
        }
    }

    /** Applies the active theme's base HTML stylesheet rules (body, links, pre/code) to {@code ss}. */
    public static void applyHtmlRules(javax.swing.text.html.StyleSheet ss) {
        if (ss == null) return;
        ss.addRule(String.format("body { color: #%06X; background-color: #%06X; font-family: sans-serif; }",
                TEXT.getRGB() & 0xFFFFFF, BG.getRGB() & 0xFFFFFF));
        ss.addRule(String.format("a { color: #%06X; }", ACCENT.getRGB() & 0xFFFFFF));
        ss.addRule(String.format("pre, code { color: #%06X; }", TEXT.getRGB() & 0xFFFFFF));
    }

    /** A rounded hairline border for cards and grouped content. */
    public static Border cardBorder() {
        return new RoundedBorder(BORDER, null, RADIUS + 2, new Insets(10, 12, 10, 12));
    }

    /** Mark a button as the panel's primary action: filled with the accent. */
    public static <B extends AbstractButton> B primary(B b) {
        b.putClientProperty(PRIMARY, Boolean.TRUE);
        return b;
    }

    /**
     * Padding of a menu title. On the menu bar it is a compact label; inside a
     * popup (a row that opens a submenu) it takes the same gutter and height as
     * an ordinary item, so every row of a menu starts on one edge.
     */
    /** Distinguishes top-level menu-bar titles (CHROME) from submenu rows inside popups (BG). */
    public static final class FlatMenuUI extends javax.swing.plaf.basic.BasicMenuUI {
        public static javax.swing.plaf.ComponentUI createUI(JComponent c) { return new FlatMenuUI(); }
        @Override protected void paintBackground(Graphics g, JMenuItem menuItem, Color bgColor) {
            Color old = g.getColor();
            ButtonModel m = menuItem.getModel();
            if (m.isArmed() || (menuItem instanceof JMenu && m.isSelected())) {
                g.setColor(ACCENT_LIGHT);
            } else if (menuItem instanceof JMenu jm && jm.isTopLevelMenu()) {
                g.setColor(CHROME);
            } else {
                g.setColor(BG);
            }
            g.fillRect(0, 0, menuItem.getWidth(), menuItem.getHeight());
            g.setColor(old);
        }
    }

    /** The rule between groups of menu rows: one pixel, with no space of its own. */
    public static final class MenuRule extends javax.swing.plaf.basic.BasicPopupMenuSeparatorUI {
        public static javax.swing.plaf.ComponentUI createUI(JComponent c) { return new MenuRule(); }
        @Override public Dimension getPreferredSize(JComponent c) { return new Dimension(0, 1); }
        @Override public void paint(Graphics g, JComponent c) {
            g.setColor(BORDER);
            g.fillRect(0, 0, c.getWidth(), 1);
        }
    }

    /** The chevron on a row that opens a submenu: 6 by 10, standing 7px in from the menu's right edge. */
    private static final class MenuChevron implements Icon, javax.swing.plaf.UIResource {
        @Override public int getIconWidth() { return 11; }
        @Override public int getIconHeight() { return 10; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.setColor(c.isEnabled() ? TEXT : MUTED);
            g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER));
            java.awt.geom.Path2D.Float p = new java.awt.geom.Path2D.Float();
            p.moveTo(x + 4.8f, y + 0.6f);
            p.lineTo(x + 9.4f, y + 5f);
            p.lineTo(x + 4.8f, y + 9.4f);
            g2.draw(p);
            g2.dispose();
        }
    }

    /** The mark on a ticked menu row: no box, drawn in the gutter to the left of where the icon would sit. */
    private static final class MenuTick implements Icon, javax.swing.plaf.UIResource {
        @Override public int getIconWidth() { return 0; }
        @Override public int getIconHeight() { return 9; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            if (!(c instanceof AbstractButton b) || !b.isSelected()) return;
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.setColor(c.isEnabled() ? TEXT : MUTED);
            g2.setStroke(new BasicStroke(1.9f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER));
            int left = x - 18, top = y;
            java.awt.geom.Path2D.Float tick = new java.awt.geom.Path2D.Float();
            tick.moveTo(left + 0.8f, top + 4.6f);
            tick.lineTo(left + 3.6f, top + 7.6f);
            tick.lineTo(left + 9.2f, top + 0.8f);
            g2.draw(tick);
            g2.dispose();
        }
    }

    private static final class MenuBorder extends javax.swing.border.AbstractBorder implements javax.swing.plaf.UIResource {
        @Override public Insets getBorderInsets(Component c, Insets in) {
            boolean top = !(c instanceof JMenu m) || m.isTopLevelMenu();
            // In the title bar a menu's name is lit over the bar's whole height.
            boolean inTitle = top && SwingUtilities.getAncestorOfClass(TitleBar.class, c) != null;
            if (inTitle) in.set(9, 8, 9, 8); else if (top) in.set(4, 8, 4, 8); else in.set(3, 24, 3, 0);
            return in;
        }
        @Override public Insets getBorderInsets(Component c) { return getBorderInsets(c, new Insets(0, 0, 0, 0)); }
    }

    /** The base colours the look and feel falls back to for anything not styled here. */
    private static final class Palette extends DefaultMetalTheme {
        private final ColorUIResource p1 = new ColorUIResource(ACCENT_DARK);
        private final ColorUIResource p2 = new ColorUIResource(ACCENT);
        private final ColorUIResource p3 = new ColorUIResource(ACCENT_LIGHT);
        private final ColorUIResource s1 = new ColorUIResource(BORDER);
        private final ColorUIResource s2 = new ColorUIResource(SURFACE_2);
        private final ColorUIResource s3 = new ColorUIResource(BG);
        private final ColorUIResource black = new ColorUIResource(TEXT);
        private final FontUIResource font = new FontUIResource(FONT);
        @Override public String getName() { return "Axiom Suite"; }
        @Override protected ColorUIResource getPrimary1() { return p1; }
        @Override protected ColorUIResource getPrimary2() { return p2; }
        @Override protected ColorUIResource getPrimary3() { return p3; }
        @Override protected ColorUIResource getSecondary1() { return s1; }
        @Override protected ColorUIResource getSecondary2() { return s2; }
        @Override protected ColorUIResource getSecondary3() { return s3; }
        @Override protected ColorUIResource getBlack() { return black; }
        @Override protected ColorUIResource getWhite() { return dark ? s3 : new ColorUIResource(Color.WHITE); }
        @Override public ColorUIResource getControlHighlight() { return dark ? s1 : super.getControlHighlight(); }
        @Override public ColorUIResource getPrimaryControlHighlight() { return dark ? s1 : super.getPrimaryControlHighlight(); }
        @Override public ColorUIResource getSeparatorForeground() { return s1; }
        @Override public ColorUIResource getSeparatorBackground() { return s3; }
        @Override public FontUIResource getControlTextFont() { return font; }
        @Override public FontUIResource getSystemTextFont() { return font; }
        @Override public FontUIResource getUserTextFont() { return font; }
        @Override public FontUIResource getMenuTextFont() { return font; }
        @Override public FontUIResource getWindowTitleFont() { return font; }
        @Override public FontUIResource getSubTextFont() { return font; }
    }

    private static boolean fittingOptionWindows;

    private static void raise(Dialog d) {
        if (!d.isShowing()) return;
        d.toFront();
        d.requestFocus();
    }

    /** Bring forward the waiting question that holds {@code w} up, if there is one. */
    private static void raiseQuestionsOver(Window w) {
        for (Window o : Window.getWindows()) {
            if (!(o instanceof Dialog d) || !d.isModal() || !d.isShowing()) continue;
            // The question belongs to this window, or to one this window belongs to.
            for (Window up = d.getOwner(); up != null; up = up.getOwner()) {
                if (up == w) { raise(d); return; }
            }
        }
    }

    /**
     * Give every message and question window the room its content asks for.
     * A window is sized before the desktop adds its title bar, and on many Linux
     * desktops the bar then comes out of the content, leaving it a bar's height
     * short. A form laid out on a grid answers any shortfall by dropping every
     * input to its smallest size, a few pixels wide. Once the window is open
     * its real room is known, so it is grown by whatever is missing.
     */
    private static synchronized void fitOptionWindows() {
        if (fittingOptionWindows || GraphicsEnvironment.isHeadless()) return;
        fittingOptionWindows = true;
        // A question that waits for an answer must be seen. Some desktops open it
        // under the window it belongs to, or let that window be raised over it,
        // and the window then takes no clicks and looks frozen. So a question is
        // brought to the front when it opens, and again whenever a window it is
        // holding up is clicked or comes forward.
        Toolkit.getDefaultToolkit().addAWTEventListener(ev -> {
            int id = ev.getID();
            if (id == java.awt.event.WindowEvent.WINDOW_OPENED && ev.getSource() instanceof Dialog d && d.isModal()) {
                SwingUtilities.invokeLater(() -> raise(d));
            } else if ((id == java.awt.event.WindowEvent.WINDOW_ACTIVATED || id == java.awt.event.WindowEvent.WINDOW_GAINED_FOCUS)
                    && ev.getSource() instanceof Window w && !(w instanceof Dialog dd && dd.isModal())) {
                SwingUtilities.invokeLater(() -> raiseQuestionsOver(w));
            }
        }, AWTEvent.WINDOW_EVENT_MASK | AWTEvent.WINDOW_FOCUS_EVENT_MASK);
        Toolkit.getDefaultToolkit().addAWTEventListener(ev -> {
            if (ev.getID() != java.awt.event.WindowEvent.WINDOW_OPENED || !(ev.getSource() instanceof JDialog dlg)) return;
            Container content = dlg.getContentPane();
            if (content.getComponentCount() == 0 || !(content.getComponent(0) instanceof JOptionPane)) return;
            SwingUtilities.invokeLater(() -> {
                if (!dlg.isShowing()) return;
                Dimension want = content.getPreferredSize(), has = content.getSize();
                int dw = Math.max(0, want.width - has.width), dh = Math.max(0, want.height - has.height);
                if (dw == 0 && dh == 0) return;
                dlg.setSize(dlg.getWidth() + dw, dlg.getHeight() + dh);
                dlg.validate();
            });
        }, AWTEvent.WINDOW_EVENT_MASK);
        // Every window of the application carries its icon. One opened without
        // any would show the desktop's own placeholder in its title bar.
        Toolkit.getDefaultToolkit().addAWTEventListener(ev -> {
            if (ev.getID() != java.awt.event.WindowEvent.WINDOW_OPENED) return;
            if (!(ev.getSource() instanceof Window w) || !(w instanceof Frame || w instanceof Dialog)) return;
            if (w.getIconImages().isEmpty()) w.setIconImages(AppIcon.images());
        }, AWTEvent.WINDOW_EVENT_MASK);
    }
}
