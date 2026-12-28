package opensuite.ui;

import java.awt.Color;
import java.awt.Font;
import java.awt.GraphicsEnvironment;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Versioned, immutable, data-only appearance profile for Axiom-Suite.
 *
 * <p>Holds validated {@code #RRGGBB} theme tokens plus bounded typography,
 * component dimensions, and interface density preferences. Schema v1 color-only
 * profiles deterministically migrate to schema v2 with inherited defaults.
 * Never carries executable code or non-appearance settings.
 */
public final class ThemeProfile {

    public static final int SCHEMA_VERSION = 2;

    public enum BaseMode { LIGHT, DARK, CUSTOM }
    public enum FontWeight { PLAIN, MEDIUM, BOLD }
    public enum Density { COMPACT, DEFAULT, COMFORTABLE, CUSTOM }

    // Allowlisted typography & component dimension property names (prefixed style.* in properties files).
    public static final String S_APP_FONT_FAMILY          = "appFontFamily";
    public static final String S_APP_FONT_SIZE            = "appFontSize";
    public static final String S_APP_FONT_WEIGHT          = "appFontWeight";
    public static final String S_EDITOR_FONT_FAMILY       = "editorFontFamily";
    public static final String S_EDITOR_FONT_SIZE         = "editorFontSize";
    public static final String S_EDITOR_LINE_SPACING      = "editorLineSpacing";
    public static final String S_EDITOR_PADDING           = "editorPadding";
    public static final String S_INSPECTOR_FONT_SIZE      = "inspectorFontSize";
    public static final String S_TABLE_HEADER_FONT_SIZE   = "tableHeaderFontSize";
    public static final String S_TABLE_HEADER_BOLD        = "tableHeaderBold";
    public static final String S_DENSITY                  = "density";
    public static final String S_TABLE_ROW_HEIGHT         = "tableRowHeight";
    public static final String S_TABLE_HEADER_HEIGHT      = "tableHeaderHeight";
    public static final String S_TABLE_SHOW_GRID          = "tableShowGrid";
    public static final String S_TAB_HEIGHT               = "tabHeight";
    public static final String S_TAB_PADDING              = "tabPadding";
    public static final String S_TAB_INDICATOR_THICKNESS  = "tabIndicatorThickness";
    public static final String S_BUTTON_HEIGHT            = "buttonHeight";
    public static final String S_BUTTON_CORNER_RADIUS     = "buttonCornerRadius";
    public static final String S_BUTTON_BORDER_THICKNESS  = "buttonBorderThickness";
    public static final String S_SCROLLBAR_WIDTH          = "scrollbarWidth";
    public static final String S_INSPECTOR_SPACING        = "inspectorSpacing";
    public static final String S_COMPONENT_PADDING        = "componentPadding";

    public static final Set<String> ALLOWED_STYLE_KEYS = Set.of(
            S_APP_FONT_FAMILY, S_APP_FONT_SIZE, S_APP_FONT_WEIGHT,
            S_EDITOR_FONT_FAMILY, S_EDITOR_FONT_SIZE, S_EDITOR_LINE_SPACING, S_EDITOR_PADDING,
            S_INSPECTOR_FONT_SIZE, S_TABLE_HEADER_FONT_SIZE, S_TABLE_HEADER_BOLD,
            S_DENSITY, S_TABLE_ROW_HEIGHT, S_TABLE_HEADER_HEIGHT, S_TABLE_SHOW_GRID,
            S_TAB_HEIGHT, S_TAB_PADDING, S_TAB_INDICATOR_THICKNESS,
            S_BUTTON_HEIGHT, S_BUTTON_CORNER_RADIUS, S_BUTTON_BORDER_THICKNESS,
            S_SCROLLBAR_WIDTH, S_INSPECTOR_SPACING, S_COMPONENT_PADDING
    );

    private static final Pattern HEX_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    // Allowlisted appearance token names.
    public static final String T_BG                 = "bg";
    public static final String T_CONTENT            = "content";
    public static final String T_CHROME             = "chrome";
    public static final String T_CARD               = "card";
    public static final String T_HEADER             = "header";
    public static final String T_FIELD              = "field";
    public static final String T_FIELD_BG           = "fieldBg";
    public static final String T_SURFACE            = "surface";
    public static final String T_SURFACE_2          = "surface2";
    public static final String T_SURFACE_3          = "surface3";
    public static final String T_BORDER             = "border";
    public static final String T_FIELD_BORDER       = "fieldBorder";
    public static final String T_BUTTON_BORDER      = "buttonBorder";
    public static final String T_TOGGLE_OFF         = "toggleOff";
    public static final String T_SCROLL_THUMB       = "scrollThumb";
    public static final String T_SCROLL_THUMB_HOVER = "scrollThumbHover";
    public static final String T_SEGMENT_OFF        = "segmentOff";
    public static final String T_TEXT               = "text";
    public static final String T_MUTED              = "muted";
    public static final String T_DISABLED_TEXT      = "disabledText";
    public static final String T_TAB_TEXT           = "tabText";
    public static final String T_TAB_TEXT_ON        = "tabTextOn";
    public static final String T_ICON               = "icon";
    public static final String T_ACCENT             = "accent";
    public static final String T_ACCENT_DARK        = "accentDark";
    public static final String T_ACCENT_BRIGHT      = "accentBright";
    public static final String T_ON_ACCENT          = "onAccent";
    public static final String T_ACCENT_LIGHT       = "accentLight";
    public static final String T_ACCENT_FAINT       = "accentFaint";
    public static final String T_CONTROL            = "control";
    public static final String T_CONTROL_TINT       = "controlTint";
    public static final String T_OK                 = "ok";
    public static final String T_ERROR_RED          = "errorRed";
    public static final String T_CODE_NAME          = "codeName";
    public static final String T_CODE_TEXT          = "codeText";
    public static final String T_CODE_PARAM         = "codeParam";
    public static final String T_CODE_VALUE         = "codeValue";
    public static final String T_CODE_TAG           = "codeTag";
    public static final String T_CODE_COMMENT       = "codeComment";
    public static final String T_CODE_START         = "codeStart";
    public static final String T_CODE_KEY           = "codeKey";
    public static final String T_CODE_STRING        = "codeString";
    public static final String T_CODE_NUMBER        = "codeNumber";
    public static final String T_HIGHLIGHT          = "highlight";
    public static final String T_CURRENT_LINE       = "currentLine";
    public static final String T_HEX_OFFSET         = "hexOffset";
    public static final String T_HEX_ASCII          = "hexAscii";
    public static final String T_DIFF_DELETED       = "diffDeleted";
    public static final String T_DIFF_ADDED         = "diffAdded";
    public static final String T_DIFF_MODIFIED      = "diffModified";
    public static final String T_SEV_HIGH           = "sevHigh";
    public static final String T_SEV_MEDIUM         = "sevMedium";
    public static final String T_SEV_LOW            = "sevLow";
    public static final String T_SEV_INFO           = "sevInfo";

    /** Eight organized categories exposing all 54 theme tokens. */
    public static final String CAT_SURFACES   = "General surfaces";
    public static final String CAT_NAV        = "Navigation and tabs";
    public static final String CAT_CONTROLS   = "Buttons and controls";
    public static final String CAT_TEXT       = "Text and icons";
    public static final String CAT_TABLES     = "Tables and selection";
    public static final String CAT_SYNTAX     = "HTTP syntax highlighting";
    public static final String CAT_HEX_DIFF   = "Hex editor and comparisons";
    public static final String CAT_SEVERITY   = "Security severity colors";

    public static final java.util.List<String> CATEGORIES = java.util.List.of(
            CAT_SURFACES, CAT_NAV, CAT_CONTROLS, CAT_TEXT,
            CAT_TABLES, CAT_SYNTAX, CAT_HEX_DIFF, CAT_SEVERITY);

    public record TokenMeta(String token, String label, String category, String description) {}

    private static final java.util.List<TokenMeta> TOKEN_CATALOG;
    private static final Set<String> ALLOWED_TOKENS;
    static {
        java.util.List<TokenMeta> list = new java.util.ArrayList<>();
        // 1. General surfaces (10)
        list.add(new TokenMeta(T_BG,       "Window background",  CAT_SURFACES, "Main windows and dialogs"));
        list.add(new TokenMeta(T_CONTENT,  "Content canvas",     CAT_SURFACES, "Editor, table, tree and primary content panes"));
        list.add(new TokenMeta(T_CHROME,   "Window chrome",      CAT_SURFACES, "Menu bar and bottom status bar surface"));
        list.add(new TokenMeta(T_CARD,     "Dashboard card",     CAT_SURFACES, "Raised task cards on the Dashboard"));
        list.add(new TokenMeta(T_HEADER,   "Table header",       CAT_SURFACES, "Column header bar on tables"));
        list.add(new TokenMeta(T_FIELD,    "Read-only field",    CAT_SURFACES, "Inactive or display-only input surface"));
        list.add(new TokenMeta(T_FIELD_BG, "Editable field",     CAT_SURFACES, "Text input and combo box fill"));
        list.add(new TokenMeta(T_SURFACE,  "Secondary surface",  CAT_SURFACES, "Subtle toolbar buttons and raised strips"));
        list.add(new TokenMeta(T_SURFACE_2,"Hover surface",      CAT_SURFACES, "Hovered control and progress track surface"));
        list.add(new TokenMeta(T_SURFACE_3,"Active surface",     CAT_SURFACES, "Pressed control and gauge track surface"));

        // 2. Navigation and tabs (5)
        list.add(new TokenMeta(T_TAB_TEXT,    "Inactive tab text", CAT_NAV, "Label text on unselected tool and view tabs"));
        list.add(new TokenMeta(T_TAB_TEXT_ON, "Active tab text",   CAT_NAV, "Emphasized text for selected tabs and headings"));
        list.add(new TokenMeta(T_SEGMENT_OFF, "Unselected segment",CAT_NAV, "Inactive segment in view switchers"));
        list.add(new TokenMeta(T_CONTROL_TINT,"Selection card tint",CAT_NAV,"Selected task card fill and subtle highlight tint"));
        list.add(new TokenMeta(T_BORDER,      "Hairline border",   CAT_NAV, "Dividers, grid hairlines and panel separators"));

        // 3. Buttons and controls (10)
        list.add(new TokenMeta(T_ACCENT,           "Primary accent",      CAT_CONTROLS, "Active tab underline, links and primary brand color"));
        list.add(new TokenMeta(T_ACCENT_DARK,      "Accent pressed",      CAT_CONTROLS, "Pressed primary button and darkened accent"));
        list.add(new TokenMeta(T_ACCENT_BRIGHT,    "Accent hover",        CAT_CONTROLS, "Hover accent highlight and light accent line"));
        list.add(new TokenMeta(T_ON_ACCENT,        "Text on accent",      CAT_CONTROLS, "Foreground text and glyphs over accent fills"));
        list.add(new TokenMeta(T_CONTROL,          "Control fill",        CAT_CONTROLS, "Checked boxes, active switches and active pills"));
        list.add(new TokenMeta(T_TOGGLE_OFF,       "Switch off track",    CAT_CONTROLS, "Background track of disabled toggle switches"));
        list.add(new TokenMeta(T_FIELD_BORDER,     "Input border",        CAT_CONTROLS, "Outline of text fields and dropdown controls"));
        list.add(new TokenMeta(T_BUTTON_BORDER,    "Button border",       CAT_CONTROLS, "Outline of standard secondary buttons"));
        list.add(new TokenMeta(T_SCROLL_THUMB,     "Scrollbar thumb",     CAT_CONTROLS, "Resting scrollbar thumb fill"));
        list.add(new TokenMeta(T_SCROLL_THUMB_HOVER,"Scrollbar hover",    CAT_CONTROLS, "Hovered or dragged scrollbar thumb fill"));

        // 4. Text and icons (6)
        list.add(new TokenMeta(T_TEXT,          "Primary text",   CAT_TEXT, "Body copy, form labels, and table cell text"));
        list.add(new TokenMeta(T_MUTED,         "Muted text",     CAT_TEXT, "Secondary hints, captions and status notes"));
        list.add(new TokenMeta(T_DISABLED_TEXT, "Disabled text",  CAT_TEXT, "Unavailable menu items and disabled controls"));
        list.add(new TokenMeta(T_ICON,          "Icon stroke",    CAT_TEXT, "Neutral toolbar and status icons"));
        list.add(new TokenMeta(T_OK,            "Success state",  CAT_TEXT, "Running status indicators and finished bars"));
        list.add(new TokenMeta(T_ERROR_RED,     "Error state",    CAT_TEXT, "Validation errors and alert emphasis"));

        // 5. Tables and selection (4)
        list.add(new TokenMeta(T_ACCENT_LIGHT, "Row & text selection", CAT_TABLES, "Selected rows in tables/trees and text selection"));
        list.add(new TokenMeta(T_ACCENT_FAINT, "Zebra row stripe",     CAT_TABLES, "Alternating subtle row tint in data tables"));
        list.add(new TokenMeta(T_HIGHLIGHT,    "Search match highlight",CAT_TABLES,"Editor find-in-page match background"));
        list.add(new TokenMeta(T_CURRENT_LINE, "Active line band",     CAT_TABLES, "Background band behind editor caret line"));

        // 6. HTTP syntax highlighting (10)
        list.add(new TokenMeta(T_CODE_NAME,    "HTTP header name",   CAT_SYNTAX, "Header field names (e.g. Host, Authorization)"));
        list.add(new TokenMeta(T_CODE_TEXT,    "Plain message text", CAT_SYNTAX, "Default body text and header separators"));
        list.add(new TokenMeta(T_CODE_PARAM,   "Parameter / attr name",CAT_SYNTAX,"Query, cookie and HTML attribute names"));
        list.add(new TokenMeta(T_CODE_VALUE,   "Parameter / attr value",CAT_SYNTAX,"Query, cookie and HTML attribute values"));
        list.add(new TokenMeta(T_CODE_TAG,     "Markup tag",         CAT_SYNTAX, "HTML and XML element tags"));
        list.add(new TokenMeta(T_CODE_COMMENT, "Comment / doctype",  CAT_SYNTAX, "Comments and markup declarations"));
        list.add(new TokenMeta(T_CODE_START,   "HTTP start line",    CAT_SYNTAX, "Request method, path, and HTTP status line"));
        list.add(new TokenMeta(T_CODE_KEY,     "JSON object key",    CAT_SYNTAX, "Quoted property names in JSON payloads"));
        list.add(new TokenMeta(T_CODE_STRING,  "JSON string value",  CAT_SYNTAX, "String literals in structured bodies"));
        list.add(new TokenMeta(T_CODE_NUMBER,  "JSON number / bool", CAT_SYNTAX, "Numeric, boolean, and null literals"));

        // 7. Hex editor and comparisons (5)
        list.add(new TokenMeta(T_HEX_OFFSET,   "Hex offset gutter",  CAT_HEX_DIFF, "Byte offset addresses in the Hex view"));
        list.add(new TokenMeta(T_HEX_ASCII,    "Hex ASCII column",   CAT_HEX_DIFF, "Decoded ASCII column in the Hex view"));
        list.add(new TokenMeta(T_DIFF_DELETED, "Comparer deleted",   CAT_HEX_DIFF, "Highlight for removed lines in Comparer"));
        list.add(new TokenMeta(T_DIFF_ADDED,   "Comparer added",     CAT_HEX_DIFF, "Highlight for added lines in Comparer"));
        list.add(new TokenMeta(T_DIFF_MODIFIED,"Comparer modified",  CAT_HEX_DIFF, "Highlight for modified lines in Comparer"));

        // 8. Security severity colors (4)
        list.add(new TokenMeta(T_SEV_HIGH,   "High severity badge",   CAT_SEVERITY, "High severity indicator (paired with glyph/text)"));
        list.add(new TokenMeta(T_SEV_MEDIUM, "Medium severity badge", CAT_SEVERITY, "Medium severity indicator (paired with glyph/text)"));
        list.add(new TokenMeta(T_SEV_LOW,    "Low severity badge",    CAT_SEVERITY, "Low severity indicator (paired with glyph/text)"));
        list.add(new TokenMeta(T_SEV_INFO,   "Info severity badge",   CAT_SEVERITY, "Informational indicator (paired with glyph/text)"));

        TOKEN_CATALOG = Collections.unmodifiableList(list);
        Set<String> s = new LinkedHashSet<>();
        for (TokenMeta tm : list) s.add(tm.token());
        ALLOWED_TOKENS = Collections.unmodifiableSet(s);
    }

    private static final int BASE_FONT_SIZE = resolveStartupFontSize();

    private static int resolveStartupFontSize() {
        try {
            return Math.max(9, Math.min(24, Theme.baseFontSize()));
        } catch (Throwable ignored) {
            return 11;
        }
    }

    public static int baselineFontSize() { return BASE_FONT_SIZE; }

    /** Enumerates available installed font families via Java GraphicsEnvironment, prepending logical families. */
    public static List<String> availableFontFamilies() {
        LinkedHashSet<String> set = new LinkedHashSet<>(List.of("Dialog", "SansSerif", "Serif", "Monospaced", "DialogInput"));
        try {
            String[] fams = GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames();
            if (fams != null) {
                for (String f : fams) {
                    if (f != null && !f.isBlank() && f.length() <= 80) set.add(f.strip());
                }
            }
        } catch (Throwable ignored) {}
        return List.copyOf(set);
    }

    /** Resolves {@code requested} against installed local/logical families, returning {@code fallback} when unavailable. */
    public static String resolveInstalledFontFamily(String requested, String fallback) {
        String safeFallback = (fallback == null || fallback.isBlank()) ? "Dialog" : fallback;
        if (requested == null || requested.isBlank()) return safeFallback;
        String clean = requested.strip();
        for (String avail : availableFontFamilies()) {
            if (avail.equalsIgnoreCase(clean)) return avail;
        }
        return safeFallback;
    }

    /** Validated immutable typography and component-dimension specification. */
    public static final class StyleSpec {
        private final String appFontFamily;
        private final int appFontSize;
        private final FontWeight appFontWeight;
        private final String editorFontFamily;
        private final int editorFontSize;
        private final double editorLineSpacing;
        private final int editorPadding;
        private final int inspectorFontSize;
        private final int tableHeaderFontSize;
        private final boolean tableHeaderBold;
        private final Density density;
        private final int tableRowHeight;
        private final int tableHeaderHeight;
        private final boolean tableShowGrid;
        private final int tabHeight;
        private final int tabPadding;
        private final int tabIndicatorThickness;
        private final int buttonHeight;
        private final int buttonCornerRadius;
        private final int buttonBorderThickness;
        private final int scrollbarWidth;
        private final int inspectorSpacing;
        private final int componentPadding;

        public StyleSpec(String appFontFamily, int appFontSize, FontWeight appFontWeight,
                         String editorFontFamily, int editorFontSize, double editorLineSpacing, int editorPadding,
                         int inspectorFontSize, int tableHeaderFontSize, boolean tableHeaderBold,
                         Density density, int tableRowHeight, int tableHeaderHeight, boolean tableShowGrid,
                         int tabHeight, int tabPadding, int tabIndicatorThickness,
                         int buttonHeight, int buttonCornerRadius, int buttonBorderThickness,
                         int scrollbarWidth, int inspectorSpacing, int componentPadding) {
            this.appFontFamily = validateFontName(appFontFamily, "Dialog");
            this.appFontSize = checkInt(appFontSize, 9, 24, S_APP_FONT_SIZE);
            this.appFontWeight = Objects.requireNonNull(appFontWeight, S_APP_FONT_WEIGHT);
            this.editorFontFamily = validateFontName(editorFontFamily, "Monospaced");
            this.editorFontSize = checkInt(editorFontSize, 8, 28, S_EDITOR_FONT_SIZE);
            this.editorLineSpacing = checkDouble(editorLineSpacing, 1.0, 2.0, S_EDITOR_LINE_SPACING);
            this.editorPadding = checkInt(editorPadding, 0, 24, S_EDITOR_PADDING);
            this.inspectorFontSize = checkInt(inspectorFontSize, 9, 22, S_INSPECTOR_FONT_SIZE);
            this.tableHeaderFontSize = checkInt(tableHeaderFontSize, 9, 22, S_TABLE_HEADER_FONT_SIZE);
            this.tableHeaderBold = tableHeaderBold;
            this.density = Objects.requireNonNull(density, S_DENSITY);
            this.tableRowHeight = checkInt(tableRowHeight, 14, 48, S_TABLE_ROW_HEIGHT);
            this.tableHeaderHeight = checkInt(tableHeaderHeight, 18, 48, S_TABLE_HEADER_HEIGHT);
            this.tableShowGrid = tableShowGrid;
            this.tabHeight = checkInt(tabHeight, 20, 48, S_TAB_HEIGHT);
            this.tabPadding = checkInt(tabPadding, 4, 32, S_TAB_PADDING);
            this.tabIndicatorThickness = checkInt(tabIndicatorThickness, 1, 6, S_TAB_INDICATOR_THICKNESS);
            this.buttonHeight = checkInt(buttonHeight, 18, 44, S_BUTTON_HEIGHT);
            this.buttonCornerRadius = checkInt(buttonCornerRadius, 0, 14, S_BUTTON_CORNER_RADIUS);
            this.buttonBorderThickness = checkInt(buttonBorderThickness, 0, 4, S_BUTTON_BORDER_THICKNESS);
            this.scrollbarWidth = checkInt(scrollbarWidth, 6, 20, S_SCROLLBAR_WIDTH);
            this.inspectorSpacing = checkInt(inspectorSpacing, 0, 24, S_INSPECTOR_SPACING);
            this.componentPadding = checkInt(componentPadding, 2, 20, S_COMPONENT_PADDING);
        }

        public static StyleSpec defaults() {
            return forDensity(Density.DEFAULT);
        }

        public static StyleSpec forDensity(Density d) {
            Density safe = (d == null || d == Density.CUSTOM) ? Density.DEFAULT : d;
            return switch (safe) {
                case COMPACT -> new StyleSpec(
                        "Dialog", BASE_FONT_SIZE, FontWeight.PLAIN,
                        "Monospaced", BASE_FONT_SIZE, 1.0, 3,
                        BASE_FONT_SIZE, BASE_FONT_SIZE, false,
                        Density.COMPACT, 16, 22, false,
                        26, 10, 2,
                        20, 3, 1,
                        8, 4, 3);
                case COMFORTABLE -> new StyleSpec(
                        "Dialog", BASE_FONT_SIZE, FontWeight.PLAIN,
                        "Monospaced", BASE_FONT_SIZE, 1.1, 7,
                        BASE_FONT_SIZE, BASE_FONT_SIZE, false,
                        Density.COMFORTABLE, 26, 30, false,
                        38, 20, 4,
                        28, 6, 1,
                        12, 12, 9);
                default -> new StyleSpec(
                        "Dialog", BASE_FONT_SIZE, FontWeight.PLAIN,
                        "Monospaced", BASE_FONT_SIZE, 1.0, 4,
                        BASE_FONT_SIZE, BASE_FONT_SIZE, false,
                        Density.DEFAULT, BASE_FONT_SIZE + 7, BASE_FONT_SIZE > 11 ? 26 : 25, false,
                        BASE_FONT_SIZE + 21, 15, 3,
                        BASE_FONT_SIZE + 11, 4, 1,
                        10, 8, 6);
            };
        }

        public String appFontFamily() { return appFontFamily; }
        public int appFontSize() { return appFontSize; }
        public FontWeight appFontWeight() { return appFontWeight; }
        public String editorFontFamily() { return editorFontFamily; }
        public int editorFontSize() { return editorFontSize; }
        public double editorLineSpacing() { return editorLineSpacing; }
        public int editorPadding() { return editorPadding; }
        public int inspectorFontSize() { return inspectorFontSize; }
        public int tableHeaderFontSize() { return tableHeaderFontSize; }
        public boolean tableHeaderBold() { return tableHeaderBold; }
        public Density density() { return density; }
        public int tableRowHeight() { return tableRowHeight; }
        public int tableHeaderHeight() { return tableHeaderHeight; }
        public boolean tableShowGrid() { return tableShowGrid; }
        public int tabHeight() { return tabHeight; }
        public int tabPadding() { return tabPadding; }
        public int tabIndicatorThickness() { return tabIndicatorThickness; }
        public int buttonHeight() { return buttonHeight; }
        public int buttonCornerRadius() { return buttonCornerRadius; }
        public int buttonBorderThickness() { return buttonBorderThickness; }
        public int scrollbarWidth() { return scrollbarWidth; }
        public int inspectorSpacing() { return inspectorSpacing; }
        public int componentPadding() { return componentPadding; }

        public StyleSpec withDensityPreset(Density preset) {
            StyleSpec target = forDensity(preset);
            return new StyleSpec(
                    appFontFamily, appFontSize, appFontWeight,
                    editorFontFamily, editorFontSize, editorLineSpacing, editorPadding,
                    inspectorFontSize, tableHeaderFontSize, tableHeaderBold,
                    target.density, target.tableRowHeight, target.tableHeaderHeight, tableShowGrid,
                    target.tabHeight, target.tabPadding, target.tabIndicatorThickness,
                    target.buttonHeight, target.buttonCornerRadius, target.buttonBorderThickness,
                    target.scrollbarWidth, target.inspectorSpacing, target.componentPadding);
        }

        public Map<String, String> toMap() {
            Map<String, String> out = new LinkedHashMap<>();
            out.put(S_APP_FONT_FAMILY, appFontFamily);
            out.put(S_APP_FONT_SIZE, String.valueOf(appFontSize));
            out.put(S_APP_FONT_WEIGHT, appFontWeight.name());
            out.put(S_EDITOR_FONT_FAMILY, editorFontFamily);
            out.put(S_EDITOR_FONT_SIZE, String.valueOf(editorFontSize));
            out.put(S_EDITOR_LINE_SPACING, String.format(Locale.ROOT, "%.1f", editorLineSpacing));
            out.put(S_EDITOR_PADDING, String.valueOf(editorPadding));
            out.put(S_INSPECTOR_FONT_SIZE, String.valueOf(inspectorFontSize));
            out.put(S_TABLE_HEADER_FONT_SIZE, String.valueOf(tableHeaderFontSize));
            out.put(S_TABLE_HEADER_BOLD, String.valueOf(tableHeaderBold));
            out.put(S_DENSITY, density.name());
            out.put(S_TABLE_ROW_HEIGHT, String.valueOf(tableRowHeight));
            out.put(S_TABLE_HEADER_HEIGHT, String.valueOf(tableHeaderHeight));
            out.put(S_TABLE_SHOW_GRID, String.valueOf(tableShowGrid));
            out.put(S_TAB_HEIGHT, String.valueOf(tabHeight));
            out.put(S_TAB_PADDING, String.valueOf(tabPadding));
            out.put(S_TAB_INDICATOR_THICKNESS, String.valueOf(tabIndicatorThickness));
            out.put(S_BUTTON_HEIGHT, String.valueOf(buttonHeight));
            out.put(S_BUTTON_CORNER_RADIUS, String.valueOf(buttonCornerRadius));
            out.put(S_BUTTON_BORDER_THICKNESS, String.valueOf(buttonBorderThickness));
            out.put(S_SCROLLBAR_WIDTH, String.valueOf(scrollbarWidth));
            out.put(S_INSPECTOR_SPACING, String.valueOf(inspectorSpacing));
            out.put(S_COMPONENT_PADDING, String.valueOf(componentPadding));
            return Collections.unmodifiableMap(out);
        }

        public static StyleSpec validated(Map<String, String> overrides) {
            StyleSpec seed = defaults();
            if (overrides == null || overrides.isEmpty()) return seed;
            Map<String, String> m = new LinkedHashMap<>(seed.toMap());
            for (Map.Entry<String, String> e : overrides.entrySet()) {
                String k = e.getKey();
                if (k == null || !ALLOWED_STYLE_KEYS.contains(k)) {
                    throw new IllegalArgumentException("Unknown style property: " + k);
                }
                if (e.getValue() == null) throw new IllegalArgumentException("Null value for style property: " + k);
                m.put(k, e.getValue().strip());
            }
            return new StyleSpec(
                    m.get(S_APP_FONT_FAMILY),
                    parseInt(m.get(S_APP_FONT_SIZE), 9, 24, S_APP_FONT_SIZE),
                    parseEnum(FontWeight.class, m.get(S_APP_FONT_WEIGHT), S_APP_FONT_WEIGHT),
                    m.get(S_EDITOR_FONT_FAMILY),
                    parseInt(m.get(S_EDITOR_FONT_SIZE), 8, 28, S_EDITOR_FONT_SIZE),
                    parseDouble(m.get(S_EDITOR_LINE_SPACING), 1.0, 2.0, S_EDITOR_LINE_SPACING),
                    parseInt(m.get(S_EDITOR_PADDING), 0, 24, S_EDITOR_PADDING),
                    parseInt(m.get(S_INSPECTOR_FONT_SIZE), 9, 22, S_INSPECTOR_FONT_SIZE),
                    parseInt(m.get(S_TABLE_HEADER_FONT_SIZE), 9, 22, S_TABLE_HEADER_FONT_SIZE),
                    parseBool(m.get(S_TABLE_HEADER_BOLD), S_TABLE_HEADER_BOLD),
                    parseEnum(Density.class, m.get(S_DENSITY), S_DENSITY),
                    parseInt(m.get(S_TABLE_ROW_HEIGHT), 14, 48, S_TABLE_ROW_HEIGHT),
                    parseInt(m.get(S_TABLE_HEADER_HEIGHT), 18, 48, S_TABLE_HEADER_HEIGHT),
                    parseBool(m.get(S_TABLE_SHOW_GRID), S_TABLE_SHOW_GRID),
                    parseInt(m.get(S_TAB_HEIGHT), 20, 48, S_TAB_HEIGHT),
                    parseInt(m.get(S_TAB_PADDING), 4, 32, S_TAB_PADDING),
                    parseInt(m.get(S_TAB_INDICATOR_THICKNESS), 1, 6, S_TAB_INDICATOR_THICKNESS),
                    parseInt(m.get(S_BUTTON_HEIGHT), 18, 44, S_BUTTON_HEIGHT),
                    parseInt(m.get(S_BUTTON_CORNER_RADIUS), 0, 14, S_BUTTON_CORNER_RADIUS),
                    parseInt(m.get(S_BUTTON_BORDER_THICKNESS), 0, 4, S_BUTTON_BORDER_THICKNESS),
                    parseInt(m.get(S_SCROLLBAR_WIDTH), 6, 20, S_SCROLLBAR_WIDTH),
                    parseInt(m.get(S_INSPECTOR_SPACING), 0, 24, S_INSPECTOR_SPACING),
                    parseInt(m.get(S_COMPONENT_PADDING), 2, 20, S_COMPONENT_PADDING));
        }

        private static String validateFontName(String raw, String label) {
            if (raw == null || raw.isBlank() || raw.length() > 80) {
                throw new IllegalArgumentException("Invalid font family: " + raw + " (expected " + label + ")");
            }
            String s = raw.strip();
            for (int i = 0; i < s.length(); i++) {
                if (Character.isISOControl(s.charAt(i))) {
                    throw new IllegalArgumentException("Invalid control char in font family");
                }
            }
            return s;
        }

        private static int checkInt(int v, int min, int max, String name) {
            if (v < min || v > max) {
                throw new IllegalArgumentException(name + " out of range [" + min + ".." + max + "]: " + v);
            }
            return v;
        }

        private static double checkDouble(double v, double min, double max, String name) {
            if (Double.isNaN(v) || Double.isInfinite(v) || v < min || v > max) {
                throw new IllegalArgumentException(name + " out of range [" + min + ".." + max + "]: " + v);
            }
            return Math.round(v * 10.0) / 10.0;
        }

        private static int parseInt(String raw, int min, int max, String name) {
            try { return checkInt(Integer.parseInt(raw), min, max, name); }
            catch (NumberFormatException ex) { throw new IllegalArgumentException("Invalid integer for " + name + ": " + raw); }
        }

        private static double parseDouble(String raw, double min, double max, String name) {
            try { return checkDouble(Double.parseDouble(raw), min, max, name); }
            catch (NumberFormatException ex) { throw new IllegalArgumentException("Invalid decimal for " + name + ": " + raw); }
        }

        private static boolean parseBool(String raw, String name) {
            if ("true".equalsIgnoreCase(raw)) return true;
            if ("false".equalsIgnoreCase(raw)) return false;
            throw new IllegalArgumentException("Invalid boolean for " + name + ": " + raw);
        }

        private static <E extends Enum<E>> E parseEnum(Class<E> cls, String raw, String name) {
            try { return Enum.valueOf(cls, raw.toUpperCase(Locale.ROOT)); }
            catch (Exception ex) { throw new IllegalArgumentException("Invalid enum for " + name + ": " + raw); }
        }

        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof StyleSpec s)) return false;
            return appFontSize == s.appFontSize && editorFontSize == s.editorFontSize
                    && Double.compare(s.editorLineSpacing, editorLineSpacing) == 0
                    && editorPadding == s.editorPadding && inspectorFontSize == s.inspectorFontSize
                    && tableHeaderFontSize == s.tableHeaderFontSize && tableHeaderBold == s.tableHeaderBold
                    && tableRowHeight == s.tableRowHeight && tableHeaderHeight == s.tableHeaderHeight
                    && tableShowGrid == s.tableShowGrid && tabHeight == s.tabHeight
                    && tabPadding == s.tabPadding && tabIndicatorThickness == s.tabIndicatorThickness
                    && buttonHeight == s.buttonHeight && buttonCornerRadius == s.buttonCornerRadius
                    && buttonBorderThickness == s.buttonBorderThickness && scrollbarWidth == s.scrollbarWidth
                    && inspectorSpacing == s.inspectorSpacing && componentPadding == s.componentPadding
                    && appFontWeight == s.appFontWeight && density == s.density
                    && appFontFamily.equals(s.appFontFamily) && editorFontFamily.equals(s.editorFontFamily);
        }

        @Override public int hashCode() { return toMap().hashCode(); }
    }

    public static final String DRACULA_NOCTURNE_ID = "dracula-nocturne";
    public static final String V1_DEFAULT_ID = "slate-teal-v1";

    private static final ThemeProfile LIGHT_DEFAULT = buildBuiltinLight();
    private static final ThemeProfile DARK_DEFAULT = buildBuiltinDark();
    private static final ThemeProfile SLATE_TEAL_DEFAULT = buildBuiltinSlateTeal();
    private static final ThemeProfile DRACULA_NOCTURNE_DEFAULT = buildBuiltinDraculaNocturne();
    private static final ThemeProfile V1_DEFAULT = buildBuiltinV1Default();

    private final int schemaVersion;
    private final String id;
    private final String name;
    private final BaseMode baseMode;
    private final String resetPreset;
    private final Map<String, String> hexColors;
    private final Map<String, Color> colors;
    private final StyleSpec style;

    private ThemeProfile(int schemaVersion, String id, String name, BaseMode baseMode,
                         Map<String, String> normalized, StyleSpec style) {
        this(schemaVersion, id, name, baseMode, normalized, style, isBuiltinId(id) ? id : null);
    }

    private ThemeProfile(int schemaVersion, String id, String name, BaseMode baseMode,
                         Map<String, String> normalized, StyleSpec style, String resetPreset) {
        this.resetPreset = resetPreset;
        this.schemaVersion = schemaVersion;
        this.id = id;
        this.name = name;
        this.baseMode = baseMode;
        this.hexColors = Collections.unmodifiableMap(new LinkedHashMap<>(normalized));
        Map<String, Color> cMap = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : normalized.entrySet()) {
            cMap.put(e.getKey(), parseRequiredHex(e.getValue()));
        }
        this.colors = Collections.unmodifiableMap(cMap);
        this.style = Objects.requireNonNull(style, "style");
    }

    public int schemaVersion() { return schemaVersion; }
    public String id() { return id; }
    public String name() { return name; }
    public BaseMode baseMode() { return baseMode; }
    public StyleSpec style() { return style; }
    public boolean isDark() {
        return baseMode == BaseMode.DARK || (baseMode == BaseMode.CUSTOM && Theme.luminance(color(T_BG)) < 0.45);
    }
    public Map<String, String> hexColors() { return hexColors; }
    public Set<String> tokenNames() { return ALLOWED_TOKENS; }

    public static Set<String> allowedTokens() { return ALLOWED_TOKENS; }
    public static java.util.List<TokenMeta> tokenCatalog() { return TOKEN_CATALOG; }

    public Color color(String token) {
        Color c = colors.get(token);
        if (c == null) throw new IllegalArgumentException("Unknown theme token: " + token);
        return c;
    }

    public String hex(String token) {
        String h = hexColors.get(token);
        if (h == null) throw new IllegalArgumentException("Unknown theme token: " + token);
        return h;
    }

    public static ThemeProfile light() { return LIGHT_DEFAULT; }
    public static ThemeProfile dark() { return DARK_DEFAULT; }
    public static ThemeProfile slateTeal() { return SLATE_TEAL_DEFAULT; }
    public static ThemeProfile draculaNocturne() { return DRACULA_NOCTURNE_DEFAULT; }
    public static ThemeProfile v1Default() { return V1_DEFAULT; }
    public static boolean isBuiltinId(String id) {
        return "light".equals(id) || "dark".equals(id) || "slate-teal".equals(id)
                || DRACULA_NOCTURNE_ID.equals(id) || V1_DEFAULT_ID.equals(id);
    }

    /**
     * Constructs and validates a custom immutable theme profile layered on top of
     * either the Light or Dark defaults. Rejects unknown token names or malformed hex colors
     * atomically without partial application.
     */
    public static ThemeProfile custom(String id, String name, BaseMode fallbackBase, Map<String, String> overrides) {
        return validated(SCHEMA_VERSION, id, name, BaseMode.CUSTOM, fallbackBase, overrides, null);
    }

    /**
     * Validates schema version (1 or 2, migrating v1 cleanly to v2), identity, base mode,
     * token allowlist, and {@code #RRGGBB} color values atomically.
     */
    public static ThemeProfile validated(int schemaVersion, String id, String name, BaseMode mode,
                                         BaseMode fallbackBase, Map<String, String> overrides) {
        return validated(schemaVersion, id, name, mode, fallbackBase, overrides, null);
    }

    /**
     * Validates schema version, identity, base mode, token allowlist, {@code #RRGGBB} colors,
     * and bounded typography/dimension style properties atomically.
     */
    public static ThemeProfile validated(int schemaVersion, String id, String name, BaseMode mode,
                                         BaseMode fallbackBase, Map<String, String> overrides,
                                         Map<String, String> styleOverrides) {
        if (schemaVersion != 1 && schemaVersion != SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported theme schema version: " + schemaVersion);
        }
        if (id == null || !ID_PATTERN.matcher(id.trim()).matches()) {
            throw new IllegalArgumentException("Invalid theme profile id");
        }
        if (name == null || name.isBlank() || name.length() > 80) {
            throw new IllegalArgumentException("Invalid theme profile name");
        }
        Objects.requireNonNull(mode, "mode");
        BaseMode resolvedBase = (fallbackBase == BaseMode.DARK || (fallbackBase == null && mode == BaseMode.DARK))
                ? BaseMode.DARK : BaseMode.LIGHT;
        ThemeProfile seed = resolvedBase == BaseMode.DARK ? DARK_DEFAULT : LIGHT_DEFAULT;
        Map<String, String> merged = new LinkedHashMap<>(seed.hexColors);

        if (overrides != null) {
            for (Map.Entry<String, String> entry : overrides.entrySet()) {
                String k = entry.getKey();
                if (k == null || !ALLOWED_TOKENS.contains(k)) {
                    throw new IllegalArgumentException("Unknown theme token: " + k);
                }
                merged.put(k, normalizeHex(entry.getValue()));
            }
            // If accent was customized without explicit dark/bright/onAccent, derive cohesive shades.
            if (overrides.containsKey(T_ACCENT)) {
                Color accent = parseRequiredHex(merged.get(T_ACCENT));
                if (!overrides.containsKey(T_ACCENT_DARK)) {
                    merged.put(T_ACCENT_DARK, formatHex(Theme.shade(accent, 0.8f)));
                }
                if (!overrides.containsKey(T_ACCENT_BRIGHT)) {
                    merged.put(T_ACCENT_BRIGHT, formatHex(Theme.shade(accent, 1.25f)));
                }
                if (!overrides.containsKey(T_ON_ACCENT)) {
                    Color on = Theme.luminance(accent) > 0.179 ? new Color(0x14, 0x14, 0x14) : Color.WHITE;
                    merged.put(T_ON_ACCENT, formatHex(on));
                }
            }
        }
        StyleSpec validatedStyle = StyleSpec.validated(styleOverrides);
        // Deterministic schema v1 -> v2 migration preserves current schemaVersion = 2.
        return new ThemeProfile(SCHEMA_VERSION, id.trim(), name.trim(), mode, merged, validatedStyle);
    }

    /** Older custom profiles only recorded a light/dark fallback. */
    public ThemeProfile resetBase() {
        return resetPreset == null ? (isDark() ? dark() : light()) : ThemeManager.builtins().get(resetPreset);
    }

    private ThemeProfile withResetPreset(String preset) {
        if (preset == null || preset.equals(resetPreset)) return this;
        if (!isBuiltinId(preset) || isBuiltinId(id)) throw new IllegalArgumentException("Invalid reset preset");
        return new ThemeProfile(schemaVersion, id, name, baseMode, hexColors, style, preset);
    }

    ThemeProfile revalidated(BaseMode mode) {
        return validated(schemaVersion, id, name, mode, isDark() ? BaseMode.DARK : BaseMode.LIGHT,
                hexColors, style.toMap()).withResetPreset(resetPreset);
    }

    public ThemeProfile withStyle(StyleSpec newStyle) {
        Objects.requireNonNull(newStyle, "style");
        return new ThemeProfile(SCHEMA_VERSION, id, name, baseMode, hexColors, newStyle, resetPreset);
    }

    public ThemeProfile withDensity(Density preset) {
        return withStyle(this.style.withDensityPreset(preset));
    }

    public ThemeProfile withStyleProperty(String styleKey, String rawValue) {
        if (styleKey == null || !ALLOWED_STYLE_KEYS.contains(styleKey)) {
            throw new IllegalArgumentException("Unknown style property: " + styleKey);
        }
        if (S_DENSITY.equals(styleKey)) {
            Density d = StyleSpec.parseEnum(Density.class, rawValue, S_DENSITY);
            return d == Density.CUSTOM ? withStyle(StyleSpec.validated(withSingleOverride(this.style.toMap(), S_DENSITY, Density.CUSTOM.name()))) : withDensity(d);
        }
        Map<String, String> next = new LinkedHashMap<>(this.style.toMap());
        next.put(styleKey, rawValue);
        StyleSpec candidate = StyleSpec.validated(next);
        if (isDimensionKey(styleKey) && candidate.density() != Density.CUSTOM) {
            StyleSpec preset = StyleSpec.forDensity(candidate.density());
            if (!dimensionsEqual(candidate, preset)) {
                next.put(S_DENSITY, Density.CUSTOM.name());
                candidate = StyleSpec.validated(next);
            }
        }
        return withStyle(candidate);
    }

    private static Map<String, String> withSingleOverride(Map<String, String> base, String k, String v) {
        Map<String, String> copy = new LinkedHashMap<>(base);
        copy.put(k, v);
        return copy;
    }

    private static boolean isDimensionKey(String k) {
        return S_TABLE_ROW_HEIGHT.equals(k) || S_TABLE_HEADER_HEIGHT.equals(k)
                || S_TAB_HEIGHT.equals(k) || S_TAB_PADDING.equals(k) || S_TAB_INDICATOR_THICKNESS.equals(k)
                || S_BUTTON_HEIGHT.equals(k) || S_BUTTON_CORNER_RADIUS.equals(k)
                || S_BUTTON_BORDER_THICKNESS.equals(k) || S_SCROLLBAR_WIDTH.equals(k)
                || S_INSPECTOR_SPACING.equals(k) || S_COMPONENT_PADDING.equals(k);
    }

    private static boolean dimensionsEqual(StyleSpec a, StyleSpec b) {
        return a.tableRowHeight == b.tableRowHeight && a.tableHeaderHeight == b.tableHeaderHeight
                && a.tabHeight == b.tabHeight && a.tabPadding == b.tabPadding
                && a.tabIndicatorThickness == b.tabIndicatorThickness
                && a.buttonHeight == b.buttonHeight && a.buttonCornerRadius == b.buttonCornerRadius
                && a.buttonBorderThickness == b.buttonBorderThickness
                && a.scrollbarWidth == b.scrollbarWidth
                && a.inspectorSpacing == b.inspectorSpacing && a.componentPadding == b.componentPadding;
    }

    public ThemeProfile withToken(String token, String hexValue) {
        if (token == null || !ALLOWED_TOKENS.contains(token)) {
            throw new IllegalArgumentException("Unknown theme token: " + token);
        }
        Map<String, String> next = new LinkedHashMap<>(this.hexColors);
        // Appearance exposes every shade separately. Only the Display accent picker
        // (withAccent) should derive related colors and replace explicit overrides.
        next.put(token, normalizeHex(hexValue));
        return validated(SCHEMA_VERSION, id, name, baseMode, isDark() ? BaseMode.DARK : BaseMode.LIGHT, next, this.style.toMap()).withResetPreset(resetPreset);
    }

    public ThemeProfile withIdentity(String newId, String newName, BaseMode newMode) {
        return validated(SCHEMA_VERSION, newId, newName, newMode, isDark() ? BaseMode.DARK : BaseMode.LIGHT, this.hexColors, this.style.toMap()).withResetPreset(resetPreset);
    }

    public Map<String, String> toPropertiesMap() {
        Map<String, String> props = new LinkedHashMap<>();
        props.put("schemaVersion", String.valueOf(schemaVersion));
        props.put("id", id);
        props.put("name", name);
        props.put("baseMode", baseMode.name());
        if (resetPreset != null && !isBuiltinId(id)) props.put("resetPreset", resetPreset);
        props.put("fallbackBase", isDark() ? BaseMode.DARK.name() : BaseMode.LIGHT.name());
        for (Map.Entry<String, String> e : style.toMap().entrySet()) {
            props.put("style." + e.getKey(), e.getValue());
        }
        for (Map.Entry<String, String> e : hexColors.entrySet()) {
            props.put("token." + e.getKey(), e.getValue());
        }
        return Collections.unmodifiableMap(props);
    }

    public static ThemeProfile fromPropertiesMap(Map<String, String> props) {
        Objects.requireNonNull(props, "props");
        String verRaw = props.get("schemaVersion");
        int ver;
        try {
            ver = Integer.parseInt(verRaw == null ? "" : verRaw.strip());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid theme schemaVersion: " + verRaw);
        }
        if (ver != 1 && ver != SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported theme schemaVersion: " + ver);
        }
        String id = props.get("id");
        String name = props.get("name");
        BaseMode mode = parseBaseMode(props.get("baseMode"));
        BaseMode fallback = parseBaseMode(props.get("fallbackBase"));
        Map<String, String> overrides = new LinkedHashMap<>();
        Map<String, String> styleOverrides = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : props.entrySet()) {
            String k = e.getKey();
            if ("schemaVersion".equals(k) || "id".equals(k) || "name".equals(k)
                    || "baseMode".equals(k) || "fallbackBase".equals(k) || "resetPreset".equals(k)) {
                continue;
            }
            if (k.startsWith("token.")) {
                String token = k.substring("token.".length());
                overrides.put(token, e.getValue());
            } else if (k.startsWith("style.")) {
                String sk = k.substring("style.".length());
                styleOverrides.put(sk, e.getValue());
            } else {
                throw new IllegalArgumentException("Unknown property in theme profile: " + k);
            }
        }
        return validated(ver, id, name, mode, fallback, overrides, styleOverrides).withResetPreset(props.get("resetPreset"));
    }

    private static BaseMode parseBaseMode(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("Missing baseMode");
        try {
            return BaseMode.valueOf(raw.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid theme baseMode: " + raw);
        }
    }

    public ThemeProfile withAccent(Color accent) {
        if (accent == null) return this;
        Map<String, String> next = new LinkedHashMap<>(this.hexColors);
        next.remove(T_ACCENT_DARK);
        next.remove(T_ACCENT_BRIGHT);
        next.remove(T_ON_ACCENT);
        next.put(T_ACCENT, formatHex(accent));
        return validated(SCHEMA_VERSION, id, name, baseMode, isDark() ? BaseMode.DARK : BaseMode.LIGHT, next, this.style.toMap()).withResetPreset(resetPreset);
    }

    public static String normalizeHex(String raw) {
        if (raw == null) throw new IllegalArgumentException("Theme color cannot be null");
        String s = raw.strip();
        if (!s.startsWith("#")) s = "#" + s;
        if (!HEX_PATTERN.matcher(s).matches()) {
            throw new IllegalArgumentException("Invalid hex color (expected #RRGGBB): " + raw);
        }
        return "#" + s.substring(1).toUpperCase(Locale.ROOT);
    }

    public static Color parseRequiredHex(String hex) {
        String n = normalizeHex(hex);
        return new Color(Integer.parseInt(n.substring(1), 16));
    }

    public static String formatHex(Color c) {
        Objects.requireNonNull(c, "color");
        return String.format(Locale.ROOT, "#%06X", c.getRGB() & 0xFFFFFF);
    }

    private static ThemeProfile buildBuiltinLight() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(T_BG, "#FBFBFB");
        m.put(T_CONTENT, "#FFFFFF");
        m.put(T_CHROME, "#FBFBFB");
        m.put(T_CARD, "#FFFFFF");
        m.put(T_HEADER, "#EEEEEE");
        m.put(T_FIELD, "#FBFBFB");
        m.put(T_FIELD_BG, "#FBFBFB");
        m.put(T_SURFACE, "#EEEEEE");
        m.put(T_SURFACE_2, "#E4E4E4");
        m.put(T_SURFACE_3, "#D8D8D8");
        m.put(T_BORDER, "#DFDFDF");
        m.put(T_FIELD_BORDER, "#C9C9C9");
        m.put(T_BUTTON_BORDER, "#DFDFDF");
        m.put(T_TOGGLE_OFF, "#B8BCC2");
        m.put(T_SCROLL_THUMB, "#DFDFDF");
        m.put(T_SCROLL_THUMB_HOVER, "#C9C9C9");
        m.put(T_SEGMENT_OFF, "#DFDFDF");
        m.put(T_TEXT, "#2B2B2B");
        m.put(T_MUTED, "#6B6B6B");
        m.put(T_DISABLED_TEXT, "#4B4B4B");
        m.put(T_TAB_TEXT, "#2B2B2B");
        m.put(T_TAB_TEXT_ON, "#000000");
        m.put(T_ICON, "#555555");
        m.put(T_ACCENT, "#26639C");
        m.put(T_ACCENT_DARK, "#1E4F7D");
        m.put(T_ACCENT_BRIGHT, "#307CC3");
        m.put(T_ON_ACCENT, "#FFFFFF");
        m.put(T_ACCENT_LIGHT, "#CADAF0");
        m.put(T_ACCENT_FAINT, "#FAFAFA");
        m.put(T_CONTROL, "#26639C");
        m.put(T_CONTROL_TINT, "#EAEFF5");
        m.put(T_OK, "#3A9A4B");
        m.put(T_ERROR_RED, "#CC0000");
        m.put(T_CODE_NAME, "#000075");
        m.put(T_CODE_TEXT, "#141414");
        m.put(T_CODE_PARAM, "#0000C0");
        m.put(T_CODE_VALUE, "#A01010");
        m.put(T_CODE_TAG, "#B000C0");
        m.put(T_CODE_COMMENT, "#005A00");
        m.put(T_CODE_START, "#8A1F1F");
        m.put(T_CODE_KEY, "#9A4A0A");
        m.put(T_CODE_STRING, "#005A00");
        m.put(T_CODE_NUMBER, "#0B7285");
        m.put(T_HIGHLIGHT, "#FFF176");
        m.put(T_CURRENT_LINE, "#F0F0F0");
        m.put(T_HEX_OFFSET, "#888888");
        m.put(T_HEX_ASCII, "#335588");
        m.put(T_DIFF_DELETED, "#F7C9C9");
        m.put(T_DIFF_ADDED, "#CBE8CB");
        m.put(T_DIFF_MODIFIED, "#C7DCF5");
        m.put(T_SEV_HIGH, "#D51F3D");
        m.put(T_SEV_MEDIUM, "#FF6633");
        m.put(T_SEV_LOW, "#26649D");
        m.put(T_SEV_INFO, "#B0AFAF");
        return new ThemeProfile(SCHEMA_VERSION, "light", "Classic Light", BaseMode.LIGHT, m, StyleSpec.defaults());
    }

    private static ThemeProfile buildBuiltinDark() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(T_BG, "#323334");
        m.put(T_CONTENT, "#2B2B2B");
        m.put(T_CHROME, "#323334");
        m.put(T_CARD, "#323334");
        m.put(T_HEADER, "#424244");
        m.put(T_FIELD, "#323334");
        m.put(T_FIELD_BG, "#323334");
        m.put(T_SURFACE, "#424244");
        m.put(T_SURFACE_2, "#4A4A4D");
        m.put(T_SURFACE_3, "#525255");
        m.put(T_BORDER, "#525255");
        m.put(T_FIELD_BORDER, "#6A6A6C");
        m.put(T_BUTTON_BORDER, "#424244");
        m.put(T_TOGGLE_OFF, "#525255");
        m.put(T_SCROLL_THUMB, "#525255");
        m.put(T_SCROLL_THUMB_HOVER, "#6A6A6C");
        m.put(T_SEGMENT_OFF, "#525255");
        m.put(T_TEXT, "#C5C7C8");
        m.put(T_MUTED, "#9EA0A1");
        m.put(T_DISABLED_TEXT, "#8A8D91");
        m.put(T_TAB_TEXT, "#C5C7C8");
        m.put(T_TAB_TEXT_ON, "#FFFFFF");
        m.put(T_ICON, "#C5C7C8");
        m.put(T_ACCENT, "#26639C");
        m.put(T_ACCENT_DARK, "#1E4F7D");
        m.put(T_ACCENT_BRIGHT, "#307CC3");
        m.put(T_ON_ACCENT, "#FFFFFF");
        m.put(T_ACCENT_LIGHT, "#2C5175");
        m.put(T_ACCENT_FAINT, "#333333");
        m.put(T_CONTROL, "#26649D");
        m.put(T_CONTROL_TINT, "#323945");
        m.put(T_OK, "#5CC46E");
        m.put(T_ERROR_RED, "#FF6B68");
        m.put(T_CODE_NAME, "#D1E8F9");
        m.put(T_CODE_TEXT, "#BABABA");
        m.put(T_CODE_PARAM, "#BBCDFF");
        m.put(T_CODE_VALUE, "#A5C35B");
        m.put(T_CODE_TAG, "#BBCDFF");
        m.put(T_CODE_COMMENT, "#9EA0A1");
        m.put(T_CODE_START, "#D1E8F9");
        m.put(T_CODE_KEY, "#BBCDFF");
        m.put(T_CODE_STRING, "#E9C063");
        m.put(T_CODE_NUMBER, "#A5C35B");
        m.put(T_HIGHLIGHT, "#7A6000");
        m.put(T_CURRENT_LINE, "#35383A");
        m.put(T_HEX_OFFSET, "#A0A0A0");
        m.put(T_HEX_ASCII, "#BBCDFF");
        m.put(T_DIFF_DELETED, "#6B2B2B");
        m.put(T_DIFF_ADDED, "#2B5B2B");
        m.put(T_DIFF_MODIFIED, "#2B4566");
        m.put(T_SEV_HIGH, "#E83A55");
        m.put(T_SEV_MEDIUM, "#FF7A4D");
        m.put(T_SEV_LOW, "#4A8EC7");
        m.put(T_SEV_INFO, "#9CA3AF");
        return new ThemeProfile(SCHEMA_VERSION, "dark", "Classic Dark", BaseMode.DARK, m, StyleSpec.defaults());
    }

    private static ThemeProfile buildBuiltinSlateTeal() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(T_BG, "#16202A");
        m.put(T_CONTENT, "#1D2B38");
        m.put(T_CHROME, "#121B24");
        m.put(T_CARD, "#1F3040");
        m.put(T_HEADER, "#233547");
        m.put(T_FIELD, "#182430");
        m.put(T_FIELD_BG, "#182430");
        m.put(T_SURFACE, "#263A4D");
        m.put(T_SURFACE_2, "#2D4459");
        m.put(T_SURFACE_3, "#36516B");
        m.put(T_BORDER, "#354B60");
        m.put(T_FIELD_BORDER, "#415B73");
        m.put(T_BUTTON_BORDER, "#3A5268");
        m.put(T_TOGGLE_OFF, "#47627A");
        m.put(T_SCROLL_THUMB, "#3E5870");
        m.put(T_SCROLL_THUMB_HOVER, "#547492");
        m.put(T_SEGMENT_OFF, "#354B60");
        m.put(T_TEXT, "#E6F1F5");
        m.put(T_MUTED, "#9CB5C4");
        m.put(T_DISABLED_TEXT, "#8BA3B2");
        m.put(T_TAB_TEXT, "#C9DEE6");
        m.put(T_TAB_TEXT_ON, "#FFFFFF");
        m.put(T_ICON, "#C4DAE6");
        m.put(T_ACCENT, "#0E8C7F");
        m.put(T_ACCENT_DARK, "#0A6E64");
        m.put(T_ACCENT_BRIGHT, "#14B8A6");
        m.put(T_ON_ACCENT, "#FFFFFF");
        m.put(T_ACCENT_LIGHT, "#225A55");
        m.put(T_ACCENT_FAINT, "#1B2836");
        m.put(T_CONTROL, "#0E8C7F");
        m.put(T_CONTROL_TINT, "#164E4A");
        m.put(T_OK, "#4ADE80");
        m.put(T_ERROR_RED, "#FB7185");
        m.put(T_CODE_NAME, "#5EEAD4");
        m.put(T_CODE_TEXT, "#DCEAF0");
        m.put(T_CODE_PARAM, "#93C5FD");
        m.put(T_CODE_VALUE, "#FCA5A5");
        m.put(T_CODE_TAG, "#7DD3FC");
        m.put(T_CODE_COMMENT, "#94A3B8");
        m.put(T_CODE_START, "#F9A8D4");
        m.put(T_CODE_KEY, "#FCD34D");
        m.put(T_CODE_STRING, "#86EFAC");
        m.put(T_CODE_NUMBER, "#A5F3FC");
        m.put(T_HIGHLIGHT, "#785A00");
        m.put(T_CURRENT_LINE, "#233547");
        m.put(T_HEX_OFFSET, "#93ADC0");
        m.put(T_HEX_ASCII, "#7DD3FC");
        m.put(T_DIFF_DELETED, "#64242D");
        m.put(T_DIFF_ADDED, "#1E5238");
        m.put(T_DIFF_MODIFIED, "#1D4466");
        m.put(T_SEV_HIGH, "#F43F5E");
        m.put(T_SEV_MEDIUM, "#FB923C");
        m.put(T_SEV_LOW, "#38BDF8");
        m.put(T_SEV_INFO, "#94A3B8");
        return new ThemeProfile(SCHEMA_VERSION, "slate-teal", "Slate Teal", BaseMode.CUSTOM, m, StyleSpec.defaults());
    }

    private static ThemeProfile buildBuiltinDraculaNocturne() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put(T_BG, "#282A36");
        m.put(T_CONTENT, "#21222C");
        m.put(T_CHROME, "#191A21");
        m.put(T_CARD, "#21222C");
        m.put(T_HEADER, "#343746");
        m.put(T_FIELD, "#21222C");
        m.put(T_FIELD_BG, "#343746");
        m.put(T_SURFACE, "#343746");
        m.put(T_SURFACE_2, "#424450");
        m.put(T_SURFACE_3, "#44475A");
        m.put(T_BORDER, "#6272A4");
        m.put(T_FIELD_BORDER, "#6272A4");
        m.put(T_BUTTON_BORDER, "#44475A");
        m.put(T_TOGGLE_OFF, "#44475A");
        m.put(T_SCROLL_THUMB, "#44475A");
        m.put(T_SCROLL_THUMB_HOVER, "#6272A4");
        m.put(T_SEGMENT_OFF, "#44475A");
        m.put(T_TEXT, "#F8F8F2");
        m.put(T_MUTED, "#6272A4");
        m.put(T_DISABLED_TEXT, "#6272A4");
        m.put(T_TAB_TEXT, "#E2E2DC");
        m.put(T_TAB_TEXT_ON, "#F8F8F2");
        m.put(T_ICON, "#F8F8F2");
        m.put(T_ACCENT, "#BD93F9");
        m.put(T_ACCENT_DARK, "#9A6CE0");
        m.put(T_ACCENT_BRIGHT, "#D6B4FF");
        m.put(T_ON_ACCENT, "#191A21");
        m.put(T_ACCENT_LIGHT, "#44475A");
        m.put(T_ACCENT_FAINT, "#262834");
        m.put(T_CONTROL, "#BD93F9");
        m.put(T_CONTROL_TINT, "#343746");
        m.put(T_OK, "#50FA7B");
        m.put(T_ERROR_RED, "#FF5555");
        m.put(T_CODE_NAME, "#8BE9FD");
        m.put(T_CODE_TEXT, "#F8F8F2");
        m.put(T_CODE_PARAM, "#FFB86C");
        m.put(T_CODE_VALUE, "#F1FA8C");
        m.put(T_CODE_TAG, "#FF79C6");
        m.put(T_CODE_COMMENT, "#6272A4");
        m.put(T_CODE_START, "#FF79C6");
        m.put(T_CODE_KEY, "#8BE9FD");
        m.put(T_CODE_STRING, "#F1FA8C");
        m.put(T_CODE_NUMBER, "#BD93F9");
        m.put(T_HIGHLIGHT, "#665B24");
        m.put(T_CURRENT_LINE, "#44475A");
        m.put(T_HEX_OFFSET, "#6272A4");
        m.put(T_HEX_ASCII, "#8BE9FD");
        m.put(T_DIFF_DELETED, "#5C2630");
        m.put(T_DIFF_ADDED, "#1F4D34");
        m.put(T_DIFF_MODIFIED, "#343A5E");
        m.put(T_SEV_HIGH, "#FF5555");
        m.put(T_SEV_MEDIUM, "#FFB86C");
        m.put(T_SEV_LOW, "#8BE9FD");
        m.put(T_SEV_INFO, "#6272A4");
        return new ThemeProfile(SCHEMA_VERSION, DRACULA_NOCTURNE_ID, "Dracula Nocturne", BaseMode.CUSTOM, m, StyleSpec.defaults());
    }

    private static ThemeProfile buildBuiltinV1Default() {
        StyleSpec v1Style = new StyleSpec(
                "Dialog", 13, FontWeight.PLAIN,
                "Monospaced", 15, 1.0, 4,
                13, 13, false,
                Density.DEFAULT, 20, 26, false,
                34, 15, 3,
                24, 4, 1,
                10, 8, 6);
        return new ThemeProfile(SCHEMA_VERSION, V1_DEFAULT_ID, "Slate Teal (V1 Default)",
                BaseMode.CUSTOM, SLATE_TEAL_DEFAULT.hexColors(), v1Style);
    }

    @Override public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ThemeProfile that)) return false;
        return schemaVersion == that.schemaVersion
                && id.equals(that.id)
                && name.equals(that.name)
                && Objects.equals(resetPreset, that.resetPreset) && baseMode == that.baseMode
                && hexColors.equals(that.hexColors)
                && style.equals(that.style);
    }

    @Override public int hashCode() {
        return Objects.hash(schemaVersion, id, name, baseMode, resetPreset, hexColors, style);
    }
}
