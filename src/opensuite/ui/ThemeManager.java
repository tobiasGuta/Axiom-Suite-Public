package opensuite.ui;

import opensuite.core.PrivateFiles;
import opensuite.core.Settings;

import java.awt.Color;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

/**
 * Centralized native theme manager for {@link ThemeProfile} lookup, validation,
 * live switching, and appearance-only settings boundaries.
 */
public final class ThemeManager {

    private ThemeManager() {}

    /** Explicit allowlist of appearance-only preferences configurable through ThemeManager. */
    public static final Set<String> ALLOWED_SETTING_KEYS = Collections.unmodifiableSet(new java.util.LinkedHashSet<>(
            java.util.List.of(
                    "ui.theme",
                    "ui.accent",
                    "ui.fontSize",
                    "ui.zebra",
                    "ui.mergeTitleBar",
                    "ui.titleActions",
                    "ui.theme.profileId",
                    "ui.theme.baseMode",
                    "ui.theme.schemaVersion",
                    "ui.theme.density",
                    "ui.theme.customColors",
                    "ui.layout.dashboardSidebar",
                    "ui.layout.proxySplit",
                    "ui.layout.messagePairSplit",
                    "ui.layout.repeaterInspector",
                    "ui.layout.targetTree",
                    "editor.font",
                    "editor.display.highlightRequest",
                    "editor.display.highlightResponse",
                    "editor.display.prettyByDefault"
            )));

    private static final int MAX_PROFILE_FILE_BYTES = 64 * 1024;
    private static final String PROFILE_EXT = ".theme.properties";

    private static final Map<String, ThemeProfile> BUILTINS;
    static {
        Map<String, ThemeProfile> b = new LinkedHashMap<>();
        b.put("light", ThemeProfile.light());
        b.put("dark", ThemeProfile.dark());
        b.put("slate-teal", ThemeProfile.slateTeal());
        b.put(ThemeProfile.DRACULA_NOCTURNE_ID, ThemeProfile.draculaNocturne());
        b.put(ThemeProfile.V1_DEFAULT_ID, ThemeProfile.v1Default());
        BUILTINS = Collections.unmodifiableMap(b);
    }

    public static Map<String, ThemeProfile> builtins() { return BUILTINS; }

    /**
     * Owner-local directory for persisted custom theme profiles.
     * Uses {@code -Dopensuite.themes.dir} when specified, otherwise {@code ~/.opensuite/themes}.
     */
    public static Path defaultProfilesDir() {
        String prop = System.getProperty("opensuite.themes.dir");
        if (prop != null && !prop.isBlank()) return Path.of(prop.strip());
        return Path.of(System.getProperty("user.home"), ".opensuite", "themes");
    }

    /**
     * Resolves the startup appearance profile for the hardened V1 desktop profile:
     * preserves any existing saved user profile or legacy light/dark choice, and
     * defaults fresh V1 profiles to the accepted Slate Teal 13px/15px baseline.
     */
    public static ThemeProfile resolveV1StartupProfile(Settings settings, Path customProfilesDir) {
        if (settings != null) {
            String id = settings.get("ui.theme.profileId", "");
            if (id != null && id.matches("[A-Za-z0-9._-]{1,64}")) {
                try {
                    ThemeProfile profile = BUILTINS.get(id);
                    if (profile == null && customProfilesDir != null
                            && Files.isDirectory(customProfilesDir, LinkOption.NOFOLLOW_LINKS)) {
                        Path file = customProfilesDir.resolve(id + PROFILE_EXT);
                        if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                            ThemeProfile loaded = loadCustomProfileFile(file);
                            if (loaded.id().equals(id)) profile = loaded;
                        }
                    }
                    if (profile != null) {
                        String savedDensity = settings.get("ui.theme.density", "").toUpperCase(Locale.ROOT);
                        if (!savedDensity.isEmpty() && !"CUSTOM".equals(savedDensity)
                                && !savedDensity.equals(profile.style().density().name())) {
                            profile = profile.withDensity(ThemeProfile.Density.valueOf(savedDensity));
                        }
                        Color accent = Theme.parseAccent(settings.get("ui.accent", ""));
                        if (accent != null && !accent.equals(profile.color(ThemeProfile.T_ACCENT))) {
                            profile = profile.withAccent(accent);
                        }
                        return applyFontSettings(profile, settings);
                    }
                } catch (IOException | IllegalArgumentException | SecurityException ignored) {}
            }
            String legacyTheme = settings.get("ui.theme", "");
            if ("dark".equalsIgnoreCase(legacyTheme)) return applyFontSettings(ThemeProfile.dark(), settings);
            if ("light".equalsIgnoreCase(legacyTheme)) return applyFontSettings(ThemeProfile.light(), settings);
            return applyFontSettings(ThemeProfile.v1Default(), settings);
        }
        return ThemeProfile.v1Default();
    }

    // The portable preference selects an existing local profile. It is never a path.
    static ThemeProfile savedProfile(Settings settings) {
        return savedProfile(settings, defaultProfilesDir());
    }

    static ThemeProfile savedProfile(Settings settings, Path customProfilesDir) {
        if (settings == null) return null;
        String id = settings.get("ui.theme.profileId", "");
        if (!id.matches("[A-Za-z0-9._-]{1,64}")) return null;
        try {
            ThemeProfile profile = BUILTINS.get(id);
            if (profile == null) {
                if (customProfilesDir == null || !Files.isDirectory(customProfilesDir, LinkOption.NOFOLLOW_LINKS)) return null;
                profile = loadCustomProfileFile(customProfilesDir.resolve(id + PROFILE_EXT));
                if (!profile.id().equals(id)) return null;
            }
            String saved = settings.get("ui.theme.density", "").toUpperCase(java.util.Locale.ROOT);
            if (!saved.isEmpty() && !saved.equals("CUSTOM") && !saved.equals(profile.style().density().name()))
                profile = profile.withDensity(ThemeProfile.Density.valueOf(saved));
            Color accent = Theme.parseAccent(System.getProperty("opensuite.accent", settings.get("ui.accent", "")));
            if (accent != null && !accent.equals(profile.color(ThemeProfile.T_ACCENT))) {
                profile = profile.withAccent(accent);
            }
            return applyFontSettings(profile, settings);
        } catch (IOException | IllegalArgumentException | SecurityException invalid) {
            return null;
        }
    }

    /** Applies explicit Display ({@code ui.fontSize}) and Message editor ({@code editor.font}) overrides onto {@code profile}. */
    static ThemeProfile applyFontSettings(ThemeProfile profile, Settings settings) {
        if (profile == null || settings == null) return profile;
        String uiSize = settings.get("ui.fontSize", "");
        if (uiSize != null && !uiSize.isBlank()) {
            try {
                int n = Math.max(9, Math.min(24, Integer.parseInt(uiSize.strip())));
                profile = profile.withStyleProperty(ThemeProfile.S_APP_FONT_SIZE, String.valueOf(n));
            } catch (IllegalArgumentException ignored) {}
        }
        String edFont = settings.get("editor.font", "");
        if (edFont != null && !edFont.isBlank()) {
            String trimmed = edFont.strip();
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("(?i)^(.+?)\\s+(\\d+)pt$")
                    .matcher(trimmed);
            if (m.matches()) {
                String fam = m.group(1).strip();
                if (!fam.isEmpty() && fam.length() <= 80) {
                    try { profile = profile.withStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, fam); }
                    catch (IllegalArgumentException ignored) {}
                }
                try {
                    int sz = Math.max(8, Math.min(28, Integer.parseInt(m.group(2))));
                    profile = profile.withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, String.valueOf(sz));
                } catch (IllegalArgumentException ignored) {}
            } else if (trimmed.length() <= 80) {
                try { profile = profile.withStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, trimmed); }
                catch (IllegalArgumentException ignored) {}
            }
        }
        return profile;
    }

    public static ThemeProfile activeProfile() { return Theme.activeProfile(); }

    /**
     * Validates a raw external/custom profile definition atomically without touching active theme state.
     */
    public static ThemeProfile validateProfile(int schemaVersion, String id, String name,
                                               ThemeProfile.BaseMode fallbackBase, Map<String, String> overrides) {
        return ThemeProfile.validated(schemaVersion, id, name, ThemeProfile.BaseMode.CUSTOM, fallbackBase, overrides);
    }

    /**
     * Applies a validated {@link ThemeProfile} live on the Swing EDT without restarting the JVM
     * and without triggering network, proxy, scanner, extension, or project activity.
     */
    public static void apply(ThemeProfile profile) {
        apply(profile, null);
    }

    /**
     * Applies {@code profile} live and optionally records allowlisted appearance preferences
     * into {@code settings}.
     */
    public static void apply(ThemeProfile profile, Settings settings) {
        Objects.requireNonNull(profile, "profile");
        // Re-validate before mutating any state so an invalid profile never partially applies.
        ThemeProfile validated = profile.revalidated(profile.baseMode());
        Theme.applyLive(validated);
        if (settings != null) {
            writeAppearanceSetting(settings, "ui.theme.schemaVersion", String.valueOf(validated.schemaVersion()));
            writeAppearanceSetting(settings, "ui.theme.profileId", validated.id());
            writeAppearanceSetting(settings, "ui.theme.density", validated.style().density().name());
            String modeName = validated.baseMode() == ThemeProfile.BaseMode.CUSTOM ? "custom"
                    : validated.isDark() ? "dark" : "light";
            writeAppearanceSetting(settings, "ui.theme.baseMode", validated.isDark() ? "dark" : "light");
            writeAppearanceSetting(settings, "ui.theme", modeName);
            writeAppearanceSetting(settings, "ui.accent", validated.hex(ThemeProfile.T_ACCENT));
            settings.flush();
        }
    }

    /**
     * Writes an appearance-only setting inside {@link #ALLOWED_SETTING_KEYS}, rejecting any
     * security, routing, scope, proxy, TLS, or scanner keys.
     */
    public static void writeAppearanceSetting(Settings settings, String key, String value) {
        Objects.requireNonNull(settings, "settings");
        if (key == null || !ALLOWED_SETTING_KEYS.contains(key)) {
            throw new IllegalArgumentException("Key is not an allowlisted appearance setting: " + key);
        }
        if ("ui.accent".equals(key) && value != null && !value.isBlank()) {
            value = ThemeProfile.normalizeHex(value);
        }
        if ("ui.theme".equals(key) && value != null) {
            String v = value.strip().toLowerCase(java.util.Locale.ROOT);
            if (!v.equals("light") && !v.equals("dark") && !v.equals("custom")) {
                throw new IllegalArgumentException("Invalid ui.theme value: " + value);
            }
            value = v;
        }
        settings.set(key, value == null ? "" : value);
    }

    /** Builds a custom profile from {@code fallbackBase} with validated hex overrides. */
    public static ThemeProfile customProfile(String id, String name, ThemeProfile.BaseMode fallbackBase,
                                             Map<String, String> overrides) {
        return ThemeProfile.custom(id, name, fallbackBase, overrides == null ? Map.of() : new LinkedHashMap<>(overrides));
    }

    /** Builds a custom profile replacing the accent color while validating the color. */
    public static ThemeProfile withAccent(ThemeProfile base, Color accent) {
        Objects.requireNonNull(base, "base");
        return base.withAccent(accent);
    }

    /** Creates an editable custom duplicate of {@code source} with a unique validated ID. */
    public static ThemeProfile duplicateProfile(ThemeProfile source, String newName, Set<String> existingIds) {
        Objects.requireNonNull(source, "source");
        if (newName == null || newName.isBlank()) {
            throw new IllegalArgumentException("Custom theme name cannot be blank");
        }
        String cleanName = newName.strip();
        String id = uniqueCustomId(cleanName, existingIds);
        return source.withIdentity(id, cleanName, ThemeProfile.BaseMode.CUSTOM);
    }

    public static String uniqueCustomId(String name, Set<String> existingIds) {
        String base = name.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-+|-+$", "");
        if (base.isEmpty()) base = "custom-theme";
        if (base.length() > 48) base = base.substring(0, 48);
        Set<String> used = new LinkedHashSet<>();
        if (existingIds != null) used.addAll(existingIds);
        used.addAll(BUILTINS.keySet());
        String candidate = used.contains(base) ? base + "-custom" : base;
        int n = 2;
        while (used.contains(candidate)) {
            String suffix = "-" + (n++);
            String head = base.length() + suffix.length() > 64 ? base.substring(0, 64 - suffix.length()) : base;
            candidate = head + suffix;
        }
        return candidate;
    }

    /** Lists built-in profiles (Classic Light, Classic Dark, Slate Teal, Dracula Nocturne) followed by valid custom profiles. */
    public static List<ThemeProfile> listProfiles(Path customDir) {
        List<ThemeProfile> all = new ArrayList<>(BUILTINS.values());
        List<ThemeProfile> customs = new ArrayList<>(loadCustomProfiles(customDir));
        customs.sort(Comparator.comparing(ThemeProfile::name, String.CASE_INSENSITIVE_ORDER));
        all.addAll(customs);
        return Collections.unmodifiableList(all);
    }

    /**
     * Validates and saves a custom profile atomically under {@code customDir} using owner-only
     * directory and file protections. Refuses overwriting built-in profile IDs or writing through symlinks.
     */
    public static Path saveCustomProfile(ThemeProfile profile, Path customDir) throws IOException {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(customDir, "customDir");
        ThemeProfile validated = profile.revalidated(ThemeProfile.BaseMode.CUSTOM);
        if (ThemeProfile.isBuiltinId(validated.id())) {
            throw new IllegalArgumentException("Cannot overwrite built-in profile: " + validated.id());
        }

        PrivateFiles.ensureDirectory(customDir);
        Path target = customDir.resolve(validated.id() + PROFILE_EXT);
        if (!target.normalize().startsWith(customDir.normalize())) {
            throw new IllegalArgumentException("Invalid theme file path");
        }
        if (Files.isSymbolicLink(target)) {
            throw new IOException("Refusing symlink custom theme target: " + target);
        }

        Properties props = new Properties();
        for (Map.Entry<String, String> e : validated.toPropertiesMap().entrySet()) {
            props.setProperty(e.getKey(), e.getValue());
        }

        Path tmp = PrivateFiles.createTempFile(customDir, ".theme-", ".tmp");
        boolean moved = false;
        try {
            try (OutputStream out = Files.newOutputStream(tmp)) {
                props.store(out, "Axiom-Suite theme profile (schema v" + ThemeProfile.SCHEMA_VERSION + ", data-only)");
            }
            PrivateFiles.requireOwnerOnlyFile(tmp);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
            PrivateFiles.requireOwnerOnlyFile(target);
            return target;
        } finally {
            if (!moved) {
                try { Files.deleteIfExists(tmp); } catch (IOException ignored) {}
            }
        }
    }

    /** Deletes a persisted custom profile file inside {@code customDir}; refuses built-in IDs and symlinks. */
    public static boolean deleteCustomProfile(String id, Path customDir) throws IOException {
        if (id == null || id.isBlank() || ThemeProfile.isBuiltinId(id) || customDir == null) return false;
        Path target = customDir.resolve(id.strip() + PROFILE_EXT);
        if (!target.normalize().startsWith(customDir.normalize()) || Files.isSymbolicLink(target)) return false;
        return Files.deleteIfExists(target);
    }

    /** Loads all valid custom profiles in {@code customDir}, skipping malformed or unsafe entries. */
    public static List<ThemeProfile> loadCustomProfiles(Path customDir) {
        if (customDir == null || !Files.isDirectory(customDir, LinkOption.NOFOLLOW_LINKS)) {
            return List.of();
        }
        List<ThemeProfile> loaded = new ArrayList<>();
        try (var stream = Files.list(customDir)) {
            List<Path> files = stream.sorted().toList();
            for (Path f : files) {
                String name = f.getFileName().toString();
                if (!name.endsWith(PROFILE_EXT)) continue;
                try {
                    ThemeProfile p = loadCustomProfileFile(f);
                    if (!ThemeProfile.isBuiltinId(p.id())) loaded.add(p);
                } catch (Exception ignored) {
                    // Reject malformed or tampered custom profile files without breaking valid profiles.
                }
            }
        } catch (IOException ignored) {}
        return loaded;
    }

    /** Reads and strictly validates a single data-only {@code .theme.properties} file. */
    public static ThemeProfile loadCustomProfileFile(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(file)) {
            throw new IOException("Refusing non-regular or symlink theme file: " + file);
        }
        long size = Files.size(file);
        if (size <= 0 || size > MAX_PROFILE_FILE_BYTES) {
            throw new IOException("Theme file size out of allowed bounds: " + size);
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(file);
             var reader = new java.io.InputStreamReader(in, StandardCharsets.UTF_8)) {
            props.load(reader);
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (String key : props.stringPropertyNames()) {
            map.put(key, props.getProperty(key));
        }
        ThemeProfile parsed = ThemeProfile.fromPropertiesMap(map);
        String expectedName = parsed.id() + PROFILE_EXT;
        if (!expectedName.equals(file.getFileName().toString())) {
            throw new IllegalArgumentException("Theme filename does not match profile id: " + parsed.id());
        }
        return parsed;
    }

    /** Computes WCAG 2.1 contrast ratio in [1.0, 21.0]. */
    public static double contrastRatio(Color a, Color b) {
        double la = Theme.luminance(a), lb = Theme.luminance(b);
        return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    }

    /** Checks readability pairs on {@code p} and returns actionable contrast warnings. */
    public static List<String> checkContrastWarnings(ThemeProfile p) {
        Objects.requireNonNull(p, "profile");
        List<String> warnings = new ArrayList<>();
        warnIfLow(warnings, p, ThemeProfile.T_TEXT, ThemeProfile.T_CONTENT, 4.5,
                "Primary text on content canvas");
        warnIfLow(warnings, p, ThemeProfile.T_TEXT, ThemeProfile.T_BG, 4.5,
                "Primary text on window background");
        warnIfLow(warnings, p, ThemeProfile.T_ON_ACCENT, ThemeProfile.T_ACCENT, 3.0,
                "Text on primary accent buttons");
        warnIfLow(warnings, p, ThemeProfile.T_TEXT, ThemeProfile.T_ACCENT_LIGHT, 4.0,
                "Selected text on row/text selection highlight");
        warnIfLow(warnings, p, ThemeProfile.T_MUTED, ThemeProfile.T_CONTENT, 3.0,
                "Muted captions on content canvas");
        warnIfLow(warnings, p, ThemeProfile.T_CODE_TEXT, ThemeProfile.T_CONTENT, 4.0,
                "HTTP editor text on content canvas");
        warnIfLow(warnings, p, ThemeProfile.T_CODE_NAME, ThemeProfile.T_CONTENT, 3.0,
                "HTTP header names on content canvas");
        return Collections.unmodifiableList(warnings);
    }

    private static void warnIfLow(List<String> out, ThemeProfile p, String fgToken, String bgToken,
                                  double minRatio, String pairName) {
        double r = contrastRatio(p.color(fgToken), p.color(bgToken));
        if (r < minRatio) {
            out.add(String.format(Locale.ROOT, "%s (%s on %s): contrast %.1f:1 (recommended >= %.1f:1)",
                    pairName, p.hex(fgToken), p.hex(bgToken), r, minRatio));
        }
    }
}
