package opensuite.proxy;

import opensuite.core.PrivateFiles;
import opensuite.ui.Theme;

import javax.swing.*;
import java.awt.*;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Dynamic, owner-only named persistent browser profiles under
 * {@code ~/.opensuite/browser-profiles/<slug>} and their optional Proxy HTTP
 * history highlight colors.
 */
public final class BrowserProfiles {

    private BrowserProfiles() {}

    /** Ordered highlight choices matching {@code LogEntry} / {@code ProxyHistoryView}. */
    public static final String[] HIGHLIGHT_COLORS = {
        "", "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "grey"
    };

    private static final Pattern SLUG_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,47}$");

    private static final Set<String> RESERVED_WINDOWS_NAMES = Set.of(
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"
    );

    private static final String METADATA_FILE = "profiles.properties";
    private static final String HIGHLIGHT_SUFFIX = ".highlight";

    /** Package-private test override for the browser-profiles root folder. */
    static volatile Path rootOverride;

    /** Summary of one named persistent browser profile. */
    public record ProfileInfo(String slug, Path dir, String highlightColor) {}

    public static Path defaultRoot() {
        return Path.of(System.getProperty("user.home"), ".opensuite", "browser-profiles");
    }

    public static Path root() {
        Path base = rootOverride != null ? rootOverride : defaultRoot();
        return base.toAbsolutePath().normalize();
    }

    /** Returns whether {@code slug} is a safe, non-reserved profile directory name. */
    public static boolean isValidSlug(String slug) {
        if (slug == null || slug.isEmpty()) return false;
        if (!SLUG_PATTERN.matcher(slug).matches()) return false;
        return !RESERVED_WINDOWS_NAMES.contains(slug);
    }

    /** Validates {@code slug}, throwing {@link IllegalArgumentException} on unsafe or reserved names. */
    public static String validateSlug(String slug) {
        if (slug == null || slug.isEmpty()) {
            throw new IllegalArgumentException("Profile name cannot be empty.");
        }
        if (".".equals(slug) || "..".equals(slug)
                || slug.indexOf('/') >= 0 || slug.indexOf('\\') >= 0
                || slug.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Profile name contains forbidden path characters.");
        }
        if (slug.startsWith(".") || slug.startsWith("-")) {
            throw new IllegalArgumentException("Profile name must start with a lowercase letter or digit.");
        }
        if (!SLUG_PATTERN.matcher(slug).matches()) {
            throw new IllegalArgumentException(
                    "Profile name must be 1-48 lowercase letters, digits, '-' or '_', starting with a letter or digit.");
        }
        if (RESERVED_WINDOWS_NAMES.contains(slug)) {
            throw new IllegalArgumentException("Profile name '" + slug + "' is a reserved system name.");
        }
        return slug;
    }

    /** Normalizes a highlight color name, rejecting unknown values. */
    public static String normalizeHighlight(String color) {
        if (color == null) return "";
        String norm = color.trim().toLowerCase(Locale.ROOT);
        if (norm.isEmpty() || "none".equals(norm)) return "";
        for (String c : HIGHLIGHT_COLORS) {
            if (c.equals(norm)) return norm;
        }
        throw new IllegalArgumentException("Unknown highlight color: " + color);
    }

    /** Normalizes a highlight color name, falling back to {@code ""} if unrecognized. */
    public static String safeNormalizeHighlight(String color) {
        try {
            return normalizeHighlight(color);
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    /** Maps a highlight color name to its table tint color, or {@code null} for none. */
    public static Color swatchColor(String color) {
        String norm = safeNormalizeHighlight(color);
        return switch (norm) {
            case "red" -> Color.decode("#ff6b6b");
            case "orange" -> Color.decode("#ffa94d");
            case "yellow" -> Color.decode("#ffe066");
            case "green" -> Color.decode("#8ce99a");
            case "cyan" -> Color.decode("#66d9e8");
            case "blue" -> Color.decode("#74c0fc");
            case "pink" -> Color.decode("#faa2c1");
            case "magenta" -> Color.decode("#e599f7");
            case "grey" -> Color.decode("#ced4da");
            default -> null;
        };
    }

    /** Returns a compact swatch icon for menus and settings pickers. */
    public static Icon swatchIcon(String color, int size) {
        final Color fill = swatchColor(color);
        return new Icon() {
            @Override public int getIconWidth() { return size; }
            @Override public int getIconHeight() { return size; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int arc = Math.max(3, size / 3);
                if (fill != null) {
                    g2.setColor(fill);
                    g2.fillRoundRect(x + 1, y + 1, size - 2, size - 2, arc, arc);
                    g2.setColor(Theme.BORDER);
                    g2.drawRoundRect(x + 1, y + 1, size - 2, size - 2, arc, arc);
                } else {
                    g2.setColor(Theme.BORDER);
                    g2.drawRoundRect(x + 1, y + 1, size - 2, size - 2, arc, arc);
                }
                g2.dispose();
            }
        };
    }

    /** Resolves and verifies direct child containment for {@code slug} without mutating disk. */
    public static Path resolveExistingOrNew(String slug) throws IOException {
        validateSlug(slug);
        Path root = root();
        Path dir = root.resolve(slug).normalize();
        if (!root.equals(dir.getParent()) || dir.getFileName() == null || !slug.equals(dir.getFileName().toString())) {
            throw new IOException("Profile directory escapes profiles root: " + slug);
        }
        return dir;
    }

    /** Ensures both the profiles root and the profile directory exist as real owner-only {@code 0700} directories. */
    public static Path ensureProfileDir(String slug) throws IOException {
        Path root = ensureRootDir();
        Path dir = resolveExistingOrNew(slug);
        PrivateFiles.requireNoSymlinkAncestors(dir);
        if (Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            PrivateFiles.requireOwnerOnlyExistingDirectory(dir);
        } else {
            PrivateFiles.ensureDirectory(dir);
            PrivateFiles.requireOwnerOnlyExistingDirectory(dir);
        }
        if (!root.equals(dir.getParent())) {
            throw new IOException("Profile directory containment check failed: " + dir);
        }
        return dir;
    }

    private static Path ensureRootDir() throws IOException {
        Path root = root();
        PrivateFiles.requireNoSymlinkAncestors(root);
        if (Files.exists(root, LinkOption.NOFOLLOW_LINKS)) {
            PrivateFiles.requireOwnerOnlyExistingDirectory(root);
        } else {
            PrivateFiles.ensureDirectory(root);
            PrivateFiles.requireOwnerOnlyExistingDirectory(root);
        }
        return root;
    }

    /** Lists all valid named profiles under the root folder, sorted alphabetically by slug. */
    public static List<ProfileInfo> listProfiles() {
        Path root = root();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(root)) {
            return List.of();
        }
        try {
            PrivateFiles.requireNoSymlinkAncestors(root);
        } catch (IOException e) {
            return List.of();
        }
        Map<String, String> highlights = readMetadata();
        List<ProfileInfo> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(root)) {
            for (Path entry : ds) {
                Path name = entry.getFileName();
                if (name == null) continue;
                String slug = name.toString();
                if (!isValidSlug(slug)) continue;
                if (Files.isSymbolicLink(entry) || !Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) continue;
                String color = highlights.getOrDefault(slug, "");
                out.add(new ProfileInfo(slug, entry, color));
            }
        } catch (IOException ignored) {
            return List.of();
        }
        out.sort(Comparator.comparing(ProfileInfo::slug));
        return out;
    }

    /** Creates a new owner-only profile directory and stores its optional highlight color. */
    public static ProfileInfo createProfile(String slug, String highlightColor) throws IOException {
        validateSlug(slug);
        String color = normalizeHighlight(highlightColor);
        Path dir = resolveExistingOrNew(slug);
        PrivateFiles.requireNoSymlinkAncestors(root());
        if (Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isSymbolicLink(dir)) {
                throw new IOException("Refusing symlink profile path: " + dir);
            }
            throw new IOException("Profile '" + slug + "' already exists.");
        }
        dir = ensureProfileDir(slug);
        Map<String, String> meta = new LinkedHashMap<>(readMetadata());
        if (color.isEmpty()) meta.remove(slug);
        else meta.put(slug, color);
        writeMetadata(meta);
        return new ProfileInfo(slug, dir, color);
    }

    /** Updates the auto-highlight color for an existing profile and re-seeds Chrome appearance if idle. */
    public static void setHighlight(String slug, String highlightColor) throws IOException {
        validateSlug(slug);
        String color = normalizeHighlight(highlightColor);
        Path dir = resolveExistingOrNew(slug);
        PrivateFiles.requireOwnerOnlyExistingDirectory(dir);
        Map<String, String> meta = new LinkedHashMap<>(readMetadata());
        if (color.isEmpty()) meta.remove(slug);
        else meta.put(slug, color);
        writeMetadata(meta);
        if (EmbeddedBrowser.checkProfileAvailable(dir, slug) == null) {
            BrowserProfileTheme.seedChromeAppearance(dir, slug, color);
        }
    }

    /** Returns the configured highlight color for {@code slug}, or {@code ""} for none. */
    public static String highlightOf(String slug) {
        if (!isValidSlug(slug)) return "";
        return readMetadata().getOrDefault(slug, "");
    }

    /** Clears Chromium cache folders inside {@code slug}, refusing if that profile is currently open. */
    public static void clearProfileCache(String slug) throws IOException {
        validateSlug(slug);
        Path dir = resolveExistingOrNew(slug);
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Profile '" + slug + "' does not exist.");
        }
        PrivateFiles.requireOwnerOnlyExistingDirectory(dir);
        String busy = EmbeddedBrowser.checkProfileAvailable(dir, slug);
        if (busy != null) {
            throw new IOException(busy);
        }
        EmbeddedBrowser.clearCache(dir);
    }

    /** Deletes the named profile directory and metadata, refusing if it is currently running or symlinked. */
    public static void deleteProfile(String slug) throws IOException {
        validateSlug(slug);
        Path dir = resolveExistingOrNew(slug);
        PrivateFiles.requireNoSymlinkAncestors(dir);
        if (Files.isSymbolicLink(dir)) {
            throw new IOException("Refusing to delete symlink profile path: " + dir);
        }
        if (Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Refusing non-directory profile path: " + dir);
            }
            String busy = EmbeddedBrowser.checkProfileAvailable(dir, slug);
            if (busy != null) {
                throw new IOException(busy);
            }
            EmbeddedBrowser.deleteTree(dir.toFile());
        }
        Map<String, String> meta = new LinkedHashMap<>(readMetadata());
        if (meta.remove(slug) != null) {
            writeMetadata(meta);
        }
    }

    /** Whether any named profile exists under the root folder. */
    public static boolean exists(String slug) {
        if (!isValidSlug(slug)) return false;
        try {
            Path dir = resolveExistingOrNew(slug);
            return Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(dir);
        } catch (IOException e) {
            return false;
        }
    }

    private static synchronized Map<String, String> readMetadata() {
        Path root = root();
        Path meta = root.resolve(METADATA_FILE).normalize();
        if (!root.equals(meta.getParent()) || !Files.exists(meta, LinkOption.NOFOLLOW_LINKS)) {
            return Map.of();
        }
        if (Files.isSymbolicLink(meta) || !Files.isRegularFile(meta, LinkOption.NOFOLLOW_LINKS)) {
            return Map.of();
        }
        try {
            PrivateFiles.requireNoSymlinkAncestors(meta);
            String raw = Files.readString(meta, StandardCharsets.UTF_8);
            Properties props = new Properties();
            props.load(new StringReader(raw));
            Map<String, String> out = new TreeMap<>();
            for (String key : props.stringPropertyNames()) {
                if (!key.endsWith(HIGHLIGHT_SUFFIX)) continue;
                String slug = key.substring(0, key.length() - HIGHLIGHT_SUFFIX.length());
                if (!isValidSlug(slug)) continue;
                String color = safeNormalizeHighlight(props.getProperty(key));
                if (!color.isEmpty()) out.put(slug, color);
            }
            return out;
        } catch (IOException | IllegalArgumentException e) {
            return Map.of();
        }
    }

    private static synchronized void writeMetadata(Map<String, String> meta) throws IOException {
        Path root = ensureRootDir();
        Path file = root.resolve(METADATA_FILE).normalize();
        if (!root.equals(file.getParent())) {
            throw new IOException("Invalid metadata file path: " + file);
        }
        PrivateFiles.requireNoSymlinkAncestors(file);
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(file)) {
            throw new IOException("Refusing symlink metadata file: " + file);
        }
        TreeMap<String, String> sorted = new TreeMap<>();
        for (Map.Entry<String, String> e : meta.entrySet()) {
            if (!isValidSlug(e.getKey())) continue;
            String color = safeNormalizeHighlight(e.getValue());
            if (!color.isEmpty()) sorted.put(e.getKey(), color);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("# Axiom Suite browser profile metadata (installation-local)\n");
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            sb.append(e.getKey()).append(HIGHLIGHT_SUFFIX).append('=').append(e.getValue()).append('\n');
        }
        byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            PrivateFiles.requireOwnerOnlyFile(file);
        }
        PrivateFiles.writeBytes(file, bytes);
    }
}
