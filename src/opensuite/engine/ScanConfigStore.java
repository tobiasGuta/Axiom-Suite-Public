package opensuite.engine;

import opensuite.core.PrivateFiles;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Named scan configurations saved on disk, one properties file each under
 * {@code ~/.opensuite/scan-configs}. The New scan wizard saves and loads them,
 * and Settings > Configuration library lists and removes them.
 */
public final class ScanConfigStore {

    private ScanConfigStore() {}

    private static final String EXT = ".properties";
    private static final int MAX_FILE_BYTES = 256 * 1024;
    private static final int MAX_SKIPS = 512;
    private static final Set<String> ALLOWED_KEYS = Set.of(
            "schemaVersion", "name", "crawlDepth", "crawlDurationMin", "submitForms", "ajaxSpider",
            "ajaxMaxDurationMin", "ajaxMaxDepth", "ajaxMaxStates", "attackStrength", "alertThreshold",
            "injectableMask", "rpcMask", "delayMs", "scanDurationMin",
            "robots", "sitemap", "hiddenLinks", "clickAll", "userAgent",
            "crawlTimeoutSecs", "auditTimeoutSecs", "maxLocations", "maxRequests",
            "skips", "graphqlCommon", "sitemapMax", "apiDefinitions", "wsdl", "graphql"
    );
    private static final Set<String> VALID_STRENGTHS = Set.of("LOW", "MEDIUM", "HIGH", "INSANE");
    private static final Set<String> VALID_THRESHOLDS = Set.of("OFF", "LOW", "MEDIUM", "HIGH");

    static Path dir() {
        return Path.of(System.getProperty("user.home"), ".opensuite", "scan-configs");
    }

    /** A file-safe form of the name, keeping it readable and confined to {@link #dir()}. */
    private static String fileName(String name) {
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty() || ".".equals(trimmed) || "..".equals(trimmed)) {
            throw new IllegalArgumentException("Invalid scan configuration name");
        }
        String sanitized = trimmed.replaceAll("[^A-Za-z0-9 ._-]", "_");
        if (sanitized.isEmpty() || ".".equals(sanitized) || "..".equals(sanitized)) {
            throw new IllegalArgumentException("Invalid scan configuration name");
        }
        return sanitized + EXT;
    }

    private static Path resolveConfined(String name) {
        Path base = dir().toAbsolutePath().normalize();
        Path target = base.resolve(fileName(name)).normalize();
        if (!target.startsWith(base) || target.equals(base)) {
            throw new IllegalArgumentException("Scan configuration path escapes library directory");
        }
        return target;
    }

    /** The saved names, sorted, ignoring case. */
    public static List<String> names() {
        List<String> out = new ArrayList<>();
        if (!Files.isDirectory(dir(), LinkOption.NOFOLLOW_LINKS)) return out;
        try (Stream<Path> s = Files.list(dir())) {
            s.filter(p -> p.getFileName().toString().endsWith(EXT)
                            && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
             .forEach(p -> {
                 String n = p.getFileName().toString();
                 out.add(n.substring(0, n.length() - EXT.length()));
             });
        } catch (IOException ignored) {}
        out.sort(String.CASE_INSENSITIVE_ORDER);
        return out;
    }

    public static boolean exists(String name) {
        try {
            return Files.isRegularFile(resolveConfined(name), LinkOption.NOFOLLOW_LINKS);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static void save(String name, ScanConfig c) throws IOException {
        if (c == null) throw new IOException("No scan configuration supplied");
        Path target = resolveConfined(name);
        PrivateFiles.ensureDirectory(dir());
        Properties p = new Properties();
        p.setProperty("schemaVersion", "1");
        p.setProperty("name", name.trim());
        p.setProperty("crawlDepth", String.valueOf(c.crawlDepth()));
        p.setProperty("crawlDurationMin", String.valueOf(c.crawlDurationMin()));
        p.setProperty("submitForms", String.valueOf(c.submitForms()));
        p.setProperty("ajaxSpider", String.valueOf(c.ajaxSpider()));
        p.setProperty("ajaxMaxDurationMin", String.valueOf(c.ajaxMaxDurationMin()));
        p.setProperty("ajaxMaxDepth", String.valueOf(c.ajaxMaxDepth()));
        p.setProperty("ajaxMaxStates", String.valueOf(c.ajaxMaxStates()));
        p.setProperty("attackStrength", c.attackStrength());
        p.setProperty("alertThreshold", c.alertThreshold());
        p.setProperty("injectableMask", String.valueOf(c.injectableMask()));
        p.setProperty("rpcMask", String.valueOf(c.rpcMask()));
        p.setProperty("delayMs", String.valueOf(c.delayMs()));
        p.setProperty("scanDurationMin", String.valueOf(c.scanDurationMin()));
        ScanConfig.Options o = c.more();
        p.setProperty("robots", String.valueOf(o.robots()));
        p.setProperty("sitemap", String.valueOf(o.sitemap()));
        p.setProperty("hiddenLinks", String.valueOf(o.hiddenLinks()));
        p.setProperty("clickAll", String.valueOf(o.clickAll()));
        p.setProperty("userAgent", o.userAgent());
        p.setProperty("crawlTimeoutSecs", String.valueOf(o.crawlTimeoutSecs()));
        p.setProperty("auditTimeoutSecs", String.valueOf(o.auditTimeoutSecs()));
        p.setProperty("maxLocations", String.valueOf(o.maxLocations()));
        p.setProperty("maxRequests", String.valueOf(o.maxRequests()));
        p.setProperty("graphqlCommon", String.valueOf(o.graphqlCommon()));
        p.setProperty("sitemapMax", String.valueOf(o.sitemapMax()));
        p.setProperty("apiDefinitions", String.valueOf(o.apiDefinitions()));
        p.setProperty("wsdl", String.valueOf(o.wsdl()));
        p.setProperty("graphql", String.valueOf(o.graphql()));
        if (o.skips() != null) {
            if (o.skips().size() > MAX_SKIPS) {
                throw new IOException("Scan configuration skip list exceeds maximum (" + MAX_SKIPS + ")");
            }
            p.setProperty("skips", String.valueOf(o.skips().size()));
            for (int i = 0; i < o.skips().size(); i++) {
                ScanConfig.Skip s = o.skips().get(i);
                p.setProperty("skip." + i, s.allTests() + "\t" + s.parameter() + "\t" + s.matchType() + "\t" + s.expression());
            }
        }
        StringWriter w = new StringWriter();
        p.store(w, "Open Suite scan configuration");
        PrivateFiles.writeBytes(target, w.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static ScanConfig load(String name) throws IOException {
        Path target = resolveConfined(name);
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(target)) {
            throw new IOException("Refusing non-regular or symlink scan configuration: " + target.getFileName());
        }
        long size = Files.size(target);
        if (size <= 0 || size > MAX_FILE_BYTES) {
            throw new IOException("Scan configuration file size out of bounds: " + size);
        }
        String raw = Files.readString(target, StandardCharsets.UTF_8);
        Set<String> duplicates = new LinkedHashSet<>();
        Properties p = new Properties() {
            @Override public synchronized Object put(Object key, Object value) {
                String k = String.valueOf(key);
                if (containsKey(key)) duplicates.add(k);
                return super.put(key, value);
            }
        };
        try {
            p.load(new StringReader(raw));
        } catch (IllegalArgumentException damaged) {
            throw new IOException("the saved configuration is damaged: " + damaged.getMessage(), damaged);
        }
        if (!duplicates.isEmpty()) {
            throw new IOException("duplicate key(s) in scan configuration: " + duplicates.iterator().next());
        }
        for (String key : p.stringPropertyNames()) {
            if (!ALLOWED_KEYS.contains(key) && !isSkipKey(key)) {
                throw new IOException("unrecognized property in scan configuration: " + key);
            }
        }
        if (p.containsKey("schemaVersion") && !"1".equals(p.getProperty("schemaVersion", "").trim())) {
            throw new IOException("unsupported scan configuration schemaVersion: " + p.getProperty("schemaVersion"));
        }
        ScanConfig d = ScanConfig.preset("Balanced");   // defaults for anything missing
        String strength = p.getProperty("attackStrength", d.attackStrength()).trim();
        String threshold = p.getProperty("alertThreshold", d.alertThreshold()).trim();
        if (!VALID_STRENGTHS.contains(strength)) throw new IOException("invalid attackStrength: " + strength);
        if (!VALID_THRESHOLDS.contains(threshold)) throw new IOException("invalid alertThreshold: " + threshold);
        return new ScanConfig(
                p.getProperty("name", name),
                boundedNum(p, "crawlDepth", d.crawlDepth(), 0, 1000),
                boundedNum(p, "crawlDurationMin", d.crawlDurationMin(), 0, 1440),
                strictBool(p, "submitForms", d.submitForms()),
                strictBool(p, "ajaxSpider", d.ajaxSpider()),
                boundedNum(p, "ajaxMaxDurationMin", d.ajaxMaxDurationMin(), 0, 1440),
                boundedNum(p, "ajaxMaxDepth", d.ajaxMaxDepth(), 0, 1000),
                boundedNum(p, "ajaxMaxStates", d.ajaxMaxStates(), 0, 100_000),
                strength,
                threshold,
                boundedNum(p, "injectableMask", d.injectableMask(), 0, Integer.MAX_VALUE),
                boundedNum(p, "rpcMask", d.rpcMask(), 0, Integer.MAX_VALUE),
                boundedNum(p, "delayMs", d.delayMs(), 0, 60_000),
                boundedNum(p, "scanDurationMin", d.scanDurationMin(), 0, 10_080),
                options(p));
    }

    private static boolean isSkipKey(String key) {
        if (!key.startsWith("skip.")) return false;
        try {
            int idx = Integer.parseInt(key.substring("skip.".length()));
            return idx >= 0 && idx < MAX_SKIPS;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static ScanConfig.Options options(Properties p) throws IOException {
        ScanConfig.Options d = ScanConfig.Options.DEFAULT;
        List<ScanConfig.Skip> skips = null;
        if (p.getProperty("skips") != null) {
            skips = new ArrayList<>();
            // Cap skip loop iterations by MAX_SKIPS and actual property count while preserving Huge count test tolerance.
            int declared = boundedNum(p, "skips", 0, 0, Integer.MAX_VALUE);
            for (int i = 0, n = Math.min(declared, Math.min(p.size(), MAX_SKIPS)); i < n; i++) {
                String raw = p.getProperty("skip." + i);
                if (raw == null) continue;
                String[] f = raw.split("\t", 4);
                if (f.length == 4) skips.add(new ScanConfig.Skip(f[1], f[2], f[3], Boolean.parseBoolean(f[0])));
            }
        }
        String ua = p.getProperty("userAgent", d.userAgent());
        if (ua.length() > 1024 || ua.indexOf('\0') >= 0 || ua.indexOf('\n') >= 0 || ua.indexOf('\r') >= 0) {
            throw new IOException("invalid userAgent in scan configuration");
        }
        return new ScanConfig.Options(
                strictBool(p, "robots", d.robots()), strictBool(p, "sitemap", d.sitemap()), strictBool(p, "hiddenLinks", d.hiddenLinks()),
                strictBool(p, "clickAll", d.clickAll()), ua,
                boundedNum(p, "crawlTimeoutSecs", d.crawlTimeoutSecs(), -1, 86_400),
                boundedNum(p, "auditTimeoutSecs", d.auditTimeoutSecs(), -1, 86_400),
                boundedNum(p, "maxLocations", d.maxLocations(), 0, 10_000_000),
                boundedNum(p, "maxRequests", d.maxRequests(), 0, 10_000_000), skips,
                strictBool(p, "graphqlCommon", d.graphqlCommon()),
                boundedNum(p, "sitemapMax", d.sitemapMax(), 0, 10_000_000),
                strictBool(p, "apiDefinitions", d.apiDefinitions()), strictBool(p, "wsdl", d.wsdl()), strictBool(p, "graphql", d.graphql()));
    }

    public static boolean delete(String name) {
        try {
            Path target = resolveConfined(name);
            if (Files.isSymbolicLink(target)) return false;
            return Files.deleteIfExists(target);
        } catch (IllegalArgumentException | IOException e) {
            return false;
        }
    }

    private static int boundedNum(Properties p, String k, int def, int min, int max) throws IOException {
        String raw = p.getProperty(k);
        if (raw == null) return def;
        try {
            int v = Integer.parseInt(raw.trim());
            if (v < min || v > max) throw new IOException("out-of-range integer for '" + k + "': " + raw);
            return v;
        } catch (NumberFormatException e) {
            throw new IOException("invalid integer for '" + k + "': " + raw, e);
        }
    }

    private static boolean strictBool(Properties p, String k, boolean def) throws IOException {
        String raw = p.getProperty(k);
        if (raw == null) return def;
        String t = raw.trim().toLowerCase(java.util.Locale.ROOT);
        if ("true".equals(t)) return true;
        if ("false".equals(t)) return false;
        throw new IOException("invalid boolean for '" + k + "': " + raw);
    }
}
