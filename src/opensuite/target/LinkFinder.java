package opensuite.target;

import opensuite.core.Urls;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the links in an HTML response, for the live passive crawl: every
 * {@code href}, {@code src} and {@code action} value, resolved against the
 * page's own URL. Nothing is requested; the links only tell the site map what
 * else the application has.
 *
 * <p>Pure text functions with no Swing or network in them, so they are unit tested.
 */
public final class LinkFinder {
    private LinkFinder() {}

    /** Package-private test hook to observe which thread invokes {@link #links(String, String)}. */
    static volatile java.util.function.Consumer<Thread> callObserver;

    /** Bodies above this size are not searched: the cost is not worth the few links at the end. */
    static final int MAX_CHARS = 1_000_000;

    /** JavaScript bundles above this size are not mined passively. */
    static final int MAX_JS_CHARS = 2 * 1024 * 1024;

    /** Zip-bomb-safe decompression cap for compressed JavaScript responses. */
    static final int MAX_JS_DECODE_BYTES = 4 * 1024 * 1024;

    /** A page with more links than this is truncated, so one huge index page cannot flood the site map. */
    static final int MAX_LINKS = 500;

    /** Cap JS endpoints extracted per bundle to avoid flooding the site map. */
    static final int MAX_JS_ENDPOINTS = 250;

    private static final Set<String> IGNORED_JS_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".otf",
            ".css", ".scss", ".less",
            ".mp3", ".mp4", ".webm", ".wav", ".pdf"
    );

    private static final Pattern ATTR = Pattern.compile(
            "(?i)[\\s\"'](?:href|src|action)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+))");

    private static final Pattern SOURCE_MAP_COMMENT = Pattern.compile(
            "//[#@]\\s*sourceMappingURL=([^\\s'\"<>]+)");

    /**
     * The absolute http(s) URLs linked from {@code html}, in document order and
     * without repeats. Fragments are dropped; script, mail, data and other
     * non-web schemes are ignored, as is anything that will not parse.
     */
    public static List<String> links(String baseUrl, String html) {
        java.util.function.Consumer<Thread> obs = callObserver;
        if (obs != null) obs.accept(Thread.currentThread());
        List<String> out = new ArrayList<>();
        if (baseUrl == null || html == null || html.isEmpty()) return out;
        if (html.length() > MAX_CHARS) html = html.substring(0, MAX_CHARS);
        URI base;
        try { base = new URI(baseUrl); } catch (Exception e) { return out; }
        Set<String> seen = new LinkedHashSet<>();
        Matcher m = ATTR.matcher(html);
        while (m.find() && seen.size() < MAX_LINKS) {
            String v = m.group(1) != null ? m.group(1) : m.group(2) != null ? m.group(2) : m.group(3);
            String abs = resolve(base, v);
            if (abs != null) seen.add(abs);
        }
        out.addAll(seen);
        return out;
    }

    /**
     * Extracts relative API/application routes and source map references from JavaScript text
     * in a single linear pass (no backtracking regex), bounded to {@link #MAX_JS_CHARS} and
     * capped at {@link #MAX_JS_ENDPOINTS}.
     */
    public static List<String> jsEndpoints(String baseUrl, String js) {
        java.util.function.Consumer<Thread> obs = callObserver;
        if (obs != null) obs.accept(Thread.currentThread());
        List<String> out = new ArrayList<>();
        if (baseUrl == null || js == null || js.isEmpty()) return out;
        if (js.length() > MAX_JS_CHARS) js = js.substring(0, MAX_JS_CHARS);
        URI base;
        try { base = new URI(baseUrl); } catch (Exception e) { return out; }

        Set<String> seen = new LinkedHashSet<>();

        Matcher sm = SOURCE_MAP_COMMENT.matcher(js);
        while (sm.find() && seen.size() < MAX_JS_ENDPOINTS) {
            String target = sm.group(1);
            if (!target.toLowerCase(Locale.ROOT).startsWith("data:")) {
                String abs = resolve(base, target);
                if (abs != null) seen.add(abs);
            }
        }

        int len = js.length();
        int i = 0;
        while (i < len && seen.size() < MAX_JS_ENDPOINTS) {
            char q = js.charAt(i);
            if (q != '"' && q != '\'' && q != '`') {
                i++;
                continue;
            }
            int start = i + 1;
            int j = start;
            boolean valid = true;
            boolean hasTemplateExpr = false;
            while (j < len) {
                char c = js.charAt(j);
                if (c == '\\') {
                    j += 2;
                    continue;
                }
                if (c == q) break;
                if (q == '`') {
                    if (c == '$' && j + 1 < len && js.charAt(j + 1) == '{') {
                        hasTemplateExpr = true;
                    }
                    if (c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == ';' || c == '*') {
                        valid = false;
                    }
                } else if (c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '{' || c == '}'
                        || c == ';' || c == '(' || c == ')' || c == '*' || c == '$') {
                    valid = false;
                }
                if (j - start > 240) {
                    valid = false;
                }
                j++;
            }
            if (j >= len) break;
            if (valid && j - start >= 2) {
                String raw = js.substring(start, j);
                String candidate = (q == '`' && hasTemplateExpr) ? extractTemplateRoute(raw) : raw;
                if (candidate != null && isLikelyJsRoute(candidate)) {
                    String abs = resolve(base, candidate);
                    if (abs != null) seen.add(abs);
                }
            }
            i = j + 1;
        }

        out.addAll(seen);
        return out;
    }

    /**
     * Extract a clean route prefix from a JavaScript template literal such as
     * {@code ${this.hostServer}/rest/products/search?q=${t}} or {@code /api/items/${id}}.
     * Returns {@code null} for non-route or malformed template strings.
     */
    static String extractTemplateRoute(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        String s = raw;
        if (s.startsWith("${")) {
            int close = s.indexOf('}');
            if (close < 0 || close + 1 >= s.length()) return null;
            s = s.substring(close + 1);
        }
        int expr = s.indexOf("${");
        if (expr >= 0) {
            int q = s.indexOf('?');
            if (q >= 0 && q < expr) {
                s = s.substring(0, q);
            } else {
                s = s.substring(0, expr);
            }
        }
        if (s.length() < 2) return null;
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            if (c <= 0x20 || c == 0x7F || c == '$' || c == '{' || c == '}'
                    || c == '<' || c == '>' || c == ';' || c == '(' || c == ')' || c == '*') {
                return null;
            }
        }
        return s;
    }

    private static boolean isLikelyJsRoute(String s) {
        boolean startsRel = s.startsWith("./") || s.startsWith("../");
        boolean startsAbs = s.startsWith("/") && !s.startsWith("//") && !s.startsWith("/*");
        if (!startsAbs && !startsRel) return false;
        if (s.contains("//")) return false;

        String lower = s.toLowerCase(Locale.ROOT);
        if (lower.startsWith("./node_modules/") || lower.startsWith("/node_modules/")
                || lower.startsWith("../node_modules/") || lower.startsWith("./src/")
                || lower.startsWith("./app/")) {
            return false;
        }

        String pathPart = lower;
        int q = pathPart.indexOf('?');
        if (q >= 0) pathPart = pathPart.substring(0, q);
        int h = pathPart.indexOf('#');
        if (h >= 0) pathPart = pathPart.substring(0, h);

        int afterPrefix = s.startsWith("../") ? 3 : s.startsWith("./") ? 2 : 1;
        if (pathPart.indexOf("..", afterPrefix) >= 0) return false;

        int dot = pathPart.lastIndexOf('.');
        if (dot > pathPart.lastIndexOf('/')) {
            if (IGNORED_JS_EXTENSIONS.contains(pathPart.substring(dot))) return false;
        }

        boolean hasLetter = false;
        for (int k = afterPrefix; k < pathPart.length(); k++) {
            char c = pathPart.charAt(k);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                hasLetter = true;
                break;
            }
        }
        if (!hasLetter) return false;

        if (startsAbs && pathPart.indexOf('/', 1) < 0 && pathPart.length() < 4) {
            return false;
        }
        return true;
    }

    /** Resolve one attribute value, or null when it is not a web link. */
    static String resolve(URI base, String value) {
        if (value == null) return null;
        // HTML lets a value be broken over several lines, and a browser removes
        // the tab and newline before reading the URL; otherwise the link is
        // lost, since a URI may not hold them.
        String v = value.replace("\t", "").replace("\r", "").replace("\n", "").trim().replace("&amp;", "&");
        if (v.isEmpty() || v.startsWith("#")) return null;
        String lower = v.toLowerCase(Locale.ROOT);
        if (lower.startsWith("javascript:") || lower.startsWith("mailto:") || lower.startsWith("data:")
                || lower.startsWith("tel:") || lower.startsWith("about:") || lower.startsWith("blob:")) return null;
        int hash = v.indexOf('#');
        if (hash >= 0) v = v.substring(0, hash);
        try {
            URI u = Urls.resolve(base, new URI(v.replace(" ", "%20")));
            String scheme = u.getScheme();
            if (scheme == null || u.getHost() == null) return null;
            scheme = scheme.toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) return null;
            String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            String query = u.getRawQuery() == null ? "" : "?" + u.getRawQuery();
            boolean defaultPort = u.getPort() < 0 || u.getPort() == (scheme.equals("https") ? 443 : 80);
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + u.getPort()) + path + query;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The path and query of {@code url} when it is on the site at {@code origin}
     * (scheme, host and port, e.g. {@code http://example.com}), otherwise null.
     */
    public static String pathOn(String origin, String url) {
        if (origin == null || url == null) return null;
        String o = origin.endsWith("/") ? origin.substring(0, origin.length() - 1) : origin;
        if (url.length() <= o.length() || !url.regionMatches(true, 0, o, 0, o.length())) return null;
        return url.charAt(o.length()) == '/' ? url.substring(o.length()) : null;
    }
}
