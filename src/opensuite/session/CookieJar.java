package opensuite.session;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

import java.io.Serializable;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The suite-wide cookie jar. Every tool that sends through the session hook
 * feeds its responses here, so cookies observed in the proxy are available to
 * Repeater and Intruder without the tester copying them by hand.
 *
 * <p>Enforces host-only vs parent-domain scoping, prefix rules ({@code __Host-}
 * and {@code __Secure-}), {@code Max-Age}/{@code Expires} precedence and immediate
 * deletion, RFC 6265 longest-path ordering, control-character sanitization,
 * bounded jar/field sizes, and conservative public-suffix rejection (noting that
 * no external PSL database is bundled).
 */
public final class CookieJar implements Serializable {
    private static final long serialVersionUID = 1L;

    public static final int MAX_COOKIES = 4096;
    public static final int MAX_NAME_LENGTH = 4096;
    public static final int MAX_VALUE_LENGTH = 4096;
    public static final int MAX_ATTR_VALUE_LENGTH = 1024;
    public static final int MAX_SET_COOKIE_BYTES = 16 * 1024;

    private static final DateTimeFormatter RFC1123_SPACE_2DIGIT = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendPattern("EEE, dd MMM yyyy HH:mm:ss zzz")
            .toFormatter(Locale.ROOT);
    private static final DateTimeFormatter RFC1123_HYPHEN = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendPattern("EEE, dd-MMM-yyyy HH:mm:ss zzz")
            .toFormatter(Locale.ROOT);
    private static final DateTimeFormatter RFC1123_HYPHEN_2DIGIT = new DateTimeFormatterBuilder()
            .parseCaseInsensitive()
            .appendPattern("EEE, dd-MMM-yy HH:mm:ss zzz")
            .toFormatter(Locale.ROOT);

    /**
     * Conservative set of common multi-label registry suffixes rejected as cookie
     * Domain scopes without an external Public Suffix List dependency.
     */
    private static final Set<String> KNOWN_TWO_LABEL_PUBLIC_SUFFIXES = Set.of(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
            "com.au", "net.au", "org.au", "edu.au", "gov.au",
            "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
            "com.br", "org.br", "gov.br",
            "com.cn", "org.cn", "gov.cn", "net.cn",
            "co.nz", "org.nz", "govt.nz",
            "co.in", "org.in", "nic.in",
            "com.mx", "org.mx", "gob.mx",
            "co.za", "org.za", "gov.za",
            "co.kr", "or.kr", "go.kr",
            "com.sg", "org.sg", "gov.sg",
            "com.hk", "org.hk", "gov.hk"
    );

    private final Map<String, Cookie> cookies = new LinkedHashMap<>();

    public synchronized void set(Cookie c) {
        if (c == null || !isValidCookieObject(c)) return;
        c.domain = Cookie.normalizeDomain(c.domain);
        long now = System.currentTimeMillis();
        if (c.isExpired(now)) {
            cookies.remove(c.key());
            return;
        }
        String k = c.key();
        if (!cookies.containsKey(k) && cookies.size() >= MAX_COOKIES) {
            purgeExpiredLocked(now);
            if (cookies.size() >= MAX_COOKIES) {
                Iterator<String> it = cookies.keySet().iterator();
                if (it.hasNext()) { it.next(); it.remove(); }
            }
        }
        cookies.put(k, c);
    }

    public synchronized void remove(Cookie c) { if (c != null) cookies.remove(c.key()); }
    public synchronized void clear() { cookies.clear(); }

    public synchronized List<Cookie> all() {
        purgeExpiredLocked(System.currentTimeMillis());
        return new ArrayList<>(cookies.values());
    }

    public synchronized int size() {
        purgeExpiredLocked(System.currentTimeMillis());
        return cookies.size();
    }

    private void purgeExpiredLocked(long now) {
        cookies.values().removeIf(c -> c == null || c.isExpired(now));
    }

    private static boolean hasControlOrUnsafe(String s, boolean allowSpaces) {
        if (s == null) return true;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '\r' || ch == '\n' || ch == '\0') return true;
            if (ch < 0x20 && !(allowSpaces && ch == '\t')) return true;
            if (ch == 0x7f) return true;
        }
        return false;
    }

    private static boolean isValidCookieObject(Cookie c) {
        if (c.name == null || c.name.isEmpty() || c.name.length() > MAX_NAME_LENGTH) return false;
        if (c.name.indexOf(';') >= 0 || c.name.indexOf('=') >= 0 || hasControlOrUnsafe(c.name, false)) return false;
        if (c.value == null) c.value = "";
        if (c.value.length() > MAX_VALUE_LENGTH || hasControlOrUnsafe(c.value, true)) return false;
        if (c.domain == null || c.domain.isBlank() || c.domain.length() > MAX_ATTR_VALUE_LENGTH
                || hasControlOrUnsafe(c.domain, false)) return false;
        if (c.path == null || c.path.isEmpty() || !c.path.startsWith("/") || c.path.length() > MAX_ATTR_VALUE_LENGTH
                || hasControlOrUnsafe(c.path, false)) return false;
        return true;
    }

    /** Store every valid Set-Cookie from a response against the service/path that sent it. */
    public synchronized void updateFrom(HttpService svc, HttpMessage resp) {
        updateFrom(svc, "/", resp);
    }

    /** Store every valid Set-Cookie from a response with request-path default resolution. */
    public synchronized void updateFrom(HttpService svc, String requestPath, HttpMessage resp) {
        if (svc == null || resp == null) return;
        long now = System.currentTimeMillis();
        for (String line : resp.headerLines()) {
            if (line.regionMatches(true, 0, "set-cookie:", 0, 11)) {
                String rawVal = line.substring(11).trim();
                if (rawVal.length() > MAX_SET_COOKIE_BYTES) continue;
                Cookie c = parseSetCookie(rawVal, svc, requestPath, now);
                if (c != null) set(c);
            }
        }
    }

    /** Parse a Set-Cookie header value for redirect/transient evaluation without modifying this jar. */
    public static Cookie parseSetCookie(String headerValue, HttpService originSvc, String requestPath) {
        if (headerValue == null || headerValue.length() > MAX_SET_COOKIE_BYTES) return null;
        return parseSetCookie(headerValue, originSvc, requestPath, System.currentTimeMillis());
    }

    /**
     * Whether a response from {@code host} may set a cookie for {@code domain}:
     * exact host, or a non-public-suffix parent domain with at least two labels.
     * IP literals cannot set subdomain-wide parent domains.
     */
    static boolean mayScopeTo(String host, String domain) {
        if (host == null || domain == null) return false;
        String h = Cookie.normalizeDomain(host);
        String d = Cookie.normalizeDomain(domain);
        if (h.isEmpty() || d.isEmpty() || d.length() > 253) return false;
        if (d.endsWith(".") || d.contains("..") || d.indexOf('*') >= 0
                || d.indexOf(' ') >= 0 || d.indexOf('\t') >= 0) return false;
        if (h.equals(d)) return true;
        if (!d.contains(".") || Cookie.isIpLiteral(h) || Cookie.isIpLiteral(d)) return false;
        if (KNOWN_TWO_LABEL_PUBLIC_SUFFIXES.contains(d)) return false;
        return h.endsWith("." + d);
    }

    static String defaultPath(String requestPath) {
        if (requestPath == null || requestPath.isEmpty() || !requestPath.startsWith("/")) return "/";
        int q = requestPath.indexOf('?');
        String clean = q >= 0 ? requestPath.substring(0, q) : requestPath;
        int lastSlash = clean.lastIndexOf('/');
        if (lastSlash <= 0) return "/";
        return clean.substring(0, lastSlash);
    }

    private static Cookie parseSetCookie(String v, HttpService svc, String reqPath, long now) {
        if (v == null || svc == null || svc.host() == null || svc.host().isBlank()) return null;
        String[] parts = v.split(";");
        if (parts.length == 0) return null;
        int eq = parts[0].indexOf('=');
        if (eq <= 0) return null;

        String name = parts[0].substring(0, eq).trim();
        String val = parts[0].substring(eq + 1).trim();
        if (name.isEmpty() || name.length() > MAX_NAME_LENGTH || val.length() > MAX_VALUE_LENGTH) return null;
        if (hasControlOrUnsafe(name, false) || name.indexOf(';') >= 0 || name.indexOf(' ') >= 0 || name.indexOf('\t') >= 0) return null;
        if (hasControlOrUnsafe(val, true)) return null;

        String hostNorm = Cookie.normalizeDomain(svc.host());
        if (hostNorm.isEmpty() || hostNorm.length() > MAX_ATTR_VALUE_LENGTH || hasControlOrUnsafe(hostNorm, false)) return null;

        Cookie c = new Cookie();
        c.name = name;
        c.value = val;
        c.domain = hostNorm;
        c.hostOnly = true;
        c.path = defaultPath(reqPath);

        boolean hasMaxAge = false;
        long maxAgeExpires = 0;
        long expiresAttr = 0;

        for (int i = 1; i < parts.length; i++) {
            String a = parts[i].trim();
            if (a.isEmpty()) continue;
            String al = a.toLowerCase(Locale.ROOT);
            if (al.startsWith("domain=")) {
                String rawD = a.substring(7).trim();
                if (rawD.isEmpty()) continue; // RFC 6265: empty Domain ignored -> host-only
                if (rawD.startsWith("..") || hasControlOrUnsafe(rawD, false)) return null;
                String d = Cookie.normalizeDomain(rawD);
                if (!mayScopeTo(hostNorm, d)) return null;
                c.domain = d;
                c.hostOnly = false;
            } else if (al.startsWith("path=")) {
                String p = a.substring(5).trim();
                if (!p.isEmpty() && p.startsWith("/") && p.length() <= MAX_ATTR_VALUE_LENGTH && !hasControlOrUnsafe(p, false)) {
                    c.path = p;
                }
            } else if (al.equals("secure")) {
                c.secure = true;
            } else if (al.equals("httponly")) {
                c.httpOnly = true;
            } else if (al.startsWith("max-age=")) {
                String num = a.substring(8).trim();
                if (num.matches("^-?[0-9]+$")) {
                    hasMaxAge = true;
                    try {
                        long sec = Long.parseLong(num);
                        if (sec <= 0) {
                            maxAgeExpires = 1L;
                        } else if (sec > (Long.MAX_VALUE - now) / 1000L) {
                            maxAgeExpires = Long.MAX_VALUE;
                        } else {
                            maxAgeExpires = now + sec * 1000L;
                        }
                    } catch (NumberFormatException overflow) {
                        maxAgeExpires = num.startsWith("-") ? 1L : Long.MAX_VALUE;
                    }
                }
            } else if (al.startsWith("expires=")) {
                Long parsed = parseHttpDate(a.substring(8).trim());
                if (parsed != null) {
                    expiresAttr = parsed <= now ? 1L : parsed;
                }
            }
        }
        c.expires = hasMaxAge ? maxAgeExpires : expiresAttr;

        // Enforce RFC 6265bis __Secure- and __Host- prefix invariants
        if (c.name.startsWith("__Secure-")) {
            if (!svc.secure() || !c.secure) return null;
        } else if (c.name.startsWith("__Host-")) {
            if (!svc.secure() || !c.secure || !c.hostOnly || !"/".equals(c.path)) return null;
        }
        return isValidCookieObject(c) ? c : null;
    }

    private static Long parseHttpDate(String text) {
        if (text == null || text.isEmpty() || text.length() > 64) return null;
        for (DateTimeFormatter fmt : new DateTimeFormatter[]{
                DateTimeFormatter.RFC_1123_DATE_TIME, RFC1123_SPACE_2DIGIT, RFC1123_HYPHEN, RFC1123_HYPHEN_2DIGIT }) {
            try {
                return ZonedDateTime.parse(text, fmt).toInstant().toEpochMilli();
            } catch (Exception ignored) {}
        }
        return null;
    }

    /**
     * The Cookie header value for a request: jar cookies that match the host and
     * path (longest path first per RFC 6265 §5.4), merged over any cookies already
     * on the request (jar wins on a clash).
     */
    public synchronized String headerFor(HttpService svc, HttpMessage req, String existingCookie) {
        long now = System.currentTimeMillis();
        purgeExpiredLocked(now);
        LinkedHashMap<String, String> merged = new LinkedHashMap<>();
        if (existingCookie != null) {
            for (String p : existingCookie.split(";")) {
                String t = p.trim();
                if (t.isEmpty() || hasControlOrUnsafe(t, true)) continue;
                int eq = t.indexOf('=');
                String name = eq < 0 ? t : t.substring(0, eq).trim();
                String val = eq < 0 ? "" : t.substring(eq + 1).trim();
                if (!name.isEmpty() && !hasControlOrUnsafe(name, false)) merged.put(name, val);
            }
        }
        String path = req == null ? "/" : req.path();
        List<Cookie> matched = new ArrayList<>();
        for (Cookie c : cookies.values()) {
            if (c.matches(svc, path)) matched.add(c);
        }
        matched.sort(Comparator.comparingInt((Cookie c) -> c.path.length()).reversed());
        for (Cookie c : matched) {
            merged.put(c.name, c.value);
        }
        if (matched.isEmpty() && (existingCookie == null || merged.isEmpty())) return null;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : merged.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }
}
