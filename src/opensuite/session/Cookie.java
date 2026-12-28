package opensuite.session;

import opensuite.core.HttpService;

import java.io.Serializable;
import java.util.Locale;

/** One cookie in the suite-wide jar, with the scope needed to decide where it applies. */
public final class Cookie implements Serializable {
    private static final long serialVersionUID = 1L;

    /**
     * Non-sensitive security-attribute projection for external capture adapters
     * (aligned with AX-COOKIE-01): omits cookie name and secret value completely.
     */
    public record AttributeSummary(boolean secure, boolean httpOnly, boolean hostOnly,
                                   boolean hasExpires, boolean hasExplicitDomain) {}

    public String name = "";
    public String value = "";
    public String domain = "";   // empty NEVER matches any host
    public boolean hostOnly;     // no Domain attribute: the host that set it alone, not its subdomains
    public String path = "/";
    public boolean secure;
    public boolean httpOnly;
    public long expires;         // epoch ms; 0 = session cookie (does not expire on wall clock alone)

    public Cookie() {}

    public Cookie(String name, String value, String domain, String path, boolean secure, long expires) {
        this.name = name == null ? "" : name;
        this.value = value == null ? "" : value;
        this.domain = normalizeDomain(domain);
        this.path = (path == null || path.isEmpty()) ? "/" : path;
        this.secure = secure;
        this.expires = expires;
    }

    static String normalizeDomain(String d) {
        if (d == null) return "";
        String t = d.trim();
        if (t.startsWith(".")) t = t.substring(1);
        return t.toLowerCase(Locale.ROOT);
    }

    public boolean isExpired(long nowMillis) {
        return expires > 0 && expires <= nowMillis;
    }

    public boolean matches(HttpService svc, String reqPath) {
        if (svc == null) return false;
        if (secure && !svc.secure()) return false;
        if (isExpired(System.currentTimeMillis())) return false;
        return domainMatches(svc.host()) && pathMatches(reqPath);
    }

    private boolean domainMatches(String host) {
        if (domain == null || domain.isEmpty() || host == null || host.isEmpty()) return false;
        String d = normalizeDomain(domain);
        if (d.isEmpty()) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (hostOnly) return h.equals(d);
        return h.equals(d) || (!isIpLiteral(h) && h.endsWith("." + d));
    }

    static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        return host.indexOf(':') >= 0 || host.matches("[0-9.]+");
    }

    private boolean pathMatches(String p) {
        if (path == null || path.isEmpty() || !path.startsWith("/")) return false;
        if (path.equals("/")) return true;
        if (p == null || p.isEmpty()) p = "/";
        if (p.equals(path)) return true;
        return p.startsWith(path.endsWith("/") ? path : path + "/");
    }

    /** Identity for the jar: distinguishes host-only vs domain-scoped cookies cleanly. */
    public String key() {
        return name + "\0" + (hostOnly ? "H" : "D") + "\0" + normalizeDomain(domain) + "\0" + path;
    }

    /** Non-sensitive security attribute projection without exposing name or value. */
    public AttributeSummary attributeSummary() {
        return new AttributeSummary(secure, httpOnly, hostOnly, expires > 0, !hostOnly);
    }

    @Override public String toString() { return name + "=" + value; }
}
