package opensuite.analysis.api;

import java.util.Locale;
import java.util.Set;

/** Weak contextual hints only. Presence of a credential carrier never establishes authentication. */
public record RequestContext(boolean authorization, boolean sessionCookie) {
    // Generic credential terms. A word in an unrelated name is insufficient.
    private static final Set<String> SESSION_WORDS = Set.of(
            "sid", "ssid", "sess", "session", "auth", "jwt", "oauth", "sso", "login",
            "credential", "bearer", "apikey", "remember");

    public static RequestContext inspect(PassiveContext ctx) {
        boolean authorization = ctx.requestHeaders("Authorization").stream().anyMatch(s -> !s.isBlank());
        boolean cookie = ctx.requestHeaders("Cookie").stream().anyMatch(s -> hasSessionPair(s, false));
        return new RequestContext(authorization, cookie);
    }

    public boolean hasHint() { return authorization || sessionCookie; }

    public String description() {
        return authorization ? "an Authorization header" : sessionCookie
                ? "a cookie with a session-like name" : "no credential indicator";
    }

    public static boolean setsSessionCookie(PassiveContext ctx) {
        return ctx.responseHeaders("Set-Cookie").stream().anyMatch(s -> hasSessionPair(s, true));
    }

    private static boolean hasSessionPair(String line, boolean response) {
        for (int start = 0; start < line.length();) {
            int end = line.indexOf(';', start);
            if (end < 0) end = line.length();
            int eq = line.indexOf('=', start, end);
            if (eq > start && sessionName(line.substring(start, eq))) {
                String value = line.substring(eq + 1, end).trim();
                if (!value.isEmpty() && !value.equals("\"\"")) return true;
            }
            if (response) break; // Set-Cookie attributes are never cookie names.
            start = end + 1;
        }
        return false;
    }

    public static boolean csrfName(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.contains("csrf") || lower.contains("xsrf") || lower.contains("antiforgery");
    }

    public static boolean sessionName(String name) {
        if (name == null || name.isBlank() || csrfName(name)) return false;
        String lower = name.trim().toLowerCase(Locale.ROOT);
        int end = lower.length();
        while (end > 0 && !Character.isLetterOrDigit(lower.charAt(end - 1))) end--;
        int start = end;
        while (start > 0 && Character.isLetterOrDigit(lower.charAt(start - 1))) start--;
        String word = lower.substring(start, end);
        if (SESSION_WORDS.contains(word) || word.endsWith("sessionid") || word.endsWith("sessid")) return true;
        // Qualifiers such as "id" and "token" require a credential word before them.
        if (!word.equals("id") && !word.equals("token") && !word.equals("key")) return false;
        int prefixEnd = start;
        while (prefixEnd > 0 && !Character.isLetterOrDigit(lower.charAt(prefixEnd - 1))) prefixEnd--;
        int prefix = prefixEnd;
        while (prefix > 0 && Character.isLetterOrDigit(lower.charAt(prefix - 1))) prefix--;
        String prior = lower.substring(prefix, prefixEnd);
        return SESSION_WORDS.contains(prior) || (prior.equals("api") && word.equals("key"))
                || (word.equals("token") && (prior.equals("access") || prior.equals("refresh")));
    }
}
