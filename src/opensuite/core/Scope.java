package opensuite.core;

import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Suite-wide target scope: include and exclude rules, consulted by every tool,
 * so it lives once here.
 *
 * <p>A rule is one of two kinds. A <b>prefix</b> rule holds a URL prefix such as
 * {@code https://example.com/app} and matches every URL under it, optionally
 * on subdomains too; it is what the site map's "add to scope" and the simple
 * scope table create. An <b>advanced</b> rule holds a regex for each of the
 * protocol, host, port and file, as the original did.
 *
 * <p>Read on proxy connection threads, scan threads and crawler threads while
 * being edited on the event dispatch thread, so the rule lists are copy-on-write.
 * Invalid rules never fall back to substring matching and fail closed.
 */
public class Scope implements Serializable {
    private static final long serialVersionUID = 1L;

    public static final int MAX_RULES = 1000;
    public static final int MAX_PATTERN_LENGTH = 512;
    public static final int MAX_PREFIX_LENGTH = 2048;
    public static final int MAX_HOST_LENGTH = 1024;
    public static final int MAX_PATH_LENGTH = 32_768;
    public static final int MAX_QUANTIFIER_BOUND = 100;
    public static final int MAX_GROUP_DEPTH = 8;

    /** Operational path requesting a scope decision so passive collection, manual traffic, and automation stay distinct. */
    public enum Operation {
        PASSIVE_COLLECTION,
        MANUAL_REQUEST,
        DROP_GATE,
        PROXY_RULE,
        EXPORT_FILTER,
        AUTOMATED_SCAN
    }

    /** Explicit, auditable scope evaluation outcome bound to a scope revision. */
    public record Decision(boolean allowed, String reason, long scopeRevision, boolean emptyScope, boolean validScope) {}

    private enum Outcome { MATCH, NO_MATCH, INVALID }

    private static final Pattern QUANTIFIER_BRACES = Pattern.compile("\\{(\\d+)(?:,(\\d*))?\\}");

    public static class Rule implements Serializable {
        private static final long serialVersionUID = 1L;
        public boolean enabled = true;
        public String protocol = "any";   // any | http | https
        public String host = "";
        public String port = "";
        public String file = "";

        // A prefix rule: the URL prefix, and whether subdomains of its host count.
        // Null for an advanced (regex) rule.
        public String prefix;
        public boolean subdomains;

        // Compiled forms of the three patterns, rebuilt when the text changes.
        private transient Pattern hostPattern;
        private transient Pattern portPattern;
        private transient Pattern filePattern;
        private transient String compiledHost;
        private transient String compiledPort;
        private transient String compiledFile;
        private transient boolean hostInvalid;
        private transient boolean portInvalid;
        private transient boolean fileInvalid;

        // The parsed prefix, rebuilt when the text changes.
        private transient String parsedFor;
        private transient String pScheme, pHost, pPath;
        private transient int pPort;

        public Rule() {}
        public Rule(String protocol, String host, String port, String file) {
            this.protocol = protocol; this.host = host; this.port = port; this.file = file;
        }

        /** Deep copy of this rule, preserving configuration cleanly. */
        public synchronized Rule copy() {
            Rule r = new Rule(protocol, host, port, file);
            r.enabled = enabled;
            r.prefix = prefix;
            r.subdomains = subdomains;
            return r;
        }

        /** A prefix rule over {@code prefix}, normalised. Returns null for text that is not a valid HTTP(S) URL. */
        public static Rule prefix(String prefix, boolean subdomains) {
            String p = normalisePrefix(prefix);
            if (p == null) return null;
            Rule r = new Rule();
            r.prefix = p;
            r.subdomains = subdomains;
            return r;
        }

        public boolean isPrefix() { return prefix != null; }

        /** Validate this rule and return any human-readable errors (empty when valid). */
        public synchronized List<String> validate(boolean includeRule) {
            List<String> errors = new ArrayList<>();
            if (prefix != null) {
                String err = validatePrefixText(prefix);
                if (err != null) errors.add(err);
                return errors;
            }
            if (!isValidProtocol(protocol)) {
                errors.add("unsupported protocol '" + protocol + "' (expected any, http, or https)");
            }
            String hErr = validateRegex("host", host);
            if (hErr != null) errors.add(hErr);
            String pErr = validateRegex("port", port);
            if (pErr != null) errors.add(pErr);
            String fErr = validateRegex("file", file);
            if (fErr != null) errors.add(fErr);
            if (includeRule && enabled
                    && (host == null || host.isBlank())
                    && (port == null || port.isBlank())
                    && (file == null || file.isBlank())) {
                errors.add("advanced include rule must constrain at least one of host, port, or file");
            }
            return errors;
        }

        public List<String> validate() { return validate(false); }

        public boolean isValid(boolean includeRule) { return validate(includeRule).isEmpty(); }

        boolean matches(HttpService svc, String path) {
            return matchesOutcome(svc, path) == Outcome.MATCH;
        }

        Outcome matchesOutcome(HttpService svc, String path) {
            if (!enabled) return Outcome.NO_MATCH;
            if (!isValidService(svc)) return Outcome.NO_MATCH;
            if (prefix != null) return matchesPrefixOutcome(svc, path);
            if (!isValidProtocol(protocol)) return Outcome.INVALID;
            if (!isAnyProtocol(protocol)) {
                boolean wantSecure = "https".equalsIgnoreCase(protocol.trim());
                if (svc.secure() != wantSecure) return Outcome.NO_MATCH;
            }
            Outcome h = matchHost(svc.host());
            if (h != Outcome.MATCH) return h;
            Outcome p = matchPort(String.valueOf(svc.port()));
            if (p != Outcome.MATCH) return p;
            return matchFile(path == null ? "" : path);
        }

        private synchronized Outcome matchesPrefixOutcome(HttpService svc, String path) {
            if (!prefix.equals(parsedFor)) parsePrefix();
            if (pHost == null) return Outcome.INVALID;
            if (pScheme != null && svc.secure() != "https".equals(pScheme)) return Outcome.NO_MATCH;
            String h = svc.host().toLowerCase(Locale.ROOT);
            if (!h.equals(pHost) && !(subdomains && h.endsWith("." + pHost))) return Outcome.NO_MATCH;
            if (pPort > 0 && svc.port() != pPort) return Outcome.NO_MATCH;
            if (pPath.isEmpty() || pPath.equals("/")) return Outcome.MATCH;
            // A plain prefix: /app covers /app, /app/login and /application alike.
            String p = path == null ? "/" : path;
            if (p.length() > MAX_PATH_LENGTH) return Outcome.INVALID;
            return p.startsWith(pPath) ? Outcome.MATCH : Outcome.NO_MATCH;
        }

        private void parsePrefix() {
            parsedFor = prefix;
            pScheme = null; pHost = null; pPath = ""; pPort = 0;
            if (validatePrefixText(prefix) != null) return;
            try {
                String s = prefix.trim();
                boolean hasScheme = s.contains("://");
                java.net.URI u = new java.net.URI(hasScheme ? s : "http://" + s);
                if (u.getHost() == null || u.getHost().isBlank()) return;
                if (hasScheme && u.getScheme() != null) pScheme = u.getScheme().toLowerCase(Locale.ROOT);
                pHost = u.getHost().toLowerCase(Locale.ROOT);
                pPort = u.getPort() > 0 ? u.getPort()
                        : (pScheme == null ? 0 : ("https".equals(pScheme) ? 443 : 80));
                pPath = u.getRawPath() == null ? "" : u.getRawPath();
            } catch (Exception e) {
                pHost = null;
            }
        }

        private synchronized Outcome matchHost(String value) {
            if (host == null || host.isBlank()) return Outcome.MATCH;
            if (!host.equals(compiledHost)) {
                hostPattern = compileSafe(host);
                hostInvalid = hostPattern == null;
                compiledHost = host;
            }
            if (hostInvalid) return Outcome.INVALID;
            return apply(hostPattern, host, value);
        }

        private synchronized Outcome matchPort(String value) {
            if (port == null || port.isBlank()) return Outcome.MATCH;
            if (!port.equals(compiledPort)) {
                portPattern = compileSafe(port);
                portInvalid = portPattern == null;
                compiledPort = port;
            }
            if (portInvalid) return Outcome.INVALID;
            return apply(portPattern, port, value);
        }

        private synchronized Outcome matchFile(String value) {
            if (file == null || file.isBlank()) return Outcome.MATCH;
            if (!file.equals(compiledFile)) {
                filePattern = compileSafe(file);
                fileInvalid = filePattern == null;
                compiledFile = file;
            }
            if (fileInvalid) return Outcome.INVALID;
            return apply(filePattern, file, value);
        }

        private static Pattern compileSafe(String pattern) {
            if (pattern == null || pattern.length() > MAX_PATTERN_LENGTH || pattern.indexOf('\0') >= 0) return null;
            if (hasExcessiveQuantifiers(pattern)) return null;
            try {
                return Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException e) {
                return null;
            }
        }

        /**
         * Evaluate a compiled regex under both a wall-clock deadline and a read-step
         * cap. Invalid or timed-out patterns never fall back to substring matching.
         */
        private static Outcome apply(Pattern compiled, String source, String value) {
            if (compiled == null) return Outcome.INVALID;
            String text = value == null ? "" : value;
            if (text.length() > MAX_PATH_LENGTH) return Outcome.INVALID;
            try {
                return compiled.matcher(DeadlineText.within(text, MATCH_LIMIT_MS, MAX_MATCH_READS)).find()
                        ? Outcome.MATCH : Outcome.NO_MATCH;
            } catch (DeadlineText.TimeUp e) {
                warnSlow(source);
                return Outcome.INVALID;
            }
        }

        /** How long one scope pattern may take on one host, port or path. */
        static final long MATCH_LIMIT_MS = 25;
        static final long MAX_MATCH_READS = 200_000L;
        private static final java.util.Set<String> WARNED = java.util.concurrent.ConcurrentHashMap.newKeySet();

        private static void warnSlow(String source) {
            if (WARNED.add(source)) {
                opensuite.core.Debug.log("scope pattern exceeded safety limit (" + MATCH_LIMIT_MS + " ms / "
                        + MAX_MATCH_READS + " steps) and failed closed: " + source);
            }
        }

        /**
         * The rule in one readable line: the prefix itself, or for an advanced
         * rule the parts it constrains, such as {@code file matches logout}.
         */
        public String describe() {
            if (prefix != null) return prefix;
            StringBuilder b = new StringBuilder();
            if (!"any".equalsIgnoreCase(protocol)) b.append(protocol).append(" ");
            if (host != null && !host.isBlank()) b.append("host matches ").append(display(host)).append("; ");
            if (port != null && !port.isBlank()) b.append("port ").append(display(port)).append("; ");
            if (file != null && !file.isBlank()) b.append("file matches ").append(display(file)).append("; ");
            String s = b.toString().trim();
            if (s.endsWith(";")) s = s.substring(0, s.length() - 1);
            return s.isEmpty() ? "any URL" : s;
        }

        @Override public String toString() { return describe(); }

        /**
         * The rule as one regex over a whole URL ({@code scheme://host:port/path}),
         * which is how the scan engine takes a scope. A prefix rule converts
         * exactly. An advanced rule's three patterns are matched by search
         * against the host, port and path, so each is embedded between
         * wildcards; a leading {@code ^} or trailing {@code $} on the file
         * pattern keeps its anchoring. Null when the rule is disabled or has no
         * usable host.
         */
        public synchronized String urlRegex() {
            if (!enabled || !validate(false).isEmpty()) return null;
            if (prefix != null) {
                if (!prefix.equals(parsedFor)) parsePrefix();
                if (pHost == null) return null;
                String scheme = pScheme == null ? "https?" : Pattern.quote(pScheme);
                String hostPart = (subdomains ? "(?:[^/:]+\\.)?" : "") + Pattern.quote(pHost);
                // A URL may leave out only its own scheme's default port: a
                // site on a port of its own is that port only. A rule without
                // a scheme takes either, so either default may be left out.
                boolean dflt = pScheme == null ? pPort == 80 || pPort == 443
                        : pPort == ("https".equals(pScheme) ? 443 : 80);
                String portPart = pPort > 0 ? "(?::" + pPort + ")" + (dflt ? "?" : "") : "(?::\\d+)?";
                String pathPart = (pPath.isEmpty() || pPath.equals("/"))
                        ? "(?:/.*)?" : Pattern.quote(pPath) + ".*";
                return compileCheckedUrlRegex("(?i)^" + scheme + "://" + hostPart + portPart + pathPart + "$");
            }
            String scheme = isAnyProtocol(protocol) ? "https?" : protocol.trim().toLowerCase(Locale.ROOT);
            String hostPart;
            if (host == null || host.isBlank()) {
                hostPart = "[^/:]+";
            } else {
                boolean head = host.startsWith("^");
                boolean tail = hasUnescapedDollar(host);
                hostPart = (head ? "" : "[^/:]*") + "(?:" + unanchored(host) + ")" + (tail ? "" : "[^/:]*");
            }
            String portPart;
            if (port == null || port.isBlank()) {
                portPart = "(?::\\d+)?";
            } else {
                // A port pattern that admits the scheme's default port must
                // also accept a URL that leaves the port out, as the engine
                // writes them; "any" takes either scheme, so either default.
                boolean dflt = isAnyProtocol(protocol)
                        ? (matchPort("80") == Outcome.MATCH || matchPort("443") == Outcome.MATCH)
                        : (matchPort("https".equalsIgnoreCase(protocol.trim()) ? "443" : "80") == Outcome.MATCH);
                portPart = "(?::\\d*(?:" + unanchored(port) + ")\\d*)" + (dflt ? "?" : "");
            }
            String pathPart;
            if (file == null || file.isBlank()) {
                pathPart = "(?:/.*)?";
            } else {
                String f = file;
                boolean head = f.startsWith("^");
                boolean tail = hasUnescapedDollar(f);
                if (head) f = f.substring(1);
                if (tail) f = f.substring(0, f.length() - 1);
                // The pattern is matched against the path, so a trailing $
                // ends the path; the engine's URL may still carry a query.
                pathPart = "(?=/)" + (head ? "" : ".*") + "(?:" + f + ")" + (tail ? "(?:\\?.*)?" : ".*");
            }
            return compileCheckedUrlRegex("(?i)^" + scheme + "://" + hostPart + portPart + pathPart + "$");
        }

        private static String compileCheckedUrlRegex(String candidate) {
            try {
                Pattern.compile(candidate);
                return candidate;
            } catch (PatternSyntaxException e) {
                return null;
            }
        }

        /** True when {@code s} ends with an unescaped {@code $} anchor (even number of preceding backslashes). */
        private static boolean hasUnescapedDollar(String s) {
            if (s == null || !s.endsWith("$")) return false;
            int bs = 0;
            for (int i = s.length() - 2; i >= 0 && s.charAt(i) == '\\'; i--) bs++;
            return (bs & 1) == 0;
        }

        /** A search pattern without its outer anchors, ready to sit inside a group. */
        private static String unanchored(String re) {
            String s = re;
            if (s.startsWith("^")) s = s.substring(1);
            if (hasUnescapedDollar(s)) s = s.substring(0, s.length() - 1);
            return s;
        }
    }

    /** True when {@code protocol} is empty/any/http/https. Rejects unsupported schemes like ftp. */
    public static boolean isValidProtocol(String protocol) {
        if (protocol == null || protocol.isBlank()) return true;
        String p = protocol.trim().toLowerCase(Locale.ROOT);
        return "any".equals(p) || "http".equals(p) || "https".equals(p);
    }

    private static boolean isAnyProtocol(String protocol) {
        return protocol == null || protocol.isBlank() || "any".equalsIgnoreCase(protocol.trim());
    }

    public static boolean isValidService(HttpService svc) {
        return svc != null && svc.host() != null && !svc.host().isBlank()
                && svc.host().length() <= MAX_HOST_LENGTH
                && svc.port() >= 1 && svc.port() <= 65535;
    }

    /** Validate a regex field for length, syntax, backreferences, quantifier bounds, and nested quantifiers. */
    public static String validateRegex(String field, String pattern) {
        if (pattern == null || pattern.isBlank()) return null;
        if (pattern.length() > MAX_PATTERN_LENGTH) {
            return field + " regex exceeds maximum length (" + MAX_PATTERN_LENGTH + ")";
        }
        for (int i = 0; i < pattern.length(); i++) {
            char ch = pattern.charAt(i);
            if (ch == '\0' || ch == '\r' || ch == '\n') {
                return field + " regex contains invalid control characters";
            }
        }
        String structural = checkRegexStructure(field, pattern);
        if (structural != null) return structural;
        try {
            Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
            return null;
        } catch (PatternSyntaxException e) {
            return field + " regex is invalid: " + e.getDescription();
        }
    }

    private static boolean hasExcessiveQuantifiers(String pattern) {
        return checkRegexStructure("rule", pattern) != null;
    }

    private static String checkRegexStructure(String field, String pattern) {
        Matcher m = QUANTIFIER_BRACES.matcher(pattern);
        while (m.find()) {
            try {
                int lo = Integer.parseInt(m.group(1));
                int hi = (m.group(2) != null && !m.group(2).isEmpty()) ? Integer.parseInt(m.group(2)) : lo;
                if (lo > MAX_QUANTIFIER_BOUND || hi > MAX_QUANTIFIER_BOUND) {
                    return field + " regex quantifier bound exceeds " + MAX_QUANTIFIER_BOUND;
                }
            } catch (NumberFormatException e) {
                return field + " regex quantifier bound is out of range";
            }
        }
        boolean[] groupHasRepeat = new boolean[MAX_GROUP_DEPTH + 2];
        int depth = 0;
        boolean inLiteral = false;
        boolean inCharClass = false;
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (inLiteral) {
                if (c == '\\' && i + 1 < pattern.length() && pattern.charAt(i + 1) == 'E') {
                    inLiteral = false;
                    i++;
                }
                continue;
            }
            if (c == '\\') {
                if (i + 1 >= pattern.length()) break;
                char next = pattern.charAt(i + 1);
                if (!inCharClass && next == 'Q') {
                    inLiteral = true;
                    i++;
                    continue;
                }
                if (!inCharClass && ((next >= '1' && next <= '9') || next == 'k')) {
                    return field + " regex must not use backreferences";
                }
                i++;
                continue;
            }
            if (inCharClass) {
                if (c == ']') inCharClass = false;
                continue;
            }
            if (c == '[') {
                inCharClass = true;
                continue;
            }
            if (c == '(') {
                if (++depth > MAX_GROUP_DEPTH) {
                    return field + " regex group nesting exceeds " + MAX_GROUP_DEPTH;
                }
                groupHasRepeat[depth] = false;
                continue;
            }
            if (c == ')') {
                boolean innerRepeated = depth > 0 && groupHasRepeat[depth];
                if (depth > 0) depth--;
                int nextIdx = i + 1;
                if (nextIdx < pattern.length()) {
                    char q = pattern.charAt(nextIdx);
                    boolean outerRepeating = (q == '*' || q == '+' || q == '{');
                    if (outerRepeating) {
                        if (q == '{') {
                            int close = pattern.indexOf('}', nextIdx);
                            String inside = close > nextIdx ? pattern.substring(nextIdx + 1, close) : "";
                            if ("0".equals(inside) || "1".equals(inside) || "0,1".equals(inside)) outerRepeating = false;
                        }
                        if (outerRepeating) {
                            if (innerRepeated) {
                                return field + " regex contains nested quantifiers";
                            }
                            groupHasRepeat[depth] = true;
                        }
                    } else if (q == '?') {
                        if (innerRepeated) groupHasRepeat[depth] = true;
                    }
                }
                if (innerRepeated) groupHasRepeat[depth] = true;
                continue;
            }
            if (c == '*' || c == '+' || c == '{') {
                groupHasRepeat[depth] = true;
            }
        }
        return null;
    }

    /** Validate a URL prefix rule (allowing scheme-less host[:port][/path] for legacy bare rules). */
    public static String validatePrefixText(String text) {
        if (text == null || text.isBlank()) return "prefix must not be blank";
        String s = text.trim();
        if (s.length() > MAX_PREFIX_LENGTH) return "prefix exceeds maximum length (" + MAX_PREFIX_LENGTH + ")";
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch <= 0x20 || ch == 0x7f) return "prefix must not contain whitespace or control characters";
        }
        if (s.indexOf('?') >= 0 || s.indexOf('#') >= 0) return "prefix must not contain query or fragment components";
        int schemeSep = s.indexOf("://");
        if (schemeSep >= 0) {
            String scheme = s.substring(0, schemeSep).toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                return "unsupported URL scheme '" + scheme + "' (only http and https are allowed)";
            }
        }
        try {
            java.net.URI u = new java.net.URI(schemeSep >= 0 ? s : "http://" + s);
            if (u.getRawUserInfo() != null) return "prefix must not contain embedded user credentials";
            if (u.getHost() == null || u.getHost().isBlank()) return "prefix has no valid host";
            String auth = u.getRawAuthority();
            if (auth != null) {
                int portColon = auth.lastIndexOf(':');
                int bracket = auth.lastIndexOf(']');
                if (portColon > bracket) {
                    String portStr = auth.substring(portColon + 1);
                    if (portStr.isEmpty()) return "prefix has trailing ':' without port";
                    int p = Integer.parseInt(portStr);
                    if (p < 1 || p > 65535) return "prefix port out of range (1-65535)";
                }
            }
            String rawPath = u.getRawPath();
            if (rawPath != null && (rawPath.equals("/..") || rawPath.contains("/../") || rawPath.endsWith("/.."))) {
                return "prefix path must not contain '..' dot segments";
            }
            return null;
        } catch (Exception e) {
            return "malformed URL prefix: " + s;
        }
    }

    /**
     * Tidy a typed prefix: trim, add {@code https://} when no scheme was given,
     * lower-case the host and drop a default port. Null when it is not a valid HTTP(S) URL.
     */
    public static String normalisePrefix(String text) {
        if (validatePrefixText(text) != null) return null;
        String s = text.trim();
        try {
            java.net.URI u = new java.net.URI(s.contains("://") ? s : "https://" + s);
            if (u.getHost() == null || u.getHost().isEmpty()) return null;
            String scheme = u.getScheme() == null ? "https" : u.getScheme().toLowerCase(Locale.ROOT);
            int port = u.getPort();
            boolean defaultPort = port <= 0 || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80);
            String path = u.getRawPath() == null ? "" : u.getRawPath();
            if (path.equals("/")) path = "";
            return scheme + "://" + u.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port) + path;
        } catch (Exception e) {
            return null;
        }
    }

    private final List<Rule> include = new CopyOnWriteArrayList<>();
    private final List<Rule> exclude = new CopyOnWriteArrayList<>();
    private transient AtomicLong revision = new AtomicLong(1);

    /** A scope starts with nothing included and nothing excluded. */
    public Scope() {}

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        if (include == null || exclude == null) {
            throw new InvalidObjectException("deserialized Scope has null rule list");
        }
        revision = new AtomicLong(1);
    }

    private AtomicLong rev() {
        if (revision == null) revision = new AtomicLong(1);
        return revision;
    }

    /** Monotonic revision incremented on structural edits and scopeChanged notifications. */
    public long revision() { return rev().get(); }
    public long markChanged() { return rev().incrementAndGet(); }

    /** Deep-copy this scope into an isolated snapshot for task admission. */
    public Scope copy() {
        Scope out = new Scope();
        for (Rule r : include) if (r != null) out.include.add(r.copy());
        for (Rule r : exclude) if (r != null) out.exclude.add(r.copy());
        out.rev().set(revision());
        return out;
    }

    /** Replace rules atomically from a validated source and advance revision. */
    public void replaceFrom(Scope source) {
        include.clear();
        exclude.clear();
        if (source != null) {
            for (Rule r : source.include) if (r != null) include.add(r.copy());
            for (Rule r : source.exclude) if (r != null) exclude.add(r.copy());
        }
        markChanged();
    }

    /** Validate every rule in this scope; returns human-readable errors (empty when valid). */
    public List<String> validate() {
        List<String> errors = new ArrayList<>();
        if (include.size() > MAX_RULES) errors.add("include rule count exceeds " + MAX_RULES);
        if (exclude.size() > MAX_RULES) errors.add("exclude rule count exceeds " + MAX_RULES);
        int idx = 0;
        for (Rule r : include) {
            idx++;
            if (r == null) { errors.add("include rule #" + idx + " is null"); continue; }
            for (String e : r.validate(true)) errors.add("include[" + idx + "]: " + e);
        }
        idx = 0;
        for (Rule r : exclude) {
            idx++;
            if (r == null) { errors.add("exclude rule #" + idx + " is null"); continue; }
            for (String e : r.validate(false)) errors.add("exclude[" + idx + "]: " + e);
        }
        return errors;
    }

    public boolean isValid() { return validate().isEmpty(); }

    public void validateOrThrow() {
        List<String> errs = validate();
        if (!errs.isEmpty()) throw new IllegalStateException("Invalid scope configuration: " + String.join("; ", errs));
    }

    public List<Rule> include() { return include; }
    public List<Rule> exclude() { return exclude; }

    /**
     * Explicit, documented scope evaluation across operational paths so
     * passive traffic collection, manual researcher requests, and automated
     * scanning apply consistent fail-closed safety guarantees.
     */
    public Decision evaluate(Operation op, HttpService svc, String path) {
        long rev = revision();
        boolean empty = isEmpty();
        List<String> errs = validate();
        boolean valid = errs.isEmpty();
        if (op == Operation.MANUAL_REQUEST) {
            return new Decision(true, "manual researcher-directed request (subject to drop gate if enabled)", rev, empty, valid);
        }
        if (op == Operation.PASSIVE_COLLECTION && empty) {
            if (!valid) {
                return new Decision(false, "passive collection refused: invalid exclude rule (" + errs.get(0) + ")", rev, true, false);
            }
            if (!exclude.isEmpty() && isValidService(svc)) {
                try {
                    for (Rule r : exclude) {
                        if (r == null) {
                            return new Decision(false, "excluded by corrupt target scope rule", rev, true, true);
                        }
                        Outcome o = r.matchesOutcome(svc, path);
                        if (o == Outcome.MATCH || o == Outcome.INVALID) {
                            return new Decision(false, "excluded by target scope rule", rev, true, true);
                        }
                    }
                } catch (RuntimeException e) {
                    return new Decision(false, "excluded by target scope rule evaluation error", rev, true, true);
                }
            }
            return new Decision(true, "passive collection allowed with empty target scope", rev, true, true);
        }
        if (!valid) {
            return new Decision(false, "invalid scope configuration: " + errs.get(0), rev, empty, false);
        }
        if (empty) {
            return new Decision(false, "empty scope cannot authorize " + op.name().toLowerCase(Locale.ROOT), rev, true, true);
        }
        if (!isValidService(svc)) {
            return new Decision(false, "invalid or missing target service", rev, false, true);
        }
        boolean in = isInScope(svc, path);
        return new Decision(in, in ? "within authorized target scope" : "outside authorized target scope", rev, false, true);
    }

    /**
     * Convert a stored scope pattern back to readable text, for display or for
     * seeding a URL field. Rules created automatically from a target wrap the
     * host or path in regex anchors and a {@code \Q...\E} literal quote, so the
     * raw pattern reads {@code ^\Qexample.com\E$}; strip those so the user sees
     * {@code example.com}. A hand-written regex has no {@code \Q...\E} and comes
     * back with only its anchors removed. Hosts and paths never contain the
     * literal text {@code \E}, so the markers can be removed directly.
     */
    public static String display(String pattern) {
        if (pattern == null) return "";
        String s = pattern;
        if (s.startsWith("^")) s = s.substring(1);
        if (s.endsWith("$")) s = s.substring(0, s.length() - 1);
        return s.replace("\\Q", "").replace("\\E", "");
    }

    public boolean isInScope(HttpService svc, String path) {
        try {
            if (!isValidService(svc)) return false;
            boolean in = false;
            for (Rule r : include) {
                if (r == null) continue;
                if (r.matchesOutcome(svc, path) == Outcome.MATCH) { in = true; break; }
            }
            if (!in) return false;
            for (Rule r : exclude) {
                if (r == null) return false; // fail closed on corrupt exclude entry
                Outcome o = r.matchesOutcome(svc, path);
                if (o == Outcome.MATCH || o == Outcome.INVALID) return false; // fail closed if exclude rule fails or times out
            }
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    public boolean isInScope(LogEntry e) {
        return e != null && isInScope(e.service(), e.request() == null ? "/" : e.request().path());
    }

    /** The prefix that names a host, or a path below it, as a rule would hold it. */
    public static String prefixFor(HttpService svc, String path, boolean wholeHost) {
        if (!isValidService(svc)) return null;
        return normalisePrefix(svc.url() + (wholeHost || path == null ? "" : path));
    }

    /** Add an include rule covering a host, or a path prefix below it. */
    public void includeUrl(HttpService svc, String path, boolean wholeHost) {
        String p = prefixFor(svc, path, wholeHost);
        if (p == null) return;
        for (Rule r : include) if (r != null && p.equals(r.prefix)) { r.enabled = true; markChanged(); return; }
        Rule added = Rule.prefix(p, false);
        if (added != null) { include.add(added); markChanged(); }
    }

    /**
     * The prefixes that stand for the site a scan was started on, and for
     * nothing wider: that scheme, host and port. A scan of one port must not
     * put the host's other ports in scope, where another application may be
     * running that nobody asked to have tested.
     *
     * <p>A site on the usual port is covered over http and https alike (ports
     * 80 and 443 only), since the one commonly redirects to the other and
     * both are the same site. A site on a port of its own is that port only.
     */
    public static java.util.List<String> sitePrefixes(HttpService svc) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (!isValidService(svc)) return out;
        String own = prefixFor(svc, null, true);
        if (own != null) out.add(own);
        if (svc.port() == (svc.secure() ? 443 : 80)) {
            String other = prefixFor(HttpService.of(svc.host(), svc.secure() ? 80 : 443, !svc.secure()), null, true);
            if (other != null && !out.contains(other)) out.add(other);
        }
        return out;
    }

    /** Include the site a scan was started on: see {@link #sitePrefixes}. */
    public void includeSite(HttpService svc) {
        boolean changed = false;
        for (String p : sitePrefixes(svc)) {
            boolean have = false;
            for (Rule r : include) if (r != null && p.equals(r.prefix)) {
                if (!r.enabled) { r.enabled = true; changed = true; }
                have = true;
            }
            if (!have) {
                Rule added = Rule.prefix(p, false);
                if (added != null) { include.add(added); changed = true; }
            }
        }
        if (changed) markChanged();
    }

    public void excludeUrl(HttpService svc, String path, boolean wholeHost) {
        String p = prefixFor(svc, path, wholeHost);
        if (p == null) return;
        for (Rule r : exclude) if (r != null && p.equals(r.prefix)) { r.enabled = true; markChanged(); return; }
        Rule added = Rule.prefix(p, false);
        if (added != null) { exclude.add(added); markChanged(); }
    }

    /**
     * Take a host or path out of scope the way the site map menu means it: an
     * include rule for exactly that prefix is removed; otherwise, when it is
     * in scope through a wider rule, an exclude rule for it is added.
     */
    public void removeUrl(HttpService svc, String path, boolean wholeHost) {
        String p = prefixFor(svc, path, wholeHost);
        if (p == null) return;
        boolean removed = include.removeIf(r -> r != null && p.equals(r.prefix));
        if (removed) markChanged();
        if (!removed && isInScope(svc, wholeHost ? "/" : path)) excludeUrl(svc, path, wholeHost);
    }

    public void removeIncludeFor(HttpService svc, String path) {
        if (include.removeIf(r -> r != null && r.matches(svc, path))) markChanged();
    }

    public boolean isEmpty() {
        for (Rule r : include) if (r != null && r.enabled) return false;
        return true;
    }
}
