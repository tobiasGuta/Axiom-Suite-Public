package opensuite.core;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Dependency-free JSON codec for exporting and importing {@code target.scope}
 * settings (including standard bug-bounty {@code target.scope} JSON files).
 */
public final class ScopeJson {

    private ScopeJson() {}

    /** Maximum JSON file/payload size accepted for import (2 MiB). */
    public static final int MAX_JSON_CHARS = 2 * 1024 * 1024;
    private static final int MAX_DEPTH = 64;

    /** Parsed scope plus its {@code advanced_mode} flag. */
    public record LoadedScope(Scope scope, boolean advancedMode) {}

    /** Serialize {@code scope} and {@code advancedMode} into a pretty-printed {@code target.scope} JSON document. */
    public static String toJson(Scope scope, boolean advancedMode) {
        Scope s = scope == null ? new Scope() : scope;
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\n");
        sb.append("  \"target\": {\n");
        sb.append("    \"scope\": {\n");
        sb.append("      \"advanced_mode\": ").append(advancedMode).append(",\n");
        sb.append("      \"include\": ");
        appendRuleArray(sb, s.include(), "      ");
        sb.append(",\n");
        sb.append("      \"exclude\": ");
        appendRuleArray(sb, s.exclude(), "      ");
        sb.append('\n');
        sb.append("    }\n");
        sb.append("  }\n");
        sb.append("}\n");
        return sb.toString();
    }

    /** Parse and validate a {@code target.scope} JSON document without mutating any live {@link Scope}. */
    public static LoadedScope fromJson(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("JSON input is empty");
        }
        if (json.length() > MAX_JSON_CHARS) {
            throw new IllegalArgumentException("JSON input exceeds maximum size (" + MAX_JSON_CHARS + " chars)");
        }
        Object rootObj = new Parser(json).parseRoot();
        Map<String, Object> root = asObject(rootObj, "root");
        Object targetVal = root.get("target");
        if (targetVal == null) {
            throw new IllegalArgumentException("Missing required 'target' object");
        }
        Map<String, Object> target = asObject(targetVal, "target");
        Object scopeVal = target.get("scope");
        if (scopeVal == null) {
            throw new IllegalArgumentException("Missing required 'target.scope' object");
        }
        Map<String, Object> scopeObj = asObject(scopeVal, "target.scope");

        boolean hasInclude = scopeObj.containsKey("include");
        boolean hasExclude = scopeObj.containsKey("exclude");
        boolean hasAdv = scopeObj.containsKey("advanced_mode");
        if (!hasInclude && !hasExclude && !hasAdv) {
            throw new IllegalArgumentException("'target.scope' must define 'include', 'exclude', or 'advanced_mode'");
        }

        Scope candidate = new Scope();
        boolean sawAdvancedRule = false;
        if (hasInclude && scopeObj.get("include") != null) {
            sawAdvancedRule |= parseRules(asArray(scopeObj.get("include"), "target.scope.include"),
                    candidate.include(), "include");
        }
        if (hasExclude && scopeObj.get("exclude") != null) {
            sawAdvancedRule |= parseRules(asArray(scopeObj.get("exclude"), "target.scope.exclude"),
                    candidate.exclude(), "exclude");
        }

        boolean advancedMode;
        if (hasAdv && scopeObj.get("advanced_mode") != null) {
            advancedMode = asBoolean(scopeObj.get("advanced_mode"), "target.scope.advanced_mode");
        } else {
            advancedMode = sawAdvancedRule;
        }

        List<String> errors = candidate.validate();
        if (!errors.isEmpty()) {
            throw new IllegalArgumentException("Invalid scope rule: " + String.join("; ", errors));
        }
        return new LoadedScope(candidate, advancedMode);
    }

    /** Write {@code scope} and {@code advancedMode} as UTF-8 JSON to {@code path}. */
    public static void saveToFile(Scope scope, boolean advancedMode, Path path) throws IOException {
        if (path == null) throw new IllegalArgumentException("path must not be null");
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(path)) {
            throw new IOException("Refusing to overwrite symbolic link: " + path);
        }
        Files.writeString(path, toJson(scope, advancedMode), StandardCharsets.UTF_8);
    }

    /** Read, parse, and validate a {@code target.scope} JSON file from {@code path}. */
    public static LoadedScope loadFromFile(Path path) throws IOException {
        if (path == null) throw new IllegalArgumentException("path must not be null");
        if (!Files.exists(path)) {
            throw new IOException("File does not exist: " + path);
        }
        long size = Files.size(path);
        if (size > MAX_JSON_CHARS * 4L) {
            throw new IllegalArgumentException("File exceeds maximum size limit");
        }
        String text = Files.readString(path, StandardCharsets.UTF_8);
        return fromJson(text);
    }

    /**
     * Derive {@code {protocol, host, port, file}} regex fields for a prefix rule,
     * or return the advanced rule's own fields if it is not a prefix rule.
     */
    public static String[] prefixToAdvancedFields(Scope.Rule rule) {
        if (rule == null) return new String[]{"any", "", "", ""};
        if (!rule.isPrefix()) {
            return new String[]{
                    normProtocol(rule.protocol),
                    nz(rule.host),
                    nz(rule.port),
                    nz(rule.file)
            };
        }
        String raw = rule.prefix == null ? "" : rule.prefix.trim();
        if (raw.isEmpty()) return new String[]{"any", "", "", ""};
        try {
            boolean hasScheme = raw.contains("://");
            URI u = new URI(hasScheme ? raw : "https://" + raw);
            String proto = hasScheme && u.getScheme() != null
                    ? normProtocol(u.getScheme())
                    : "any";
            String h = u.getHost();
            String hostRegex = "";
            if (h != null && !h.isBlank()) {
                String escapedHost = escapeRegexLiteral(h.toLowerCase(Locale.ROOT));
                hostRegex = rule.subdomains ? "(^|\\.)" + escapedHost + "$" : "^" + escapedHost + "$";
            }
            String portRegex = u.getPort() > 0 ? "^" + u.getPort() + "$" : "";
            String p = u.getRawPath();
            String fileRegex = (p == null || p.isEmpty() || "/".equals(p)) ? "" : "^" + escapeRegexLiteral(p);
            return new String[]{proto, hostRegex, portRegex, fileRegex};
        } catch (Exception e) {
            return new String[]{"any", "", "", ""};
        }
    }

    /** Escape regex metacharacters without {@code \Q...\E} markers. */
    public static String escapeRegexLiteral(String s) {
        if (s == null || s.isEmpty()) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (".+*?^$()[]{}|\\".indexOf(c) >= 0) {
                out.append('\\');
            }
            out.append(c);
        }
        return out.toString();
    }

    private static boolean parseRules(List<Object> arr, List<Scope.Rule> dest, String section) {
        if (arr.size() > Scope.MAX_RULES) {
            throw new IllegalArgumentException(section + " rule count exceeds " + Scope.MAX_RULES);
        }
        boolean anyAdvanced = false;
        for (int i = 0; i < arr.size(); i++) {
            String ctxPath = "target.scope." + section + "[" + i + "]";
            Map<String, Object> obj = asObject(arr.get(i), ctxPath);
            boolean enabled = !obj.containsKey("enabled") || obj.get("enabled") == null
                    ? true
                    : asBoolean(obj.get("enabled"), ctxPath + ".enabled");

            Object prefixVal = obj.get("prefix");
            if (prefixVal != null) {
                String rawPrefix = asString(prefixVal, ctxPath + ".prefix");
                boolean subdomains = obj.containsKey("include_subdomains") && obj.get("include_subdomains") != null
                        && asBoolean(obj.get("include_subdomains"), ctxPath + ".include_subdomains");
                String prefixErr = Scope.validatePrefixText(rawPrefix);
                if (prefixErr != null) {
                    throw new IllegalArgumentException(ctxPath + ": " + prefixErr);
                }
                Scope.Rule r;
                if (rawPrefix.contains("://")) {
                    r = Scope.Rule.prefix(rawPrefix, subdomains);
                    if (r == null) throw new IllegalArgumentException(ctxPath + ": invalid URL prefix");
                } else {
                    r = new Scope.Rule();
                    r.prefix = rawPrefix.trim();
                    r.subdomains = subdomains;
                }
                r.enabled = enabled;
                dest.add(r);
            } else {
                String protocol = obj.containsKey("protocol") && obj.get("protocol") != null
                        ? normProtocol(asString(obj.get("protocol"), ctxPath + ".protocol"))
                        : "any";
                String host = obj.containsKey("host") && obj.get("host") != null
                        ? asString(obj.get("host"), ctxPath + ".host")
                        : "";
                String port = obj.containsKey("port") && obj.get("port") != null
                        ? asString(obj.get("port"), ctxPath + ".port")
                        : "";
                String file = obj.containsKey("file") && obj.get("file") != null
                        ? asString(obj.get("file"), ctxPath + ".file")
                        : "";
                Scope.Rule r = new Scope.Rule(protocol, host, port, file);
                r.enabled = enabled;
                dest.add(r);
                anyAdvanced = true;
            }
        }
        return anyAdvanced;
    }

    private static void appendRuleArray(StringBuilder sb, List<Scope.Rule> rules, String indent) {
        if (rules == null || rules.isEmpty()) {
            sb.append("[]");
            return;
        }
        sb.append("[\n");
        String itemIndent = indent + "  ";
        String fieldIndent = itemIndent + "  ";
        boolean first = true;
        for (Scope.Rule r : rules) {
            if (r == null) continue;
            if (!first) sb.append(",\n");
            first = false;
            String[] fields = prefixToAdvancedFields(r);
            sb.append(itemIndent).append("{\n");
            sb.append(fieldIndent).append("\"enabled\": ").append(r.enabled).append(",\n");
            sb.append(fieldIndent).append("\"protocol\": ").append(jsonString(fields[0])).append(",\n");
            sb.append(fieldIndent).append("\"host\": ").append(jsonString(fields[1])).append(",\n");
            sb.append(fieldIndent).append("\"port\": ").append(jsonString(fields[2])).append(",\n");
            sb.append(fieldIndent).append("\"file\": ").append(jsonString(fields[3]));
            if (r.isPrefix()) {
                sb.append(",\n");
                sb.append(fieldIndent).append("\"prefix\": ").append(jsonString(r.prefix)).append(",\n");
                sb.append(fieldIndent).append("\"include_subdomains\": ").append(r.subdomains);
            }
            sb.append('\n').append(itemIndent).append('}');
        }
        sb.append('\n').append(indent).append(']');
    }

    private static String normProtocol(String protocol) {
        if (protocol == null || protocol.isBlank()) return "any";
        return protocol.trim().toLowerCase(Locale.ROOT);
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String jsonString(String s) {
        String v = s == null ? "" : s;
        StringBuilder sb = new StringBuilder(v.length() + 4);
        sb.append('"');
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asObject(Object v, String path) {
        if (v instanceof Map<?, ?> m) return (Map<String, Object>) m;
        throw new IllegalArgumentException("Expected JSON object at " + path);
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asArray(Object v, String path) {
        if (v instanceof List<?> l) return (List<Object>) l;
        throw new IllegalArgumentException("Expected JSON array at " + path);
    }

    private static boolean asBoolean(Object v, String path) {
        if (v instanceof Boolean b) return b;
        throw new IllegalArgumentException("Expected boolean at " + path);
    }

    private static String asString(Object v, String path) {
        if (v instanceof String s) return s;
        throw new IllegalArgumentException("Expected string at " + path);
    }

    /** Strict RFC 8259 recursive-descent JSON parser. */
    private static final class Parser {
        private final String s;
        private final int n;
        private int pos;
        private int depth;

        Parser(String s) {
            this.s = s;
            this.n = s.length();
        }

        Object parseRoot() {
            skipWs();
            Object v = parseValue();
            skipWs();
            if (pos != n) {
                throw error("Unexpected trailing characters at position " + pos);
            }
            return v;
        }

        private Object parseValue() {
            skipWs();
            if (pos >= n) throw error("Unexpected end of JSON input");
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't', 'f' -> parseBoolean();
                case 'n' -> parseNull();
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) yield parseNumber();
                    throw error("Unexpected character '" + c + "' at position " + pos);
                }
            };
        }

        private Map<String, Object> parseObject() {
            if (++depth > MAX_DEPTH) throw error("JSON nesting exceeds maximum depth");
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (pos < n && s.charAt(pos) == '}') {
                pos++;
                depth--;
                return map;
            }
            while (true) {
                skipWs();
                if (pos >= n || s.charAt(pos) != '"') {
                    throw error("Expected object key string at position " + pos);
                }
                String key = parseString();
                skipWs();
                if (pos >= n || s.charAt(pos) != ':') {
                    throw error("Expected ':' after key at position " + pos);
                }
                pos++;
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (pos >= n) throw error("Unterminated JSON object");
                char next = s.charAt(pos++);
                if (next == '}') {
                    depth--;
                    return map;
                }
                if (next != ',') {
                    throw error("Expected ',' or '}' in object at position " + (pos - 1));
                }
            }
        }

        private List<Object> parseArray() {
            if (++depth > MAX_DEPTH) throw error("JSON nesting exceeds maximum depth");
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (pos < n && s.charAt(pos) == ']') {
                pos++;
                depth--;
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                if (pos >= n) throw error("Unterminated JSON array");
                char next = s.charAt(pos++);
                if (next == ']') {
                    depth--;
                    return list;
                }
                if (next != ',') {
                    throw error("Expected ',' or ']' in array at position " + (pos - 1));
                }
            }
        }

        private String parseString() {
            pos++; // '"'
            StringBuilder out = new StringBuilder();
            while (pos < n) {
                char c = s.charAt(pos++);
                if (c == '"') return out.toString();
                if (c < 0x20) throw error("Unescaped control character in string at position " + (pos - 1));
                if (c == '\\') {
                    if (pos >= n) throw error("Unterminated escape sequence");
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"' -> out.append('"');
                        case '\\' -> out.append('\\');
                        case '/' -> out.append('/');
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> {
                            if (pos + 4 > n) throw error("Incomplete \\u escape at position " + pos);
                            String hex = s.substring(pos, pos + 4);
                            try {
                                out.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                throw error("Invalid \\u escape '\\u" + hex + "'");
                            }
                            pos += 4;
                        }
                        default -> throw error("Invalid escape sequence '\\" + esc + "'");
                    }
                } else {
                    out.append(c);
                }
            }
            throw error("Unterminated string literal");
        }

        private Boolean parseBoolean() {
            if (s.startsWith("true", pos)) {
                pos += 4;
                return Boolean.TRUE;
            }
            if (s.startsWith("false", pos)) {
                pos += 5;
                return Boolean.FALSE;
            }
            throw error("Invalid boolean literal at position " + pos);
        }

        private Object parseNull() {
            if (s.startsWith("null", pos)) {
                pos += 4;
                return null;
            }
            throw error("Invalid null literal at position " + pos);
        }

        private Number parseNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            if (pos >= n) throw error("Invalid number at position " + start);
            if (s.charAt(pos) == '0') {
                pos++;
                if (pos < n && Character.isDigit(s.charAt(pos))) {
                    throw error("Leading zero in number at position " + start);
                }
            } else if (s.charAt(pos) >= '1' && s.charAt(pos) <= '9') {
                while (pos < n && Character.isDigit(s.charAt(pos))) pos++;
            } else {
                throw error("Invalid number at position " + start);
            }
            boolean isFloat = false;
            if (pos < n && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= n || !Character.isDigit(s.charAt(pos))) {
                    throw error("Invalid decimal fraction at position " + start);
                }
                while (pos < n && Character.isDigit(s.charAt(pos))) pos++;
            }
            if (pos < n && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < n && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                if (pos >= n || !Character.isDigit(s.charAt(pos))) {
                    throw error("Invalid exponent at position " + start);
                }
                while (pos < n && Character.isDigit(s.charAt(pos))) pos++;
            }
            String numStr = s.substring(start, pos);
            try {
                return isFloat ? Double.parseDouble(numStr) : Long.parseLong(numStr);
            } catch (NumberFormatException e) {
                throw error("Out-of-range number '" + numStr + "'");
            }
        }

        private void skipWs() {
            while (pos < n) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        private IllegalArgumentException error(String msg) {
            return new IllegalArgumentException("Malformed JSON: " + msg);
        }
    }
}
