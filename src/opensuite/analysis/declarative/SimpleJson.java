package opensuite.analysis.declarative;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal, strict RFC 8259 JSON parser with zero third-party dependencies.
 * Bounded in both input size and nesting depth to remain safe for user-editable rule files.
 */
public final class SimpleJson {

    private static final int MAX_INPUT_CHARS = 512 * 1024;
    private static final int MAX_DEPTH = 32;

    private final String src;
    private int pos;
    private static final java.util.regex.Pattern INDEXABLE = java.util.regex.Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private List<Member> members;
    private int container = -1;
    private record Member(int parent, Map<String, Object> owner, String key, Object value, int start, int end) {}
    public record Field(String key, String value, int start, int end, boolean repeatedContext) {}

    /** Collect only complete scalar fields. The input uses one character per wire byte. */
    public static List<Field> fields(String text) {
        if (text.isEmpty() || text.length() > MAX_INPUT_CHARS) return List.of();
        SimpleJson parser = new SimpleJson(text);
        parser.members = new ArrayList<>();
        try {
            parser.readDocument();
        } catch (IllegalArgumentException invalid) {
            return List.of();
        }
        List<Field> fields = new ArrayList<>();
        for (Member member : parser.members) {
            if (member.value == null) continue;
            fields.add(new Field(member.key, member.value.toString(), member.start, member.end,
                    repeatedContext(member, parser.members)));
        }
        return List.copyOf(fields);
    }

    // A constant label shared by sibling records with a varying numeric measurement.
    // Arrays of business records, unrelated branches and independent inputs are left alone.
    private static boolean repeatedContext(Member field, List<Member> members) {
        if (!(field.value instanceof String text) || text.isBlank() || field.parent < 0) return false;
        for (Member other : members) {
            if (other.parent != field.parent || other.owner == field.owner
                    || !field.key.equals(other.key) || !text.equals(other.value)) continue;
            for (Member a : members) {
                if (a.owner != field.owner || a.value == null || a.key.equals(field.key)) continue;
                Object b = other.owner.get(a.key);
                if (a.value.equals(b)) continue;
                if (a.value instanceof Number && b instanceof Number) return true;
            }
        }
        return false;
    }


    private SimpleJson(String src) {
        this.src = src;
    }

    /** Parse a JSON text whose root value must be an object. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json) {
        Object root = parse(json);
        if (!(root instanceof Map<?, ?> m)) {
            throw new IllegalArgumentException("Expected JSON object at root");
        }
        return (Map<String, Object>) m;
    }

    /** Parse any valid JSON text into standard Java collections/primitives. */
    public static Object parse(String json) {
        if (json == null) throw new IllegalArgumentException("JSON input is null");
        if (json.length() > MAX_INPUT_CHARS) {
            throw new IllegalArgumentException("JSON input exceeds max size of " + MAX_INPUT_CHARS + " chars");
        }
        return new SimpleJson(json).readDocument();
    }

    private Object readDocument() {
        skipWs();
        Object value = readValue(0);
        skipWs();
        if (pos < src.length()) {
            throw error("Unexpected trailing character '" + src.charAt(pos) + "'");
        }
        return value;
    }

    public static String str(Map<String, Object> map, String key, String defaultVal) {
        Object v = map == null ? null : map.get(key);
        if (v == null) return defaultVal;
        if (v instanceof String s) return s;
        throw new IllegalArgumentException("Field '" + key + "' must be a string");
    }

    public static boolean bool(Map<String, Object> map, String key, boolean defaultVal) {
        Object v = map == null ? null : map.get(key);
        if (v == null) return defaultVal;
        if (v instanceof Boolean b) return b;
        throw new IllegalArgumentException("Field '" + key + "' must be a boolean");
    }

    public static List<String> strList(Map<String, Object> map, String key) {
        Object v = map == null ? null : map.get(key);
        if (v == null) return List.of();
        if (!(v instanceof List<?> list)) {
            throw new IllegalArgumentException("Field '" + key + "' must be an array of strings");
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s)) {
                throw new IllegalArgumentException("Field '" + key + "' entries must be strings");
            }
            out.add(s);
        }
        return List.copyOf(out);
    }

    public static List<Integer> intList(Map<String, Object> map, String key) {
        Object v = map == null ? null : map.get(key);
        if (v == null) return List.of();
        if (!(v instanceof List<?> list)) {
            throw new IllegalArgumentException("Field '" + key + "' must be an array of integers");
        }
        List<Integer> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (item instanceof Number n) {
                double d = n.doubleValue();
                if (d != Math.rint(d) || d < Integer.MIN_VALUE || d > Integer.MAX_VALUE) {
                    throw new IllegalArgumentException("Field '" + key + "' entries must be integers");
                }
                out.add(n.intValue());
            } else {
                throw new IllegalArgumentException("Field '" + key + "' entries must be integers");
            }
        }
        return List.copyOf(out);
    }

    private Object readValue(int depth) {
        if (depth > MAX_DEPTH) throw error("Maximum JSON nesting depth (" + MAX_DEPTH + ") exceeded");
        skipWs();
        if (pos >= src.length()) throw error("Unexpected end of JSON input");
        char c = src.charAt(pos);
        return switch (c) {
            case '{' -> readObject(depth + 1);
            case '[' -> readArray(depth + 1);
            case '"' -> readString();
            case 't' -> readLiteral("true", Boolean.TRUE);
            case 'f' -> readLiteral("false", Boolean.FALSE);
            case 'n' -> readLiteral("null", null);
            default -> {
                if (c == '-' || (c >= '0' && c <= '9')) yield readNumber();
                throw error("Unexpected character '" + c + "'");
            }
        };
    }

    private Map<String, Object> readObject(int depth) {
        int parent = container;
        int owner = pos++;

        Map<String, Object> out = new LinkedHashMap<>();
        skipWs();
        if (pos < src.length() && src.charAt(pos) == '}') {
            pos++;
            return out;
        }
        while (true) {
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != '"') {
                throw error("Expected string key in JSON object");
            }
            int start = pos + 1;
            String key = readString();
            int end = pos - 1;
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != ':') {
                throw error("Expected ':' after object key '" + key + "'");
            }
            pos++;
            container = owner;
            Object val = readValue(depth);
            container = parent;
            if (members != null && members.size() < 64 && !(val instanceof Map || val instanceof List)
                    && INDEXABLE.matcher(key).matches() && (val == null || val.toString().length() <= 256)) {
                members.add(new Member(parent, out, key, val, start, end));
            }
            if (out.containsKey(key)) throw error("Duplicate JSON member");
            out.put(key, val);
            skipWs();
            if (pos >= src.length()) throw error("Unterminated JSON object");
            char next = src.charAt(pos++);
            if (next == '}') return out;
            if (next != ',') throw error("Expected ',' or '}' in JSON object, found '" + next + "'");
        }
    }

    private List<Object> readArray(int depth) {
        pos++; // '['
        List<Object> out = new ArrayList<>();
        skipWs();
        if (pos < src.length() && src.charAt(pos) == ']') {
            pos++;
            return out;
        }
        while (true) {
            int parent = container;
            container = -1;
            out.add(readValue(depth));
            container = parent;
            skipWs();
            if (pos >= src.length()) throw error("Unterminated JSON array");
            char next = src.charAt(pos++);
            if (next == ']') return out;
            if (next != ',') throw error("Expected ',' or ']' in JSON array, found '" + next + "'");
        }
    }

    private String readString() {
        pos++; // '"'
        StringBuilder sb = new StringBuilder();
        while (pos < src.length()) {
            char c = src.charAt(pos++);
            if (c == '"') return sb.toString();
            if (c < 0x20) throw error("Unescaped control character in JSON string");
            if (c == '\\') {
                if (pos >= src.length()) throw error("Unterminated escape sequence");
                char esc = src.charAt(pos++);
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (pos + 4 > src.length()) throw error("Incomplete \\u escape");
                        int code = 0;
                        for (int k = 0; k < 4; k++) {
                            char h = src.charAt(pos + k);
                            int digit = hexDigit(h);
                            if (digit < 0) throw error("Invalid \\u escape: \\u" + src.substring(pos, pos + 4));
                            code = (code << 4) | digit;
                        }
                        sb.append((char) code);
                        pos += 4;
                    }
                    default -> throw error("Invalid escape sequence '\\" + esc + "'");
                }
            } else {
                sb.append(c);
            }
        }
        throw error("Unterminated JSON string");
    }

    private Object readLiteral(String literal, Object value) {
        if (src.startsWith(literal, pos)) {
            pos += literal.length();
            return value;
        }
        throw error("Expected literal '" + literal + "'");
    }

    private Number readNumber() {
        int start = pos;
        if (src.charAt(pos) == '-') pos++;
        if (pos >= src.length()) throw error("Invalid number");
        if (src.charAt(pos) == '0') {
            pos++;
        } else if (src.charAt(pos) >= '1' && src.charAt(pos) <= '9') {
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
        } else {
            throw error("Invalid number");
        }
        boolean isFloat = false;
        if (pos < src.length() && src.charAt(pos) == '.') {
            isFloat = true;
            pos++;
            if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                throw error("Invalid fractional number");
            }
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
        }
        if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
            isFloat = true;
            pos++;
            if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) pos++;
            if (pos >= src.length() || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                throw error("Invalid exponent in number");
            }
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') pos++;
        }
        String raw = src.substring(start, pos);
        try {
            if (isFloat) {
                double d = Double.parseDouble(raw);
                if (!Double.isFinite(d)) {
                    throw error("Non-finite number '" + raw + "'");
                }
                return Double.valueOf(d);
            }
            return Long.valueOf(Long.parseLong(raw));
        } catch (NumberFormatException e) {
            throw error("Invalid number '" + raw + "'");
        }
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    private void skipWs() {
        while (pos < src.length()) {
            char c = src.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
            else break;
        }
    }

    private IllegalArgumentException error(String msg) {
        return new IllegalArgumentException(msg + " at offset " + pos);
    }
}
