package opensuite.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.Base64;
import java.util.List;

/**
 * A scope of its own that a setting keeps: the custom scope of "Drop all
 * out-of-scope requests", the URLs of streaming responses. It lives in the
 * settings under one key, so it travels with the project like any other.
 */
public final class StoredScope {

    private final Settings settings;
    private final String key;
    private final Scope scope = new Scope();
    private volatile String saved = "";
    private volatile String lastError = "";

    public StoredScope(Settings settings, String key) {
        this.settings = settings;
        this.key = key;
        load();
        settings.addListener(k -> { if (k == null || key.equals(k)) load(); });
    }

    public Scope scope() { return scope; }
    public String key() { return key; }
    public String lastError() { return lastError; }

    /** Write the rules to the settings in bounded versioned data-only form; call after editing them. */
    public void save() {
        List<String> errs = scope.validate();
        if (!errs.isEmpty()) {
            lastError = String.join("; ", errs);
            Debug.error("refused to save invalid scope under " + key + ": " + lastError, null);
            return;
        }
        String text = encodeDataOnly(scope);
        if (text.equals(saved)) return;
        saved = text;
        lastError = "";
        if (text.isEmpty()) settings.remove(key); else settings.set(key, text);
    }

    private static final String DATA_HEADER = "axiom.scope/1";
    private static final int MAX_RULES = 2048;
    private static final int MAX_TEXT_CHARS = 350_000;
    private static final int MAX_ARRAY = 4096, MAX_DEPTH = 10, MAX_REFERENCES = 16_384;
    private static final long MAX_BYTES = 256L * 1024;
    private static final java.util.Set<String> LEGACY_ALLOWED = java.util.Set.of(
            "opensuite.core.Scope",
            "opensuite.core.Scope$Rule",
            "java.lang.Object",
            "java.lang.String",
            "java.lang.Boolean",
            "java.lang.Integer",
            "java.util.ArrayList",
            "java.util.concurrent.CopyOnWriteArrayList",
            "java.util.Collections$EmptyList",
            "java.util.Collections$UnmodifiableList",
            "java.util.Collections$UnmodifiableRandomAccessList"
    );

    static String encodeDataOnly(Scope s) {
        if (s == null || (s.include().isEmpty() && s.exclude().isEmpty())) return "";
        StringBuilder sb = new StringBuilder(DATA_HEADER).append('\n');
        appendRules(sb, "I", s.include());
        appendRules(sb, "E", s.exclude());
        return sb.toString();
    }

    private static void appendRules(StringBuilder sb, String kind, List<Scope.Rule> rules) {
        var enc = Base64.getEncoder();
        for (Scope.Rule r : rules) {
            if (r == null) continue;
            boolean hasPrefix = r.prefix != null;
            sb.append(kind).append('\t')
              .append(r.enabled).append('\t')
              .append(hasPrefix).append('\t')
              .append(r.subdomains).append('\t')
              .append(enc.encodeToString(nz(r.prefix).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\t')
              .append(enc.encodeToString(nz(r.protocol).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\t')
              .append(enc.encodeToString(nz(r.host).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\t')
              .append(enc.encodeToString(nz(r.port).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\t')
              .append(enc.encodeToString(nz(r.file).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\n');
        }
    }

    private static String nz(String s) { return s == null ? "" : s; }

    /**
     * Decode and validate a persisted {@link StoredScope} value (supporting versioned
     * data-only {@code axiom.scope/1} and bounded legacy Base64 snapshots).
     */
    public static Scope decodeAndValidate(String text) throws java.io.IOException, ClassNotFoundException {
        if (text == null || text.isEmpty()) return new Scope();
        if (text.length() > MAX_TEXT_CHARS) {
            throw new java.io.InvalidObjectException("persisted scope exceeds maximum size");
        }
        Scope parsed;
        if (text.startsWith(DATA_HEADER + "\n") || text.equals(DATA_HEADER)) {
            parsed = decodeDataOnly(text);
        } else {
            byte[] raw = Base64.getDecoder().decode(text);
            if (raw.length > MAX_BYTES) {
                throw new java.io.InvalidObjectException("legacy scope binary exceeds size limit");
            }
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
                in.setObjectInputFilter(info -> {
                    if (info.arrayLength() > MAX_ARRAY || info.depth() > MAX_DEPTH
                            || info.references() > MAX_REFERENCES || info.streamBytes() > MAX_BYTES) {
                        return ObjectInputFilter.Status.REJECTED;
                    }
                    Class<?> c = info.serialClass();
                    if (c == null) return ObjectInputFilter.Status.UNDECIDED;
                    while (c.isArray()) c = c.getComponentType();
                    if (c.isPrimitive()) return ObjectInputFilter.Status.ALLOWED;
                    return LEGACY_ALLOWED.contains(c.getName())
                            ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED;
                });
                Object obj = in.readObject();
                if (!(obj instanceof Scope s)) throw new java.io.InvalidObjectException("null or non-Scope object");
                parsed = s;
            }
        }
        if (parsed.include().size() + parsed.exclude().size() > MAX_RULES) {
            throw new java.io.InvalidObjectException("persisted scope rule count exceeds limit");
        }
        List<String> errs = parsed.validate();
        if (!errs.isEmpty()) {
            throw new java.io.InvalidObjectException("invalid persisted scope rule(s): " + String.join("; ", errs));
        }
        return parsed;
    }

    private static Scope decodeDataOnly(String text) throws java.io.InvalidObjectException {
        Scope out = new Scope();
        String[] lines = text.split("\n", -1);
        var dec = Base64.getDecoder();
        int count = 0;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) continue;
            if (++count > MAX_RULES) throw new java.io.InvalidObjectException("too many persisted scope rules");
            String[] f = line.split("\t", -1);
            if (f.length != 9 || (!"I".equals(f[0]) && !"E".equals(f[0]))) {
                throw new java.io.InvalidObjectException("malformed scope rule record");
            }
            if ((!"true".equals(f[1]) && !"false".equals(f[1]))
                    || (!"true".equals(f[2]) && !"false".equals(f[2]))
                    || (!"true".equals(f[3]) && !"false".equals(f[3]))) {
                throw new java.io.InvalidObjectException("invalid scope rule boolean flag");
            }
            Scope.Rule r = new Scope.Rule(
                    new String(dec.decode(f[5]), java.nio.charset.StandardCharsets.UTF_8),
                    new String(dec.decode(f[6]), java.nio.charset.StandardCharsets.UTF_8),
                    new String(dec.decode(f[7]), java.nio.charset.StandardCharsets.UTF_8),
                    new String(dec.decode(f[8]), java.nio.charset.StandardCharsets.UTF_8));
            r.enabled = Boolean.parseBoolean(f[1]);
            if (Boolean.parseBoolean(f[2])) {
                r.prefix = new String(dec.decode(f[4]), java.nio.charset.StandardCharsets.UTF_8);
                r.subdomains = Boolean.parseBoolean(f[3]);
            }
            if ("I".equals(f[0])) out.include().add(r);
            else out.exclude().add(r);
        }
        return out;
    }

    private void load() {
        String text = settings.get(key, "");
        if (text.equals(saved)) return;
        saved = text;
        scope.include().clear();
        scope.exclude().clear();
        scope.markChanged();
        lastError = "";
        if (text.isEmpty()) return;
        try {
            Scope read = decodeAndValidate(text);
            scope.replaceFrom(read);
        } catch (Exception | Error e) {
            if (e instanceof VirtualMachineError && !(e instanceof OutOfMemoryError)) throw (Error) e;
            // A value that cannot be read or contains invalid rules is dropped cleanly (fail closed).
            lastError = e.getMessage() == null ? e.toString() : e.getMessage();
            Debug.error("could not read the scope stored under " + key + "; it is cleared", e);
            scope.include().clear();
            scope.exclude().clear();
            scope.markChanged();
            saved = "";
            settings.remove(key);
        }
    }
}
