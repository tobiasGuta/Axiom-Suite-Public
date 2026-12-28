package opensuite.analysis;

import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.core.Settings;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import static java.nio.charset.StandardCharsets.UTF_8;
import static opensuite.analysis.declarative.DeclarativeRuleLoader.*;

/**
 * Staged rule changes. The approval file contains bounded source documents only.
 * Keeping the current and previous editions together makes rollback atomic too.
 */
public final class RuleLibrary {
    private RuleLibrary() {}
    private static final int FORMAT = 1;
    private static final String STATE = ".approved-rules";
    private record State(Map<String, String> active, Map<String, String> previous) {}

    public static final class Plan {
        private final Map<String, String> before, after;
        private final List<String> errors, changes;
        private final List<PassiveRule> rules;
        private final Path directory;

        private Plan(Path dir, Map<String, String> before, Map<String, String> after, List<String> diagnostics) {
            this.directory = dir;
            this.before = before;
            this.after = after;
            var messages = new ArrayList<String>();
            validateSize(after, diagnostics);
            this.rules = diagnostics.isEmpty() ? DefaultPassiveRules.stage(after, diagnostics) : List.of();
            for (String key : before.keySet()) if (!after.containsKey(key)) messages.add("Remove   " + key);
            after.forEach((key, value) -> {
                if (!before.containsKey(key)) messages.add("Add   " + key);
                else if (!before.get(key).equals(value)) messages.add("Replace   " + key);
            });
            if (diagnostics.isEmpty() && !before.equals(after)) {
                var previousIds = new TreeSet<String>();
                for (var r : DefaultPassiveRules.stage(before, new ArrayList<>())) previousIds.add(r.id());
                for (var r : rules) {
                    if (!previousIds.remove(r.id())) messages.add("+  " + r.id() + "   " + r.name());
                }
                previousIds.forEach(id -> messages.add("-  " + id));
            }
            for (var r : rules) {
                if (r.ruleSource().equals("User") && DefaultPassiveRules.builtinRuleMeta(r.id()) != null)
                    messages.add("Overrides bundled rule   " + r.id());
            }
            for (var file : after.entrySet()) {
                if (file.getKey().endsWith(".acheck") && diagnostics.isEmpty()
                        && !file.getValue().equals(before.get(file.getKey()))) {
                    var draft = ACheck.parse(file.getValue());
                    messages.add("Revision " + draft.revision() + "   /   " + draft.rule().kind()
                            + "   /   " + draft.rule().defaultSeverity().label());
                }
            }
            this.changes = List.copyOf(messages);
            this.errors = List.copyOf(diagnostics);
        }
        public List<PassiveRule> rules() { return rules; }
        public List<String> changes() { return changes; }
        public List<String> errors() { return errors; }

        public void apply(PassiveRuleRegistry registry, Settings settings) throws IOException {
            synchronized (RuleLibrary.class) {
                if (!errors.isEmpty()) throw new IOException("Resolve validation errors before applying.");
                if (!current(directory).active.equals(before)) throw new IOException("Rules changed. Review again.");
                if (!before.equals(after)) {
                    write(directory, new State(after, before));
                }
                registry.replaceAll(rules, settings);
            }
        }
    }

    static synchronized Plan startup(Path dir) {
        try {
            if (Files.notExists(dir.resolve(STATE))) {
                Plan legacy = reload(dir);
                if (legacy.errors.isEmpty()) {
                    // Preserve existing installations on migration. Later edits require an explicit reload.
                    if (!legacy.after.isEmpty()) {
                        try { write(dir, new State(legacy.after, legacy.after)); }
                        catch (IOException error) {
                            opensuite.core.Debug.log("Cannot save initial rule snapshot: " + error.getMessage());
                        }
                    }
                    return legacy;
                }
                opensuite.core.Debug.log("Initial rule validation failed: " + legacy.errors);
            }
            var active = current(dir).active;
            Plan plan = new Plan(dir, active, active, new ArrayList<>());
            if (plan.errors.isEmpty()) return plan;
            opensuite.core.Debug.log("Rule validation failed: " + plan.errors);
        } catch (IOException | IllegalArgumentException error) {
            opensuite.core.Debug.log("Could not restore rules: " + error.getMessage());
        }
        return new Plan(dir, Map.of(), Map.of(), new ArrayList<>());
    }

    public static Plan reload(Path dir) throws IOException {
        var old = current(dir).active;
        var errors = new ArrayList<String>();
        var next = DeclarativeRuleLoader.readFiles(dir, errors::add);
        if (!old.isEmpty() && !Files.isDirectory(dir)) errors.add("Rules folder is unavailable.");
        old.forEach((key, value) -> { if (key.endsWith(".acheck")) next.put(key, value); });
        return new Plan(dir, old, next, errors);
    }

    public static Plan rollback(Path dir) throws IOException {
        State state = current(dir);
        if (state.previous == null || state.active.equals(state.previous))
            throw new IOException("There is no earlier rule set.");
        return new Plan(dir, state.active, state.previous, new ArrayList<>());
    }

    public static Map<String, String> installed(Path dir) throws IOException {
        var result = new TreeMap<String, String>();
        current(dir).active.forEach((name, text) -> {
            if (name.endsWith(".acheck")) result.put(name.substring(0, name.length() - 7), text);
        });
        return result;
    }

    public static Plan publish(Path dir, String document) throws IOException {
        var draft = ACheck.parse(document);
        var old = current(dir).active;
        var next = new LinkedHashMap<>(old);
        String name = draft.rule().id() + ".acheck";
        String prior = next.put(name, document);
        if (prior != null && ACheck.parse(prior).revision() >= draft.revision())
            throw new IllegalArgumentException("Increase the revision before replacing this ACheck.");
        return new Plan(dir, old, next, new ArrayList<>());
    }

    public static Plan remove(Path dir, String id) throws IOException {
        var old = current(dir).active;
        var next = new LinkedHashMap<>(old);
        if (next.remove(id + ".acheck") == null) throw new IOException("ACheck is no longer installed.");
        return new Plan(dir, old, next, new ArrayList<>());
    }

    private static void validateSize(Map<String, String> files, List<String> errors) {
        long bytes = 0;
        int count = 0;
        for (var e : files.entrySet()) {
            int size = e.getValue().getBytes(UTF_8).length;
            if (size > MAX_USER_FILE_BYTES) errors.add("Rule file exceeds 512 KiB.");
            if (e.getKey().equals("secrets.json") || e.getKey().equals("stack-traces.json")) continue;
            bytes += size;
            count++;
        }
        if (bytes > MAX_TOTAL_USER_BYTES || count > MAX_USER_FILES)
            errors.add("Rule library exceeds the combined file or size limit.");
    }

    private static synchronized State current(Path dir) throws IOException {
        Path state = dir.resolve(STATE);
        if (Files.notExists(state)) return new State(Map.of(), null);
        try (var in = new DataInputStream(new BufferedInputStream(Files.newInputStream(state)))) {
            if (in.readInt() != FORMAT) throw new IOException("Unsupported rule library format.");
            var current = readFiles(in);
            var previous = readFiles(in);
            if (in.read() != -1) throw new IOException("Invalid rule library.");
            return new State(current, previous);
        }
    }

    private static Map<String, String> readFiles(DataInputStream in) throws IOException {
        int count = in.readInt();
        if (count < 0 || count > MAX_USER_FILES + 2) throw new IOException("Invalid rule count.");
        var files = new LinkedHashMap<String, String>();
        long remaining = MAX_TOTAL_USER_BYTES + 2L * MAX_USER_FILE_BYTES;
        for (int i = 0; i < count; i++) {
            String name = in.readUTF();
            int length = in.readInt();
            if (name.length() > 1024 || length < 0 || length > MAX_USER_FILE_BYTES || (remaining -= length) < 0
                    || files.containsKey(name)) throw new IOException("Invalid saved rule.");
            byte[] bytes = new byte[length];
            in.readFully(bytes);
            files.put(name, new String(bytes, UTF_8));
        }
        return files;
    }

    private static void write(Path dir, State state) throws IOException {
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, ".rules-", ".tmp");
        try {
            try (var out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tmp)))) {
                out.writeInt(FORMAT);
                for (var files : List.of(state.active, state.previous)) {
                    out.writeInt(files.size());
                    for (var file : files.entrySet()) {
                        out.writeUTF(file.getKey());
                        byte[] bytes = file.getValue().getBytes(UTF_8);
                        out.writeInt(bytes.length);
                        out.write(bytes);
                    }
                }
            }
            Files.move(tmp, dir.resolve(STATE), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
