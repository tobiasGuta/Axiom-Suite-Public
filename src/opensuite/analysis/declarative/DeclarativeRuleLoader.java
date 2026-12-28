package opensuite.analysis.declarative;

import opensuite.analysis.api.PassiveRule;
import opensuite.core.Debug;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Loads bundled declarative JSON defaults from the classpath and optional user custom/override
 * rules from {@code ~/.opensuite/rules/*.json}.
 */
public final class DeclarativeRuleLoader {

    private static final String RESOURCE_ROOT = "opensuite/analysis/declarative/defaults/";
    public static final int MAX_USER_FILE_BYTES = 512 * 1024;
    public static final long MAX_TOTAL_USER_BYTES = 2L * 1024L * 1024L;
    public static final int MAX_USER_FILES = 64;
    private static final int MAX_USER_RULES = 200;
    private static final int MAX_USER_SIGNATURES = 200;
    private static final List<String> BUNDLED_RULE_FILES = List.of("exposures.json", "hunt-params.json");

    private DeclarativeRuleLoader() {}

    /** Default user-editable rules folder ({@code ~/.opensuite/rules}). */
    public static Path defaultUserRulesDir() {
        return Path.of(System.getProperty("user.home", "."), ".opensuite", "rules");
    }

    /** Load bundled secret signatures, overlaid by {@code <userDir>/secrets.json} when present. */
    public static List<DeclarativeRuleDefinition.SecretSignature> loadSecretSignatures(Path userDir) {
        return loadSecretSignatures(userDir, null);
    }

    public static List<DeclarativeRuleDefinition.SecretSignature> loadSecretSignatures(
            Path userDir, Consumer<String> warnings) {
        return parseSecretSignatures(userDir == null ? null : readUserFile(userDir.resolve("secrets.json"), warnings), warnings);
    }

    public static List<DeclarativeRuleDefinition.SecretSignature> parseSecretSignatures(
            String text, Consumer<String> warnings) {
        Map<String, DeclarativeRuleDefinition.SecretSignature> byKind = new LinkedHashMap<>();
        String bundled = readResource(RESOURCE_ROOT + "secrets.json");
        if (bundled != null) {
            parseSecretsJson(bundled, "bundled secrets.json", byKind, Integer.MAX_VALUE, warnings);
        }
        if (byKind.isEmpty()) {
            warn(warnings, "Bundled secrets.json is missing or has no usable signatures. Check the application package.");
        }
        if (text != null) parseSecretsJson(text, "secrets.json", byKind, MAX_USER_SIGNATURES, warnings);
        return List.copyOf(byKind.values());
    }

    /** Load bundled stack-trace signatures, overlaid by {@code <userDir>/stack-traces.json} when present. */
    public static List<DeclarativeRuleDefinition.StackTraceSignature> loadStackTraceSignatures(Path userDir) {
        return loadStackTraceSignatures(userDir, null);
    }

    public static List<DeclarativeRuleDefinition.StackTraceSignature> loadStackTraceSignatures(
            Path userDir, Consumer<String> warnings) {
        return parseStackTraceSignatures(userDir == null ? null : readUserFile(userDir.resolve("stack-traces.json"), warnings), warnings);
    }

    public static List<DeclarativeRuleDefinition.StackTraceSignature> parseStackTraceSignatures(
            String text, Consumer<String> warnings) {
        Map<String, DeclarativeRuleDefinition.StackTraceSignature> byFamily = new LinkedHashMap<>();
        String bundled = readResource(RESOURCE_ROOT + "stack-traces.json");
        if (bundled != null) {
            parseStackTracesJson(bundled, "bundled stack-traces.json", byFamily, Integer.MAX_VALUE, warnings);
        }
        if (text != null) parseStackTracesJson(text, "stack-traces.json", byFamily, MAX_USER_SIGNATURES, warnings);
        return List.copyOf(byFamily.values());
    }

    /** Load only the bundled declarative passive rules (exposures + HUNT parameter dictionaries). */
    public static List<PassiveRule> loadBundledDeclarativeRules() {
        List<PassiveRule> out = new ArrayList<>();
        for (String name : BUNDLED_RULE_FILES) {
            String text = readResource(RESOURCE_ROOT + name);
            if (text != null) {
                parseRuleFile(text, "Rule file", name, out, Integer.MAX_VALUE, null);
            }
        }
        return List.copyOf(out);
    }

    /** Load bundled declarative rules plus any user custom/override {@code *.json} rules in {@code userDir}. */
    public static List<PassiveRule> loadDeclarativeRules(Path userDir, Consumer<String> warnings) {
        return parseFiles(readFiles(userDir, warnings), warnings);
    }

    public static Map<String, String> readFiles(Path userDir, Consumer<String> warnings) {
        Map<String, String> result = new LinkedHashMap<>();
        if (userDir != null && Files.isDirectory(userDir)) {
            java.util.TreeSet<Path> bounded = new java.util.TreeSet<>(
                    Comparator.comparing(p -> p.getFileName().toString()));
            try (Stream<Path> s = Files.list(userDir)) {
                s.filter(p -> Files.isRegularFile(p))
                        .filter(p -> {
                            String n = p.getFileName().toString().toLowerCase();
                            return n.endsWith(".json") && !n.equals("secrets.json") && !n.equals("stack-traces.json");
                        })
                        .forEach(p -> {
                            bounded.add(p);
                            if (bounded.size() > MAX_USER_FILES + 1) {
                                bounded.pollLast();
                            }
                        });
            } catch (IOException e) {
                warn(warnings, "Could not list user rules folder: " + e.getMessage());
            }
            List<Path> files = new ArrayList<>(bounded);
            long totalBytes = 0L;
            for (int fi = 0; fi < files.size(); fi++) {
                if (fi >= MAX_USER_FILES) {
                    warn(warnings, "User rules file limit (" + MAX_USER_FILES + ") reached; remaining files skipped");
                    break;
                }
                Path file = files.get(fi);
                long sz = 0L;
                try { sz = Files.size(file); } catch (IOException ignored) { }
                if (totalBytes + sz > MAX_TOTAL_USER_BYTES) {
                    warn(warnings, file.getFileName() + ": skipped (aggregate user rules size limit exceeded)");
                    continue;
                }
                String text = readUserFile(file, warnings);
                if (text == null) continue;
                totalBytes += sz;
                result.put(file.getFileName().toString(), text);
            }
            for (String name : List.of("secrets.json", "stack-traces.json")) {
                String text = readUserFile(userDir.resolve(name), warnings);
                if (text != null) result.put(name, text);
            }
        }
        return result;
    }

    public static List<PassiveRule> parseFiles(Map<String, String> files, Consumer<String> warnings) {
        Map<String, PassiveRule> byId = new LinkedHashMap<>();
        for (PassiveRule r : loadBundledDeclarativeRules()) {
            byId.put(r.id(), r);
        }
        Map<String, String> owners = new LinkedHashMap<>();
        int userRuleCount = 0;
        for (var entry : files.entrySet()) {
            String file = entry.getKey();
            if (!file.endsWith(".acheck") && !file.toLowerCase(java.util.Locale.ROOT).endsWith(".json")) continue;
            if (file.equals("secrets.json") || file.equals("stack-traces.json")) continue;
            String text = entry.getValue();
            int remaining = MAX_USER_RULES - userRuleCount;
            if (remaining <= 0) {
                warn(warnings, "User rules count limit (" + MAX_USER_RULES + ") reached; remaining rules skipped");
                break;
            }
            List<PassiveRule> parsed = new ArrayList<>();
            if (file.endsWith(".acheck")) {
                try {
                    parsed.add(opensuite.analysis.ACheck.parse(text).rule());
                } catch (IllegalArgumentException ex) {
                    warn(warnings, file + ": " + ex.getMessage());
                }
            } else parseRuleFile(text, "User", file, parsed, remaining, warnings);
            for (PassiveRule r : parsed) {
                if (userRuleCount >= MAX_USER_RULES) {
                    warn(warnings, "User rules count limit (" + MAX_USER_RULES + ") reached; remaining rules skipped");
                    return List.copyOf(byId.values());
                }
                String previous = owners.putIfAbsent(r.id(), file);
                if (previous != null) {
                    warn(warnings, "Duplicate rule ID " + r.id() + " in " + previous
                            + " and " + file);
                    continue;
                }
                if (byId.containsKey(r.id()) && file.endsWith(".acheck")) {
                    warn(warnings, "Reserved rule ID " + r.id());
                    continue;
                }
                byId.put(r.id(), r);
                userRuleCount++;
            }
        }
        return List.copyOf(byId.values());
    }

    @SuppressWarnings("unchecked")
    private static void parseSecretsJson(
            String json, String label,
            Map<String, DeclarativeRuleDefinition.SecretSignature> out,
            int maxEntries,
            Consumer<String> warnings) {
        try {
            Map<String, Object> root = SimpleJson.parseObject(json);
            Object arr = root.get("secrets");
            if (!(arr instanceof List<?> list)) {
                warn(warnings, label + ": missing 'secrets' array");
                return;
            }
            int added = 0;
            var seen = new java.util.HashSet<String>();
            for (int i = 0; i < list.size(); i++) {
                if (added >= maxEntries) {
                    warn(warnings, label + ": user secret signature limit (" + maxEntries + ") reached; remaining entries skipped");
                    break;
                }
                Object item = list.get(i);
                if (!(item instanceof Map<?, ?> m)) {
                    warn(warnings, label + ": entry " + i + " is not an object");
                    continue;
                }
                try {
                    DeclarativeRuleDefinition.SecretSignature sig =
                            DeclarativeRuleDefinition.parseSecretSignature((Map<String, Object>) m);
                    if (!seen.add(sig.kind())) throw new IllegalArgumentException("Duplicate signature ID");
                    out.put(sig.kind(), sig);
                    added++;
                } catch (RuntimeException e) {
                    warn(warnings, label + " entry " + i + ": " + e.getMessage());
                }
            }
        } catch (RuntimeException e) {
            warn(warnings, label + ": " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static void parseStackTracesJson(
            String json, String label,
            Map<String, DeclarativeRuleDefinition.StackTraceSignature> out,
            int maxEntries,
            Consumer<String> warnings) {
        try {
            Map<String, Object> root = SimpleJson.parseObject(json);
            Object arr = root.get("signatures");
            if (!(arr instanceof List<?> list)) {
                warn(warnings, label + ": missing 'signatures' array");
                return;
            }
            int added = 0;
            var seen = new java.util.HashSet<String>();
            for (int i = 0; i < list.size(); i++) {
                if (added >= maxEntries) {
                    warn(warnings, label + ": user stack-trace signature limit (" + maxEntries + ") reached; remaining entries skipped");
                    break;
                }
                Object item = list.get(i);
                if (!(item instanceof Map<?, ?> m)) {
                    warn(warnings, label + ": entry " + i + " is not an object");
                    continue;
                }
                try {
                    DeclarativeRuleDefinition.StackTraceSignature sig =
                            DeclarativeRuleDefinition.parseStackTraceSignature((Map<String, Object>) m);
                    if (!seen.add(sig.family())) throw new IllegalArgumentException("Duplicate signature ID");
                    out.put(sig.family(), sig);
                    added++;
                } catch (RuntimeException e) {
                    warn(warnings, label + " entry " + i + ": " + e.getMessage());
                }
            }
        } catch (RuntimeException e) {
            warn(warnings, label + ": " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private static void parseRuleFile(
            String json, String sourceLabel, String fileLabel,
            List<PassiveRule> out, int maxRules, Consumer<String> warnings) {
        try {
            Map<String, Object> root = SimpleJson.parseObject(json);
            Object rulesArr = root.get("rules");
            if (rulesArr instanceof List<?> list) {
                if (root.size() != 1) throw new IllegalArgumentException("Unexpected fields next to rules");
                int added = 0;
                for (int i = 0; i < list.size(); i++) {
                    if (added >= maxRules) {
                        warn(warnings, fileLabel + ": user rule limit reached; remaining rules skipped");
                        break;
                    }
                    Object item = list.get(i);
                    if (!(item instanceof Map<?, ?> m)) {
                        warn(warnings, fileLabel + ": rule " + i + " is not an object");
                        continue;
                    }
                    try {
                        out.add(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(
                                (Map<String, Object>) m, sourceLabel)));
                        added++;
                    } catch (RuntimeException e) {
                        warn(warnings, fileLabel + " rule " + i + ": " + e.getMessage());
                    }
                }
            } else if (maxRules > 0) {
                out.add(new DeclarativeRule(DeclarativeRuleDefinition.parseRuleSpec(root, sourceLabel)));
            }
        } catch (RuntimeException e) {
            warn(warnings, fileLabel + ": " + e.getMessage());
        }
    }

    private static String readResource(String path) {
        ClassLoader cl = DeclarativeRuleLoader.class.getClassLoader();
        try (InputStream in = cl == null ? null : cl.getResourceAsStream(path)) {
            if (in == null) return null;
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            Debug.error("Failed reading bundled rule resource " + path, e);
            return null;
        }
    }

    private static String readUserFile(Path file, Consumer<String> warnings) {
        if (!Files.isRegularFile(file)) return null;
        try {
            if (Files.size(file) > MAX_USER_FILE_BYTES) {
                warn(warnings, file.getFileName() + ": skipped (exceeds 512 KiB limit)");
                return null;
            }
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            warn(warnings, file.getFileName() + ": " + e.getMessage());
            return null;
        }
    }

    private static void warn(Consumer<String> sink, String message) {
        Debug.log("declarative rules: " + message);
        if (sink != null) sink.accept(message);
    }
}
