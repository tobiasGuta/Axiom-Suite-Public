package opensuite.analysis.api;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Thread-safe modular registry for {@link PassiveRule} implementations with
 * per-rule enablement and optional {@code Settings}-persisted profile support.
 *
 * <p>A freshly created registry with no profile applied keeps every registered rule
 * enabled so programmatic unit tests stay deterministic; desktop startup binds
 * {@code Settings} and applies the {@code pentest} profile by default.
 */
public final class PassiveRuleRegistry {

    private static final String PROFILE_ALL = "all";
    private static final String PROFILE_PENTEST = "pentest";
    private static final String PROFILE_COMPLIANCE = "compliance";
    private static final String PROFILE_CUSTOM = "custom";
    private static final String KEY_PROFILE = "passive.profile";
    private static final String KEY_DISABLED = "passive.disabledRules";
    private static final String KEY_ENABLED = "passive.enabledRules";
    public static final int MAX_PREF_CHUNK_CHARS = 4000;
    public static final int MAX_PREF_CHUNKS = 8;
    public static final int MAX_RULE_LIST_SETTING_CHARS = 16384;

    private final Map<String, PassiveRule> rulesById = new LinkedHashMap<>();
    private final Set<String> disabledIds = new LinkedHashSet<>();
    private final CopyOnWriteArrayList<Runnable> changeListeners = new CopyOnWriteArrayList<>();
    private String profile = PROFILE_ALL;

    public PassiveRuleRegistry() {}

    public void addChangeListener(Runnable listener) {
        if (listener != null) changeListeners.addIfAbsent(listener);
    }

    public void removeChangeListener(Runnable listener) {
        if (listener != null) changeListeners.remove(listener);
    }

    private void notifyChangeListeners() {
        for (Runnable r : changeListeners) {
            try { r.run(); }
            catch (OutOfMemoryError oom) { throw oom; }
            catch (Throwable t) { opensuite.core.Debug.error("passive rule registry listener failed", t); }
        }
    }

    /**
     * Register a passive rule under its unique {@link PassiveRule#id()}.
     *
     * @throws IllegalArgumentException if the rule ID is blank or already registered
     */
    public synchronized void register(PassiveRule rule) {
        Objects.requireNonNull(rule, "rule");
        String id = rule.id();
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("PassiveRule.id() must not be blank");
        }
        String normalized = id.trim();
        if (rulesById.containsKey(normalized)) {
            throw new IllegalArgumentException("Duplicate PassiveRule id: " + normalized);
        }
        rulesById.put(normalized, rule);
        if (PROFILE_PENTEST.equals(profile) && !rule.enabledByDefault()) {
            disabledIds.add(normalized);
        }
    }

    /**
     * Register all rules in {@code rules}, validating non-null entries and uniqueness before insertion.
     */
    public synchronized void registerAll(Collection<? extends PassiveRule> rules) {
        Objects.requireNonNull(rules, "rules");
        Map<String, PassiveRule> staged = new LinkedHashMap<>();
        for (PassiveRule rule : rules) {
            Objects.requireNonNull(rule, "rule element");
            String id = rule.id();
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("PassiveRule.id() must not be blank");
            }
            String normalized = id.trim();
            if (rulesById.containsKey(normalized) || staged.containsKey(normalized)) {
                throw new IllegalArgumentException("Duplicate PassiveRule id: " + normalized);
            }
            staged.put(normalized, rule);
        }
        rulesById.putAll(staged);
        if (PROFILE_PENTEST.equals(profile)) {
            for (var entry : staged.entrySet()) {
                if (!entry.getValue().enabledByDefault()) {
                    disabledIds.add(entry.getKey());
                }
            }
        }
    }

    /**
     * Register a passive rule, replacing any existing rule with the same ID (used for user overrides).
     */
    public synchronized void registerOrReplace(PassiveRule rule) {
        Objects.requireNonNull(rule, "rule");
        String id = rule.id();
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("PassiveRule.id() must not be blank");
        }
        String normalized = id.trim();
        boolean existed = rulesById.containsKey(normalized);
        rulesById.put(normalized, rule);
        if (!existed && PROFILE_PENTEST.equals(profile) && !rule.enabledByDefault()) {
            disabledIds.add(normalized);
        }
    }

    /**
     * Atomically replace all registered rules (allowing later entries with the same ID to override
     * earlier ones) and re-bind enablement from {@code settings} when supplied.
     */
    public void replaceAll(Collection<? extends PassiveRule> freshRules, opensuite.core.Settings settings) {
        Objects.requireNonNull(freshRules, "freshRules");
        synchronized (this) {
            String prevProfile = this.profile;
            rulesById.clear();
            disabledIds.clear();
            for (PassiveRule rule : freshRules) {
                if (rule == null || rule.id() == null || rule.id().isBlank()) continue;
                rulesById.put(rule.id().trim(), rule);
            }
            if (settings != null) {
                bindSettings(settings);
            } else {
                applyProfile(prevProfile);
            }
        }
        notifyChangeListeners();
    }

    /** Unregister the rule with {@code ruleId}, returning true if a rule was removed. */
    public synchronized boolean unregister(String ruleId) {
        if (ruleId == null || ruleId.isBlank()) return false;
        String norm = ruleId.trim();
        disabledIds.remove(norm);
        return rulesById.remove(norm) != null;
    }

    /** Look up a registered rule by ID. */
    public synchronized Optional<PassiveRule> find(String ruleId) {
        if (ruleId == null || ruleId.isBlank()) return Optional.empty();
        return Optional.ofNullable(rulesById.get(ruleId.trim()));
    }

    /** Return an immutable snapshot list of all registered rules in registration order. */
    public synchronized List<PassiveRule> rules() {
        return List.copyOf(rulesById.values());
    }

    /** Return an immutable snapshot list of currently enabled rules in registration order. */
    public synchronized List<PassiveRule> enabledRules() {
        if (disabledIds.isEmpty()) return List.copyOf(rulesById.values());
        List<PassiveRule> out = new ArrayList<>(rulesById.size());
        for (var e : rulesById.entrySet()) {
            if (!disabledIds.contains(e.getKey())) {
                out.add(e.getValue());
            }
        }
        return List.copyOf(out);
    }

    /** Whether the rule with {@code ruleId} is currently enabled. */
    public synchronized boolean isEnabled(String ruleId) {
        if (ruleId == null || ruleId.isBlank()) return false;
        String norm = ruleId.trim();
        return rulesById.containsKey(norm) && !disabledIds.contains(norm);
    }

    /** Enable or disable a single registered rule, switching profile to {@code "custom"}. */
    public synchronized void setEnabled(String ruleId, boolean enabled) {
        if (ruleId == null || ruleId.isBlank()) return;
        String norm = ruleId.trim();
        if (!rulesById.containsKey(norm)) return;
        if (enabled) {
            disabledIds.remove(norm);
        } else {
            disabledIds.add(norm);
        }
        this.profile = PROFILE_CUSTOM;
    }

    /** Active profile identifier ({@code "pentest"}, {@code "compliance"}, {@code "custom"}, or {@code "all"}). */
    public synchronized String profile() {
        return profile;
    }

    /** Apply a named profile ({@code "pentest"}, {@code "compliance"}, or {@code "custom"}). */
    public synchronized void applyProfile(String profileId) {
        String norm = profileId == null || profileId.isBlank()
                ? PROFILE_PENTEST
                : profileId.trim().toLowerCase(Locale.ROOT);
        if (PROFILE_COMPLIANCE.equals(norm)) {
            this.profile = PROFILE_COMPLIANCE;
            disabledIds.clear();
        } else if (PROFILE_CUSTOM.equals(norm)) {
            this.profile = PROFILE_CUSTOM;
        } else if (PROFILE_ALL.equals(norm)) {
            this.profile = PROFILE_ALL;
            disabledIds.clear();
        } else {
            this.profile = PROFILE_PENTEST;
            disabledIds.clear();
            for (var e : rulesById.entrySet()) {
                if (!e.getValue().enabledByDefault()) {
                    disabledIds.add(e.getKey());
                }
            }
        }
    }

    /**
     * Load profile and per-rule overrides from {@code settings}, defaulting to the
     * {@code "pentest"} profile when no preference has been saved yet.
     */
    public synchronized void bindSettings(opensuite.core.Settings settings) {
        if (settings == null) return;
        String savedProfile = settings.get(KEY_PROFILE, PROFILE_PENTEST);
        String norm = savedProfile == null || savedProfile.isBlank()
                ? PROFILE_PENTEST
                : savedProfile.trim().toLowerCase(Locale.ROOT);
        if (PROFILE_COMPLIANCE.equals(norm)) {
            applyProfile(PROFILE_COMPLIANCE);
        } else if (PROFILE_CUSTOM.equals(norm)) {
            applyProfile(PROFILE_PENTEST);
            this.profile = PROFILE_CUSTOM;
            Set<String> disabled = readChunkedIdList(settings, KEY_DISABLED);
            Set<String> enabled = readChunkedIdList(settings, KEY_ENABLED);
            for (String id : enabled) {
                if (rulesById.containsKey(id)) disabledIds.remove(id);
            }
            for (String id : disabled) {
                if (rulesById.containsKey(id)) disabledIds.add(id);
            }
        } else {
            applyProfile(PROFILE_PENTEST);
        }
    }

    /** Persist the current profile and per-rule enablement overrides to {@code settings}. */
    public synchronized void saveToSettings(opensuite.core.Settings settings) {
        if (settings == null) return;
        String p = PROFILE_ALL.equals(profile) ? PROFILE_COMPLIANCE : profile;
        settings.set(KEY_PROFILE, p);
        if (PROFILE_CUSTOM.equals(p)) {
            List<String> disabled = new ArrayList<>();
            List<String> enabled = new ArrayList<>();
            for (var e : rulesById.entrySet()) {
                String id = e.getKey();
                boolean on = !disabledIds.contains(id);
                if (!on) disabled.add(id);
                if (on && !e.getValue().enabledByDefault()) enabled.add(id);
            }
            writeChunkedIdList(settings, KEY_DISABLED, disabled);
            writeChunkedIdList(settings, KEY_ENABLED, enabled);
        } else {
            writeChunkedIdList(settings, KEY_DISABLED, List.of());
            writeChunkedIdList(settings, KEY_ENABLED, List.of());
        }
    }

    private static Set<String> readChunkedIdList(opensuite.core.Settings settings, String baseKey) {
        Set<String> out = new LinkedHashSet<>(parseIdList(settings.get(baseKey, "")));
        for (int i = 1; i < MAX_PREF_CHUNKS; i++) {
            String chunk = settings.get(baseKey + "." + i, "");
            if (chunk != null && !chunk.isEmpty()) {
                out.addAll(parseIdList(chunk));
            }
        }
        return out;
    }

    private static void writeChunkedIdList(
            opensuite.core.Settings settings, String baseKey, List<String> ids) {
        List<String> chunks = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (String id : ids) {
            if (id == null || id.isBlank()) continue;
            if (cur.length() == 0) {
                if (id.length() <= MAX_PREF_CHUNK_CHARS) cur.append(id);
            } else if (cur.length() + 1 + id.length() <= MAX_PREF_CHUNK_CHARS) {
                cur.append(',').append(id);
            } else {
                chunks.add(cur.toString());
                cur.setLength(0);
                if (id.length() <= MAX_PREF_CHUNK_CHARS) cur.append(id);
            }
        }
        if (cur.length() > 0) chunks.add(cur.toString());
        if (chunks.size() > MAX_PREF_CHUNKS) {
            opensuite.core.Debug.error(baseKey + " exceeded " + MAX_PREF_CHUNKS
                    + " preference chunks (" + MAX_PREF_CHUNK_CHARS + " chars each)", null);
            chunks = chunks.subList(0, MAX_PREF_CHUNKS);
        }
        settings.set(baseKey, chunks.isEmpty() ? "" : chunks.get(0));
        for (int i = 1; i < MAX_PREF_CHUNKS; i++) {
            String k = baseKey + "." + i;
            if (i < chunks.size()) {
                settings.set(k, chunks.get(i));
            } else {
                settings.remove(k);
            }
        }
    }

    private static Set<String> parseIdList(String csv) {
        Set<String> out = new LinkedHashSet<>();
        if (csv == null || csv.isBlank()) return out;
        for (String part : csv.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) out.add(trimmed);
        }
        return out;
    }

    public synchronized int size() {
        return rulesById.size();
    }

    public synchronized int enabledCount() {
        return Math.max(0, rulesById.size() - disabledIds.size());
    }

    public synchronized boolean isEmpty() {
        return rulesById.isEmpty();
    }

    public synchronized void clear() {
        rulesById.clear();
        disabledIds.clear();
    }
}
