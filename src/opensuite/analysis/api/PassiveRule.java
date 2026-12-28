package opensuite.analysis.api;

import java.util.List;

/**
 * Contract for stateless, read-only passive analysis rules executed in-process by {@code PassiveEngine}.
 *
 * <p>Implementations must inspect only the supplied immutable {@link PassiveContext} and never attempt
 * network I/O or global mutable state changes.
 */
public interface PassiveRule {
    java.util.Set<String> KINDS = java.util.Set.of("FINDING", "LEAD", "HYGIENE", "INVENTORY");


    /** Stable unique rule identifier (e.g. {@code "AX-PASSIVE-SEC-001"}). */
    String id();

    /** Concise human-readable rule name. */
    String name();

    /** Rule category (e.g. {@code "Transport Security"}, {@code "Cookies"}). */
    String category();

    /** Default severity associated with findings emitted by this rule. */
    FindingSeverity defaultSeverity();

    /**
     * Classification kind for findings emitted by this rule:
     * {@code "FINDING"} (high-confidence exposure), {@code "LEAD"} (pentester signal worth investigating),
     * {@code "INVENTORY"} (context only), or {@code "HYGIENE"} (compliance/hardening posture check).
     */
    default String kind() { return "FINDING"; }

    /** Mixed rules assign kind or severity after inspecting the individual match. */
    default boolean variesByEvidence() { return false; }

    /** Whether this rule is enabled by default under the Pentest (high-signal) profile. */
    default boolean enabledByDefault() { return !"HYGIENE".equals(kind()); }

    /** Whether this rule inspects the response body (false for header/URL-only rules). */
    default boolean needsBody() { return true; }

    /**
     * Granularity used by {@code PassiveEngine} to canonicalize deduplication keys across all rules.
     */
    enum DedupeScope {
        /** One consolidated finding per (rule, origin, title) across all paths and carriers. */
        ORIGIN,
        /** One consolidated finding per (rule, origin, path, title); variants on the same path fold into locations. */
        PATH,
        /** One finding per (rule, origin, path, title, insertionPoint), surfacing insertionPoint in the Issues table. */
        PARAMETER
    }

    /** Deduplication granularity for findings emitted by this rule (defaults to {@link DedupeScope#PATH}). */
    default DedupeScope dedupeScope() { return DedupeScope.PATH; }

    /** Optional non-sensitive identity within one rule/title group. Never include credentials or values. */
    default String observationKey(Finding finding) { return ""; }

    /** Human-readable origin label shown in Settings (e.g. {@code "Built-in"}, {@code "Rule file"}, or {@code "User"}). */
    default String ruleSource() { return "Built-in"; }

    /** Concise manual verification guidance shown in the Advisory panel. */
    default String testHint() { return ""; }

    /**
     * Evaluate a single HTTP exchange snapshot and return any discovered findings (never mutating {@code ctx}).
     * Returning an empty list (or {@code null}) indicates no weakness was observed.
     */
    List<Finding> analyze(PassiveContext ctx);
}
