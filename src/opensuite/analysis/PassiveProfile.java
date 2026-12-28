package opensuite.analysis;

import opensuite.analysis.api.PassiveRule;

import java.util.Locale;

/**
 * Built-in profile definitions and settings key constants for the native passive engine.
 */
public final class PassiveProfile {

    public static final String PENTEST = "pentest";
    public static final String COMPLIANCE = "compliance";
    public static final String CUSTOM = "custom";

    public static final String SETTING_PROFILE = "passive.profile";
    public static final String SETTING_IN_SCOPE_ONLY = "passive.inScopeOnly";
    public static final String SETTING_DISABLED_RULES = "passive.disabledRules";
    public static final String SETTING_ENABLED_RULES = "passive.enabledRules";

    private PassiveProfile() {}

    /** Normalize an untrusted profile string to a known profile ID, defaulting to {@link #PENTEST}. */
    public static String normalize(String raw) {
        if (raw == null || raw.isBlank()) return PENTEST;
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case COMPLIANCE -> COMPLIANCE;
            case CUSTOM -> CUSTOM;
            default -> PENTEST;
        };
    }

    /** Human-readable display label for a profile ID. */
    public static String label(String profileId) {
        return switch (normalize(profileId)) {
            case COMPLIANCE -> "Compliance & Full Hygiene";
            case CUSTOM -> "Custom";
            default -> "Pentest (High-Signal)";
        };
    }

    /** Whether {@code rule} should be enabled by default under {@code profileId}. */
    public static boolean defaultEnabled(String profileId, PassiveRule rule) {
        if (rule == null) return false;
        String norm = normalize(profileId);
        if (COMPLIANCE.equals(norm)) return true;
        return rule.enabledByDefault();
    }
}
