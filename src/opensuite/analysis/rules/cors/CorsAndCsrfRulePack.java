package opensuite.analysis.rules.cors;

import opensuite.analysis.api.PassiveRule;

import java.util.List;

/**
 * Built-in passive rule pack for CORS misconfigurations, missing anti-CSRF tokens,
 * and reflected open redirects (Milestone 3b).
 */
public final class CorsAndCsrfRulePack {

    private CorsAndCsrfRulePack() {}

    /** Return all 4 passive rules in this pack in deterministic order. */
    public static List<PassiveRule> rules() {
        return List.of(
                new CorsOriginCredentialsRule(),
                new CorsNullOriginRule(),
                new CsrfMissingTokenRule(),
                new OpenRedirectRule()
        );
    }
}
