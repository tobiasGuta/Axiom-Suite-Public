package opensuite.analysis.rules.secrets;

import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;

import java.util.List;

/**
 * Built-in Secrets &amp; Authentication passive rule pack (Milestone 3b).
 */
public final class SecretsAndAuthRulePack {

    private SecretsAndAuthRulePack() {}

    /** Return an immutable list of all passive rules in the Secrets &amp; Auth pack. */
    public static List<PassiveRule> rules() {
        return rules(null);
    }

    /** Return pack rules using the supplied per-engine secret signatures (or defaults when null). */
    public static List<PassiveRule> rules(List<DeclarativeRuleDefinition.SecretSignature> secretSpecs) {
        ExposedSecretsRule secrets = secretSpecs == null
                ? new ExposedSecretsRule()
                : new ExposedSecretsRule(secretSpecs);
        return List.of(secrets, new InsecureJwtRule());
    }
}
