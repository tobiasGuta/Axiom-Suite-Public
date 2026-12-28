package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;

import java.util.List;

/**
 * Disclosure, Cache &amp; Mixed-Content passive rule pack (Milestone 3b).
 */
public final class DisclosureAndCacheRulePack {

    private DisclosureAndCacheRulePack() {}

    /** Return all passive rules in the Disclosure, Cache &amp; Mixed-Content pack. */
    public static List<PassiveRule> rules() {
        return rules(null);
    }

    /** Return pack rules using the supplied per-engine stack-trace signatures (or defaults when null). */
    public static List<PassiveRule> rules(List<DeclarativeRuleDefinition.StackTraceSignature> stackSignatures) {
        StackTraceDisclosureRule stackTrace = stackSignatures == null
                ? new StackTraceDisclosureRule()
                : new StackTraceDisclosureRule(stackSignatures);
        return List.of(
                stackTrace,
                new VersionBannerDisclosureRule(),
                new InternalIpDisclosureRule(),
                new CacheableSensitiveResponseRule(),
                new MixedContentRule());
    }
}
