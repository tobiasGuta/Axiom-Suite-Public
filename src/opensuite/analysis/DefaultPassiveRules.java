package opensuite.analysis;

import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.rules.cors.CorsAndCsrfRulePack;
import opensuite.analysis.rules.disclosure.DisclosureAndCacheRulePack;
import opensuite.analysis.rules.headers.HeaderAndCookieRulePack;
import opensuite.analysis.rules.recon.CoreReconRulePack;
import opensuite.analysis.rules.secrets.SecretsAndAuthRulePack;
import opensuite.core.Settings;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Modular built-in and declarative rule registration entrypoint.
 */
public final class DefaultPassiveRules {

    /** Static descriptor metadata for a built-in rule (zero user-file I/O). */
    public record RuleMeta(String kind, String category, String testHint) {}

    private static volatile Map<String, RuleMeta> cachedBuiltinMeta;

    private DefaultPassiveRules() {}

    private static Map<String, RuleMeta> builtinMeta() {
        Map<String, RuleMeta> m = cachedBuiltinMeta;
        if (m == null) {
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            // Pass empty lists (not null) so default rule constructors never read ~/.opensuite/rules/.
            registerJavaDefaults(reg, List.of(), List.of());
            for (PassiveRule r : DeclarativeRuleLoader.loadBundledDeclarativeRules()) {
                reg.registerOrReplace(r);
            }
            Map<String, RuleMeta> built = new LinkedHashMap<>();
            for (PassiveRule r : reg.rules()) {
                built.put(r.id(), new RuleMeta(r.kind(), r.category(), r.testHint()));
            }
            m = Map.copyOf(built);
            cachedBuiltinMeta = m;
        }
        return m;
    }

    /** Return the number of bundled built-in passive rules (zero user-file I/O). */
    public static int builtinRuleCount() {
        return builtinMeta().size();
    }

    /** Return cached bundled descriptor metadata for {@code ruleId}, or {@code null} if unknown. */
    public static RuleMeta builtinRuleMeta(String ruleId) {
        if (ruleId == null || ruleId.isBlank()) return null;
        return builtinMeta().get(ruleId.trim());
    }

    /** Create a registry populated with built-in native and declarative passive rules. */
    public static PassiveRuleRegistry createDefaultRegistry() {
        PassiveRuleRegistry registry = new PassiveRuleRegistry();
        registerDefaults(registry);
        return registry;
    }

    /** Register all built-in rules plus optional user overrides from {@code ~/.opensuite/rules}. */
    public static void registerDefaults(PassiveRuleRegistry registry) {
        if (registry == null) return;
        var plan = RuleLibrary.startup(DeclarativeRuleLoader.defaultUserRulesDir());
        for (PassiveRule rule : plan.rules()) registry.registerOrReplace(rule);
    }

    /**
     * Reload all signature packs (secrets, stack traces) and declarative rules from bundled
     * defaults overlaid by {@code userDir}, replacing {@code registry}'s rules atomically with
     * immutable per-engine snapshots. Built-in Java rule IDs are reserved from JSON overwrite.
     */
    public static List<String> reloadAll(PassiveRuleRegistry registry, Settings settings, Path userDir) {
        try {
            if (userDir != null) {
                var plan = RuleLibrary.reload(userDir);
                if (registry != null && plan.errors().isEmpty()) plan.apply(registry, settings);
                return plan.errors();
            }
            List<String> warnings = new ArrayList<>();
            var bundled = stage(Map.of(), warnings);
            if (registry != null && warnings.isEmpty()) registry.replaceAll(bundled, settings);
            return List.copyOf(warnings);
        } catch (java.io.IOException e) {
            return List.of("Rules unchanged. " + e.getMessage());
        }
    }

    static List<PassiveRule> stage(Map<String, String> files, List<String> warnings) {
        var secretSpecs = DeclarativeRuleLoader.parseSecretSignatures(files.get("secrets.json"), warnings::add);
        var stackSpecs = DeclarativeRuleLoader.parseStackTraceSignatures(files.get("stack-traces.json"), warnings::add);

        Map<String, PassiveRule> byId = new LinkedHashMap<>();
        Set<String> reservedJavaIds = new LinkedHashSet<>();
        PassiveRuleRegistry staging = new PassiveRuleRegistry();
        registerJavaDefaults(staging, secretSpecs, stackSpecs);
        for (PassiveRule r : staging.rules()) {
            byId.put(r.id(), r);
            reservedJavaIds.add(r.id());
        }
        for (PassiveRule r : DeclarativeRuleLoader.parseFiles(files, warnings::add)) {
            if (reservedJavaIds.contains(r.id())) {
                warnings.add("Custom rule '" + r.id() + "' skipped: collides with reserved built-in Java rule ID");
                continue;
            }
            byId.put(r.id(), r);
        }
        return List.copyOf(byId.values());
    }

    private static void registerJavaDefaults(
            PassiveRuleRegistry registry,
            List<DeclarativeRuleDefinition.SecretSignature> secretSpecs,
            List<DeclarativeRuleDefinition.StackTraceSignature> stackSpecs) {
        registry.registerAll(HeaderAndCookieRulePack.rules());
        registry.registerAll(CorsAndCsrfRulePack.rules());
        registry.registerAll(SecretsAndAuthRulePack.rules(secretSpecs));
        registry.registerAll(DisclosureAndCacheRulePack.rules(stackSpecs));
        registry.registerAll(CoreReconRulePack.rules());
    }
}
