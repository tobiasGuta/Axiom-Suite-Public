package opensuite.analysis.rules.recon;

import opensuite.analysis.api.PassiveRule;

import java.util.List;

/**
 * Core passive pentester reconnaissance and signal analyzers (Phase 3A).
 */
public final class CoreReconRulePack {

    private CoreReconRulePack() {}

    public static List<PassiveRule> rules() {
        return List.of(
                new JwtWeaknessLeadRule(),
                new JsAttackSurfaceRule(),
                new PassiveReflectionLeadRule(),
                new OAuthFlowLeadRule(),
                new CachePoisoningRadarRule()
        );
    }
}
