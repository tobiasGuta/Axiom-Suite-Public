package opensuite.analysis;

import java.util.List;
import opensuite.analysis.api.*;

/** A synthetic event for origin deduplication and replay of historical issue data. */
public final class OriginFixture implements PassiveRule {
    public static final String RULE_ID = "AX-PASSIVE-HSTS-001";
    public String id() { return RULE_ID; }
    public String name() { return "Strict-Transport-Security Header Missing"; }
    public String category() { return "Fixture"; }
    public FindingSeverity defaultSeverity() { return FindingSeverity.LOW; }
    public String kind() { return "HYGIENE"; }
    public DedupeScope dedupeScope() { return DedupeScope.ORIGIN; }
    public boolean needsBody() { return false; }
    public List<Finding> analyze(PassiveContext ctx) {
        String line = ctx.responseStartLine();
        var ref = EvidenceRef.of(ctx.exchangeId(), EvidenceSection.RESPONSE_HEADER, 0, line.length(), 1, 1, line);
        return List.of(Finding.builder(id(), ctx, ref).title(name()).severity(defaultSeverity())
                .confidence(FindingConfidence.CERTAIN).detail("Synthetic event").build());
    }
}
