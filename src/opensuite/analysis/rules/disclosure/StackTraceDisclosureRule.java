package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.core.DeadlineText;

import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;

/**
 * {@code AX-PASSIVE-DISC-001}: Detects verbose stack traces and unhandled framework,
 * GraphQL, SSTI, or SQL error pages in text HTTP response bodies. Signatures load
 * dynamically from {@code stack-traces.json} (bundled defaults + optional
 * {@code ~/.opensuite/rules/stack-traces.json} overrides).
 */
public final class StackTraceDisclosureRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-DISC-001";

    private final List<DeclarativeRuleDefinition.StackTraceSignature> signatures;

    /** Construct a rule using bundled defaults overlaid by {@code ~/.opensuite/rules/stack-traces.json}. */
    public StackTraceDisclosureRule() {
        this(loadDefaultSignatures());
    }

    /** Construct a rule with an immutable per-engine signature snapshot. */
    public StackTraceDisclosureRule(List<DeclarativeRuleDefinition.StackTraceSignature> customSignatures) {
        this.signatures = customSignatures == null ? List.of() : List.copyOf(customSignatures);
    }

    private static List<DeclarativeRuleDefinition.StackTraceSignature> loadDefaultSignatures() {
        return DeclarativeRuleLoader.loadStackTraceSignatures(DeclarativeRuleLoader.defaultUserRulesDir());
    }

    /** Stateless helper returning the count of signatures loaded from {@code userDir}. */
    public static int reloadSignatures(Path userDir) {
        return DeclarativeRuleLoader.loadStackTraceSignatures(userDir).size();
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Verbose Stack Trace or Error Disclosure";
    }

    @Override
    public String category() {
        return "Information Disclosure";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.MEDIUM;
    }

    @Override
    public String ruleSource() {
        return "Rule file";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        if (ctx.responseBodyLength() == 0 || DisclosureSupport.isBinaryResponse(ctx)) {
            return List.of();
        }
        String body = DisclosureSupport.boundedResponseBodyText(ctx);
        if (body.isEmpty()) {
            return List.of();
        }

        for (DeclarativeRuleDefinition.StackTraceSignature sig : this.signatures) {
            if (ctx.isDeadlineExceeded()) break;
            Matcher m = sig.compiled().matcher(
                    DeadlineText.withinUntil(body, ctx.effectiveDeadlineNanos(50L), 2_000_000L));
            boolean found;
            try {
                found = m.find();
            } catch (DeadlineText.TimeUp tu) {
                ctx.recordBudgetStop();
                continue;
            }
            if (found) {
                int start = m.start();
                int end = m.end();
                // Documentation can quote an exception without an application error.
                if (ctx.statusCode() == 200 && body.substring(Math.max(0, start - 256), start)
                        .toLowerCase(java.util.Locale.ROOT).matches("(?s).*(?:example|tutorial|sample|how to read)\\b.*")) continue;
                EvidenceRef evidence = DisclosureSupport.bodyEvidence(ctx, body, start, end);
                String dedupeKey = Finding.buildDedupeKey(
                        RULE_ID,
                        ctx.host(),
                        ctx.port(),
                        ctx.secure(),
                        ctx.path(),
                        sig.family());
                Finding finding = Finding.builder(RULE_ID, ctx, evidence)
                        .title(name())
                        .severity(defaultSeverity())
                        .confidence(sig.confidence())
                        .detail("The HTTP response body exposes a " + sig.label()
                                + ", revealing internal code paths, framework internals, or database schema/query details.")
                        .remediation("Disable verbose debug error pages and stack trace rendering in production; "
                                + "return generic error responses to clients and log diagnostic details server-side.")
                        .dedupeKey(dedupeKey)
                        .build();
                return List.of(finding);
            }
        }
        return List.of();
    }
}
