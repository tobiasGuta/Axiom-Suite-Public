package opensuite.analysis.rules.secrets;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.declarative.DeclarativeRuleDefinition.CredentialType;
import opensuite.core.DeadlineText;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive rule {@code AX-PASSIVE-SEC-001}: detects exposed cloud/API credentials,
 * webhook URLs, database connection URIs, and PEM private keys in HTTP response bodies
 * (bounded to 256 KiB). Signatures load dynamically from {@code secrets.json} (bundled
 * defaults + optional {@code ~/.opensuite/rules/secrets.json} overrides).
 */
public final class ExposedSecretsRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-SEC-001";

    private static final List<String> PLACEHOLDER_MARKERS = List.of(
            "your_api_key", "your_secret", "your_token", "replace_me", "changeme");
    private static final Pattern REPEATED_CHAR = Pattern.compile("(.)\\1{11,}");

    private final List<DeclarativeRuleDefinition.SecretSignature> specs;

    /** Construct a rule using bundled defaults overlaid by {@code ~/.opensuite/rules/secrets.json}. */
    public ExposedSecretsRule() {
        this(DeclarativeRuleLoader.loadSecretSignatures(DeclarativeRuleLoader.defaultUserRulesDir()));
    }

    /** Construct a rule with an immutable per-engine signature snapshot. */
    public ExposedSecretsRule(List<DeclarativeRuleDefinition.SecretSignature> customSpecs) {
        this.specs = customSpecs == null || customSpecs.isEmpty()
                ? DeclarativeRuleLoader.loadSecretSignatures(null) : List.copyOf(customSpecs);
    }

    /** Stateless helper returning the count of signatures loaded from {@code userDir}. */
    public static int reloadSignatures(Path userDir) {
        return DeclarativeRuleLoader.loadSecretSignatures(userDir).size();
    }

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Exposed Secret or Private Key in Response Body";
    }

    @Override
    public String category() {
        return "Secrets Exposure";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.HIGH;
    }

    @Override public boolean variesByEvidence() { return true; }

    @Override
    public String ruleSource() {
        return "Rule file";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        if (ctx.responseBodyLength() == 0 || ctx.responseLooksBinary()) {
            return List.of();
        }
        String scanText = ctx.responseBodyTextBounded(SecretMasking.MAX_SCAN_BYTES);
        if (scanText.isEmpty()) {
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();
        Set<String> seenKinds = new LinkedHashSet<>();

        for (DeclarativeRuleDefinition.SecretSignature spec : specs) {
            if (ctx.isDeadlineExceeded()) break;
            Matcher m = spec.compiled().matcher(
                    DeadlineText.withinUntil(scanText, ctx.effectiveDeadlineNanos(50L), 2_000_000L));
            boolean found;
            try {
                found = m.find();
            } catch (DeadlineText.TimeUp tu) {
                ctx.recordBudgetStop();
                continue;
            }
            if (!found) {
                continue;
            }
            if (!seenKinds.add(spec.kind())) {
                continue;
            }

            int start = m.start();
            int end = m.end();
            int startLine = SecretMasking.lineNumberAt(scanText, start);
            int endLine = SecretMasking.lineNumberAt(scanText, end);

            String snippet;
            if (spec.credentialType() == CredentialType.PEM) {
                String pemHeader = scanText.substring(start, end);
                if (!SecretMasking.PEM_PRIVATE_KEY_HEADER_PATTERN.matcher(pemHeader).matches()) continue;
                String footer = pemHeader.replace("BEGIN ", "END ");
                int close = scanText.indexOf(footer, end);
                if (close < 0 || close - end > 64 * 1024) continue;
                String material = scanText.substring(end, close).replace("\\n", "").replace("\\r", "").replaceAll("\\s", "");
                if (material.length() < 32 || !material.matches("[A-Za-z0-9+/]+={0,2}")) continue;
                snippet = pemHeader + "\n[REDACTED PRIVATE KEY MATERIAL]";
            } else {
                int group = m.groupCount() > 0 && m.start(1) >= 0 ? 1 : 0;
                String matched = scanText.substring(m.start(group), m.end(group));
                if (isObviousPlaceholder(matched)) continue;
                // A compact label avoids copying nearby secrets and still points to the original bytes.
                String prefix = spec.fixedPrefix();
                snippet = SecretMasking.maskTypedSecret(matched, matched.equals(prefix) ? null : prefix);
            }

            EvidenceRef evidence = EvidenceRef.of(
                    ctx.exchangeId(),
                    EvidenceSection.RESPONSE_BODY,
                    start,
                    end,
                    startLine,
                    endLine,
                    snippet);

            String dedupeKey = Finding.buildDedupeKey(
                    RULE_ID,
                    ctx.host(),
                    ctx.port(),
                    ctx.secure(),
                    ctx.path(),
                    spec.kind());

            var result = Finding.builder(RULE_ID, ctx, evidence).dedupeKey(dedupeKey);
            switch (spec.credentialType()) {
                case IDENTIFIER -> result.kind("INVENTORY").title(spec.label() + " Visible in Response")
                        .severity(FindingSeverity.INFO).confidence(FindingConfidence.FIRM)
                        .detail("The response contains an identifier. This alone cannot establish credential exposure.")
                        .remediation("Check whether the identifier is intended for publication.");
                case PRIVATE, PEM -> result.title(spec.label() + " Exposed in Response Body")
                        .severity(FindingSeverity.HIGH).confidence(FindingConfidence.FIRM)
                        .detail("Response content matches a private credential format. Validity and use are unknown.")
                        .remediation("Remove private material from responses and rotate any affected credentials.");
                case CLIENT_KEY, UNKNOWN -> {
                    boolean client = spec.credentialType() == CredentialType.CLIENT_KEY && browserContent(ctx);
                    result.kind(client ? "INVENTORY" : "LEAD")
                            .title(spec.label() + (client ? " in Client Content" : " in Response (Purpose Unknown)"))
                            .observation(client
                                    ? "A key format used by browser clients appears in client content. Visibility can be intentional. Restrictions and permissions are unknown."
                                    : "A credential pattern matched. Its intended audience, permissions and validity are unknown.")
                            .remediation("Review intended use and access restrictions with the credential owner.");
                }
            }
            findings.add(result.build());
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private static boolean browserContent(PassiveContext ctx) {
        List<String> types = ctx.responseHeaders("Content-Type");
        if (types.size() != 1) return false;
        String type = types.getFirst().split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return switch (type) {
            case "text/html", "application/xhtml+xml", "text/javascript", "application/javascript",
                    "text/ecmascript", "application/ecmascript" -> true;
            default -> false;
        };
    }

    private static boolean isObviousPlaceholder(String matched) {
        if (matched == null || matched.isEmpty()) return true;
        String lower = matched.toLowerCase(Locale.ROOT);
        for (String marker : PLACEHOLDER_MARKERS) {
            if (lower.contains(marker)) return true;
        }
        return REPEATED_CHAR.matcher(matched).find();
    }
}
