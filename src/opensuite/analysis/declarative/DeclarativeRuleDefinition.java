package opensuite.analysis.declarative;

import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Validated immutable definitions parsed from bundled or user-editable declarative JSON rule files.
 */
public final class DeclarativeRuleDefinition {

    public static final String MATCH_REGEX = "REGEX";
    public static final String MATCH_PARAM_NAME = "PARAM_NAME";

    public static final String TARGET_RESPONSE_BODY = "RESPONSE_BODY";
    public static final String TARGET_RESPONSE_HEADER = "RESPONSE_HEADER";
    public static final String TARGET_REQUEST_HEADER = "REQUEST_HEADER";
    public static final String TARGET_REQUEST_PATH = "REQUEST_PATH";
    public static final String TARGET_REQUEST_URL = "REQUEST_URL";

    private static final Pattern VALID_RULE_ID = Pattern.compile("^[A-Za-z0-9._-]{1,128}$");
    private static final Set<String> VALID_TARGETS = Set.of(
            TARGET_RESPONSE_BODY, TARGET_RESPONSE_HEADER, TARGET_REQUEST_HEADER,
            TARGET_REQUEST_PATH, TARGET_REQUEST_URL);

    private DeclarativeRuleDefinition() {}

    /** Describes intended credential handling independently of provider and signature name. */
    public enum CredentialType { IDENTIFIER, CLIENT_KEY, PRIVATE, PEM, UNKNOWN }

    public record SecretSignature(
            String kind,
            String label,
            String fixedPrefix,
            String regex,
            Pattern compiled,
            CredentialType credentialType) {
        public SecretSignature(String kind, String label, String fixedPrefix, String regex, Pattern compiled) {
            this(kind, label, fixedPrefix, regex, compiled, CredentialType.UNKNOWN);
        }
    }

    public record StackTraceSignature(
            String family,
            String label,
            FindingConfidence confidence,
            String regex,
            Pattern compiled) {}

    public record RuleSpec(
            String id,
            String name,
            String kind,
            String category,
            FindingSeverity severity,
            FindingConfidence confidence,
            PassiveRule.DedupeScope dedupeScope,
            String matchType,
            String target,
            Pattern regex,
            Pattern excludeRegex,
            List<String> paramNames,
            Pattern paramValueRegex,
            Set<Integer> statusCodes,
            List<String> contentTypes,
            boolean redact,
            String fixedPrefix,
            boolean skipStatic,
            String detail,
            String remediation,
            String testHint,
            String evidenceLabel,
            String sourceLabel, String validator, boolean requireValueMatch, boolean skipRepeatedContext,
            String parameterMode) {}

    private static final Set<String> TEXT = Set.of("id", "name", "kind", "category", "severity",
            "confidence", "dedupeScope", "matchType", "target", "regex", "excludeRegex",
            "paramValueRegex", "fixedPrefix", "detail", "remediation", "testHint", "evidenceLabel",
            "validator", "parameterMode");
    private static final Set<String> FLAGS = Set.of("redact", "skipStatic", "requireValueMatch", "skipRepeatedContext");

    private static void validateFields(Map<String, Object> obj) {
        for (var field : obj.entrySet()) {
            String key = field.getKey();
            Object value = field.getValue();
            boolean valid;
            if (TEXT.contains(key)) valid = value instanceof String;
            else if (FLAGS.contains(key)) valid = value instanceof Boolean;
            else if (key.equals("paramNames") || key.equals("contentTypes"))
                valid = value instanceof List<?> values && values.stream().allMatch(String.class::isInstance);
            else if (key.equals("statusCodes"))
                valid = value instanceof List<?> values && values.stream().allMatch(v ->
                        (v instanceof Integer || v instanceof Long) && ((Number) v).longValue() >= 100
                                && ((Number) v).longValue() <= 599);
            else throw new IllegalArgumentException("Unknown rule field '" + key + "'. Check the spelling.");
            if (!valid) throw new IllegalArgumentException("Invalid type or value for '" + key + "'");
        }
    }

    public static SecretSignature parseSecretSignature(Map<String, Object> obj) {
        String kind = requireNonBlank(SimpleJson.str(obj, "kind", ""), "kind");
        String label = requireNonBlank(SimpleJson.str(obj, "label", ""), "label");
        String fixedPrefix = SimpleJson.str(obj, "fixedPrefix", null);
        if (fixedPrefix != null && fixedPrefix.isEmpty()) fixedPrefix = null;
        String regex = requireNonBlank(SimpleJson.str(obj, "regex", ""), "regex");
        String type = SimpleJson.str(obj, "credentialType", "UNKNOWN").trim().toUpperCase(Locale.ROOT);
        return new SecretSignature(kind, label, fixedPrefix, regex, compileSafe(regex, "regex"),
                CredentialType.valueOf(type));
    }

    public static StackTraceSignature parseStackTraceSignature(Map<String, Object> obj) {
        String family = requireNonBlank(SimpleJson.str(obj, "family", ""), "family");
        String label = requireNonBlank(SimpleJson.str(obj, "label", ""), "label");
        FindingConfidence conf = parseConfidence(SimpleJson.str(obj, "confidence", "CERTAIN"));
        String regex = requireNonBlank(SimpleJson.str(obj, "regex", ""), "regex");
        return new StackTraceSignature(family, label, conf, regex, compileSafe(regex, "regex"));
    }

    public static RuleSpec parseRuleSpec(Map<String, Object> obj, String sourceLabel) {
        validateFields(obj);
        String id = requireNonBlank(SimpleJson.str(obj, "id", ""), "id");
        if (!VALID_RULE_ID.matcher(id).matches()) {
            throw new IllegalArgumentException("Invalid rule id '" + id + "' (allowed: A-Z, a-z, 0-9, '.', '_', '-', max 128 chars)");
        }
        String name = requireNonBlank(SimpleJson.str(obj, "name", ""), "name");
        String kind = SimpleJson.str(obj, "kind", "FINDING").trim().toUpperCase(Locale.ROOT);
        if (!PassiveRule.KINDS.contains(kind)) {
            throw new IllegalArgumentException("Invalid kind '" + kind + "' (expected FINDING, LEAD, INVENTORY or HYGIENE)");
        }
        String category = SimpleJson.str(obj, "category", "General").trim();
        if (category.isEmpty()) category = "General";
        FindingSeverity severity = parseSeverity(SimpleJson.str(obj, "severity", "LOW"));
        FindingConfidence confidence = parseConfidence(SimpleJson.str(obj, "confidence", "FIRM"));
        PassiveRule.DedupeScope dedupeScope = parseDedupeScope(SimpleJson.str(obj, "dedupeScope", "PATH"));

        String matchType = SimpleJson.str(obj, "matchType", MATCH_REGEX).trim().toUpperCase(Locale.ROOT);
        if (!MATCH_REGEX.equals(matchType) && !MATCH_PARAM_NAME.equals(matchType)) {
            throw new IllegalArgumentException("Invalid matchType '" + matchType + "' (expected REGEX or PARAM_NAME)");
        }

        String target = SimpleJson.str(obj, "target", TARGET_RESPONSE_BODY).trim().toUpperCase(Locale.ROOT);
        if (!VALID_TARGETS.contains(target)) {
            throw new IllegalArgumentException("Invalid target '" + target + "'");
        }

        String regexRaw = SimpleJson.str(obj, "regex", null);
        Pattern regex = (regexRaw == null || regexRaw.isBlank()) ? null : compileSafe(regexRaw, "regex");

        String excludeRaw = SimpleJson.str(obj, "excludeRegex", null);
        Pattern excludeRegex = (excludeRaw == null || excludeRaw.isBlank()) ? null : compileSafe(excludeRaw, "excludeRegex");

        List<String> rawParams = SimpleJson.strList(obj, "paramNames");
        List<String> paramNames = new ArrayList<>(rawParams.size());
        for (String p : rawParams) {
            if (p != null && !p.isBlank()) paramNames.add(p.trim().toLowerCase(Locale.ROOT));
        }

        String paramValRaw = SimpleJson.str(obj, "paramValueRegex", null);
        Pattern paramValueRegex = (paramValRaw == null || paramValRaw.isBlank())
                ? null : compileSafe(paramValRaw, "paramValueRegex");

        if (MATCH_REGEX.equals(matchType) && regex == null) {
            throw new IllegalArgumentException("Rule '" + id + "' with matchType REGEX requires 'regex'");
        }
        if (MATCH_PARAM_NAME.equals(matchType) && paramNames.isEmpty() && paramValueRegex == null) {
            throw new IllegalArgumentException("Rule '" + id + "' with matchType PARAM_NAME requires 'paramNames' or 'paramValueRegex'");
        }

        Set<Integer> statusCodes = new LinkedHashSet<>(SimpleJson.intList(obj, "statusCodes"));
        List<String> rawCts = SimpleJson.strList(obj, "contentTypes");
        List<String> contentTypes = new ArrayList<>(rawCts.size());
        for (String ct : rawCts) {
            if (ct != null && !ct.isBlank()) contentTypes.add(ct.trim().toLowerCase(Locale.ROOT));
        }

        boolean redact = SimpleJson.bool(obj, "redact", false);
        String fixedPrefix = SimpleJson.str(obj, "fixedPrefix", null);
        if (fixedPrefix != null && fixedPrefix.isEmpty()) fixedPrefix = null;
        boolean skipStatic = SimpleJson.bool(obj, "skipStatic", false);
        String detail = SimpleJson.str(obj, "detail", "");
        String remediation = SimpleJson.str(obj, "remediation", "");
        String testHint = SimpleJson.str(obj, "testHint", "");
        String evidenceLabel = SimpleJson.str(obj, "evidenceLabel", "").trim();
        String label = (sourceLabel == null || sourceLabel.isBlank()) ? "Rule file" : sourceLabel;

        String validator = SimpleJson.str(obj, "validator", "");
        if (!Set.of("", "schema", "specification", "gitHead", "assignment", "links", "directory").contains(validator))
            throw new IllegalArgumentException("Unknown response validator");
        boolean requireValue = SimpleJson.bool(obj, "requireValueMatch", false);
        if (requireValue && paramValueRegex == null) throw new IllegalArgumentException("Missing paramValueRegex");
        String mode = requireValue ? "VALUE" : "EITHER";
        if (obj.containsKey("parameterMode")) {
            mode = SimpleJson.str(obj, "parameterMode", "").toUpperCase(Locale.ROOT);
            if (!MATCH_PARAM_NAME.equals(matchType) || obj.containsKey("requireValueMatch")
                    || !Set.of("NAME", "VALUE", "BOTH", "EITHER").contains(mode))
                throw new IllegalArgumentException("Use parameterMode NAME, VALUE, BOTH or EITHER on PARAM_NAME without requireValueMatch");
            if (!mode.equals("VALUE") && paramNames.isEmpty()) throw new IllegalArgumentException("Missing paramNames");
            if (!mode.equals("NAME") && paramValueRegex == null) throw new IllegalArgumentException("Missing paramValueRegex");
        }
        return new RuleSpec(
                id, name, kind, category, severity, confidence, dedupeScope,
                matchType, target, regex, excludeRegex,
                List.copyOf(paramNames), paramValueRegex,
                Set.copyOf(statusCodes), List.copyOf(contentTypes),
                redact, fixedPrefix, skipStatic,
                detail, remediation, testHint, evidenceLabel, label, validator, requireValue,
                SimpleJson.bool(obj, "skipRepeatedContext", false), mode);
    }

    private static FindingSeverity parseSeverity(String raw) {
        String s = raw == null ? "LOW" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "HIGH" -> FindingSeverity.HIGH;
            case "MEDIUM" -> FindingSeverity.MEDIUM;
            case "LOW" -> FindingSeverity.LOW;
            case "INFO", "INFORMATION" -> FindingSeverity.INFO;
            default -> throw new IllegalArgumentException("Invalid severity '" + raw + "'");
        };
    }

    private static FindingConfidence parseConfidence(String raw) {
        String s = raw == null ? "FIRM" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "CERTAIN" -> FindingConfidence.CERTAIN;
            case "FIRM" -> FindingConfidence.FIRM;
            case "TENTATIVE" -> FindingConfidence.TENTATIVE;
            default -> throw new IllegalArgumentException("Invalid confidence '" + raw + "'");
        };
    }

    private static PassiveRule.DedupeScope parseDedupeScope(String raw) {
        String s = raw == null ? "PATH" : raw.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "ORIGIN" -> PassiveRule.DedupeScope.ORIGIN;
            case "PATH" -> PassiveRule.DedupeScope.PATH;
            case "PARAMETER" -> PassiveRule.DedupeScope.PARAMETER;
            default -> throw new IllegalArgumentException("Invalid dedupeScope '" + raw + "'");
        };
    }

    private static String requireNonBlank(String val, String field) {
        if (val == null || val.isBlank()) {
            throw new IllegalArgumentException("Missing required field '" + field + "'");
        }
        return val.trim();
    }

    private static Pattern compileSafe(String regex, String field) {
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("Invalid regex in field '" + field + "': " + e.getDescription(), e);
        }
    }
}
