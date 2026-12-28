package opensuite.analysis;

import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.declarative.DeclarativeRule;
import opensuite.analysis.declarative.DeclarativeRuleDefinition;
import opensuite.analysis.declarative.DeclarativeRuleLoader;
import opensuite.analysis.declarative.SimpleJson;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** A draft contains a single declarative definition. Test messages never enter the document. */
public record ACheck(long revision, DeclarativeRule rule) {
    public static final int MAX_MESSAGE = PassiveEngine.MAX_SNAPSHOT_BODY_BYTES;

    @SuppressWarnings("unchecked")
    public static ACheck parse(String json) {
        if (json.length() > DeclarativeRuleLoader.MAX_USER_FILE_BYTES
                || json.getBytes(StandardCharsets.UTF_8).length > DeclarativeRuleLoader.MAX_USER_FILE_BYTES)
            throw new IllegalArgumentException("ACheck files must fit within 512 KiB.");
        Map<String, Object> doc = SimpleJson.parseObject(json);
        if (!doc.keySet().equals(Set.of("schemaVersion", "revision", "rule"))
                || !Long.valueOf(1).equals(doc.get("schemaVersion")))
            throw new IllegalArgumentException("Expected schemaVersion 1, revision and one rule.");
        if (!(doc.get("revision") instanceof Long version) || version < 1)
            throw new IllegalArgumentException("Revision must be a positive integer.");
        if (!(doc.get("rule") instanceof Map<?, ?> fields))
            throw new IllegalArgumentException("Expected a rule object.");
        if (!fields.containsKey("kind") || !Boolean.TRUE.equals(fields.get("redact")))
            throw new IllegalArgumentException("Specify a kind and set redact to true for masked evidence.");
        var spec = DeclarativeRuleDefinition.parseRuleSpec((Map<String, Object>) fields, "ACheck r" + version);
        if (DefaultPassiveRules.builtinRuleMeta(spec.id()) != null)
            throw new IllegalArgumentException("Choose a new ID. This ID belongs to a bundled rule.");
        boolean params = spec.matchType().equals(DeclarativeRuleDefinition.MATCH_PARAM_NAME);
        if (params && !fields.containsKey("parameterMode"))
            throw new IllegalArgumentException("Choose parameterMode NAME, VALUE, BOTH or EITHER.");
        if (params && (fields.containsKey("regex") || fields.containsKey("target") || fields.containsKey("excludeRegex")
                || fields.containsKey("validator")))
            throw new IllegalArgumentException("Remove regex, target, excludeRegex and validator from a parameter check.");
        if (!params && (fields.containsKey("paramNames") || fields.containsKey("paramValueRegex")
                || fields.containsKey("requireValueMatch") || fields.containsKey("skipRepeatedContext")))
            throw new IllegalArgumentException("Parameter options require matchType PARAM_NAME.");
        if (fields.containsKey("fixedPrefix") || fields.containsKey("evidenceLabel"))
            throw new IllegalArgumentException("ACheck always masks excerpts. Remove fixedPrefix and evidenceLabel.");
        return new ACheck(version, new DeclarativeRule(spec, version));
    }

    public record Match(Finding finding, boolean request, int start, int end) {}
    public record Preview(List<Match> matches, String limitation, long micros) {
        public boolean complete() { return limitation.isEmpty(); }
    }

    /** The editor supplies local bytes. No store, engine registration or issue publisher is involved. */
    public Preview preview(HttpService service, byte[] request, byte[] response) {
        if (request.length > MAX_MESSAGE || response.length > MAX_MESSAGE)
            throw new IllegalArgumentException("Each test message must fit within 4 MiB.");
        long start = System.nanoTime();
        var rawResponse = new HttpMessage(response);
        var prepared = PassiveEngine.prepare(1, ProvenanceSource.PROXY, service,
                new HttpMessage(request), rawResponse, start + PassiveEngine.MAX_EXCHANGE_NANOS);
        var context = prepared.context();
        List<Match> matches = new ArrayList<>();
        String limit = "";
        if (rule.needsBody() && (prepared.omitted() || context.responseLooksBinary())) {
            limit = "Binary body omitted";
        } else {
            List<Finding> results;
            try {
                results = rule.analyze(context);
            } catch (StackOverflowError e) {
                throw new IllegalArgumentException("The expression is too complex for this sample.");
            }
            if (context.isDeadlineExceeded() || context.budgetStops() > 0) limit = "Time or work limit reached";
            else {
                for (var raw : results) {
                    var finding = raw.forPublication(context, rule.kind());
                    if (finding == null) continue;
                    var ref = finding.evidence();
                    boolean req = ref.section() == EvidenceSection.REQUEST_HEADER || ref.section() == EvidenceSection.REQUEST_BODY;
                    int base = switch (ref.section()) {
                        case REQUEST_BODY -> context.requestHeaderLength();
                        case RESPONSE_BODY -> context.responseHeaderLength();
                        default -> 0;
                    };
                    // Never reuse offsets from a decoded response on the original compressed bytes.
                    boolean exact = ref.hasByteSpan() && (req || rawResponse.header("Content-Encoding") == null);
                    matches.add(new Match(finding, req, exact ? base + ref.startOffset() : -1,
                            exact ? base + ref.endOffset() : -1));
                }
                if (context.windowLimited()) limit = "Only part of the message was reviewed";
                if (prepared.undecoded()) limit = "Response decoding unavailable";
            }
        }
        return new Preview(List.copyOf(matches), limit, (System.nanoTime() - start) / 1000);
    }
}
