import opensuite.analysis.DefaultPassiveRules;
import opensuite.analysis.api.*;
import opensuite.core.Settings;
import java.util.ArrayList;
import java.util.List;
import static java.nio.charset.StandardCharsets.ISO_8859_1;

/**
 * Post-package check. Each labelled sample should stay out of Review, even if a field is
 * worth retaining in Inventory. Run with java -cp dist/opensuite.jar tests/PassiveQualityCheck.java
 */
public final class PassiveQualityCheck {
    private record Sample(String label, String target, String mime, String body, List<String> inventory) {}

    private static final List<Sample> SAMPLES = List.of(
            new Sample("ordinary HTML", "/gallery", "text/html", "<main>Welcome</main>", List.of()),
            new Sample("ordinary JSON", "/list", "application/json", "{\"display\":\"gallery\",\"total\":1}", List.of()),
            new Sample("client configuration", "/ui.js", "application/javascript", "const gallery = 'Welcome';", List.of()),
            new Sample("plain text", "/about", "text/plain", "Sample text", List.of()),
            new Sample("similar spelling", "/help?profile_title=user&display_path=sky", "text/plain", "Help", List.of()),
            new Sample("identifier", "/receipt?order_id=123", "text/plain", "Receipt", List.of("order_id")),
            new Sample("page route", "/measure?path=sky", "text/plain", "Measurement", List.of("path")),
            new Sample("two contextual fields", "/display?id=123&url=blue&path=sky", "text/plain", "Gallery", List.of("url", "path")),
            new Sample("repeated field", "/display?url=blue&url=red", "text/plain", "Gallery", List.of("url"))
    );

    public static void main(String[] args) {
        var registry = new PassiveRuleRegistry();
        var warnings = DefaultPassiveRules.reloadAll(registry, Settings.isolated(), null);
        if (!warnings.isEmpty() || registry.enabledCount() == 0) throw new AssertionError("Bundled rules unavailable " + warnings);
        int evidence = 0;
        for (int i = 0; i < SAMPLES.size(); i++) {
            Sample sample = SAMPLES.get(i);
            String host = "fixture-" + i + ".invalid";
            String request = "GET " + sample.target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
            String response = "HTTP/1.1 200 OK\r\nContent-Type: " + sample.mime + "\r\n\r\n" + sample.body;
            var ctx = PassiveContext.of(i + 1L, ProvenanceSource.PROXY, host, 443, true, true,
                    request.getBytes(ISO_8859_1), response.getBytes(ISO_8859_1));
            List<String> actual = new ArrayList<>();
            for (var rule : registry.enabledRules()) {
                for (var raw : rule.analyze(ctx)) {
                    var hit = raw.forPublication(ctx, rule.kind());
                    if (hit == null || !"INVENTORY".equals(hit.effectiveKind(rule.kind()))
                            || hit.evidence().section() != EvidenceSection.REQUEST_HEADER || !hit.evidence().hasByteSpan())
                        throw new AssertionError(sample.label + " unexpected result from " + rule.id());
                    var e = hit.evidence();
                    actual.add(request.substring(e.startOffset(), e.endOffset()));
                    evidence++;
                }
            }
            if (ctx.budgetStops() > 0 || !actual.stream().sorted().toList().equals(sample.inventory.stream().sorted().toList()))
                throw new AssertionError(sample.label + " expected " + sample.inventory + ", got " + actual);
        }
        System.out.println(SAMPLES.size() + " benign fixtures, " + evidence + " exact Inventory highlights, zero Review rows");
    }
}
