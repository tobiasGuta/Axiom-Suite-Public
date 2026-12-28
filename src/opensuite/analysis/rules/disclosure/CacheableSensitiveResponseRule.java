package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.CacheDirectives;
import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.RequestContext;
import opensuite.analysis.api.PassiveRule;

import java.util.List;
import java.util.Locale;

/**
 * {@code AX-PASSIVE-CACHE-001}: Flags HTTP 200 responses with non-empty bodies returned for
 * requests carrying possible credentials ({@code Authorization} or session-like {@code Cookie}) that omit both
 * {@code no-store} and {@code private} in {@code Cache-Control}.
 */
public final class CacheableSensitiveResponseRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-CACHE-001";

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Cache Policy on Request With Possible Credentials";
    }

    @Override
    public String category() {
        return "Caching";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.INFO;
    }

    @Override
    public String kind() {
        return "HYGIENE";
    }

    @Override
    public boolean needsBody() {
        return false;
    }

    private static final java.util.Set<String> STATIC_EXTENSIONS = java.util.Set.of(
            ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".webp",
            ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map"
    );

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse() || ctx.statusCode() != 200) {
            return List.of();
        }
        if (!DisclosureSupport.hasNonEmptyResponseBody(ctx)) {
            return List.of();
        }
        if (isStaticAsset(ctx)) {
            return List.of();
        }

        RequestContext request = RequestContext.inspect(ctx);
        if (!request.hasHint()) return List.of();
        List<String> cacheControlValues = ctx.responseHeaders("Cache-Control");
        CacheDirectives directives = CacheDirectives.parse(cacheControlValues);
        if (directives.restricted() || (request.authorization() && !directives.shared())) return List.of();

        String headerText = ctx.responseHeaderText();
        DisclosureSupport.HeaderMatch ccLine =
                DisclosureSupport.findResponseHeaderLine(headerText, "Cache-Control", null);
        EvidenceRef evidence;
        if (ccLine != null) {
            evidence = EvidenceRef.of(
                    ctx.exchangeId(),
                    EvidenceSection.RESPONSE_HEADER,
                    ccLine.startOffset(),
                    ccLine.endOffset(),
                    ccLine.startLine(),
                    ccLine.endLine(),
                    EvidenceRef.redactSnippet(ccLine.lineText(), EvidenceRef.MAX_SNIPPET_LENGTH));
        } else {
            evidence = DisclosureSupport.statusLineEvidence(ctx);
        }

        String cacheState = cacheControlValues.isEmpty()
                ? "no Cache-Control header"
                : "Cache-Control without no-store or private";
        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID,
                ctx.host(),
                ctx.port(),
                ctx.secure(),
                ctx.path(),
                cacheControlValues.isEmpty() ? "missing-cache-control" : "weak-cache-control");

        Finding finding = Finding.builder(RULE_ID, ctx, evidence)
                .title(name())
                .observation("A request carrying " + request.description() + " received a 200 response with "
                        + cacheState + ". The content may be public. Authentication, personalization and reuse are unknown.")
                .remediation("Set 'Cache-Control: no-store' (or 'private, no-cache' where local caching is strictly required) "
                        + "on authenticated or sensitive HTTP responses.")
                .dedupeKey(dedupeKey)
                .build();
        return List.of(finding);
    }

    private static boolean isStaticAsset(PassiveContext ctx) {
        String ct = ctx.responseHeader("Content-Type");
        if (ct != null && !ct.isBlank()) {
            String mime = DisclosureSupport.stripMediaTypeParams(ct);
            if (mime.startsWith("image/")
                    || mime.startsWith("font/")
                    || mime.startsWith("audio/")
                    || mime.startsWith("video/")
                    || mime.equals("text/css")
                    || mime.equals("application/javascript")
                    || mime.equals("text/javascript")
                    || mime.equals("application/wasm")) {
                return true;
            }
        }
        String path = ctx.path();
        if (path != null) {
            String lower = path.toLowerCase(Locale.ROOT);
            for (String ext : STATIC_EXTENSIONS) {
                if (lower.endsWith(ext)) return true;
            }
        }
        return false;
    }

}
