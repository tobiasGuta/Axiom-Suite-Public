package opensuite.analysis.rules.recon;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import opensuite.analysis.declarative.SimpleJson;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code AX-SIGNAL-JWT-001}: Deep JWT recon analyzer inspecting JWTs across request headers
 * ({@code Authorization: Bearer}, {@code Cookie}), response {@code Set-Cookie} headers, and
 * text/JSON response bodies. Emits origin-deduped pentester leads without exposing raw payloads,
 * signatures, or claim values.
 */
public final class JwtWeaknessLeadRule implements PassiveRule {

    public static final String RULE_ID = "AX-SIGNAL-JWT-001";
    private static final int MAX_JWTS_PER_EXCHANGE = 5;
    private static final int MAX_PART_LEN = 4096;

    private static final Pattern JWT_CANDIDATE = Pattern.compile(
            "(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,4096})\\.(eyJ[A-Za-z0-9_-]{4,4096})\\.([A-Za-z0-9_-]{0,4096})(?![A-Za-z0-9_-])");

    private static final List<String> EMBEDDED_KEY_PARAMS = List.of("jku", "x5u", "jwk");
    private static final List<String> AUTHZ_CLAIMS = List.of(
            "admin", "is_admin", "isAdmin", "role", "roles",
            "permissions", "tenant_id", "tenantId", "org_id", "orgId");

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return "JWT metadata"; }
    @Override public String category() { return "Authentication & Session"; }
    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
    @Override public boolean variesByEvidence() { return true; }
    @Override public String kind() { return "LEAD"; }
    @Override public DedupeScope dedupeScope() { return DedupeScope.ORIGIN; }

    @Override
    public String testHint() {
        return "Review token purpose and the application policy. Visible claims alone cannot establish acceptance or lifetime.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null) return List.of();
        List<Finding> findings = new ArrayList<>();
        Set<String> seenTokens = new LinkedHashSet<>();
        Set<String> emittedTitles = new LinkedHashSet<>();

        String reqHead = ctx.requestHeaderText();
        for (String auth : ctx.requestHeaders("authorization")) {
            if (!auth.regionMatches(true, 0, "Bearer ", 0, 7)) continue;
            scanText(ctx, auth, EvidenceSection.REQUEST_HEADER, reqHead, "authorization",
                    "Authorization: Bearer", seenTokens, emittedTitles, findings);
        }
        for (String cookie : ctx.requestHeaders("cookie")) {
            scanText(ctx, cookie, EvidenceSection.REQUEST_HEADER, reqHead, "cookie",
                    "Cookie", seenTokens, emittedTitles, findings);
        }

        if (ctx.hasResponse()) {
            String respHead = ctx.responseHeaderText();
            for (String setCookie : ctx.responseHeaders("set-cookie")) {
                scanText(ctx, setCookie, EvidenceSection.RESPONSE_HEADER, respHead, "set-cookie",
                        "Set-Cookie", seenTokens, emittedTitles, findings);
            }
            byte[] bodyBytes = ctx.responseBody();
            if (bodyBytes.length > 0 && !ReconSupport.isBinaryResponse(ctx, bodyBytes)
                    && !ReconSupport.isStaticAsset(ctx)) {
                String body = ReconSupport.boundedBodyText(ctx, ReconSupport.MAX_BODY_SCAN_BYTES);
                scanBody(ctx, body, seenTokens, emittedTitles, findings);
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private void scanText(
            PassiveContext ctx, String source, EvidenceSection section,
            String fullHead, String headerName, String locationLabel,
            Set<String> seenTokens, Set<String> emittedTitles, List<Finding> findings) {
        if (source == null || source.isEmpty() || seenTokens.size() >= MAX_JWTS_PER_EXCHANGE) return;
        Matcher m = JWT_CANDIDATE.matcher(source);
        while (m.find() && seenTokens.size() < MAX_JWTS_PER_EXCHANGE) {
            String headerB64 = m.group(1);
            String payloadB64 = m.group(2);
            if (!seenTokens.add(headerB64 + "." + payloadB64)) continue;
            String masked = locationLabel + " (" + ReconSupport.maskJwt(headerB64) + ")";
            EvidenceRef safeEv = EvidenceRef.headerValue(ctx.exchangeId(), section, fullHead,
                    headerName, source, m.start(), m.end(), masked);
            inspectDecoded(ctx, safeEv, headerB64, payloadB64, locationLabel, emittedTitles, findings);
        }
    }

    private void scanBody(
            PassiveContext ctx, String body,
            Set<String> seenTokens, Set<String> emittedTitles, List<Finding> findings) {
        if (body.isEmpty() || seenTokens.size() >= MAX_JWTS_PER_EXCHANGE) return;
        Matcher m = JWT_CANDIDATE.matcher(body);
        while (m.find() && seenTokens.size() < MAX_JWTS_PER_EXCHANGE) {
            String headerB64 = m.group(1);
            String payloadB64 = m.group(2);
            if (!seenTokens.add(headerB64 + "." + payloadB64)) continue;
            ReconSupport.LineSpan span = ReconSupport.lineSpan(body, m.start(), m.end());
            String masked = ReconSupport.maskJwt(headerB64);
            EvidenceRef safeEv = EvidenceRef.of(ctx.exchangeId(), EvidenceSection.RESPONSE_BODY,
                    m.start(), m.end(), span.startLine(), span.endLine(), masked);
            String location = "response body";
            if (ReconSupport.isHtmlResponse(ctx)) {
                int left = body.lastIndexOf('<', m.start());
                if (left > body.lastIndexOf('>', m.start()) && m.start() - left <= MAX_PART_LEN) {
                    String prefix = body.substring(left, m.start()).stripTrailing();
                    if (prefix.endsWith("\"") || prefix.endsWith("'"))
                        prefix = prefix.substring(0, prefix.length() - 1).stripTrailing();
                    if (prefix.endsWith("=")) location = "an apparent HTML attribute";
                }
            }
            inspectDecoded(ctx, safeEv, headerB64, payloadB64, location, emittedTitles, findings);
        }
    }

    private void inspectDecoded(
            PassiveContext ctx, EvidenceRef ev, String headerB64, String payloadB64,
            String locationLabel, Set<String> emittedTitles, List<Finding> findings) {
        if (headerB64.length() > MAX_PART_LEN || payloadB64.length() > MAX_PART_LEN) return;
        Map<String, Object> headerJson, payloadJson;
        try {
            headerJson = SimpleJson.parseObject(ReconSupport.base64UrlDecodeUtf8(headerB64));
            payloadJson = SimpleJson.parseObject(ReconSupport.base64UrlDecodeUtf8(payloadB64));
        } catch (IllegalArgumentException invalid) { return; }
        if (!(headerJson.get("alg") instanceof String alg) || alg.isBlank()) return;
        String masked = ReconSupport.maskJwt(headerB64);
        List<String> facts = new ArrayList<>();
        List<String> embedded = findJsonKeys(headerJson, EMBEDDED_KEY_PARAMS);
        if (!embedded.isEmpty()) facts.add("key parameters (" + String.join(", ", embedded) + ")");
        if (headerJson.containsKey("kid")) facts.add("key identifier (kid)");
        if (!payloadJson.containsKey("exp")) facts.add("no expiration claim (exp)");
        if (!findJsonKeys(payloadJson, AUTHZ_CLAIMS).isEmpty()) facts.add("authorization-related claims");
        if (facts.isEmpty()) return;
        String title = "JWT metadata";
        String summary = String.join(", ", facts);
        if (emittedTitles.add(ev.section() + ":" + summary)) {
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .kind(embedded.isEmpty() || ev.section() == EvidenceSection.RESPONSE_BODY ? "INVENTORY" : "LEAD")
                    .title(title)
                    .dedupeKey(Finding.buildDedupeKey(RULE_ID, ctx.host(), ctx.port(), ctx.secure(),
                            ctx.path(), ev.section() + ":" + summary))
                    .observation("JWT in " + locationLabel + " (" + masked + ") with " + summary
                            + ". Token purpose and server-side policy are unknown.")
                    .build());
        }
    }

    private static List<String> findJsonKeys(Map<String, Object> json, List<String> keys) {
        return keys.stream().filter(json::containsKey).toList();
    }

    @Override public String observationKey(Finding finding) {
        String prefix = Finding.buildDedupeKey(finding.ruleId(), finding.host(), finding.port(),
                finding.secure(), finding.path(), null) + "|";
        return finding.dedupeKey().startsWith(prefix) ? finding.dedupeKey().substring(prefix.length()) : "";
    }
}
