package opensuite.analysis.rules.recon;

import opensuite.analysis.api.CacheDirectives;
import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.RequestContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * {@code AX-SIGNAL-CACHE-001}: Reports cache indicators on requests with possible credentials
 * (Web Cache Deception lead) and unkeyed request header reflection omitted from {@code Vary}
 * (Web Cache Poisoning lead).
 */
public final class CachePoisoningRadarRule implements PassiveRule {

    @Override public boolean variesByEvidence() { return true; }

    public static final String RULE_ID = "AX-SIGNAL-CACHE-001";

    private static final List<String> CACHE_STATUS_HEADERS = List.of(
            "X-Cache", "CF-Cache-Status", "X-Proxy-Cache", "X-Fastly-Cache", "X-CDN-Cache", "X-Cache-Status");

    private static final List<String> UNKEYED_CANDIDATE_HEADERS = List.of(
            "X-Forwarded-Host", "X-Host", "X-Forwarded-Scheme", "X-Original-URL", "X-Rewrite-URL", "Origin");

    @Override public String id() { return RULE_ID; }
    @Override public String name() { return "Web Cache Poisoning & Deception Radar"; }
    @Override public String category() { return "Web Caching"; }
    @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
    @Override public String kind() { return "LEAD"; }
    @Override public DedupeScope dedupeScope() { return DedupeScope.PATH; }

    @Override
    public String testHint() {
        return "Review the cache policy and whether this representation contains user-specific data.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) return List.of();
        if (ReconSupport.isStaticAsset(ctx)) return List.of();

        CacheSignal cache = detectCacheSignal(ctx);
        if (cache == null) return List.of();

        String respHead = ctx.responseHeaderText();
        List<Finding> findings = new ArrayList<>();

        RequestContext request = RequestContext.inspect(ctx);
        CacheDirectives directives = CacheDirectives.parse(ctx.responseHeaders("Cache-Control"));
        if (directives.restricted()) return List.of();
        if (ctx.statusCode() == 200 && ctx.responseBodyLength() > 0 && request.hasHint()) {
            EvidenceRef ev = ReconSupport.headerEvidence(ctx, EvidenceSection.RESPONSE_HEADER,
                    respHead, cache.headerName, null, cache.headerName + " (cache indicator)");
            findings.add(Finding.builder(RULE_ID, ctx, ev)
                    .kind("INVENTORY").title("Cache Indicator on Request With Possible Credentials")
                    .observation("The request carried " + request.description() + ". The response included "
                            + cache.headerName + (directives.shared() ? " and a shared-cache directive" : "")
                            + ". Authentication, personalization and cross-user reuse are unverified.")
                    .remediation("Set 'Cache-Control: private, no-store' on authenticated or user-specific responses.")
                    .build());
        }

        // 2. Unkeyed request header reflected in cached response and omitted from Vary
        String varyLower = String.join(", ", ctx.responseHeaders("Vary")).toLowerCase(Locale.ROOT);
        boolean varyAll = varyListsHeader(varyLower, "*");
        if (!varyAll) {
            String loc = ctx.responseHeader("Location");
            byte[] bodyBytes = ctx.responseBody();
            String bodyText = (bodyBytes.length > 0 && !ReconSupport.isBinaryResponse(ctx, bodyBytes))
                    ? ReconSupport.boundedBodyText(ctx, ReconSupport.MAX_BODY_SCAN_BYTES)
                    : "";

            for (String hdr : UNKEYED_CANDIDATE_HEADERS) {
                String hdrVal = ctx.requestHeader(hdr);
                if (hdrVal == null || hdrVal.trim().length() < 4) continue;
                String val = hdrVal.trim();
                if (val.equalsIgnoreCase("http") || val.equalsIgnoreCase("https")
                        || val.equalsIgnoreCase(ctx.host()) || val.equalsIgnoreCase(
                                (ctx.secure() ? "https://" : "http://") + ctx.host())) continue;
                if (varyListsHeader(varyLower, hdr.toLowerCase(Locale.ROOT))) continue;

                boolean inLoc = loc != null && loc.contains(val);
                int bodyIdx = !inLoc && !bodyText.isEmpty() ? bodyText.indexOf(val) : -1;
                if (inLoc || bodyIdx >= 0) {
                    EvidenceRef ev = inLoc
                            ? ReconSupport.headerEvidence(ctx, EvidenceSection.RESPONSE_HEADER,
                                    respHead, "Location", null, "Location: " + loc)
                            : ReconSupport.bodyEvidence(ctx, bodyText, bodyIdx, bodyIdx + val.length());
                    findings.add(Finding.builder(RULE_ID, ctx, ev)
                            .title("Request Header Value Also Present in Cached Response")
                            .observation("A request header (" + hdr + ") also appears in a response with a cache indicator ("
                                    + cache.headerName + ") and is omitted from Vary. Causality and the cache key are unknown.")
                            .remediation("Stop reflecting untrusted forwarding headers or include them in the cache key/Vary header.")
                            .build());
                    break;
                }
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private record CacheSignal(String headerName) {}

    private static CacheSignal detectCacheSignal(PassiveContext ctx) {
        for (String name : CACHE_STATUS_HEADERS) {
            String val = ctx.responseHeader(name);
            if (val != null && val.trim().matches("(?i)^(?:TCP_)?HIT(?:\\s.*|,.*|$)")) {
                return new CacheSignal(name);
            }
        }
        String age = ctx.responseHeader("Age");
        if (age != null) {
            try {
                if (Integer.parseInt(age.trim()) > 0) return new CacheSignal("Age");
            } catch (NumberFormatException ignored) {}
        }
        String hits = ctx.responseHeader("X-Cache-Hits");
        if (hits != null) {
            String first = hits.trim().split("[,\\s]+")[0];
            try {
                if (Integer.parseInt(first) > 0) return new CacheSignal("X-Cache-Hits");
            } catch (NumberFormatException ignored) {}
        }
        String varnish = ctx.responseHeader("X-Varnish");
        if (varnish != null) {
            String[] parts = varnish.trim().split("\\s+");
            if (parts.length >= 2) {
                try {
                    Long.parseLong(parts[0]);
                    Long.parseLong(parts[1]);
                    return new CacheSignal("X-Varnish");
                } catch (NumberFormatException ignored) {}
            }
        }
        return null;
    }

    private static boolean varyListsHeader(String varyLower, String headerLower) {
        if (varyLower.isEmpty()) return false;
        for (String token : varyLower.split(",")) {
            if (token.trim().equals(headerLower)) return true;
        }
        return false;
    }
}
