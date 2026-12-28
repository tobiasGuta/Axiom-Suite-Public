package opensuite.analysis.rules.secrets;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Records an unsigned JWT format without assuming server acceptance. */
public final class InsecureJwtRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-AUTH-002";

    private static final int MAX_JWT_HEADER_B64_LEN = 4096;
    private static final Pattern BASE64URL_NONEMPTY = Pattern.compile("^[A-Za-z0-9_-]+={0,2}$");
    private static final Pattern BASE64URL_OPTIONAL = Pattern.compile("^[A-Za-z0-9_-]*={0,2}$");

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Unsigned JWT format";
    }

    @Override
    public String category() {
        return "Authentication & Session";
    }

    @Override
    public FindingSeverity defaultSeverity() {
        return FindingSeverity.INFO;
    }

    @Override
    public String kind() { return "LEAD"; }

    @Override
    public boolean needsBody() {
        return false;
    }

    @Override
    public DedupeScope dedupeScope() {
        return DedupeScope.ORIGIN;
    }

    @Override
    public String testHint() {
        return "The token header describes a format. Server acceptance is unknown.";
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null) {
            return List.of();
        }
        String reqHead = ctx.requestHeaderText();
        if (reqHead == null || reqHead.isEmpty()) {
            return List.of();
        }

        List<Finding> findings = new ArrayList<>();
        Set<String> seenDiscriminators = new LinkedHashSet<>();

        // 1. Check Authorization: Bearer <token>
        for (String authVal : ctx.requestHeaders("authorization")) {
            String token = extractBearerToken(authVal);
            if (token == null) {
                continue;
            }
            JwtInspection inspected = inspectJwt(token);
            if (inspected == null || (ctx.statusCode() == 401 || ctx.statusCode() == 403)) {
                continue;
            }
            String disc = "authorization:alg-none";
            if (!seenDiscriminators.add(disc)) {
                continue;
            }
            int start = authVal.indexOf(token, 6);
            EvidenceRef evidence = EvidenceRef.headerValue(ctx.exchangeId(), EvidenceSection.REQUEST_HEADER,
                    reqHead, "authorization", authVal, start, start + token.length(), "Authorization: Bearer ***");
            findings.add(buildFinding(ctx, evidence, "Authorization Bearer header", inspected, disc));
        }

        // 2. Check Cookie: name=value; ...
        for (String cookieHeader : ctx.requestHeaders("cookie")) {
            if (cookieHeader == null || cookieHeader.isEmpty()) {
                continue;
            }
            String[] pairs = cookieHeader.split(";");
            int next = 0;
            for (String pair : pairs) {
                int base = next;
                next += pair.length() + 1;
                String trimmed = pair.trim();
                int eq = trimmed.indexOf('=');
                if (eq <= 0 || eq + 1 >= trimmed.length()) {
                    continue;
                }
                String cookieName = trimmed.substring(0, eq).trim();
                String cookieVal = stripQuotes(trimmed.substring(eq + 1).trim());
                if (cookieName.isEmpty() || cookieVal.isEmpty()) {
                    continue;
                }
                JwtInspection inspected = inspectJwt(cookieVal);
                if (inspected == null || (ctx.statusCode() == 401 || ctx.statusCode() == 403)) {
                    continue;
                }
                String disc = "cookie:" + cookieName.toLowerCase(Locale.ROOT) + ":alg-none";
                if (!seenDiscriminators.add(disc)) {
                    continue;
                }
                int start = base + pair.indexOf(cookieVal, pair.indexOf('=') + 1);
                EvidenceRef evidence = EvidenceRef.headerValue(ctx.exchangeId(), EvidenceSection.REQUEST_HEADER,
                        reqHead, "cookie", cookieHeader, start, start + cookieVal.length(), "Cookie: " + cookieName + "=***");
                findings.add(buildFinding(ctx, evidence, "Cookie '" + cookieName + "'", inspected, disc));
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private Finding buildFinding(
            PassiveContext ctx,
            EvidenceRef evidence,
            String locationDesc,
            JwtInspection inspected,
            String discriminator) {
        String title = "Unsigned JWT format observed (alg: none)";
        String detail = "The JWT in " + locationDesc + " (" + inspected.maskedJwt()
                + ") declares an unsigned format. Server acceptance is unknown.";
        String remediation = "Review the application's token verification policy.";


        String dedupeKey = Finding.buildDedupeKey(
                RULE_ID,
                ctx.host(),
                ctx.port(),
                ctx.secure(),
                "/",
                discriminator);

        return Finding.builder(RULE_ID, ctx, evidence)
                .title(title)
                .severity(defaultSeverity())
                .confidence(FindingConfidence.TENTATIVE)
                .detail(detail)
                .remediation(remediation)
                .dedupeKey(dedupeKey)
                .build();
    }

    private record JwtInspection(String maskedJwt) {}

    private static JwtInspection inspectJwt(String token) {
        if (token == null || token.isEmpty()) {
            return null;
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            return null;
        }
        String headerB64 = parts[0];
        String payloadB64 = parts[1];
        String sigB64 = parts[2];
        if (headerB64.isEmpty() || headerB64.length() > MAX_JWT_HEADER_B64_LEN || payloadB64.isEmpty()) {
            return null;
        }
        if (!BASE64URL_NONEMPTY.matcher(headerB64).matches()
                || !BASE64URL_NONEMPTY.matcher(payloadB64).matches()
                || !BASE64URL_OPTIONAL.matcher(sigB64).matches()) {
            return null;
        }

        if (payloadB64.length() > MAX_JWT_HEADER_B64_LEN) return null;
        boolean algNone;
        try {
            var header = opensuite.analysis.declarative.SimpleJson.parseObject(decodeBase64UrlUtf8(headerB64));
            opensuite.analysis.declarative.SimpleJson.parseObject(decodeBase64UrlUtf8(payloadB64));
            if (!(header.get("alg") instanceof String alg) || alg.isBlank()) return null;
            algNone = "none".equals(alg);
        } catch (IllegalArgumentException invalid) { return null; }
        return algNone ? new JwtInspection(SecretMasking.maskJwt(headerB64)) : null;
    }

    private static String decodeBase64UrlUtf8(String b64Url) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(b64Url);
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String extractBearerToken(String headerVal) {
        if (headerVal == null) {
            return null;
        }
        String trimmed = headerVal.trim();
        if (trimmed.length() < 8 || !trimmed.regionMatches(true, 0, "Bearer", 0, 6)) {
            return null;
        }
        if (!Character.isWhitespace(trimmed.charAt(6))) {
            return null;
        }
        String rest = trimmed.substring(7).trim();
        if (rest.isEmpty()) {
            return null;
        }
        int ws = -1;
        for (int i = 0; i < rest.length(); i++) {
            if (Character.isWhitespace(rest.charAt(i))) {
                ws = i;
                break;
            }
        }
        return ws < 0 ? rest : rest.substring(0, ws);
    }

    private static String stripQuotes(String s) {
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }
}
