package opensuite.analysis.rules.disclosure;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * {@code AX-PASSIVE-DISC-002}: Detects detailed technology and version banner disclosure in
 * {@code Server}, {@code X-Powered-By}, {@code X-AspNet-Version}, and {@code X-AspNetMvc-Version}
 * response headers.
 */
public final class VersionBannerDisclosureRule implements PassiveRule {

    public static final String RULE_ID = "AX-PASSIVE-DISC-002";

    private static final Pattern SERVER_VERSION_PATTERN =
            Pattern.compile("/\\d{1,5}(?:\\.\\d{1,5})*|(?:^|[\\s(vV])\\d{1,5}\\.\\d{1,5}(?:\\.\\d{1,5})*");

    private static final List<String> POWERED_HEADERS = List.of(
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version");

    @Override
    public String id() {
        return RULE_ID;
    }

    @Override
    public String name() {
        return "Detailed Technology Version Banner Disclosure";
    }

    @Override
    public String category() {
        return "Information Disclosure";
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

    @Override
    public DedupeScope dedupeScope() {
        return DedupeScope.ORIGIN;
    }

    @Override
    public List<Finding> analyze(PassiveContext ctx) {
        if (ctx == null || !ctx.hasResponse()) {
            return List.of();
        }
        String headerText = ctx.responseHeaderText();
        List<Finding> findings = new ArrayList<>();

        for (String serverVal : ctx.responseHeaders("Server")) {
            if (serverVal != null && !serverVal.isBlank() && SERVER_VERSION_PATTERN.matcher(serverVal).find()) {
                DisclosureSupport.HeaderMatch hm = DisclosureSupport.findResponseHeaderLine(
                        headerText, "Server", serverVal.trim().toLowerCase(Locale.ROOT));
                EvidenceRef evidence = toHeaderEvidence(ctx, hm, "Server: " + serverVal.trim());
                String dedupeKey = Finding.buildDedupeKey(
                        RULE_ID,
                        ctx.host(),
                        ctx.port(),
                        ctx.secure(),
                        "/",
                        "server");
                findings.add(Finding.builder(RULE_ID, ctx, evidence)
                        .title(name())
                        .severity(defaultSeverity())
                        .confidence(FindingConfidence.CERTAIN)
                        .detail("The Server response header discloses software version information ("
                                + serverVal.trim() + "), aiding attacker technology fingerprinting.")
                        .remediation("Configure the web server or reverse proxy to suppress or generalize the Server version banner.")
                        .dedupeKey(dedupeKey)
                        .build());
                break;
            }
        }

        for (String headerName : POWERED_HEADERS) {
            for (String val : ctx.responseHeaders(headerName)) {
                if (val == null || val.isBlank()) {
                    continue;
                }
                DisclosureSupport.HeaderMatch hm = DisclosureSupport.findResponseHeaderLine(
                        headerText, headerName, val.trim().toLowerCase(Locale.ROOT));
                EvidenceRef evidence = toHeaderEvidence(ctx, hm, headerName + ": " + val.trim());
                String dedupeKey = Finding.buildDedupeKey(
                        RULE_ID,
                        ctx.host(),
                        ctx.port(),
                        ctx.secure(),
                        "/",
                        headerName.toLowerCase(Locale.ROOT));
                findings.add(Finding.builder(RULE_ID, ctx, evidence)
                        .title(name())
                        .severity(defaultSeverity())
                        .confidence(FindingConfidence.CERTAIN)
                        .detail("The " + headerName + " response header discloses server technology details ("
                                + val.trim() + ").")
                        .remediation("Remove the " + headerName + " response header at the application framework or gateway layer.")
                        .dedupeKey(dedupeKey)
                        .build());
                break;
            }
        }

        return findings.isEmpty() ? List.of() : List.copyOf(findings);
    }

    private static EvidenceRef toHeaderEvidence(
            PassiveContext ctx, DisclosureSupport.HeaderMatch hm, String fallbackLine) {
        if (hm != null) {
            return EvidenceRef.of(
                    ctx.exchangeId(),
                    EvidenceSection.RESPONSE_HEADER,
                    hm.startOffset(),
                    hm.endOffset(),
                    hm.startLine(),
                    hm.endLine(),
                    EvidenceRef.redactSnippet(hm.lineText(), EvidenceRef.MAX_SNIPPET_LENGTH));
        }
        return EvidenceRef.of(
                ctx.exchangeId(),
                EvidenceSection.RESPONSE_HEADER,
                -1,
                -1,
                -1,
                -1,
                EvidenceRef.redactSnippet(fallbackLine, EvidenceRef.MAX_SNIPPET_LENGTH));
    }
}
