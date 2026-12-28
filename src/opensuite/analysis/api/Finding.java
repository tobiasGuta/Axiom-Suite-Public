package opensuite.analysis.api;

import java.io.Serializable;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable passive analysis finding, strictly separating derived analytical metadata
 * from the originating {@link EvidenceRef} provenance pointer.
 */
public record Finding(
        String ruleId,
        String title,
        FindingSeverity severity,
        FindingConfidence confidence,
        String targetUrl,
        String host,
        int port,
        boolean secure,
        String path,
        String detail,
        String remediation,
        String dedupeKey,
        TriageState triageState,
        EvidenceRef evidence,
        ProvenanceSource source,
        long detectedAtMillis,
        String kindOverride) implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Older callers and saved records inherit the rule kind. */
    public Finding(String ruleId, String title, FindingSeverity severity, FindingConfidence confidence,
            String targetUrl, String host, int port, boolean secure, String path, String detail,
            String remediation, String dedupeKey, TriageState triageState, EvidenceRef evidence,
            ProvenanceSource source, long detectedAtMillis) {
        this(ruleId, title, severity, confidence, targetUrl, host, port, secure, path, detail,
                remediation, dedupeKey, triageState, evidence, source, detectedAtMillis, "");
    }

    public String effectiveKind(String fallback) {
        return kindOverride.isEmpty() ? fallback : kindOverride;
    }

    public Finding {
        kindOverride = kindOverride == null ? "" : kindOverride;
        if (!kindOverride.isEmpty() && !PassiveRule.KINDS.contains(kindOverride))
            throw new IllegalArgumentException("Invalid finding kind");
        if ("INVENTORY".equals(kindOverride)) {
            severity = FindingSeverity.INFO;
            if (confidence == FindingConfidence.CERTAIN) confidence = FindingConfidence.FIRM;
        }
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId must not be blank");
        }
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("title must not be blank");
        }
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(confidence, "confidence");
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
        if (dedupeKey == null || dedupeKey.isBlank()) {
            throw new IllegalArgumentException("dedupeKey must not be blank");
        }
        Objects.requireNonNull(evidence, "evidence");
        Objects.requireNonNull(source, "source");
        if (detectedAtMillis < 0) {
            throw new IllegalArgumentException("detectedAtMillis must be >= 0: " + detectedAtMillis);
        }
        ruleId = ruleId.trim();
        title = title.trim();
        targetUrl = targetUrl == null ? "" : EvidenceRef.redactUrl(targetUrl);
        host = host == null ? "" : host;
        path = (path == null || path.isEmpty()) ? "/" : EvidenceRef.redactUrl(path);
        detail = detail == null ? "" : EvidenceRef.redactDetailText(detail);
        remediation = remediation == null ? "" : remediation;
        triageState = triageState == null ? TriageState.OPEN : triageState;
    }

    /** Shared publication policy for built-in and custom passive rules. */
    public Finding forPublication(PassiveContext ctx, String kind) {
        if (evidence.exchangeId() != ctx.exchangeId()) return null;
        int length = switch (evidence.section()) {
            case REQUEST_HEADER -> ctx.requestHeaderLength();
            case REQUEST_BODY -> ctx.requestBodyLength();
            case RESPONSE_HEADER -> ctx.responseHeaderLength();
            case RESPONSE_BODY -> ctx.responseBodyLength();
        };
        boolean located = evidence.startOffset() >= 0 && evidence.endOffset() > evidence.startOffset()
                && evidence.endOffset() <= length;
        kind = effectiveKind(kind);
        boolean inventory = "INVENTORY".equals(kind);
        boolean lead = "LEAD".equals(kind) || inventory;
        if (!inventory && located && (!lead || confidence != FindingConfidence.CERTAIN)) return this;
        EvidenceRef ref = located ? evidence : EvidenceRef.of(ctx.exchangeId(), evidence.section(),
                -1, -1, -1, -1, evidence.snippet());
        FindingConfidence level = confidence;
        if (lead && confidence == FindingConfidence.CERTAIN) level = FindingConfidence.FIRM;
        if (lead && !located) level = FindingConfidence.TENTATIVE;
        return new Finding(ruleId, title, inventory || (lead && !located) ? FindingSeverity.INFO : severity, level,
                targetUrl, host, port, secure, path, detail, remediation, dedupeKey,
                triageState, ref, source, detectedAtMillis, inventory ? kind : kindOverride);
    }

    /** Return an immutable copy of this finding updated with a new triage state. */
    public Finding withTriageState(TriageState next) {
        return new Finding(
                ruleId,
                title,
                severity,
                confidence,
                targetUrl,
                host,
                port,
                secure,
                path,
                detail,
                remediation,
                dedupeKey,
                next == null ? TriageState.OPEN : next,
                evidence,
                source,
                detectedAtMillis, kindOverride);
    }

    /** Return an immutable copy of this finding with a canonicalized deduplication key. */
    public Finding withDedupeKey(String nextDedupeKey) {
        if (nextDedupeKey == null || nextDedupeKey.isBlank() || nextDedupeKey.equals(dedupeKey)) {
            return this;
        }
        return new Finding(
                ruleId,
                title,
                severity,
                confidence,
                targetUrl,
                host,
                port,
                secure,
                path,
                detail,
                remediation,
                nextDedupeKey.trim(),
                triageState,
                evidence,
                source,
                detectedAtMillis, kindOverride);
    }

    /**
     * Build a deterministic deduplication key scoped by rule ID, origin (scheme, lowercased host,
     * port), normalized path, and an optional rule-specific discriminator.
     */
    public static String buildDedupeKey(
            String ruleId,
            String host,
            int port,
            boolean secure,
            String path,
            String discriminator) {
        String id = ruleId == null ? "" : ruleId.trim();
        String normHost = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        String scheme = secure ? "https" : "http";
        String normPath = (path == null || path.isEmpty()) ? "/" : path;
        StringBuilder sb = new StringBuilder(id.length() + normHost.length() + normPath.length() + 32);
        sb.append(id).append('|').append(scheme).append("://").append(normHost).append(':').append(port).append(normPath);
        if (discriminator != null && !discriminator.isBlank()) {
            sb.append('|').append(discriminator.trim());
        }
        return sb.toString();
    }

    /** Create a fluent builder pre-populated with exchange target and provenance metadata. */
    public static Builder builder(String ruleId, PassiveContext ctx, EvidenceRef evidence) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(evidence, "evidence");
        return new Builder(ruleId, ctx, evidence);
    }

    /** Fluent builder for immutable {@link Finding} instances. */
    public static final class Builder {
        private final String ruleId;
        private final PassiveContext ctx;
        private final EvidenceRef evidence;
        private String title = "";
        private String kindOverride = "";
        private FindingSeverity severity = FindingSeverity.INFO;
        private FindingConfidence confidence = FindingConfidence.FIRM;
        private String detail = "";
        private String remediation = "";
        private String dedupeKey;
        private TriageState triageState = TriageState.OPEN;
        private long detectedAtMillis = System.currentTimeMillis();

        private Builder(String ruleId, PassiveContext ctx, EvidenceRef evidence) {
            this.ruleId = ruleId;
            this.ctx = ctx;
            this.evidence = evidence;
        }

        public Builder title(String title) { this.title = title; return this; }
        public Builder kind(String kind) { this.kindOverride = kind; return this; }
        public Builder severity(FindingSeverity severity) { this.severity = severity; return this; }
        public Builder confidence(FindingConfidence confidence) { this.confidence = confidence; return this; }
        public Builder detail(String detail) { this.detail = detail; return this; }
        /** Limit uncorroborated observations regardless of severity or confidence set by a rule. */
        public Builder observation(String explanation) {
            observation = true;
            return detail(explanation);
        }

        private boolean observation;

        public Builder remediation(String remediation) { this.remediation = remediation; return this; }
        public Builder dedupeKey(String dedupeKey) { this.dedupeKey = dedupeKey; return this; }
        public Builder triageState(TriageState triageState) { this.triageState = triageState; return this; }
        public Builder detectedAtMillis(long detectedAtMillis) { this.detectedAtMillis = detectedAtMillis; return this; }

        /** Build the immutable {@link Finding}. */
        public Finding build() {
            String key = (dedupeKey != null && !dedupeKey.isBlank())
                    ? dedupeKey
                    : buildDedupeKey(ruleId, ctx.host(), ctx.port(), ctx.secure(), ctx.path(), null);
            return new Finding(
                    ruleId,
                    title,
                    observation ? FindingSeverity.INFO : severity,
                    observation ? FindingConfidence.TENTATIVE : confidence,
                    ctx.url(),
                    ctx.host(),
                    ctx.port(),
                    ctx.secure(),
                    ctx.path(),
                    detail,
                    remediation,
                    key,
                    triageState,
                    evidence,
                    ctx.source(),
                    detectedAtMillis, kindOverride);
        }
    }
}
