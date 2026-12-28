package opensuite.v1;

import opensuite.core.HttpService;
import opensuite.core.NetworkConfig;
import opensuite.core.Scope;
import opensuite.core.Settings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;
import java.util.UUID;

/**
 * Per-request V1 outbound transport admission boundary.
 *
 * <p>Explicitly separates listener activation consent ({@link V1ConsentGate.State#LISTENER_AUTHORIZED})
 * from outbound target/request authorization. Captures immutable {@link Scope} and strict
 * {@link Settings} policy snapshots at construction, mints unforgeable private-constructor
 * {@link AdmissionReceipt} tokens, and rejects any live mutation of {@link Scope}, {@link Settings},
 * {@link V1TransportConfig}, or {@link V1TlsRoutePolicy#policyEpoch()}.
 */
public final class V1TransportAdmission {

    /** Unforgeable admission receipt minted exclusively by its owning {@link V1TransportAdmission}. */
    public static final class AdmissionReceipt {
        private final V1TransportAdmission issuer;
        private final String receiptNonce;
        private final String gateId;
        private final String sessionId;
        private final long consentEpoch;
        private final long scopeRevision;
        private final long tlsPolicyEpoch;
        private final String settingsFingerprint;
        private final String configFingerprint;
        private final HttpService target;
        private final String method;
        private final String path;
        private final long admittedAtMillis;

        private AdmissionReceipt(
                V1TransportAdmission issuer,
                String gateId,
                String sessionId,
                long consentEpoch,
                long scopeRevision,
                long tlsPolicyEpoch,
                String settingsFingerprint,
                String configFingerprint,
                HttpService target,
                String method,
                String path,
                long admittedAtMillis) {
            this.issuer = Objects.requireNonNull(issuer, "issuer");
            this.receiptNonce = UUID.randomUUID().toString();
            this.gateId = Objects.requireNonNull(gateId, "gateId");
            this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
            this.consentEpoch = consentEpoch;
            this.scopeRevision = scopeRevision;
            this.tlsPolicyEpoch = tlsPolicyEpoch;
            this.settingsFingerprint = Objects.requireNonNull(settingsFingerprint, "settingsFingerprint");
            this.configFingerprint = Objects.requireNonNull(configFingerprint, "configFingerprint");
            this.target = Objects.requireNonNull(target, "target");
            this.method = Objects.requireNonNull(method, "method");
            this.path = Objects.requireNonNull(path, "path");
            this.admittedAtMillis = admittedAtMillis;
        }

        public String receiptNonce() { return receiptNonce; }
        public String gateId() { return gateId; }
        public String sessionId() { return sessionId; }
        public long consentEpoch() { return consentEpoch; }
        public long scopeRevision() { return scopeRevision; }
        public long tlsPolicyEpoch() { return tlsPolicyEpoch; }
        public String settingsFingerprint() { return settingsFingerprint; }
        public String configFingerprint() { return configFingerprint; }
        public HttpService target() { return target; }
        public String method() { return method; }
        public String path() { return path; }
        public long admittedAtMillis() { return admittedAtMillis; }
    }

    private final V1ConsentGate consentGate;
    private final V1TransportConfig config;
    private final Scope liveScope;
    private final Scope immutableScopeSnapshot;
    private final long boundScopeRevision;
    private final Settings liveSettings;
    private final String boundSettingsFingerprint;
    private final long boundTlsPolicyEpoch;

    public V1TransportAdmission(
            V1ConsentGate consentGate,
            V1TransportConfig config,
            Scope scope,
            Settings settings) {
        this.consentGate = Objects.requireNonNull(consentGate, "consentGate");
        this.config = Objects.requireNonNull(config, "config");
        this.liveScope = Objects.requireNonNull(scope, "scope");
        this.immutableScopeSnapshot = scope.copy();
        this.boundScopeRevision = scope.revision();
        this.liveSettings = Objects.requireNonNull(settings, "settings");
        V1TlsRoutePolicy.validateStrictTlsSettings(settings);
        V1ListenerPolicy.rejectInheritedBroadeningSettings(settings);
        this.boundSettingsFingerprint = fingerprintStrictSettings(settings);
        this.boundTlsPolicyEpoch = V1TlsRoutePolicy.policyEpoch();
    }

    public V1ConsentGate consentGate() { return consentGate; }
    public V1TransportConfig config() { return config; }
    public Scope scope() { return immutableScopeSnapshot; }
    public long boundScopeRevision() { return boundScopeRevision; }
    public long boundTlsPolicyEpoch() { return boundTlsPolicyEpoch; }

    /**
     * Evaluates and admits a single outbound request, returning an unforgeable {@link AdmissionReceipt}
     * bound to this admission instance, active consent session, epoch, scope revision, TLS policy epoch,
     * settings snapshot, and configuration snapshot.
     */
    public AdmissionReceipt admitOutbound(
            V1ConsentGate.ConsentToken token,
            HttpService target,
            String method,
            String path,
            int headerBytes,
            int bodyBytes) {
        consentGate.requireTransportToken(token, config);
        verifyPolicySnapshots();

        if (target == null || target.host() == null || target.host().isBlank()) {
            throw new SecurityException("Missing outbound target service.");
        }
        V1ExecutablePolicy.validateDiagnosticTarget(target.host());
        if (!config.isOriginAllowed(target)) {
            throw new SecurityException("Outbound target origin is not explicitly authorized: "
                    + V1TransportConfig.canonicalOrigin(target));
        }
        if (!config.isMethodAllowed(method)) {
            throw new SecurityException("Outbound HTTP method is not authorized in V1 profile: " + method);
        }
        String normalizedPath = (path == null || path.isEmpty()) ? "/" : path;
        if (!config.isPathAllowed(normalizedPath)) {
            throw new SecurityException("Outbound target path is not authorized in V1 profile: " + normalizedPath);
        }
        if (headerBytes < 0 || headerBytes > config.maxRequestHeaderBytes()) {
            throw new SecurityException("Outbound request header size exceeds V1 budget ("
                    + headerBytes + " > " + config.maxRequestHeaderBytes() + ").");
        }
        if (bodyBytes < 0 || bodyBytes > config.maxRequestBodyBytes()) {
            throw new SecurityException("Outbound request body size exceeds V1 budget ("
                    + bodyBytes + " > " + config.maxRequestBodyBytes() + ").");
        }
        Scope.Decision decision = immutableScopeSnapshot.evaluate(Scope.Operation.DROP_GATE, target, normalizedPath);
        if (!decision.allowed()) {
            throw new SecurityException("Outbound target is out of V1 scope (" + decision.reason() + ").");
        }

        V1ConsentGate.SessionSnapshot snap = consentGate.snapshot();
        if (snap.cleanupQuarantined() || snap.state() != V1ConsentGate.State.LISTENER_AUTHORIZED
                || snap.epoch() != token.epoch() || !snap.sessionId().equals(token.sessionId())) {
            throw new SecurityException("Consent gate session state changed concurrently during admission.");
        }
        return new AdmissionReceipt(
                this,
                snap.gateId(),
                snap.sessionId(),
                snap.epoch(),
                boundScopeRevision,
                boundTlsPolicyEpoch,
                boundSettingsFingerprint,
                config.configFingerprint(),
                target,
                method.strip().toUpperCase(java.util.Locale.ROOT),
                normalizedPath,
                System.currentTimeMillis());
    }

    /**
     * Re-validates that {@code receipt} was minted by this instance and remains valid for
     * the exact active session, consent epoch, scope revision, settings snapshot, and TLS policy epoch.
     */
    public void verifyStillValid(AdmissionReceipt receipt) {
        if (receipt == null || receipt.issuer != this) {
            throw new SecurityException("Missing or unowned V1 admission receipt.");
        }
        verifyPolicySnapshots();
        if (receipt.scopeRevision() != boundScopeRevision
                || receipt.tlsPolicyEpoch() != boundTlsPolicyEpoch
                || !receipt.settingsFingerprint().equals(boundSettingsFingerprint)
                || !receipt.configFingerprint().equals(config.configFingerprint())) {
            throw new SecurityException("Admission receipt policy snapshot mismatch.");
        }
        V1ConsentGate.SessionSnapshot snap = consentGate.snapshot();
        if (snap.cleanupQuarantined()) {
            throw new SecurityException("V1 consent gate is quarantined after failed cleanup.");
        }
        if (snap.state() != V1ConsentGate.State.LISTENER_AUTHORIZED) {
            throw new SecurityException("V1 listener authorization is no longer active: " + snap.state());
        }
        if (!snap.gateId().equals(receipt.gateId())
                || !snap.sessionId().equals(receipt.sessionId())
                || snap.epoch() != receipt.consentEpoch()) {
            throw new SecurityException("V1 session or consent epoch changed; receipt is stale.");
        }
        if (!snap.authorizedListenerFingerprint().equals(config.listenerFingerprint())) {
            throw new SecurityException("Listener configuration fingerprint changed after admission.");
        }
        if (!snap.authorizedConfigFingerprint().isEmpty()
                && !snap.authorizedConfigFingerprint().equals(config.configFingerprint())) {
            throw new SecurityException("Transport configuration fingerprint changed after admission.");
        }
    }

    private void verifyPolicySnapshots() {
        if (liveScope.revision() != boundScopeRevision) {
            throw new SecurityException("Scope changed after V1TransportAdmission binding; reauthorization required.");
        }
        V1TlsRoutePolicy.validateStrictTlsSettings(liveSettings);
        V1ListenerPolicy.rejectInheritedBroadeningSettings(liveSettings);
        if (!NetworkConfig.verifies(liveSettings)) {
            throw new SecurityException("Upstream TLS verification must remain enabled for V1 transport.");
        }
        if (!fingerprintStrictSettings(liveSettings).equals(boundSettingsFingerprint)) {
            throw new SecurityException("Settings changed after V1TransportAdmission binding; reauthorization required.");
        }
        if (V1TlsRoutePolicy.policyEpoch() != boundTlsPolicyEpoch) {
            throw new SecurityException("TLS/route policy epoch changed since transport binding; reauthorization required.");
        }
    }

    private static String fingerprintStrictSettings(Settings s) {
        String raw = String.join("|",
                s.get(NetworkConfig.TLS_VERIFY, String.valueOf(NetworkConfig.DEFAULT_TLS_VERIFY)),
                String.valueOf(s.getBool(NetworkConfig.TLS_NO_SNI, false)),
                String.valueOf(s.getBool(NetworkConfig.TLS_RENEGOTIATION, false)),
                String.valueOf(s.getBool(NetworkConfig.TLS_UNBLOCK, false)),
                String.valueOf(s.getBool(NetworkConfig.SOCKS_ON, false)),
                s.get(NetworkConfig.SOCKS_HOST, ""),
                s.get(NetworkConfig.SOCKS_PORT, ""),
                String.valueOf(s.getBool("proxy.bindAll", false)),
                String.valueOf(s.getBool("rest.running", false)),
                s.get("proxy.listeners", ""));
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to fingerprint V1 settings", e);
        }
    }
}
