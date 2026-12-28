package opensuite.v1;

import opensuite.core.Http2Client;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.NetworkConfig;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.core.Urls;
import opensuite.engine.FedoraSecretService;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyListener;

import java.net.URI;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Strict TLS verification, route-policy invalidation, transport-admission, and
 * redirect-boundary enforcement for the V1 hardened profile (SC-08, AX-04, AX-05, RV-03, RV-04).
 */
public final class V1TlsRoutePolicy {

    @FunctionalInterface
    public interface TransportDouble {
        HttpClient.Result execute(HttpService svc, HttpMessage req);
    }

    private static final AtomicLong POLICY_EPOCH = new AtomicLong(0L);
    private static final Object V1_GATE_LOCK_KEY = new Object();
    private static volatile boolean permanentlySealed = false;
    private static volatile V1ConsentGate sealedGate;

    private V1TlsRoutePolicy() {}

    public static long policyEpoch() { return POLICY_EPOCH.get(); }

    /**
     * Validates that {@link Settings} preserve fail-closed TLS defaults in V1:
     * refuses raw {@code tls.verifyUpstream=false}, {@code tls.java.disableSni=true},
     * {@code tls.unsafeRenegotiation=true}, and {@code tls.java.unblockAlgorithms=true}
     * regardless of whether strict runtime lockdown is already active.
     */
    public static void validateStrictTlsSettings(Settings s) {
        NetworkConfig.requireStrictSettings(s);
    }

    /**
     * Activates all strict V1 runtime lockdown boundaries (mandatory TLS, fail-closed
     * {@link HttpClient}, custody-only CA, and provenance-pinned secret service), binds
     * validated settings, and installs the fail-closed transport admission gate.
     */
    public static void enforceV1RuntimeLockdown(V1ConsentGate consentGate, Settings settings, Scope scope) {
        if (permanentlySealed) {
            throw new SecurityException("V1 runtime lockdown is permanently sealed; cannot rebind or replace HttpClient gate.");
        }
        Objects.requireNonNull(consentGate, "consentGate");
        validateStrictTlsSettings(settings);
        NetworkConfig.setStrictMandatoryTls(true);
        HttpClient.setStrictFailClosedMode(true);
        CertificateAuthority.setStrictCustodyOnly(true);
        FedoraSecretService.setStrictProvenanceRequired(true);
        NetworkConfig.bind(settings);
        installFailClosedGate(consentGate, scope);
    }

    /**
     * Irreversibly seals all V1 strict-mode latches and locks {@link HttpClient} gate
     * ownership so no subsequent code in the V1 desktop process can revert to permissive
     * legacy behavior or replace the sealed gate.
     */
    public static synchronized void sealV1RuntimeLockdownPermanently(V1ConsentGate consentGate, Settings settings, Scope scope) {
        if (permanentlySealed) {
            throw new SecurityException("V1 runtime lockdown is already permanently sealed; indirect gate replacement refused.");
        }
        enforceV1RuntimeLockdown(consentGate, settings, scope);
        NetworkConfig.lockStrictModePermanently();
        HttpClient.lockStrictModePermanently();
        CertificateAuthority.lockStrictModePermanently();
        FedoraSecretService.lockStrictModePermanently();
        HttpClient.Gate v1Gate = (svc, req) -> evaluateSendGate(consentGate, scope, svc, req);
        if (HttpClient.isGateLocked()) {
            HttpClient.updateLockedGate(v1Gate, V1_GATE_LOCK_KEY);
        } else {
            HttpClient.lockGate(v1Gate, V1_GATE_LOCK_KEY);
        }
        sealedGate = consentGate;
        permanentlySealed = true;
    }

    public static boolean isPermanentlyLocked() {
        return permanentlySealed
                && sealedGate != null
                && HttpClient.isStrictModePermanentlyLocked()
                && HttpClient.isGateLocked()
                && NetworkConfig.isStrictModePermanentlyLocked()
                && CertificateAuthority.isStrictModePermanentlyLocked()
                && FedoraSecretService.isStrictModePermanentlyLocked();
    }

    /**
     * Installs a fail-closed {@link HttpClient.Gate} requiring active listener authorization,
     * mandatory TLS, non-blocked target hosts, and explicit non-null {@link Scope} allowance.
     */
    public static void installFailClosedGate(V1ConsentGate consentGate, Scope scope) {
        if (permanentlySealed) {
            throw new SecurityException("V1 runtime lockdown is permanently sealed; HttpClient gate cannot be replaced.");
        }
        Objects.requireNonNull(consentGate, "consentGate");
        HttpClient.setGate((svc, req) -> evaluateSendGate(consentGate, scope, svc, req));
    }

    /** Fail-closed V1 transport admission evaluation: missing scope, consent, TLS, or invalid host all refuse. */
    public static String evaluateSendGate(V1ConsentGate consentGate, Scope scope, HttpService svc, HttpMessage req) {
        if (consentGate == null || !consentGate.isListenerAuthorized()) {
            return "refused: V1 consent gate is not in LISTENER_AUTHORIZED state";
        }
        if (!NetworkConfig.verifies()) {
            return "refused: upstream TLS verification is disabled";
        }
        if (scope == null) {
            return "refused: missing required V1 target scope";
        }
        if (svc == null || svc.host() == null || svc.host().isBlank()) {
            return "refused: missing target service";
        }
        try {
            V1ExecutablePolicy.validateDiagnosticTarget(svc.host());
        } catch (SecurityException se) {
            return "refused: " + se.getMessage();
        }
        String path = (req == null || req.path() == null || req.path().isEmpty()) ? "/" : req.path();
        Scope.Decision d = scope.evaluate(Scope.Operation.DROP_GATE, svc, path);
        if (!d.allowed()) {
            return "refused: out of V1 target scope (" + d.reason() + ")";
        }
        return null;
    }

    /**
     * Strict V1 service-boundary dispatch over an inert transport double: verifies unforgeable
     * listener token bound to exact listener configuration, strict TLS settings, non-null scope,
     * and non-blocked destination before invoking {@code delegate}.
     */
    public static HttpClient.Result admitAndDispatchStrict(
            V1ConsentGate consentGate,
            V1ConsentGate.ConsentToken token,
            ProxyListener listener,
            Scope scope,
            Settings settings,
            HttpService svc,
            HttpMessage req,
            TransportDouble delegate) {
        Objects.requireNonNull(delegate, "delegate");
        if (consentGate == null) {
            throw new SecurityException("Missing V1 consent gate.");
        }
        consentGate.requireListenerToken(token, listener);
        validateStrictTlsSettings(settings);
        String refused = evaluateSendGate(consentGate, scope, svc, req);
        if (refused != null) {
            throw new SecurityException(refused);
        }
        return delegate.execute(svc, req);
    }

    /**
     * Atomically advances the stored {@link #policyEpoch()} to at least {@code max(current + 1, newEpoch)}
     * and invalidates cached TLS contexts, HTTP/1 connection pools, and shared HTTP/2 clients.
     */
    public static long invalidateOnPolicyOrEpochChange(long newEpoch) {
        long next = POLICY_EPOCH.accumulateAndGet(newEpoch, (cur, req) -> Math.max(cur + 1L, req));
        NetworkConfig.clearCachedState();
        HttpClient.invalidateRoutingState();
        Http2Client.resetShared();
        return next;
    }

    /** Validates a redirect target strictly against non-null scope and host policy before any follow decision. */
    public static URI validateRedirectTarget(HttpService from, String reqPath, String location, Scope scope) {
        if (from == null || location == null || location.isBlank()) {
            throw new SecurityException("Missing redirect source or location.");
        }
        if (scope == null) {
            throw new SecurityException("Missing required V1 target scope for redirect validation.");
        }
        String p = (reqPath == null || reqPath.isEmpty()) ? "/" : reqPath;
        URI base = URI.create(from.url() + p);
        URI next = Urls.resolve(base, URI.create(location.trim()));
        String scheme = next.getScheme();
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            throw new SecurityException("Unsupported redirect scheme: " + scheme);
        }
        if (next.getRawUserInfo() != null) {
            throw new SecurityException("Redirect URLs containing userinfo are prohibited.");
        }
        String nextHost = next.getHost();
        if (nextHost == null || nextHost.isBlank()) {
            throw new SecurityException("Redirect target host is missing.");
        }
        V1ExecutablePolicy.validateDiagnosticTarget(nextHost);
        boolean sec = "https".equalsIgnoreCase(scheme);
        int port = next.getPort() == -1 ? (sec ? 443 : 80) : next.getPort();
        HttpService nextSvc = new HttpService(nextHost, port, sec);
        String nextPath = (next.getRawPath() == null || next.getRawPath().isEmpty()) ? "/" : next.getRawPath();
        if (!scope.evaluate(Scope.Operation.DROP_GATE, nextSvc, nextPath).allowed()) {
            throw new SecurityException("Redirect target is outside allowed scope: " + nextSvc.url());
        }
        return next;
    }
}
