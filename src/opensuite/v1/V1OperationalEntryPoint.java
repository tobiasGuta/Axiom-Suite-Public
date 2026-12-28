package opensuite.v1;

import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;

import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Dedicated operational entry point for separately authorized Stage B-1 confined execution (RV-08, RV-17).
 *
 * <p>Unconditionally fails closed via {@link V1OperationalGrant#admitConfinedStageB1(String)}
 * when invoked without a valid single-use {@code /gate/approval} file and verified confined
 * namespace. Ensures complete deterministic teardown on any startup failure after listener activation.
 */
public final class V1OperationalEntryPoint {

    @FunctionalInterface
    interface WindowLauncher {
        V1WorkbenchWindow launch(
                V1ConsentGate gate,
                Settings settings,
                V1LoopbackProxyAdapter proxyAdapter,
                V1RepeaterTransportAdapter repeaterAdapter,
                V1BoundedExchangeStore store,
                V1ConsentGate.ConsentToken token,
                V1TransportConfig config,
                Runnable onClose) throws Exception;
    }

    private V1OperationalEntryPoint() {}

    public static void main(String[] args) throws Exception {
        if (args == null || args.length != 1) {
            throw new SecurityException("V1OperationalEntryPoint requires exactly one approved origin argument.");
        }
        String originArg = args[0];
        Settings settings = new Settings();
        V1DefaultAppearance.install(settings, null);
        V1ListenerPolicy.rejectInheritedBroadeningSettings(settings);

        CountDownLatch stop = new CountDownLatch(1);
        Thread shutdownHook = new Thread(stop::countDown, "v1-operational-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);
        try {
            if (V1OperationalGrant.STAGE_B1_ORIGIN.equals(originArg)) {
                V1OperationalGrant grant = V1OperationalGrant.admitConfinedStageB1(originArg);
                V1TransportConfig config = V1TransportConfig.restrictedSyntheticLabProfile();
                Scope scope = new Scope();
                scope.includeSite(HttpService.parse(grant.approvedOrigin()));
                runSession(grant, config, scope, settings, null, canonicalWindowLauncher(), stop, true);
            } else if (V1OperationalGrant.STAGE_B2_ORIGIN.equals(originArg)) {
                V1OperationalGrant grant = V1OperationalGrant.admitConfinedStageB2(originArg);
                V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedPemFile(
                        V1OperationalGrant.DEFAULT_FIXTURE_CA_FILE, grant.expectedFixtureCaSha256());
                V1TransportConfig config = V1TransportConfig.restrictedSyntheticHttpsLabProfile(
                        grant.expectedFixtureCaSha256());
                Scope scope = new Scope();
                scope.includeSite(HttpService.parse(grant.approvedOrigin()));
                runStageB2Session(
                        grant, config, scope, settings, null, trustPolicy,
                        Path.of("/tmp/v1-ca/proxy-ca"), Path.of("/tmp/v1-ca/proxy-ca.pem"),
                        canonicalWindowLauncher(), null, stop, true);
            } else {
                throw new SecurityException("Unsupported operational origin argument: " + originArg);
            }
        } finally {
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
                // VM already shutting down
            }
        }
    }

    static WindowLauncher canonicalWindowLauncher() {
        return (gate, s, proxy, rep, store, tok, cfg, onClose) -> {
            AtomicReference<V1WorkbenchWindow> ref = new AtomicReference<>();
            SwingUtilities.invokeAndWait(() -> {
                V1WorkbenchWindow win = V1WorkbenchWindow.openWithPreboundGate(
                        gate, s, null, List.of(), proxy, store, onClose);
                win.attachRepeaterTransport(rep, () -> tok, cfg);
                win.shell().setSize(new Dimension(1366, 768));
                win.shell().setLocationRelativeTo(null);
                win.shell().setVisible(true);
                ref.set(win);
            });
            return ref.get();
        };
    }

    /** Package-private session runner tested directly in offline RV-17 startup-failure verification. */
    static void runSession(
            V1OperationalGrant grant,
            V1TransportConfig config,
            Scope scope,
            Settings settings,
            V1RestrictedHttpTransport.WireChannelFactory customChannelFactory,
            WindowLauncher windowLauncher,
            CountDownLatch stop,
            boolean sealPermanently) throws Exception {
        Objects.requireNonNull(grant, "grant");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(settings, "settings");
        Objects.requireNonNull(windowLauncher, "windowLauncher");
        Objects.requireNonNull(stop, "stop");

        V1ConsentGate gate = new V1ConsentGate();
        gate.openApplicationInert();
        gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
        if (sealPermanently) {
            V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(gate, settings, scope);
        } else {
            V1TlsRoutePolicy.enforceV1RuntimeLockdown(gate, settings, scope);
        }

        V1ResourceAccountant accountant = new V1ResourceAccountant(config);
        V1BoundedExchangeStore store = new V1BoundedExchangeStore(
                config.maxHistoryRecords(), config.maxHistoryBytes());
        V1TransportAdmission admission = new V1TransportAdmission(gate, config, scope, settings);
        store.bindAdmission(admission);

        V1RestrictedHttpTransport transport = customChannelFactory == null
                ? new V1RestrictedHttpTransport(grant, admission, store, accountant)
                : new V1RestrictedHttpTransport(grant, admission, store, accountant, customChannelFactory);
        runCoreSession(
                grant, config, settings, gate, accountant, store, admission, transport,
                null, null, null, windowLauncher, stop);
    }

    /** Stage B-2 synthetic HTTPS session lifecycle with disposable CA custody and deterministic teardown. */
    static void runStageB2Session(
            V1OperationalGrant grant,
            V1TransportConfig config,
            Scope scope,
            Settings settings,
            V1RestrictedHttpTransport.WireChannelFactory customChannelFactory,
            V1TlsTrustPolicy outboundTrustPolicy,
            Path proxyCaDir,
            Path proxyCaExportPath,
            WindowLauncher windowLauncher,
            Consumer<V1CertificateCustody> custodyCallback,
            CountDownLatch stop,
            boolean sealPermanently) throws Exception {
        Objects.requireNonNull(grant, "grant");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(settings, "settings");
        Objects.requireNonNull(outboundTrustPolicy, "outboundTrustPolicy");
        Objects.requireNonNull(windowLauncher, "windowLauncher");
        Objects.requireNonNull(stop, "stop");
        if (!grant.isStageB2Https()) {
            throw new SecurityException("runStageB2Session requires a Stage B-2 HTTPS operational grant.");
        }

        V1ConsentGate gate = new V1ConsentGate();
        gate.openApplicationInert();
        V1ConsentGate.ConsentToken projectTok = gate.grantProjectConsent(
                V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
        if (sealPermanently) {
            V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(gate, settings, scope);
        } else {
            V1TlsRoutePolicy.enforceV1RuntimeLockdown(gate, settings, scope);
        }

        V1DisposableSecretBackend disposableBackend = null;
        V1CertificateCustody custody = null;
        Throwable setupFailure = null;
        try {
            if (config.isTlsInterceptionEnabled()) {
                Objects.requireNonNull(proxyCaDir, "proxyCaDir");
                disposableBackend = new V1DisposableSecretBackend();
                custody = V1CertificateCustody.disposableForLabSession(
                        proxyCaDir, disposableBackend, "v1-stage-b2-lab-ca", Set.of("127.0.0.1"));
                custody.createExplicitly(gate, projectTok);
                if (proxyCaExportPath != null) {
                    custody.exportPublicCertificatePem(proxyCaExportPath);
                }
                if (custodyCallback != null) {
                    custodyCallback.accept(custody);
                }
            }

            V1ResourceAccountant accountant = new V1ResourceAccountant(config);
            V1BoundedExchangeStore store = new V1BoundedExchangeStore(
                    config.maxHistoryRecords(), config.maxHistoryBytes());
            V1TransportAdmission admission = new V1TransportAdmission(gate, config, scope, settings);
            store.bindAdmission(admission);

            V1RestrictedHttpTransport transport = customChannelFactory == null
                    ? new V1RestrictedHttpTransport(grant, admission, store, accountant, outboundTrustPolicy, custody)
                    : new V1RestrictedHttpTransport(
                            grant, admission, store, accountant, customChannelFactory, outboundTrustPolicy, custody);
            runCoreSession(
                    grant, config, settings, gate, accountant, store, admission, transport,
                    custody, disposableBackend, proxyCaExportPath, windowLauncher, stop);
        } catch (Throwable t) {
            setupFailure = t;
            throw t;
        } finally {
            Throwable cleanupFailure = null;
            if (setupFailure != null) {
                try {
                    gate.cancelOrClose("stage-b2-setup-abort");
                } catch (Throwable t) {
                    cleanupFailure = t;
                }
                if (custody != null && !custody.isTearingDown()) {
                    try {
                        custody.destroyOnTeardown(gate);
                    } catch (Throwable t) {
                        if (cleanupFailure == null) cleanupFailure = t;
                        else cleanupFailure.addSuppressed(t);
                    }
                }
                if (disposableBackend != null && !disposableBackend.isClosed()) {
                    disposableBackend.clear();
                }
            }
            if (setupFailure != null && cleanupFailure != null) {
                setupFailure.addSuppressed(cleanupFailure);
            }
        }
    }

    private static void runCoreSession(
            V1OperationalGrant grant,
            V1TransportConfig config,
            Settings settings,
            V1ConsentGate gate,
            V1ResourceAccountant accountant,
            V1BoundedExchangeStore store,
            V1TransportAdmission admission,
            V1RestrictedHttpTransport transport,
            V1CertificateCustody custody,
            V1DisposableSecretBackend disposableBackend,
            Path proxyCaExportPath,
            WindowLauncher windowLauncher,
            CountDownLatch stop) throws Exception {
        V1LoopbackProxyAdapter proxyAdapter = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
        V1RepeaterTransportAdapter repeaterAdapter = new V1RepeaterTransportAdapter(admission, store, transport, accountant);

        // Register before binding. A failure can precede window creation or stop.await().
        gate.addStateListener(() -> {
            if (gate.listenerFailed()) stop.countDown();
        });
        V1WorkbenchWindow win = null;
        Throwable primaryFailure = null;
        try {
            V1ConsentGate.ConsentToken token = gate.authorizeListener(
                    config.listenerCopy(), config.configFingerprint(), true);
            store.bindSession(gate.gateId(), token.sessionId());
            proxyAdapter.activate(config.listenerCopy(), gate, token);
            win = windowLauncher.launch(gate, settings, proxyAdapter, repeaterAdapter, store, token, config, stop::countDown);
            stop.await();
        } catch (Throwable t) {
            primaryFailure = t;
            throw t;
        } finally {
            Throwable cleanupFailure = null;
            try {
                repeaterAdapter.cancelAllAndVerifyTerminated(config.shutdownDeadlineMs());
            } catch (Throwable t) {
                cleanupFailure = t;
            }
            try {
                gate.cancelOrClose("operational-shutdown");
            } catch (Throwable t) {
                if (cleanupFailure == null) cleanupFailure = t;
                else cleanupFailure.addSuppressed(t);
            }
            if (proxyAdapter.isActive()) {
                try {
                    proxyAdapter.deactivate();
                } catch (Throwable t) {
                    if (cleanupFailure == null) cleanupFailure = t;
                    else cleanupFailure.addSuppressed(t);
                }
            }
            if (custody != null) {
                if (!custody.isTearingDown()) {
                    try {
                        custody.destroyOnTeardown(gate);
                    } catch (Throwable t) {
                        if (cleanupFailure == null) cleanupFailure = t;
                        else cleanupFailure.addSuppressed(t);
                    }
                }
                if (custody.activeAuthority() != null
                        || Files.exists(custody.storePath())
                        || (proxyCaExportPath != null && Files.exists(proxyCaExportPath))
                        || (disposableBackend != null && (!disposableBackend.isClosed() || disposableBackend.activeEntryCount() != 0))) {
                    IllegalStateException ex = new IllegalStateException(
                            "Disposable Stage B-2 CA custody or secret backend failed verified cleanup.");
                    if (cleanupFailure == null) cleanupFailure = ex;
                    else cleanupFailure.addSuppressed(ex);
                }
            }
            try {
                boolean terminated = accountant.awaitTermination(config.shutdownDeadlineMs());
                if (!terminated) {
                    IllegalStateException ex = new IllegalStateException(
                            "V1ResourceAccountant worker pool did not terminate within "
                                    + config.shutdownDeadlineMs() + "ms");
                    if (cleanupFailure == null) cleanupFailure = ex;
                    else cleanupFailure.addSuppressed(ex);
                }
                if (!accountant.verifyZeroLeaks()) {
                    IllegalStateException ex = new IllegalStateException(
                            "V1ResourceAccountant reports leaked permits or buffers after shutdown");
                    if (cleanupFailure == null) cleanupFailure = ex;
                    else cleanupFailure.addSuppressed(ex);
                }
            } catch (Throwable t) {
                if (cleanupFailure == null) cleanupFailure = t;
                else cleanupFailure.addSuppressed(t);
            }
            if (win != null) {
                try {
                    V1WorkbenchWindow w = win;
                    if (SwingUtilities.isEventDispatchThread()) w.disposeInert();
                    else SwingUtilities.invokeAndWait(w::disposeInert);
                } catch (Throwable t) {
                    if (cleanupFailure == null) cleanupFailure = t;
                    else cleanupFailure.addSuppressed(t);
                }
            }
            // Check after teardown to catch a failure racing a normal stop signal.
            if (gate.listenerFailed()) {
                IllegalStateException failure = new IllegalStateException("V1 proxy acceptor terminated unexpectedly");
                if (primaryFailure != null) primaryFailure.addSuppressed(failure);
                else if (cleanupFailure != null) cleanupFailure.addSuppressed(failure);
                else throw failure;
            }
            if (primaryFailure != null && cleanupFailure != null) {
                primaryFailure.addSuppressed(cleanupFailure);
            } else if (primaryFailure == null && cleanupFailure != null) {
                if (cleanupFailure instanceof Exception ex) throw ex;
                throw new RuntimeException(cleanupFailure);
            }
        }
    }
}
