package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.NetworkConfig;
import opensuite.core.PrivateFiles;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.engine.FedoraSecretService;
import opensuite.engine.SecretBackend;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyListener;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.DashboardView;
import opensuite.ui.EditorPair;
import opensuite.ui.HttpEditor;
import opensuite.ui.ProxyView;
import opensuite.ui.RepeaterView;
import opensuite.ui.SettingsWindow;
import opensuite.ui.TargetView;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;
import opensuite.ui.Ui;
import opensuite.ui.WorkbenchShell;
import opensuite.ui.api.Capability;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.RepeaterHost;
import opensuite.ui.api.WorkbenchHost;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Confined offline security and default-appearance qualification for AX-V1-HARDEN-01 Stage A.
 * Uses zero live sockets, zero host keyring access, zero external targets, and disposable temp dirs.
 */
public final class V1HardeningSecurityTest {

    private static final class MockSecretBackend implements SecretBackend {
        final Map<String, String> map = new LinkedHashMap<>();
        Status forceStoreError;
        Status forceLookupError;

        @Override public StoreResult store(String itemId, String label, String username, String secret) {
            if (forceStoreError != null) return new StoreResult(forceStoreError, "forced-" + forceStoreError);
            map.put(itemId, secret);
            return new StoreResult(Status.OK, "stored");
        }

        @Override public LookupResult lookup(String itemId) {
            if (forceLookupError != null) return new LookupResult(forceLookupError, null, "forced-" + forceLookupError);
            String v = map.get(itemId);
            return v == null
                    ? new LookupResult(Status.MISSING, null, "missing")
                    : new LookupResult(Status.OK, v, "ok");
        }

        @Override public StoreResult delete(String itemId) {
            map.remove(itemId);
            return new StoreResult(Status.OK, "deleted");
        }
    }

    public static void main(String[] args) {
        new V1HardeningSecurityTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("AX-V1-HARDEN-01 Stage A security boundaries");

        Harness.test("consent gate separates inert UI, project consent, listener auth, stale tokens, and cancel cleanup", () -> {
            V1ConsentGate gate = new V1ConsentGate();
            AtomicBoolean cleaned = new AtomicBoolean(false);
            gate.registerCleanup(() -> cleaned.set(true));

            Expect.equal(gate.state(), V1ConsentGate.State.UNINITIALIZED, "starts uninitialized");
            Expect.isFalse(gate.isListenerAuthorized(), "listener unauthorized initially");
            expectSecurity(() -> gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true),
                    "project consent refused before inert open");

            V1ConsentGate.ConsentToken tInert = gate.openApplicationInert();
            Expect.equal(gate.state(), V1ConsentGate.State.APP_OPEN_INERT, "inert state");
            expectSecurity(() -> gate.openApplicationInert(), "duplicate inert open refused");
            expectSecurity(() -> gate.authorizeListener(V1ListenerPolicy.defaultInactiveListener(), true),
                    "listener auth refused before project consent");
            expectSecurity(() -> gate.grantProjectConsent(V1ConsentGate.ProjectMode.AUTO_ACTIVATE_POLICY, true),
                    "project-derived policy auto-activation refused");
            expectSecurity(() -> gate.grantProjectConsent(V1ConsentGate.ProjectMode.DATA_ONLY_IMPORT, false),
                    "unvalidated project consent refused");

            V1ConsentGate.ConsentToken tProj = gate.grantProjectConsent(V1ConsentGate.ProjectMode.DATA_ONLY_IMPORT, true);
            expectSecurity(() -> gate.requireToken(tInert, V1ConsentGate.State.APP_OPEN_INERT),
                    "stale inert token rejected after epoch advance");
            expectSecurity(() -> gate.authorizeListener(V1ListenerPolicy.defaultInactiveListener(), false),
                    "listener auth without explicit user consent refused");

            V1ConsentGate.ConsentToken tList = gate.authorizeListener(V1ListenerPolicy.defaultInactiveListener(), true);
            Expect.isTrue(gate.isListenerAuthorized(), "listener authorized only with explicit consent");
            expectSecurity(() -> gate.requireToken(tProj, V1ConsentGate.State.PROJECT_CONSENTED),
                    "stale project token rejected");
            gate.requireToken(tList, V1ConsentGate.State.LISTENER_AUTHORIZED);

            gate.revokeListener();
            Expect.isFalse(gate.isListenerAuthorized(), "listener revoked");
            expectSecurity(() -> gate.requireToken(tList, V1ConsentGate.State.LISTENER_AUTHORIZED),
                    "revoked listener token rejected");

            gate.cancelOrClose("abort");
            Expect.isTrue(cleaned.get(), "cleanup hooks executed on cancel/close");
            Expect.equal(gate.state(), V1ConsentGate.State.CLOSED, "gate closed");
            expectSecurity(() -> gate.openApplicationInert(), "reopen after close refused");
        });

        Harness.test("listener policy enforces loopback-only, refuses broadening settings, and keeps Stage A inert", () -> {
            ProxyListener def = V1ListenerPolicy.defaultInactiveListener();
            Expect.isFalse(def.running, "default listener inactive");
            Expect.equal(def.bind, ProxyListener.Bind.LOOPBACK, "default bind is LOOPBACK");
            V1ListenerPolicy.validateForV1(def);

            ProxyListener all = def.copy();
            all.bind = ProxyListener.Bind.ALL;
            expectSecurity(() -> V1ListenerPolicy.validateForV1(all), "Bind.ALL rejected");

            ProxyListener lan = def.copy();
            lan.bind = ProxyListener.Bind.SPECIFIC;
            lan.bindAddress = "192.168.1.50";
            expectSecurity(() -> V1ListenerPolicy.validateForV1(lan), "LAN bind rejected");

            ProxyListener inv = def.copy();
            inv.invisible = true;
            expectSecurity(() -> V1ListenerPolicy.validateForV1(inv), "invisible proxy rejected");

            ProxyListener redir = def.copy();
            redir.redirectHost = "127.0.0.1";
            redir.redirectPort = 9000;
            expectSecurity(() -> V1ListenerPolicy.validateForV1(redir), "listener redirect rejected");

            Settings badRest = new Settings();
            try {
                badRest.setBool("rest.running", true);
                expectSecurity(() -> V1ListenerPolicy.rejectInheritedBroadeningSettings(badRest), "rest.running rejected");
            } finally {
                badRest.remove("rest.running");
            }

            Settings badBind = new Settings();
            try {
                badBind.set("proxy.listeners", "1\tALL\t0.0.0.0\t8080\n");
                expectSecurity(() -> V1ListenerPolicy.rejectInheritedBroadeningSettings(badBind), "inherited 0.0.0.0 rejected");
            } finally {
                badBind.remove("proxy.listeners");
            }

            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(def, true);
            V1ListenerPolicy.InertStageAActivator activator = new V1ListenerPolicy.InertStageAActivator();
            expectSecurity(() -> activator.activate(def, gate, tok), "Stage A refuses live TCP socket activation");
            Expect.isFalse(activator.isActive(), "activator remains inactive");
        });

        Harness.test("V1WorkbenchWindow shares canonical UI classes and fails closed on excluded capabilities", () -> {
            Settings s = new Settings();
            V1ConsentGate gate = new V1ConsentGate();
            V1WorkbenchWindow[] ref = new V1WorkbenchWindow[1];
            try {
                onEdt(() -> ref[0] = V1WorkbenchWindow.openInert(gate, s, null, List.of(), null, null));
                V1WorkbenchWindow win = ref[0];
                Expect.equal(win.shell().host().executionProfile(), WorkbenchHost.ExecutionProfile.V1_DESKTOP, "profile is V1_DESKTOP");
                Expect.isTrue(win.shell() instanceof WorkbenchShell, "canonical WorkbenchShell");
                Expect.isTrue(win.dashboardView() instanceof DashboardView, "canonical DashboardView");
                Expect.isTrue(win.proxyView() instanceof ProxyView, "canonical ProxyView");
                Expect.isTrue(win.targetView() instanceof TargetView, "canonical TargetView");
                Expect.isTrue(win.repeaterView() instanceof RepeaterView, "canonical RepeaterView");
                Expect.isTrue(win.proxyView().historyView().editorPair() instanceof EditorPair, "canonical EditorPair");
                Expect.isTrue(win.proxyView().historyView().editorPair().request() instanceof HttpEditor, "canonical HttpEditor");

                expectSecurity(() -> win.shell().host().openBrowser(win.shell()), "openBrowser denied");
                expectSecurity(() -> win.shell().host().openCommandPalette(win.shell()), "openCommandPalette denied");
                expectSecurity(() -> win.shell().host().openSearch(win.shell()), "openSearch denied");
                expectSecurity(() -> win.shell().host().eventLogPanel(), "eventLogPanel denied");
                expectSecurity(() -> win.shell().host().allIssuesPanel(), "allIssuesPanel denied");
                expectSecurity(() -> win.settingsDialogHost().buildConfigLibrary(), "config library denied");
                expectSecurity(() -> win.repeaterView().host().send(
                        new RepeaterHost.SendRequest(new RepeaterHost.SendToken("t1", 1, 1, gate.epoch(), null),
                                new HttpService("127.0.0.1", 48171, false), "GET", "/", new byte[0], "HTTP/1.1"),
                        outcome -> {}), "Repeater send denied before authorization");
                for (String sub : V1Profile.EXCLUDED_SUBSYSTEMS) {
                    expectSecurity(() -> V1Profile.denyExcluded(sub), "excluded subsystem denied: " + sub);
                }
            } finally {
                onEdt(() -> {
                    SettingsWindow.closeActiveWindow();
                    if (ref[0] != null) ref[0].disposeInert();
                });
                resetStaticStrictModes();
            }
        });

        Harness.test("V1CertificateCustody removes fixed passwords, fails closed, prevents silent regen and unsafe exports", () -> {
            Path temp = createTempDir("v1-ca-custody");
            try {
                Path caDir = temp.resolve("ca");
                MockSecretBackend backend = new MockSecretBackend();
                V1ConsentGate gate = new V1ConsentGate();
                V1ConsentGate.ConsentToken inert = gate.openApplicationInert();

                expectSecurity(() -> new V1CertificateCustody(caDir, SecretBackend.UNCONFIGURED, "v1-ca"),
                        "UNCONFIGURED SecretBackend rejected");
                V1CertificateCustody custody = new V1CertificateCustody(caDir, backend, "v1-ca-item");
                Expect.equal(custody.status(), V1CertificateCustody.StoreStatus.ABSENT, "status() is read-only");
                Expect.isFalse(Files.exists(caDir), "status() did not create directory");

                expectSecurity(() -> custody.createExplicitly(gate, inert), "CA creation refused without project consent");
                V1ConsentGate.ConsentToken proj = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);

                // SecretBackend failures must leave zero files
                for (SecretBackend.Status err : List.of(SecretBackend.Status.UNAVAILABLE, SecretBackend.Status.LOCKED, SecretBackend.Status.CANCELED)) {
                    backend.forceStoreError = err;
                    boolean failed = false;
                    try { custody.createExplicitly(gate, proj); } catch (V1CertificateCustody.CustodyException ce) { failed = ce.backendStatus() == err; }
                    Expect.isTrue(failed, "create fails closed on SecretBackend." + err);
                    Expect.isFalse(Files.exists(custody.storePath()), "no CA store written on backend failure");
                }
                backend.forceStoreError = null;

                CertificateAuthority ca = custody.createExplicitly(gate, proj);
                Expect.isTrue(Files.exists(custody.storePath()), "CA store created explicitly");
                if (Files.getFileAttributeView(custody.storePath(), java.nio.file.attribute.PosixFileAttributeView.class) != null) {
                    Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(custody.storePath())),
                            "rw-------", "CA store is 0600");
                }
                String storedSecret = backend.map.get("v1-ca-item");
                Expect.isTrue(storedSecret != null && storedSecret.length() >= 32, "random secret stored in SecretBackend");
                Expect.isFalse("opensuite".equals(storedSecret) || "opentrap".equals(storedSecret), "fixed legacy password eliminated");
                Expect.isFalse(custody.toString().contains(storedSecret), "toString never leaks secret");

                // Legacy hardcoded password must NOT open V1 store
                boolean legacyRejected = false;
                try { CertificateAuthority.loadProtectedStore(custody.storePath(), "opensuite".toCharArray()); }
                catch (IOException ignored) { legacyRejected = true; }
                Expect.isTrue(legacyRejected, "hardcoded opensuite password cannot open V1 CA store");

                // Re-creating over existing store must fail (no silent regeneration)
                boolean regenBlocked = false;
                try { custody.createExplicitly(gate, proj); } catch (V1CertificateCustody.CustodyException ignored) { regenBlocked = true; }
                Expect.isTrue(regenBlocked, "silent overwrite/regeneration refused");

                // Locked backend on open fails closed without replacing store
                backend.forceLookupError = SecretBackend.Status.LOCKED;
                boolean openLocked = false;
                try { custody.openExisting(gate, proj); } catch (V1CertificateCustody.CustodyException ce) { openLocked = ce.backendStatus() == SecretBackend.Status.LOCKED; }
                Expect.isTrue(openLocked, "openExisting fails closed when keyring is locked");
                backend.forceLookupError = null;

                // Public export succeeds only to safe paths and refuses system trust stores & Firefox cert9.db
                Path pubPem = temp.resolve("axiom-v1-ca.pem");
                custody.exportPublicCertificatePem(pubPem);
                String pem = Files.readString(pubPem, StandardCharsets.UTF_8);
                Expect.isTrue(pem.contains("BEGIN CERTIFICATE") && !pem.contains("PRIVATE KEY"), "public export contains cert only");
                expectSecurity(() -> custody.exportPublicCertificatePem(Path.of("/etc/pki/ca-trust/source/anchors/axiom.pem")),
                        "system trust store export refused");
                expectSecurity(() -> custody.exportPublicCertificateDer(temp.resolve("profile/.mozilla/firefox/cert9.db")),
                        "Firefox cert DB export refused");

                // Open existing succeeds with backend secret (and disposes previous in-memory authority)
                CertificateAuthority reopened = custody.openExisting(gate, proj);
                Expect.isTrue(reopened != null, "openExisting succeeds with SecretBackend secret");
                Expect.isTrue(reopened.contextFor("127.0.0.1") != null, "leaf SSLContext minted with ephemeral per-instance password");

                custody.destroyExplicitly(gate, proj);
                Expect.isFalse(Files.exists(custody.storePath()), "destroyExplicitly removed store");
                Expect.isNull(backend.map.get("v1-ca-item"), "destroyExplicitly removed secret");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                deleteTree(temp);
            }
        });

        Harness.test("V1TlsRoutePolicy enforces strict TLS, hashes cache keys, invalidates pools, and gates redirects", () -> {
            Settings s = new Settings();
            V1TlsRoutePolicy.validateStrictTlsSettings(s);
            s.setBool(NetworkConfig.TLS_VERIFY, false);
            expectSecurity(() -> V1TlsRoutePolicy.validateStrictTlsSettings(s), "tls.verifyUpstream=false rejected in strict V1");
            s.setBool(NetworkConfig.TLS_VERIFY, true);

            // NetworkConfig cache keys never store plaintext client cert password
            s.set(NetworkConfig.TLS_CLIENT, "true\t127.0.0.1\tPKCS12\ta\ts\ti\t\t\t/tmp/none.p12\tSUPER_SECRET_CLIENT_PASS\n");
            NetworkConfig.bind(s);
            try {
                NetworkConfig.context("127.0.0.1");
                var f = NetworkConfig.class.getDeclaredField("CONTEXTS");
                f.setAccessible(true);
                @SuppressWarnings("unchecked")
                Map<String, ?> contexts = (Map<String, ?>) f.get(null);
                for (String k : contexts.keySet()) {
                    Expect.isFalse(k.contains("SUPER_SECRET_CLIENT_PASS"), "CONTEXTS key must hash client cert credentials");
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                NetworkConfig.bind(null);
            }

            V1ConsentGate gate = new V1ConsentGate();
            Scope scope = new Scope();
            HttpService target = new HttpService("127.0.0.1", 48171, false);
            scope.includeSite(target);
            V1TlsRoutePolicy.installFailClosedGate(gate, scope);
            HttpMessage req = new HttpMessage("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            try {
                String refusedBefore = HttpClient.refusedReason(target, req);
                Expect.isTrue(refusedBefore != null && refusedBefore.contains("refused:"), "HttpClient gate refuses pre-consent");
                gate.openApplicationInert();
                gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                gate.authorizeListener(V1ListenerPolicy.defaultInactiveListener(), true);
                Expect.isNull(HttpClient.refusedReason(target, req), "HttpClient gate permits in-scope authorized request");
                Expect.isTrue(HttpClient.refusedReason(new HttpService("example.com", 80, false), req) != null,
                        "HttpClient gate refuses blocked external host");
                expectSecurity(() -> V1TlsRoutePolicy.validateRedirectTarget(target, "/", "http://user:pass@127.0.0.1:48171/a", scope),
                        "redirect with userinfo rejected");
                expectSecurity(() -> V1TlsRoutePolicy.validateRedirectTarget(target, "/", "https://evil.invalid/x", scope),
                        "out-of-scope redirect rejected");
                Expect.isTrue(V1TlsRoutePolicy.invalidateOnPolicyOrEpochChange(5L) >= 5L, "policy invalidation advances epoch");
            } finally {
                HttpClient.setGate(null);
            }
        });

        Harness.test("V1ExecutablePolicy rejects ambient fallback, fetchers, and external diagnostic targets", () -> {
            expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(Path.of("javac"), "a".repeat(64), Set.of(Path.of("/usr/bin"))),
                    "relative PATH binary rejected");
            expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(Path.of("/tmp/fake-jdk/bin/java"), "a".repeat(64), Set.of(Path.of("/tmp"))),
                    "/tmp/ binary rejected");
            expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(Path.of("/home/user/.cache/jdk/bin/java"), "a".repeat(64), Set.of(Path.of("/home"))),
                    "~/.cache binary rejected");
            expectSecurity(() -> V1ExecutablePolicy.rejectAmbientFetcherOrDiagnostic("./fetch-jdk.sh"), "fetch-jdk.sh rejected");
            expectSecurity(() -> V1ExecutablePolicy.rejectAmbientFetcherOrDiagnostic("tools/check-updates.sh"), "check-updates.sh rejected");
            expectSecurity(() -> V1ExecutablePolicy.rejectAmbientFetcherOrDiagnostic("tools/smoke-test-linux.sh"), "smoke-test-linux.sh rejected");
            expectSecurity(() -> V1ExecutablePolicy.validateDiagnosticTarget("https://example.com/"), "example.com denied");
            expectSecurity(() -> V1ExecutablePolicy.validateDiagnosticTarget("oast.pro"), "oast.pro denied");
            V1ExecutablePolicy.validateDiagnosticTarget("http://127.0.0.1:48171/");
        });

        Harness.test("V1DefaultAppearance applies Slate Teal 13px/15px on fresh profile without -Dopensuite.fontSize and preserves user profiles", () -> {
            Settings fresh = new Settings();
            ThemeProfile resolved = V1DefaultAppearance.install(fresh, null);
            Expect.equal(resolved.id(), ThemeProfile.V1_DEFAULT_ID, "fresh V1 profile selects slate-teal-v1");
            Expect.equal(Theme.APP_FONT_SIZE, 13, "fresh V1 app font size is 13px");
            Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "fresh V1 HTTP editor font size is 15px");
            Expect.equal(Theme.TABLE_ROW_HEIGHT, 20, "fresh V1 table row height is 20px");
            Expect.equal(Theme.TAB_HEIGHT, 34, "fresh V1 tab height is 34px");
            // The desktop can request a larger system font than the profile's 13px minimum.
            int layoutSize = Theme.DEFAULT_FONT_SIZE + Ui.fontGrowth();
            Expect.equal(layoutSize, Math.max(13, Theme.FONT_SIZE), "layout fits the profile and desktop fonts");
            Expect.equal(resolved.hex(ThemeProfile.T_BG), "#16202A", "Slate Teal bg preserved");
            Expect.equal(resolved.hex(ThemeProfile.T_ACCENT), "#0E8C7F", "Slate Teal accent preserved");

            Settings customUser = new Settings();
            customUser.set("ui.theme.profileId", "light");
            ThemeProfile preserved = ThemeManager.resolveV1StartupProfile(customUser, null);
            Expect.equal(preserved.id(), "light", "existing user Classic Light preference preserved");
        });

        // --- RV-02: Unforgeable consent token, config binding, and explicit cleanup accounting ---
        Harness.test("RV-02 consent tokens bind gate/session/listener-config and surface cleanup failures idempotently", () -> {
            V1ConsentGate gateA = new V1ConsentGate();
            V1ConsentGate gateB = new V1ConsentGate();
            gateA.openApplicationInert();
            gateB.openApplicationInert();
            gateA.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            gateB.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);

            ProxyListener lA = V1ListenerPolicy.defaultInactiveListener();
            ProxyListener lB = V1ListenerPolicy.defaultInactiveListener();
            V1ConsentGate.ConsentToken tokA = gateA.authorizeListener(lA, true);
            V1ConsentGate.ConsentToken tokB = gateB.authorizeListener(lB, true);

            // Cross-gate token rejected even if state and epoch match
            Expect.equal(tokA.epoch(), tokB.epoch(), "both gates at same epoch");
            Expect.equal(tokA.state(), tokB.state(), "both gates in same state");
            expectSecurity(() -> gateA.requireToken(tokB, V1ConsentGate.State.LISTENER_AUTHORIZED),
                    "cross-gate token with matching epoch/state rejected");

            // Mutating listener config invalidates current authorization until reauthorized
            ProxyListener mutated = lA.copy();
            mutated.port = 48172;
            expectSecurity(() -> gateA.requireListenerToken(tokA, mutated),
                    "mutated listener config rejected against prior token");
            V1ListenerPolicy.InertStageAActivator act = new V1ListenerPolicy.InertStageAActivator();
            expectSecurity(() -> act.activate(mutated, gateA, tokA),
                    "InertStageAActivator rejects mutated listener config");

            // Idempotent listener cleanup + explicit CleanupException on failing hook
            AtomicInteger okRuns = new AtomicInteger();
            AtomicInteger failRuns = new AtomicInteger();
            gateA.registerListenerCleanup(okRuns::incrementAndGet);
            gateA.registerListenerCleanup(() -> {
                failRuns.incrementAndGet();
                throw new IllegalStateException("simulated-release-error");
            });

            boolean cleanupThrew = false;
            try {
                gateA.revokeListener();
            } catch (V1ConsentGate.CleanupException ce) {
                cleanupThrew = true;
                Expect.equal(ce.report().attempted(), 2, "both hooks attempted");
                Expect.equal(ce.report().succeeded(), 1, "one hook succeeded");
                Expect.equal(ce.report().failures().size(), 1, "one hook failure reported");
            }
            Expect.isTrue(cleanupThrew, "revokeListener throws CleanupException when hook fails");
            Expect.isFalse(gateA.isListenerAuthorized(), "state transitioned despite cleanup failure");
            Expect.equal(okRuns.get(), 1, "succeeded hook ran once");

            // Second revoke retries only the unreleased hook, not the already-released one
            boolean secondThrew = false;
            try { gateA.revokeListener(); } catch (V1ConsentGate.CleanupException ignored) { secondThrew = true; }
            Expect.isTrue(secondThrew, "unreleased failing hook still surfaces failure");
            Expect.equal(okRuns.get(), 1, "already-released hook was not double-executed");
            Expect.equal(failRuns.get(), 2, "failed hook retried");

            gateB.cancelOrClose("done");
        });

        // --- RV-03: Fail-closed HttpClient, mandatory non-null Scope, and strict dispatch double ---
        Harness.test("RV-03 strict transport admission fails closed on missing gate, null scope, or revoked session", () -> {
            HttpService svc = new HttpService("127.0.0.1", 48171, false);
            HttpMessage req = new HttpMessage("GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            HttpClient.setGate(null);
            HttpClient.setStrictFailClosedMode(true);
            try {
                String reason = HttpClient.refusedReason(svc, req);
                Expect.isTrue(reason != null && reason.contains("refused:"), "strict HttpClient refuses null gate");
                boolean socketRefused = false;
                try { HttpClient.openSocket(svc, 500, 500); }
                catch (IOException ioe) { socketRefused = ioe.getMessage().contains("refused:"); }
                catch (Exception e) { throw new RuntimeException(e); }
                Expect.isTrue(socketRefused, "strict HttpClient.openSocket refuses null gate before connect");

                V1ConsentGate gate = new V1ConsentGate();
                gate.openApplicationInert();
                gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                ProxyListener listener = V1ListenerPolicy.defaultInactiveListener();
                V1ConsentGate.ConsentToken tok = gate.authorizeListener(listener, true);

                // Null scope fails closed in evaluateSendGate and validateRedirectTarget
                Expect.isTrue(V1TlsRoutePolicy.evaluateSendGate(gate, null, svc, req).contains("missing required V1 target scope"),
                        "null scope refused in evaluateSendGate");
                expectSecurity(() -> V1TlsRoutePolicy.validateRedirectTarget(svc, "/", "/next", null),
                        "null scope refused in validateRedirectTarget");

                Scope scope = new Scope();
                scope.includeSite(svc);
                Settings settings = new Settings();
                AtomicInteger dispatched = new AtomicInteger();
                V1TlsRoutePolicy.TransportDouble dbl = (s, r) -> {
                    dispatched.incrementAndGet();
                    HttpClient.Result res = new HttpClient.Result();
                    res.response = new HttpMessage("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII));
                    return res;
                };

                // Denied cases never invoke transport double
                expectSecurity(() -> V1TlsRoutePolicy.admitAndDispatchStrict(
                        gate, tok, listener, null, settings, svc, req, dbl), "null scope blocked at dispatch");
                expectSecurity(() -> V1TlsRoutePolicy.admitAndDispatchStrict(
                        gate, tok, listener, scope, settings, new HttpService("127.0.0.1", 49999, false), req, dbl),
                        "out-of-scope port blocked at dispatch");
                Expect.equal(dispatched.get(), 0, "transport double not invoked on denied requests");

                // Authorized in-scope request dispatches through double
                HttpClient.Result ok = V1TlsRoutePolicy.admitAndDispatchStrict(
                        gate, tok, listener, scope, settings, svc, req, dbl);
                Expect.isTrue(ok.ok(), "authorized in-scope request dispatched");
                Expect.equal(dispatched.get(), 1, "transport double invoked once");

                // Revocation immediately blocks further dispatch
                gate.revokeListener();
                expectSecurity(() -> V1TlsRoutePolicy.admitAndDispatchStrict(
                        gate, tok, listener, scope, settings, svc, req, dbl), "revoked token blocked");
                Expect.equal(dispatched.get(), 1, "transport double not invoked after revocation");
            } finally {
                resetStaticStrictModes();
            }
        });

        // --- RV-04: Mandatory TLS lockdown and stored policy-epoch monotonicity ---
        Harness.test("RV-04 mandatory TLS rejects insecure NetworkConfig fallbacks and proves policyEpoch monotonicity", () -> {
            NetworkConfig.setStrictMandatoryTls(true);
            Settings bad = new Settings();
            try {
                bad.setBool(NetworkConfig.TLS_VERIFY, false);
                expectSecurity(() -> NetworkConfig.bind(bad), "NetworkConfig.bind refuses tls.verifyUpstream=false in strict mode");
                expectSecurity(() -> V1TlsRoutePolicy.validateStrictTlsSettings(bad),
                        "validateStrictTlsSettings refuses raw tls.verifyUpstream=false even under strict lockdown");
                expectSecurity(() -> NetworkConfig.sslParameters(false),
                        "NetworkConfig.sslParameters(false) refused in strict mode");
                expectSecurity(() -> NetworkConfig.prepare(null, false),
                        "NetworkConfig.prepare(..., false) refused in strict mode");
                Expect.isTrue(NetworkConfig.verifies(bad), "NetworkConfig.verifies remains true under strict mode");
            } finally {
                bad.remove(NetworkConfig.TLS_VERIFY);
                resetStaticStrictModes();
            }

            long before = V1TlsRoutePolicy.policyEpoch();
            long target = before + 5L;
            long e1 = V1TlsRoutePolicy.invalidateOnPolicyOrEpochChange(target);
            Expect.equal(V1TlsRoutePolicy.policyEpoch(), target, "stored policyEpoch reached requested minimum");
            Expect.equal(e1, V1TlsRoutePolicy.policyEpoch(), "returned epoch matches stored epoch");
            long e2 = V1TlsRoutePolicy.invalidateOnPolicyOrEpochChange(before + 1L);
            Expect.equal(V1TlsRoutePolicy.policyEpoch(), target + 1L, "stored policyEpoch advances monotonically on lower input");
            Expect.equal(e2, target + 1L, "returned monotonic epoch matches stored");
        });

        // --- RV-05: 43-class reconciliation and closed-world runtime absence verification ---
        Harness.test("RV-05 prohibited-class inventory has 43 unique entries and all 43 are absent in closed-world runtime", () -> {
            Expect.equal(V1Profile.PROHIBITED_CLASSES.size(), 43, "V1Profile.PROHIBITED_CLASSES has exact 43 entries");
            Expect.equal(Set.copyOf(V1Profile.PROHIBITED_CLASSES).size(), 43, "all 43 prohibited entries are unique");
            if (Boolean.getBoolean("opensuite.v1.closedWorldTest")) {
                for (String cls : V1Profile.PROHIBITED_CLASSES) {
                    boolean absent = false;
                    try {
                        Class.forName(cls, false, V1HardeningSecurityTest.class.getClassLoader());
                    } catch (ClassNotFoundException expected) {
                        absent = true;
                    }
                    Expect.isTrue(absent, "closed-world V1 runtime excludes " + cls);
                }
            }
        });

        // --- RV-06: Legacy CA constructor blocked, insecure dir/symlinks/lock/delete-fail/dispose ---
        Harness.test("RV-06 strict custody blocks legacy CA constructor, ancestor symlinks, insecure dirs, delete failure, and dispose", () -> {
            Path temp = createTempDir("v1-rv06-custody");
            CertificateAuthority.setStrictCustodyOnly(true);
            try {
                Path legacyDir = temp.resolve("legacy");
                expectSecurity(() -> new CertificateAuthority(legacyDir),
                        "legacy CertificateAuthority(Path) blocked in strict custody mode");

                // Ancestor symlink rejected
                Path realBase = temp.resolve("realBase");
                Files.createDirectories(realBase);
                Path linkBase = temp.resolve("linkBase");
                Files.createSymbolicLink(linkBase, realBase);
                MockSecretBackend backend = new MockSecretBackend();
                V1CertificateCustody symCustody = new V1CertificateCustody(linkBase.resolve("ca"), backend, "sym-item");
                Expect.equal(symCustody.status(), V1CertificateCustody.StoreStatus.SYMLINK_REJECTED,
                        "status detects ancestor symlink");
                V1ConsentGate gate = new V1ConsentGate();
                gate.openApplicationInert();
                V1ConsentGate.ConsentToken proj = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                boolean symThrew = false;
                try { symCustody.createExplicitly(gate, proj); } catch (V1CertificateCustody.CustodyException ignored) { symThrew = true; }
                Expect.isTrue(symThrew, "createExplicitly rejects ancestor symlink");

                // Insecure directory permissions (0755) rejected rather than silently masked
                Path badDir = temp.resolve("bad-perms-ca");
                Files.createDirectory(badDir);
                if (Files.getFileAttributeView(badDir, java.nio.file.attribute.PosixFileAttributeView.class) != null) {
                    Files.setPosixFilePermissions(badDir, PosixFilePermissions.fromString("rwxr-xr-x"));
                    V1CertificateCustody badPermCustody = new V1CertificateCustody(badDir, backend, "bad-perm-item");
                    Expect.equal(badPermCustody.status(), V1CertificateCustody.StoreStatus.INSECURE_PERMISSIONS,
                            "status flags insecure directory permissions");
                    boolean badPermThrew = false;
                    try { badPermCustody.createExplicitly(gate, proj); } catch (V1CertificateCustody.CustodyException ignored) { badPermThrew = true; }
                    Expect.isTrue(badPermThrew, "createExplicitly refuses insecure directory");
                }

                // Custody CA refuses direct key export, disposes cleanly, and surfaces delete failure
                Path goodDir = temp.resolve("good-ca");
                V1CertificateCustody good = new V1CertificateCustody(goodDir, backend, "good-item");
                CertificateAuthority ca = good.createExplicitly(gate, proj);
                expectSecurity(() -> ca.caKeyDer(), "custody CA refuses caKeyDer()");
                expectSecurity(() -> ca.storeBytes("pw".toCharArray()), "custody CA refuses storeBytes()");

                ca.dispose();
                Expect.isTrue(ca.isDisposed(), "CA marked disposed");
                boolean useAfterDispose = false;
                try { ca.contextFor("127.0.0.1"); } catch (IllegalStateException ignored) { useAfterDispose = true; }
                Expect.isTrue(useAfterDispose, "disposed CA refuses contextFor()");

                // Secret deletion failure on destroyExplicitly surfaces CustodyException
                SecretBackend failingDelete = new SecretBackend() {
                    @Override public StoreResult store(String id, String l, String u, String s) { return new StoreResult(Status.OK, "ok"); }
                    @Override public LookupResult lookup(String id) { return new LookupResult(Status.MISSING, null, "missing"); }
                    @Override public StoreResult delete(String id) { return new StoreResult(Status.LOCKED, "keyring-locked"); }
                };
                V1CertificateCustody failDelCustody = new V1CertificateCustody(goodDir, failingDelete, "good-item");
                boolean delThrew = false;
                try { failDelCustody.destroyExplicitly(gate, proj); }
                catch (V1CertificateCustody.CustodyException ce) { delThrew = ce.backendStatus() == SecretBackend.Status.LOCKED; }
                Expect.isTrue(delThrew, "destroyExplicitly surfaces SecretBackend delete failure");
            } catch (Exception e) {
                throw new RuntimeException(e);
            } finally {
                resetStaticStrictModes();
                deleteTree(temp);
            }
        });

        // --- RV-07: Mandatory executable digest, symlink rejection, and FedoraSecretService invocation boundary ---
        Harness.test("RV-07 mandatory 64-char executable digest and strict FedoraSecretService invocation boundary", () -> {
            FedoraSecretService.setStrictProvenanceRequired(true);
            try {
                // Use the test shell when launched by test.sh. A bundled JDK is
                // deliberately outside the allowed paths. Only the mock invoker runs.
                String launcher = java.io.File.separatorChar == '\\' ? "java.exe" : "java";
                String shell = System.getProperty("opensuite.test.shell");
                Path realBin = (shell == null ? Path.of(System.getProperty("java.home"), "bin", launcher)
                        : Path.of(shell)).toRealPath();
                Path symBin = Path.of("/usr/bin/javac");
                // Missing/blank/malformed digest refused
                expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(realBin, null, Set.of(realBin.getParent())),
                        "null digest rejected");
                expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(realBin, "", Set.of(realBin.getParent())),
                        "blank digest rejected");
                expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(realBin, "abcd", Set.of(realBin.getParent())),
                        "short digest rejected");
                expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(realBin, "0".repeat(64), Set.of(realBin.getParent())),
                        "wrong digest rejected");
                if (Files.isSymbolicLink(symBin)) {
                    expectSecurity(() -> V1ExecutablePolicy.resolvePinnedExecutable(symBin, "a".repeat(64), Set.of(symBin.getParent())),
                            "symlinked executable rejected");
                }

                // Unpinned FedoraSecretService refused in strict mode without invoking runner
                FedoraSecretService unpinned = new FedoraSecretService();
                SecretBackend.LookupResult unpinnedRes = unpinned.lookup("v1-ca-item");
                Expect.equal(unpinnedRes.status(), SecretBackend.Status.UNAVAILABLE, "unpinned lookup fails closed in strict mode");
                boolean supported = !opensuite.core.Os.MAC && !opensuite.core.Os.WINDOWS;
                Expect.isTrue(unpinnedRes.detail().contains(supported ? "Unpinned FedoraSecretService" : "Linux only"),
                        "unpinned lookup explains why the service is unavailable");

                // Wrong-digest pinned service never invokes runner
                AtomicInteger runnerCalls = new AtomicInteger();
                FedoraSecretService badPinned = V1ExecutablePolicy.createPinnedSecretService(
                        realBin, "0".repeat(64), Set.of(realBin.getParent()),
                        (cmd, stdin, timeout) -> {
                            runnerCalls.incrementAndGet();
                            return new FedoraSecretService.InvokerResult(0, "should-not-run", "", false);
                        });
                SecretBackend.LookupResult badRes = badPinned.lookup("v1-ca-item");
                Expect.equal(badRes.status(), SecretBackend.Status.UNAVAILABLE, "wrong-digest pinned lookup fails closed");
                Expect.equal(runnerCalls.get(), 0, "ExecInvoker never called on failed provenance check");

                // Exact-digest non-symlink pinned service invokes mock ExecInvoker (no real secret-tool run)
                String realHash = V1ExecutablePolicy.sha256Hex(realBin);
                Expect.equal(V1ExecutablePolicy.resolvePinnedExecutable(realBin, realHash, Set.of(realBin.getParent())),
                        realBin, "real executable accepted with matching digest");
                FedoraSecretService goodPinned = V1ExecutablePolicy.createPinnedSecretService(
                        realBin, realHash, Set.of(realBin.getParent()),
                        (cmd, stdin, timeout) -> {
                            runnerCalls.incrementAndGet();
                            return new FedoraSecretService.InvokerResult(0, "mock-secret-value\n", "", false);
                        });
                SecretBackend.LookupResult okRes = goodPinned.lookup("v1-ca-item");
                if (!supported) {
                    Expect.equal(okRes.status(), SecretBackend.Status.UNAVAILABLE, "Linux backend unavailable on this OS");
                    Expect.equal(runnerCalls.get(), 0, "no invocation on an unsupported OS");
                    return;
                }
                Expect.isTrue(okRes.ok(), "exact-digest pinned lookup succeeds with mock ExecInvoker");
                Expect.equal(okRes.secret(), "mock-secret-value", "mock secret returned");
                Expect.equal(runnerCalls.get(), 1, "ExecInvoker called once after provenance passed");
            } catch (IOException e) {
                throw new RuntimeException(e);
            } finally {
                resetStaticStrictModes();
            }
        });

        // --- Section 5 & RV-01: Scope overlay semantics + V1WorkbenchWindow lockdown verification ---
        Harness.test("Scope V1 overlay preserves fail-closed semantics and V1WorkbenchWindow activates strict lockdown", () -> {
            Scope scope = new Scope();
            HttpService allowed = new HttpService("127.0.0.1", 48171, false);
            HttpService other = new HttpService("127.0.0.1", 48199, false);
            Expect.isFalse(scope.evaluate(Scope.Operation.DROP_GATE, allowed, "/").allowed(), "empty scope fails closed");
            scope.includeSite(allowed);
            Expect.isTrue(scope.evaluate(Scope.Operation.DROP_GATE, allowed, "/catalog").allowed(), "included site allowed");
            Expect.isFalse(scope.evaluate(Scope.Operation.DROP_GATE, other, "/").allowed(), "unincluded site refused");
            scope.excludeUrl(allowed, "/admin", false);
            Expect.isFalse(scope.evaluate(Scope.Operation.DROP_GATE, allowed, "/admin").allowed(), "exclude rule overrides include");

            Settings s = new Settings();
            V1ConsentGate gate = new V1ConsentGate();
            V1WorkbenchWindow[] ref = new V1WorkbenchWindow[1];
            try {
                onEdt(() -> ref[0] = V1WorkbenchWindow.openInert(gate, s, null, List.of(), null, null));
                Expect.isTrue(NetworkConfig.isStrictMandatoryTls(), "openInert enabled strict mandatory TLS");
                Expect.isTrue(HttpClient.isStrictFailClosedMode(), "openInert enabled strict fail-closed HttpClient");
                Expect.isTrue(CertificateAuthority.isStrictCustodyOnly(), "openInert enabled strict custody-only CA");
                Expect.isTrue(FedoraSecretService.isStrictProvenanceRequired(), "openInert enabled strict executable provenance");
                Expect.equal(gate.state(), V1ConsentGate.State.APP_OPEN_INERT, "workbench remains inert at startup");
            } finally {
                onEdt(() -> {
                    SettingsWindow.closeActiveWindow();
                    if (ref[0] != null) ref[0].disposeInert();
                });
                resetStaticStrictModes();
            }
        });
    }

    private static void resetStaticStrictModes() {
        HttpClient.setGate(null);
        HttpClient.setStrictFailClosedMode(false);
        NetworkConfig.setStrictMandatoryTls(false);
        NetworkConfig.bind(null);
        CertificateAuthority.setStrictCustodyOnly(false);
        FedoraSecretService.setStrictProvenanceRequired(false);
    }

    private static void expectSecurity(ThrowingRunnable r, String msg) {
        boolean threw = false;
        try { r.run(); } catch (SecurityException se) { threw = true; }
        catch (Exception e) { throw new AssertionError(msg + " threw unexpected " + e, e); }
        Expect.isTrue(threw, msg);
    }

    @FunctionalInterface private interface ThrowingRunnable { void run() throws Exception; }

    private static Path createTempDir(String prefix) {
        try { return Files.createTempDirectory(prefix); }
        catch (IOException e) { throw new RuntimeException(e); }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ignored) {}
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) {
            if (e.getCause() != null) e.getCause().printStackTrace(System.err);
            throw new RuntimeException(e);
        }
    }
}
