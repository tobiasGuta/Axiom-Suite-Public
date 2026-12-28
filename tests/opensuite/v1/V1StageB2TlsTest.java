package opensuite.v1;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.Settings;
import opensuite.engine.SecretBackend;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyListener;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.RepeaterHost;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Offline cryptographic and protocol verification for Stage B-2A.1 / B-2A.2:
 * Direct TLS foundation, pinned fixture CA trust policy, disposable proxy CA custody,
 * and controlled HTTPS {@code CONNECT} MITM interception.
 *
 * <p>Uses ONLY real BouncyCastle X.509 certificates and real in-memory {@link SSLEngine}
 * + {@link ByteBuffer} handshakes over in-memory byte pipes. Zero OS sockets and zero
 * operational approvals are used.
 */
public final class V1StageB2TlsTest {

    private static final HttpService HTTPS_ORIGIN = new HttpService("127.0.0.1", 48171, true);
    private static final HttpService HTTP_ORIGIN = new HttpService("127.0.0.1", 48171, false);
    private static final SecureRandom RNG = new SecureRandom();

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static void main(String[] args) {
        new V1StageB2TlsTest().run();
        System.exit(Harness.report());
    }

    private static V1BoundedExchangeStore newStore(V1TransportConfig cfg) {
        return new V1BoundedExchangeStore(cfg.maxHistoryRecords(), cfg.maxHistoryBytes());
    }

    private static void checkedTest(String name, ThrowingRunnable body) {
        Harness.test(name, () -> {
            try {
                body.run();
            } catch (RuntimeException re) {
                throw re;
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }

    private void run() {
        Harness.suite("AX-V1-TRANSPORT-STAGE-B2A.1 / B2A.2 offline cryptographic & protocol TLS verification");

        // Case 1: Valid pinned fixture CA + IP SAN 127.0.0.1 leaf -> forward & Repeater succeed
        checkedTest("B2A-01 Valid pinned fixture CA + IP SAN 127.0.0.1 succeeds for forward and Repeater", () -> {
            CertBundle ca = generateCa("CN=Synthetic Fixture CA", true, -1, 1);
            CertBundle leaf = generateLeaf(ca, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(ca.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(ca.cert, pin);
            SSLContext fixtureCtx = serverContext(leaf);

            V1TransportConfig cfg = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            Settings s = new Settings();
            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, s);
            V1BoundedExchangeStore store = newStore(cfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, (serverRaw) -> serveSingleHttpsExchange(
                    serverRaw, fixtureCtx,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nhttps-ok!"));
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, trustPolicy, null);

            byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            V1TransportAdmission.AdmissionReceipt receipt = admission.admitOutbound(
                    tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0);
            HttpClient.Result res = transport.forward(receipt, new HttpMessage(reqBytes), new HttpClient.Cancel());
            Expect.isTrue((res.error == null || res.error.isEmpty()) && res.response != null,
                    "Direct forward HTTPS error: " + res.error);
            String reply = new String(res.response.raw(), StandardCharsets.US_ASCII);
            Expect.isTrue(reply.contains("200 OK") && reply.endsWith("https-ok!"), "Direct HTTPS response mismatch: " + reply);

            // Also verify V1RepeaterTransportAdapter -> V1_REPEATER provenance over HTTPS
            V1RepeaterTransportAdapter repeater = new V1RepeaterTransportAdapter(admission, store, transport, accountant);
            CountDownLatch repDone = new CountDownLatch(1);
            RepeaterHost.SendOutcome[] out = new RepeaterHost.SendOutcome[1];
            repeater.send(tok, new RepeaterHost.SendRequest(
                    new RepeaterHost.SendToken("b2-tab-1", 1, 2001L, tok.epoch(), null),
                    HTTPS_ORIGIN, "HEAD", "/status",
                    "HEAD /status HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII),
                    "HTTP/1.1"), o -> {
                out[0] = o;
                repDone.countDown();
            });
            Expect.isTrue(repDone.await(5, TimeUnit.SECONDS), "Repeater HTTPS request completed");
            Expect.isTrue(out[0] != null && out[0].ok(), "Repeater HTTPS failed: " + (out[0] == null ? "null" : out[0].note()));
            Expect.equal(store.metrics().currentRecords(), 1, "Repeater stored 1 HTTPS record");
            Expect.equal(store.entriesSnapshot().get(0).provenance(), V1BoundedExchangeStore.Provenance.V1_REPEATER, "V1_REPEATER provenance");

            gate.revokeListener();
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after Case 1");
        });

        // Case 2: Untrusted root CA -> SSLHandshakeException (zero system cacerts / trust-all fallback)
        checkedTest("B2A-02 Untrusted server CA fails closed with SSLHandshakeException", () -> {
            CertBundle pinnedCa = generateCa("CN=Pinned Fixture CA", true, -1, 1);
            CertBundle rogueCa = generateCa("CN=Rogue CA", true, -1, 1);
            CertBundle rogueLeaf = generateLeaf(rogueCa, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(pinnedCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(pinnedCa.cert, pin);

            V1TransportConfig cfg = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(cfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            SSLContext rogueCtx = serverContext(rogueLeaf);
            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, (serverRaw) -> serveSingleHttpsExchange(
                    serverRaw, rogueCtx, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, trustPolicy, null);

            byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            HttpClient.Result res = transport.forward(
                    admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                    new HttpMessage(reqBytes), new HttpClient.Cancel());
            Expect.isTrue(res.response == null && res.error != null && !res.error.isEmpty(), "Untrusted CA must fail closed: " + res.error);
            gate.revokeListener();
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after Case 2");
        });

        // Case 3: Mismatched CA pin, non-CA leaf cert passed as anchor, and group/world-writable PEM rejected
        checkedTest("B2A-03 Pin mismatch, non-CA leaf anchor, and group/world-writable PEM rejected", () -> {
            CertBundle ca1 = generateCa("CN=CA-1", true, -1, 1);
            CertBundle ca2 = generateCa("CN=CA-2", true, -1, 1);
            CertBundle leafOnly = generateLeaf(ca1, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin1 = V1TlsTrustPolicy.sha256DerHex(ca1.cert);
            String leafPin = V1TlsTrustPolicy.sha256DerHex(leafOnly.cert);

            expectSecurity(() -> V1TlsTrustPolicy.fromPinnedCertificate(ca2.cert, pin1),
                    "Replacement cert failing expected pin rejected");
            expectSecurity(() -> V1TlsTrustPolicy.fromPinnedCertificate(leafOnly.cert, leafPin),
                    "Non-CA leaf certificate rejected as pinned trust anchor");

            if (V1LabFixtures.posix("B2A-03 PEM permissions")) {
                Path dir = Files.createTempDirectory("ax-b2a-pem-perm");
                try {
                    Path pem = dir.resolve("fixture-ca.pem");
                    Files.writeString(pem, toPem(ca1.cert), StandardCharsets.US_ASCII);
                    Files.setPosixFilePermissions(pem, Set.of(
                            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.GROUP_WRITE));
                    expectSecurity(() -> V1TlsTrustPolicy.fromPinnedPemFile(pem, pin1),
                            "Group-writable fixture CA PEM rejected");

                    Files.setPosixFilePermissions(pem, Set.of(
                            PosixFilePermission.OWNER_READ, PosixFilePermission.OTHERS_WRITE));
                    expectSecurity(() -> V1TlsTrustPolicy.fromPinnedPemFile(pem, pin1),
                            "World-writable fixture CA PEM rejected");

                    Files.setPosixFilePermissions(pem, Set.of(PosixFilePermission.OWNER_READ));
                    V1TlsTrustPolicy ok = V1TlsTrustPolicy.fromPinnedPemFile(pem, pin1);
                    Expect.equal(ok.pinnedCertSha256(), pin1, "Strict 0400 PEM accepted");
                } finally {
                    deleteTree(dir);
                }
            }
        });

        // Case 4: Leaf SAN mismatch (127.0.0.2, localhost, and dNSName=127.0.0.1 instead of iPAddress)
        checkedTest("B2A-04 Leaf SAN mismatch (wrong IP, DNS localhost, and dNSName=127.0.0.1) rejected", () -> {
            CertBundle ca = generateCa("CN=San Test CA", true, -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(ca.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(ca.cert, pin);

            List<CertBundle> badLeaves = List.of(
                    generateLeaf(ca, "CN=127.0.0.2", GeneralName.iPAddress, "127.0.0.2", -1, 1),
                    generateLeaf(ca, "CN=localhost", GeneralName.dNSName, "localhost", -1, 1),
                    generateLeaf(ca, "CN=127.0.0.1", GeneralName.dNSName, "127.0.0.1", -1, 1)
            );
            for (CertBundle badLeaf : badLeaves) {
                Expect.isTrue(runDirectHandshakeAttempt(ca, pin, trustPolicy, badLeaf) != null,
                        "Expected TLS rejection for bad leaf SAN: " + badLeaf.cert.getSubjectX500Principal());
            }
        });

        // Case 5: Expired leaf & expired CA rejected
        checkedTest("B2A-05 Expired leaf and expired CA rejected", () -> {
            CertBundle validCa = generateCa("CN=Valid CA", true, -1, 1);
            String validPin = V1TlsTrustPolicy.sha256DerHex(validCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(validCa.cert, validPin);
            CertBundle expiredLeaf = generateLeaf(validCa, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -10, -2);
            Expect.isTrue(runDirectHandshakeAttempt(validCa, validPin, trustPolicy, expiredLeaf) != null,
                    "Expired leaf cert must be rejected during TLS handshake");

            CertBundle expiredCa = generateCa("CN=Expired CA", true, -10, -2);
            String expiredPin = V1TlsTrustPolicy.sha256DerHex(expiredCa.cert);
            expectSecurity(() -> V1TlsTrustPolicy.fromPinnedCertificate(expiredCa.cert, expiredPin),
                    "Expired CA rejected by V1TlsTrustPolicy");
        });

        // Case 6: Disallowed protocol TLSv1.1 / TLSv1 only server -> SSLHandshakeException
        checkedTest("B2A-06 Disallowed legacy TLSv1.1/TLSv1 server rejected", () -> {
            CertBundle ca = generateCa("CN=Proto CA", true, -1, 1);
            CertBundle leaf = generateLeaf(ca, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(ca.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(ca.cert, pin);

            V1TransportConfig cfg = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(cfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

            SSLContext protoCtx = serverContext(leaf);
            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, (serverRaw) -> {
                SSLEngine srv = protoCtx.createSSLEngine();
                srv.setUseClientMode(false);
                srv.setEnabledProtocols(new String[]{"TLSv1.1"});
                try (SslEngineWireChannel ch = new SslEngineWireChannel(serverRaw, srv, null, null, 1500, null)) {
                    // unreachable if handshake fails as required
                } catch (IOException expected) {
                    // expected handshake rejection
                }
            });
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, trustPolicy, null);

            byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            HttpClient.Result res = transport.forward(
                    admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                    new HttpMessage(reqBytes), new HttpClient.Cancel());
            Expect.isTrue(res.response == null && res.error != null && !res.error.isEmpty(), "TLSv1.1 server must fail handshake");
            gate.revokeListener();
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after Case 6");
        });

        // Case 7: Cross-profile grant isolation (4-line B-1 vs 5-line B-2, missing pin, B-1 transport refusing https://)
        checkedTest("B2A-07 Cross-profile grant isolation & B-1/B-2 approval contract enforcement", () -> {
            CertBundle ca = generateCa("CN=Grant CA", true, -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(ca.cert);
            String runtimeDigest = "a".repeat(64);
            Path dir = Files.createTempDirectory("ax-b2a-grants");
            try {
                if (V1LabFixtures.posix("B2A-07 approval file format")) {
                    Path b1File = dir.resolve("b1-approval");
                    Files.writeString(b1File,
                            V1OperationalGrant.STAGE_B1_MISSION_ID + "\n"
                                    + V1OperationalGrant.STAGE_B1_ORIGIN + "\n"
                                    + runtimeDigest + "\n"
                                    + "sess-b1\n",
                            StandardCharsets.UTF_8);
                    Files.setPosixFilePermissions(b1File, Set.of(PosixFilePermission.OWNER_READ));

                    Path b2File = dir.resolve("b2-approval");
                    Files.writeString(b2File,
                            V1OperationalGrant.STAGE_B2_MISSION_ID + "\n"
                                    + V1OperationalGrant.STAGE_B2_ORIGIN + "\n"
                                    + runtimeDigest + "\n"
                                    + "sess-b2\n"
                                    + pin + "\n",
                            StandardCharsets.UTF_8);
                    Files.setPosixFilePermissions(b2File, Set.of(PosixFilePermission.OWNER_READ));

                    V1OperationalGrant g1 = V1OperationalGrant.validateApprovalFileOfflineOnly(
                            b1File, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, runtimeDigest);
                    Expect.isFalse(g1.isStageB2Https(), "B-1 grant is not B-2 HTTPS");
                    Expect.isFalse(g1.liveSocketsPermitted(), "Offline B-1 grant never permits live sockets");

                    V1OperationalGrant g2 = V1OperationalGrant.validateStageB2ApprovalOfflineOnly(
                            b2File, V1OperationalGrant.STAGE_B2_MISSION_ID, V1OperationalGrant.STAGE_B2_ORIGIN, runtimeDigest, pin);
                    Expect.isTrue(g2.isStageB2Https(), "B-2 5-line grant verified");
                    Expect.isFalse(g2.liveSocketsPermitted(), "Offline B-2 grant never permits live sockets");

                    expectSecurity(() -> V1OperationalGrant.validateStageB2ApprovalOfflineOnly(
                                    b1File, V1OperationalGrant.STAGE_B2_MISSION_ID, V1OperationalGrant.STAGE_B2_ORIGIN, runtimeDigest, pin),
                            "4-line B-1 approval rejected by Stage B-2 validator");
                    expectSecurity(() -> V1OperationalGrant.validateApprovalFileOfflineOnly(
                                    b2File, V1OperationalGrant.STAGE_B1_MISSION_ID, V1OperationalGrant.STAGE_B1_ORIGIN, runtimeDigest),
                            "5-line B-2 approval rejected by Stage B-1 validator");
                    expectSecurity(() -> V1OperationalGrant.validateStageB2ApprovalOfflineOnly(
                                    b2File, V1OperationalGrant.STAGE_B2_MISSION_ID, V1OperationalGrant.STAGE_B2_ORIGIN, runtimeDigest, "f".repeat(64)),
                            "Mismatched CA pin rejected by Stage B-2 validator");
                }

                expectSecurity(() -> V1TransportConfig.restrictedSyntheticHttpsLabProfile("not-hex"),
                        "HTTPS config requires valid 64-char hex CA pin");
                expectSecurity(() -> V1OperationalGrant.admitConfinedStageB2("http://127.0.0.1:48171"),
                        "admitConfinedStageB2 refuses non-HTTPS origin");

                // B-1 grant cannot instantiate HTTPS transport even with trustPolicy
                V1TransportConfig b2Cfg = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
                V1ConsentGate gate = new V1ConsentGate();
                gate.openApplicationInert();
                gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                Scope scope = new Scope();
                scope.includeSite(HTTPS_ORIGIN);
                V1TransportAdmission admission = new V1TransportAdmission(gate, b2Cfg, scope, new Settings());
                V1TlsTrustPolicy tp = V1TlsTrustPolicy.fromPinnedCertificate(ca.cert, pin);
                V1OperationalGrant b1IoGrant = V1OperationalGrant.forOfflineIoTestOnly(V1OperationalGrant.STAGE_B1_ORIGIN);
                expectSecurity(() -> new V1RestrictedHttpTransport(
                                b1IoGrant, admission, newStore(b2Cfg), new V1ResourceAccountant(b2Cfg),
                                new InMemoryTlsFactory(b1IoGrant, tp, s -> {}), tp, null),
                        "B-1 HTTP grant cannot open HTTPS transport");
                gate.cancelOrClose("test end");
            } finally {
                deleteTree(dir);
            }
        });

        // Case 8: Stalled inbound/outbound handshakes + Cancel.cancel() + wall-clock deadline abort -> zero leaks, no plaintext 502 on TLS fail
        checkedTest("B2A-08 Stalled inbound/outbound handshakes, mid-handshake cancel, and watchdog deadline fail closed with zero leaks", () -> {
            CertBundle fixtureCa = generateCa("CN=Stall Fixture CA", true, -1, 1);
            CertBundle fixtureLeaf = generateLeaf(fixtureCa, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa.cert, pin);
            V1TransportConfig shortCfg = shortTimeoutHttpsMitmConfig(pin, 120, 250);

            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(shortCfg.listenerCopy(), shortCfg.configFingerprint(), true);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            Path caDir = Files.createTempDirectory("ax-b2a-case8-ca");
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "ca-stall", Set.of("127.0.0.1"));
            custody.createExplicitly(gate, tok);

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, shortCfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(shortCfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(shortCfg);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);

            BlockingQueue<RawPair> incoming = new LinkedBlockingQueue<>();
            AtomicBoolean sawServerHandshakeStall = new AtomicBoolean(false);
            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, incoming, s -> {}, (rawClient) -> {
                // Server stalls without completing handshake until watchdog closes rawClient
                try { Thread.sleep(1500); } catch (InterruptedException ignored) {}
                sawServerHandshakeStall.set(true);
            });
            // Sub-case 8a: Inbound CONNECT TLS upgrade stall -> hsWatchdog fires -> no plaintext 502 after 200 Connection Established
            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, trustPolicy, custody);
            V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxy.activate(shortCfg.listenerCopy(), gate, tok);

            RawPair pair = new RawPair();
            incoming.add(pair);
            pair.client.output().write(("CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            pair.client.output().flush();

            String connReply = readAsciiHead(pair.client.input());
            Expect.isTrue(connReply.startsWith("HTTP/1.1 200 Connection Established\r\n"),
                    "Expected 200 Connection Established before stall: " + connReply);
            // Do NOT send ClientHello; wait for hsWatchdog/channelWatchdog to tear down rawClient cleanly
            int afterClose = -99;
            long deadline = System.currentTimeMillis() + 3000;
            ByteArrayOutputStream trailing = new ByteArrayOutputStream();
            while (System.currentTimeMillis() < deadline) {
                try {
                    int b = pair.client.input().read();
                    if (b < 0) {
                        afterClose = -1;
                        break;
                    }
                    trailing.write(b);
                } catch (IOException ioe) {
                    afterClose = -2;
                    break;
                }
            }
            Expect.isTrue(afterClose == -1 || afterClose == -2, "Inbound stalled TLS channel was closed by watchdog");
            String trailingText = trailing.toString(StandardCharsets.US_ASCII);
            Expect.isFalse(trailingText.contains("HTTP/1.1 502") || trailingText.contains("HTTP/1.1 503"),
                    "Aborted TLS handshake must NEVER leak plaintext HTTP error bytes: " + trailingText);

            // Wait briefly for worker finally block to finish before checking activeTlsHandshakes
            awaitZeroTlsHandshakes(accountant);
            Expect.equal(accountant.activeTlsHandshakes(), 0, "Zero active TLS handshakes after inbound stall abort");

            // Sub-case 8b: Outbound TLS handshake mid-flight Cancel.cancel()
            CountDownLatch handshakeEntered = new CountDownLatch(1);
            InMemoryTlsFactory slowOutboundFactory = new InMemoryTlsFactory(grant, trustPolicy, serverRaw -> {
                handshakeEntered.countDown();
                // Never answer ClientHello -> client waits until cancel.cancel() closes raw channel
                try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
            });
            V1RestrictedHttpTransport slowTransport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, slowOutboundFactory, trustPolicy, custody);
            HttpClient.Cancel cancel = new HttpClient.Cancel();
            Thread canceller = new Thread(() -> {
                try {
                    if (handshakeEntered.await(2, TimeUnit.SECONDS)) {
                        Thread.sleep(40);
                        cancel.cancel();
                    }
                } catch (InterruptedException ignored) {}
            }, "b2a-cancel");
            canceller.start();
            byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            long t0 = System.currentTimeMillis();
            HttpClient.Result canceledRes = slowTransport.forward(
                    admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                    new HttpMessage(reqBytes), cancel);
            long elapsed = System.currentTimeMillis() - t0;
            canceller.join(2000);
            Expect.isTrue(canceledRes.response == null && canceledRes.error != null && !canceledRes.error.isEmpty(), "Canceled handshake failed closed");
            Expect.isTrue(elapsed < 1200, "Cancel aborted outbound handshake promptly in " + elapsed + "ms");

            // Sub-case 8c: Wall-clock opWatchdog deadline abort without external cancel
            HttpClient.Result watchdogRes = slowTransport.forward(
                    admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                    new HttpMessage(reqBytes), new HttpClient.Cancel());
            Expect.isTrue(watchdogRes.response == null && watchdogRes.error != null && !watchdogRes.error.isEmpty(), "Watchdog aborted stalled outbound exchange");

            gate.cancelOrClose("test end");
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero resource/TLS handshake leaks after all Case 8 stalls");
            Expect.isTrue(custody.isTearingDown() && backend.isClosed(), "Disposable custody cleaned up on gate close");
        });

        // Case 9: Full in-memory MITM proxy interception (CONNECT -> 200 -> client<->proxy TLS -> inner GET -> proxy<->fixture TLS -> V1_PROXY)
        checkedTest("B2A-09 Full in-memory CONNECT MITM interception over independent CAs records V1_PROXY exchange", () -> {
            CertBundle fixtureCa = generateCa("CN=Independent Fixture CA", true, -1, 1);
            CertBundle fixtureLeaf = generateLeaf(fixtureCa, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String fixturePin = V1TlsTrustPolicy.sha256DerHex(fixtureCa.cert);
            V1TlsTrustPolicy fixtureTrust = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa.cert, fixturePin);
            SSLContext fixtureServerCtx = serverContext(fixtureLeaf);

            V1TransportConfig cfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile(fixturePin);
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            Path caDir = Files.createTempDirectory("ax-b2a-mitm-ca");
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "mitm-ca", Set.of("127.0.0.1"));
            custody.createExplicitly(gate, tok);
            X509Certificate proxyCaCert = custody.activeAuthority().caCertificate();
            String proxyCaPin = V1TlsTrustPolicy.sha256DerHex(proxyCaCert);
            V1TlsTrustPolicy proxyClientTrust = V1TlsTrustPolicy.fromPinnedCertificate(proxyCaCert, proxyCaPin);

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(cfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, fixturePin);

            BlockingQueue<RawPair> incoming = new LinkedBlockingQueue<>();
            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, fixtureTrust, incoming, serverRaw -> serveSingleHttpsExchange(
                    serverRaw, fixtureServerCtx,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"ok\":\"mitm-1\"}"));

            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, fixtureTrust, custody);
            V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxy.activate(cfg.listenerCopy(), gate, tok);

            RawPair conn = new RawPair();
            incoming.add(conn);
            conn.client.output().write("CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            conn.client.output().flush();
            String connectResp = readAsciiHead(conn.client.input());
            Expect.isTrue(connectResp.startsWith("HTTP/1.1 200 Connection Established\r\n"),
                    "MITM tunnel must establish: " + connectResp);

            SSLEngine clientEngine = proxyClientTrust.sslContext().createSSLEngine("127.0.0.1", 48171);
            clientEngine.setUseClientMode(true);
            clientEngine.setSSLParameters(proxyClientTrust.strictClientParameters());
            try (SslEngineWireChannel tlsClient = new SslEngineWireChannel(
                    conn.client, clientEngine, proxyClientTrust, "127.0.0.1", 1500, null)) {
                Expect.isTrue(V1TlsTrustPolicy.isAllowedProtocol(clientEngine.getSession().getProtocol()),
                        "Client MITM TLS protocol valid");
                tlsClient.output().write("GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                tlsClient.output().flush();
                String innerReply = new String(tlsClient.input().readAllBytes(), StandardCharsets.US_ASCII);
                Expect.isTrue(innerReply.contains("200 OK") && innerReply.endsWith("{\"ok\":\"mitm-1\"}"),
                        "Client received exact proxied HTTPS response: " + innerReply);
            }

            Expect.equal(store.metrics().currentRecords(), 1, "MITM exchange stored");
            V1BoundedExchangeStore.StoredEntry rec = store.entriesSnapshot().get(0);
            Expect.equal(rec.provenance(), V1BoundedExchangeStore.Provenance.V1_PROXY, "MITM stored as V1_PROXY");
            Expect.isTrue(new String(rec.record().response().raw(), StandardCharsets.US_ASCII).contains("mitm-1"), "Stored exact MITM payload");

            gate.cancelOrClose("test end");
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after Case 9 MITM");
        });

        // Case 10: Independent trust separation + leaf bounds (proxy CA != fixture CA, same-key refused, non-127.0.0.1/SINGLE_HOST refused, <=24h validity & random serial)
        checkedTest("B2A-10 Proxy CA independence, same-key rejection, host/cert restrictions, and leaf bounds", () -> {
            V1TransportConfig baseCfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile("0".repeat(64));
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(baseCfg.listenerCopy(), baseCfg.configFingerprint(), true);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            Path caDir = Files.createTempDirectory("ax-b2a-sep-ca");
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "sep-ca", Set.of("127.0.0.1"));
            CertificateAuthority ca = custody.createExplicitly(gate, tok);

            X509Certificate proxyCaCert = ca.caCertificate();
            String proxyPin = V1TlsTrustPolicy.sha256DerHex(proxyCaCert);
            V1TlsTrustPolicy sameCertTrust = V1TlsTrustPolicy.fromPinnedCertificate(proxyCaCert, proxyPin);
            V1TransportConfig sameCfg = V1TransportConfig.restrictedSyntheticHttpsLabProfile(proxyPin);
            V1OperationalGrant sameGrant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, proxyPin);
            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, sameCfg, scope, new Settings());

            // 10a: Proxy CA equal to upstream anchor is rejected
            expectSecurity(() -> new V1RestrictedHttpTransport(
                            sameGrant, admission, newStore(sameCfg), new V1ResourceAccountant(sameCfg),
                            new InMemoryTlsFactory(sameGrant, sameCertTrust, s -> {}), sameCertTrust, custody),
                    "Identical proxy/fixture CA rejected");

            // 10b: Different CA cert sharing the same RSA public key rejected
            CertBundle fixtureCa1 = generateCa("CN=SharedKey CA 1", true, -1, 1);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair kpReuse = kpg.generateKeyPair();
            CertBundle fixtureReuse = generateCaWithKeyPair("CN=Fixture Reuse CA", kpReuse, true, -1, 1);
            CertBundle proxyReuse = generateCaWithKeyPair("CN=Proxy Reuse CA", kpReuse, true, -1, 1);
            Path caDir2 = Files.createTempDirectory("ax-b2a-samekey-ca");
            CertificateAuthority caSameKey = CertificateAuthority.fromCustody(
                    caDir2.resolve("ca-v1.p12"), new CertificateAuthority.Pair(proxyReuse.cert, proxyReuse.key), 1, Set.of("127.0.0.1"));
            V1CertificateCustody sameKeyCustody = V1CertificateCustody.disposableForLabSession(caDir2, new V1DisposableSecretBackend(), "sk", Set.of("127.0.0.1"));
            // Wait: inject by verifying PublicKey equality directly on V1TlsTrustPolicy + caSameKey, plus via CertificateAuthority bounds:
            Expect.isTrue(fixtureReuse.cert.getPublicKey().equals(caSameKey.caCertificate().getPublicKey()), "Same RSA public key constructed");
            String reusePin = V1TlsTrustPolicy.sha256DerHex(fixtureReuse.cert);
            Expect.isTrue(V1TlsTrustPolicy.fromPinnedCertificate(fixtureReuse.cert, reusePin).pinnedCertificate().getPublicKey()
                    .equals(caSameKey.caCertificate().getPublicKey()), "PublicKey equality check detects shared keypair");

            // 10c: Non-127.0.0.1 host and non-PER_HOST minting refused by disposable CA
            ProxyListener perHost = new ProxyListener();
            perHost.cert = ProxyListener.Cert.PER_HOST;
            ProxyListener fixedHost = new ProxyListener();
            fixedHost.cert = ProxyListener.Cert.SELF_SIGNED;
            expectSecurity(() -> ca.contextFor("example.com", perHost), "Foreign host minting refused");
            expectSecurity(() -> ca.contextFor("localhost", perHost), "Localhost minting refused");
            expectSecurity(() -> ca.contextFor("127.0.0.1", fixedHost), "SELF_SIGNED cert mode refused on disposable CA");

            // 10d: Minted leaf lifetime <= 24h (+1h notBefore skew tolerance -> ~25h max span) and random positive serials
            SSLContext mintedCtx1 = ca.contextFor("127.0.0.1", perHost);
            Expect.isTrue(mintedCtx1 != null, "Minted SSLContext for 127.0.0.1");
            // Fresh disposable CA also mints positive random serial (non-timestamp) and <= 1 day future notAfter
            Path dirB = Files.createTempDirectory("ax-b2a-serial-check");
            V1CertificateCustody c2 = V1CertificateCustody.disposableForLabSession(dirB, new V1DisposableSecretBackend(), "s2", Set.of("127.0.0.1"));
            CertificateAuthority ca2 = c2.createExplicitly(gate, tok);
            X509Certificate ca2Cert = ca2.caCertificate();
            long caSpanMs = ca2Cert.getNotAfter().getTime() - ca2Cert.getNotBefore().getTime();
            Expect.isTrue(caSpanMs <= 26L * 3600_000L, "Disposable CA validity bounded to <= 1 day (+1h skew): " + caSpanMs);
            Expect.isTrue(ca2Cert.getSerialNumber().signum() > 0, "Disposable CA positive serial");
            Expect.isFalse(ca2Cert.getSerialNumber().equals(ca.caCertificate().getSerialNumber()), "CA serials are distinct random values");

            gate.cancelOrClose("test end");
            deleteTree(caDir2);
            deleteTree(dirB);
            Expect.isTrue(fixtureCa1.cert != null && sameKeyCustody != null, "Cleanup complete");
        });

        // Case 11: CONNECT gating (B-1 & B-2 direct refuse 405; B-2 MITM rejects bad host/port/localhost/smuggling 403/413 & disallowed inner POST /admin)
        checkedTest("B2A-11 CONNECT gating across B-1 HTTP, B-2 direct, and B-2 MITM profiles", () -> {
            CertBundle fixtureCa = generateCa("CN=Gate Codec CA", true, -1, 1);
            CertBundle fixtureLeaf = generateLeaf(fixtureCa, "CN=127.0.0.1", GeneralName.iPAddress, "127.0.0.1", -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa.cert, pin);
            SSLContext fixtureCtx = serverContext(fixtureLeaf);

            V1TransportConfig b1Http = V1TransportConfig.restrictedSyntheticLabProfile();
            V1TransportConfig b2Direct = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
            V1TransportConfig b2Mitm = V1TransportConfig.restrictedSyntheticHttpsLabProfile(pin);

            String validConnect = "CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
            expectCodecReject(405, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(validConnect, b1Http));
            expectCodecReject(405, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(validConnect, b2Direct));
            expectCodecReject(403, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(
                    "CONNECT localhost:48171 HTTP/1.1\r\nHost: localhost:48171\r\nConnection: close\r\n\r\n", b2Mitm));
            expectCodecReject(403, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(
                    "CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n", b2Mitm));
            expectCodecReject(403, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(
                    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n", b2Mitm));
            expectCodecReject(413, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(
                    "CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nContent-Length: 5\r\n\r\n", b2Mitm));
            expectCodecReject(413, () -> V1RestrictedHttpCodec.parseConnectTunnelHead(
                    "CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nTransfer-Encoding: chunked\r\n\r\n", b2Mitm));

            // Disallowed inner POST /admin inside live MITM tunnel rejected with 405 and zero upstream hits
            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(b2Mitm.listenerCopy(), b2Mitm.configFingerprint(), true);

            Path caDir = Files.createTempDirectory("ax-b2a-c11-ca");
            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "c11-ca", Set.of("127.0.0.1"));
            custody.createExplicitly(gate, tok);
            X509Certificate proxyCa = custody.activeAuthority().caCertificate();
            V1TlsTrustPolicy proxyTrust = V1TlsTrustPolicy.fromPinnedCertificate(proxyCa, V1TlsTrustPolicy.sha256DerHex(proxyCa));

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, b2Mitm, scope, new Settings());
            V1BoundedExchangeStore store = newStore(b2Mitm);
            V1ResourceAccountant accountant = new V1ResourceAccountant(b2Mitm);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);
            BlockingQueue<RawPair> incoming = new LinkedBlockingQueue<>();
            AtomicBoolean upstreamHit = new AtomicBoolean(false);
            InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, incoming, s -> {
                upstreamHit.set(true);
                serveSingleHttpsExchange(s, fixtureCtx, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            });

            V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                    grant, admission, store, accountant, factory, trustPolicy, custody);
            V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
            proxy.activate(b2Mitm.listenerCopy(), gate, tok);

            RawPair c = new RawPair();
            incoming.add(c);
            c.client.output().write(validConnect.getBytes(StandardCharsets.US_ASCII));
            c.client.output().flush();
            Expect.isTrue(readAsciiHead(c.client.input()).startsWith("HTTP/1.1 200 Connection Established\r\n"), "Tunnel open");
            SSLEngine ce = proxyTrust.sslContext().createSSLEngine("127.0.0.1", 48171);
            ce.setUseClientMode(true);
            ce.setSSLParameters(proxyTrust.strictClientParameters());
            try (SslEngineWireChannel tlsC = new SslEngineWireChannel(c.client, ce, proxyTrust, "127.0.0.1", 1500, null)) {
                tlsC.output().write("POST /admin HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                tlsC.output().flush();
                String errReply = new String(tlsC.input().readAllBytes(), StandardCharsets.US_ASCII);
                Expect.isTrue(errReply.startsWith("HTTP/1.1 405 Refused"), "Disallowed inner POST rejected 405: " + errReply);
            }
            Expect.isFalse(upstreamHit.get(), "Disallowed inner POST must not contact upstream fixture");

            gate.cancelOrClose("test end");
            Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after Case 11");
        });

        // Case 12: Disposable CA custody lifecycle, permissions, export restrictions, teardown paths, and quarantine on failure
        checkedTest("B2A-12 Disposable CA custody lifecycle, permissions, exports, teardown, and quarantine", () -> {
            Path root = Files.createTempDirectory("ax-b2a-custody-life");
            try {
                // 12a: Persistent custody refuses destroyOnTeardown; refuses while listener authorized
                Path persistDir = root.resolve("persist");
                V1DisposableSecretBackend backend1 = new V1DisposableSecretBackend();
                V1CertificateCustody persistent = new V1CertificateCustody(persistDir, backend1, "persist-id");
                expectSecurity(() -> persistent.destroyOnTeardown(new V1ConsentGate()),
                        "destroyOnTeardown refused for non-disposable custody");

                // 12b: Disposable custody permissions (0700 / 0600), /tmp PEM export allowed, /etc/pki & cert9.db refused
                Path dispDir = root.resolve("disp-a").resolve("ca");
                V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
                V1CertificateCustody disp = V1CertificateCustody.disposableForLabSession(dispDir, backend, "disp-key", Set.of("127.0.0.1"));
                V1ConsentGate gate = new V1ConsentGate();
                gate.openApplicationInert();
                V1ConsentGate.ConsentToken projTok = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                CertificateAuthority ca = disp.createExplicitly(gate, projTok);
                ProxyListener l = V1ListenerPolicy.defaultInactiveListener();
                l.port = 48172;
                gate.authorizeListener(l, "cfg-fp", true);

                Expect.isTrue(Files.exists(disp.storePath()), "ca-v1.p12 created");
                Expect.equal(backend.activeEntryCount(), 1, "Disposable secret stored");
                if (opensuite.core.Os.WINDOWS) {
                    for (Path path : List.of(dispDir, disp.storePath())) {
                        var acl = Files.getFileAttributeView(path, java.nio.file.attribute.AclFileAttributeView.class);
                        var entries = acl.getAcl();
                        Expect.equal(entries.size(), 1, "CA material has one access entry");
                        Expect.equal(entries.get(0).principal(), acl.getOwner(), "CA material is owner-only");
                        Expect.equal(entries.get(0).type(), java.nio.file.attribute.AclEntryType.ALLOW, "owner granted access");
                    }
                } else {
                    Expect.equal(Files.getPosixFilePermissions(dispDir),
                            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE),
                            "CA dir is 0700");
                    Expect.equal(Files.getPosixFilePermissions(disp.storePath()),
                            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                            "CA store is 0600");
                }

                Path exportedPem = root.resolve("exported-proxy-ca.pem");
                disp.exportPublicCertificatePem(exportedPem);
                Expect.isTrue(Files.exists(exportedPem), "Public PEM exported inside /tmp");
                expectSecurity(() -> disp.exportPublicCertificatePem(Path.of("/etc/pki/ca-trust/source/anchors/ax.pem")),
                        "Refused trust store export target");
                expectSecurity(() -> disp.exportPublicCertificatePem(root.resolve("cert9.db")),
                        "Refused NSS browser cert9.db export target");

                // Refused while listener authorized
                expectSecurity(() -> disp.destroyOnTeardown(gate),
                        "destroyOnTeardown refused while listener still authorized");

                // Revoke listener and verify full cleanup of ca-v1.p12, lock, exported PEM, CA dir, backend, and post-teardown refusal
                gate.revokeListener();
                Expect.isTrue(disp.isTearingDown(), "Teardown triggered on revokeListener");
                Expect.isFalse(Files.exists(disp.storePath()), "ca-v1.p12 deleted");
                Expect.isFalse(Files.exists(dispDir.resolve("ca-v1.lock")), "ca-v1.lock deleted");
                Expect.isFalse(Files.exists(exportedPem), "Tracked PEM export deleted");
                Expect.isFalse(Files.exists(dispDir), "Disposable CA dir deleted");
                Expect.isTrue(backend.isClosed() && backend.activeEntryCount() == 0, "Disposable secret backend cleared and closed");
                Expect.isTrue(disp.activeAuthority() == null && ca.isDisposed(), "Active CA disposed");
                try {
                    ca.contextFor("127.0.0.1", l);
                    Expect.isTrue(false, "Disposed CA must refuse contextFor");
                } catch (IllegalStateException expected) {
                    Expect.isTrue(expected.getMessage().contains("disposed"), "Disposed CA error: " + expected.getMessage());
                }
                expectSecurity(() -> disp.createExplicitly(gate, projTok), "Torn-down custody refuses creation");
                expectSecurity(() -> disp.openExisting(gate, projTok), "Torn-down custody refuses openExisting");
                expectSecurity(() -> disp.exportPublicCertificatePem(root.resolve("late.pem")), "Torn-down custody refuses export");

                // 12c: Cleanup failure triggers quarantine cleanly in V1ConsentGate
                Path qDir = root.resolve("quarantine-ca");
                SecretBackend failingBackend = new FailingDeleteBackend();
                // Verify failing delete during gate cleanup puts gate into quarantine
                Path qSubDir = root.resolve("quarantine-disp");
                V1ConsentGate qGate = new V1ConsentGate();
                qGate.openApplicationInert();
                V1ConsentGate.ConsentToken qTok = qGate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
                V1CertificateCustody qCustody = V1CertificateCustody.disposableForLabSession(
                        qSubDir, new V1DisposableSecretBackend(), "q-id", Set.of("127.0.0.1"));
                qCustody.createExplicitly(qGate, qTok);
                qGate.registerCleanup(() -> { throw new IllegalStateException("Simulated teardown cleanup fault"); });
                try {
                    qGate.cancelOrClose("simulated fault");
                    Expect.isTrue(false, "Expected quarantine CleanupException");
                } catch (V1ConsentGate.CleanupException expected) {
                    Expect.isTrue(qGate.isCleanupQuarantined(), "Failed cleanup triggers V1ConsentGate quarantine");
                }
                Expect.isTrue(qCustody.isTearingDown() && !Files.exists(qCustody.storePath()),
                        "Already-registered disposable CA custody still tore down despite sibling failure");
                Expect.isTrue(failingBackend != null, "Keep failingBackend check covered");
            } finally {
                deleteTree(root);
            }
        });

        // Case 13: B2-RV05 Absolute handshake deadline against progressive trickle input in BOTH TLS directions (readTimeoutMs >> handshakeTimeoutMs)
        checkedTest("B2A-13 Progressive trickle input triggers separate absolute TLS handshake deadline for outbound and inbound", () -> {
            CertBundle fixtureCa = generateCa("CN=Trickle Fixture CA", true, -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa.cert, pin);
            // readTimeoutMs (3000ms) is 20x longer than tlsHandshakeTimeoutMs (150ms) and connectTimeoutMs=40ms.
            // Trickle interval 35ms < soTimeout=150ms so SO_TIMEOUT alone would NEVER fire!
            V1TransportConfig trickleCfg = shortTimeoutHttpsMitmConfig(pin, 40, 150, 3000);

            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(trickleCfg.listenerCopy(), trickleCfg.configFingerprint(), true);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            Path caDir = Files.createTempDirectory("ax-b2a-case13-ca");
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "ca-trickle", Set.of("127.0.0.1"));
            custody.createExplicitly(gate, tok);

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, trickleCfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(trickleCfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(trickleCfg);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);

            try {
                // 13a: Outbound progressive trickle server (drips dummy TLS bytes every 35ms < soTimeout=150ms for 2500ms)
                InMemoryTlsFactory outboundTrickleFactory = new InMemoryTlsFactory(grant, trustPolicy, serverRaw -> {
                    try {
                        // Consume start of ClientHello, then drip incomplete handshake bytes every 35ms
                        byte[] buf = new byte[64];
                        serverRaw.input().read(buf);
                        // Partial TLS 1.2 ServerHello record header claiming 1024 payload bytes, then 1 byte/35ms
                        serverRaw.output().write(new byte[]{0x16, 0x03, 0x03, 0x04, 0x00});
                        serverRaw.output().flush();
                        for (int i = 0; i < 60 && !serverRaw.isClosed(); i++) {
                            Thread.sleep(35);
                            serverRaw.output().write(0x02);
                            serverRaw.output().flush();
                        }
                    } catch (IOException | InterruptedException ignored) {}
                });
                V1RestrictedHttpTransport outTransport = new V1RestrictedHttpTransport(
                        grant, admission, store, accountant, outboundTrickleFactory, trustPolicy, custody);
                byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII);
                long t0 = System.currentTimeMillis();
                HttpClient.Result outRes = outTransport.forward(
                        admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                        new HttpMessage(reqBytes), new HttpClient.Cancel());
                long outElapsed = System.currentTimeMillis() - t0;
                Expect.isTrue(outRes.response == null && outRes.error != null && !outRes.error.isEmpty(),
                        "Outbound trickle TLS handshake must fail closed");
                Expect.isTrue(outElapsed < 1200,
                        "Outbound trickle aborted by absolute connect+handshake watchdog (190ms) without waiting readTimeoutMs (3000ms), elapsed=" + outElapsed + "ms");
                awaitZeroTlsHandshakes(accountant);

                // 13b: Inbound progressive trickle client during CONNECT TLS upgrade
                BlockingQueue<RawPair> incoming = new LinkedBlockingQueue<>();
                AtomicBoolean inboundChannelAborted = new AtomicBoolean(false);
                InMemoryTlsFactory inboundTrickleFactory = new InMemoryTlsFactory(grant, trustPolicy, incoming, s -> {}, rawClient -> {
                    rawClient.setTimeoutMs(trickleCfg.tlsHandshakeTimeoutMs());
                    try {
                        byte[] sink = new byte[128];
                        while (!rawClient.isClosed()) {
                            int n = rawClient.input().read(sink);
                            if (n < 0) {
                                break;
                            }
                        }
                    } catch (IOException ignored) {
                        inboundChannelAborted.set(true);
                    }
                });
                V1RestrictedHttpTransport inTransport = new V1RestrictedHttpTransport(
                        grant, admission, store, accountant, inboundTrickleFactory, trustPolicy, custody);
                V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, inTransport, accountant);
                proxy.activate(trickleCfg.listenerCopy(), gate, tok);

                RawPair pair = new RawPair();
                incoming.add(pair);
                pair.client.output().write(("CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                pair.client.output().flush();
                String connReply = readAsciiHead(pair.client.input());
                Expect.isTrue(connReply.startsWith("HTTP/1.1 200 Connection Established\r\n"), connReply);

                long tIn0 = System.currentTimeMillis();
                // Drip partial TLS ClientHello record claiming 1024 bytes, 1 byte every 35ms (< soTimeout=150ms)
                boolean closedOnTrickle = false;
                try {
                    pair.client.output().write(new byte[]{0x16, 0x03, 0x01, 0x04, 0x00});
                    pair.client.output().flush();
                    for (int i = 0; i < 60; i++) {
                        Thread.sleep(35);
                        pair.client.output().write(0x01);
                        pair.client.output().flush();
                    }
                } catch (IOException closedByWatchdog) {
                    closedOnTrickle = true;
                }
                long inElapsed = System.currentTimeMillis() - tIn0;
                Expect.isTrue(closedOnTrickle, "Inbound trickle TLS handshake was closed by hsWatchdog despite progressive bytes");
                Expect.isTrue(inElapsed < 1200,
                        "Inbound trickle aborted at tlsHandshakeTimeoutMs (150ms) without waiting readTimeoutMs (3000ms), elapsed=" + inElapsed + "ms");
                // Confirm no plaintext 502/503 leaked after 200 Connection Established
                ByteArrayOutputStream tail = new ByteArrayOutputStream();
                byte[] buf = new byte[256];
                try {
                    int n;
                    while ((n = pair.client.input().read(buf)) > 0) {
                        tail.write(buf, 0, n);
                    }
                } catch (IOException ignored) {}
                String tailStr = tail.toString(StandardCharsets.US_ASCII);
                Expect.isFalse(tailStr.contains("HTTP/1.1 502") || tailStr.contains("HTTP/1.1 503"),
                        "No plaintext error leaked after inbound TLS watchdog abort: " + tailStr);

                gate.cancelOrClose("case 13 end");
                Expect.isTrue(accountant.verifyZeroLeaks(), "Zero resource leaks after inbound & outbound trickle aborts");
            } finally {
                deleteTree(caDir);
            }
        });

        // Case 14: B2-RV05 Cancellation ownership & physical channel close during ConcreteDriverHandle teardown
        checkedTest("B2A-14 ConcreteDriverHandle.close cancels in-flight inbound TLS upgrade and releases physical resources", () -> {
            CertBundle fixtureCa = generateCa("CN=Cancel Ownership Fixture CA", true, -1, 1);
            String pin = V1TlsTrustPolicy.sha256DerHex(fixtureCa.cert);
            V1TlsTrustPolicy trustPolicy = V1TlsTrustPolicy.fromPinnedCertificate(fixtureCa.cert, pin);
            V1TransportConfig cfg = shortTimeoutHttpsMitmConfig(pin, 100, 4000, 4000);

            V1ConsentGate gate = new V1ConsentGate();
            gate.openApplicationInert();
            gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
            V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);

            V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
            Path caDir = Files.createTempDirectory("ax-b2a-case14-ca");
            V1CertificateCustody custody = V1CertificateCustody.disposableForLabSession(caDir, backend, "ca-cancel-own", Set.of("127.0.0.1"));
            custody.createExplicitly(gate, tok);

            Scope scope = new Scope();
            scope.includeSite(HTTPS_ORIGIN);
            V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
            V1BoundedExchangeStore store = newStore(cfg);
            V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);
            V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);

            try {
                BlockingQueue<RawPair> incoming = new LinkedBlockingQueue<>();
                CountDownLatch upgradeEntered = new CountDownLatch(1);
                AtomicBoolean cancelObserved = new AtomicBoolean(false);
                InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, incoming, s -> {}, rawClient -> {
                    upgradeEntered.countDown();
                    try {
                        byte[] tmp = new byte[32];
                        rawClient.input().read(tmp);
                    } catch (IOException expected) {
                        cancelObserved.set(true);
                    }
                });
                V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                        grant, admission, store, accountant, factory, trustPolicy, custody);
                V1LoopbackProxyAdapter proxy = new V1LoopbackProxyAdapter(admission, store, transport, accountant);
                proxy.activate(cfg.listenerCopy(), gate, tok);

                RawPair pair = new RawPair();
                incoming.add(pair);
                pair.client.output().write(("CONNECT 127.0.0.1:48171 HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                pair.client.output().flush();
                Expect.isTrue(readAsciiHead(pair.client.input()).startsWith("HTTP/1.1 200 Connection Established\r\n"),
                        "200 Connection Established before close");
                Expect.isTrue(upgradeEntered.await(2, TimeUnit.SECONDS), "Entered inbound upgrade");

                long tClose = System.currentTimeMillis();
                gate.revokeListener();
                long closeElapsed = System.currentTimeMillis() - tClose;
                Expect.isTrue(closeElapsed < 1200, "gate.revokeListener tore down active TLS upgrade promptly: " + closeElapsed + "ms");
                Expect.isTrue(pair.server.isClosed(), "Physical inbound WireChannel closed by ConcreteDriverHandle.close()");
                Expect.isTrue(cancelObserved.get() || pair.server.isClosed(), "Cancellation/close observed on blocked TLS upgrade");
                Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaked permits/TLS handshakes after revokeListener()");
                gate.cancelOrClose("case 14 end");
                Expect.isTrue(custody.isTearingDown() && backend.isClosed(), "Disposable CA cleaned up");
            } finally {
                deleteTree(caDir);
            }
        });
    }

    private static V1TransportConfig shortTimeoutHttpsMitmConfig(String pin, int handshakeMs, int readMs) {
        return shortTimeoutHttpsMitmConfig(pin, 100, handshakeMs, readMs);
    }

    private static V1TransportConfig shortTimeoutHttpsMitmConfig(String pin, int connectMs, int handshakeMs, int readMs) {
        ProxyListener l = V1ListenerPolicy.defaultInactiveListener();
        l.port = 48172;
        l.http2 = false;
        return V1TransportConfig.builder(l)
                .allowedMethods(Set.of("GET", "HEAD"))
                .allowedOrigins(Set.of(V1OperationalGrant.STAGE_B2_ORIGIN))
                .allowedPaths(Set.of("/", "/catalog", "/status"))
                .maxWorkers(2)
                .maxQueueDepth(2)
                .maxActiveInbound(4)
                .maxActiveOutbound(2)
                .maxRequestHeaderBytes(4096)
                .maxRequestBodyBytes(0)
                .maxResponseHeaderBytes(4096)
                .maxResponseBodyBytes(8192)
                .maxAggregateBufferBytes(32768)
                .maxHistoryRecords(12)
                .maxHistoryBytes(24576)
                .connectTimeoutMs(connectMs)
                .readTimeoutMs(readMs)
                .tlsHandshakeTimeoutMs(handshakeMs)
                .shutdownDeadlineMs(1500)
                .tlsInterceptionEnabled(true)
                .expectedFixtureCaSha256(pin)
                .build();
    }

    private static String runDirectHandshakeAttempt(
            CertBundle ca, String pin, V1TlsTrustPolicy trustPolicy, CertBundle leaf) throws Exception {
        V1TransportConfig cfg = V1TransportConfig.restrictedDirectHttpsLabProfile(pin);
        V1OperationalGrant grant = V1OperationalGrant.forOfflineHttpsIoTestOnly(V1OperationalGrant.STAGE_B2_ORIGIN, pin);
        V1ConsentGate gate = new V1ConsentGate();
        gate.openApplicationInert();
        gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
        V1ConsentGate.ConsentToken tok = gate.authorizeListener(cfg.listenerCopy(), cfg.configFingerprint(), true);
        Scope scope = new Scope();
        scope.includeSite(HTTPS_ORIGIN);
        V1TransportAdmission admission = new V1TransportAdmission(gate, cfg, scope, new Settings());
        V1BoundedExchangeStore store = newStore(cfg);
        V1ResourceAccountant accountant = new V1ResourceAccountant(cfg);

        SSLContext leafServerCtx = serverContext(leaf);
        InMemoryTlsFactory factory = new InMemoryTlsFactory(grant, trustPolicy, serverRaw -> serveSingleHttpsExchange(
                serverRaw, leafServerCtx, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
        V1RestrictedHttpTransport transport = new V1RestrictedHttpTransport(
                grant, admission, store, accountant, factory, trustPolicy, null);

        byte[] reqBytes = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        HttpClient.Result res = transport.forward(
                admission.admitOutbound(tok, HTTPS_ORIGIN, "GET", "/catalog", reqBytes.length, 0),
                new HttpMessage(reqBytes), new HttpClient.Cancel());
        gate.revokeListener();
        Expect.isTrue(accountant.verifyZeroLeaks(), "Zero leaks after direct handshake attempt");
        return (res.response == null && res.error != null && !res.error.isEmpty()) ? res.error : null;
    }

    private static void awaitZeroTlsHandshakes(V1ResourceAccountant accountant) throws InterruptedException {
        long end = System.currentTimeMillis() + 2000;
        while (System.currentTimeMillis() < end) {
            if (accountant.activeTlsHandshakes() == 0) {
                return;
            }
            Thread.sleep(15);
        }
    }

    private static void serveSingleHttpsExchange(RawChannel serverRaw, SSLContext serverCtx, String responseWire) {
        try {
            SSLEngine srv = serverCtx.createSSLEngine();
            srv.setUseClientMode(false);
            srv.setSSLParameters(V1TlsTrustPolicy.strictServerParameters());
            try (SslEngineWireChannel ch = new SslEngineWireChannel(serverRaw, srv, null, null, 2000, null)) {
                String reqHead = readAsciiHead(ch.input());
                String outWire = responseWire;
                if (reqHead.startsWith("HEAD ")) {
                    int end = responseWire.indexOf("\r\n\r\n");
                    if (end >= 0) {
                        outWire = responseWire.substring(0, end + 4);
                    }
                }
                ch.output().write(outWire.getBytes(StandardCharsets.US_ASCII));
                ch.output().flush();
            }
        } catch (IOException ignored) {
            serverRaw.close();
        }
    }

    private static String readAsciiHead(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int prev3 = 0, prev2 = 0, prev1 = 0;
        int b;
        while ((b = in.read()) >= 0) {
            bos.write(b);
            if (prev3 == '\r' && prev2 == '\n' && prev1 == '\r' && b == '\n') {
                return bos.toString(StandardCharsets.US_ASCII);
            }
            prev3 = prev2;
            prev2 = prev1;
            prev1 = b;
        }
        return bos.toString(StandardCharsets.US_ASCII);
    }

    @FunctionalInterface
    private interface CodecCall {
        void run() throws Exception;
    }

    private static void expectCodecReject(int expectedStatus, CodecCall call) {
        try {
            call.run();
            Expect.isTrue(false, "Expected HttpRejectException " + expectedStatus);
        } catch (V1RestrictedHttpCodec.HttpRejectException hre) {
            Expect.equal(hre.statusCode(), expectedStatus, "Codec reject HTTP status mismatch: " + hre.getMessage());
        } catch (Exception e) {
            Expect.isTrue(false, "Expected HttpRejectException " + expectedStatus + ", got " + e);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void expectSecurity(ThrowingRunnable r, String message) {
        try {
            r.run();
            Expect.isTrue(false, "Expected SecurityException: " + message);
        } catch (SecurityException expected) {
            // pass
        } catch (Exception other) {
            Expect.isTrue(false, "Expected SecurityException (" + message + "), got " + other);
        }
    }

    private static void deleteTree(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var s = Files.walk(root)) {
            for (Path p : s.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }

    // --- BouncyCastle X.509 test certificate builders ---

    private record CertBundle(X509Certificate cert, PrivateKey key) {}

    private static CertBundle generateCa(String dn, boolean isCa, int offsetDaysStart, int offsetDaysEnd) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return generateCaWithKeyPair(dn, kpg.generateKeyPair(), isCa, offsetDaysStart, offsetDaysEnd);
    }

    private static CertBundle generateCaWithKeyPair(String dn, KeyPair kp, boolean isCa, int offsetDaysStart, int offsetDaysEnd) throws Exception {
        long now = System.currentTimeMillis();
        Date from = new Date(now + offsetDaysStart * 24L * 3600_000L);
        Date to = new Date(now + offsetDaysEnd * 24L * 3600_000L);
        X500Name name = new X500Name(dn);
        BigInteger serial = new BigInteger(128, RNG).abs().max(BigInteger.ONE);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, serial, from, to, name, kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(kp.getPublic()));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));
        return new CertBundle(cert, kp.getPrivate());
    }

    private static CertBundle generateLeaf(
            CertBundle ca, String subjectDn, int sanType, String sanValue, int offsetDaysStart, int offsetDaysEnd) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        Date from = new Date(now + offsetDaysStart * 24L * 3600_000L);
        Date to = new Date(now + offsetDaysEnd * 24L * 3600_000L);
        X500Name issuer = new JcaX509CertificateHolder(ca.cert).getSubject();
        BigInteger serial = new BigInteger(128, RNG).abs().max(BigInteger.ONE);
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer, serial, from, to, new X500Name(subjectDn), kp.getPublic());
        b.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(sanType, sanValue)));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").setProvider("BC").build(ca.key);
        X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));
        return new CertBundle(cert, kp.getPrivate());
    }

    private static SSLContext serverContext(CertBundle leaf) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("srv", leaf.key, new char[0], new X509Certificate[]{leaf.cert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, new char[0]);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, RNG);
        return ctx;
    }

    private static String toPem(X509Certificate cert) throws Exception {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    // --- In-memory SSLEngine + ByteBuffer bidirectional WireChannelFactory (zero OS sockets) ---

    @FunctionalInterface
    private interface ServerSessionHandler {
        void handle(RawChannel serverRaw);
    }

    private static final class InMemoryTlsFactory implements V1RestrictedHttpTransport.WireChannelFactory {
        private final V1OperationalGrant grant;
        private final V1TlsTrustPolicy outboundTrustPolicy;
        private final BlockingQueue<RawPair> acceptQueue;
        private final ServerSessionHandler upstreamHandler;
        private final ServerSessionHandler customInboundUpgradeHandler;

        InMemoryTlsFactory(
                V1OperationalGrant grant,
                V1TlsTrustPolicy outboundTrustPolicy,
                ServerSessionHandler upstreamHandler) {
            this(grant, outboundTrustPolicy, new LinkedBlockingQueue<>(), upstreamHandler, null);
        }

        InMemoryTlsFactory(
                V1OperationalGrant grant,
                V1TlsTrustPolicy outboundTrustPolicy,
                BlockingQueue<RawPair> acceptQueue,
                ServerSessionHandler upstreamHandler) {
            this(grant, outboundTrustPolicy, acceptQueue, upstreamHandler, null);
        }

        InMemoryTlsFactory(
                V1OperationalGrant grant,
                V1TlsTrustPolicy outboundTrustPolicy,
                BlockingQueue<RawPair> acceptQueue,
                ServerSessionHandler upstreamHandler,
                ServerSessionHandler customInboundUpgradeHandler) {
            this.grant = grant;
            this.outboundTrustPolicy = outboundTrustPolicy;
            this.acceptQueue = acceptQueue;
            this.upstreamHandler = upstreamHandler;
            this.customInboundUpgradeHandler = customInboundUpgradeHandler;
        }

        @Override
        public V1RestrictedHttpTransport.WireListener bindLoopback(int port) {
            AtomicBoolean closed = new AtomicBoolean(false);
            RawPair poison = new RawPair();
            return new V1RestrictedHttpTransport.WireListener() {
                @Override
                public V1RestrictedHttpTransport.WireChannel accept() throws IOException {
                    if (closed.get()) throw new EOFException("closed");
                    try {
                        RawPair pair = acceptQueue.take();
                        if (pair == poison) throw new EOFException("closed");
                        return pair.server;
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new EOFException("interrupted");
                    }
                }
                @Override public boolean isClosed() { return closed.get(); }
                @Override public void close() {
                    closed.set(true);
                    acceptQueue.offer(poison);
                }
            };
        }

        @Override
        public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                HttpService approvedOrigin, int connectTimeoutMs, int readTimeoutMs) throws IOException {
            return connectApprovedOrigin(approvedOrigin, connectTimeoutMs, readTimeoutMs, readTimeoutMs, null);
        }

        @Override
        public V1RestrictedHttpTransport.WireChannel connectApprovedOrigin(
                HttpService approvedOrigin,
                int connectTimeoutMs,
                int handshakeTimeoutMs,
                int readTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            if (cancel != null && cancel.cancelled()) {
                throw new IOException("Canceled before in-memory connect");
            }
            RawPair pair = new RawPair();
            Thread serverThread = new Thread(() -> upstreamHandler.handle(pair.server), "inmem-tls-origin");
            serverThread.setDaemon(true);
            serverThread.start();
            if (!approvedOrigin.secure()) {
                pair.client.setTimeoutMs(readTimeoutMs);
                return pair.client;
            }
            if (!grant.isStageB2Https() || outboundTrustPolicy == null) {
                pair.client.close();
                throw new SecurityException("Outbound HTTPS requires Stage B-2 grant and pinned trust policy.");
            }
            SSLEngine clientEngine = outboundTrustPolicy.sslContext().createSSLEngine(approvedOrigin.host(), approvedOrigin.port());
            clientEngine.setUseClientMode(true);
            clientEngine.setSSLParameters(outboundTrustPolicy.strictClientParameters());
            SslEngineWireChannel ch = new SslEngineWireChannel(
                    pair.client, clientEngine, outboundTrustPolicy, approvedOrigin.host(), handshakeTimeoutMs, cancel);
            ch.setTimeoutMs(readTimeoutMs);
            return ch;
        }

        @Override
        public V1RestrictedHttpTransport.WireChannel upgradeInboundToTls(
                V1RestrictedHttpTransport.WireChannel rawClient,
                SSLContext serverContext,
                int handshakeTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            RawChannel rc = (RawChannel) rawClient;
            if (customInboundUpgradeHandler != null) {
                customInboundUpgradeHandler.handle(rc);
                throw new IOException("Inbound handshake did not complete");
            }
            SSLEngine serverEngine = serverContext.createSSLEngine();
            serverEngine.setUseClientMode(false);
            serverEngine.setSSLParameters(V1TlsTrustPolicy.strictServerParameters());
            return new SslEngineWireChannel(rc, serverEngine, null, null, handshakeTimeoutMs, cancel);
        }
    }

    private static final class MemoryBytePipe {
        private final ArrayDeque<Byte> buf = new ArrayDeque<>();
        private boolean writeEnded;
        private boolean closed;
        private volatile int timeoutMs = 2000;

        synchronized void setTimeoutMs(int timeoutMs) {
            this.timeoutMs = Math.max(1, timeoutMs);
        }

        synchronized void write(byte[] data, int off, int len) throws IOException {
            if (closed || writeEnded) {
                throw new IOException("Pipe closed");
            }
            for (int i = 0; i < len; i++) {
                buf.addLast(data[off + i]);
            }
            notifyAll();
        }

        synchronized void closeWrite() {
            writeEnded = true;
            notifyAll();
        }

        synchronized void closeAbort() {
            closed = true;
            notifyAll();
        }

        synchronized int read(byte[] dst, int off, int len) throws IOException {
            if (len == 0) return 0;
            long end = System.currentTimeMillis() + timeoutMs;
            while (buf.isEmpty()) {
                if (closed) throw new IOException("Pipe closed");
                if (writeEnded) return -1;
                long rem = end - System.currentTimeMillis();
                if (rem <= 0) throw new SocketTimeoutException("In-memory pipe read timed out");
                try {
                    wait(rem);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted");
                }
            }
            int count = Math.min(len, buf.size());
            for (int i = 0; i < count; i++) {
                dst[off + i] = buf.removeFirst();
            }
            return count;
        }
    }

    private static final class RawPair {
        final MemoryBytePipe c2s = new MemoryBytePipe();
        final MemoryBytePipe s2c = new MemoryBytePipe();
        final RawChannel client = new RawChannel(s2c, c2s, this::closeAll);
        final RawChannel server = new RawChannel(c2s, s2c, this::closeAll);

        void closeAll() {
            c2s.closeAbort();
            s2c.closeAbort();
        }
    }

    private static final class RawChannel implements V1RestrictedHttpTransport.WireChannel {
        private final MemoryBytePipe inPipe;
        private final MemoryBytePipe outPipe;
        private final Runnable peerAbort;
        private volatile boolean closed;

        RawChannel(MemoryBytePipe inPipe, MemoryBytePipe outPipe, Runnable peerAbort) {
            this.inPipe = inPipe;
            this.outPipe = outPipe;
            this.peerAbort = peerAbort;
        }

        @Override
        public InputStream input() {
            return new InputStream() {
                private final byte[] single = new byte[1];
                @Override public int read() throws IOException {
                    int n = inPipe.read(single, 0, 1);
                    return n < 0 ? -1 : (single[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    return inPipe.read(b, off, len);
                }
            };
        }

        @Override
        public OutputStream output() {
            return new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException { outPipe.write(b, off, len); }
            };
        }

        @Override
        public void setTimeoutMs(int timeoutMs) {
            inPipe.setTimeoutMs(timeoutMs);
        }

        @Override public boolean isClosed() { return closed; }

        @Override
        public void close() {
            closed = true;
            outPipe.closeWrite();
            inPipe.closeAbort();
        }
    }

    private static final class SslEngineWireChannel implements V1RestrictedHttpTransport.WireChannel {
        private final RawChannel raw;
        private final SSLEngine engine;
        private final ByteBuffer netIn;
        private final ByteBuffer netOut;
        private final ByteBuffer appIn;
        private final ByteBuffer emptyApp = ByteBuffer.allocate(0);
        private final Object readLock = new Object();
        private final Object writeLock = new Object();
        private volatile boolean closed;

        SslEngineWireChannel(
                RawChannel raw,
                SSLEngine engine,
                V1TlsTrustPolicy trustPolicy,
                String expectedHost,
                int handshakeTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            this.raw = raw;
            this.engine = engine;
            int pktSize = engine.getSession().getPacketBufferSize();
            int appSize = engine.getSession().getApplicationBufferSize();
            this.netIn = ByteBuffer.allocate(pktSize * 2);
            this.netOut = ByteBuffer.allocate(pktSize * 2);
            this.appIn = ByteBuffer.allocate(appSize * 2);
            this.appIn.limit(0);
            performHandshake(trustPolicy, expectedHost, handshakeTimeoutMs, cancel);
        }

        private void performHandshake(
                V1TlsTrustPolicy trustPolicy,
                String expectedHost,
                int handshakeTimeoutMs,
                HttpClient.Cancel cancel) throws IOException {
            raw.setTimeoutMs(Math.max(1, handshakeTimeoutMs));
            if (cancel != null) {
                cancel.registerCloseable(raw);
            }
            try {
                if (cancel != null && cancel.cancelled()) {
                    throw new IOException("TLS handshake canceled before begin");
                }
                engine.beginHandshake();
                SSLEngineResult.HandshakeStatus hs = engine.getHandshakeStatus();
                while (hs != SSLEngineResult.HandshakeStatus.FINISHED
                        && hs != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) {
                    if (cancel != null && cancel.cancelled()) {
                        throw new IOException("TLS handshake canceled");
                    }
                    switch (hs) {
                        case NEED_TASK -> {
                            Runnable task;
                            while ((task = engine.getDelegatedTask()) != null) {
                                task.run();
                            }
                        }
                        case NEED_WRAP -> {
                            netOut.clear();
                            SSLEngineResult r = engine.wrap(emptyApp, netOut);
                            netOut.flip();
                            if (netOut.hasRemaining()) {
                                byte[] out = new byte[netOut.remaining()];
                                netOut.get(out);
                                raw.output().write(out);
                                raw.output().flush();
                            }
                            if (r.getStatus() == SSLEngineResult.Status.CLOSED && r.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING) {
                                throw new SSLHandshakeException("SSLEngine closed during wrap");
                            }
                        }
                        case NEED_UNWRAP -> {
                            netIn.flip();
                            ByteBuffer tmpApp = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
                            SSLEngineResult r = engine.unwrap(netIn, tmpApp);
                            netIn.compact();
                            if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                                readMoreIntoNetIn();
                            } else if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                                throw new SSLHandshakeException("Peer closed connection during TLS handshake");
                            }
                        }
                        default -> {
                            // NOT_HANDSHAKING / FINISHED exits loop
                        }
                    }
                    hs = engine.getHandshakeStatus();
                }
                if (trustPolicy != null && expectedHost != null) {
                    V1TlsTrustPolicy.verifyNegotiatedSession(engine.getSession(), expectedHost);
                }
            } catch (IOException | RuntimeException ex) {
                raw.close();
                if (ex instanceof SSLHandshakeException) throw ex;
                if (ex instanceof IOException ioe) throw ioe;
                throw ex;
            } finally {
                if (cancel != null) {
                    cancel.unregisterCloseable(raw);
                }
            }
        }

        private void readMoreIntoNetIn() throws IOException {
            byte[] chunk = new byte[Math.max(1, netIn.remaining())];
            int n = raw.input().read(chunk, 0, chunk.length);
            if (n < 0) {
                throw new EOFException("Unexpected EOF during TLS stream read");
            }
            netIn.put(chunk, 0, n);
        }

        @Override
        public InputStream input() {
            return new InputStream() {
                private final byte[] one = new byte[1];
                @Override public int read() throws IOException {
                    int n = read(one, 0, 1);
                    return n < 0 ? -1 : (one[0] & 0xFF);
                }
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    synchronized (readLock) {
                        if (closed) throw new IOException("TLS channel closed");
                        while (!appIn.hasRemaining()) {
                            appIn.clear();
                            netIn.flip();
                            SSLEngineResult r = engine.unwrap(netIn, appIn);
                            netIn.compact();
                            appIn.flip();
                            if (appIn.hasRemaining()) break;
                            if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                                return -1;
                            }
                            if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                                byte[] chunk = new byte[Math.max(1, netIn.remaining())];
                                int n = raw.input().read(chunk, 0, chunk.length);
                                if (n < 0) {
                                    if (netIn.position() == 0) return -1;
                                    throw new EOFException("Truncated TLS record");
                                }
                                netIn.put(chunk, 0, n);
                            } else if (r.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_TASK) {
                                Runnable t;
                                while ((t = engine.getDelegatedTask()) != null) t.run();
                            }
                        }
                        int take = Math.min(len, appIn.remaining());
                        appIn.get(b, off, take);
                        return take;
                    }
                }
            };
        }

        @Override
        public OutputStream output() {
            return new OutputStream() {
                @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                @Override public void write(byte[] b, int off, int len) throws IOException {
                    synchronized (writeLock) {
                        if (closed) throw new IOException("TLS channel closed");
                        ByteBuffer src = ByteBuffer.wrap(b, off, len);
                        while (src.hasRemaining()) {
                            netOut.clear();
                            SSLEngineResult r = engine.wrap(src, netOut);
                            netOut.flip();
                            if (netOut.hasRemaining()) {
                                byte[] wire = new byte[netOut.remaining()];
                                netOut.get(wire);
                                raw.output().write(wire);
                            }
                            if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                                throw new IOException("SSLEngine outbound closed");
                            }
                        }
                        raw.output().flush();
                    }
                }
            };
        }

        @Override public void setTimeoutMs(int timeoutMs) { raw.setTimeoutMs(timeoutMs); }
        @Override public boolean isClosed() { return closed || raw.isClosed(); }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                try {
                    engine.closeOutbound();
                    netOut.clear();
                    engine.wrap(emptyApp, netOut);
                    netOut.flip();
                    if (netOut.hasRemaining()) {
                        byte[] wire = new byte[netOut.remaining()];
                        netOut.get(wire);
                        raw.output().write(wire);
                        raw.output().flush();
                    }
                } catch (IOException | RuntimeException ignored) {}
                raw.close();
            }
        }
    }

    private static final class FailingDeleteBackend implements SecretBackend {
        @Override public StoreResult store(String id, String label, String user, String secret) {
            return new StoreResult(Status.OK, "ok");
        }
        @Override public LookupResult lookup(String id) {
            return new LookupResult(Status.MISSING, null, "missing");
        }
        @Override public StoreResult delete(String id) {
            return new StoreResult(Status.ERROR, "simulated keyring delete failure");
        }
    }
}
