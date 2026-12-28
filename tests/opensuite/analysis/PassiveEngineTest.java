package opensuite.analysis;

import opensuite.analysis.api.EvidenceRef;
import opensuite.analysis.api.EvidenceSection;
import opensuite.analysis.api.Finding;
import opensuite.analysis.api.FindingConfidence;
import opensuite.analysis.api.FindingSeverity;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRule;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.OriginFixture;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.NetworkConfig;
import opensuite.core.ProjectStore;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;
import opensuite.proxy.CertificateAuthority;
import opensuite.proxy.ProxyServer;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Advisory;
import opensuite.ui.StateIO;
import opensuite.v1.V1DisposableSecretBackend;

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
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Unit and live integration tests for the native in-process passive analysis engine,
 * rule contract immutability, exception isolation, deduplication, `.osuite` persistence,
 * and backwards compatibility with legacy project files (Milestone 3a).
 */
public final class PassiveEngineTest {

    private interface ThrowingBody { void run() throws Exception; }

    private static void test(String name, ThrowingBody body) {
        Harness.test(name, () -> {
            try { body.run(); }
            catch (AssertionError ae) { throw ae; }
            catch (Exception e) { throw new AssertionError(e.toString(), e); }
        });
    }

    public void run() {
        Harness.suite("native passive analysis engine & persistence (M3a)");

        test("a local regex budget stop counts as partial and leaves the next exchange unaffected", () -> {
            var ctx = new SuiteContext();
            var reg = new PassiveRuleRegistry();
            var spec = opensuite.analysis.declarative.SimpleJson.parseObject(
                    "{\"id\":\"LIMIT-CHECK\",\"name\":\"Limit check\",\"target\":\"RESPONSE_BODY\",\"regex\":\"[a-z]{16}!\"}");
            reg.register(new opensuite.analysis.declarative.DeclarativeRule(
                    opensuite.analysis.declarative.DeclarativeRuleDefinition.parseRuleSpec(spec, "User")));
            try (var engine = new PassiveEngine(ctx, reg)) {
                // More than two million reads, regardless of the speed of this machine.
                for (String body : List.of("a".repeat(256 * 1024), "ordinary")) {
                    var entry = new LogEntry("proxy", new HttpService("review.invalid", 443, true),
                            new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: review.invalid\r\n\r\n")));
                    entry.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body)));
                    ctx.store().add(entry);
                }
                Expect.isTrue(engine.awaitIdle(5000), "worker finished");
                var totals = engine.stats().totals();
                Expect.equal(totals.partial(), 1L, "one partial pass");
                Expect.equal(totals.completed(), 1L, "ordinary non-match completed");
                Expect.equal(totals.timedOut(), 0L, "no whole exchange timeout");
                Expect.equal(engine.stats().ruleTotals("LIMIT-CHECK").limited(), 1L, "one limited call");
            }
        });

        // 1. Byte immutability & unmodifiable headers
        test("rules receive defensive copies and cannot mutate captured HTTP bytes or headers", () -> {
            SuiteContext ctx = new SuiteContext();
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            byte[] originalReq = Bytes.bytes("POST /api/login HTTP/1.1\r\nHost: immutable.test\r\nAuthorization: Bearer super-secret\r\n\r\n{\"u\":\"a\"}");
            byte[] originalResp = Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}");

            AtomicBoolean headerMutationBlocked = new AtomicBoolean(false);
            AtomicReference<byte[]> secondRuleSeenReq = new AtomicReference<>();
            AtomicReference<byte[]> secondRuleSeenResp = new AtomicReference<>();

            reg.register(new PassiveRule() {
                @Override public String id() { return "TEST-MUTATOR"; }
                @Override public String name() { return "Mutator"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }

                @Override public List<Finding> analyze(PassiveContext pc) {
                    byte[] req = pc.rawRequestBytes();
                    byte[] resp = pc.rawResponseBytes();
                    byte[] reqBody = pc.requestBody();
                    byte[] respBody = pc.responseBody();
                    Arrays.fill(req, (byte) 'X');
                    Arrays.fill(resp, (byte) 'X');
                    Arrays.fill(reqBody, (byte) 'X');
                    Arrays.fill(respBody, (byte) 'X');
                    try {
                        pc.responseHeaders().put("injected", List.of("1"));
                    } catch (UnsupportedOperationException expected1) {
                        try {
                            pc.requestHeaders("host").clear();
                        } catch (UnsupportedOperationException expected2) {
                            headerMutationBlocked.set(true);
                        }
                    }
                    return List.of();
                }
            });
            reg.register(new PassiveRule() {
                @Override public String id() { return "TEST-OBSERVER"; }
                @Override public String name() { return "Observer"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }

                @Override public List<Finding> analyze(PassiveContext pc) {
                    secondRuleSeenReq.set(pc.rawRequestBytes());
                    secondRuleSeenResp.set(pc.rawResponseBytes());
                    return List.of();
                }
            });

            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                LogEntry entry = new LogEntry("proxy", new HttpService("immutable.test", 443, true),
                        new HttpMessage(originalReq.clone()));
                entry.setResponse(new HttpMessage(originalResp.clone()));
                ctx.store().add(entry);
                Expect.isTrue(engine.awaitIdle(5000), "engine completed work");

                Expect.equal(engine.stats().totals().completed(), 1L, "one completed analysis");
                Expect.isTrue(headerMutationBlocked.get(), "header maps and value lists are unmodifiable");
                Expect.isTrue(Arrays.equals(entry.request().raw(), originalReq), "LogEntry request bytes untouched");
                Expect.isTrue(Arrays.equals(entry.response().raw(), originalResp), "LogEntry response bytes untouched");
                Expect.isTrue(Arrays.equals(secondRuleSeenReq.get(), originalReq), "second rule sees untouched request");
                Expect.isTrue(Arrays.equals(secondRuleSeenResp.get(), originalResp), "second rule sees untouched response");

                // Also verify snippet secret redaction on EvidenceRef
                EvidenceRef redacted = EvidenceRef.of(entry.number(), EvidenceSection.REQUEST_HEADER,
                        0, 32, 2, 2, "Authorization: Bearer abcdefghijklmnopqrstuvwxyz");
                Expect.isTrue(redacted.snippet().contains("[REDACTED]") && !redacted.snippet().contains("ghijklmnop"),
                        "bearer secret is redacted in EvidenceRef snippet");
            }
        });

        // 2. Per-rule exception isolation, deduplication, scope gate, and Repeater provenance
        test("isolates rule exceptions, deduplicates origin hits, honors scope, and preserves Repeater provenance", () -> {
            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeSite(new HttpService("target.local", 8443, true));
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new PassiveRule() {
                @Override public String id() { return "TEST-BOOM"; }
                @Override public String name() { return "Exploding Rule"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pc) {
                    throw new IllegalStateException("simulated buggy rule crash");
                }
            });
            reg.register(new OriginFixture());

            try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                LogEntry proxyHit1 = new LogEntry("proxy", new HttpService("target.local", 8443, true),
                        new HttpMessage(Bytes.bytes("GET /one HTTP/1.1\r\nHost: target.local:8443\r\n\r\n")));
                proxyHit1.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
                ctx.store().add(proxyHit1);

                LogEntry proxyHit2 = new LogEntry("proxy", new HttpService("target.local", 8443, true),
                        new HttpMessage(Bytes.bytes("GET /two HTTP/1.1\r\nHost: target.local:8443\r\n\r\n")));
                proxyHit2.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
                ctx.store().add(proxyHit2);

                // Out-of-scope host must be skipped cleanly
                LogEntry outOfScope = new LogEntry("proxy", new HttpService("other.example", 443, true),
                        new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n")));
                outOfScope.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
                ctx.store().add(outOfScope);

                Expect.isTrue(engine.awaitIdle(5000), "engine finished proxy entries");
                var stats = engine.stats();
                Expect.equal(stats.totals().accepted(), 2L, "out of scope excluded before queueing");
                Expect.equal(stats.totals().partial(), 2L, "exceptions yield partial analysis");
                Expect.equal(stats.ruleTotals("TEST-BOOM").failures(), 2L, "two rule failures");
                Expect.equal(stats.ruleTotals(OriginFixture.RULE_ID).duplicates(), 1L, "one duplicate");
                Expect.equal(engine.ruleErrorCount(), 2L, "crashing rule error metered per in-scope exchange");
                Expect.equal(engine.emittedCount(), 1L, "one deduplicated HSTS finding emitted for origin");
                Expect.equal(engine.deduplicatedCount(), 1L, "second hit on same origin deduplicated");
                Expect.equal(ctx.passiveFindings().size(), 1, "one finding held in SuiteContext");
                Expect.equal(ctx.issues().size(), 1, "one bridged issue held in SuiteContext");
                Expect.equal(ctx.passiveFindings().get(0).source(), ProvenanceSource.PROXY, "proxy provenance recorded");

                // Add a separate origin sent via Repeater to verify REPEATER provenance
                ctx.scope().includeSite(new HttpService("repeater.local", 9443, true));
                LogEntry repHit = new LogEntry("repeater", new HttpService("repeater.local", 9443, true),
                        new HttpMessage(Bytes.bytes("POST /submit HTTP/1.1\r\nHost: repeater.local:9443\r\n\r\n")));
                repHit.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")));
                ctx.store().add(repHit);

                Expect.isTrue(engine.awaitIdle(5000), "engine finished repeater entry");
                Expect.equal(ctx.passiveFindings().size(), 2, "second origin emitted finding");
                Finding repFinding = ctx.passiveFindings().get(1);
                Expect.equal(repFinding.source(), ProvenanceSource.REPEATER, "Repeater provenance preserved");
                Expect.equal(repFinding.evidence().exchangeId(), (long) repHit.number(), "Repeater exchangeId linked");
                engine.resetForProject();
                Expect.equal(engine.stats().totals().accepted(), 0L, "project reset clears totals");
                Expect.equal(engine.stats().ruleTotals("TEST-BOOM").calls(), 0L, "project reset clears rules");
            }
        });

        // 3. Bounded async queue backpressure & clean shutdown
        test("bounded queue drops safely without blocking caller and shuts down cleanly", () -> {
            SuiteContext ctx = new SuiteContext();
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            PassiveRuleRegistry reg = new PassiveRuleRegistry();
            reg.register(new PassiveRule() {
                @Override public String id() { return "TEST-SLOW"; }
                @Override public String name() { return "Slow"; }
                @Override public String category() { return "Test"; }
                @Override public FindingSeverity defaultSeverity() { return FindingSeverity.INFO; }
                @Override public List<Finding> analyze(PassiveContext pc) {
                    entered.countDown();
                    try { release.await(5, TimeUnit.SECONDS); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    return List.of();
                }
            });

            PassiveEngine engine = new PassiveEngine(ctx, reg, 2);
            try {
                for (int i = 0; i < 15; i++) {
                    LogEntry e = new LogEntry("proxy", new HttpService("slow.test", 443, true),
                            new HttpMessage(Bytes.bytes("GET /" + i + " HTTP/1.1\r\nHost: slow.test\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")));
                    ctx.store().add(e);
                    if (i == 0) Expect.isTrue(entered.await(3, TimeUnit.SECONDS), "worker picked up first item");
                }
                Expect.isTrue(engine.droppedCount() > 0L, "excess items metered as dropped under capacity=2");
                Expect.isTrue(engine.isRunning(), "engine still running while alive");
            } finally {
                release.countDown();
                engine.shutdown();
            }
            Expect.isTrue(!engine.isRunning(), "worker thread stopped cleanly after shutdown()");
        });

        // 4. Live OS-socket HTTPS MITM exchange -> passive finding -> .osuite save/close/reload
        test("live HTTPS MITM exchange emits passive finding without engine/ and persists across .osuite reload", () -> {
            Path tempRoot = Files.createTempDirectory("ax-passive-m3a-");
            SuiteContext ctx = null;
            SuiteContext reloaded = null;
            ProxyServer proxy = null;
            LoopbackHttpsOrigin origin = null;
            try {
                Path caDir = tempRoot.resolve("ca");
                Path projectFile = tempRoot.resolve("m3a.osuite");
                Path originCaPem = tempRoot.resolve("origin-ca.pem");
                origin = new LoopbackHttpsOrigin();
                Files.writeString(originCaPem, toPem(origin.caCert), StandardCharsets.UTF_8);

                ctx = new SuiteContext();
                ctx.settings().setBool(NetworkConfig.TLS_VERIFY, true);
                ctx.settings().set(NetworkConfig.TLS_CA, "m3a-origin-ca\t" + originCaPem + "\n");
                StateIO.bindNew(ctx, projectFile.toFile(), StateIO.SaveOptions.fromSettings(ctx));

                PassiveEngine engine = PassiveEngine.createDefault(ctx);
                engine.registry().register(new OriginFixture());
                ctx.setPassiveEngine(engine);

                proxy = new ProxyServer(ctx, caDir, new V1DisposableSecretBackend());
                int proxyPort = freeLoopbackPort();
                proxy.listeners().get(0).port = proxyPort;
                proxy.startAll();

                byte[] caDer = proxy.ca().caCertificateDer();
                X509Certificate proxyCaCert = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(caDer));
                SSLContext trustProxyCa = trustContextFor(proxyCaCert);

                try (SSLSocket tls = openConnectTls(proxyPort, "127.0.0.1", origin.port, trustProxyCa)) {
                    OutputStream out = tls.getOutputStream();
                    out.write(("GET /api/profile HTTP/1.1\r\nHost: 127.0.0.1:" + origin.port
                            + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    out.flush();
                    HttpMessage resp = readHttpResponse(tls.getInputStream());
                    Expect.equal(resp.statusCode(), 200, "live HTTPS origin replied 200");
                }

                Expect.isTrue(engine.awaitIdle(5000), "passive engine analyzed live HTTPS exchange");
                List<Finding> beforeSave = List.copyOf(ctx.passiveFindings());
                Expect.isTrue(!beforeSave.isEmpty(), "at least one passive finding emitted from live HTTPS exchange");
                Finding emitted = beforeSave.stream()
                        .filter(f -> OriginFixture.RULE_ID.equals(f.ruleId()))
                        .findFirst()
                        .orElse(null);
                Expect.notNull(emitted, "AX-PASSIVE-HSTS-001 finding present");
                Expect.equal(emitted.source(), ProvenanceSource.PROXY, "proxy provenance");
                Expect.equal(emitted.evidence().section(), EvidenceSection.RESPONSE_HEADER, "evidence section");
                Expect.equal(emitted.evidence().startLine(), 1, "evidence start line");
                Expect.isTrue(emitted.evidence().snippet().contains("HTTP/1.1 200 OK"), "evidence snippet");
                Expect.isTrue(emitted.evidence().exchangeId() > 0L, "positive exchangeId linked");

                Expect.equal(ctx.issues().size(), beforeSave.size(), "bridged Issues match passive findings count");
                Issue bridged = ctx.issues().stream()
                        .filter(i -> OriginFixture.RULE_ID.equals(i.ruleId()))
                        .findFirst()
                        .orElse(null);
                Expect.notNull(bridged, "bridged HSTS Issue present for UI");
                String advisoryHtml = Advisory.render(bridged);
                Expect.isTrue(advisoryHtml.contains(OriginFixture.RULE_ID), "Advisory shows Rule ID");
                Expect.isTrue(advisoryHtml.contains("Exchange #" + emitted.evidence().exchangeId()),
                        "Advisory shows originating exchange reference");
                Expect.isTrue(advisoryHtml.contains("HTTP/1.1 200 OK"), "Advisory shows evidence snippet");

                StateIO.save(ctx, projectFile.toFile());
                proxy.stopAll();
                proxy = null;
                engine.shutdown();
                StateIO.closeProject(ctx);
                Expect.isTrue(ctx.passiveFindings().isEmpty() && ctx.issues().isEmpty(),
                        "findings and issues cleared on project close");

                reloaded = new SuiteContext();
                StateIO.restore(reloaded, projectFile.toFile(), StateIO.OpenMode.TRUSTED);
                Expect.equal(reloaded.passiveFindings().size(), beforeSave.size(), "all passive findings persisted and reloaded");
                Expect.equal(reloaded.passiveFindings(), beforeSave, "all Findings and EvidenceRefs survived .osuite round-trip verbatim");
                Finding back = reloaded.passiveFindings().stream()
                        .filter(f -> OriginFixture.RULE_ID.equals(f.ruleId()))
                        .findFirst()
                        .orElse(null);
                Expect.equal(back, emitted, "HSTS Finding and EvidenceRef survived .osuite round-trip verbatim");
                LogEntry linkedEntry = reloaded.store().byNumber(back.evidence().exchangeId());
                Expect.notNull(linkedEntry, "originating LogEntry resolved by exchangeId after reload");
                Expect.equal(linkedEntry.requestPath(), "/api/profile", "reloaded LogEntry matches target path");
                Expect.equal(reloaded.issues().size(), beforeSave.size(), "all bridged UI issues persisted and reloaded");
            } finally {
                if (proxy != null) { try { proxy.stopAll(); } catch (Exception ignored) {} }
                if (origin != null) { origin.close(); }
                if (ctx != null) {
                    if (ctx.passiveEngine() != null) ctx.passiveEngine().shutdown();
                    ctx.settings().remove(NetworkConfig.TLS_CA);
                    ctx.settings().remove(NetworkConfig.TLS_VERIFY);
                    NetworkConfig.bind(null);
                    try { StateIO.closeProject(ctx); } catch (Exception ignored) {}
                    ctx.store().closeStore();
                    ctx.wsStore().closeStore();
                }
                if (reloaded != null) {
                    try { StateIO.closeProject(reloaded); } catch (Exception ignored) {}
                    reloaded.store().closeStore();
                    reloaded.wsStore().closeStore();
                }
                deleteTree(tempRoot);
            }
        });

        // 5. Backwards compatibility with legacy 7-object v7 .osuite files (no passive findings slot)
        test("loads legacy 7-object .osuite files lacking native passive findings without error", () -> {
            Path tempRoot = Files.createTempDirectory("ax-passive-legacy-");
            SuiteContext ctx = null;
            try {
                File legacyFile = tempRoot.resolve("legacy-v7.osuite").toFile();
                HttpService svc = new HttpService("legacy.test", 443, true);
                LogEntry le = new LogEntry("proxy", svc,
                        new HttpMessage(Bytes.bytes("GET /legacy HTTP/1.1\r\nHost: legacy.test\r\n\r\n")));
                le.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")));
                Issue legacyIssue = new Issue("Legacy Finding", Issue.Severity.LOW, Issue.Confidence.FIRM,
                        svc, "/legacy", null, "legacy detail", "", "", le.request(), le.response());

                try (ProjectStore ps = new ProjectStore(legacyFile.toPath(), 1024 * 1024)) {
                    LogEntry stored = le.writtenTo(ps, false, 0);
                    ps.append(ProjectStore.ENTRY, stored.indexBytes());
                    ps.append(ProjectStore.SNAPSHOT, legacy7ObjectSnapshot(svc, legacyIssue));
                    ps.sync();
                }

                ctx = new SuiteContext();
                int count = StateIO.restore(ctx, legacyFile, StateIO.OpenMode.TRUSTED);
                Expect.equal(count, 1, "legacy history entry restored");
                Expect.equal(ctx.issues().size(), 1, "legacy Issue preserved");
                Expect.equal(ctx.issues().get(0).title(), "Legacy Finding", "legacy issue title");
                Expect.isTrue(ctx.passiveFindings().isEmpty(), "legacy project yields empty passiveFindings list");
            } finally {
                if (ctx != null) {
                    try { StateIO.closeProject(ctx); } catch (Exception ignored) {}
                    ctx.store().closeStore();
                    ctx.wsStore().closeStore();
                }
                deleteTree(tempRoot);
            }
        });

        // 6. DefaultPassiveRules registers 36 unique built-in rules and fires across all packs end-to-end
        test("DefaultPassiveRules registers all built-in unique rules and fires across all packs without engine/", () -> {
            PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
            int expectedCount = DefaultPassiveRules.builtinRuleCount();
            Expect.equal(expectedCount, 30, "18 Java and 12 declarative rules");
            Expect.equal(reg.size(), expectedCount, "registry size matches builtinRuleCount");
            Set<String> uniqueIds = new HashSet<>();
            for (PassiveRule rule : reg.rules()) {
                Expect.isTrue(rule.id() != null && !rule.id().isBlank(), "non-blank rule id");
                Expect.isTrue(uniqueIds.add(rule.id()), "unique rule id: " + rule.id());
            }
            Expect.equal(uniqueIds.size(), expectedCount, "unique rule IDs match builtinRuleCount");

            SuiteContext ctx = new SuiteContext();
            ctx.scope().includeSite(new HttpService("portal.example", 443, true));
            try (PassiveEngine engine = PassiveEngine.createDefault(ctx)) {
                String req = "GET /portal?next=https://evil.example/cb&api_key=SecretQueryKey12345 HTTP/1.1\r\n"
                        + "Host: portal.example\r\n"
                        + "Origin: https://evil.example\r\n"
                        + "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyMSJ9.\r\n\r\n";
                String resp = "HTTP/1.1 200 OK\r\n"
                        + "Content-Type: text/html; charset=utf-8\r\n"
                        + "Server: nginx/1.24.0\r\n"
                        + "Cache-Control: public, max-age=3600\r\n"
                        + "Access-Control-Allow-Origin: https://evil.example\r\n"
                        + "Access-Control-Allow-Credentials: true\r\n"
                        + "Set-Cookie: session=SuperSecretSessionToken98765; Path=/\r\n"
                        + "Location: https://evil.example/cb\r\n\r\n"
                        + "<html><body><script src=\"http://cdn.insecure.example/app.js\"></script>"
                        + "<form method=\"POST\" action=\"/transfer\"></form></body></html>";

                LogEntry entry = new LogEntry("proxy", new HttpService("portal.example", 443, true),
                        new HttpMessage(Bytes.bytes(req)));
                entry.setResponse(new HttpMessage(Bytes.bytes(resp)));
                ctx.store().add(entry);

                Expect.isTrue(engine.awaitIdle(5000), "default passive engine processed multi-pack fixture");
                Expect.equal(engine.ruleErrorCount(), 0L, "zero rule execution errors");

                Set<String> firedIds = new HashSet<>();
                for (Finding f : ctx.passiveFindings()) {
                    firedIds.add(f.ruleId());
                }
                Expect.isTrue(firedIds.contains("AX-PASSIVE-HDR-003"), "CSP rule fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-COOKIE-002"), "cookie attributes fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-CORS-001"), "CORS/CSRF pack CORS-001 fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-AUTH-002"), "Secrets/Auth pack AUTH-002 fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-DISC-002"), "Disclosure/Cache pack DISC-002 fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-CACHE-001"), "Disclosure/Cache pack CACHE-001 fired");
                Expect.isTrue(firedIds.contains("AX-PASSIVE-MIXED-001"), "Disclosure/Cache pack MIXED-001 fired");
            }
        });
    }

    private static byte[] legacy7ObjectSnapshot(HttpService svc, Issue legacyIssue) throws IOException {
        Scope scope = new Scope();
        scope.includeSite(svc);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(scope);
            oos.writeObject(new LinkedHashMap<String, String>());
            oos.writeObject(null); // session
            oos.writeObject(new ArrayList<>()); // reserved legacy slot
            oos.writeObject(new ArrayList<>(List.of(legacyIssue)));
            oos.writeObject(new LinkedHashMap<String, java.io.Serializable>()); // toolStates
            oos.writeObject(new ArrayList<>()); // tasks
            oos.flush();
        }
        return baos.toByteArray();
    }

    // ---- local loopback HTTPS origin helpers ----

    private static final class LoopbackHttpsOrigin {
        final X509Certificate caCert;
        final int port;
        private final SSLServerSocket serverSocket;
        private final Thread acceptThread;

        LoopbackHttpsOrigin() throws Exception {
            CertificateAuthority.Pair ca = CertificateAuthority.generateAuthorityPair("CN=M3a Live Origin CA, O=Axiom Test", 7);
            this.caCert = ca.cert();
            CertificateAuthority.Pair leaf = mintLeaf(ca, "127.0.0.1");

            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            char[] pwd = "test".toCharArray();
            ks.setKeyEntry("origin", leaf.key(), pwd, new java.security.cert.Certificate[]{leaf.cert(), ca.cert()});
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pwd);

            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(kmf.getKeyManagers(), null, new SecureRandom());
            this.serverSocket = (SSLServerSocket) sc.getServerSocketFactory().createServerSocket(0, 16, InetAddress.getLoopbackAddress());
            this.port = serverSocket.getLocalPort();

            this.acceptThread = new Thread(this::acceptLoop, "m3a-https-origin");
            this.acceptThread.setDaemon(true);
            this.acceptThread.start();
        }

        private void acceptLoop() {
            while (!serverSocket.isClosed()) {
                try (Socket client = serverSocket.accept()) {
                    client.setSoTimeout(5000);
                    readHeadBytes(client.getInputStream());
                    byte[] body = "{\"profile\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
                    String respHead = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                            + body.length + "\r\nConnection: close\r\n\r\n";
                    OutputStream out = client.getOutputStream();
                    out.write(respHead.getBytes(StandardCharsets.ISO_8859_1));
                    out.write(body);
                    out.flush();
                } catch (IOException ignored) {
                    if (serverSocket.isClosed()) break;
                }
            }
        }

        void close() {
            try { serverSocket.close(); } catch (IOException ignored) {}
            try { acceptThread.join(2000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
        }
    }

    private static CertificateAuthority.Pair mintLeaf(CertificateAuthority.Pair ca, String ip) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name issuer = new JcaX509CertificateHolder(ca.cert()).getSubject();
        X500Name subject = new X500Name("CN=" + ip + ", O=Axiom M3a Test");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer, BigInteger.valueOf(now), new Date(now - 3600_000L), new Date(now + 7L * 86400_000L),
                subject, kp.getPublic());
        b.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.iPAddress, ip)));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(ca.key());
        X509Certificate leaf = new JcaX509CertificateConverter().getCertificate(b.build(signer));
        return new CertificateAuthority.Pair(leaf, kp.getPrivate());
    }

    private static String toPem(X509Certificate cert) throws Exception {
        String b64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    private static SSLContext trustContextFor(X509Certificate cert) throws Exception {
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        ts.setCertificateEntry("proxy-ca", cert);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, tmf.getTrustManagers(), new SecureRandom());
        return sc;
    }

    private static SSLSocket openConnectTls(int proxyPort, String host, int targetPort, SSLContext sc) throws Exception {
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), proxyPort), 5000);
        raw.setSoTimeout(10_000);
        OutputStream out = raw.getOutputStream();
        InputStream in = raw.getInputStream();
        String authority = host + ":" + targetPort;
        out.write(("CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
        String connectReply = new String(readHeadBytes(in), StandardCharsets.ISO_8859_1);
        if (!connectReply.startsWith("HTTP/1.1 200")) {
            raw.close();
            throw new IOException("CONNECT refused: " + connectReply);
        }
        SSLSocket tls = (SSLSocket) sc.getSocketFactory().createSocket(raw, host, targetPort, true);
        tls.setUseClientMode(true);
        tls.setSoTimeout(10_000);
        tls.startHandshake();
        return tls;
    }

    private static HttpMessage readHttpResponse(InputStream in) throws IOException {
        byte[] headBytes = readHeadBytes(in);
        if (headBytes.length == 0) throw new IOException("unexpected EOF reading response head");
        HttpMessage head = new HttpMessage(headBytes);
        String cl = head.header("Content-Length");
        byte[] body;
        if (cl != null) {
            int len = Integer.parseInt(cl.trim());
            body = new byte[len];
            int off = 0;
            while (off < len) {
                int n = in.read(body, off, len - off);
                if (n < 0) throw new IOException("unexpected EOF");
                off += n;
            }
        } else {
            body = in.readAllBytes();
        }
        return new HttpMessage(Bytes.concat(headBytes, body));
    }

    private static byte[] readHeadBytes(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int match = 0;
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            if (b == '\r') {
                if (match == 0 || match == 2) match++;
                else match = 1;
            } else if (b == '\n') {
                if (match == 1 || match == 3) {
                    match++;
                    if (match == 4) break;
                } else if (match == 0) {
                    match = 2;
                } else {
                    break;
                }
            } else {
                match = 0;
            }
        }
        return buf.toByteArray();
    }

    private static int freeLoopbackPort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return probe.getLocalPort();
        }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ignored) {}
    }
}
