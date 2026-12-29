package opensuite.proxy;

import opensuite.core.SuiteContext;
import opensuite.engine.SecretBackend;
import opensuite.v1.V1DisposableSecretBackend;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

/**
 * Holds the certificate authority to being per-installation.
 *
 * <p>An intercepting proxy that shipped one authority in its build would be
 * handing every user the same private key: anyone with a copy of the product
 * could then sign a certificate any other user's browser already trusts, and
 * read their traffic. Nothing is shipped, and this is the case that says so:
 * a fresh directory must produce a fresh key, and an existing one must be
 * reused rather than silently replaced.
 */
public final class CertificateAuthorityIsolationTest {

    private interface Body { void run() throws Exception; }

    private static void check(String name, Body body) {
        Harness.test(name, () -> {
            try { body.run(); }
            catch (AssertionError e) { throw e; }
            catch (Exception e) { throw new AssertionError(e.toString(), e); }
        });
    }

    private static String keyFingerprint(CertificateAuthority ca) throws Exception {
        byte[] spki = ca.caCertificate().getPublicKey().getEncoded();
        byte[] d = MessageDigest.getInstance("SHA-256").digest(spki);
        StringBuilder s = new StringBuilder();
        for (byte b : d) s.append(String.format("%02x", b));
        return s.toString();
    }

    private static void delete(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }

    public void run() {
        Harness.suite("certificate authority is per installation");

        check("two installations never share a private key", () -> {
            Path a = Files.createTempDirectory("ca-a");
            Path b = Files.createTempDirectory("ca-b");
            try {
                String fa = keyFingerprint(new CertificateAuthority(a));
                String fb = keyFingerprint(new CertificateAuthority(b));
                Expect.isFalse(fa.equals(fb),
                        "two fresh installations were given the same CA key");
            } finally { delete(a); delete(b); }
        });

        check("an existing authority is reused, not replaced", () -> {
            Path dir = Files.createTempDirectory("ca-reuse");
            try {
                String first = keyFingerprint(new CertificateAuthority(dir));
                String second = keyFingerprint(new CertificateAuthority(dir));
                Expect.equal(second, first,
                        "reopening replaced the authority, breaking every client that trusted it");
            } finally { delete(dir); }
        });

        check("desktop credential adapter reopens a CA across backend instances without touching the OS vault", () -> {
            // Preserve only the bytes the native API would own. No Java CA or
            // backend instance is shared across the simulated launches.
            var vault = new java.util.HashMap<String, byte[]>();
            class Fixture extends NativeCaSecrets {
                @Override LookupResult perform(Arena arena, Action action, String id, MemorySegment secret) {
                    return switch (action) {
                        case CREATE -> result(vault.putIfAbsent(id, secret.toArray(ValueLayout.JAVA_BYTE)) == null
                                ? Status.OK : Status.ERROR);
                        case READ -> {
                            byte[] raw = vault.get(id);
                            if (raw == null) yield result(Status.MISSING);
                            yield readSecret(arena.allocateFrom(ValueLayout.JAVA_BYTE, raw), raw.length);
                        }
                        case DELETE -> result(vault.remove(id) == null ? Status.MISSING : Status.OK);
                    };
                }
            }
            Path dir = Files.createTempDirectory("ca-desktop");
            try {
                var first = new CertificateAuthority(dir, new Fixture());
                Expect.equal(first.custodyMode(), CertificateAuthority.CustodyMode.KEYRING_CUSTODY, "credential saved");
                String original = keyFingerprint(first);
                first.dispose();
                Expect.equal(vault.size(), 1, "one installation credential");
                String id = vault.keySet().iterator().next();
                byte[] password = vault.get(id);
                vault.put(id, new byte[0]);
                var temporary = new CertificateAuthority(dir, new Fixture());
                Expect.isFalse(original.equals(keyFingerprint(temporary)), "invalid native response gives a session key");
                Expect.equal(vault.get(id).length, 0, "invalid response does not trigger credential replacement");
                vault.put(id, password);
                var reopened = new CertificateAuthority(dir, new Fixture());
                Expect.equal(keyFingerprint(reopened), original, "recovered original CA");
                reopened.rotate();
                Expect.equal(keyFingerprint(new CertificateAuthority(dir, new Fixture())), keyFingerprint(reopened),
                        "rotated CA survives restart");
            } finally { delete(dir); }
        });

        check("the key is readable only by its owner", () -> {
            Path parent = Files.createTempDirectory("ca-perms");
            Path dir = parent.resolve("ca");
            try {
                CertificateAuthority ca = new CertificateAuthority(dir);
                if (Files.getFileAttributeView(ca.storePath(), java.nio.file.attribute.PosixFileAttributeView.class) != null) {
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)),
                            "rwx------", "the CA directory is accessible only to its owner");
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(ca.storePath())),
                            "rw-------", "the CA keystore is readable and writable only by its owner");
                } else {
                    // Windows: the access list names the owner and nobody else.
                    var dirAcl = Files.getFileAttributeView(dir, java.nio.file.attribute.AclFileAttributeView.class).getAcl();
                    Expect.equal(dirAcl.size(), 1, "one entry in the directory access list");
                    Expect.isTrue(dirAcl.get(0).principal().equals(Files.getOwner(dir)), "and it is the directory owner");
                    var acl = Files.getFileAttributeView(ca.storePath(), java.nio.file.attribute.AclFileAttributeView.class).getAcl();
                    Expect.equal(acl.size(), 1, "one entry in the access list");
                    Expect.isTrue(acl.get(0).principal().equals(Files.getOwner(ca.storePath())), "and it is the owner");
                }

                Path keyExport = parent.resolve("opensuite-ca-key.der");
                CertificateActions.writeExport(keyExport, true, ca.caKeyDer());
                if (Files.getFileAttributeView(keyExport, java.nio.file.attribute.PosixFileAttributeView.class) != null) {
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(keyExport)),
                            "rw-------", "exported private key is restricted to its owner");
                    // Reopening a permissive pre-existing store and overwriting a permissive PKCS#12 export both tighten to 0600.
                    Files.setPosixFilePermissions(ca.storePath(),
                            java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
                    new CertificateAuthority(dir);
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(ca.storePath())),
                            "rw-------", "pre-existing permissive CA store is tightened on load");

                    Path p12Export = parent.resolve("opensuite-ca.p12");
                    Files.writeString(p12Export, "stale");
                    Files.setPosixFilePermissions(p12Export,
                            java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
                    CertificateActions.writeExport(p12Export, true, ca.storeBytes("secret".toCharArray()));
                    Expect.equal(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(p12Export)),
                            "rw-------", "overwritten PKCS#12 export is restricted to its owner");
                } else {
                    var acl = Files.getFileAttributeView(keyExport, java.nio.file.attribute.AclFileAttributeView.class).getAcl();
                    Expect.equal(acl.size(), 1, "one entry in the exported key access list");
                    Expect.isTrue(acl.get(0).principal().equals(Files.getOwner(keyExport)), "and it is the owner");
                }
            } finally { delete(parent); }
        });

        check("legacy ca.p12 stores (opensuite / opentrap) migrate into SecretBackend custody and reject hardcoded passwords", () -> {
            for (String legacyPw : new String[]{ "opensuite", "opentrap" }) {
                Path dir = Files.createTempDirectory("ca-migrate-" + legacyPw);
                try {
                    CertificateAuthority.Pair pair = CertificateAuthority.generateAuthorityPair("CN=Legacy Test CA, O=Test");
                    String before = sha256Spki(pair.cert().getPublicKey().getEncoded());
                    Path legacyFile = dir.resolve("ca.p12");
                    char[] pw = legacyPw.toCharArray();
                    java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
                    ks.load(null, pw);
                    ks.setKeyEntry("ca", pair.key(), pw, new java.security.cert.Certificate[]{ pair.cert() });
                    try (var out = Files.newOutputStream(legacyFile)) { ks.store(out, pw); }

                    byte[] saved = Files.readAllBytes(legacyFile);
                    var temporary = new CertificateAuthority(dir, SecretBackend.UNCONFIGURED);
                    Expect.isFalse(keyFingerprint(temporary).equals(before), "no fixed-password CA in active use");
                    Expect.isTrue(java.util.Arrays.equals(saved, Files.readAllBytes(legacyFile)), "legacy file retained");
                    Expect.isFalse(Files.exists(temporary.storePath()), "no unprotected replacement");

                    opensuite.v1.V1DisposableSecretBackend backend = new opensuite.v1.V1DisposableSecretBackend();
                    CertificateAuthority migrated = CertificateAuthority.openDailyDriver(dir, backend);
                    Expect.isTrue(migrated.migratedFromLegacy(), "legacy store flagged as migrated for " + legacyPw);
                    Expect.equal(keyFingerprint(migrated), before, "migrated authority keeps exact CA key");
                    Expect.isFalse(Files.exists(legacyFile), "legacy ca.p12 deleted after migration");
                    Expect.isTrue(Files.exists(dir.resolve("ca-v1.p12")), "ca-v1.p12 created");
                    boolean fixedPwRejected = false;
                    try { CertificateAuthority.loadProtectedStore(dir.resolve("ca-v1.p12"), pw); }
                    catch (Exception expected) { fixedPwRejected = true; }
                    Expect.isTrue(fixedPwRejected, "migrated ca-v1.p12 rejects legacy password " + legacyPw);

                    CertificateAuthority reopened = CertificateAuthority.openDailyDriver(dir, backend);
                    Expect.isFalse(reopened.migratedFromLegacy(), "subsequent open does not re-migrate");
                    Expect.equal(keyFingerprint(reopened), before, "reopened custody CA keeps same key");
                } finally { delete(dir); }
            }
        });

        check("failed lookups keep the CA file and credential intact and report the fallback", () -> {
            Path dir = Files.createTempDirectory("ca-preserve");
            try {
                V1DisposableSecretBackend backend = new V1DisposableSecretBackend();
                CertificateAuthority first = new CertificateAuthority(dir, backend);
                byte[] saved = Files.readAllBytes(first.storePath());
                for (SecretBackend.Status status : SecretBackend.Status.values()) {
                    if (status == SecretBackend.Status.OK) continue;
                    SecretBackend failing = new SecretBackend() {
                        @Override public StoreResult store(String id, String l, String u, String s) {
                            throw new AssertionError("unexpected credential overwrite");
                        }
                        @Override public LookupResult lookup(String id) {
                            return new LookupResult(status, null, "private diagnostic");
                        }
                        @Override public StoreResult delete(String id) {
                            throw new AssertionError("unexpected credential deletion");
                        }
                    };
                    SuiteContext ctx = new SuiteContext();
                    ProxyServer server = new ProxyServer(ctx, dir, failing);
                    try {
                        Expect.isFalse(keyFingerprint(first).equals(keyFingerprint(server.ca())), "temporary CA");
                        Expect.isTrue(ctx.alerts().stream().anyMatch(a -> a.message.contains(status.name())
                                && a.message.contains("session CA") && !a.message.contains("private diagnostic")),
                                "fallback reason without backend details");
                        Expect.isTrue(java.util.Arrays.equals(saved, Files.readAllBytes(first.storePath())), "original store");
                        Expect.equal(keyFingerprint(new CertificateAuthority(dir, backend)), keyFingerprint(first),
                                "original CA returns after " + status);
                    } finally { server.stopAll(); }
                }
            } finally { delete(dir); }
        });

        check("concurrent CA open leaves the first authority recoverable", () -> {
            Path dir = Files.createTempDirectory("ca-lock");
            try {
                var backend = new V1DisposableSecretBackend();
                var original = new CertificateAuthority(dir, backend);
                try (var ch = opensuite.core.PrivateFiles.openForWrite(dir.resolve("ca-v1.lock"));
                     var lock = ch.lock()) {
                    var temporary = new CertificateAuthority(dir, backend);
                    Expect.isTrue(temporary.custodyDetail().contains("LOCKED"), "busy lock reported");
                    Expect.isFalse(keyFingerprint(original).equals(keyFingerprint(temporary)), "separate session key");
                }
                Expect.equal(keyFingerprint(new CertificateAuthority(dir, backend)), keyFingerprint(original),
                        "lock release restores original CA");
            } finally { delete(dir); }
        });

        check("a failed rotation leaves both the active key and the saved CA intact", () -> {
            Path dir = Files.createTempDirectory("ca-rotation-failure");
            try {
                var backend = new V1DisposableSecretBackend();
                var ca = new CertificateAuthority(dir, backend);
                String original = keyFingerprint(ca);
                byte[] saved = Files.readAllBytes(ca.storePath());
                try (var ch = opensuite.core.PrivateFiles.openForWrite(dir.resolve("ca-v1.lock"));
                     var lock = ch.lock()) {
                    try {
                        ca.rotate();
                        throw new AssertionError("rotation must refuse a busy store");
                    } catch (opensuite.v1.V1CertificateCustody.CustodyException expected) {
                        Expect.equal(expected.backendStatus(), SecretBackend.Status.LOCKED, "busy store");
                    }
                }
                Expect.equal(keyFingerprint(ca), original, "the live CA is unchanged");
                Expect.isTrue(java.util.Arrays.equals(saved, Files.readAllBytes(ca.storePath())), "the file is unchanged");
                Expect.equal(keyFingerprint(new CertificateAuthority(dir, backend)), original, "restart after failed rotation");
            } finally { delete(dir); }
        });

        check("live CA rotation replaces keypair, updates custody store, and invalidates leaf cache", () -> {
            Path dir = Files.createTempDirectory("ca-rotate");
            try {
                opensuite.v1.V1DisposableSecretBackend backend = new opensuite.v1.V1DisposableSecretBackend();
                CertificateAuthority ca = CertificateAuthority.openDailyDriver(dir, backend);
                String before = keyFingerprint(ca);
                var ctxBefore = ca.contextFor("example.test");
                ca.rotate();
                String after = keyFingerprint(ca);
                Expect.isFalse(after.equals(before), "rotation generates a new CA key");
                Expect.isTrue(ca.contextFor("example.test") != ctxBefore, "rotation invalidates cached leaf contexts");
                Expect.equal(keyFingerprint(CertificateAuthority.openDailyDriver(dir, backend)), after,
                        "rotated CA persists in ca-v1.p12");
            } finally { delete(dir); }
        });

        check("unreadable stores stay in place and can be recovered without changing the credential", () -> {
            Path dir = Files.createTempDirectory("ca-broken");
            try {
                var backend = new V1DisposableSecretBackend();
                var original = new CertificateAuthority(dir, backend);
                byte[] saved = Files.readAllBytes(original.storePath());
                Files.write(original.storePath(), original.caCertificateDer());
                var temporary = new CertificateAuthority(dir, backend);
                Expect.isTrue(temporary.custodyDetail().contains("session CA"), "temporary CA in use");
                Expect.isTrue(java.util.Arrays.equals(original.caCertificateDer(),
                        Files.readAllBytes(original.storePath())), "unreadable file preserved in place");
                Files.write(original.storePath(), saved);
                Expect.equal(keyFingerprint(new CertificateAuthority(dir, backend)), keyFingerprint(original),
                        "restored store still opens");
                var replacement = new CertificateAuthority(dir, backend);
                replacement.rotate();
                Expect.equal(replacement.caCertificate().getBasicConstraints(), 0, "new CA only signs leaves");
                Files.write(original.storePath(), saved);
                Expect.equal(keyFingerprint(new CertificateAuthority(dir, backend)), keyFingerprint(original),
                        "the pre-rotation file still has its matching credential");
            } finally { delete(dir); }
        });

        check("unreadable legacy file is preserved without creating a replacement", () -> {
            Path dir = Files.createTempDirectory("ca-legacy-broken");
            try {
                Path legacy = Files.writeString(dir.resolve("ca.p12"), "invalid fixture");
                var temporary = new CertificateAuthority(dir, new V1DisposableSecretBackend());
                Expect.equal(Files.readString(legacy), "invalid fixture", "original legacy file retained");
                Expect.isFalse(Files.exists(temporary.storePath()), "no new store");
            } finally { delete(dir); }
        });

        check("a certificate and key exported from one installation are imported into another", () -> {
            Path a = Files.createTempDirectory("ca-from"), b = Files.createTempDirectory("ca-to");
            try {
                CertificateAuthority from = new CertificateAuthority(a), to = new CertificateAuthority(b);
                Path cert = a.resolve("c.der"), key = a.resolve("k.der"), store = a.resolve("s.p12");
                Files.write(cert, from.caCertificateDer());
                Files.write(key, from.caKeyDer());
                to.adopt(CertificateAuthority.readFiles(cert, key));
                Expect.equal(keyFingerprint(to), keyFingerprint(from), "DER certificate and key");
                Expect.equal(keyFingerprint(new CertificateAuthority(b)), keyFingerprint(from), "kept at the next start");

                Files.write(store, from.storeBytes("secret".toCharArray()));
                Path c = Files.createTempDirectory("ca-to2");
                try {
                    CertificateAuthority other = new CertificateAuthority(c);
                    other.adopt(CertificateAuthority.readStore(store, "secret".toCharArray()));
                    Expect.equal(keyFingerprint(other), keyFingerprint(from), "PKCS#12 keystore");
                    Expect.isTrue(other.contextFor("example.com") != null, "and it signs for a host");
                } finally { delete(c); }
            } finally { delete(a); delete(b); }
        });

        check("a wrong file is refused and the authority in use stays", () -> {
            Path a = Files.createTempDirectory("ca-x"), b = Files.createTempDirectory("ca-y");
            try {
                CertificateAuthority mine = new CertificateAuthority(a), theirs = new CertificateAuthority(b);
                String before = keyFingerprint(mine);
                Path cert = a.resolve("c.der"), key = a.resolve("k.der"), store = a.resolve("s.p12");
                Files.write(cert, theirs.caCertificateDer());
                Files.write(key, mine.caKeyDer());
                Files.write(store, theirs.storeBytes("secret".toCharArray()));
                String[] said = new String[4];
                try { CertificateAuthority.readStore(cert, "x".toCharArray()); } catch (Exception e) { said[0] = e.getMessage(); }
                try { CertificateAuthority.readFiles(cert, key); } catch (Exception e) { said[1] = e.getMessage(); }
                try { CertificateAuthority.readStore(store, "wrong".toCharArray()); } catch (Exception e) { said[2] = e.getMessage(); }
                try { CertificateAuthority.readFiles(key, cert); } catch (Exception e) { said[3] = e.getMessage(); }
                Expect.equal(said[0], "The file is not a PKCS#12 keystore.", "a certificate given as a keystore");
                Expect.equal(said[1], "The private key does not belong to the certificate.", "a key of another certificate");
                Expect.equal(said[2], "The password is wrong.", "a wrong password");
                Expect.equal(said[3], "The certificate file is not an X.509 certificate.", "the two files the wrong way round");
                Expect.equal(keyFingerprint(new CertificateAuthority(a)), before, "the store on disk is untouched");
            } finally { delete(a); delete(b); }
        });

    }

    private static String sha256Spki(byte[] spki) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(spki);
        StringBuilder s = new StringBuilder();
        for (byte b : d) s.append(String.format("%02x", b));
        return s.toString();
    }
}
