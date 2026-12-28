package opensuite.engine;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifies metadata/secret separation, collision-free opaque IDs, explicit
 * backend status handling without plaintext fallback, consent-based legacy
 * migration, and FedoraSecretService CLI formatting using mock backends and
 * synthetic fixtures only (never accessing any real keyring).
 */
public final class LoginStoreTest {

    private static final class MockSecretBackend implements SecretBackend {
        final Map<String, String> vault = new HashMap<>();
        Status forcedStoreStatus;
        Status forcedLookupStatus;
        Status forcedDeleteStatus;
        boolean corruptReadBack;

        @Override
        public StoreResult store(String itemId, String label, String username, String secret) {
            if (forcedStoreStatus != null) return new StoreResult(forcedStoreStatus, "forced " + forcedStoreStatus);
            vault.put(itemId, secret);
            return new StoreResult(Status.OK, "stored in mock");
        }

        @Override
        public LookupResult lookup(String itemId) {
            if (forcedLookupStatus != null) return new LookupResult(forcedLookupStatus, null, "forced " + forcedLookupStatus);
            if (!vault.containsKey(itemId)) return new LookupResult(Status.MISSING, null, "not in mock");
            String val = vault.get(itemId);
            if (corruptReadBack) val = val + "-mismatch";
            return new LookupResult(Status.OK, val, "ok");
        }

        @Override
        public StoreResult delete(String itemId) {
            if (forcedDeleteStatus != null) return new StoreResult(forcedDeleteStatus, "forced " + forcedDeleteStatus);
            return vault.remove(itemId) != null
                    ? new StoreResult(Status.OK, "deleted")
                    : new StoreResult(Status.MISSING, "not in mock");
        }
    }

    public void run() {
        Harness.suite("login store and secret backend isolation");

        Harness.test("credentials separate metadata from secret storage with owner-only files", () -> {
            withMockBackend((home, mock) -> {
                LoginStore.Credentials cred = new LoginStore.Credentials("admin login", "alice", "s3cr3t");
                LoginStore.save(cred);
                LoginStore.RecordedLogin rec = new LoginStore.RecordedLogin();
                rec.label = "recorded flow";
                rec.script = "click(#go)";
                rec.statusUrl = "https://example.test/me";
                rec.confirmationText = "Signed in";
                LoginStore.save(rec);

                Path dir = home.resolve(".opensuite/library/login");
                try (var s = Files.list(dir)) {
                    Expect.equal((int) s.filter(p -> p.getFileName().toString().endsWith(".new")).count(), 0,
                            "no leftover temp files");
                }
                assertOwnerOnlyDir(dir);
                List<LoginStore.EntrySummary> entries = LoginStore.listEntries();
                Expect.equal(entries.size(), 2, "two verified entries listed");
                for (LoginStore.EntrySummary e : entries) {
                    assertOwnerOnlyFile(e.file());
                    if ("credentials".equals(e.kind())) {
                        String raw = Files.readString(e.file(), StandardCharsets.UTF_8);
                        Expect.isFalse(raw.contains("s3cr3t"), "secret password must not appear in metadata file");
                        Expect.isFalse(raw.contains("password="), "password property omitted from v2 metadata");
                        Expect.isTrue(e.secretBacked() && !e.legacyPlaintext(), "entry marked secret-backed");
                    }
                }

                Expect.equal(LoginStore.names(), List.of("admin login", "recorded flow"), "names sorted");
                Object loadedCred = LoginStore.load("admin login");
                Expect.isTrue(loadedCred instanceof LoginStore.Credentials, "credentials type");
                Expect.equal(((LoginStore.Credentials) loadedCred).username, "alice", "username round-trips");
                Expect.equal(((LoginStore.Credentials) loadedCred).password, "s3cr3t", "password round-trips via mock backend");
                Object loadedRec = LoginStore.load("recorded flow");
                Expect.isTrue(loadedRec instanceof LoginStore.RecordedLogin, "recorded type");
                Expect.equal(((LoginStore.RecordedLogin) loadedRec).script, "click(#go)", "script round-trips");
            });
        });

        Harness.test("distinct labels sharing sanitized prefixes do not collide or overwrite", () -> {
            withMockBackend((home, mock) -> {
                LoginStore.Credentials slash = new LoginStore.Credentials("admin/prod", "alice", "pw-slash");
                LoginStore.Credentials colon = new LoginStore.Credentials("admin:prod", "bob", "pw-colon");
                Expect.isTrue(LoginStore.saveOutcome(slash, false).ok(), "slash label saved");
                Expect.isTrue(LoginStore.saveOutcome(colon, false).ok(), "colon label saved separately");

                List<LoginStore.EntrySummary> entries = LoginStore.listEntries();
                Expect.equal(entries.size(), 2, "both entries coexist on disk");
                Expect.isFalse(entries.get(0).file().equals(entries.get(1).file()), "distinct metadata filenames");

                LoginStore.LoadOutcome a = LoginStore.loadOutcome("admin/prod");
                LoginStore.LoadOutcome b = LoginStore.loadOutcome("admin:prod");
                Expect.equal(((LoginStore.Credentials) a.item()).password, "pw-slash", "slash entry keeps its password");
                Expect.equal(((LoginStore.Credentials) b.item()).password, "pw-colon", "colon entry keeps its password");

                // Duplicate exact label requires explicit overwrite consent.
                LoginStore.SaveOutcome dup = LoginStore.saveOutcome(new LoginStore.Credentials("admin/prod", "alice", "new"), false);
                Expect.equal(dup.status(), LoginStore.Status.ALREADY_EXISTS, "duplicate label asks before overwrite");
                Expect.isTrue(LoginStore.saveOutcome(new LoginStore.Credentials("admin/prod", "alice", "updated"), true).ok(),
                        "explicit overwrite succeeds");
                Expect.equal(((LoginStore.Credentials) LoginStore.load("admin/prod")).password, "updated", "overwritten password reloads");
            });
        });

        Harness.test("unavailable, locked, missing and canceled backends never fall back to plaintext", () -> {
            withMockBackend((home, mock) -> {
                Path dir = home.resolve(".opensuite/library/login");
                for (SecretBackend.Status fail : List.of(
                        SecretBackend.Status.UNAVAILABLE, SecretBackend.Status.LOCKED, SecretBackend.Status.CANCELED)) {
                    mock.forcedStoreStatus = fail;
                    LoginStore.SaveOutcome out = LoginStore.saveOutcome(
                            new LoginStore.Credentials("blocked-" + fail, "u", "secret-" + fail), false);
                    Expect.isFalse(out.ok(), "save fails explicitly on " + fail);
                    Expect.isTrue(!Files.exists(dir) || Files.list(dir).findAny().isEmpty(),
                            "no metadata or plaintext file created on " + fail);
                }
                mock.forcedStoreStatus = null;

                // Default UNCONFIGURED backend also refuses plaintext storage.
                LoginStore.setSecretBackend(SecretBackend.UNCONFIGURED);
                boolean threw = false;
                try { LoginStore.save(new LoginStore.Credentials("unconfigured", "u", "pw")); }
                catch (LoginStore.SecretStorageException expected) {
                    threw = expected.status() == LoginStore.Status.UNAVAILABLE;
                }
                Expect.isTrue(threw, "UNCONFIGURED backend throws SecretStorageException(UNAVAILABLE)");
                LoginStore.setSecretBackend(mock);

                // Save cleanly, then verify lookup failures and recovery.
                LoginStore.Credentials c = new LoginStore.Credentials("svc-login", "carol", "pw1");
                LoginStore.save(c);
                mock.forcedLookupStatus = SecretBackend.Status.LOCKED;
                Expect.equal(LoginStore.loadOutcome(c.id).status(), LoginStore.Status.LOCKED, "locked status propagated");
                mock.forcedLookupStatus = SecretBackend.Status.CANCELED;
                Expect.equal(LoginStore.loadOutcome(c.id).status(), LoginStore.Status.CANCELED, "canceled status propagated");
                mock.forcedLookupStatus = SecretBackend.Status.UNAVAILABLE;
                Expect.equal(LoginStore.loadOutcome(c.id).status(), LoginStore.Status.UNAVAILABLE, "unavailable status propagated");
                mock.forcedLookupStatus = null;

                // Missing secret recovery via updateSecret and deleteEntry.
                mock.vault.remove(c.id);
                Expect.equal(LoginStore.loadOutcome(c.id).status(), LoginStore.Status.MISSING, "missing secret reported");
                Expect.isTrue(LoginStore.updateSecret(c.id, "recovered-pw").ok(), "missing secret recovered");
                Expect.equal(((LoginStore.Credentials) LoginStore.load(c.id)).password, "recovered-pw", "recovered secret loads");
                Expect.isTrue(LoginStore.deleteEntry(c.id).ok(), "entry deleted cleanly");
                Expect.equal(LoginStore.listEntries().size(), 0, "metadata removed after delete");
            });
        });

        Harness.test("legacy plaintext files require explicit consent to migrate and verify read-back before removal", () -> {
            withMockBackend((home, mock) -> {
                Path dir = home.resolve(".opensuite/library/login");
                Files.createDirectories(dir);
                Path legacy = dir.resolve("legacy.txt");
                Files.writeString(legacy, "kind=credentials\nlabel=legacy\nusername=bob\npassword=old-secret\n");
                if (Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null) {
                    Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
                    Files.setPosixFilePermissions(legacy, PosixFilePermissions.fromString("rw-r--r--"));
                }

                // Loading does NOT silently auto-migrate, while PrivateFiles tightens permissions.
                LoginStore.LoadOutcome lo = LoginStore.loadOutcome("legacy");
                Expect.equal(lo.status(), LoginStore.Status.LEGACY_PLAINTEXT, "legacy status surfaced for consent");
                Expect.equal(((LoginStore.Credentials) lo.item()).password, "old-secret", "legacy secret readable");
                Expect.isTrue(Files.exists(legacy), "legacy file preserved before consent");
                assertOwnerOnlyDir(dir);
                assertOwnerOnlyFile(legacy);

                // Failed backend store preserves legacy file.
                mock.forcedStoreStatus = SecretBackend.Status.LOCKED;
                LoginStore.MigrationOutcome mLocked = LoginStore.migrateLegacy("legacy");
                Expect.equal(mLocked.status(), LoginStore.Status.LOCKED, "locked migration aborted");
                Expect.isTrue(Files.exists(legacy), "legacy file preserved on locked migration");
                mock.forcedStoreStatus = null;

                // Failed read-back verification cleans up orphan secret and preserves legacy file.
                mock.corruptReadBack = true;
                LoginStore.MigrationOutcome mMismatch = LoginStore.migrateLegacy("legacy");
                Expect.isFalse(mMismatch.ok(), "read-back mismatch aborts migration");
                Expect.isTrue(Files.exists(legacy), "legacy file preserved on read-back mismatch");
                Expect.equal(mock.vault.size(), 0, "mismatched secret cleaned up from mock vault");
                mock.corruptReadBack = false;

                // Successful consented migration removes legacy plaintext and writes passwordless metadata.
                LoginStore.MigrationOutcome mOk = LoginStore.migrateLegacy("legacy");
                Expect.isTrue(mOk.ok(), "consented migration succeeds");
                Expect.isFalse(Files.exists(legacy), "legacy plaintext file removed after read-back verification");
                LoginStore.LoadOutcome after = LoginStore.loadOutcome(mOk.id());
                Expect.equal(after.status(), LoginStore.Status.OK, "migrated entry loads from Secret Service");
                Expect.equal(((LoginStore.Credentials) after.item()).password, "old-secret", "migrated secret matches");
                List<LoginStore.EntrySummary> list = LoginStore.listEntries();
                Expect.equal(list.size(), 1, "one migrated entry remains");
                Expect.isFalse(Files.readString(list.get(0).file()).contains("old-secret"), "no plaintext in migrated file");
            });
        });

        Harness.test("damaged files and symlinks are rejected and hidden from entry enumeration", () -> {
            withMockBackend((home, mock) -> {
                Path dir = home.resolve(".opensuite/library/login");
                Files.createDirectories(dir);
                Files.writeString(dir.resolve("damaged.txt"), "kind=credentials\nusername=a\\u00zz\n");
                Path external = home.resolve("outside.txt");
                Files.writeString(external, "kind=credentials\nlabel=sym\nusername=x\npassword=y\n");
                try { Files.createSymbolicLink(dir.resolve("sym.txt"), external); } catch (Exception ignored) {}

                Expect.equal(LoginStore.listEntries().size(), 0, "damaged and symlinked files excluded from listing");
                Expect.isNull(LoginStore.load("damaged"), "damaged file loads as null");
                Expect.equal(LoginStore.loadOutcome("damaged").status(), LoginStore.Status.INVALID, "damaged status INVALID");
            });
        });

        Harness.test("FedoraSecretService formats pipe-based secret-tool calls and classifies outcomes without touching live keyring", () -> {
            Path fakeTool = null;
            try {
                fakeTool = Files.createTempFile("fake-secret-tool", "");
                fakeTool.toFile().setExecutable(true);
                final String[] capturedCmd = { "" };
                final String[] capturedStdin = { "" };
                final FedoraSecretService.ExecResult[] nextResult = { new FedoraSecretService.ExecResult(0, "", "", false) };
                FedoraSecretService svc = new FedoraSecretService(fakeTool, (cmd, stdin, timeout) -> {
                    capturedCmd[0] = String.join(" ", cmd);
                    capturedStdin[0] = stdin == null ? "" : new String(stdin, StandardCharsets.UTF_8);
                    return nextResult[0];
                }, true);

                SecretBackend.StoreResult sr = svc.store("id-123", "My App", "alice", "top-secret-pw");
                Expect.isTrue(sr.ok(), "mocked store succeeds");
                Expect.isFalse(capturedCmd[0].contains("top-secret-pw"), "secret never passed in command line");
                Expect.isFalse(capturedCmd[0].contains("alice"), "username not exposed in lookup attributes");
                Expect.equal(capturedStdin[0], "top-secret-pw", "secret sent over stdin pipe");

                nextResult[0] = new FedoraSecretService.ExecResult(0, "top-secret-pw\n", "", false);
                SecretBackend.LookupResult lr = svc.lookup("id-123");
                Expect.isTrue(lr.ok() && "top-secret-pw".equals(lr.secret()), "mocked lookup trims trailing newline");

                nextResult[0] = new FedoraSecretService.ExecResult(1, "", "Collection is locked", false);
                Expect.equal(svc.lookup("id-123").status(), SecretBackend.Status.LOCKED, "locked error classified");

                nextResult[0] = new FedoraSecretService.ExecResult(1, "", "User dismissed unlock prompt", false);
                Expect.equal(svc.lookup("id-123").status(), SecretBackend.Status.CANCELED, "canceled error classified");

                nextResult[0] = new FedoraSecretService.ExecResult(1, "", "Cannot autolaunch D-Bus without X11 $DISPLAY", false);
                Expect.equal(svc.lookup("id-123").status(), SecretBackend.Status.UNAVAILABLE, "dbus error classified");

                nextResult[0] = new FedoraSecretService.ExecResult(1, "", "", false);
                Expect.equal(svc.lookup("id-123").status(), SecretBackend.Status.MISSING, "empty exit-1 lookup classified MISSING");

                nextResult[0] = new FedoraSecretService.ExecResult(-1, "", "timed out", true);
                Expect.equal(svc.lookup("id-123").status(), SecretBackend.Status.UNAVAILABLE, "timeout classified UNAVAILABLE");
            } catch (Exception e) {
                throw new AssertionError(e);
            } finally {
                if (fakeTool != null) try { Files.deleteIfExists(fakeTool); } catch (Exception ignored) {}
            }
        });
    }

    private interface MockBody { void run(Path home, MockSecretBackend mock) throws Exception; }

    private static void withMockBackend(MockBody body) {
        String prevHome = System.getProperty("user.home");
        SecretBackend prevBackend = LoginStore.secretBackend();
        Path home = null;
        try {
            home = Files.createTempDirectory("opensuite-login-home");
            System.setProperty("user.home", home.toString());
            MockSecretBackend mock = new MockSecretBackend();
            LoginStore.setSecretBackend(mock);
            body.run(home, mock);
        } catch (AssertionError e) {
            throw e;
        } catch (Exception e) {
            throw new AssertionError(e.toString(), e);
        } finally {
            LoginStore.setSecretBackend(prevBackend);
            if (prevHome != null) System.setProperty("user.home", prevHome);
            if (home != null) delete(home);
        }
    }

    private static void assertOwnerOnlyDir(Path dir) throws Exception {
        if (Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null) {
            Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir)),
                    "rwx------", "login directory permissions");
        } else {
            var acl = Files.getFileAttributeView(dir, AclFileAttributeView.class).getAcl();
            Expect.equal(acl.size(), 1, "one entry in directory ACL");
            Expect.isTrue(acl.get(0).principal().equals(Files.getOwner(dir)), "directory ACL belongs to owner");
        }
    }

    private static void assertOwnerOnlyFile(Path file) throws Exception {
        if (Files.getFileAttributeView(file, PosixFileAttributeView.class) != null) {
            Expect.equal(PosixFilePermissions.toString(Files.getPosixFilePermissions(file)),
                    "rw-------", "login file permissions");
        } else {
            var acl = Files.getFileAttributeView(file, AclFileAttributeView.class).getAcl();
            Expect.equal(acl.size(), 1, "one entry in file ACL");
            Expect.isTrue(acl.get(0).principal().equals(Files.getOwner(file)), "file ACL belongs to owner");
        }
    }

    private static void delete(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }
}
