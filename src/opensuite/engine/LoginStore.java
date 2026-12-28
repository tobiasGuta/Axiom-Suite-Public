package opensuite.engine;

import opensuite.core.PrivateFiles;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.UUID;

/**
 * Application logins a scan can use: username/password credentials and
 * recorded login sequences.
 *
 * <p>Metadata is stored in owner-only files under
 * {@code ~/.opensuite/library/login/} using collision-free opaque IDs.
 * Credential passwords are stored only via {@link SecretBackend} and never
 * silently written in plaintext when the backend is unavailable, locked, or
 * canceled. Legacy plaintext credential files remain readable with explicit
 * consent-based migration.
 */
public final class LoginStore {
    private LoginStore() {}

    public static final String BACKEND_SECRET_SERVICE = "secret-service";

    public enum Status {
        OK,
        LEGACY_PLAINTEXT,
        MISSING,
        LOCKED,
        UNAVAILABLE,
        CANCELED,
        INVALID,
        ALREADY_EXISTS,
        ERROR
    }

    public record EntrySummary(
            String id,
            String label,
            String kind,
            boolean legacyPlaintext,
            boolean secretBacked,
            Instant lastModified,
            Path file) {}

    public record SaveOutcome(Status status, String id, String detail) {
        public boolean ok() { return status == Status.OK; }
    }

    public record LoadOutcome(Status status, String id, Object item, Path legacyFile, String detail) {
        public boolean ok() { return status == Status.OK || status == Status.LEGACY_PLAINTEXT; }
    }

    public record MigrationOutcome(Status status, String id, String detail) {
        public boolean ok() { return status == Status.OK; }
    }

    public static final class SecretStorageException extends IOException {
        private final Status status;

        public SecretStorageException(Status status, String message) {
            super(message);
            this.status = status;
        }

        public Status status() { return status; }
    }

    public static final class Credentials implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public String label = "", username = "", password = "";
        public transient String id = "";
        public Credentials() {}
        public Credentials(String label, String username, String password) {
            this.label = label;
            this.username = username;
            this.password = password;
        }
    }

    public static final class RecordedLogin implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        public String label = "", script = "", statusUrl = "", confirmationText = "";
        public transient String id = "";
        public RecordedLogin() {}
    }

    private static volatile SecretBackend secretBackend = SecretBackend.UNCONFIGURED;

    /** Configure the secret backend (for example a mock backend in tests or an approved platform provider). */
    public static void setSecretBackend(SecretBackend backend) {
        secretBackend = backend == null ? SecretBackend.UNCONFIGURED : backend;
    }

    public static SecretBackend secretBackend() {
        return secretBackend;
    }

    private static Path dir() {
        return Path.of(System.getProperty("user.home", "."), ".opensuite", "library", "login");
    }

    public static void save(Credentials c) throws IOException {
        SaveOutcome res = saveOutcome(c, true);
        if (!res.ok()) throw new SecretStorageException(res.status(), res.detail());
    }

    public static synchronized SaveOutcome saveOutcome(Credentials c, boolean overwrite) {
        if (c == null || c.label == null || c.label.isBlank()) {
            return new SaveOutcome(Status.INVALID, null, "Credential label must not be empty.");
        }
        String label = c.label.strip();
        String username = c.username == null ? "" : c.username;
        String password = c.password == null ? "" : c.password;

        EntrySummary match = findMatchingEntry(c.id, label, "credentials");
        if (match != null && !overwrite && (c.id == null || c.id.isBlank())) {
            return new SaveOutcome(Status.ALREADY_EXISTS, match.id(),
                    "An entry named '" + label + "' already exists.");
        }

        String id = (match != null && match.secretBacked()) ? match.id() : UUID.randomUUID().toString();
        SecretBackend backend = secretBackend;
        SecretBackend.StoreResult stored = backend.store(id, label, username, password);
        if (!stored.ok()) {
            return new SaveOutcome(mapBackendStatus(stored.status()), id, stored.detail());
        }

        Properties p = new Properties();
        p.setProperty("version", "2");
        p.setProperty("kind", "credentials");
        p.setProperty("id", id);
        p.setProperty("label", label);
        p.setProperty("username", username);
        p.setProperty("secretBackend", BACKEND_SECRET_SERVICE);

        Path target;
        try {
            target = writeMetadata(label, id, p);
        } catch (IOException e) {
            if (match == null || !match.secretBacked()) {
                backend.delete(id);
            }
            return new SaveOutcome(Status.ERROR, id, "Could not write login metadata: " + e.getMessage());
        }

        if (match != null && !match.file().equals(target)) {
            try { Files.deleteIfExists(match.file()); }
            catch (IOException e) {
                return new SaveOutcome(Status.ERROR, id,
                        "Saved new metadata, but could not remove previous entry " + match.file().getFileName() + ": " + e.getMessage());
            }
        }
        c.id = id;
        c.label = label;
        return new SaveOutcome(Status.OK, id, "Saved credential metadata locally and secret in Secret Service.");
    }

    public static synchronized void save(RecordedLogin r) throws IOException {
        if (r == null || r.label == null || r.label.isBlank()) {
            throw new IOException("Recorded login label must not be empty.");
        }
        String label = r.label.strip();
        EntrySummary match = findMatchingEntry(r.id, label, "recorded");
        String id = (match != null && !match.legacyPlaintext()) ? match.id() : UUID.randomUUID().toString();

        Properties p = new Properties();
        p.setProperty("version", "2");
        p.setProperty("kind", "recorded");
        p.setProperty("id", id);
        p.setProperty("label", label);
        p.setProperty("script", r.script == null ? "" : r.script);
        p.setProperty("statusUrl", r.statusUrl == null ? "" : r.statusUrl);
        p.setProperty("confirmationText", r.confirmationText == null ? "" : r.confirmationText);

        Path target = writeMetadata(label, id, p);
        if (match != null && !match.file().equals(target)) {
            Files.deleteIfExists(match.file());
        }
        r.id = id;
        r.label = label;
    }

    private static Path writeMetadata(String label, String id, Properties p) throws IOException {
        Path d = dir();
        PrivateFiles.ensureDirectory(d);
        Path target = d.resolve(metadataFileName(label, id));
        Path fresh = PrivateFiles.createTempFile(d, "login-", ".new");
        try {
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) PrivateFiles.requireOwnerOnlyFile(target);
            try (var w = new BufferedWriter(new OutputStreamWriter(Channels.newOutputStream(
                    PrivateFiles.openForWrite(fresh)), StandardCharsets.UTF_8))) {
                p.store(w, "Open Suite application login");
            }
            PrivateFiles.replace(fresh, target);
            return target;
        } finally {
            Files.deleteIfExists(fresh);
        }
    }

    /** List verified login entries using owner-only file checks without touching Secret Service. */
    public static synchronized List<EntrySummary> listEntries() {
        List<EntrySummary> out = new ArrayList<>();
        Path d = dir();
        if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) return out;
        try { PrivateFiles.ensureDirectory(d); }
        catch (IOException e) { return out; }

        try (var ds = Files.newDirectoryStream(d, "*.txt")) {
            for (Path f : ds) {
                ParsedFile parsed = readVerifiedFile(f);
                if (parsed != null) out.add(parsed.summary());
            }
        } catch (IOException ignore) { }
        out.sort(Comparator.comparing((EntrySummary e) -> e.label().toLowerCase(java.util.Locale.ROOT))
                .thenComparing(EntrySummary::id));
        return out;
    }

    public static List<String> names() {
        List<String> out = new ArrayList<>();
        for (EntrySummary e : listEntries()) out.add(e.label());
        return out;
    }

    /** Load by opaque ID or exact label: returns a Credentials or RecordedLogin on success, or null. */
    public static Object load(String idOrName) {
        LoadOutcome res = loadOutcome(idOrName);
        return res.ok() ? res.item() : null;
    }

    public static synchronized LoadOutcome loadOutcome(String idOrName) {
        if (idOrName == null || idOrName.isBlank()) {
            return new LoadOutcome(Status.MISSING, null, null, null, "No login entry selected.");
        }
        Path d = dir();
        if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) {
            return new LoadOutcome(Status.MISSING, null, null, null, "Login library directory does not exist.");
        }
        try {
            PrivateFiles.ensureDirectory(d);
        } catch (IOException e) {
            return new LoadOutcome(Status.INVALID, null, null, null, "Login library directory is not private: " + e.getMessage());
        }

        ParsedFile matched = findVerifiedFile(d, idOrName);
        if (matched == null) {
            Path candidate = d.resolve(legacySafe(idOrName) + ".txt");
            if (Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                return new LoadOutcome(Status.INVALID, null, null, candidate,
                        "Login file is unreadable, damaged, or fails owner-only checks.");
            }
            return new LoadOutcome(Status.MISSING, null, null, null, "Login entry '" + idOrName + "' was not found.");
        }

        EntrySummary summary = matched.summary();
        Properties p = matched.props();
        if ("recorded".equals(summary.kind())) {
            RecordedLogin rl = new RecordedLogin();
            rl.id = summary.id();
            rl.label = summary.label();
            rl.script = p.getProperty("script", "");
            rl.statusUrl = p.getProperty("statusUrl", "");
            rl.confirmationText = p.getProperty("confirmationText", "");
            return new LoadOutcome(Status.OK, summary.id(), rl, null, "Loaded recorded login.");
        }

        String username = p.getProperty("username", "");
        if (summary.legacyPlaintext()) {
            Credentials c = new Credentials(summary.label(), username, p.getProperty("password", ""));
            c.id = summary.id();
            return new LoadOutcome(Status.LEGACY_PLAINTEXT, summary.id(), c, summary.file(),
                    "Legacy plaintext credential; consent required before migration.");
        }

        if (!summary.secretBacked()) {
            return new LoadOutcome(Status.INVALID, summary.id(), null, summary.file(),
                    "Metadata entry has no valid secret storage reference.");
        }

        SecretBackend.LookupResult res = secretBackend.lookup(summary.id());
        if (res.ok()) {
            Credentials c = new Credentials(summary.label(), username, res.secret());
            c.id = summary.id();
            return new LoadOutcome(Status.OK, summary.id(), c, null, res.detail());
        }
        return new LoadOutcome(mapBackendStatus(res.status()), summary.id(), null, null, res.detail());
    }

    /**
     * Explicitly migrate a legacy plaintext credential file into {@link SecretBackend}
     * with read-back verification before removing the plaintext file.
     */
    public static synchronized MigrationOutcome migrateLegacy(String idOrName) {
        LoadOutcome loaded = loadOutcome(idOrName);
        if (loaded.status() != Status.LEGACY_PLAINTEXT || !(loaded.item() instanceof Credentials creds)
                || loaded.legacyFile() == null) {
            return new MigrationOutcome(
                    loaded.status() == Status.OK ? Status.INVALID : loaded.status(),
                    loaded.id(),
                    loaded.status() == Status.OK
                            ? "Selected entry is already migrated or is not a legacy plaintext credential."
                            : loaded.detail());
        }

        String newId = UUID.randomUUID().toString();
        SecretBackend backend = secretBackend;
        SecretBackend.StoreResult stored = backend.store(newId, creds.label, creds.username, creds.password);
        if (!stored.ok()) {
            return new MigrationOutcome(mapBackendStatus(stored.status()), null, stored.detail());
        }

        SecretBackend.LookupResult readBack = backend.lookup(newId);
        if (!readBack.ok() || !Objects.equals(readBack.secret(), creds.password)) {
            backend.delete(newId);
            return new MigrationOutcome(
                    readBack.ok() ? Status.ERROR : mapBackendStatus(readBack.status()),
                    null,
                    "Read-back verification from Secret Service failed; legacy file was preserved.");
        }

        Properties p = new Properties();
        p.setProperty("version", "2");
        p.setProperty("kind", "credentials");
        p.setProperty("id", newId);
        p.setProperty("label", creds.label);
        p.setProperty("username", creds.username);
        p.setProperty("secretBackend", BACKEND_SECRET_SERVICE);

        Path target;
        try {
            target = writeMetadata(creds.label, newId, p);
        } catch (IOException e) {
            backend.delete(newId);
            return new MigrationOutcome(Status.ERROR, null,
                    "Could not write migrated metadata; legacy file was preserved: " + e.getMessage());
        }

        if (!loaded.legacyFile().equals(target)) {
            try {
                Files.deleteIfExists(loaded.legacyFile());
            } catch (IOException e) {
                return new MigrationOutcome(Status.ERROR, newId,
                        "Migrated to Secret Service, but could not delete legacy plaintext file "
                                + loaded.legacyFile().getFileName() + ": " + e.getMessage());
            }
        }
        return new MigrationOutcome(Status.OK, newId, "Migrated credential to Secret Service and removed plaintext copy.");
    }

    /** Recovery action for an entry whose Secret Service item is missing. */
    public static synchronized SaveOutcome updateSecret(String idOrName, String newPassword) {
        LoadOutcome loaded = loadOutcome(idOrName);
        if (loaded.id() == null) {
            return new SaveOutcome(loaded.status(), null, loaded.detail());
        }
        Path d = dir();
        ParsedFile parsed = findVerifiedFile(d, loaded.id());
        if (parsed == null || !"credentials".equals(parsed.summary().kind())) {
            return new SaveOutcome(Status.INVALID, loaded.id(), "Entry is not a valid credential metadata record.");
        }
        EntrySummary s = parsed.summary();
        String pw = newPassword == null ? "" : newPassword;
        SecretBackend.StoreResult stored = secretBackend.store(s.id(), s.label(), parsed.props().getProperty("username", ""), pw);
        if (!stored.ok()) {
            return new SaveOutcome(mapBackendStatus(stored.status()), s.id(), stored.detail());
        }
        return new SaveOutcome(Status.OK, s.id(), "Updated secret in Secret Service.");
    }

    /** Delete a metadata entry and its backend secret (for cleanup/orphan recovery). */
    public static synchronized SaveOutcome deleteEntry(String idOrName) {
        Path d = dir();
        if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) {
            return new SaveOutcome(Status.MISSING, null, "Login library directory does not exist.");
        }
        ParsedFile parsed = findVerifiedFile(d, idOrName);
        if (parsed == null) {
            return new SaveOutcome(Status.MISSING, null, "Login entry not found.");
        }
        EntrySummary s = parsed.summary();
        if (s.secretBacked()) {
            SecretBackend.StoreResult del = secretBackend.delete(s.id());
            if (!del.ok() && del.status() != SecretBackend.Status.MISSING) {
                return new SaveOutcome(mapBackendStatus(del.status()), s.id(), del.detail());
            }
        }
        try {
            Files.deleteIfExists(s.file());
            return new SaveOutcome(Status.OK, s.id(), "Removed login entry.");
        } catch (IOException e) {
            return new SaveOutcome(Status.ERROR, s.id(), "Could not remove metadata file: " + e.getMessage());
        }
    }

    private record ParsedFile(EntrySummary summary, Properties props) {}

    private static EntrySummary findMatchingEntry(String id, String label, String kind) {
        List<EntrySummary> entries = listEntries();
        if (id != null && !id.isBlank()) {
            for (EntrySummary e : entries) {
                if (kind.equals(e.kind()) && id.equals(e.id())) return e;
            }
        }
        for (EntrySummary e : entries) {
            if (kind.equals(e.kind()) && label.equals(e.label())) return e;
        }
        return null;
    }

    private static ParsedFile findVerifiedFile(Path d, String idOrName) {
        List<ParsedFile> valid = new ArrayList<>();
        try (var ds = Files.newDirectoryStream(d, "*.txt")) {
            for (Path f : ds) {
                ParsedFile pf = readVerifiedFile(f);
                if (pf != null) valid.add(pf);
            }
        } catch (IOException ignore) { return null; }

        for (ParsedFile pf : valid) {
            if (idOrName.equals(pf.summary().id())) return pf;
        }
        for (ParsedFile pf : valid) {
            if (idOrName.equals(pf.summary().label())) return pf;
        }
        for (ParsedFile pf : valid) {
            String base = pf.summary().file().getFileName().toString().replaceAll("\\.txt$", "");
            if (idOrName.equals(base) || legacySafe(idOrName).equals(base)) return pf;
        }
        return null;
    }

    private static ParsedFile readVerifiedFile(Path f) {
        try {
            PrivateFiles.requireOwnerOnlyFile(f);
            Properties p = new Properties();
            try (var r = new BufferedReader(new InputStreamReader(
                    Files.newInputStream(f, LinkOption.NOFOLLOW_LINKS), StandardCharsets.UTF_8))) {
                p.load(r);
            }
            String fileBase = f.getFileName().toString().replaceAll("\\.txt$", "");
            String kind = "recorded".equals(p.getProperty("kind")) ? "recorded" : "credentials";
            String label = p.getProperty("label", fileBase);
            String id = p.getProperty("id", "").strip();
            boolean secretBacked = "credentials".equals(kind)
                    && BACKEND_SECRET_SERVICE.equals(p.getProperty("secretBackend"))
                    && !id.isEmpty();
            boolean legacyPlaintext = "credentials".equals(kind)
                    && !secretBacked
                    && p.containsKey("password");
            if ("credentials".equals(kind) && !secretBacked && !legacyPlaintext) {
                return null;
            }
            String effectiveId = id.isEmpty() ? "legacy:" + fileBase : id;
            Instant modified = Files.getLastModifiedTime(f, LinkOption.NOFOLLOW_LINKS).toInstant();
            return new ParsedFile(
                    new EntrySummary(effectiveId, label, kind, legacyPlaintext, secretBacked, modified, f),
                    p);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static Status mapBackendStatus(SecretBackend.Status s) {
        return switch (s) {
            case OK -> Status.OK;
            case MISSING -> Status.MISSING;
            case LOCKED -> Status.LOCKED;
            case UNAVAILABLE -> Status.UNAVAILABLE;
            case CANCELED -> Status.CANCELED;
            case ERROR -> Status.ERROR;
        };
    }

    private static String metadataFileName(String label, String id) {
        String slug = label == null ? "" : label.replaceAll("[^A-Za-z0-9._-]+", "_").replaceAll("^_+|_+$", "");
        if (slug.length() > 32) slug = slug.substring(0, 32);
        if (slug.isEmpty()) slug = "login";
        return slug + "-" + id + ".txt";
    }

    private static String legacySafe(String s) {
        return s.replaceAll("[^A-Za-z0-9 _.-]", "_");
    }
}
