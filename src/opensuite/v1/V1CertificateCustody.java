package opensuite.v1;

import opensuite.core.PrivateFiles;
import opensuite.engine.SecretBackend;
import opensuite.proxy.CertificateAuthority;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Hardened V1 Certificate Authority custody manager (SC-14, AX-12, RV-06).
 *
 * <p>Eliminates fixed application passwords ({@code "opensuite"}/{@code "opentrap"}),
 * requires a live non-{@link SecretBackend#UNCONFIGURED} secret backend with zero
 * plaintext fallback, enforces owner-only {@link PrivateFiles} storage with
 * ancestor-symlink checks, uses exclusive file locking against concurrent custody
 * operations, refuses silent regeneration/overwrites, disposes active authority
 * keys on destruction or consent close, and blocks exports into system trust
 * stores or browser certificate databases.
 */
public final class V1CertificateCustody {

    public enum StoreStatus {
        ABSENT,
        PRESENT,
        SYMLINK_REJECTED,
        INSECURE_PERMISSIONS
    }

    public record DestroyResult(boolean fileDeleted, SecretBackend.Status secretStatus, boolean authorityDisposed) {}

    public static final class CustodyException extends IOException {
        private final SecretBackend.Status backendStatus;

        public CustodyException(SecretBackend.Status backendStatus, String message) {
            super(message);
            this.backendStatus = backendStatus;
        }

        public SecretBackend.Status backendStatus() { return backendStatus; }
    }

    private static final String STORE_FILE = "ca-v1.p12";
    private static final String LOCK_FILE = "ca-v1.lock";
    private static final SecureRandom RNG = new SecureRandom();

    private final Path caDir;
    private final Path storePath;
    private final Path lockPath;
    private final SecretBackend secretBackend;
    private final String secretItemId;
    private final Object custodyLock = new Object();
    private final java.util.Set<String> registeredGateIds = new java.util.HashSet<>();
    private final boolean disposableMode;
    private final int caValidityDays;
    private final int leafValidityDays;
    private final Set<String> allowedMintHosts;
    private final Set<Path> trackedPublicExports = new LinkedHashSet<>();
    private volatile CertificateAuthority activeAuthority;
    private volatile boolean tearingDown;
    private volatile String ownerGateId;

    public V1CertificateCustody(Path caDir, SecretBackend secretBackend, String secretItemId) {
        this(caDir, secretBackend, secretItemId, false, 3650, 825, null);
    }

    private V1CertificateCustody(
            Path caDir,
            SecretBackend secretBackend,
            String secretItemId,
            boolean disposableMode,
            int caValidityDays,
            int leafValidityDays,
            Set<String> allowedMintHosts) {
        this.caDir = Objects.requireNonNull(caDir, "caDir").toAbsolutePath().normalize();
        if (secretBackend == null || secretBackend == SecretBackend.UNCONFIGURED) {
            throw new SecurityException("V1 CA custody requires a configured SecretBackend (no plaintext fallback).");
        }
        if (secretItemId == null || secretItemId.isBlank()) {
            throw new IllegalArgumentException("secretItemId is required.");
        }
        this.storePath = this.caDir.resolve(STORE_FILE);
        this.lockPath = this.caDir.resolve(LOCK_FILE);
        this.secretBackend = secretBackend;
        this.secretItemId = secretItemId.strip();
        this.disposableMode = disposableMode;
        this.caValidityDays = caValidityDays;
        this.leafValidityDays = leafValidityDays;
        this.allowedMintHosts = allowedMintHosts;
    }

    /** Creates a disposable short-lived session-owned CA custody manager for Stage B-2 laboratory qualification. */
    public static V1CertificateCustody disposableForLabSession(
            Path caDir,
            V1DisposableSecretBackend backend,
            String secretItemId,
            Set<String> allowedMintHosts) {
        Objects.requireNonNull(backend, "backend");
        if (allowedMintHosts == null || allowedMintHosts.isEmpty()) {
            throw new SecurityException("Disposable Stage B-2 CA custody requires explicit allowedMintHosts.");
        }
        Set<String> normHosts = new LinkedHashSet<>();
        for (String h : allowedMintHosts) {
            if (h == null || h.isBlank()) {
                throw new SecurityException("Blank host in allowedMintHosts.");
            }
            V1ExecutablePolicy.validateDiagnosticTarget(h.strip());
            normHosts.add(h.strip().toLowerCase(Locale.ROOT));
        }
        return new V1CertificateCustody(
                caDir, backend, secretItemId, true, 1, 1, Collections.unmodifiableSet(normHosts));
    }

    public Path caDir() { return caDir; }
    public Path storePath() { return storePath; }
    public CertificateAuthority activeAuthority() { return activeAuthority; }
    public boolean isTearingDown() { return tearingDown; }

    /** Read-only status check; never creates directories, keys, or secrets. */
    public StoreStatus status() {
        try {
            PrivateFiles.requireNoSymlinkAncestors(storePath);
        } catch (IOException e) {
            return StoreStatus.SYMLINK_REJECTED;
        }
        if (Files.exists(caDir, LinkOption.NOFOLLOW_LINKS)) {
            try {
                PrivateFiles.requireOwnerOnlyExistingDirectory(caDir);
            } catch (IOException e) {
                return StoreStatus.INSECURE_PERMISSIONS;
            }
        }
        if (!Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
            return StoreStatus.ABSENT;
        }
        try {
            PrivateFiles.requireOwnerOnlyFile(storePath);
            return StoreStatus.PRESENT;
        } catch (IOException e) {
            return StoreStatus.INSECURE_PERMISSIONS;
        }
    }

    /** Explicitly creates a new V1 CA with a fresh 256-bit random secret stored in {@link SecretBackend}. */
    public CertificateAuthority createExplicitly(V1ConsentGate gate, V1ConsentGate.ConsentToken token) throws Exception {
        return persistNewAuthority(gate, token, null);
    }

    /**
     * Explicitly imports a pre-validated CA keypair into a non-existent custody store
     * protected by a fresh 256-bit random secret in {@link SecretBackend}.
     */
    public CertificateAuthority importExplicitly(
            V1ConsentGate gate,
            V1ConsentGate.ConsentToken token,
            CertificateAuthority.Pair pair) throws Exception {
        Objects.requireNonNull(pair, "pair");
        return persistNewAuthority(gate, token, pair);
    }

    /**
     * Atomically replaces the custody-managed CA store and its {@link SecretBackend}
     * secret with {@code pair} under exclusive file lock, disposing any prior active authority.
     */
    public CertificateAuthority replaceExplicitly(
            V1ConsentGate gate,
            V1ConsentGate.ConsentToken token,
            CertificateAuthority.Pair pair) throws Exception {
        Objects.requireNonNull(gate, "gate");
        Objects.requireNonNull(pair, "pair");
        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
        CertificateAuthority replaced;
        boolean needRegister;
        synchronized (custodyLock) {
            if (tearingDown) {
                throw new SecurityException("V1 CA custody is closed/tearing down; replacement refused.");
            }
            if (disposableMode) {
                if (ownerGateId != null && !ownerGateId.equals(gate.gateId())) {
                    throw new SecurityException("Disposable V1 CA custody is already bound to another consent gate.");
                }
                ownerGateId = gate.gateId();
            }
            try {
                PrivateFiles.requireNoSymlinkAncestors(storePath);
            } catch (IOException e) {
                throw new CustodyException(SecretBackend.Status.ERROR, "Refusing symlink ancestor or CA path: " + e.getMessage());
            }
            if (Files.exists(caDir, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    PrivateFiles.requireOwnerOnlyExistingDirectory(caDir);
                } catch (IOException e) {
                    throw new CustodyException(SecretBackend.Status.ERROR, "CA directory failed custody safety checks: " + e.getMessage());
                }
            } else {
                PrivateFiles.ensureDirectory(caDir);
            }

            try (FileLockHolder ignored = acquireLock()) {
                boolean hadExistingStore = Files.exists(storePath, LinkOption.NOFOLLOW_LINKS);
                char[] prevSecret = null;
                if (hadExistingStore) {
                    SecretBackend.LookupResult prevLookup = secretBackend.lookup(secretItemId);
                    if (prevLookup.ok()) {
                        prevSecret = prevLookup.secret().toCharArray();
                    }
                }
                char[] secret = generateRandomSecret();
                boolean secretStored = false;
                try {
                    SecretBackend.StoreResult stored = secretBackend.store(
                            secretItemId, "Axiom Suite V1 CA", "axiom-v1-ca", new String(secret));
                    if (!stored.ok()) {
                        throw new CustodyException(stored.status(),
                                sanitizeMessage("Could not store V1 CA custody secret: " + stored.detail(), secret));
                    }
                    secretStored = true;
                    CertificateAuthority.saveProtectedStore(storePath, pair, secret);
                    CertificateAuthority ca = CertificateAuthority.fromCustody(
                            storePath, pair, leafValidityDays, allowedMintHosts);
                    try {
                        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
                    } catch (SecurityException concurrentClose) {
                        ca.dispose();
                        throw concurrentClose;
                    }
                    disposeActiveAuthority();
                    this.activeAuthority = ca;
                    replaced = ca;
                    needRegister = registeredGateIds.add(gate.gateId());
                } catch (CustodyException ce) {
                    throw ce;
                } catch (SecurityException se) {
                    rollbackReplacementSecret(secretStored, hadExistingStore, prevSecret);
                    throw se;
                } catch (Exception e) {
                    rollbackReplacementSecret(secretStored, hadExistingStore, prevSecret);
                    throw new CustodyException(SecretBackend.Status.ERROR,
                            sanitizeMessage("Failed to replace V1 CA store: " + e.getMessage(), secret));
                } finally {
                    Arrays.fill(secret, '\0');
                    if (prevSecret != null) Arrays.fill(prevSecret, '\0');
                }
            }
        }
        registerGateCleanup(gate, needRegister);
        return replaced;
    }

    private CertificateAuthority persistNewAuthority(
            V1ConsentGate gate,
            V1ConsentGate.ConsentToken token,
            CertificateAuthority.Pair providedPair) throws Exception {
        Objects.requireNonNull(gate, "gate");
        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
        CertificateAuthority created;
        boolean needRegister;
        synchronized (custodyLock) {
            if (tearingDown) {
                throw new SecurityException("V1 CA custody is closed/tearing down; creation refused.");
            }
            if (disposableMode) {
                if (ownerGateId != null && !ownerGateId.equals(gate.gateId())) {
                    throw new SecurityException("Disposable V1 CA custody is already bound to another consent gate.");
                }
                ownerGateId = gate.gateId();
            }
            try {
                PrivateFiles.requireNoSymlinkAncestors(storePath);
            } catch (IOException e) {
                throw new CustodyException(SecretBackend.Status.ERROR, "Refusing symlink ancestor or CA path: " + e.getMessage());
            }
            if (Files.exists(caDir, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    PrivateFiles.requireOwnerOnlyExistingDirectory(caDir);
                } catch (IOException e) {
                    throw new CustodyException(SecretBackend.Status.ERROR, "CA directory failed custody safety checks: " + e.getMessage());
                }
            } else {
                PrivateFiles.ensureDirectory(caDir);
            }
            if (Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
                throw new CustodyException(SecretBackend.Status.ERROR,
                        "CA store already exists; refusing silent regeneration or overwrite.");
            }

            try (FileLockHolder ignored = acquireLock()) {
                if (Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
                    throw new CustodyException(SecretBackend.Status.ERROR,
                            "CA store already exists; refusing silent regeneration or overwrite.");
                }
                char[] secret = generateRandomSecret();
                boolean secretStored = false;
                try {
                    SecretBackend.StoreResult stored = secretBackend.store(
                            secretItemId, "Axiom Suite V1 CA", "axiom-v1-ca", new String(secret));
                    if (!stored.ok()) {
                        throw new CustodyException(stored.status(),
                                sanitizeMessage("Could not store V1 CA custody secret: " + stored.detail(), secret));
                    }
                    secretStored = true;
                    CertificateAuthority.Pair pair = providedPair != null
                            ? providedPair
                            : CertificateAuthority.generateAuthorityPair(
                                    "CN=Axiom Suite V1 Local Proxy CA, O=Axiom Suite, OU=Certificate Authority",
                                    caValidityDays);
                    CertificateAuthority.saveProtectedStore(storePath, pair, secret);
                    CertificateAuthority ca = CertificateAuthority.fromCustody(
                            storePath, pair, leafValidityDays, allowedMintHosts);
                    try {
                        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
                    } catch (SecurityException concurrentClose) {
                        ca.dispose();
                        throw concurrentClose;
                    }
                    this.activeAuthority = ca;
                    created = ca;
                    needRegister = registeredGateIds.add(gate.gateId());
                } catch (CustodyException ce) {
                    throw ce;
                } catch (SecurityException se) {
                    rollbackCreationFilesAndSecret(secretStored);
                    throw se;
                } catch (Exception e) {
                    String rollbackNotes = rollbackCreationFilesAndSecret(secretStored);
                    throw new CustodyException(SecretBackend.Status.ERROR,
                            sanitizeMessage("Failed to create V1 CA store: " + e.getMessage() + rollbackNotes, secret));
                } finally {
                    Arrays.fill(secret, '\0');
                }
            }
        }
        registerGateCleanup(gate, needRegister);
        return created;
    }

    private void registerGateCleanup(V1ConsentGate gate, boolean needRegister) {
        if (!needRegister) return;
        try {
            if (disposableMode) {
                gate.registerListenerCleanup(() -> destroyOnTeardownUnchecked(gate));
            } else {
                gate.registerCleanup(this::disposeActiveAuthority);
            }
        } catch (SecurityException concurrentClose) {
            if (disposableMode) {
                destroyOnTeardownUnchecked(gate);
            } else {
                disposeActiveAuthority();
            }
            throw concurrentClose;
        }
    }

    private void rollbackReplacementSecret(boolean secretStored, boolean hadExistingStore, char[] prevSecret) {
        if (!secretStored) return;
        try {
            if (prevSecret != null) {
                secretBackend.store(secretItemId, "Axiom Suite V1 CA", "axiom-v1-ca", new String(prevSecret));
            } else if (!hadExistingStore) {
                secretBackend.delete(secretItemId);
            }
        } catch (RuntimeException ignored) {}
    }

    private String rollbackCreationFilesAndSecret(boolean secretStored) {
        StringBuilder rollbackNotes = new StringBuilder();
        try {
            Files.deleteIfExists(storePath);
        } catch (IOException delEx) {
            rollbackNotes.append(" fileDeleteFailed=").append(delEx.getMessage());
        }
        if (secretStored) {
            try {
                SecretBackend.StoreResult delRes = secretBackend.delete(secretItemId);
                if (!delRes.ok()) {
                    rollbackNotes.append(" secretDeleteFailed=").append(delRes.status());
                }
            } catch (RuntimeException delRt) {
                rollbackNotes.append(" secretDeleteError=").append(delRt.getMessage());
            }
        }
        return rollbackNotes.toString();
    }

    /** Explicitly opens an existing custody-managed V1 CA without silent regeneration on missing/corrupt/locked state. */
    public CertificateAuthority openExisting(V1ConsentGate gate, V1ConsentGate.ConsentToken token) throws Exception {
        Objects.requireNonNull(gate, "gate");
        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
        CertificateAuthority opened;
        boolean needRegister;
        synchronized (custodyLock) {
            if (tearingDown) {
                throw new SecurityException("V1 CA custody is closed/tearing down; openExisting refused.");
            }
            if (disposableMode) {
                if (ownerGateId != null && !ownerGateId.equals(gate.gateId())) {
                    throw new SecurityException("Disposable V1 CA custody is already bound to another consent gate.");
                }
                ownerGateId = gate.gateId();
            }
            StoreStatus st = status();
            if (st == StoreStatus.ABSENT) {
                throw new CustodyException(SecretBackend.Status.MISSING, "CA store does not exist (silent creation disabled).");
            }
            if (st == StoreStatus.SYMLINK_REJECTED || st == StoreStatus.INSECURE_PERMISSIONS) {
                throw new CustodyException(SecretBackend.Status.ERROR, "CA store failed custody safety checks: " + st);
            }

            try (FileLockHolder ignored = acquireLock()) {
                SecretBackend.LookupResult lookup = secretBackend.lookup(secretItemId);
                if (!lookup.ok()) {
                    throw new CustodyException(lookup.status(),
                            "Unable to retrieve CA custody secret (" + lookup.status() + "): " + lookup.detail());
                }
                char[] secret = lookup.secret().toCharArray();
                try {
                    CertificateAuthority.Pair pair = CertificateAuthority.loadProtectedStore(storePath, secret);
                    CertificateAuthority ca = CertificateAuthority.fromCustody(
                            storePath, pair, leafValidityDays, allowedMintHosts);
                    try {
                        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
                    } catch (SecurityException concurrentClose) {
                        ca.dispose();
                        throw concurrentClose;
                    }
                    disposeActiveAuthority();
                    this.activeAuthority = ca;
                    opened = ca;
                    needRegister = registeredGateIds.add(gate.gateId());
                } catch (SecurityException se) {
                    throw se;
                } catch (Exception e) {
                    throw new CustodyException(SecretBackend.Status.ERROR,
                            sanitizeMessage("Unable to open V1 CA store: " + e.getMessage(), secret));
                } finally {
                    Arrays.fill(secret, '\0');
                }
            }
        }
        if (needRegister) {
            try {
                if (disposableMode) {
                    gate.registerListenerCleanup(() -> destroyOnTeardownUnchecked(gate));
                } else {
                    gate.registerCleanup(this::disposeActiveAuthority);
                }
            } catch (SecurityException concurrentClose) {
                if (disposableMode) {
                    destroyOnTeardownUnchecked(gate);
                } else {
                    disposeActiveAuthority();
                }
                throw concurrentClose;
            }
        }
        return opened;
    }

    /** Exports ONLY the public X.509 certificate in PEM format; refuses trust-store/browser DB targets and symlinks. */
    public void exportPublicCertificatePem(Path destination) throws Exception {
        synchronized (custodyLock) {
            if (tearingDown) {
                throw new SecurityException("V1 CA custody is closed/tearing down; public certificate export refused.");
            }
            CertificateAuthority ca = requireActive();
            validatePublicExportTarget(destination);
            Path norm = destination.toAbsolutePath().normalize();
            PrivateFiles.writeBytes(norm, ca.caCertificatePem().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            trackedPublicExports.add(norm);
        }
    }

    /** Exports ONLY the public X.509 certificate in DER format; refuses trust-store/browser DB targets and symlinks. */
    public void exportPublicCertificateDer(Path destination) throws Exception {
        synchronized (custodyLock) {
            if (tearingDown) {
                throw new SecurityException("V1 CA custody is closed/tearing down; public certificate export refused.");
            }
            CertificateAuthority ca = requireActive();
            validatePublicExportTarget(destination);
            Path norm = destination.toAbsolutePath().normalize();
            PrivateFiles.writeBytes(norm, ca.caCertificateDer());
            trackedPublicExports.add(norm);
        }
    }

    /**
     * Narrowly scoped post-revocation / close teardown removing disposable CA store, lock file,
     * public exports, and backend secret without requiring a live pre-close consent token.
     */
    public DestroyResult destroyOnTeardown(V1ConsentGate gate) throws CustodyException {
        Objects.requireNonNull(gate, "gate");
        if (!disposableMode) {
            throw new SecurityException("destroyOnTeardown is restricted to disposable lab CA custody.");
        }
        if (gate.isListenerAuthorized() && !gate.isCleanupQuarantined()) {
            throw new SecurityException("destroyOnTeardown requires revoked, closed, or quarantined consent state.");
        }
        synchronized (custodyLock) {
            if (ownerGateId != null && !ownerGateId.equals(gate.gateId())) {
                throw new SecurityException("Consent gate does not own this disposable V1 CA custody instance.");
            }
            tearingDown = true;
            boolean disposed = disposeActiveAuthority();
            try {
                PrivateFiles.requireNoSymlinkAncestors(storePath);
            } catch (IOException e) {
                throw new CustodyException(SecretBackend.Status.ERROR, "Refusing symlinked CA store or ancestor: " + e.getMessage());
            }
            boolean fileDeleted = false;
            StringBuilder errors = new StringBuilder();
            SecretBackend.StoreResult del;
            if (!Files.exists(caDir, LinkOption.NOFOLLOW_LINKS)) {
                del = secretBackend.delete(secretItemId);
            } else {
                try (FileLockHolder ignored = acquireLock()) {
                    fileDeleted = Files.deleteIfExists(storePath);
                    del = secretBackend.delete(secretItemId);
                } catch (IOException e) {
                    del = secretBackend.delete(secretItemId);
                    errors.append("storeDelete=").append(e.getMessage());
                }
                try {
                    Files.deleteIfExists(lockPath);
                } catch (IOException e) {
                    if (!errors.isEmpty()) errors.append("; ");
                    errors.append("lockDelete=").append(e.getMessage());
                }
            }
            for (Path exported : trackedPublicExports) {
                try {
                    if (!Files.isSymbolicLink(exported)) {
                        Files.deleteIfExists(exported);
                    }
                } catch (IOException e) {
                    if (!errors.isEmpty()) errors.append("; ");
                    errors.append("exportDelete=").append(e.getMessage());
                }
            }
            trackedPublicExports.clear();
            if (disposableMode && Files.isDirectory(caDir, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    try (var s = Files.list(caDir)) {
                        if (s.findAny().isEmpty()) {
                            Files.deleteIfExists(caDir);
                        }
                    }
                } catch (IOException e) {
                    if (!errors.isEmpty()) errors.append("; ");
                    errors.append("dirDelete=").append(e.getMessage());
                }
            }
            if (secretBackend instanceof V1DisposableSecretBackend dsb) {
                dsb.clear();
            }
            if (!del.ok() && del.status() != SecretBackend.Status.MISSING) {
                throw new CustodyException(del.status(),
                        "CA teardown failed deleting secret (" + del.status() + "): " + del.detail());
            }
            if (!errors.isEmpty()) {
                throw new CustodyException(SecretBackend.Status.ERROR, "CA teardown cleanup errors: " + errors);
            }
            return new DestroyResult(fileDeleted, del.status(), disposed);
        }
    }

    private void destroyOnTeardownUnchecked(V1ConsentGate gate) {
        try {
            destroyOnTeardown(gate);
        } catch (CustodyException ce) {
            throw new IllegalStateException(ce.getMessage(), ce);
        }
    }

    /** Explicitly disposes active authority keys, deletes the local V1 CA store, and deletes its secret under custody lock. */
    public DestroyResult destroyExplicitly(V1ConsentGate gate, V1ConsentGate.ConsentToken token) throws Exception {
        Objects.requireNonNull(gate, "gate");
        gate.requireToken(token, V1ConsentGate.State.PROJECT_CONSENTED);
        synchronized (custodyLock) {
            boolean disposed = disposeActiveAuthority();
            try {
                PrivateFiles.requireNoSymlinkAncestors(storePath);
            } catch (IOException e) {
                throw new CustodyException(SecretBackend.Status.ERROR, "Refusing symlinked CA store or ancestor: " + e.getMessage());
            }
            boolean fileDeleted;
            SecretBackend.StoreResult del;
            if (!Files.exists(caDir, LinkOption.NOFOLLOW_LINKS)) {
                fileDeleted = false;
                del = secretBackend.delete(secretItemId);
            } else {
                try (FileLockHolder ignored = acquireLock()) {
                    fileDeleted = Files.deleteIfExists(storePath);
                    del = secretBackend.delete(secretItemId);
                }
            }
            if (!del.ok() && del.status() != SecretBackend.Status.MISSING) {
                throw new CustodyException(del.status(),
                        "CA store removed, but secret backend deletion failed (" + del.status() + "): " + del.detail());
            }
            return new DestroyResult(fileDeleted, del.status(), disposed);
        }
    }

    public boolean disposeActiveAuthority() {
        synchronized (custodyLock) {
            if (activeAuthority != null) {
                activeAuthority.dispose();
                activeAuthority = null;
                return true;
            }
            return false;
        }
    }

    private FileLockHolder acquireLock() throws CustodyException {
        try {
            PrivateFiles.requireNoSymlinkAncestors(lockPath);
            if (Files.isSymbolicLink(lockPath)) {
                throw new CustodyException(SecretBackend.Status.ERROR, "Refusing symlinked CA custody lock file.");
            }
            FileChannel ch = PrivateFiles.openForWrite(lockPath, StandardOpenOption.CREATE);
            FileLock lock = ch.tryLock();
            if (lock == null) {
                ch.close();
                throw new CustodyException(SecretBackend.Status.ERROR, "Concurrent V1 CA custody operation already in progress.");
            }
            return new FileLockHolder(ch, lock);
        } catch (CustodyException ce) {
            throw ce;
        } catch (IOException e) {
            throw new CustodyException(SecretBackend.Status.ERROR, "Could not acquire CA custody lock: " + e.getMessage());
        }
    }

    private static final class FileLockHolder implements AutoCloseable {
        private final FileChannel ch;
        private final FileLock lock;

        FileLockHolder(FileChannel ch, FileLock lock) {
            this.ch = ch;
            this.lock = lock;
        }

        @Override
        public void close() throws IOException {
            try { lock.release(); } finally { ch.close(); }
        }
    }

    private CertificateAuthority requireActive() throws CustodyException {
        if (activeAuthority == null || activeAuthority.isDisposed()) {
            throw new CustodyException(SecretBackend.Status.MISSING, "No active V1 CA loaded.");
        }
        return activeAuthority;
    }

    /** Validates a public CA certificate export destination against system trust-store and browser-DB writes. */
    public static void validatePublicExportPath(Path destination) throws IOException {
        validatePublicExportTarget(destination);
    }

    private static void validatePublicExportTarget(Path destination) throws IOException {
        Objects.requireNonNull(destination, "destination");
        Path norm = destination.toAbsolutePath().normalize();
        // Reject reserved destinations before probing the filesystem. /etc is a link on
        // macOS and an absolute root-relative path can acquire a drive letter on Windows.
        String s = norm.toString().replace('\\', '/')
                .toLowerCase(java.util.Locale.ROOT);
        if (s.length() >= 3 && s.charAt(1) == ':' && s.charAt(2) == '/') s = s.substring(2);
        if (s.startsWith("/etc/pki") || s.startsWith("/etc/ssl") || s.startsWith("/usr/share/pki")
                || s.startsWith("/etc/ca-certificates") || s.startsWith("/usr/local/share/ca-certificates")
                || s.startsWith("/usr/share/ca-certificates")
                || s.contains("/.mozilla/") || s.contains("/.pki/")
                || s.endsWith("/cert9.db") || s.endsWith("/key4.db")
                || s.endsWith("/cert8.db") || s.endsWith("/pkcs11.txt")) {
            throw new SecurityException("Automatic system trust-store or browser database writes are prohibited.");
        }
        PrivateFiles.requireNoSymlinkAncestors(norm);
        if (Files.exists(norm, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(norm, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Refusing non-regular public CA export target.");
        }
    }

    private static char[] generateRandomSecret() {
        byte[] raw = new byte[32];
        RNG.nextBytes(raw);
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw).toCharArray();
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    static String sanitizeMessage(String msg, char[] secret) {
        if (msg == null) return "";
        if (secret == null || secret.length == 0) return msg;
        String sec = new String(secret);
        return sec.isEmpty() ? msg : msg.replace(sec, "[REDACTED]");
    }

    @Override
    public String toString() {
        return "V1CertificateCustody[storePath=" + storePath + ", active=" + (activeAuthority != null && !activeAuthority.isDisposed()) + "]";
    }
}
