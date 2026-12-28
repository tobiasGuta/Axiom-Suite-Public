package opensuite.proxy;

import opensuite.core.Os;
import opensuite.core.PrivateFiles;
import opensuite.engine.FedoraSecretService;
import opensuite.engine.SecretBackend;
import opensuite.v1.V1CertificateCustody;
import opensuite.v1.V1ConsentGate;
import opensuite.v1.V1DisposableSecretBackend;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import java.io.*;
import java.math.BigInteger;
import java.nio.file.*;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Generates a long-lived CA on first run and mints short leaf certificates
 * per host on demand.
 *
 * The 2008 original shipped one fixed certificate in a bundled keystore,
 * which no modern browser will accept. This is the replacement.
 */
public class CertificateAuthority {

    public enum CustodyMode {
        KEYRING_CUSTODY,
        EPHEMERAL_CUSTODY,
        V1_STRICT_CUSTODY
    }

    private static final String KEY_ALG = "RSA";
    private static final int CA_KEY_SIZE = 2048;
    private static final int LEAF_KEY_SIZE = 2048;
    private static final String SIG_ALG = "SHA256WithRSA";
    /** Read-only passwords tried exclusively when migrating a legacy pre-custody ca.p12 store. */
    private static final String[] LEGACY_READ_ONLY_PASSWORDS = { "opensuite", "opentrap" };

    private static final V1DisposableSecretBackend TEST_IN_MEMORY_BACKEND = new V1DisposableSecretBackend();
    private static volatile SecretBackend defaultSecretBackend;

    private static final SecureRandom SERIAL_RNG = new SecureRandom();
    private final Path caDir;
    private final Path storePath;
    private final char[] ephemeralLeafPassword = randomLeafPassword();
    private final boolean custodyManaged;
    private final int leafValidityDays;
    private final Set<String> allowedMintHosts;
    private volatile boolean disposed;
    private X509Certificate caCert;
    private PrivateKey caKey;
    private KeyPair leafKeyPair;
    private volatile CustodyMode custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
    private volatile String custodyDetail = "";
    private volatile boolean migratedFromLegacy;
    private V1CertificateCustody custody;
    private V1ConsentGate custodyGate;
    private V1ConsentGate.ConsentToken custodyToken;
    private SecretBackend secretBackend;

    /**
     * Returns the {@link SecretBackend} used by daily-driver CA custody when none is injected.
     * Uses an isolated in-memory backend when running under {@code -Dopensuite.test.inMemorySettings=true}
     * so tests never touch the host desktop keyring.
     */
    public static SecretBackend defaultSecretBackend() {
        SecretBackend override = defaultSecretBackend;
        if (override != null) return override;
        if (Boolean.getBoolean("opensuite.test.inMemorySettings")) {
            return TEST_IN_MEMORY_BACKEND;
        }
        return (!Os.MAC && !Os.WINDOWS) ? new FedoraSecretService() : SecretBackend.UNCONFIGURED;
    }

    /** Injects a custom default {@link SecretBackend} (pass {@code null} to restore platform default). */
    public static void setDefaultSecretBackend(SecretBackend backend) {
        defaultSecretBackend = backend;
    }

    private static volatile boolean strictCustodyOnly = false;
    private static final java.util.concurrent.atomic.AtomicBoolean strictPermanentlyLocked = new java.util.concurrent.atomic.AtomicBoolean(false);

    /** Enables or disables strict V1 custody mode, blocking the legacy {@link #CertificateAuthority(Path)} constructor. */
    public static void setStrictCustodyOnly(boolean strict) {
        if (!strict && strictPermanentlyLocked.get()) {
            throw new SecurityException("Strict custody-only CA mode is permanently locked for this V1 process.");
        }
        strictCustodyOnly = strict;
    }

    /** Irreversibly locks strict custody-only CA mode for the remainder of the process lifetime. */
    public static void lockStrictModePermanently() {
        strictCustodyOnly = true;
        strictPermanentlyLocked.set(true);
    }

    public static boolean isStrictCustodyOnly() {
        return strictCustodyOnly;
    }

    public static boolean isStrictModePermanentlyLocked() {
        return strictPermanentlyLocked.get();
    }

    /**
     * Leaf contexts by host, kept bounded: a long session through many hosts
     * (every third-party domain on every page) would otherwise mint and retain
     * one RSA-backed context per hostname for the whole session. Order is
     * insertion order, for eviction; the hot path is the lock-free
     * {@code cache.get} below, and an evicted host is simply re-minted on its
     * next connection.
     */
    private static final int MAX_CACHED_CONTEXTS = 512;
    private final Map<String, SSLContext> cache = new ConcurrentHashMap<>();
    /** Hosts in insertion order; guarded by {@code this} alongside minting. */
    private final java.util.ArrayDeque<String> cacheOrder = new java.util.ArrayDeque<>();

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public CertificateAuthority(Path dir) throws Exception {
        if (strictCustodyOnly) {
            throw new SecurityException("Legacy CertificateAuthority(Path) constructor is prohibited in strict V1 custody mode; use V1CertificateCustody.");
        }
        this.caDir = dir.toAbsolutePath().normalize();
        this.storePath = this.caDir.resolve("ca-v1.p12");
        this.custodyManaged = false;
        this.leafValidityDays = 825;
        this.allowedMintHosts = null;
        initDailyDriverCustody(this.caDir, defaultSecretBackend());
        initLeafKeyPair();
    }

    /** Opens or creates the daily-driver CA using an explicitly injected {@link SecretBackend}. */
    public CertificateAuthority(Path dir, SecretBackend backend) throws Exception {
        this.caDir = dir.toAbsolutePath().normalize();
        this.storePath = this.caDir.resolve("ca-v1.p12");
        this.custodyManaged = false;
        this.leafValidityDays = 825;
        this.allowedMintHosts = null;
        initDailyDriverCustody(this.caDir, backend);
        initLeafKeyPair();
    }

    /** Opens or creates a daily-driver CA backed by {@link V1CertificateCustody} and {@code backend}. */
    public static CertificateAuthority openDailyDriver(Path dir, SecretBackend backend) throws Exception {
        return new CertificateAuthority(dir, backend);
    }

    private void initLeafKeyPair() throws Exception {
        // One leaf key pair is reused across hosts. Generating RSA keys is the
        // expensive part; reusing the key while varying the certificate keeps
        // first contact with a new host fast.
        KeyPairGenerator g = KeyPairGenerator.getInstance(KEY_ALG);
        g.initialize(LEAF_KEY_SIZE);
        this.leafKeyPair = g.generateKeyPair();
    }

    private void initDailyDriverCustody(Path dir, SecretBackend backend) throws Exception {
        PrivateFiles.requireNoSymlinkAncestors(dir);
        PrivateFiles.ensureDirectory(dir);
        this.secretBackend = backend;

        V1ConsentGate gate = new V1ConsentGate();
        gate.openApplicationInert();
        V1ConsentGate.ConsentToken token = gate.grantProjectConsent(V1ConsentGate.ProjectMode.TEMPORARY_MEMORY, true);
        this.custodyGate = gate;
        this.custodyToken = token;

        String itemId = "axiom-ca-" + sha256Hex(dir.toString()).substring(0, 16);
        boolean usableBackend = backend != null && backend != SecretBackend.UNCONFIGURED;
        Path v1Store = dir.resolve("ca-v1.p12");
        Path legacyStore = dir.resolve("ca.p12");

        if (Files.exists(v1Store, LinkOption.NOFOLLOW_LINKS)) {
            PrivateFiles.requireOwnerOnlyFile(v1Store);
            if (usableBackend) {
                V1CertificateCustody c = new V1CertificateCustody(dir, backend, itemId);
                try {
                    CertificateAuthority opened = c.openExisting(gate, token);
                    this.custody = c;
                    adoptLoadedAuthority(opened);
                    this.custodyMode = (backend instanceof V1DisposableSecretBackend)
                            ? CustodyMode.EPHEMERAL_CUSTODY : CustodyMode.KEYRING_CUSTODY;
                    this.custodyDetail = (this.custodyMode == CustodyMode.KEYRING_CUSTODY)
                            ? "Protected by Secret Service custody (ca-v1.p12)"
                            : "Protected by in-memory SecretBackend (ca-v1.p12)";
                    return;
                } catch (V1CertificateCustody.CustodyException ce) {
                    if (isTransientKeyringUnavailable(ce.backendStatus())) {
                        this.custody = c;
                        installEphemeralFallback(
                                "Secret Service " + ce.backendStatus() + " (" + ce.getMessage()
                                        + "); using ephemeral session CA; existing ca-v1.p12 preserved untouched.");
                        return;
                    }
                    // Unreadable or corrupt store (or missing secret with orphaned file): set aside and regenerate.
                    Path aside = v1Store.resolveSibling("ca-v1.p12.unreadable-" + System.currentTimeMillis());
                    Files.move(v1Store, aside, StandardCopyOption.REPLACE_EXISTING);
                    this.setAside = aside;
                    try { backend.delete(itemId); } catch (RuntimeException ignored) {}
                    try {
                        CertificateAuthority created = c.createExplicitly(gate, token);
                        this.custody = c;
                        adoptLoadedAuthority(created);
                        this.custodyMode = (backend instanceof V1DisposableSecretBackend)
                                ? CustodyMode.EPHEMERAL_CUSTODY : CustodyMode.KEYRING_CUSTODY;
                        this.custodyDetail = "Replaced unreadable store; "
                                + ((this.custodyMode == CustodyMode.KEYRING_CUSTODY)
                                ? "protected by Secret Service custody (ca-v1.p12)"
                                : "protected by in-memory SecretBackend (ca-v1.p12)");
                        return;
                    } catch (V1CertificateCustody.CustodyException ce2) {
                        this.custody = c;
                        installEphemeralFallback(
                                "Secret Service " + ce2.backendStatus() + " after store recovery; using ephemeral session CA.");
                        return;
                    }
                }
            }
            installEphemeralFallback("No SecretBackend available; using ephemeral session CA; existing ca-v1.p12 preserved untouched.");
            return;
        }

        if (Files.exists(legacyStore, LinkOption.NOFOLLOW_LINKS)) {
            PrivateFiles.requireOwnerOnlyFile(legacyStore);
            Pair legacyPair = tryReadLegacyStoreForMigration(legacyStore);
            if (legacyPair != null) {
                if (usableBackend) {
                    V1CertificateCustody c = new V1CertificateCustody(dir, backend, itemId);
                    try {
                        CertificateAuthority migrated = c.importExplicitly(gate, token, legacyPair);
                        this.custody = c;
                        adoptLoadedAuthority(migrated);
                        Files.deleteIfExists(legacyStore);
                        this.migratedFromLegacy = true;
                        this.custodyMode = (backend instanceof V1DisposableSecretBackend)
                                ? CustodyMode.EPHEMERAL_CUSTODY : CustodyMode.KEYRING_CUSTODY;
                        this.custodyDetail = "Migrated legacy ca.p12 into Secret Service custody (ca-v1.p12)";
                        return;
                    } catch (V1CertificateCustody.CustodyException ce) {
                        this.custody = c;
                        this.caCert = legacyPair.cert();
                        this.caKey = legacyPair.key();
                        this.custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
                        this.custodyDetail = "Loaded legacy ca.p12 in memory; Secret Service "
                                + ce.backendStatus() + " prevented migration to ca-v1.p12.";
                        return;
                    }
                }
                this.caCert = legacyPair.cert();
                this.caKey = legacyPair.key();
                this.custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
                this.custodyDetail = "Loaded legacy ca.p12 in memory; Secret Service unavailable for migration.";
                return;
            }
            Path aside = legacyStore.resolveSibling("ca.p12.unreadable-" + System.currentTimeMillis());
            Files.move(legacyStore, aside, StandardCopyOption.REPLACE_EXISTING);
            this.setAside = aside;
        }

        if (usableBackend) {
            V1CertificateCustody c = new V1CertificateCustody(dir, backend, itemId);
            try {
                CertificateAuthority created = c.createExplicitly(gate, token);
                this.custody = c;
                adoptLoadedAuthority(created);
                this.custodyMode = (backend instanceof V1DisposableSecretBackend)
                        ? CustodyMode.EPHEMERAL_CUSTODY : CustodyMode.KEYRING_CUSTODY;
                this.custodyDetail = (this.custodyMode == CustodyMode.KEYRING_CUSTODY)
                        ? "Protected by Secret Service custody (ca-v1.p12)"
                        : "Protected by in-memory SecretBackend (ca-v1.p12)";
                return;
            } catch (V1CertificateCustody.CustodyException ce) {
                this.custody = c;
                installEphemeralFallback(
                        "Secret Service " + ce.backendStatus() + " (" + ce.getMessage()
                                + "); using ephemeral session CA (not persisted).");
                return;
            }
        }
        installEphemeralFallback("Secret Service unavailable; using ephemeral session CA (not persisted).");
    }

    private void adoptLoadedAuthority(CertificateAuthority loaded) {
        this.caCert = loaded.caCert;
        this.caKey = loaded.caKey;
        loaded.dispose();
    }

    private void installEphemeralFallback(String detail) throws Exception {
        Pair ephemeral = generateAuthorityPair("CN=Axiom Suite Local Proxy CA, O=Axiom Suite, OU=Certificate Authority");
        this.caCert = ephemeral.cert();
        this.caKey = ephemeral.key();
        this.custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
        this.custodyDetail = detail;
    }

    private static boolean isTransientKeyringUnavailable(SecretBackend.Status status) {
        return status == SecretBackend.Status.LOCKED
                || status == SecretBackend.Status.UNAVAILABLE
                || status == SecretBackend.Status.CANCELED;
    }

    private static Pair tryReadLegacyStoreForMigration(Path legacyStore) {
        for (String legacySecret : LEGACY_READ_ONLY_PASSWORDS) {
            char[] pw = legacySecret.toCharArray();
            try {
                return readStore(legacyStore, pw);
            } catch (Exception ignored) {
                // Try next legacy password or fall back to set-aside if corrupt.
            } finally {
                java.util.Arrays.fill(pw, '\0');
            }
        }
        return null;
    }

    private Path setAside;

    /** Where an unreadable store was moved at start, when a new authority had to replace it; null otherwise. */
    public Path setAside() { return setAside; }

    /** A CA certificate with its private key, read from files and checked, not yet in use. */
    public record Pair(X509Certificate cert, PrivateKey key) {}

    /** A certificate and its private key from two files, DER or PEM. */
    public static Pair readFiles(Path certFile, Path keyFile) throws Exception {
        X509Certificate cert;
        try (InputStream in = Files.newInputStream(certFile)) {
            cert = (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (Exception e) {
            throw new IOException("The certificate file is not an X.509 certificate.");
        }
        byte[] raw = Files.readAllBytes(keyFile);
        String text = new String(raw, java.nio.charset.StandardCharsets.ISO_8859_1);
        if (text.contains("-----BEGIN PRIVATE KEY-----")) {
            raw = java.util.Base64.getMimeDecoder().decode(text.replaceAll("-----[A-Z ]+-----", ""));
        }
        PrivateKey key;
        try { key = java.security.KeyFactory.getInstance(KEY_ALG).generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(raw)); }
        catch (Exception e) { throw new IOException("The key file is not an RSA private key in PKCS#8 format."); }
        return checked(cert, key);
    }

    /** The certificate and private key in a PKCS#12 store. */
    public static Pair readStore(Path store, char[] password) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) { ks.load(in, password); }
        catch (IOException e) {
            throw new IOException(e.getCause() instanceof java.security.UnrecoverableKeyException
                    ? "The password is wrong." : "The file is not a PKCS#12 keystore.");
        }
        for (String alias : java.util.Collections.list(ks.aliases())) {
            if (!ks.isKeyEntry(alias)) continue;
            if (ks.getCertificate(alias) instanceof X509Certificate cert && ks.getKey(alias, password) instanceof PrivateKey key) {
                return checked(cert, key);
            }
        }
        throw new IOException("The keystore holds no certificate with a private key.");
    }

    /** Refuse what this proxy could not sign with: a key of another kind, a key of another certificate, a certificate that is no authority. */
    private static Pair checked(X509Certificate cert, PrivateKey key) throws Exception {
        if (!(key instanceof java.security.interfaces.RSAPrivateKey rsa)
                || !(cert.getPublicKey() instanceof java.security.interfaces.RSAPublicKey pub)) {
            throw new IOException("Only an RSA certificate and key can be used.");
        }
        if (!rsa.getModulus().equals(pub.getModulus())) throw new IOException("The private key does not belong to the certificate.");
        if (cert.getBasicConstraints() < 0) throw new IOException("The certificate is not a CA certificate.");
        return new Pair(cert, key);
    }

    private CertificateAuthority(
            Path storePath,
            Pair pair,
            boolean custodyManaged,
            int leafValidityDays,
            Set<String> allowedMintHosts) throws Exception {
        this.caDir = storePath == null ? null : storePath.toAbsolutePath().normalize().getParent();
        this.storePath = storePath;
        this.custodyManaged = custodyManaged;
        this.leafValidityDays = Math.max(1, leafValidityDays);
        if (custodyManaged) {
            this.custodyMode = CustodyMode.V1_STRICT_CUSTODY;
            this.custodyDetail = "V1 strict custody";
        }
        if (allowedMintHosts != null) {
            Set<String> norm = new HashSet<>();
            for (String h : allowedMintHosts) {
                if (h != null && !h.isBlank()) {
                    norm.add(h.strip().toLowerCase(Locale.ROOT));
                }
            }
            if (norm.isEmpty()) {
                throw new IllegalArgumentException("allowedMintHosts cannot be empty when specified.");
            }
            this.allowedMintHosts = Collections.unmodifiableSet(norm);
        } else {
            this.allowedMintHosts = null;
        }
        this.caCert = pair.cert();
        this.caKey = pair.key();
        KeyPairGenerator g = KeyPairGenerator.getInstance(KEY_ALG);
        g.initialize(LEAF_KEY_SIZE);
        this.leafKeyPair = g.generateKeyPair();
    }

    /** Constructs a custody-managed {@link CertificateAuthority} bound to an already-verified pair without fixed store passwords. */
    public static CertificateAuthority fromCustody(Path storePath, Pair pair) throws Exception {
        return fromCustody(storePath, pair, 825, null);
    }

    /** Constructs a custody-managed {@link CertificateAuthority} with explicit leaf lifetime and host allowlist. */
    public static CertificateAuthority fromCustody(
            Path storePath,
            Pair pair,
            int leafValidityDays,
            Set<String> allowedMintHosts) throws Exception {
        if (storePath == null || pair == null) throw new IllegalArgumentException("storePath and pair are required.");
        if (leafValidityDays < 1 || leafValidityDays > 825) {
            throw new IllegalArgumentException("leafValidityDays must be in [1, 825]: " + leafValidityDays);
        }
        return new CertificateAuthority(
                storePath, checked(pair.cert(), pair.key()), true, leafValidityDays, allowedMintHosts);
    }

    /** Generates a fresh RSA-2048 CA certificate and private key pair without touching disk. */
    public static Pair generateAuthorityPair(String subjectDn) throws Exception {
        return generateAuthorityPair(subjectDn, 3650);
    }

    /** Generates a fresh RSA-2048 CA certificate with bounded validity in days without touching disk. */
    public static Pair generateAuthorityPair(String subjectDn, int validityDays) throws Exception {
        if (validityDays < 1 || validityDays > 3650) {
            throw new IllegalArgumentException("CA validityDays must be in [1, 3650]: " + validityDays);
        }
        String dn = (subjectDn == null || subjectDn.isBlank())
                ? "CN=Axiom Suite V1 Local Proxy CA, O=Axiom Suite, OU=Certificate Authority"
                : subjectDn.strip();
        KeyPairGenerator g = KeyPairGenerator.getInstance(KEY_ALG);
        g.initialize(CA_KEY_SIZE);
        KeyPair kp = g.generateKeyPair();

        X500Name name = new X500Name(dn);
        long now = System.currentTimeMillis();
        Date from = new Date(now - 3600_000L);
        Date to = new Date(now + (long) validityDays * 24L * 3600L * 1000L);
        BigInteger serial = new BigInteger(128, SERIAL_RNG).abs().max(BigInteger.ONE);

        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                name, serial, from, to, name, kp.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
        JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
        b.addExtension(Extension.subjectKeyIdentifier, false,
                u.createSubjectKeyIdentifier(kp.getPublic()));

        ContentSigner signer = new JcaContentSignerBuilder(SIG_ALG).build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(b.build(signer));
        return checked(cert, kp.getPrivate());
    }

    /** Saves a CA pair to an owner-only PKCS#12 store protected by a caller-supplied non-fixed secret. */
    public static void saveProtectedStore(Path storePath, Pair pair, char[] password) throws Exception {
        if (storePath == null || pair == null) throw new IllegalArgumentException("storePath and pair are required.");
        validateCustodyPassword(password);
        Path parent = storePath.getParent();
        if (parent == null) throw new IOException("Invalid CA store path.");
        if (Files.isSymbolicLink(parent) || Files.isSymbolicLink(storePath)) {
            throw new IOException("Refusing symlink CA store path.");
        }
        opensuite.core.PrivateFiles.ensureDirectory(parent);
        Pair valid = checked(pair.cert(), pair.key());

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, password);
        ks.setKeyEntry("ca", valid.key(), password, new Certificate[]{valid.cert()});
        Path fresh = opensuite.core.PrivateFiles.createTempFile(parent, "ca-v1-", ".new");
        try {
            try (OutputStream out = java.nio.channels.Channels.newOutputStream(opensuite.core.PrivateFiles.openForWrite(fresh))) {
                ks.store(out, password);
            }
            opensuite.core.PrivateFiles.replace(fresh, storePath);
        } finally {
            Files.deleteIfExists(fresh);
        }
    }

    /** Loads and validates a custody-managed PKCS#12 CA store without silent regeneration or fallback. */
    public static Pair loadProtectedStore(Path storePath, char[] password) throws Exception {
        if (storePath == null) throw new IllegalArgumentException("storePath is required.");
        if (password == null || password.length == 0) throw new IOException("CA custody secret is required.");
        if (Files.isSymbolicLink(storePath) || (storePath.getParent() != null && Files.isSymbolicLink(storePath.getParent()))) {
            throw new IOException("Refusing symlink CA store path.");
        }
        if (!Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileNotFoundException("CA store does not exist.");
        }
        opensuite.core.PrivateFiles.requireOwnerOnlyFile(storePath);

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(storePath, LinkOption.NOFOLLOW_LINKS)) {
            ks.load(in, password);
        } catch (IOException e) {
            throw new IOException(e.getCause() instanceof java.security.UnrecoverableKeyException
                    ? "CA custody secret rejected by keystore." : "CA keystore is unreadable or corrupted.");
        }
        Certificate cert = ks.getCertificate("ca");
        Key key = ks.getKey("ca", password);
        if (!(cert instanceof X509Certificate x509) || !(key instanceof PrivateKey pk)) {
            throw new IOException("CA keystore does not contain a valid authority entry.");
        }
        return checked(x509, pk);
    }

    private static void validateCustodyPassword(char[] password) {
        if (password == null || password.length < 16) {
            throw new IllegalArgumentException("CA custody secret must be at least 16 characters.");
        }
        String s = new String(password);
        if ("opensuite".equalsIgnoreCase(s) || "opentrap".equalsIgnoreCase(s)) {
            throw new IllegalArgumentException("Fixed legacy application CA passwords are prohibited.");
        }
    }

    private static char[] randomLeafPassword() {
        byte[] raw = new byte[24];
        new SecureRandom().nextBytes(raw);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw).toCharArray();
    }

    /** Take a checked certificate and key as this installation's authority, from now on. */
    public synchronized void adopt(Pair pair) throws Exception {
        if (custodyManaged) {
            throw new UnsupportedOperationException("Custody-managed CA must be updated through V1CertificateCustody.");
        }
        Pair valid = checked(pair.cert(), pair.key());
        persistAuthorityPair(valid, "Imported CA certificate");
    }

    /** Generates and activates a fresh CA certificate and private key, rotating custody storage when available. */
    public synchronized void rotate() throws Exception {
        if (custodyManaged) {
            throw new UnsupportedOperationException("Custody-managed CA must be rotated through V1CertificateCustody.");
        }
        Pair fresh = generateAuthorityPair("CN=Axiom Suite Local Proxy CA, O=Axiom Suite, OU=Certificate Authority");
        persistAuthorityPair(fresh, "Rotated CA certificate");
    }

    private void persistAuthorityPair(Pair valid, String actionLabel) throws Exception {
        X509Certificate oldCert = caCert;
        PrivateKey oldKey = caKey;
        if (custody != null) {
            try {
                CertificateAuthority stored = custody.replaceExplicitly(custodyGate, custodyToken, valid);
                adoptLoadedAuthority(stored);
                this.custodyMode = (secretBackend instanceof V1DisposableSecretBackend)
                        ? CustodyMode.EPHEMERAL_CUSTODY : CustodyMode.KEYRING_CUSTODY;
                this.custodyDetail = actionLabel + ": "
                        + ((this.custodyMode == CustodyMode.KEYRING_CUSTODY)
                        ? "protected by Secret Service custody (ca-v1.p12)"
                        : "protected by in-memory SecretBackend (ca-v1.p12)");
            } catch (V1CertificateCustody.CustodyException ce) {
                if (!isTransientKeyringUnavailable(ce.backendStatus())) {
                    caCert = oldCert;
                    caKey = oldKey;
                    throw ce;
                }
                this.caCert = valid.cert();
                this.caKey = valid.key();
                this.custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
                this.custodyDetail = actionLabel + " in memory only; Secret Service " + ce.backendStatus() + ".";
            }
        } else {
            this.caCert = valid.cert();
            this.caKey = valid.key();
            this.custodyMode = CustodyMode.EPHEMERAL_CUSTODY;
            this.custodyDetail = actionLabel + " in ephemeral session CA (no SecretBackend).";
        }
        cache.clear();
        cacheOrder.clear();
    }

    public CustodyMode custodyMode() { return custodyMode; }
    public String custodyDetail() { return custodyDetail; }
    public boolean migratedFromLegacy() { return migratedFromLegacy; }

    public String custodySummary() {
        return switch (custodyMode) {
            case KEYRING_CUSTODY -> "Secret Service custody (ca-v1.p12)";
            case EPHEMERAL_CUSTODY -> (custodyDetail != null && !custodyDetail.isEmpty())
                    ? custodyDetail : "Ephemeral session CA";
            case V1_STRICT_CUSTODY -> "V1 strict custody (ca-v1.p12)";
        };
    }

    /** Disposes cached leaf contexts and clears in-memory authority/leaf key references. */
    public synchronized void dispose() {
        disposed = true;
        cache.clear();
        cacheOrder.clear();
        java.util.Arrays.fill(ephemeralLeafPassword, '\0');
        caKey = null;
        leafKeyPair = null;
        if (custodyGate != null && custodyGate.state() != V1ConsentGate.State.CLOSED) {
            try { custodyGate.cancelOrClose("ca-disposed"); } catch (RuntimeException ignored) {}
        }
    }

    public boolean isDisposed() {
        return disposed;
    }

    private void requireNotDisposed() {
        if (disposed) {
            throw new IllegalStateException("CertificateAuthority has been disposed.");
        }
    }

    /** The CA's private key, PKCS#8 DER. */
    public byte[] caKeyDer() {
        requireNotDisposed();
        if (custodyManaged) {
            throw new SecurityException("Direct private key export is prohibited for custody-managed V1 CA.");
        }
        return caKey.getEncoded();
    }

    /** The CA certificate and private key as a PKCS#12 store locked with the given password. */
    public byte[] storeBytes(char[] password) throws Exception {
        requireNotDisposed();
        if (custodyManaged) {
            throw new SecurityException("Direct PKCS#12 store export is prohibited for custody-managed V1 CA.");
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, password);
        ks.setKeyEntry("cacert", caKey, password, new Certificate[]{caCert});
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        ks.store(out, password);
        return out.toByteArray();
    }

    public X509Certificate caCertificate() { return caCert; }

    /** Where this installation's CA lives on disk, so it can be replaced. */
    public Path storePath() { return storePath; }

    /** DER bytes of the CA certificate, for the browser-facing download. */
    public byte[] caCertificateDer() throws Exception {
        requireNotDisposed();
        return caCert.getEncoded();
    }

    /**
     * Base64 SHA-256 of the CA's SubjectPublicKeyInfo. This is the value for
     * Chromium's --ignore-certificate-errors-spki-list flag, which makes the
     * browser trust leaf certificates under this one CA and no other.
     */
    public String spkiFingerprint() throws Exception {
        requireNotDisposed();
        byte[] spki = caCert.getPublicKey().getEncoded();
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(spki);
        return java.util.Base64.getEncoder().encodeToString(hash);
    }

    public String caCertificatePem() throws Exception {
        requireNotDisposed();
        String b64 = java.util.Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(caCert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    /** A TLS context presenting a CA-signed certificate valid for this host. */
    public SSLContext contextFor(String host) throws Exception {
        return contextFor(host, null);
    }

    /**
     * A TLS context for this host, built the way the listener asks for.
     *
     * <p>Per-host is the default and signs a fresh leaf with this
     * installation's CA. A specific hostname signs one leaf and presents it
     * whatever host is asked for, which is what a client that pins a name
     * wants. Self-signed skips the CA altogether, so a client sees an
     * untrusted certificate unless it was told to accept that one. A custom
     * store presents a PKCS#12 the tester supplies, untouched.
     */
    public SSLContext contextFor(String host, ProxyListener cfg) throws Exception {
        requireNotDisposed();
        if (allowedMintHosts != null) {
            if (cfg != null && cfg.cert != ProxyListener.Cert.PER_HOST) {
                throw new SecurityException("Disposable V1 CA allows PER_HOST leaf minting only, refused: " + cfg.cert);
            }
            if (host == null || !allowedMintHosts.contains(host.strip().toLowerCase(Locale.ROOT))) {
                throw new SecurityException("Disposable V1 CA refused leaf minting for unauthorized host: " + host);
            }
        }
        String key = cacheKey(host, cfg);
        SSLContext f = cache.get(key);
        if (f != null) return f;
        synchronized (this) {
            requireNotDisposed();
            f = cache.get(key);
            if (f != null) return f;
            f = build(host, cfg);
            cache.put(key, f);
            // Bounded, oldest first: keep the cache from growing one context
            // per hostname ever visited.
            cacheOrder.addLast(key);
            while (cacheOrder.size() > MAX_CACHED_CONTEXTS) {
                String evict = cacheOrder.pollFirst();
                if (evict != null) cache.remove(evict);
            }
            return f;
        }
    }

    /**
     * The cache is keyed by the certificate the listener will present, not by
     * host alone: changing the mode on a listener must not keep serving the
     * context minted under the previous one.
     */
    static String cacheKey(String host, ProxyListener cfg) {
        if (cfg == null) return "per-host\u0000" + host;
        return switch (cfg.cert) {
            case PER_HOST -> "per-host\u0000" + host;
            case SELF_SIGNED -> "self\u0000" + host;
            case SPECIFIC_HOSTNAME -> "named\u0000" + cfg.certHostname;
            // The password decides what the file opens to, and the file at
            // the path can be replaced under the listener: both are part of
            // what will be presented, so both are part of the key.
            case CUSTOM -> "custom\u0000" + cfg.certFile + "\u0000" + sha256Hex(cfg.certPassword) + "\u0000" + fileStamp(cfg.certFile);
        };
    }

    private static String sha256Hex(String text) {
        if (text == null || text.isEmpty()) return "";
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /** Size and last-modified time of {@code path}, or "absent": cheap enough to ask on every handshake, and it is what changed under a cached context. */
    private static String fileStamp(String path) {
        if (path == null || path.isBlank()) return "absent";
        try {
            java.nio.file.Path p = java.nio.file.Path.of(path);
            return java.nio.file.Files.size(p) + "@" + java.nio.file.Files.getLastModifiedTime(p).toMillis();
        } catch (Exception e) {
            return "absent";
        }
    }

    private SSLContext build(String host, ProxyListener cfg) throws Exception {
        ProxyListener.Cert mode = cfg == null ? ProxyListener.Cert.PER_HOST : cfg.cert;
        if (mode == ProxyListener.Cert.CUSTOM) return customContext(cfg);

        String subject = mode == ProxyListener.Cert.SPECIFIC_HOSTNAME
                && cfg.certHostname != null && !cfg.certHostname.isBlank()
                ? cfg.certHostname.trim() : host;
        boolean selfSigned = mode == ProxyListener.Cert.SELF_SIGNED;

        X509Certificate leaf = selfSigned ? mintSelfSigned(subject) : mint(subject);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, ephemeralLeafPassword);
        // A self-signed leaf stands alone; a CA-signed one carries the CA so
        // the client can build the chain.
        ks.setKeyEntry("leaf", leafKeyPair.getPrivate(), ephemeralLeafPassword,
                selfSigned ? new Certificate[]{leaf} : new Certificate[]{leaf, caCert});
        return contextOf(ks, ephemeralLeafPassword);
    }

    /** A PKCS#12 the tester supplied, presented as it is. */
    private SSLContext customContext(ProxyListener cfg) throws Exception {
        if (cfg.certFile == null || cfg.certFile.isBlank()) {
            throw new IOException("No certificate file is set for this listener.");
        }
        char[] pw = (cfg.certPassword == null ? "" : cfg.certPassword).toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(Path.of(cfg.certFile))) {
            ks.load(in, pw);
        }
        return contextOf(ks, pw);
    }

    private static SSLContext contextOf(KeyStore ks, char[] password) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password);
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(kmf.getKeyManagers(), null, new SecureRandom());
        return sc;
    }

    /**
     * A leaf that signs itself. No CA is involved, so a client that trusts
     * this installation's CA still will not trust this: that is the point of
     * the choice, and it is how a server with its own certificate behaves.
     */
    private X509Certificate mintSelfSigned(String host) throws Exception {
        long now = System.currentTimeMillis();
        Date from = new Date(now - 24L * 3600 * 1000);
        Date to = new Date(now + 825L * 24 * 3600 * 1000);
        X500Name subject = new X500Name("CN=" + host.replace(",", "") + ", O=Open Suite");

        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                subject, BigInteger.valueOf(now + host.hashCode()), from, to,
                subject, leafKeyPair.getPublic());
        b.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        GeneralName gn = isIpAddress(host)
                ? new GeneralName(GeneralName.iPAddress, host)
                : new GeneralName(GeneralName.dNSName, host);
        b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(gn));

        ContentSigner signer = new JcaContentSignerBuilder(SIG_ALG).build(leafKeyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(b.build(signer));
    }

    private X509Certificate mint(String host) throws Exception {
        long now = System.currentTimeMillis();
        Date from = new Date(now - 3600_000L);
        Date to = new Date(now + (long) leafValidityDays * 24L * 3600L * 1000L);

        X500Name subject = new X500Name("CN=" + host.replace(",", "") + ", O=Open Suite");
        // Use the CA's exact subject encoding as the issuer, so the chain links
        // byte-for-byte and the keystore accepts {leaf, ca}.
        X500Name issuer = new JcaX509CertificateHolder(caCert).getSubject();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuer,
                new BigInteger(128, SERIAL_RNG).abs().max(BigInteger.ONE),
                from, to, subject, leafKeyPair.getPublic());

        b.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));

        GeneralName gn = isIpAddress(host)
                ? new GeneralName(GeneralName.iPAddress, host)
                : new GeneralName(GeneralName.dNSName, host);
        b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(gn));

        ContentSigner signer = new JcaContentSignerBuilder(SIG_ALG).build(caKey);
        return new JcaX509CertificateConverter().getCertificate(b.build(signer));
    }

    private static boolean isIpAddress(String s) {
        return s.matches("\\d{1,3}(\\.\\d{1,3}){3}") || s.contains(":");
    }
}
