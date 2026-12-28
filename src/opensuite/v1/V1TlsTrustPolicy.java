package opensuite.v1;

import opensuite.core.PrivateFiles;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.Locale;
import java.util.Objects;

/**
 * Pinned-only fail-closed outbound TLS trust policy for Stage B-2 synthetic HTTPS.
 *
 * <p>Never loads system {@code cacerts}, never falls back to trust-all verification,
 * requires exact SHA-256 certificate pinning matching the verified configuration/grant,
 * restricts protocol versions strictly to TLS 1.2 and TLS 1.3, and enforces HTTPS
 * endpoint identification against peer leaf SANs.
 */
public final class V1TlsTrustPolicy {

    public static final String[] ALLOWED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"};

    private final X509Certificate pinnedCertificate;
    private final String pinnedCertSha256;
    private final SSLContext sslContext;

    private V1TlsTrustPolicy(
            X509Certificate pinnedCertificate,
            String pinnedCertSha256,
            SSLContext sslContext) {
        this.pinnedCertificate = pinnedCertificate;
        this.pinnedCertSha256 = pinnedCertSha256;
        this.sslContext = sslContext;
    }

    public static V1TlsTrustPolicy fromPinnedCertificate(
            X509Certificate fixtureCaCert,
            String expectedCertSha256) {
        if (fixtureCaCert == null) {
            throw new SecurityException("Pinned fixture X.509 certificate is required.");
        }
        if (!isSha256Hex(expectedCertSha256)) {
            throw new SecurityException("Valid 64-char lowercase hex SHA-256 pin is required.");
        }
        String actualSha256 = sha256DerHex(fixtureCaCert);
        if (!MessageDigest.isEqual(
                actualSha256.getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                expectedCertSha256.getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
            throw new SecurityException("Fixture certificate SHA-256 does not match expected pin.");
        }
        if (fixtureCaCert.getBasicConstraints() < 0) {
            throw new SecurityException("Pinned fixture trust anchor must be a CA certificate (BasicConstraints CA:TRUE).");
        }
        try {
            fixtureCaCert.checkValidity();
        } catch (Exception e) {
            throw new SecurityException("Pinned fixture certificate is expired or not yet valid: " + e.getMessage(), e);
        }
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setCertificateEntry("v1-fixture-ca", fixtureCaCert);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
            return new V1TlsTrustPolicy(fixtureCaCert, actualSha256, ctx);
        } catch (Exception e) {
            throw new SecurityException("Failed to initialize pinned-only TLS trust context: " + e.getMessage(), e);
        }
    }

    public static V1TlsTrustPolicy fromPinnedPemFile(
            Path pemPath,
            String expectedCertSha256) throws IOException {
        Objects.requireNonNull(pemPath, "pemPath");
        Path norm = pemPath.toAbsolutePath().normalize();
        PrivateFiles.requireNoSymlinkAncestors(norm);
        if (Files.isSymbolicLink(norm) || !Files.isRegularFile(norm, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Pinned fixture CA file is missing or is not a non-symlink regular file.");
        }
        try {
            Collection<PosixFilePermission> perms = Files.getPosixFilePermissions(norm, LinkOption.NOFOLLOW_LINKS);
            if (perms.contains(PosixFilePermission.GROUP_WRITE) || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
                throw new SecurityException("Pinned fixture CA file must not be group- or world-writable.");
            }
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem fallback
        }
        X509Certificate cert;
        try (InputStream in = Files.newInputStream(norm, LinkOption.NOFOLLOW_LINKS)) {
            Collection<? extends Certificate> certs = CertificateFactory.getInstance("X.509").generateCertificates(in);
            if (certs.size() != 1 || !(certs.iterator().next() instanceof X509Certificate x509)) {
                throw new SecurityException("Pinned fixture CA file must contain exactly one X.509 certificate.");
            }
            cert = x509;
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("Unable to parse pinned fixture CA certificate: " + e.getMessage(), e);
        }
        return fromPinnedCertificate(cert, expectedCertSha256);
    }

    public static String sha256DerHex(X509Certificate cert) {
        if (cert == null) {
            throw new SecurityException("X.509 certificate must not be null.");
        }
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new SecurityException("Unable to digest X.509 certificate: " + e.getMessage(), e);
        }
    }

    public static boolean isAllowedProtocol(String protocol) {
        if (protocol == null) return false;
        return Arrays.asList(ALLOWED_PROTOCOLS).contains(protocol);
    }

    public SSLContext sslContext() { return sslContext; }
    public String pinnedCertSha256() { return pinnedCertSha256; }
    public X509Certificate pinnedCertificate() { return pinnedCertificate; }

    public SSLParameters strictClientParameters() {
        SSLParameters p = new SSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS");
        p.setProtocols(ALLOWED_PROTOCOLS.clone());
        return p;
    }

    public static SSLParameters strictServerParameters() {
        SSLParameters p = new SSLParameters();
        p.setProtocols(ALLOWED_PROTOCOLS.clone());
        return p;
    }

    public static void verifyNegotiatedSession(SSLSession session, String expectedHost) {
        if (session == null || !session.isValid()) {
            throw new SecurityException("TLS session is missing or invalid.");
        }
        String proto = session.getProtocol();
        if (!isAllowedProtocol(proto)) {
            throw new SecurityException("Negotiated TLS protocol is prohibited in V1: " + proto);
        }
        try {
            Certificate[] peer = session.getPeerCertificates();
            if (peer == null || peer.length == 0 || !(peer[0] instanceof X509Certificate leaf)) {
                throw new SecurityException("Missing peer X.509 leaf certificate.");
            }
            leaf.checkValidity();
            if (expectedHost != null && !expectedHost.isBlank()) {
                String normHost = expectedHost.strip().toLowerCase(Locale.ROOT);
                boolean expectIp = isIpLiteral(normHost);
                int requiredSanType = expectIp ? 7 : 2;
                Collection<java.util.List<?>> sans = leaf.getSubjectAlternativeNames();
                boolean sanMatch = false;
                if (sans != null) {
                    for (java.util.List<?> san : sans) {
                        if (san.size() >= 2 && san.get(1) instanceof String val) {
                            Integer type = (Integer) san.get(0);
                            if (type != null && type == requiredSanType
                                    && normHost.equals(val.strip().toLowerCase(Locale.ROOT))) {
                                sanMatch = true;
                                break;
                            }
                        }
                    }
                }
                if (!sanMatch) {
                    throw new SecurityException("Peer certificate SAN does not match expected host: " + expectedHost);
                }
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("TLS peer certificate verification failed: " + e.getMessage(), e);
        }
    }

    static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.indexOf(':') >= 0) return true;
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            int val = 0;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') return false;
                val = val * 10 + (c - '0');
            }
            if (val > 255) return false;
        }
        return true;
    }

    static boolean isSha256Hex(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }
}
