package opensuite.v1;

import opensuite.core.PrivateFiles;
import opensuite.engine.FedoraSecretService;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Executable provenance and diagnostic-target boundary enforcement for V1
 * (SC-03 / AX-18, SC-17 / AX-27, and RV-07).
 *
 * <p>Requires mandatory 64-character SHA-256 digests for all pinned V1 executables,
 * blocks unpinned ambient PATH/cache executable resolution, symlinks (including
 * ancestor components), fetcher/update/smoke scripts, and external diagnostic targets.
 */
public final class V1ExecutablePolicy {

    private static final Pattern SHA256_HEX = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final long MAX_EXECUTABLE_HASH_BYTES = 64L * 1024L * 1024L;

    private V1ExecutablePolicy() {}

    private static final Set<String> BLOCKED_SCRIPTS = Set.of(
            "fetch-jdk.sh",
            "fetch-zap.sh",
            "fetch-browser.sh",
            "check-updates.sh",
            "smoke-test-linux.sh",
            "smoke-test-macos.sh",
            "smoke-test-windows.ps1");

    private static final Set<String> BLOCKED_EXTERNAL_HOSTS = Set.of(
            "example.com",
            "example.org",
            "example.net",
            "httpbin.org",
            "oast.pro",
            "oast.live",
            "oast.fun",
            "oast.site",
            "oast.me",
            "burpcollaborator.net",
            "github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "google.com",
            "chromiumdash.appspot.com",
            "api.adoptium.net",
            "repo1.maven.org");

    /**
     * Resolves an executable strictly from an explicit allowed prefix, requiring a valid
     * 64-character SHA-256 digest and refusing relative PATH, symlinks (including ancestors),
     * ambient caches, and hash mismatches.
     */
    public static Path resolvePinnedExecutable(Path candidate, String expectedSha256Hex, Set<Path> allowedPrefixes) throws IOException {
        Objects.requireNonNull(candidate, "candidate");
        if (expectedSha256Hex == null || !SHA256_HEX.matcher(expectedSha256Hex.strip()).matches()) {
            throw new SecurityException("Valid 64-character SHA-256 executable digest is mandatory in V1.");
        }
        if (!candidate.isAbsolute()) {
            throw new SecurityException("Relative PATH executable resolution is prohibited in V1: " + candidate);
        }
        String raw = candidate.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (raw.contains("/.cache/") || raw.startsWith("/tmp/") || raw.startsWith("/var/tmp/")
                || raw.contains("/jdk/") || raw.contains("/engine/") || raw.contains("/browser/")) {
            throw new SecurityException("Ambient executable cache or bundled unpinned directory rejected: " + candidate);
        }
        if (Files.isSymbolicLink(candidate)) {
            throw new SecurityException("Symlinked executable path rejected in V1: " + candidate);
        }
        PrivateFiles.requireNoSymlinkAncestors(candidate);
        Path norm = candidate.toAbsolutePath().normalize();
        boolean prefixOk = false;
        if (allowedPrefixes != null) {
            for (Path p : allowedPrefixes) {
                if (p != null && norm.startsWith(p.toAbsolutePath().normalize())) {
                    prefixOk = true;
                    break;
                }
            }
        }
        if (!prefixOk) {
            throw new SecurityException("Executable outside approved V1 prefixes: " + norm);
        }
        if (!Files.isRegularFile(norm, LinkOption.NOFOLLOW_LINKS) || !Files.isExecutable(norm)) {
            throw new SecurityException("Executable is missing or not a regular executable file: " + norm);
        }
        if (!norm.toRealPath().equals(norm)) {
            throw new SecurityException("Non-canonical or symlink-resolved executable rejected in V1: " + norm);
        }
        String actual = sha256Hex(norm);
        if (!actual.equalsIgnoreCase(expectedSha256Hex.strip())) {
            throw new SecurityException("Executable SHA-256 mismatch for " + norm);
        }
        return norm;
    }

    /** Creates a {@link FedoraSecretService} bound to mandatory {@link #resolvePinnedExecutable} provenance enforcement. */
    public static FedoraSecretService createPinnedSecretService(
            Path toolPath, String expectedSha256Hex, Set<Path> allowedPrefixes) {
        return FedoraSecretService.pinnedForV1(toolPath,
                candidate -> resolvePinnedExecutable(candidate, expectedSha256Hex, allowedPrefixes));
    }

    /** Test-safe overload invoking a mock {@link FedoraSecretService.ExecInvoker} only after provenance passes. */
    public static FedoraSecretService createPinnedSecretService(
            Path toolPath, String expectedSha256Hex, Set<Path> allowedPrefixes, FedoraSecretService.ExecInvoker invoker) {
        return FedoraSecretService.pinnedForV1(toolPath,
                candidate -> resolvePinnedExecutable(candidate, expectedSha256Hex, allowedPrefixes), invoker);
    }

    /** Refuses invocation of ambient fetchers, update checkers, and stock external smoke scripts. */
    public static void rejectAmbientFetcherOrDiagnostic(String scriptOrTool) {
        if (scriptOrTool == null || scriptOrTool.isBlank()) {
            throw new SecurityException("Blank executable identifier rejected.");
        }
        String norm = scriptOrTool.replace('\\', '/').strip().toLowerCase(Locale.ROOT);
        for (String blocked : BLOCKED_SCRIPTS) {
            if (norm.equals(blocked) || norm.endsWith("/" + blocked)) {
                throw new SecurityException("Ambient fetcher or external smoke script is quarantined in V1: " + scriptOrTool);
            }
        }
    }

    /** Denies known external diagnostic/OAST/update hosts in V1 diagnostics and offline/lab checks. */
    public static void validateDiagnosticTarget(String hostOrUrl) {
        if (hostOrUrl == null || hostOrUrl.isBlank()) {
            throw new SecurityException("Blank diagnostic target rejected.");
        }
        String lower = hostOrUrl.strip().toLowerCase(Locale.ROOT);
        String host = lower;
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            host = java.net.URI.create(hostOrUrl.strip()).getHost();
            if (host == null) throw new SecurityException("Invalid diagnostic URI: " + hostOrUrl);
            host = host.toLowerCase(Locale.ROOT);
        }
        for (String blocked : BLOCKED_EXTERNAL_HOSTS) {
            if (host.equals(blocked) || host.endsWith("." + blocked)) {
                throw new SecurityException("External diagnostic target denied in V1: " + host);
            }
        }
    }

    public static String sha256Hex(Path file) throws IOException {
        long size = Files.size(file);
        if (size > MAX_EXECUTABLE_HASH_BYTES) {
            throw new SecurityException("Executable exceeds maximum V1 hash bound (" + MAX_EXECUTABLE_HASH_BYTES + " bytes): " + file);
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            long total = 0L;
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    total += n;
                    if (total > MAX_EXECUTABLE_HASH_BYTES) {
                        throw new SecurityException("Executable stream exceeded maximum V1 hash bound: " + file);
                    }
                    if (n > 0) md.update(buf, 0, n);
                }
            }
            byte[] dig = md.digest();
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            return sb.toString();
        } catch (IOException | SecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException(e);
        }
    }
}
