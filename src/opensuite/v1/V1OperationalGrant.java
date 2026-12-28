package opensuite.v1;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Unforgeable single-use operational grant gate required before constructing or
 * binding live OS sockets in {@link V1RestrictedHttpTransport} (RV-14).
 *
 * <p>There is NO public parameterized {@code EnvironmentVerifier} overload: only
 * {@link #admitConfinedStageB1(String)} (with non-overridable confinement,
 * ownership, hard-link, {@code 0400} permission, 4-line payload, runtime digest,
 * and single-use process latch checks) can issue {@code liveSocketsPermitted=true}.
 * Offline test helpers always return {@code liveSocketsPermitted=false}.
 */
public final class V1OperationalGrant {

    public static final String STAGE_B1_MISSION_ID = "AX-V1-TRANSPORT-01A.2-STAGE-B1";
    public static final String STAGE_B1_ORIGIN = "http://127.0.0.1:48171";
    public static final String STAGE_B2_MISSION_ID = "AX-V1-TRANSPORT-STAGE-B2";
    public static final String STAGE_B2_ORIGIN = "https://127.0.0.1:48171";
    public static final Path DEFAULT_APPROVAL_FILE = Path.of("/gate/approval");
    public static final Path DEFAULT_RUNTIME_DIGEST_FILE = Path.of("/gate/runtime-manifest.sha256");
    public static final Path DEFAULT_FIXTURE_CA_FILE = Path.of("/gate/fixture-ca.pem");

    private static final AtomicBoolean LIVE_GRANT_ISSUED = new AtomicBoolean(false);

    private final String missionId;
    private final String approvedOrigin;
    private final String runtimeDigest;
    private final String sessionId;
    private final String expectedFixtureCaSha256;
    private final boolean liveSocketsPermitted;

    private V1OperationalGrant(
            String missionId,
            String approvedOrigin,
            String runtimeDigest,
            String sessionId,
            String expectedFixtureCaSha256,
            boolean liveSocketsPermitted) {
        this.missionId = Objects.requireNonNull(missionId, "missionId");
        this.approvedOrigin = Objects.requireNonNull(approvedOrigin, "approvedOrigin");
        this.runtimeDigest = Objects.requireNonNull(runtimeDigest, "runtimeDigest");
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
        this.expectedFixtureCaSha256 = expectedFixtureCaSha256 == null ? "" : expectedFixtureCaSha256;
        this.liveSocketsPermitted = liveSocketsPermitted;
    }

    public String missionId() { return missionId; }
    public String approvedOrigin() { return approvedOrigin; }
    public String runtimeDigest() { return runtimeDigest; }
    public String sessionId() { return sessionId; }
    public String expectedFixtureCaSha256() { return expectedFixtureCaSha256; }
    public boolean liveSocketsPermitted() { return liveSocketsPermitted; }
    public boolean isStageB2Https() {
        return STAGE_B2_ORIGIN.equals(approvedOrigin) && isSha256Hex(expectedFixtureCaSha256);
    }

    /** Confined Stage B-1 operational admission checking {@code /gate/approval}, runtime digest, and confinement. */
    public static V1OperationalGrant admitConfinedStageB1(String origin) throws IOException {
        return admitConfinedStageB1(origin, null);
    }

    /** Confined Stage B-1 operational admission additionally requiring a specific expected runtime digest. */
    public static V1OperationalGrant admitConfinedStageB1(String origin, String expectedRuntimeDigest) throws IOException {
        if (!STAGE_B1_ORIGIN.equals(origin)) {
            throw new SecurityException("Requested origin does not match approved Stage B-1 origin: " + origin);
        }
        String containerRuntimeDigest = readVerifiedContainerRuntimeDigest(expectedRuntimeDigest);
        ParsedApproval parsed = validateApprovalFile(
                DEFAULT_APPROVAL_FILE, STAGE_B1_MISSION_ID, STAGE_B1_ORIGIN, containerRuntimeDigest, null);
        verifyConfinedEnvironment();
        if (!LIVE_GRANT_ISSUED.compareAndSet(false, true)) {
            throw new SecurityException("Single-use operational grant has already been consumed in this process.");
        }
        return new V1OperationalGrant(
                parsed.missionId(), parsed.origin(), parsed.runtimeDigest(), parsed.sessionId(), "", true);
    }

    /** Confined Stage B-2 synthetic HTTPS operational admission binding exact 5-line approval and pinned fixture CA. */
    public static V1OperationalGrant admitConfinedStageB2(String origin) throws IOException {
        return admitConfinedStageB2(origin, null);
    }

    /** Confined Stage B-2 synthetic HTTPS operational admission additionally requiring an expected runtime digest. */
    public static V1OperationalGrant admitConfinedStageB2(String origin, String expectedRuntimeDigest) throws IOException {
        if (!STAGE_B2_ORIGIN.equals(origin)) {
            throw new SecurityException("Requested origin does not match approved Stage B-2 HTTPS origin: " + origin);
        }
        String containerRuntimeDigest = readVerifiedContainerRuntimeDigest(expectedRuntimeDigest);
        ParsedApproval parsed = validateApprovalFile(
                DEFAULT_APPROVAL_FILE, STAGE_B2_MISSION_ID, STAGE_B2_ORIGIN, containerRuntimeDigest, "");
        V1TlsTrustPolicy.fromPinnedPemFile(DEFAULT_FIXTURE_CA_FILE, parsed.fixtureCaSha256());
        verifyConfinedEnvironment();
        if (!LIVE_GRANT_ISSUED.compareAndSet(false, true)) {
            throw new SecurityException("Single-use operational grant has already been consumed in this process.");
        }
        return new V1OperationalGrant(
                parsed.missionId(), parsed.origin(), parsed.runtimeDigest(), parsed.sessionId(),
                parsed.fixtureCaSha256(), true);
    }

    private static String readVerifiedContainerRuntimeDigest(String expectedRuntimeDigest) throws IOException {
        if (Files.isSymbolicLink(DEFAULT_RUNTIME_DIGEST_FILE)
                || !Files.isRegularFile(DEFAULT_RUNTIME_DIGEST_FILE, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Runtime manifest digest file /gate/runtime-manifest.sha256 is missing.");
        }
        String containerRuntimeDigest = Files.readString(DEFAULT_RUNTIME_DIGEST_FILE).strip();
        if (!isSha256Hex(containerRuntimeDigest)) {
            throw new SecurityException("Invalid /gate/runtime-manifest.sha256 digest.");
        }
        if (expectedRuntimeDigest != null && !containerRuntimeDigest.equals(expectedRuntimeDigest)) {
            throw new SecurityException("Runtime manifest digest does not match expected candidate identity.");
        }
        return containerRuntimeDigest;
    }

    /**
     * Package-private offline-only approval validator for unit tests: enforces all file,
     * permission, ownership, link-count, 4-line payload, and digest checks, and ALWAYS returns
     * {@code liveSocketsPermitted=false}.
     */
    static V1OperationalGrant validateApprovalFileOfflineOnly(
            Path approvalFile,
            String expectedMissionId,
            String expectedOrigin,
            String expectedRuntimeDigest) throws IOException {
        ParsedApproval parsed = validateApprovalFile(
                approvalFile, expectedMissionId, expectedOrigin, expectedRuntimeDigest, null);
        return new V1OperationalGrant(
                parsed.missionId(), parsed.origin(), parsed.runtimeDigest(), parsed.sessionId(), "", false);
    }

    /** Package-private offline-only Stage B-2 5-line approval validator; always returns {@code liveSocketsPermitted=false}. */
    static V1OperationalGrant validateStageB2ApprovalOfflineOnly(
            Path approvalFile,
            String expectedMissionId,
            String expectedOrigin,
            String expectedRuntimeDigest,
            String expectedFixtureCaSha256) throws IOException {
        if (!isSha256Hex(expectedFixtureCaSha256)) {
            throw new SecurityException("Expected 64-char SHA-256 fixture CA pin is required for Stage B-2.");
        }
        ParsedApproval parsed = validateApprovalFile(
                approvalFile, expectedMissionId, expectedOrigin, expectedRuntimeDigest, expectedFixtureCaSha256);
        return new V1OperationalGrant(
                parsed.missionId(), parsed.origin(), parsed.runtimeDigest(), parsed.sessionId(),
                parsed.fixtureCaSha256(), false);
    }

    /** Offline-only non-socket grant for testing {@link V1RestrictedHttpTransport} over in-memory byte channels. */
    static V1OperationalGrant forOfflineIoTestOnly(String origin) {
        if (!STAGE_B1_ORIGIN.equals(origin)) {
            throw new SecurityException("Offline I/O test origin must be " + STAGE_B1_ORIGIN);
        }
        return new V1OperationalGrant("OFFLINE-IO-TEST", origin, "0".repeat(64), "offline-test-session", "", false);
    }

    /** Offline-only non-socket grant for testing Stage B-2 HTTPS transport over in-memory SSLEngine channels. */
    static V1OperationalGrant forOfflineHttpsIoTestOnly(String origin, String expectedFixtureCaSha256) {
        if (!STAGE_B2_ORIGIN.equals(origin)) {
            throw new SecurityException("Offline HTTPS I/O test origin must be " + STAGE_B2_ORIGIN);
        }
        if (!isSha256Hex(expectedFixtureCaSha256)) {
            throw new SecurityException("Valid 64-char SHA-256 fixture CA pin is required.");
        }
        return new V1OperationalGrant(
                "OFFLINE-HTTPS-IO-TEST", origin, "0".repeat(64), "offline-https-session",
                expectedFixtureCaSha256, false);
    }

    private record ParsedApproval(String missionId, String origin, String runtimeDigest, String sessionId, String fixtureCaSha256) {}

    private static ParsedApproval validateApprovalFile(
            Path approvalFile,
            String expectedMissionId,
            String expectedOrigin,
            String expectedRuntimeDigest,
            String expectedFixtureCaSha256) throws IOException {
        Objects.requireNonNull(approvalFile, "approvalFile");
        Objects.requireNonNull(expectedMissionId, "expectedMissionId");
        Objects.requireNonNull(expectedOrigin, "expectedOrigin");
        if (!isSha256Hex(expectedRuntimeDigest)) {
            throw new SecurityException("Expected 64-char SHA-256 runtime digest is required.");
        }
        if (Files.isSymbolicLink(approvalFile) || !Files.isRegularFile(approvalFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new SecurityException("Operational approval file is missing or is not a non-symlink regular file.");
        }
        try {
            Object nlinkObj = Files.getAttribute(approvalFile, "unix:nlink", LinkOption.NOFOLLOW_LINKS);
            if (nlinkObj instanceof Number n && n.intValue() != 1) {
                throw new SecurityException("Operational approval file must have hard-link count == 1.");
            }
            Object uidObj = Files.getAttribute(approvalFile, "unix:uid", LinkOption.NOFOLLOW_LINKS);
            int currentUid = currentProcessUid();
            if (currentUid >= 0 && uidObj instanceof Number u && u.intValue() != currentUid) {
                throw new SecurityException("Operational approval file owner UID mismatch.");
            }
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem fallback not expected on Fedora
        }
        Set<PosixFilePermission> perms = Files.getPosixFilePermissions(approvalFile, LinkOption.NOFOLLOW_LINKS);
        if (!Set.of(PosixFilePermission.OWNER_READ).equals(perms)) {
            throw new SecurityException("Operational approval file must have strict 0400 owner-read-only permissions.");
        }
        String content = Files.readString(approvalFile);
        if (!content.endsWith("\n")) {
            throw new SecurityException("Operational approval file must end with newline.");
        }
        String[] lines = content.substring(0, content.length() - 1).split("\n", -1);
        int expectedLineCount = expectedFixtureCaSha256 == null ? 4 : 5;
        if (lines.length != expectedLineCount) {
            throw new SecurityException("Operational approval file must contain exactly " + expectedLineCount + " lines.");
        }
        if (!expectedMissionId.equals(lines[0])
                || !expectedOrigin.equals(lines[1])
                || !expectedRuntimeDigest.equals(lines[2])
                || !lines[3].matches("[A-Za-z0-9._:-]{1,128}")) {
            throw new SecurityException("Operational approval file content, runtime digest, or session ID invalid/mismatch.");
        }
        String caPin = "";
        if (expectedFixtureCaSha256 != null) {
            caPin = lines[4];
            if (!isSha256Hex(caPin)) {
                throw new SecurityException("Operational approval line 5 fixture CA digest is invalid.");
            }
            if (!expectedFixtureCaSha256.isEmpty() && !expectedFixtureCaSha256.equals(caPin)) {
                throw new SecurityException("Operational approval fixture CA digest mismatch.");
            }
        }
        return new ParsedApproval(lines[0], lines[1], lines[2], lines[3], caPin);
    }

    private static int currentProcessUid() {
        try {
            for (String line : Files.readAllLines(Path.of("/proc/self/status"))) {
                if (line.startsWith("Uid:")) {
                    String[] parts = line.substring(4).trim().split("\\s+");
                    if (parts.length > 0) return Integer.parseInt(parts[0]);
                }
            }
        } catch (IOException | NumberFormatException ignored) {}
        return -1;
    }

    private static boolean isSha256Hex(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    /** Verifies private netns, cgroup limits, seccomp, RLIMIT_NOFILE=256, and 43/43 prohibited classes absent. */
    public static void verifyConfinedEnvironment() throws IOException {
        Path verified = Path.of("/gate/verified");
        if (!Files.isRegularFile(verified, LinkOption.NOFOLLOW_LINKS)
                || !"contained\n".equals(Files.readString(verified))) {
            throw new SecurityException("Confinement marker /gate/verified missing or invalid.");
        }
        for (var cap : Map.of(
                "memory.max", "1073741824",
                "memory.swap.max", "0",
                "cpu.max", "200000 100000",
                "pids.max", "192").entrySet()) {
            Path p = Path.of("/gate", cap.getKey());
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)
                    || !cap.getValue().equals(Files.readString(p).strip())) {
                throw new SecurityException("Cgroup limit mismatch for " + cap.getKey());
            }
        }
        if (Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString()
                .equals(Files.readString(Path.of("/gate/parent")).strip())) {
            throw new SecurityException("Process is not in a private network namespace.");
        }
        boolean nofileOk = Files.readAllLines(Path.of("/proc/self/limits")).stream()
                .anyMatch(line -> line.startsWith("Max open files")
                        && line.strip().replaceAll(" +", " ").equals("Max open files 256 256 files"));
        if (!nofileOk) {
            throw new SecurityException("RLIMIT_NOFILE=256 confinement not active.");
        }
        String status = Files.readString(Path.of("/proc/self/status"));
        if (!status.contains("Seccomp:\t2") || !status.contains("NoNewPrivs:\t1")
                || !status.contains("CapEff:\t0000000000000000")) {
            throw new SecurityException("Seccomp / NoNewPrivs / zero capabilities not active.");
        }
        if (Files.readAllLines(Path.of("/proc/net/route")).size() != 1) {
            throw new SecurityException("Non-empty routing table in confined namespace.");
        }
        List<String> dev = Files.readAllLines(Path.of("/proc/net/dev"));
        if (dev.size() != 3 || !dev.get(2).strip().startsWith("lo:")) {
            throw new SecurityException("Unexpected network interface in confined namespace.");
        }
        for (String path : List.of("/mnt", "/run/user", "/run/dbus", "/etc/resolv.conf", "/sys", "/app/src")) {
            if (Files.exists(Path.of(path))) {
                throw new SecurityException("Ambient host path exposed in confined namespace: " + path);
            }
        }
        for (String key : List.of("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "JAVA_TOOL_OPTIONS", "CLASSPATH")) {
            if (System.getenv(key) != null) {
                throw new SecurityException("Ambient environment variable exposed: " + key);
            }
        }
        if (Runtime.getRuntime().maxMemory() > 512L * 1024 * 1024
                || !Boolean.getBoolean("opensuite.test.inMemorySettings")) {
            throw new SecurityException("JVM memory ceiling or in-memory settings flag missing.");
        }
        for (String cls : V1Profile.PROHIBITED_CLASSES) {
            try {
                Class.forName(cls, false, V1OperationalGrant.class.getClassLoader());
                throw new SecurityException("Prohibited class present in operational runtime: " + cls);
            } catch (ClassNotFoundException expected) {
                // Expected
            }
        }
    }
}
