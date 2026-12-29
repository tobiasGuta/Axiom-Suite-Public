package opensuite.proxy;

import opensuite.engine.SecretBackend;
import opensuite.engine.SecretBackend.Status;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.TimeUnit;

/**
 * Opt-in smoke test for disposable Mac and Windows runners only. Uses a real
 * credential store. Never adds a certificate to the machine's trust settings.
 */
public final class NativeCaSmoke {
    private static void require(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static CertificateAuthority open(Path dir) throws Exception {
        var ca = new CertificateAuthority(dir);
        require(ca.custodyMode() == CertificateAuthority.CustodyMode.KEYRING_CUSTODY, ca.custodyDetail());
        require(Files.isRegularFile(ca.storePath()), "Missing protected CA file");
        return ca;
    }

    private static void verifyInNewJvm(Path dir, String expected) throws Exception {
        var process = new ProcessBuilder(ProcessHandle.current().info().command().orElseThrow(),
                "-cp", System.getProperty("java.class.path"), Reader.class.getName(),
                dir.toString(), expected).inheritIO().start();
        if (!process.waitFor(45, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            throw new AssertionError("Timed out reopening CA");
        }
        require(process.exitValue() == 0, "CA reopen failed in a fresh JVM");
    }

    public static final class Reader {
        public static void main(String[] args) throws Exception {
            var ca = open(Path.of(args[0]));
            try {
                require(args[1].equals(ca.spkiFingerprint()), "CA changed between JVMs");
            } finally { ca.dispose(); }
        }
    }

    public static void main(String[] args) throws Exception {
        require("true".equals(System.getenv("RUNNER_TEMPORARY_CA_TEST")), "Disposable runners only");
        SecretBackend backend = CertificateAuthority.defaultSecretBackend();
        require(backend instanceof NativeCaSecrets, "Expected a native credential store");
        System.out.println("Testing " + backend.displayName() + " on " + System.getProperty("os.arch"));
        Path dir = Files.createTempDirectory("axiom-native-ca-").toRealPath();
        String id = CertificateAuthority.credentialId(dir);
        try {
            Status before = backend.lookup(id).status();
            require(before == Status.MISSING, "Expected an unused credential ID, got " + before);
            try {
                var ca = open(dir);
                try {
                    String initial = ca.spkiFingerprint();
                    verifyInNewJvm(dir, initial);
                    System.out.println("PASS create and reopen in a fresh JVM");
                    ca.rotate();
                    String rotated = ca.spkiFingerprint();
                    require(!initial.equals(rotated), "Rotation kept the old key");
                    verifyInNewJvm(dir, rotated);
                    System.out.println("PASS rotate and reopen in a fresh JVM");
                } finally { ca.dispose(); }
            } finally {
                Status removed = backend.delete(id).status();
                require(removed == Status.OK || removed == Status.MISSING, "Cleanup failed: " + removed);
                require(backend.lookup(id).status() == Status.MISSING, "Credential remained after cleanup");
            }
        } finally {
            try (var paths = Files.walk(dir)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
        System.out.println("PASS credential and file cleanup");
    }
}
