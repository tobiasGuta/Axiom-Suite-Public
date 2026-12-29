package opensuite.engine;

import opensuite.core.Os;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Fedora Secret Service backend using {@code /usr/bin/secret-tool} (libsecret).
 *
 * <p>Secrets are passed strictly via stdin pipes (never command arguments,
 * environment variables, or files), and lookup attributes carry only opaque
 * non-sensitive identifiers. Package-private runner injection permits isolated
 * verification without contacting any live D-Bus session or user keyring.
 */
public final class FedoraSecretService implements SecretBackend {

    public static final Path DEFAULT_TOOL = Path.of("/usr/bin/secret-tool");
    private static final String APP_ATTR = "application", APP_VAL = "axiom-suite";
    private static final String KIND_ATTR = "kind", KIND_VAL = "login";
    private static final String ID_ATTR = "item-id";
    private static final long INTERACTIVE_TIMEOUT_MS = 15_000L;
    private static final long DELETE_TIMEOUT_MS = 5_000L;

    public record InvokerResult(int exitCode, String stdout, String stderr, boolean timedOut) {}

    @FunctionalInterface
    public interface ExecInvoker {
        InvokerResult run(List<String> command, byte[] stdin, long timeoutMillis) throws IOException;
    }

    @FunctionalInterface
    public interface ProvenanceCheck {
        Path verify(Path candidate) throws IOException;
    }

    record ExecResult(int exitCode, String stdout, String stderr, boolean timedOut) {}

    @FunctionalInterface
    interface Runner {
        ExecResult run(List<String> command, byte[] stdin, long timeoutMillis) throws IOException;
    }

    private static volatile boolean strictProvenanceRequired = false;
    private static final java.util.concurrent.atomic.AtomicBoolean strictPermanentlyLocked = new java.util.concurrent.atomic.AtomicBoolean(false);

    /** Enables or disables mandatory executable provenance verification before any secret-tool invocation. */
    public static void setStrictProvenanceRequired(boolean strict) {
        if (!strict && strictPermanentlyLocked.get()) {
            throw new SecurityException("Strict executable provenance is permanently locked for this V1 process.");
        }
        strictProvenanceRequired = strict;
    }

    /** Irreversibly locks mandatory executable provenance for the remainder of the process lifetime. */
    public static void lockStrictModePermanently() {
        strictProvenanceRequired = true;
        strictPermanentlyLocked.set(true);
    }

    public static boolean isStrictProvenanceRequired() {
        return strictProvenanceRequired;
    }

    public static boolean isStrictModePermanentlyLocked() {
        return strictPermanentlyLocked.get();
    }

    private final Path toolPath;
    private final Runner runner;
    private final boolean supportedPlatform;
    private final ProvenanceCheck provenanceCheck;

    @Override public String displayName() { return "Secret Service"; }

    public FedoraSecretService() {
        this(DEFAULT_TOOL, FedoraSecretService::exec, !Os.MAC && !Os.WINDOWS, null);
    }

    FedoraSecretService(Path toolPath, Runner runner, boolean supportedPlatform) {
        this(toolPath, runner, supportedPlatform, null);
    }

    private FedoraSecretService(Path toolPath, Runner runner, boolean supportedPlatform, ProvenanceCheck provenanceCheck) {
        this.toolPath = toolPath;
        this.runner = runner;
        this.supportedPlatform = supportedPlatform;
        this.provenanceCheck = provenanceCheck;
    }

    /** Creates a strict V1 {@link FedoraSecretService} bound to a mandatory {@link ProvenanceCheck}. */
    public static FedoraSecretService pinnedForV1(Path toolPath, ProvenanceCheck provenanceCheck) {
        if (toolPath == null) throw new SecurityException("Pinned secret-tool path is required.");
        if (provenanceCheck == null) throw new SecurityException("Executable provenance check is required.");
        return new FedoraSecretService(toolPath, FedoraSecretService::exec, !Os.MAC && !Os.WINDOWS, provenanceCheck);
    }

    /** Test-safe strict V1 factory using a caller-supplied {@link ExecInvoker} while still enforcing {@link ProvenanceCheck}. */
    public static FedoraSecretService pinnedForV1(Path toolPath, ProvenanceCheck provenanceCheck, ExecInvoker invoker) {
        if (toolPath == null) throw new SecurityException("Pinned secret-tool path is required.");
        if (provenanceCheck == null) throw new SecurityException("Executable provenance check is required.");
        if (invoker == null) throw new IllegalArgumentException("ExecInvoker is required.");
        Runner adapted = (cmd, stdin, timeout) -> {
            InvokerResult r = invoker.run(cmd, stdin, timeout);
            return new ExecResult(r.exitCode(), r.stdout(), r.stderr(), r.timedOut());
        };
        return new FedoraSecretService(toolPath, adapted, !Os.MAC && !Os.WINDOWS, provenanceCheck);
    }

    @Override
    public StoreResult store(String itemId, String label, String username, String secret) {
        if (itemId == null || itemId.isBlank() || secret == null) {
            return new StoreResult(Status.ERROR, "Invalid credential identifier or secret.");
        }
        String check = checkTool();
        if (check != null) return new StoreResult(Status.UNAVAILABLE, check);

        String displayLabel = "Axiom Suite Login: " + (label == null || label.isBlank() ? itemId : label);
        List<String> cmd = List.of(
                toolPath.toString(), "store",
                "--label=" + displayLabel,
                APP_ATTR, APP_VAL,
                KIND_ATTR, KIND_VAL,
                ID_ATTR, itemId);
        try {
            ExecResult res = runner.run(cmd, secret.getBytes(StandardCharsets.UTF_8), INTERACTIVE_TIMEOUT_MS);
            if (res.timedOut()) return new StoreResult(Status.UNAVAILABLE, "Secret service timed out while storing credential.");
            if (res.exitCode() == 0) return new StoreResult(Status.OK, "Stored in Secret Service.");
            return new StoreResult(classifyFailure(res.stderr(), false), formatError("store", res));
        } catch (IOException e) {
            return new StoreResult(Status.UNAVAILABLE, "Could not invoke secret-tool: " + e.getMessage());
        }
    }

    @Override
    public LookupResult lookup(String itemId) {
        if (itemId == null || itemId.isBlank()) {
            return new LookupResult(Status.MISSING, null, "Missing credential identifier.");
        }
        String check = checkTool();
        if (check != null) return new LookupResult(Status.UNAVAILABLE, null, check);

        List<String> cmd = List.of(
                toolPath.toString(), "lookup",
                APP_ATTR, APP_VAL,
                KIND_ATTR, KIND_VAL,
                ID_ATTR, itemId);
        try {
            ExecResult res = runner.run(cmd, null, INTERACTIVE_TIMEOUT_MS);
            if (res.timedOut()) return new LookupResult(Status.UNAVAILABLE, null, "Secret service timed out while unlocking credential.");
            if (res.exitCode() == 0) {
                String out = trimTrailingNewline(res.stdout());
                return new LookupResult(Status.OK, out, "Retrieved from Secret Service.");
            }
            Status st = classifyFailure(res.stderr(), true);
            return new LookupResult(st, null, formatError("lookup", res));
        } catch (IOException e) {
            return new LookupResult(Status.UNAVAILABLE, null, "Could not invoke secret-tool: " + e.getMessage());
        }
    }

    @Override
    public StoreResult delete(String itemId) {
        if (itemId == null || itemId.isBlank()) {
            return new StoreResult(Status.MISSING, "Missing credential identifier.");
        }
        String check = checkTool();
        if (check != null) return new StoreResult(Status.UNAVAILABLE, check);

        List<String> cmd = List.of(
                toolPath.toString(), "clear",
                APP_ATTR, APP_VAL,
                KIND_ATTR, KIND_VAL,
                ID_ATTR, itemId);
        try {
            ExecResult res = runner.run(cmd, null, DELETE_TIMEOUT_MS);
            if (res.timedOut()) return new StoreResult(Status.UNAVAILABLE, "Secret service timed out while deleting credential.");
            if (res.exitCode() == 0) return new StoreResult(Status.OK, "Removed from Secret Service.");
            return new StoreResult(classifyFailure(res.stderr(), true), formatError("clear", res));
        } catch (IOException e) {
            return new StoreResult(Status.UNAVAILABLE, "Could not invoke secret-tool: " + e.getMessage());
        }
    }

    private String checkTool() {
        if (!supportedPlatform) return "Fedora Secret Service helper is supported on Linux only.";
        if (strictProvenanceRequired && provenanceCheck == null) {
            return "Unpinned FedoraSecretService invocation is prohibited in strict V1 mode.";
        }
        if (provenanceCheck != null) {
            try {
                provenanceCheck.verify(toolPath);
            } catch (IOException | SecurityException e) {
                return "Secret Service helper failed V1 executable provenance check: " + e.getMessage();
            }
        }
        if (toolPath == null || !toolPath.isAbsolute()
                || !Files.isRegularFile(toolPath, LinkOption.NOFOLLOW_LINKS)
                || !Files.isExecutable(toolPath)) {
            return "Secret Service helper is not available at " + toolPath + ".";
        }
        return null;
    }

    static Status classifyFailure(String stderr, boolean allowMissingDefault) {
        String msg = stderr == null ? "" : stderr.toLowerCase(Locale.ROOT);
        if (msg.contains("dismiss") || msg.contains("cancel") || msg.contains("abort")) return Status.CANCELED;
        if (msg.contains("locked") || msg.contains("unlock")) return Status.LOCKED;
        if (msg.contains("not found") || msg.contains("no such item") || msg.contains("no matching")) return Status.MISSING;
        if (msg.contains("cannot autolaunch") || msg.contains("dbus") || msg.contains("d-bus")
                || msg.contains("not provided by any") || msg.contains("no such interface")
                || msg.contains("unavailable") || msg.contains("failed to execute child process")) {
            return Status.UNAVAILABLE;
        }
        if (allowMissingDefault && msg.isBlank()) return Status.MISSING;
        return Status.ERROR;
    }

    private static String trimTrailingNewline(String s) {
        if (s == null) return "";
        if (s.endsWith("\r\n")) return s.substring(0, s.length() - 2);
        if (s.endsWith("\n")) return s.substring(0, s.length() - 1);
        return s;
    }

    private static String formatError(String op, ExecResult res) {
        String err = res.stderr() == null ? "" : res.stderr().strip();
        return err.isEmpty()
                ? "secret-tool " + op + " exited with status " + res.exitCode()
                : err;
    }

    private static ExecResult exec(List<String> command, byte[] stdin, long timeoutMillis) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(false);
        Process p = pb.start();
        byte[][] outBox = { new byte[0] };
        byte[][] errBox = { new byte[0] };
        Thread outReader = new Thread(() -> {
            try { outBox[0] = readBounded(p.getInputStream(), 64 * 1024); } catch (IOException ignored) {}
        }, "secret-tool-stdout");
        Thread errReader = new Thread(() -> {
            try { errBox[0] = readBounded(p.getErrorStream(), 64 * 1024); } catch (IOException ignored) {}
        }, "secret-tool-stderr");
        outReader.setDaemon(true);
        errReader.setDaemon(true);
        outReader.start();
        errReader.start();
        try {
            if (stdin != null) {
                try (OutputStream os = p.getOutputStream()) {
                    os.write(stdin);
                    os.flush();
                }
            } else {
                p.getOutputStream().close();
            }
            boolean done = p.waitFor(timeoutMillis, TimeUnit.MILLISECONDS);
            if (!done) {
                p.destroyForcibly();
                return new ExecResult(-1, "", "timed out", true);
            }
            outReader.join(1000);
            errReader.join(1000);
            return new ExecResult(
                    p.exitValue(),
                    new String(outBox[0], StandardCharsets.UTF_8),
                    new String(errBox[0], StandardCharsets.UTF_8),
                    false);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
            return new ExecResult(-1, "", "interrupted", true);
        }
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) >= 0) {
            int keep = Math.min(n, maxBytes - total);
            if (keep > 0) {
                out.write(buf, 0, keep);
                total += keep;
            }
            if (total >= maxBytes) break;
        }
        return out.toByteArray();
    }
}
