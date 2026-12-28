package opensuite.v1;

import opensuite.core.Settings;
import opensuite.proxy.ProxyListener;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Listener exposure and service-activation policy for the V1 hardened profile (SC-13, AX-24).
 *
 * <p>Enforces loopback-only proxy listener bindings, keeps listeners inactive by
 * default, unconditionally forbids {@code RestApi} activation, and rejects
 * inherited broadening settings.
 */
public final class V1ListenerPolicy {

    private V1ListenerPolicy() {}

    public record RuntimeStatusSnapshot(
            boolean listenerActive,
            boolean physicalHandleOpen,
            boolean physicalHandleUnreleased,
            String bindEndpoint,
            String protocolProfile,
            String approvedOrigin) {
        public boolean verifiedZeroListeners() {
            return !listenerActive && !physicalHandleOpen && !physicalHandleUnreleased;
        }
    }

    public interface ListenerActivator {
        void activate(ProxyListener validatedListener, V1ConsentGate gate, V1ConsentGate.ConsentToken token);
        void deactivate();
        boolean isActive();
        default RuntimeStatusSnapshot statusSnapshot() {
            boolean act = isActive();
            return new RuntimeStatusSnapshot(
                    act, act, act, defaultInactiveListener().interfaceLabel(), "Stage A offline", "");
        }
        default void addStatusListener(Runnable listener) {}
    }

    /** Stage A inert activator: validates consent and policy without opening any TCP socket. */
    public static final class InertStageAActivator implements ListenerActivator {
        private volatile boolean active;
        private volatile ProxyListener lastValidated;

        @Override
        public void activate(ProxyListener validatedListener, V1ConsentGate gate, V1ConsentGate.ConsentToken token) {
            Objects.requireNonNull(gate, "gate");
            gate.requireListenerToken(token, validatedListener);
            this.lastValidated = validatedListener.copy();
            this.active = false;
            throw new SecurityException("Live TCP listener binding is disabled in AX-V1-HARDEN-01 Stage A.");
        }

        @Override
        public void deactivate() {
            active = false;
            lastValidated = null;
        }

        @Override
        public boolean isActive() { return active; }

        @Override
        public RuntimeStatusSnapshot statusSnapshot() {
            return new RuntimeStatusSnapshot(
                    false, false, false, defaultInactiveListener().interfaceLabel(), "Stage A offline", "");
        }

        public ProxyListener lastValidated() { return lastValidated; }
    }

    /** Returns the default V1 proxy listener: loopback-only, port 8080, inactive. */
    public static ProxyListener defaultInactiveListener() {
        ProxyListener l = new ProxyListener(ProxyListener.DEFAULT_PORT);
        l.bind = ProxyListener.Bind.LOOPBACK;
        l.bindAddress = "127.0.0.1";
        l.running = false;
        l.invisible = false;
        l.http2 = true;
        return l;
    }

    /** Validates that a listener strictly obeys V1 loopback and safety constraints. */
    public static void validateForV1(ProxyListener cfg) {
        if (cfg == null) throw new SecurityException("Listener configuration must not be null.");
        if (cfg.port <= 0 || cfg.port > 65535) {
            throw new SecurityException("Invalid listener port: " + cfg.port);
        }
        if (cfg.bind == null || cfg.bind == ProxyListener.Bind.ALL) {
            throw new SecurityException("Wildcard listener bind (ALL / 0.0.0.0) is prohibited in V1.");
        }
        if (cfg.bind == ProxyListener.Bind.SPECIFIC) {
            String addr = cfg.bindAddress == null ? "" : cfg.bindAddress.strip();
            if (!isLoopbackAddress(addr)) {
                throw new SecurityException("Non-loopback listener bindAddress is prohibited in V1: " + addr);
            }
        }
        if (cfg.invisible) {
            throw new SecurityException("Invisible proxy mode is prohibited in initial V1.");
        }
        if ((cfg.redirectHost != null && !cfg.redirectHost.isBlank()) || cfg.redirectPort > 0) {
            throw new SecurityException("Listener-level traffic redirection is prohibited in initial V1.");
        }
        if (cfg.cert == ProxyListener.Cert.CUSTOM) {
            String cf = cfg.certFile == null ? "" : cfg.certFile.strip();
            if (cf.isEmpty()) throw new SecurityException("Custom listener certificate file is blank.");
            Path p = Path.of(cf);
            if (Files.isSymbolicLink(p) || !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                throw new SecurityException("Invalid or symlinked custom listener certificate file.");
            }
        }
    }

    /** Rejects inherited settings that attempt to enable RestApi or non-loopback listeners. */
    public static void rejectInheritedBroadeningSettings(Settings s) {
        if (s == null) return;
        if (s.getBool("rest.running", false)) {
            throw new SecurityException("RestApi is excluded and cannot be activated in V1.");
        }
        String restUrl = s.get("rest.url", "");
        if (restUrl != null && !restUrl.isBlank() && !restUrl.startsWith("http://127.0.0.1:")) {
            throw new SecurityException("Non-loopback RestApi URL rejected in V1.");
        }
        if (s.getBool("proxy.bindAll", false)) {
            throw new SecurityException("Inherited proxy.bindAll setting is prohibited in V1.");
        }
        String rawListeners = s.get("proxy.listeners", "");
        if (rawListeners != null && !rawListeners.isBlank()) {
            for (String line : rawListeners.split("\n")) {
                String lower = line.toLowerCase(java.util.Locale.ROOT);
                if (lower.contains("0.0.0.0") || lower.contains("::") || lower.contains("\tall\t")) {
                    throw new SecurityException("Inherited non-loopback proxy listener configuration rejected in V1.");
                }
            }
        }
    }

    public static boolean isLoopbackAddress(String addr) {
        if (addr == null) return false;
        String s = addr.strip();
        return "127.0.0.1".equals(s) || "::1".equals(s) || "[::1]".equals(s);
    }

    /** Deterministic SHA-256 fingerprint of a listener's security-relevant configuration (excluding secrets). */
    public static String fingerprint(ProxyListener cfg) {
        if (cfg == null) throw new SecurityException("Listener configuration must not be null.");
        String canonical = String.join("|",
                String.valueOf(cfg.bind),
                cfg.bindAddress == null ? "" : cfg.bindAddress.strip(),
                String.valueOf(cfg.port),
                String.valueOf(cfg.invisible),
                String.valueOf(cfg.http2),
                cfg.redirectHost == null ? "" : cfg.redirectHost.strip(),
                String.valueOf(cfg.redirectPort),
                String.valueOf(cfg.cert),
                cfg.certHostname == null ? "" : cfg.certHostname.strip(),
                cfg.certFile == null ? "" : cfg.certFile.strip());
        try {
            byte[] dig = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(canonical.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Unable to fingerprint listener configuration", e);
        }
    }
}
