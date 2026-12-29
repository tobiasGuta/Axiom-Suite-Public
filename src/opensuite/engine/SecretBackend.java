package opensuite.engine;

/**
 * Abstraction for storing, looking up, and deleting application-login secrets
 * outside plaintext configuration files. Implementations return explicit typed
 * outcomes so callers never silently fall back to plaintext persistence.
 */
public interface SecretBackend {

    default String displayName() { return "system credential store"; }

    enum Status {
        /** Operation succeeded. */
        OK,
        /** No matching secret item exists in the backend. */
        MISSING,
        /** The secret collection is locked and requires user unlock. */
        LOCKED,
        /** The secret service daemon or tool is unavailable in this environment. */
        UNAVAILABLE,
        /** The user canceled an unlock or authorization prompt. */
        CANCELED,
        /** Backend invocation failed with an unexpected error. */
        ERROR
    }

    record StoreResult(Status status, String detail) {
        public boolean ok() { return status == Status.OK; }
    }

    record LookupResult(Status status, String secret, String detail) {
        public boolean ok() { return status == Status.OK && secret != null; }
    }

    StoreResult store(String itemId, String label, String username, String secret);

    LookupResult lookup(String itemId);

    StoreResult delete(String itemId);

    /**
     * Explicit fail-closed default backend used until a qualified platform
     * secret provider (such as Fedora Secret Service) is enabled.
     */
    SecretBackend UNCONFIGURED = new SecretBackend() {
        @Override
        public StoreResult store(String itemId, String label, String username, String secret) {
            return new StoreResult(Status.UNAVAILABLE, "No system secret service backend is enabled.");
        }

        @Override
        public LookupResult lookup(String itemId) {
            return new LookupResult(Status.UNAVAILABLE, null, "No system secret service backend is enabled.");
        }

        @Override
        public StoreResult delete(String itemId) {
            return new StoreResult(Status.UNAVAILABLE, "No system secret service backend is enabled.");
        }
    };
}
