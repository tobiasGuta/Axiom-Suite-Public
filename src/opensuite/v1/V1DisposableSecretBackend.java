package opensuite.v1;

import opensuite.engine.SecretBackend;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * In-memory disposable {@link SecretBackend} strictly for confined Stage B-2
 * synthetic HTTPS laboratory custody and offline verification.
 *
 * <p>Never touches Fedora/GNOME keyring, D-Bus, {@code secret-tool}, or host
 * persistent storage. Performs best-effort overwriting of retained {@code char[]}
 * arrays on {@link #delete(String)} and {@link #clear()}; because the
 * {@link SecretBackend} interface uses {@link String} values, JVM-wide memory
 * zeroization of caller strings cannot be guaranteed.
 */
public final class V1DisposableSecretBackend implements SecretBackend {

    private final Map<String, char[]> secrets = new HashMap<>();
    private volatile boolean closed;

    @Override
    public synchronized StoreResult store(String itemId, String label, String username, String secret) {
        if (closed) {
            return new StoreResult(Status.ERROR, "Disposable secret backend is closed.");
        }
        if (itemId == null || itemId.isBlank() || secret == null || secret.isEmpty()) {
            return new StoreResult(Status.ERROR, "Missing itemId or secret.");
        }
        char[] previous = secrets.put(itemId.strip(), secret.toCharArray());
        if (previous != null) {
            Arrays.fill(previous, '\0');
        }
        return new StoreResult(Status.OK, "Stored in confined disposable secret backend.");
    }

    @Override
    public synchronized LookupResult lookup(String itemId) {
        if (closed || itemId == null || itemId.isBlank()) {
            return new LookupResult(Status.MISSING, null, "Not found");
        }
        char[] val = secrets.get(itemId.strip());
        if (val == null) {
            return new LookupResult(Status.MISSING, null, "Not found");
        }
        return new LookupResult(Status.OK, new String(val), "OK");
    }

    @Override
    public synchronized StoreResult delete(String itemId) {
        if (itemId == null || itemId.isBlank()) {
            return new StoreResult(Status.MISSING, "Missing itemId");
        }
        char[] removed = secrets.remove(itemId.strip());
        if (removed == null) {
            return new StoreResult(Status.MISSING, "Already absent");
        }
        Arrays.fill(removed, '\0');
        return new StoreResult(Status.OK, "Deleted and cleared best-effort");
    }

    /** Closes the backend against future writes and clears all retained char buffers best-effort. */
    public synchronized void clear() {
        closed = true;
        for (char[] buf : secrets.values()) {
            if (buf != null) {
                Arrays.fill(buf, '\0');
            }
        }
        secrets.clear();
    }

    public synchronized int activeEntryCount() {
        return secrets.size();
    }

    public boolean isClosed() {
        return closed;
    }
}
