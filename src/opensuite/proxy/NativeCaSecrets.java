package opensuite.proxy;

import opensuite.core.Os;
import opensuite.engine.SecretBackend;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Desktop-only bindings. No helper processes, command-line secrets or plaintext files. */
abstract class NativeCaSecrets implements SecretBackend {
    enum Action { CREATE, READ, DELETE }

    static SecretBackend current() {
        try {
            if (ValueLayout.ADDRESS.byteSize() == 8) {
                if (Os.MAC) return new MacCaKeychain();
                if (Os.WINDOWS) return new WindowsCaCredentials();
            }
        } catch (RuntimeException | LinkageError unavailable) {
            // Missing system library, denied native access or an unsupported ABI.
        }
        return SecretBackend.UNCONFIGURED;
    }

    static MethodHandle function(SymbolLookup library, String name, FunctionDescriptor descriptor,
                                 Linker.Option... options) {
        return Linker.nativeLinker().downcallHandle(library.find(name).orElseThrow(), descriptor, options);
    }

    abstract LookupResult perform(Arena arena, Action action, String id, MemorySegment secret) throws Throwable;

    private LookupResult call(Action action, String id, String secret) {
        if (id == null || !id.matches("axiom-ca-[0-9a-f]{16}")) return result(Status.ERROR);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment bytes = MemorySegment.NULL;
            if (action == Action.CREATE) {
                if (secret == null || !secret.matches("[A-Za-z0-9_-]{43}")) return result(Status.ERROR);
                byte[] raw = secret.getBytes(StandardCharsets.US_ASCII);
                try { bytes = arena.allocateFrom(ValueLayout.JAVA_BYTE, raw); }
                finally { Arrays.fill(raw, (byte) 0); }
            }
            try {
                return perform(arena, action, id, bytes);
            } finally {
                if (bytes.byteSize() > 0) bytes.fill((byte) 0);
            }
        } catch (VirtualMachineError fatal) {
            throw fatal;
        } catch (Throwable failed) {
            // Avoid including native arguments in user-facing diagnostics.
            return result(Status.ERROR);
        }
    }

    static LookupResult result(Status status) {
        return new LookupResult(status, null, status.name());
    }

    static LookupResult readSecret(MemorySegment pointer, long length) {
        // Only the unpadded Base64URL encoding of a 32-byte CA password is stored.
        if (length != 43 || pointer.address() == 0) return result(Status.ERROR);
        byte[] raw = pointer.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
        try {
            String value = new String(raw, StandardCharsets.US_ASCII);
            return value.matches("[A-Za-z0-9_-]{43}") ? new LookupResult(Status.OK, value, "OK") : result(Status.ERROR);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override public final LookupResult lookup(String id) { return call(Action.READ, id, null); }

    @Override public final StoreResult store(String id, String label, String username, String secret) {
        LookupResult r = call(Action.CREATE, id, secret);
        return new StoreResult(r.status(), r.detail());
    }

    @Override public final StoreResult delete(String id) {
        LookupResult r = call(Action.DELETE, id, null);
        return new StoreResult(r.status(), r.detail());
    }
}
