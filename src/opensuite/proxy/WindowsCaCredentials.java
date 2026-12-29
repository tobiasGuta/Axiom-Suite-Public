package opensuite.proxy;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.ValueLayout.*;

/** WinCred generic credential in the signed-in user's local Windows vault. */
final class WindowsCaCredentials extends NativeCaSecrets {
    private static final int GENERIC = 1;
    private static final int PERSIST_LOCAL_MACHINE = 2;
    // CREDENTIALW from wincred.h on 64-bit Windows. FILETIME is two DWORDs.
    private static final StructLayout CREDENTIAL = MemoryLayout.structLayout(
            JAVA_INT.withName("Flags"), JAVA_INT.withName("Type"), ADDRESS.withName("TargetName"),
            ADDRESS.withName("Comment"), JAVA_INT, JAVA_INT, JAVA_INT.withName("CredentialBlobSize"),
            MemoryLayout.paddingLayout(4), ADDRESS.withName("CredentialBlob"), JAVA_INT.withName("Persist"),
            JAVA_INT.withName("AttributeCount"), ADDRESS.withName("Attributes"), ADDRESS.withName("TargetAlias"),
            ADDRESS.withName("UserName"));

    private final SymbolLookup api = SymbolLookup.libraryLookup("Advapi32.dll", Arena.global());
    private final Linker.Option capture = Linker.Option.captureCallState("GetLastError");
    private final StructLayout state = Linker.Option.captureStateLayout();
    private final MethodHandle read = function(api, "CredReadW",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS), capture);
    private final MethodHandle write = function(api, "CredWriteW",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT), capture);
    private final MethodHandle delete = function(api, "CredDeleteW",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT), capture);
    private final MethodHandle free = function(api, "CredFree", FunctionDescriptor.ofVoid(ADDRESS));

    @Override public String displayName() { return "Windows Credential Manager"; }

    private static long offset(String field) { return CREDENTIAL.byteOffset(groupElement(field)); }

    private Status failure(MemorySegment error) {
        return switch (error.get(JAVA_INT, state.byteOffset(groupElement("GetLastError")))) {
            case 1168 -> Status.MISSING;
            case 1312 -> Status.UNAVAILABLE;
            case 1223 -> Status.CANCELED;
            case 5 -> Status.LOCKED;
            default -> Status.ERROR;
        };
    }

    @Override LookupResult perform(Arena arena, Action action, String id, MemorySegment secret) throws Throwable {
        MemorySegment error = arena.allocate(state);
        MemorySegment target = arena.allocateFrom("Axiom Suite/" + id, StandardCharsets.UTF_16LE);
        if (action == Action.DELETE) {
            int ok = (int) delete.invokeExact(error, target, GENERIC, 0);
            return result(ok != 0 ? Status.OK : failure(error));
        }
        // CredWrite would overwrite an orphaned password. Refuse to take it over.
        MemorySegment out = arena.allocate(ADDRESS);
        int found = (int) read.invokeExact(error, target, GENERIC, 0, out);
        if (found != 0) {
            MemorySegment entry = out.get(ADDRESS, 0).reinterpret(CREDENTIAL.byteSize());
            try {
                if (action == Action.CREATE) return result(Status.ERROR);
                return readSecret(entry.get(ADDRESS, offset("CredentialBlob")),
                        entry.get(JAVA_INT, offset("CredentialBlobSize")));
            } finally { free.invokeExact(entry); }
        }
        Status status = failure(error);
        if (action == Action.READ || status != Status.MISSING) return result(status);
        MemorySegment entry = arena.allocate(CREDENTIAL);
        entry.set(JAVA_INT, offset("Type"), GENERIC);
        entry.set(ADDRESS, offset("TargetName"), target);
        entry.set(ADDRESS, offset("CredentialBlob"), secret);
        entry.set(JAVA_INT, offset("CredentialBlobSize"), Math.toIntExact(secret.byteSize()));
        entry.set(JAVA_INT, offset("Persist"), PERSIST_LOCAL_MACHINE);
        entry.set(ADDRESS, offset("UserName"), arena.allocateFrom("Axiom Suite CA", StandardCharsets.UTF_16LE));
        int ok = (int) write.invokeExact(error, entry, 0);
        return result(ok != 0 ? Status.OK : failure(error));
    }
}
