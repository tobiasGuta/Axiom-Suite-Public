package opensuite.proxy;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.MemorySegment.NULL;
import static java.lang.foreign.ValueLayout.*;

/** SecItem generic password in the user's default macOS keychain. */
final class MacCaKeychain extends NativeCaSecrets {
    private static final int UTF8 = 0x08000100; // kCFStringEncodingUTF8
    private final SymbolLookup security = framework("Security");
    private final SymbolLookup cf = framework("CoreFoundation");
    private final MethodHandle dictionary = function(cf, "CFDictionaryCreateMutable",
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, ADDRESS));
    private final MethodHandle put = function(cf, "CFDictionarySetValue",
            FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS));
    private final MethodHandle string = function(cf, "CFStringCreateWithCString",
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT));
    private final MethodHandle data = function(cf, "CFDataCreate",
            FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
    private final MethodHandle length = function(cf, "CFDataGetLength", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
    private final MethodHandle bytes = function(cf, "CFDataGetBytePtr", FunctionDescriptor.of(ADDRESS, ADDRESS));
    private final MethodHandle release = function(cf, "CFRelease", FunctionDescriptor.ofVoid(ADDRESS));
    private final MethodHandle add = function(security, "SecItemAdd", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private final MethodHandle find = function(security, "SecItemCopyMatching",
            FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private final MethodHandle delete = function(security, "SecItemDelete", FunctionDescriptor.of(JAVA_INT, ADDRESS));

    @Override public String displayName() { return "macOS Keychain"; }

    private static SymbolLookup framework(String name) {
        return SymbolLookup.libraryLookup("/System/Library/Frameworks/" + name + ".framework/" + name, Arena.global());
    }

    private static MemorySegment constant(SymbolLookup lib, String name) {
        return required(lib.find(name).orElseThrow().reinterpret(ADDRESS.byteSize()).get(ADDRESS, 0));
    }

    private static MemorySegment required(MemorySegment pointer) {
        if (pointer.address() == 0) throw new IllegalStateException("Missing Core Foundation object");
        return pointer;
    }

    // The dictionary retains its entries. Balance every Create and Copy reference.
    private void setOwned(MemorySegment query, String key, MemorySegment value) throws Throwable {
        required(value);
        try { put.invokeExact(query, constant(security, key), value); }
        finally { release.invokeExact(value); }
    }

    private static Status status(int result) {
        return switch (result) {
            case 0 -> Status.OK;
            case -25300 -> Status.MISSING;
            case -25308, -25293 -> Status.LOCKED;
            case -128 -> Status.CANCELED;
            case -25291 -> Status.UNAVAILABLE;
            default -> Status.ERROR;
        };
    }

    @Override LookupResult perform(Arena arena, Action action, String id, MemorySegment secret) throws Throwable {
        MemorySegment query = required((MemorySegment) dictionary.invokeExact(NULL, 0L,
                cf.find("kCFTypeDictionaryKeyCallBacks").orElseThrow(),
                cf.find("kCFTypeDictionaryValueCallBacks").orElseThrow()));
        try {
            put.invokeExact(query, constant(security, "kSecClass"), constant(security, "kSecClassGenericPassword"));
            setOwned(query, "kSecAttrService", (MemorySegment) string.invokeExact(NULL, arena.allocateFrom("Axiom Suite CA"), UTF8));
            setOwned(query, "kSecAttrAccount", (MemorySegment) string.invokeExact(NULL, arena.allocateFrom(id), UTF8));
            if (action == Action.DELETE) return result(status((int) delete.invokeExact(query)));
            if (action == Action.CREATE) {
                setOwned(query, "kSecValueData", (MemorySegment) data.invokeExact(NULL, secret, secret.byteSize()));
                return result(status((int) add.invokeExact(query, NULL)));
            }
            put.invokeExact(query, constant(security, "kSecReturnData"), constant(cf, "kCFBooleanTrue"));
            MemorySegment out = arena.allocate(ADDRESS);
            int code = (int) find.invokeExact(query, out);
            if (code != 0) return result(status(code));
            MemorySegment value = required(out.get(ADDRESS, 0));
            try {
                return readSecret((MemorySegment) bytes.invokeExact(value), (long) length.invokeExact(value));
            } finally { release.invokeExact(value); }
        } finally { release.invokeExact(query); }
    }
}
