package opensuite.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.OpenOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Restricts directories and files holding sensitive local state (CA keys,
 * engine API key files, saved scan logins) to the owning account before
 * anything sensitive is written.
 */
public final class PrivateFiles {
    private PrivateFiles() {}

    private static final Set<PosixFilePermission> OWNER_FILE = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OWNER_DIR = PosixFilePermissions.fromString("rwx------");

    /** Ensure {@code dir} exists as a real directory accessible only to its owner where supported. */
    public static void ensureDirectory(Path dir) throws IOException {
        Path parent = dir.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        try {
            if (isPosix(dir)) Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(OWNER_DIR));
            else Files.createDirectory(dir);
        } catch (java.nio.file.FileAlreadyExistsException e) {
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("refusing non-directory private path: " + dir, e);
            }
        }
        restrict(dir, OWNER_DIR);
    }

    /**
     * Create an empty temporary file in {@code dir} with owner-only permissions before any data is written.
     * Deliberately leaves {@code dir}'s existing permissions untouched so read-only parent checks fail as expected.
     */
    public static Path createTempFile(Path dir, String prefix, String suffix) throws IOException {
        Path file = isPosix(dir)
                ? Files.createTempFile(dir, prefix, suffix, PosixFilePermissions.asFileAttribute(OWNER_FILE))
                : Files.createTempFile(dir, prefix, suffix);
        try {
            requireOwnerOnlyFile(file);
            return file;
        } catch (IOException | RuntimeException e) {
            try { Files.deleteIfExists(file); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
            throw e;
        }
    }

    /** Create an empty temporary file in the configured temporary directory with owner-only permissions. */
    public static Path createTempFile(String prefix, String suffix) throws IOException {
        return createTempFile(Path.of(System.getProperty("java.io.tmpdir")), prefix, suffix);
    }

    /** Create a new temporary directory under {@code dir} restricted to the owning user before use. */
    public static Path createTempDirectory(Path dir, String prefix) throws IOException {
        Path created = isPosix(dir)
                ? Files.createTempDirectory(dir, prefix, PosixFilePermissions.asFileAttribute(OWNER_DIR))
                : Files.createTempDirectory(dir, prefix);
        try {
            requireOwnerOnlyDirectory(created);
            return created;
        } catch (IOException | RuntimeException e) {
            try { Files.deleteIfExists(created); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
            throw e;
        }
    }

    /** Create a new owner-only temporary directory in the configured temporary directory. */
    public static Path createTempDirectory(String prefix) throws IOException {
        return createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), prefix);
    }

    /** Refuse non-directory paths (including symlinks) and tighten directory permissions to owner-only. */
    public static void requireOwnerOnlyDirectory(Path dir) throws IOException {
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("refusing non-directory private path: " + dir);
        }
        restrict(dir, OWNER_DIR);
    }

    /** Rejects any symbolic link along existing ancestor components of {@code path}. */
    public static void requireNoSymlinkAncestors(Path path) throws IOException {
        Path norm = path.toAbsolutePath().normalize();
        Path cur = norm.getRoot();
        if (cur == null) throw new IOException("path has no root: " + path);
        Path deepestExisting = Files.exists(cur, LinkOption.NOFOLLOW_LINKS) ? cur : null;
        for (int i = 0; i < norm.getNameCount(); i++) {
            cur = cur.resolve(norm.getName(i));
            if (Files.isSymbolicLink(cur)) {
                throw new IOException("refusing symlink ancestor component: " + cur);
            }
            if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS)) {
                deepestExisting = cur;
            }
        }
        if (deepestExisting != null && !deepestExisting.toRealPath().equals(deepestExisting.toAbsolutePath().normalize())) {
            throw new IOException("refusing non-canonical real path: " + deepestExisting);
        }
    }

    /**
     * Verifies that an existing directory has no symlink ancestors, is owned by the current
     * user (when POSIX owner is available), and already has strict owner-only permissions
     * ({@code rwx------}) without silently weakening or masking insecure directory state.
     */
    public static void requireOwnerOnlyExistingDirectory(Path dir) throws IOException {
        requireNoSymlinkAncestors(dir);
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("refusing non-directory private path: " + dir);
        }
        var posix = Files.getFileAttributeView(dir, java.nio.file.attribute.PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            Set<PosixFilePermission> perms = posix.readAttributes().permissions();
            if (!perms.equals(OWNER_DIR)) {
                throw new IOException("refusing insecure directory permissions ("
                        + PosixFilePermissions.toString(perms) + "): " + dir);
            }
            String owner = posix.readAttributes().owner().getName();
            String current = System.getProperty("user.name", "");
            if (!current.isEmpty() && !"root".equals(current) && !current.equals(owner)) {
                throw new IOException("refusing directory owned by " + owner + ": " + dir);
            }
            return;
        }
        requireOwnerOnlyDirectory(dir);
    }

    /** Append bytes to a private regular file, ensuring its parent directory and file remain owner-only. */
    public static void appendBytes(Path file, byte[] data) throws IOException {
        Path parent = file.toAbsolutePath().getParent();
        if (parent != null) ensureDirectory(parent);
        try (FileChannel ch = openForWrite(file, StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            ByteBuffer buf = ByteBuffer.wrap(data);
            while (buf.hasRemaining()) ch.write(buf);
        }
    }

    /** Refuse non-regular paths and tighten permissions before an existing private file is used. */
    public static void requireOwnerOnlyFile(Path file) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("refusing non-regular private file: " + file);
        }
        restrict(file, OWNER_FILE);
    }

    /** Open a private file for writing without following a final-component symlink. */
    public static FileChannel openForWrite(Path file, StandardOpenOption... options) throws IOException {
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) requireOwnerOnlyFile(file);
        Set<OpenOption> modes = new HashSet<>(List.of(options));
        modes.add(StandardOpenOption.WRITE);
        modes.add(LinkOption.NOFOLLOW_LINKS);
        FileChannel out = isPosix(file)
                ? FileChannel.open(file, modes, PosixFilePermissions.asFileAttribute(OWNER_FILE))
                : FileChannel.open(file, modes);
        try {
            requireOwnerOnlyFile(file);
            return out;
        } catch (IOException | RuntimeException e) {
            try { out.close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
            throw e;
        }
    }

    /** Replace a sensitive file after writing and closing its private temporary replacement. */
    public static void writeBytes(Path file, byte[] data) throws IOException {
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) requireOwnerOnlyFile(file);
        Path fresh = createTempFile(file.toAbsolutePath().getParent(), ".private-", ".new");
        try {
            try (FileChannel ch = openForWrite(fresh)) {
                ByteBuffer buf = ByteBuffer.wrap(data);
                while (buf.hasRemaining()) ch.write(buf);
            }
            replace(fresh, file);
        } finally {
            Files.deleteIfExists(fresh);
        }
    }

    public static void replace(Path fresh, Path target) throws IOException {
        try {
            Files.move(fresh, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(fresh, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static boolean isPosix(Path p) {
        return p.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static void restrict(Path path, Set<PosixFilePermission> posixPerms) throws IOException {
        var posix = Files.getFileAttributeView(path, java.nio.file.attribute.PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            if (!posix.readAttributes().permissions().equals(posixPerms)) posix.setPermissions(posixPerms);
            return;
        }
        AclFileAttributeView acl = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) throw new IOException("owner-only file permissions are unavailable: " + path);
        UserPrincipal me = Files.getOwner(path, LinkOption.NOFOLLOW_LINKS);
        acl.setAcl(List.of(AclEntry.newBuilder()
                .setType(AclEntryType.ALLOW)
                .setPrincipal(me)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .build()));
    }
}
