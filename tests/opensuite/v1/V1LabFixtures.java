package opensuite.v1;

import opensuite.core.Os;

/** The V1 lab approval file requires Unix ownership, link count and 0400 mode. */
final class V1LabFixtures {
    private V1LabFixtures() {}

    static boolean posix(String check) {
        if (!Os.WINDOWS) return true;
        System.out.println("    SKIP  " + check + " (requires POSIX file permissions)");
        return false;
    }
}
