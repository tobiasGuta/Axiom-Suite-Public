package opensuite.testkit;

/** Deterministic test data. No provider credentials or captured traffic. */
public final class SyntheticValues {
    private SyntheticValues() {}

    public static String sample(int length) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        StringBuilder value = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            value.append(alphabet.charAt((i * 7) % alphabet.length()));
        }
        return value.toString();
    }

    public static String accessId() {
        return "AKIA" + sample(16);
    }
}
