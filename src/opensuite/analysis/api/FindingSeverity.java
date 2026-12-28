package opensuite.analysis.api;

/**
 * Severity classification for a native passive finding.
 */
public enum FindingSeverity {
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low"),
    INFO("Information");

    private final String label;

    FindingSeverity(String label) {
        this.label = label;
    }

    /** Human-readable severity label. */
    public String label() {
        return label;
    }
}
