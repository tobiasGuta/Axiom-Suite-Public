package opensuite.analysis.api;

/**
 * Confidence level for a native passive finding.
 */
public enum FindingConfidence {
    CERTAIN("Certain"),
    FIRM("Firm"),
    TENTATIVE("Tentative");

    private final String label;

    FindingConfidence(String label) {
        this.label = label;
    }

    /** Human-readable confidence label. */
    public String label() {
        return label;
    }
}
