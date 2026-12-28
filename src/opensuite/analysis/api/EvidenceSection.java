package opensuite.analysis.api;

/**
 * Message section from which passive analysis evidence was extracted.
 */
public enum EvidenceSection {
    REQUEST_HEADER("Request header"),
    RESPONSE_HEADER("Response header"),
    REQUEST_BODY("Request body"),
    RESPONSE_BODY("Response body");

    private final String label;

    EvidenceSection(String label) {
        this.label = label;
    }

    /** Human-readable display label for this evidence section. */
    public String label() {
        return label;
    }
}
