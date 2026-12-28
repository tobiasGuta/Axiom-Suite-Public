package opensuite.analysis.api;

/**
 * Researcher triage status tracked separately from raw captured traffic evidence.
 */
public enum TriageState {
    OPEN("Open"),
    CONFIRMED("Confirmed"),
    FALSE_POSITIVE("False positive"),
    SUPPRESSED("Suppressed");

    private final String label;

    TriageState(String label) {
        this.label = label;
    }

    /** Human-readable triage status label. */
    public String label() {
        return label;
    }
}
