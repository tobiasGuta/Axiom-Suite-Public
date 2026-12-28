package opensuite.analysis.api;

import java.util.Locale;

/**
 * Origin of an HTTP exchange evaluated by the native passive analysis engine.
 */
public enum ProvenanceSource {
    PROXY("Proxy"),
    REPEATER("Repeater"),
    IMPORTED("Imported"),
    OTHER("Other");

    private final String label;

    ProvenanceSource(String label) {
        this.label = label;
    }

    /** Human-readable display label for this provenance source. */
    public String label() {
        return label;
    }

    /** Map a core tool identifier (e.g. {@code "proxy"}, {@code "repeater"}) to its provenance source. */
    public static ProvenanceSource fromTool(String tool) {
        if (tool == null) return OTHER;
        return switch (tool.trim().toLowerCase(Locale.ROOT)) {
            case "proxy" -> PROXY;
            case "repeater" -> REPEATER;
            case "imported" -> IMPORTED;
            default -> OTHER;
        };
    }
}
