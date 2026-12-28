package opensuite.ui;

/**
 * Process-scoped guard flag for restricted UI-preview rendering.
 * Prevents operational network listeners, scan engines, schedulers, and browser probes
 * from starting during offline screenshot qualification.
 */
public final class PreviewMode {
    private PreviewMode() {}
    public static final boolean ACTIVE = Boolean.getBoolean("opensuite.preview.restricted");
}
