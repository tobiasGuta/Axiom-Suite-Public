package opensuite.ui;
import java.util.prefs.Preferences;
final class ScalePreference {
    private static final String PREF_NODE = "opensuite.v1";
    private static final String PREF_KEY = "ui.scale";
    public static final double MIN = 0.75, MAX = 3.0;

    /**
     * The scale to use: the launch flag, else the one chosen in Settings >
     * User interface > Display > Scaling, else 1.0, which sets nothing and
     * leaves the display's own setting to Java.
     *
     * <p>The application does not guess a scale from the size of the screen.
     * It used to, and a wide screen that was not a dense one got an interface
     * twice the size, with no way to say otherwise from outside.
     */
    public static double desired() {
        String flag = System.getProperty("opensuite.scale");
        if (flag != null) {
            try { return clamp(Double.parseDouble(flag.trim())); } catch (Exception ignored) {}
        }
        try {
            String saved = Preferences.userRoot().node(PREF_NODE).get(PREF_KEY, null);
            if (saved != null) return clamp(Double.parseDouble(saved));
        } catch (Exception ignored) {}
        return 1.0;
    }

    static double clamp(double v) { return Math.max(MIN, Math.min(MAX, v)); }
}
