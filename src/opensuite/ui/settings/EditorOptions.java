package opensuite.ui.settings;
import opensuite.core.Settings;
import java.util.List;
import java.util.ArrayList;

public class EditorOptions {
    protected EditorOptions() {}
    public static final String[] INSPECTOR_WIDGETS = {"Selection", "Request attributes", "Request query parameters",
            "Request body parameters", "Request cookies", "Request headers", "Response headers"};

    /** The settings key of one Inspector widget's Show, Open by default or Wrap text. */
    public static String inspectorKey(String widget, String what) {
        return "inspector." + widget.toLowerCase().replace(' ', '-') + "." + what;
    }

    /** A stored order of names, with any the store does not know appended and any it should not know dropped. */
    public static List<String> ordered(Settings s, String key, String[] all) {
        List<String> out = new ArrayList<>();
        for (String n : s.get(key, "").split("\\|")) if (List.of(all).contains(n) && !out.contains(n)) out.add(n);
        for (String n : all) if (!out.contains(n)) out.add(n);
        return out;
    }
    public static final String[] REQUEST_VIEWS = {"Pretty", "Raw", "Hex", "Headers", "Query params", "Body params", "Cookies", "Attributes"};
    public static final String[] RESPONSE_VIEWS = {"Pretty", "Raw", "Hex", "Headers"};

    /** The settings key of one editor view's Show or Wrap text; the prefix is editor.request. or editor.response. */
    public static String viewKey(String prefix, String view, String what) {
        return prefix + view.toLowerCase().replace(' ', '-') + "." + what;
    }

    /** Whether a view is on offer unless set otherwise: Pretty, Raw and Hex are, the tables are not. */
    public static boolean viewShownByDefault(String view) {
        return List.of("Pretty", "Raw", "Hex").contains(view);
    }

}
