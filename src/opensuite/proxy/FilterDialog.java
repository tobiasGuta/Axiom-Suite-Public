package opensuite.proxy;

import opensuite.ui.FilterSettingsDialog;
import opensuite.ui.api.HistoryFilterSpec;

import java.awt.Window;
import java.util.List;
import java.util.Map;

/**
 * Desktop adapter delegating the history / site-map filter popup UI to canonical
 * {@link FilterSettingsDialog} while preserving serialized {@link HistoryFilter}
 * script state and ScriptLibrary integration.
 */
public final class FilterDialog {

    private final FilterSettingsDialog delegate;

    public FilterDialog(Window owner, String title, HistoryFilter filter, boolean siteMap, Runnable onApply) {
        this(owner, title, filter, siteMap, null, onApply);
    }

    public FilterDialog(Window owner, String title, HistoryFilter filter, boolean siteMap,
                        Map<String, Map<String, Boolean>> groups, Runnable onApply) {
        HistoryFilterSpec spec = toSpec(filter);
        this.delegate = new FilterSettingsDialog(owner, title, spec, siteMap, groups, scriptSupport(filter), () -> {
            fromSpec(spec, filter);
            if (onApply != null) onApply.run();
        });
    }

    public void setVisible(boolean visible) {
        delegate.setVisible(visible);
    }

    public void dispose() {
        delegate.dispose();
    }

    public static HistoryFilterSpec toSpec(HistoryFilter f) {
        HistoryFilterSpec s = new HistoryFilterSpec();
        if (f == null) return s;
        s.inScopeOnly = f.inScopeOnly; s.hideWithoutResponses = f.hideWithoutResponses;
        s.hideNotFound = f.hideNotFound; s.parameterisedOnly = f.parameterisedOnly;
        s.showHtml = f.showHtml; s.showScript = f.showScript; s.showXml = f.showXml; s.showJson = f.showJson;
        s.showCss = f.showCss; s.showImages = f.showImages; s.showOtherText = f.showOtherText; s.showOtherBinary = f.showOtherBinary;
        s.show2xx = f.show2xx; s.show3xx = f.show3xx; s.show4xx = f.show4xx; s.show5xx = f.show5xx;
        s.extShowOnlyOn = f.extShowOnlyOn; s.extHideOn = f.extHideOn;
        s.extShowOnly = f.extShowOnly; s.extHide = f.extHide;
        s.notesOnly = f.notesOnly; s.highlightedOnly = f.highlightedOnly; s.hideEmptyFolders = f.hideEmptyFolders;
        s.urlSearch = f.urlSearch; s.searchTerm = f.searchTerm;
        s.searchRegex = f.searchRegex; s.searchCaseSensitive = f.searchCaseSensitive; s.searchNegative = f.searchNegative;
        s.scriptMode = f.scriptMode; s.script = f.script;
        return s;
    }

    public static void fromSpec(HistoryFilterSpec s, HistoryFilter f) {
        if (s == null || f == null) return;
        f.inScopeOnly = s.inScopeOnly; f.hideWithoutResponses = s.hideWithoutResponses;
        f.hideNotFound = s.hideNotFound; f.parameterisedOnly = s.parameterisedOnly;
        f.showHtml = s.showHtml; f.showScript = s.showScript; f.showXml = s.showXml; f.showJson = s.showJson;
        f.showCss = s.showCss; f.showImages = s.showImages; f.showOtherText = s.showOtherText; f.showOtherBinary = s.showOtherBinary;
        f.show2xx = s.show2xx; f.show3xx = s.show3xx; f.show4xx = s.show4xx; f.show5xx = s.show5xx;
        f.extShowOnlyOn = s.extShowOnlyOn; f.extHideOn = s.extHideOn;
        f.extShowOnly = s.extShowOnly; f.extHide = s.extHide;
        f.notesOnly = s.notesOnly; f.highlightedOnly = s.highlightedOnly; f.hideEmptyFolders = s.hideEmptyFolders;
        f.urlSearch = s.urlSearch; f.searchTerm = s.searchTerm;
        f.searchRegex = s.searchRegex; f.searchCaseSensitive = s.searchCaseSensitive; f.searchNegative = s.searchNegative;
        f.scriptMode = s.scriptMode; f.script = s.script;
    }

    private static FilterSettingsDialog.ScriptSupport scriptSupport(HistoryFilter f) {
        return new FilterSettingsDialog.ScriptSupport() {
            @Override public String signature() { return opensuite.script.ScriptKind.FILTER.signature; }
            @Override public boolean available() { return opensuite.script.ScriptCompiler.shared().available(); }
            @Override public List<String> apply(String source) {
                opensuite.script.Compiled<opensuite.script.FilterFn> c =
                        opensuite.script.ScriptCompiler.shared().compileFilter(source);
                if (!c.ok()) return c.errors();
                f.script = source;
                f.scriptFn = c.fn();
                return List.of();
            }
            @Override public Map<String, String> libraryScripts() {
                return new opensuite.script.ScriptLibrary(
                        opensuite.script.ScriptKind.FILTER.dir(opensuite.script.ScriptKind.root())).scripts();
            }
            @Override public String convertToScript(HistoryFilterSpec spec) {
                HistoryFilter tmp = new HistoryFilter();
                fromSpec(spec, tmp);
                return tmp.toScript();
            }
        };
    }
}
