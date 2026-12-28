package opensuite.ui.api;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Service-independent structural and text filter model shared by canonical
 * Proxy HTTP history and Target site-map components.
 */
public final class HistoryFilterSpec {

    public boolean inScopeOnly = false;
    public boolean hideWithoutResponses = false;
    public boolean hideNotFound = false;
    public boolean parameterisedOnly = false;
    public boolean showHtml = true, showScript = true, showXml = true, showJson = true;
    public boolean showCss = true, showImages = true, showOtherText = true, showOtherBinary = true;
    public boolean show2xx = true, show3xx = true, show4xx = true, show5xx = true;
    public boolean extShowOnlyOn = false;
    public boolean extHideOn = false;
    public String extShowOnly = "asp,aspx,jsp,php";
    public String extHide = "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg";
    public boolean notesOnly = false;
    public boolean highlightedOnly = false;
    public boolean hideEmptyFolders = false;

    public String urlSearch = "";
    public String searchTerm = "";
    public boolean searchRegex = false;
    public boolean searchCaseSensitive = false;
    public boolean searchNegative = false;

    public boolean scriptMode = false;
    public String script = "return true;";

    private transient Pattern compiled;
    private transient String compiledFor;
    private transient boolean compiledCase;
    private transient String extShowOnlyFor;
    private transient java.util.Set<String> extShowOnlySet;
    private transient String extHideFor;
    private transient java.util.Set<String> extHideSet;
    private transient String urlSearchFor;
    private transient String urlSearchLower;
    private transient String searchTermFor;
    private transient String searchTermLower;

    public static HistoryFilterSpec everything() {
        return new HistoryFilterSpec();
    }

    public static HistoryFilterSpec proxyDefaults() {
        HistoryFilterSpec f = new HistoryFilterSpec();
        f.showCss = false;
        f.showImages = false;
        f.extHideOn = true;
        return f;
    }

    public static HistoryFilterSpec siteMapDefaults() {
        HistoryFilterSpec f = new HistoryFilterSpec();
        f.hideNotFound = true;
        f.showCss = false;
        f.showImages = false;
        f.showOtherBinary = false;
        f.show4xx = false;
        f.hideEmptyFolders = true;
        return f;
    }

    public HistoryFilterSpec copy() {
        HistoryFilterSpec c = new HistoryFilterSpec();
        c.copyFrom(this);
        return c;
    }

    public void copyFrom(HistoryFilterSpec o) {
        inScopeOnly = o.inScopeOnly;
        hideWithoutResponses = o.hideWithoutResponses;
        hideNotFound = o.hideNotFound;
        parameterisedOnly = o.parameterisedOnly;
        showHtml = o.showHtml;
        showScript = o.showScript;
        showXml = o.showXml;
        showJson = o.showJson;
        showCss = o.showCss;
        showImages = o.showImages;
        showOtherText = o.showOtherText;
        showOtherBinary = o.showOtherBinary;
        show2xx = o.show2xx;
        show3xx = o.show3xx;
        show4xx = o.show4xx;
        show5xx = o.show5xx;
        extShowOnlyOn = o.extShowOnlyOn;
        extHideOn = o.extHideOn;
        extShowOnly = o.extShowOnly;
        extHide = o.extHide;
        notesOnly = o.notesOnly;
        highlightedOnly = o.highlightedOnly;
        hideEmptyFolders = o.hideEmptyFolders;
        urlSearch = o.urlSearch;
        searchTerm = o.searchTerm;
        searchRegex = o.searchRegex;
        searchCaseSensitive = o.searchCaseSensitive;
        searchNegative = o.searchNegative;
        scriptMode = o.scriptMode;
        script = o.script;
        invalidateCache();
    }

    public void showAll() {
        inScopeOnly = hideWithoutResponses = hideNotFound = parameterisedOnly = false;
        notesOnly = highlightedOnly = false;
        showHtml = showScript = showXml = showJson = showCss = showImages = showOtherText = showOtherBinary = true;
        show2xx = show3xx = show4xx = show5xx = true;
        extShowOnlyOn = extHideOn = false;
        searchTerm = "";
        hideEmptyFolders = false;
        invalidateCache();
    }

    /** Pre-normalize extension sets, search strings, and compiled regex for fast per-row evaluation. */
    public void prepare() {
        extShowOnlySet();
        extHideSet();
        normalizedUrlSearch();
        normalizedSearchTerm();
        if (searchRegex && searchTerm != null && !searchTerm.isBlank()) {
            pattern();
        }
    }

    private void invalidateCache() {
        compiled = null;
        compiledFor = null;
        extShowOnlyFor = null;
        extShowOnlySet = null;
        extHideFor = null;
        extHideSet = null;
        urlSearchFor = null;
        urlSearchLower = null;
        searchTermFor = null;
        searchTermLower = null;
    }

    public boolean isEverything() {
        return !inScopeOnly && !hideWithoutResponses && !hideNotFound && !parameterisedOnly
                && !notesOnly && !highlightedOnly
                && showHtml && showScript && showXml && showJson
                && showCss && showImages && showOtherText && showOtherBinary
                && show2xx && show3xx && show4xx && show5xx
                && !(extShowOnlyOn && extShowOnly != null && !extShowOnly.isBlank())
                && !(extHideOn && extHide != null && !extHide.isBlank())
                && (searchTerm == null || searchTerm.isBlank());
    }

    public boolean test(HttpRecord r, Predicate<HttpRecord> inScopePredicate, Predicate<HttpRecord> scriptPredicate) {
        if (r == null) return false;
        String urlQuery = normalizedUrlSearch();
        if (urlQuery != null) {
            String url = r.url() == null ? "" : r.url();
            if (!url.toLowerCase(Locale.ROOT).contains(urlQuery)) return false;
        }
        if (scriptMode) {
            return scriptPredicate == null || scriptPredicate.test(r);
        }
        if (inScopeOnly && (inScopePredicate == null || !inScopePredicate.test(r))) return false;
        if (hideWithoutResponses && !r.hasResponse()) return false;
        if (hideNotFound && r.statusCode() == 404) return false;
        if (parameterisedOnly && !r.hasParameters()) return false;
        if (notesOnly && (r.notes() == null || r.notes().isBlank())) return false;
        if (highlightedOnly && (r.highlight() == null || r.highlight().isBlank())) return false;

        int sc = r.statusCode();
        if (sc >= 200 && sc < 300 && !show2xx) return false;
        if (sc >= 300 && sc < 400 && !show3xx) return false;
        if (sc >= 400 && sc < 500 && !show4xx) return false;
        if (sc >= 500 && sc < 600 && !show5xx) return false;

        if (r.hasResponse()) {
            String m = r.mimeCategory();
            if ("HTML".equals(m) && !showHtml) return false;
            if ("script".equals(m) && !showScript) return false;
            if ("XML".equals(m) && !showXml) return false;
            if ("JSON".equals(m) && !showJson) return false;
            if ("CSS".equals(m) && !showCss) return false;
            if ("images".equals(m) && !showImages) return false;
            if ("other text".equals(m) && !showOtherText) return false;
            if ("other binary".equals(m) && !showOtherBinary) return false;
        }

        String ext = r.fileExtension();
        if (extShowOnlyOn && extShowOnly != null && !extShowOnly.isBlank() && !extMatches(extShowOnlySet(), ext)) return false;
        if (extHideOn && extHide != null && !extHide.isBlank() && extMatches(extHideSet(), ext)) return false;

        if (searchTerm != null && !searchTerm.isBlank()) {
            boolean hit = fullTextMatch(r);
            if (searchNegative) hit = !hit;
            if (!hit) return false;
        }
        return true;
    }

    private boolean fullTextMatch(HttpRecord r) {
        HttpMessage req = r.request();
        HttpMessage resp = r.response();
        String notes = r.notes();
        String hay = (req == null ? "" : Bytes.str(req.raw()))
                + "\n" + (resp == null ? "" : Bytes.str(resp.raw()))
                + (notes == null || notes.isEmpty() ? "" : "\n" + notes);
        if (searchRegex) {
            Pattern p = pattern();
            try { return p != null && p.matcher(hay).find(); }
            catch (StackOverflowError ex) { return false; }
        }
        if (searchCaseSensitive) return hay.contains(searchTerm);
        String termLower = normalizedSearchTerm();
        return termLower == null || hay.toLowerCase(Locale.ROOT).contains(termLower);
    }

    private String normalizedUrlSearch() {
        String raw = urlSearch;
        if (raw == null || raw.isBlank()) return null;
        if (raw != urlSearchFor && (urlSearchFor == null || !raw.equals(urlSearchFor))) {
            urlSearchFor = raw;
            urlSearchLower = raw.toLowerCase(Locale.ROOT);
        }
        return urlSearchLower;
    }

    private String normalizedSearchTerm() {
        String raw = searchTerm;
        if (raw == null || raw.isBlank()) return null;
        if (raw != searchTermFor && (searchTermFor == null || !raw.equals(searchTermFor))) {
            searchTermFor = raw;
            searchTermLower = raw.toLowerCase(Locale.ROOT);
        }
        return searchTermLower;
    }

    private java.util.Set<String> extShowOnlySet() {
        String raw = extShowOnly;
        if (!extShowOnlyOn || raw == null || raw.isBlank()) return java.util.Set.of();
        if (extShowOnlySet == null || (raw != extShowOnlyFor && !raw.equals(extShowOnlyFor))) {
            extShowOnlyFor = raw;
            extShowOnlySet = parseExtensions(raw);
        }
        return extShowOnlySet;
    }

    private java.util.Set<String> extHideSet() {
        String raw = extHide;
        if (!extHideOn || raw == null || raw.isBlank()) return java.util.Set.of();
        if (extHideSet == null || (raw != extHideFor && !raw.equals(extHideFor))) {
            extHideFor = raw;
            extHideSet = parseExtensions(raw);
        }
        return extHideSet;
    }

    private static java.util.Set<String> parseExtensions(String list) {
        java.util.Set<String> out = new java.util.HashSet<>();
        for (String part : list.split("[,\\s]+")) {
            String p = part.trim().toLowerCase(Locale.ROOT);
            if (p.startsWith(".")) p = p.substring(1);
            if (!p.isEmpty()) out.add(p);
        }
        return out.isEmpty() ? java.util.Set.of() : java.util.Set.copyOf(out);
    }

    private static boolean extMatches(java.util.Set<String> set, String ext) {
        if (ext == null || ext.isEmpty() || set.isEmpty()) return false;
        return set.contains(ext.toLowerCase(Locale.ROOT));
    }

    private Pattern pattern() {
        if (compiled == null || !searchTerm.equals(compiledFor) || compiledCase != searchCaseSensitive) {
            try {
                compiled = Pattern.compile(searchTerm, searchCaseSensitive ? 0 : Pattern.CASE_INSENSITIVE);
            } catch (Exception ex) {
                compiled = null;
            }
            compiledFor = searchTerm;
            compiledCase = searchCaseSensitive;
        }
        return compiled;
    }

    // extension parsing handled once per filter change by parseExtensions/extMatches

    public String summary() {
        if (scriptMode) return "Script mode";
        List<String> parts = new ArrayList<>();

        List<String> items = new ArrayList<>();
        if (inScopeOnly) items.add("out of scope");
        if (hideNotFound) items.add("not found");
        if (hideWithoutResponses) items.add("unanswered");
        if (parameterisedOnly) items.add("unparameterised");
        if (!items.isEmpty()) parts.add("hiding " + join(items) + " items");

        List<String> content = new ArrayList<>();
        if (!showHtml) content.add("HTML");
        if (!showScript) content.add("script");
        if (!showXml) content.add("XML");
        if (!showJson) content.add("JSON");
        if (!showCss) content.add("CSS");
        if (!showImages) content.add("image");
        if (!showOtherText) content.add("other text");
        if (!showOtherBinary) content.add("general binary");
        if (content.size() == 8) parts.add("hiding all content types");
        else if (!content.isEmpty()) parts.add("hiding " + join(content) + " content");

        List<String> codes = new ArrayList<>();
        if (!show2xx) codes.add("2xx");
        if (!show3xx) codes.add("3xx");
        if (!show4xx) codes.add("4xx");
        if (!show5xx) codes.add("5xx");
        if (!codes.isEmpty()) parts.add("hiding " + join(codes) + " responses");

        if (extShowOnlyOn && extShowOnly != null && !extShowOnly.isBlank())
            parts.add("showing only " + extShowOnly.replace(",", ", ") + " extensions");
        if (extHideOn && extHide != null && !extHide.isBlank())
            parts.add("hiding specific extensions");
        if (notesOnly) parts.add("showing only items with notes");
        if (highlightedOnly) parts.add("showing only highlighted items");
        if (searchTerm != null && !searchTerm.isBlank())
            parts.add((searchNegative ? "hiding items matching \"" : "showing only items matching \"") + searchTerm + "\"");
        if (hideEmptyFolders) parts.add("hiding empty folders");

        if (parts.isEmpty()) return "Showing all items";
        String s = String.join("; ", parts);
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static String join(List<String> words) {
        if (words.size() == 1) return words.get(0);
        return String.join(", ", words.subList(0, words.size() - 1)) + " and " + words.get(words.size() - 1);
    }
}
