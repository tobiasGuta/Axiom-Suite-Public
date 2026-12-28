package opensuite.ui.api;

import opensuite.core.Issue;
import opensuite.core.Settings;

import javax.swing.JMenu;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import java.awt.Component;
import java.util.List;
import java.util.Map;

/**
 * Service-independent host boundary for canonical Target site map, Scope, Issues,
 * and responsive Issues dock presentation.
 */
public interface TargetHost {

    SettingsHost settingsHost();

    default Settings settings() {
        SettingsHost h = settingsHost();
        return h == null ? null : h.settings();
    }

    default CapabilitySet capabilities() {
        SettingsHost h = settingsHost();
        return h == null ? CapabilitySet.none() : h.capabilities();
    }

    EditorHost editorHost();

    List<HttpRecord> siteMapRecords();

    void onSiteMapChanged(Runnable listener);

    /** Optional incremental notification delivering newly added or updated site-map records. */
    default void onSiteMapRecordsAdded(java.util.function.Consumer<List<HttpRecord>> listener) {}

    default boolean hasScope() { return false; }

    default boolean isInScope(String origin, String path) { return false; }

    default boolean isInScope(HttpRecord r) {
        return r != null && isInScope(r.origin(), r.path());
    }

    default void onScopeChanged(Runnable listener) {}

    default boolean showOutOfScopeBanner() { return false; }

    default void reenableOutOfScopeLogging() {
        throw new SecurityException("Out-of-scope logging control unavailable");
    }

    default boolean canMutateScope() { return false; }

    default void includeInScope(String origin, String path, boolean isHost) {
        throw new SecurityException("Scope mutation unavailable");
    }

    default void removeFromScope(String origin, String path, boolean isHost) {
        throw new SecurityException("Scope mutation unavailable");
    }

    default boolean canDeleteNodes() { return false; }

    default void deleteNodes(List<HttpRecord> entries, List<String> originPathKeys) {
        throw new SecurityException("Site map deletion unavailable");
    }

    default boolean canScan() { return false; }

    default void openScan(String url) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Scanner unavailable");
    }

    default void scanRecords(List<HttpRecord> requested, boolean active) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Scanner unavailable");
    }

    default boolean canSendToRepeater() {
        return capabilities().has(Capability.MANUAL_REPEATER);
    }

    default void sendToRepeater(HttpRecord item) {
        capabilities().require(Capability.MANUAL_REPEATER);
        throw new SecurityException("Repeater handoff unavailable");
    }

    default List<String> extraSendSinks() { return List.of(); }

    default void sendToSink(String sink, HttpRecord item) {
        throw new SecurityException("Send-to sink unavailable: " + sink);
    }

    default boolean canOpenInBrowser() { return false; }

    default void openResponseInBrowser(Component anchor, HttpRecord item) {
        capabilities().require(Capability.EMBEDDED_BROWSER);
        throw new SecurityException("Browser opening unavailable");
    }

    default void openRequestInBrowser(Component anchor, HttpRecord item) {
        capabilities().require(Capability.EMBEDDED_BROWSER);
        throw new SecurityException("Browser opening unavailable");
    }

    default boolean canRecordIssues() { return false; }

    default void recordIssue(Component anchor, HttpRecord item) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Issue recording unavailable");
    }

    default void attachIssue(Component anchor, HttpRecord item) {
        throw new SecurityException("Evidence attachment unavailable");
    }

    default boolean canReportOrDeleteIssues() { return false; }

    default void reportIssues(Component anchor, List<Issue> issues, String baseName) {
        throw new SecurityException("Issue reporting unavailable");
    }

    default void deleteIssues(List<Issue> issues) {
        throw new SecurityException("Issue deletion unavailable");
    }

    default boolean canSaveItems() { return false; }

    default void saveItems(Component anchor, List<HttpRecord> items) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException("Item export unavailable");
    }

    default boolean canCompareSiteMaps() { return false; }

    default void compareSiteMaps(Component anchor) {
        throw new SecurityException("Site map comparison unavailable");
    }

    default boolean canOpenNewSiteMapWindow() { return false; }

    default void openNewSiteMapWindow(Component anchor) {
        throw new SecurityException("Detached site map window unavailable");
    }

    default boolean canOpenDocs() { return false; }

    default void openDocs(Component anchor) {
        throw new SecurityException("Documentation launch unavailable");
    }

    default boolean canCopyRichActions() { return true; }

    default boolean canViewIssues() { return false; }

    default List<Issue> issues() { return List.of(); }

    default void onIssuesChanged(Runnable listener) {}

    default void showIssueContextMenu(Component anchor, int x, int y, List<Issue> selected) {}

    default String renderAdvisoryHtml(Issue issue) { return ""; }

    default void openAdvisoryUrl(String url) {
        throw new SecurityException("External URL launch unavailable");
    }

    default boolean canScriptFilter() { return false; }

    default boolean matchesScriptFilter(String script, HttpRecord record) {
        throw new SecurityException("Script filters unavailable");
    }

    default String filterScriptSignature() { return null; }

    default boolean filterCompilerAvailable() { return false; }

    default List<String> compileFilterScript(String script) {
        return List.of("Scripts are unavailable in this runtime mode.");
    }

    default Map<String, String> filterLibraryScripts() { return Map.of(); }

    default String convertFilterToScript(HistoryFilterSpec spec) {
        return spec == null ? "" : spec.script;
    }

    default void onFilterApplied(HistoryFilterSpec spec) {}

    default JPopupMenu decorateContentsLayoutMenu(JTable table, JPopupMenu menu) {
        return menu;
    }

    default JMenu extensionMenu(Component anchor, List<HttpRecord> items) { return null; }

    default JMenu engagementMenu(Component anchor, HttpRecord item, boolean includeRequestTools) { return null; }

    default Component scopeTab() { return null; }

    default Component issuesTab() { return null; }

    default String unavailableReason() { return "Unavailable in laboratory mode"; }
}
