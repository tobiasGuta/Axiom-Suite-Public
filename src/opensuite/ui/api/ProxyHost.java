package opensuite.ui.api;

import opensuite.core.Settings;

import javax.swing.JMenu;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import java.awt.Component;
import java.util.List;
import java.util.Map;

/**
 * Service-independent host boundary for canonical Proxy history and secondary-tab presentation.
 * Enforces capability availability fail-closed across desktop, offline preview, and laboratory modes.
 */
public interface ProxyHost {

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

    List<HttpRecord> history();

    void onHistoryChanged(Runnable listener);

    /** Optional incremental notification delivering newly appended history records in arrival order. */
    default void onHistoryRecordsAdded(java.util.function.Consumer<List<HttpRecord>> listener) {}

    default boolean isInScope(HttpRecord item) { return false; }

    default boolean hasScope() { return false; }

    default void onScopeChanged(Runnable listener) {}

    default boolean showOutOfScopeBanner() { return false; }

    default void reenableOutOfScopeLogging() {
        throw new SecurityException("Out-of-scope logging control unavailable");
    }

    default boolean canMutateScope() { return false; }

    default void includeInScope(List<HttpRecord> items) {
        throw new SecurityException("Scope mutation unavailable");
    }

    default void removeFromScope(HttpRecord item) {
        throw new SecurityException("Scope mutation unavailable");
    }

    default boolean canSendToRepeater() {
        return capabilities().has(Capability.MANUAL_REPEATER);
    }

    default void sendToRepeater(HttpRecord item) {
        capabilities().require(Capability.MANUAL_REPEATER);
        throw new SecurityException("Repeater handoff unavailable");
    }

    default List<String> extraSendSinks() { return List.of(); }

    default boolean sinkTakesSingleItem(String sink) { return false; }

    default void sendToSink(String sink, List<HttpRecord> items, boolean requestOnly, boolean responseOnly) {
        throw new SecurityException("Send-to sink unavailable: " + sink);
    }

    default boolean canScan() { return false; }

    default void scan(List<HttpRecord> items, boolean active) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Scanner unavailable");
    }

    default boolean canRecordIssues() { return false; }

    default void createIssue(Component anchor, HttpRecord item) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Issue recording unavailable");
    }

    default void addToExistingIssue(Component anchor, HttpRecord item) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Issue annotation unavailable");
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

    default boolean canMutateAnnotations() { return false; }

    default void setNotes(HttpRecord item, String notes) {
        throw new SecurityException("History note mutation unavailable");
    }

    default void setHighlight(List<HttpRecord> items, String highlight) {
        throw new SecurityException("History highlight mutation unavailable");
    }

    default boolean canMutateHistory() { return false; }

    default void removeItems(List<HttpRecord> items) {
        throw new SecurityException("History deletion unavailable");
    }

    default void clearHistory() {
        throw new SecurityException("History clearing unavailable");
    }

    default boolean canCopyRichActions() { return true; }

    default boolean canSaveItems() { return false; }

    default void saveItems(Component anchor, List<HttpRecord> items) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException("Item export unavailable");
    }

    default boolean canAddToSiteMap() { return false; }

    default void addToSiteMap(List<HttpRecord> items) {
        throw new SecurityException("Manual site map promotion unavailable");
    }

    default boolean canOpenNewHistoryWindow() { return false; }

    default void openNewHistoryWindow(Component anchor) {
        throw new SecurityException("Detached history window unavailable");
    }

    default boolean canOpenDocs() { return false; }

    default void openDocs(Component anchor) {
        throw new SecurityException("Documentation launch unavailable");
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

    default boolean canCustomColumns() { return false; }

    default JPopupMenu decorateTableLayoutMenu(JTable table, JPopupMenu menu) {
        return menu;
    }

    default KeyStroke hotkeyFor(String label, String fallback) { return null; }

    default void installTableHotkeys(JTable table, java.util.function.Supplier<JPopupMenu> menu) {}

    default JMenu extensionMenu(Component anchor, List<HttpRecord> selected) { return null; }

    default JMenu engagementMenu(Component anchor, HttpRecord item) { return null; }

    default boolean isEngagementSink(String sink) { return false; }

    default String engagementLabel(String sink) { return sink; }

    default Component interceptTab() { return null; }

    default Component webSocketsTab() { return null; }

    default Component matchReplaceTab() { return null; }

    default Component proxySettingsTab() { return null; }

    default String unavailableReason() { return "Unavailable in laboratory mode"; }
}
