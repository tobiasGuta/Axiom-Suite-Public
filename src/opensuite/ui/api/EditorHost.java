package opensuite.ui.api;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;

import javax.swing.JComponent;
import javax.swing.JMenu;
import javax.swing.JPopupMenu;
import javax.swing.KeyStroke;
import java.awt.Component;
import java.util.List;
import java.util.function.Supplier;

/**
 * Service-independent host boundary for canonical {@code HttpEditor} and {@code EditorPair}
 * presentation components. Enforces runtime capabilities fail-closed across desktop,
 * offline preview, and restricted laboratory modes.
 */
public interface EditorHost {

    /** Authoritative settings store for this editor host. */
    SettingsHost settingsHost();

    default Settings settings() {
        SettingsHost host = settingsHost();
        return host == null ? null : host.settings();
    }

    default CapabilitySet capabilities() {
        SettingsHost host = settingsHost();
        return host == null ? CapabilitySet.none() : host.capabilities();
    }

    /** Optional extension-contributed view tab when {@link Capability#EXTENSIONS} is enabled. */
    interface ExtensionTabHandle {
        String caption();
        JComponent component();
        boolean enabledFor(HttpService service, HttpMessage copy);
        void setMessage(HttpService service, HttpMessage copy);
        HttpMessage edited();
    }

    /** Supported body re-encoding modes in full desktop mode. */
    enum BodyEncodingKind { FORM, MULTIPART, JSON }

    default boolean canOpenSettings(String page) { return false; }

    default void openSettings(Component anchor, String page) {
        throw new SecurityException("Settings dialog unavailable: " + page);
    }

    default boolean canOpenDocs() { return false; }

    default void openDocs(Component anchor, String topic) {
        throw new SecurityException("Documentation launch unavailable: " + topic);
    }

    default JComponent createCustomActionsPanel(JComponent editorHostPanel) {
        return null;
    }

    default List<ExtensionTabHandle> createExtensionTabs(boolean request, boolean editable) {
        return List.of();
    }

    default void installHotkeys(JComponent editor, Supplier<JPopupMenu> menu,
                                Runnable searchFocus, Runnable nextMatch, Runnable prevMatch) {}

    default KeyStroke hotkeyFor(String actionName) { return null; }

    default void diagnostic(String message, Throwable error) {}

    default boolean hasScannerSink() { return false; }

    default void scanMessage(HttpService service, HttpMessage req, HttpMessage resp, boolean active) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException("Scanner sink unavailable");
    }

    default List<String> sendSinks() { return List.of(); }

    default boolean sinkTakesSingleItem(String sink) { return false; }

    default void sendTo(String sink, HttpService service, HttpMessage req, HttpMessage resp) {
        throw new SecurityException("Send-to sink unavailable: " + sink);
    }

    default boolean isEngagementSink(String sink) { return false; }

    default String engagementLabel(String sink) { return sink; }

    default boolean canRecordIssue() { return false; }

    default void recordIssue(Component anchor, HttpService service, HttpMessage req, HttpMessage resp) {
        throw new SecurityException("Manual issue recording unavailable");
    }

    default boolean canManageEvidence() { return false; }
    default void saveEvidence(Component anchor, HttpService service, HttpMessage req, HttpMessage resp,
                              boolean requestSide, int[] range, boolean bookmark) {
        throw new SecurityException("Evidence attachment unavailable");
    }

    default boolean canOpenInBrowser() { return false; }

    default void openResponseInBrowser(Component anchor, HttpService service, HttpMessage req, HttpMessage resp) {
        capabilities().require(Capability.EMBEDDED_BROWSER);
        throw new SecurityException("Browser opening unavailable");
    }

    default void openRequestInBrowser(Component anchor, HttpService service, HttpMessage req) {
        capabilities().require(Capability.EMBEDDED_BROWSER);
        throw new SecurityException("Browser opening unavailable");
    }

    default JMenu extensionMenu(String toolDocs, HttpService service, HttpMessage message, int selStart, int selEnd) {
        return null;
    }

    default boolean canConvertBodyEncoding() { return false; }

    default boolean convertBodyEncoding(HttpMessage message, BodyEncodingKind kind) {
        capabilities().require(Capability.RAW_WIRE_EDIT);
        throw new SecurityException("Body encoding conversion unavailable");
    }

    default boolean canFormatShellAndLinks() { return false; }

    default String copyAsCurl(HttpService service, HttpMessage req) {
        throw new SecurityException("Shell command generation unavailable");
    }

    default String copyLinksInResponse(HttpMessage resp, String baseUrl) {
        throw new SecurityException("Link extraction unavailable");
    }

    default boolean canAddToSiteMap() { return false; }

    default void addToSiteMap(HttpService service, HttpMessage req, HttpMessage resp) {
        throw new SecurityException("Site map mutation unavailable");
    }
}
