package opensuite.ui.api;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;

import javax.swing.JComponent;
import javax.swing.JPopupMenu;
import java.awt.Component;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Narrow service-independent host contract for canonical Repeater presentation.
 *
 * <p>All privileged operations fail closed by default with {@link SecurityException}
 * so unavailable controls remain denied independently of Swing enabled states.
 * Asynchronous sends carry an immutable {@link SendToken} binding each operation to
 * its tab identity, request revision, operation ID, originating exchange ID, and
 * project/session epoch.
 */
public interface RepeaterHost {

    /** Stable correlation identity for a single Repeater send operation. */
    record SendToken(
            String tabId,
            long revisionId,
            long operationId,
            long sessionEpoch,
            String originatingExchangeId) {
        public SendToken {
            Objects.requireNonNull(tabId, "tabId");
        }
    }

    /** Immutable snapshot of a user-initiated manual send request. */
    record SendRequest(
            SendToken token,
            HttpService service,
            String method,
            String path,
            byte[] requestBytes,
            String protocol) {
        public SendRequest {
            Objects.requireNonNull(token, "token");
            requestBytes = requestBytes == null ? new byte[0] : requestBytes.clone();
        }

        @Override
        public byte[] requestBytes() {
            return requestBytes.clone();
        }
    }

    /** Correlated outcome delivered back to the originating Repeater tab. */
    record SendOutcome(
            SendToken token,
            boolean ok,
            boolean cancelled,
            String statusText,
            HttpMessage response,
            HttpExchange exchange,
            String protocolUsed,
            long elapsedMillis,
            int redirectsFollowed,
            String note) {
        public SendOutcome {
            Objects.requireNonNull(token, "token");
            statusText = statusText == null ? "" : statusText;
            protocolUsed = protocolUsed == null ? "" : protocolUsed;
            note = note == null ? "" : note;
        }
    }

    /** Handle returned by {@link #send(SendRequest, Consumer)} allowing explicit cancellation. */
    interface CancelHandle {
        void cancel();
        boolean cancelled();
    }

    SettingsHost settingsHost();

    EditorHost editorHost();

    default Settings settings() { return settingsHost().settings(); }

    default CapabilitySet capabilities() { return settingsHost().capabilities(); }

    default String unavailableReason() { return "Unavailable in laboratory mode"; }

    // ---- Session / project ownership ----

    /** Monotonic epoch incremented on project switches, closes, or session teardown. */
    default long sessionEpoch() { return 0L; }

    /** True while the runtime session is authorized and active for manual sends. */
    default boolean sessionActive() { return false; }

    /** True during project restore/transition when sends and callbacks must be ignored. */
    default boolean isTransitionBlocked() { return false; }

    /** Register a listener notified when session activity or project epoch changes. */
    default void onSessionChanged(Runnable listener) {}

    // ---- Capability flags (fail-closed defaults) ----

    default boolean canSend() {
        return capabilities().has(Capability.MANUAL_REPEATER) && sessionActive() && !isTransitionBlocked();
    }

    default boolean canEditRawRequest() {
        return capabilities().has(Capability.RAW_WIRE_EDIT);
    }

    default boolean canEditTarget() {
        return capabilities().has(Capability.RAW_WIRE_EDIT);
    }

    default boolean canCreateTab() {
        return capabilities().has(Capability.MANUAL_REPEATER);
    }

    default boolean canCreateWebSocketTab() { return false; }

    default boolean canManageGroups() { return false; }

    default boolean canGroupSend() { return false; }

    default boolean canConfigureTabSettings() { return false; }

    default boolean canSwitchProtocol() { return false; }

    default boolean canSaveHistory() { return false; }

    default boolean canOpenDocs() { return false; }

    // ---- Bounded laboratory policy composition ----

    /** Allowed methods when raw wire editing is disabled (empty when raw editing is enabled). */
    default List<String> allowedMethods() { return List.of(); }

    /** Allowed exact paths when raw wire editing is disabled. */
    default List<String> allowedPaths() { return List.of(); }

    /** Fixed authorized target service when target editing is disabled, or null. */
    default HttpService fixedTarget() { return null; }

    /** Initial protocol label displayed in the canonical toolbar chip. */
    default String defaultProtocolLabel() { return "HTTP/1"; }

    /** Available protocol choices when {@link #canSwitchProtocol()} is true. */
    default List<String> availableProtocols() { return List.of("HTTP/1"); }

    /** Bounded request composition for policy-restricted modes (e.g. GET/HEAD allowlist). */
    default byte[] composeBoundedRequest(String method, String path) {
        throw new SecurityException(unavailableReason());
    }

    /** Validates whether a handed-off method/path is authorized in this runtime mode. */
    default boolean permitsHandoff(HttpService svc, String method, String path) {
        return capabilities().has(Capability.MANUAL_REPEATER);
    }

    // ---- Bounded UI state limits ----

    /** Maximum open tabs retained simultaneously (prevents unbounded UI heap growth). */
    default int maxTabs() { return 64; }

    /** Maximum history entries kept per tab. */
    default int maxHistoryPerTab() { return 12; }

    /** Maximum aggregate bytes retained across all Repeater tab histories & closed-tab stack. */
    default int maxRetainedBytes() { return 16 * 1024 * 1024; }

    // ---- User-directed actions (all fail closed by default) ----

    default CancelHandle send(SendRequest request, Consumer<SendOutcome> completion) {
        capabilities().require(Capability.MANUAL_REPEATER);
        throw new SecurityException(unavailableReason());
    }

    default void configureTarget(Component anchor, HttpService current, byte[] currentReqBytes, Consumer<HttpService> onUpdate) {
        capabilities().require(Capability.RAW_WIRE_EDIT);
        throw new SecurityException(unavailableReason());
    }

    default JPopupMenu buildTabSettingsMenu(String tabId) {
        throw new SecurityException(unavailableReason());
    }

    default void createWebSocketTab() {
        throw new SecurityException(unavailableReason());
    }

    default void createTabGroup(Component anchor, String seedTabId) {
        throw new SecurityException(unavailableReason());
    }

    default void sendAllTabs(boolean parallel) {
        throw new SecurityException(unavailableReason());
    }

    default void saveHistory(Component anchor, List<byte[][]> exchanges) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException(unavailableReason());
    }

    default void openDocs(Component anchor) {
        throw new SecurityException(unavailableReason());
    }

    default void installTabHotkeys(JComponent tabComponent, Runnable onSend) {}
}
