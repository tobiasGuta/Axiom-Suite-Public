package opensuite.ui.api;

import opensuite.core.Settings;

import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JMenu;
import java.awt.Component;
import java.awt.Window;
import java.util.List;
import java.util.Objects;

/**
 * Narrow, service-independent host contract for the canonical {@code WorkbenchShell}.
 *
 * <p>Desktop, offline preview, and restricted disposable laboratory modes share one
 * native Swing shell implementation through this contract. Every privileged shell
 * action (browser launch, command palette, search, event log, issues drawer,
 * settings) is explicitly capability-gated and fails closed with
 * {@link SecurityException} when unavailable.
 */
public interface WorkbenchHost {

    enum ExecutionProfile {
        OFFLINE_PREVIEW("Offline preview"),
        DISPOSABLE_LAB("Disposable restricted laboratory"),
        V1_DESKTOP("V1 Hardened Desktop"),
        DESKTOP("Desktop");

        private final String label;

        ExecutionProfile(String label) {
            this.label = label;
        }

        public String label() { return label; }
    }

    /** Immutable descriptor for one top-level horizontal tool tab in the canonical 9-tool strip. */
    record ToolDescriptor(
            String id,
            String title,
            boolean enabled,
            String unavailableReason,
            JComponent component) {

        public ToolDescriptor {
            id = Objects.requireNonNull(id, "id");
            title = Objects.requireNonNull(title, "title");
            unavailableReason = unavailableReason == null ? "" : unavailableReason;
        }
    }

    /** Truthful resource telemetry snapshot distinguishing JVM heap from process/host memory. */
    record TelemetrySnapshot(
            String statusText,
            String memoryLabel,
            double memoryFraction,
            String memoryTooltip,
            boolean showMemoryMeter) {

        public TelemetrySnapshot {
            statusText = statusText == null ? " " : statusText;
            memoryLabel = memoryLabel == null ? "" : memoryLabel;
            memoryFraction = Double.isNaN(memoryFraction) ? 0.0 : Math.max(0.0, Math.min(1.0, memoryFraction));
            memoryTooltip = memoryTooltip == null ? "" : memoryTooltip;
        }
    }

    SettingsHost settingsHost();

    default Settings settings() { return settingsHost().settings(); }

    default CapabilitySet capabilities() { return settingsHost().capabilities(); }

    default String unavailableReason() { return "Unavailable in this execution profile"; }

    SettingsDialogHost settingsDialogHost();

    ExecutionProfile executionProfile();

    default String applicationBrand() { return "Axiom Suite"; }

    String windowTitle();

    default String sessionSummary() { return ""; }

    List<ToolDescriptor> tools();

    default boolean mergeTitleBar() {
        return settings().getBool("ui.mergeTitleBar", !opensuite.core.Os.MAC);
    }

    default List<String> titleActionOrder() {
        String order = settings().get("ui.titleActions", "");
        if (order == null || order.isEmpty()) {
            return List.of("Open browser", "Open command palette");
        }
        return java.util.Arrays.asList(order.split("\\|"));
    }

    // ---- Capability gates (fail-closed defaults) ----

    default boolean canOpenSettings() { return capabilities().has(Capability.APPEARANCE_SETTINGS); }

    default boolean canOpenBrowser() { return capabilities().has(Capability.EMBEDDED_BROWSER); }

    default boolean canOpenCommandPalette() { return capabilities().has(Capability.CONSOLE_LOG); }

    default boolean canOpenSearch() { return capabilities().has(Capability.PROJECT_PERSISTENCE); }

    default boolean canViewEventLog() { return false; }

    default boolean canViewAllIssues() { return false; }

    default boolean showEndSessionAction() { return false; }

    default String endSessionLabel() { return "End session"; }

    // ---- Fail-closed user-directed actions ----

    default void openSettings(Window owner, String initialPath) {
        capabilities().require(Capability.APPEARANCE_SETTINGS);
        throw new SecurityException(unavailableReason());
    }

    default void openBrowser(Window owner) {
        capabilities().require(Capability.EMBEDDED_BROWSER);
        throw new SecurityException(unavailableReason());
    }

    default void openCommandPalette(Component anchor) {
        capabilities().require(Capability.CONSOLE_LOG);
        throw new SecurityException(unavailableReason());
    }

    default void openSearch(Window owner) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException(unavailableReason());
    }

    default JComponent eventLogPanel() {
        throw new SecurityException(unavailableReason());
    }

    default String eventLogTooltip() { return unavailableReason(); }

    default JComponent allIssuesPanel() {
        throw new SecurityException(unavailableReason());
    }

    default String allIssuesTooltip() { return unavailableReason(); }

    default void requestClose() {}

    default void populateBrandMenu(JMenu brandMenu) {}

    default List<JMenu> extraMenus() { return List.of(); }

    default TelemetrySnapshot readTelemetry() {
        Runtime vm = Runtime.getRuntime();
        long max = vm.maxMemory();
        long used = vm.totalMemory() - vm.freeMemory();
        double frac = max <= 0 ? 0.0 : (double) used / max;
        String label = "JVM heap: " + (used >> 20) + " / " + (max >> 20) + " MiB";
        return new TelemetrySnapshot(" ", label, frac, label, true);
    }

    default void onTelemetryChanged(Runnable listener) {}

    default void installAdditionalHotkeys(JFrame frame) {}
}
