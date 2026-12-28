package opensuite.ui.api;

import opensuite.core.Settings;

import java.awt.Component;
import java.util.List;
import java.util.Objects;

/**
 * Narrow service-independent host contract for canonical Dashboard presentation.
 *
 * <p>Explicitly separates {@link EvidenceProvenance#ARCHIVED_INVESTIGATION},
 * {@link EvidenceProvenance#SYNTHETIC_FIXTURE}, {@link EvidenceProvenance#SYNTHETIC_TRANSPORT},
 * {@link EvidenceProvenance#LAB_OBSERVATION},
 * and {@link EvidenceProvenance#LIVE_SCAN} records so archived leads and observed HTTP
 * exchanges are never misrepresented as live scan findings or fabricated progress.
 * All scanner and mutation controls fail closed by default with {@link SecurityException}.
 */
public interface DashboardHost {

    /** Explicit provenance class preventing conflation of archive, synthetic, lab, and live scan data. */
    enum EvidenceProvenance {
        ARCHIVED_INVESTIGATION("Historical archive · Read-only"),
        SYNTHETIC_FIXTURE("Synthetic fixture · Offline"),
        // A transport fixture can be idle, listening or in teardown. Its state is reported separately.
        SYNTHETIC_TRANSPORT("Synthetic fixture"),
        LAB_OBSERVATION("Laboratory session · Observed only"),
        LIVE_SCAN("Live scanner");

        private final String badge;
        EvidenceProvenance(String badge) { this.badge = badge; }
        public String badge() { return badge; }
        public boolean isSynthetic() {
            return this == SYNTHETIC_FIXTURE || this == SYNTHETIC_TRANSPORT;
        }
    }

    /** Run state of a Dashboard task card. */
    enum TaskState {
        RUNNING("Running"),
        PAUSED("Paused"),
        FINISHED("Finished"),
        UNAVAILABLE("Unavailable");

        private final String label;
        TaskState(String label) { this.label = label; }
        public String label() { return label; }
    }

    /** Filter category matching the canonical Dashboard filter chips. */
    enum TaskCategory {
        LIVE_TASK("Live task"),
        SCAN("Scan"),
        INTRUDER_ATTACK("Intruder attack"),
        ARCHIVE("Finished");

        private final String chip;
        TaskCategory(String chip) { this.chip = chip; }
        public String chip() { return chip; }
    }

    /** Immutable descriptor rendered by a canonical Dashboard task card. */
    record TaskDescriptor(
            String id,
            int number,
            String title,
            String description,
            String scope,
            String configuration,
            String taskTypeLabel,
            TaskState state,
            String stateLabel,
            TaskCategory category,
            EvidenceProvenance provenance,
            double progress,
            boolean indeterminate,
            boolean showCapturingToggle,
            boolean capturing,
            boolean showSeverityPills,
            int high,
            int medium,
            int low,
            int info,
            String footerText,
            String note,
            String caution,
            String cautionDetail,
            boolean canToggleState,
            boolean canOpenMenu,
            String componentName,
            String customCardKey) {
        public TaskDescriptor {
            Objects.requireNonNull(id, "id");
            title = title == null ? "" : title;
            description = description == null ? "" : description;
            scope = scope == null ? "" : scope;
            configuration = configuration == null ? "" : configuration;
            taskTypeLabel = taskTypeLabel == null ? "" : taskTypeLabel;
            state = state == null ? TaskState.PAUSED : state;
            stateLabel = stateLabel == null ? state.label() : stateLabel;
            category = category == null ? TaskCategory.LIVE_TASK : category;
            provenance = provenance == null ? EvidenceProvenance.LAB_OBSERVATION : provenance;
            footerText = footerText == null ? "" : footerText;
            note = note == null ? "" : note;
            caution = caution == null ? "" : caution;
            cautionDetail = cautionDetail == null ? "" : cautionDetail;
        }
    }

    /** Aligned label-value entry in Task configuration or Task progress / Session metrics. */
    record KeyValue(String label, String value) {}

    /** Structured row for the canonical Dashboard Event log table. */
    record EventRow(String time, String type, String source, String message) {}

    /** Data model for the left Summary card table. */
    record SummaryTableData(
            String heading,
            String iconKind,
            String actionLabel,
            String[] columns,
            int[] widths,
            List<Object[]> rows,
            List<String[]> issueBadges,
            String emptyTitle,
            String emptyText) {
        public SummaryTableData {
            heading = heading == null ? "" : heading;
            iconKind = iconKind == null ? "folder" : iconKind;
            columns = columns == null ? new String[0] : columns.clone();
            widths = widths == null ? new int[0] : widths.clone();
            rows = rows == null ? List.of() : List.copyOf(rows);
            issueBadges = issueBadges == null ? List.of() : List.copyOf(issueBadges);
        }
    }

    /** Complete immutable snapshot for rendering the selected task's detail workspace. */
    record TaskDetailSnapshot(
            TaskDescriptor task,
            SummaryTableData leftTable,
            String configHeading,
            String configActionLabel,
            List<KeyValue> configRows,
            boolean showCapturingRow,
            boolean capturing,
            String progressHeading,
            List<KeyValue> progressRows,
            String logHeading,
            String logText,
            List<EventRow> events,
            boolean summaryOnlyTabs,
            boolean showLiveCrawlTab,
            String customCardKey) {
        public TaskDetailSnapshot {
            configHeading = configHeading == null ? "Task configuration" : configHeading;
            configRows = configRows == null ? List.of() : List.copyOf(configRows);
            progressHeading = progressHeading == null ? "Task progress" : progressHeading;
            progressRows = progressRows == null ? List.of() : List.copyOf(progressRows);
            logHeading = logHeading == null ? "Task log" : logHeading;
            logText = logText == null ? "" : logText;
            events = events == null ? List.of() : List.copyOf(events);
        }
    }

    SettingsHost settingsHost();

    default Settings settings() { return settingsHost().settings(); }

    default CapabilitySet capabilities() { return settingsHost().capabilities(); }

    default String unavailableReason() { return "Unavailable in laboratory mode"; }

    /** Register a callback invoked when task list, observations, or findings update. */
    void onDashboardChanged(Runnable listener);

    /** Current task descriptors in display order (newest/pinned first). */
    List<TaskDescriptor> tasks();

    /** Detail projection for the currently selected task ID (or null if none selected). */
    TaskDetailSnapshot detailFor(String taskId);

    /** Optional multi-site selector entries for a task (empty unless multi-site scan). */
    default List<String> sitesFor(String taskId) { return List.of(); }

    default String selectedSite() { return null; }

    default void selectSite(String siteHost) {}

    // ---- Optional host-supplied sub-tabs & custom cards (null => disabled/absent) ----

    default Component auditItemsTab() { return null; }

    default Component issuesTab() { return null; }

    default Component loggerTab() { return null; }

    default Component auditLogTab() { return null; }

    default Component liveCrawlTab() { return null; }

    default Component summaryTopExtra() { return null; }

    default Component customCard(String key) { return null; }

    // ---- Capability queries (fail-closed defaults) ----

    default boolean canStartNewScan() { return capabilities().has(Capability.ACTIVE_SCAN); }

    default boolean canStartLiveTask() { return capabilities().has(Capability.ACTIVE_SCAN); }

    default boolean canPauseAllTasks() { return capabilities().has(Capability.ACTIVE_SCAN); }

    default boolean canOpenGlobalSettings() { return capabilities().has(Capability.ACTIVE_SCAN); }

    default boolean canOpenHelp() { return false; }

    default boolean canControlTask(String taskId) { return false; }

    default boolean canOpenTaskConfig(String taskId) { return false; }

    default boolean canOpenSummaryAction(String taskId) { return false; }

    /** Total before Issues filters, or -1 when this task has no Inventory view. */
    default int inventoryCount(String taskId) { return -1; }

    // ---- User-directed actions (fail closed by default) ----

    default void newScan() {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException(unavailableReason());
    }

    default void newLiveTask() {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException(unavailableReason());
    }

    default void pauseAllTasks() {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException(unavailableReason());
    }

    default void openGlobalSettings(Component anchor) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException(unavailableReason());
    }

    default void openHelp() {
        throw new SecurityException(unavailableReason());
    }

    default void toggleTaskState(String taskId) {
        capabilities().require(Capability.ACTIVE_SCAN);
        throw new SecurityException(unavailableReason());
    }

    default void openTaskConfig(String taskId, Component anchor) {
        throw new SecurityException(unavailableReason());
    }

    default void showTaskMenu(String taskId, Component anchor, int x, int y) {
        throw new SecurityException(unavailableReason());
    }

    default void onSummaryAction(String taskId) {
        throw new SecurityException(unavailableReason());
    }

    default void onInventoryAction(String taskId) {
        throw new SecurityException(unavailableReason());
    }

    default void onSummaryRowClicked(String taskId, int modelRow) {}

    default void onTaskSelected(String taskId) {}
}
