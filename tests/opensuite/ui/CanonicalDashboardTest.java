package opensuite.ui;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.dashboard.DashboardTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.DashboardHost.EventRow;
import opensuite.ui.api.DashboardHost.EvidenceProvenance;
import opensuite.ui.api.DashboardHost.KeyValue;
import opensuite.ui.api.DashboardHost.SummaryTableData;
import opensuite.ui.api.DashboardHost.TaskCategory;
import opensuite.ui.api.DashboardHost.TaskDescriptor;
import opensuite.ui.api.DashboardHost.TaskDetailSnapshot;
import opensuite.ui.api.DashboardHost.TaskState;
import opensuite.ui.api.SettingsHost;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.awt.event.ActionListener;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Verifies canonical Dashboard shared class identity, explicit four-way provenance
 * separation (archived investigation, synthetic fixture, lab observation, live scan),
 * zero fabricated scanner findings/severity/progress, task filtering & live theme
 * continuity, and fail-closed enforcement on disabled scanner controls.
 */
public final class CanonicalDashboardTest {

    private static final class RestrictedLabDashboardHost implements DashboardHost {
        final Settings settings = new Settings();
        final SettingsHost settingsHost = SettingsHost.of(settings, CapabilitySet.laboratory());
        final List<Runnable> listeners = new CopyOnWriteArrayList<>();

        @Override public SettingsHost settingsHost() { return settingsHost; }
        @Override public void onDashboardChanged(Runnable listener) { if (listener != null) listeners.add(listener); }

        @Override public List<TaskDescriptor> tasks() {
            return List.of(
                    new TaskDescriptor("lab-proxy", 1, "Proxy HTTP history",
                            "Observed exchanges on http://127.0.0.1:48171",
                            "http://127.0.0.1:48171", "Allowlisted GET/HEAD", "Laboratory proxy",
                            TaskState.PAUSED, "Offline · No listener",
                            TaskCategory.LIVE_TASK, EvidenceProvenance.LAB_OBSERVATION,
                            -1.0, false, false, false, false, 0, 0, 0, 0,
                            "2 exchanges · 2 observed paths",
                            "", "", "", false, false, null, null),
                    new TaskDescriptor("syn-fixture", 2, "Synthetic rehearsal",
                            "Deterministic offline fixture data",
                            "http://127.0.0.1:48171", "Fixture only", "Synthetic fixture",
                            TaskState.FINISHED, "Finished",
                            TaskCategory.LIVE_TASK, EvidenceProvenance.SYNTHETIC_FIXTURE,
                            -1.0, false, false, false, false, 0, 0, 0, 0,
                            "2 synthetic exchanges",
                            "", "", "", false, false, null, null),
                    new TaskDescriptor("lab-archive", 0, "Offline investigation",
                            "Historical archive reader excluded from restricted runtime",
                            "Unavailable", "InvestigationArchive excluded", "Archived investigation",
                            TaskState.UNAVAILABLE, "Unavailable · Archive excluded",
                            TaskCategory.ARCHIVE, EvidenceProvenance.ARCHIVED_INVESTIGATION,
                            -1.0, false, false, false, false, 0, 0, 0, 0,
                            "8 runtime boundaries enforced",
                            "", "", "", false, false, null, null));
        }

        @Override public TaskDetailSnapshot detailFor(String taskId) {
            TaskDescriptor td = tasks().stream().filter(t -> t.id().equals(taskId)).findFirst().orElse(tasks().get(0));
            List<Object[]> tableRows = "lab-archive".equals(td.id())
                    ? List.<Object[]>of(new Object[]{"Archive", "Unavailable", "Excluded", "0"})
                    : List.<Object[]>of(new Object[]{1, "GET", "/catalog", 200});
            SummaryTableData tbl = new SummaryTableData(
                    "lab-archive".equals(td.id()) ? "Session boundaries" : "Recent exchanges",
                    "folder", null,
                    new String[]{"#", "Method", "URL", "Status"},
                    new int[]{40, 70, 180, 70},
                    tableRows,
                    List.of(), "No items", "No rows");
            return new TaskDetailSnapshot(
                    td, tbl, "Task configuration", null,
                    List.of(new KeyValue("Origin:", "http://127.0.0.1:48171"),
                            new KeyValue("Provenance:", td.provenance().badge())),
                    false, false, "Session metrics",
                    List.of(new KeyValue("Confirmed findings:", "0 (scanning excluded)")),
                    "Session log", "> Observed only; no findings fabricated.\n",
                    List.of(new EventRow("Session", "Info", "Policy", "Bounded offline state")),
                    false, false, null);
        }
    }

    private static <T> List<T> findAll(Component root, Class<T> type) {
        List<T> out = new ArrayList<>();
        collect(root, type, out);
        return out;
    }

    private static <T> void collect(Component c, Class<T> type, List<T> out) {
        if (type.isInstance(c)) out.add(type.cast(c));
        if (c instanceof Container cont) {
            for (Component child : cont.getComponents()) collect(child, type, out);
        }
    }

    private static JButton findNamedButton(Component root, String name) {
        for (JButton b : findAll(root, JButton.class)) {
            if (name.equals(b.getName())) return b;
        }
        return null;
    }

    private static void expectSecurity(Runnable action, String what) {
        try {
            action.run();
            throw new AssertionError("expected SecurityException for " + what);
        } catch (SecurityException expected) {
        }
    }

    public void run() {
        Harness.suite("canonical Dashboard identity, provenance separation, and capability gates");

        Harness.test("desktop DashboardTool and restricted DashboardView instantiate shared canonical classes", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                SwingUtilities.invokeAndWait(() -> {
                    DashboardTool desktopTool = new DashboardTool();
                    desktopTool.init(ctx);
                    JComponent desktopPanel = desktopTool.tabs()[0].component();

                    DashboardView labView = new DashboardView(new RestrictedLabDashboardHost());
                    try {
                        Expect.isTrue(desktopTool.canonicalView() != null, "desktop DashboardTool creates canonicalView");
                        Expect.isTrue(desktopTool.canonicalView().getClass() == DashboardView.class,
                                "desktop canonicalView is DashboardView");
                        Expect.isTrue(labView.getClass() == desktopTool.canonicalView().getClass(),
                                "same DashboardView class across desktop and laboratory modes");

                        List<DashboardView.TaskCard> deskCards = desktopTool.canonicalView().visibleTaskCards();
                        List<DashboardView.TaskCard> labCards = labView.visibleTaskCards();
                        Expect.isTrue(deskCards.size() >= 2 && labCards.size() == 3,
                                "both modes render canonical TaskCards (desk=" + deskCards.size() + ", lab=" + labCards.size() + ")");
                        Expect.isTrue(deskCards.get(0).getClass() == labCards.get(0).getClass(),
                                "shared DashboardView.TaskCard class across modes");
                        Expect.isTrue(desktopPanel != null && findAll(desktopPanel, DashboardView.class).size() == 1,
                                "desktop DashboardTool mounts canonical DashboardView");
                    } finally {
                        labView.shutdown();
                        desktopTool.shutdown();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("four-way provenance separation, zero fabricated findings/severity, filtering and live theme continuity", () -> {
            RestrictedLabDashboardHost host = new RestrictedLabDashboardHost();
            try {
                SwingUtilities.invokeAndWait(() -> {
                    DashboardView view = new DashboardView(host);
                    try {
                        Expect.equal(view.visibleTaskCards().size(), 3, "all 3 provenance-tagged tasks visible");

                        // Verify distinct provenance enums and non-empty distinct badges.
                        Expect.isTrue(!EvidenceProvenance.ARCHIVED_INVESTIGATION.badge().equals(EvidenceProvenance.LAB_OBSERVATION.badge()),
                                "archive and lab observation badges are distinct");
                        Expect.isTrue(!EvidenceProvenance.SYNTHETIC_FIXTURE.badge().equals(EvidenceProvenance.LIVE_SCAN.badge()),
                                "synthetic and live scan badges are distinct");

                        // Verify lab observation card never shows fabricated severity pills or progress bars.
                        DashboardView.TaskCard proxyCard = view.visibleTaskCards().get(0);
                        Expect.isTrue(!proxyCard.descriptor().showSeverityPills(), "lab task has no severity pills");
                        Expect.isTrue(proxyCard.descriptor().progress() < 0 && !proxyCard.descriptor().indeterminate(),
                                "lab task has no fabricated scan progress");
                        Expect.equal(view.provenanceLabel().getText(), EvidenceProvenance.LAB_OBSERVATION.badge(),
                                "header displays lab observation provenance badge");

                        // Switch to archived investigation task — explicitly separated and marked UNAVAILABLE.
                        view.selectTask("lab-archive");
                        Expect.equal(view.selectedTaskId(), "lab-archive", "archive task selected");
                        Expect.equal(view.provenanceLabel().getText(), EvidenceProvenance.ARCHIVED_INVESTIGATION.badge(),
                                "header switches to archived investigation provenance");
                        Expect.equal(view.summaryTable().getValueAt(0, 1), "Unavailable",
                                "archive task shows boundary table, not live HTTP exchanges");

                        // Search filters cards cleanly.
                        view.taskSearchField().setText("Synthetic");
                        Expect.equal(view.visibleTaskCards().size(), 1, "search narrows to matching task");
                        Expect.equal(view.visibleTaskCards().get(0).descriptor().id(), "syn-fixture",
                                "matching synthetic task selected");
                        Expect.equal(view.provenanceLabel().getText(), EvidenceProvenance.SYNTHETIC_FIXTURE.badge(),
                                "header shows synthetic fixture provenance");

                        // Live theme switch across Light, Dark, Slate Teal preserves search, selection, and table rows.
                        for (ThemeProfile p : new ThemeProfile[]{ ThemeProfile.light(), ThemeProfile.dark(), ThemeProfile.slateTeal() }) {
                            ThemeManager.apply(p, host.settings);
                            Expect.equal(view.taskSearchField().getText(), "Synthetic",
                                    "search preserved across " + p.id());
                            Expect.equal(view.selectedTaskId(), "syn-fixture",
                                    "selected task preserved across " + p.id());
                            Expect.equal(view.summaryTable().getRowCount(), 1,
                                    "summary table rows preserved across " + p.id());
                        }
                        view.taskSearchField().setText("");
                        Expect.equal(view.visibleTaskCards().size(), 3, "clearing search restores all tasks");
                    } finally {
                        view.shutdown();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });

        Harness.test("restricted Dashboard scanner controls and host actions fail closed independently of UI state", () -> {
            RestrictedLabDashboardHost host = new RestrictedLabDashboardHost();
            try {
                SwingUtilities.invokeAndWait(() -> {
                    DashboardView view = new DashboardView(host);
                    try {
                        Expect.isTrue(!view.newScanButton().isEnabled(), "New scan disabled in restricted mode");
                        Expect.isTrue(!view.newLiveTaskButton().isEnabled(), "New live task disabled in restricted mode");
                        Expect.isTrue(!view.pauseAllButton().isEnabled(), "Pause all disabled in restricted mode");
                        Expect.isTrue(!view.globalSettingsButton().isEnabled(), "Global settings disabled in restricted mode");
                        Expect.isTrue(!view.playPauseButton().isEnabled(), "Play/pause disabled in restricted mode");
                        Expect.isTrue(!view.taskSettingsButton().isEnabled(), "Task settings disabled in restricted mode");

                        for (ActionListener al : view.newScanButton().getActionListeners()) {
                            expectSecurity(() -> al.actionPerformed(null), "direct New scan listener fails closed");
                        }
                        for (ActionListener al : view.newLiveTaskButton().getActionListeners()) {
                            expectSecurity(() -> al.actionPerformed(null), "direct New live task listener fails closed");
                        }

                        JTabbedPane tabs = view.taskTabs();
                        Expect.isTrue(tabs.isEnabledAt(tabs.indexOfTab("Summary")), "Summary enabled");
                        Expect.isTrue(tabs.isEnabledAt(tabs.indexOfTab("Event log")), "Event log enabled");
                        for (String blocked : new String[]{ "Audit items", "Issues", "Logger", "Audit log" }) {
                            int idx = tabs.indexOfTab(blocked);
                            Expect.isTrue(idx >= 0 && !tabs.isEnabledAt(idx), blocked + " tab visibly disabled");
                        }

                        // Direct DashboardHost denied operations throw SecurityException.
                        expectSecurity(host::newScan, "newScan denied");
                        expectSecurity(host::newLiveTask, "newLiveTask denied");
                        expectSecurity(host::pauseAllTasks, "pauseAllTasks denied");
                        expectSecurity(() -> host.openGlobalSettings(view), "openGlobalSettings denied");
                        expectSecurity(host::openHelp, "openHelp denied");
                        expectSecurity(() -> host.toggleTaskState("lab-proxy"), "toggleTaskState denied");
                        expectSecurity(() -> host.openTaskConfig("lab-proxy", view), "openTaskConfig denied");
                        expectSecurity(() -> host.showTaskMenu("lab-proxy", view, 0, 0), "showTaskMenu denied");
                        expectSecurity(() -> host.onSummaryAction("lab-archive"), "onSummaryAction denied");
                    } finally {
                        view.shutdown();
                    }
                });
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError(e.getCause() != null ? e.getCause() : e);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    public static void main(String[] args) {
        Theme.install();
        new CanonicalDashboardTest().run();
        System.exit(Harness.report());
    }
}
