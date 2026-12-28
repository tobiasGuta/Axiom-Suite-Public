package opensuite.dashboard;

import com.sun.management.ThreadMXBean;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.DashboardView;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.DashboardHost.EvidenceProvenance;
import opensuite.ui.api.DashboardHost.KeyValue;
import opensuite.ui.api.DashboardHost.SummaryTableData;
import opensuite.ui.api.DashboardHost.TaskCategory;
import opensuite.ui.api.DashboardHost.TaskDescriptor;
import opensuite.ui.api.DashboardHost.TaskDetailSnapshot;
import opensuite.ui.api.DashboardHost.TaskState;
import opensuite.ui.api.SettingsHost;

import javax.swing.JTable;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.Component;
import java.lang.management.ManagementFactory;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Deterministic performance and correctness regression suite for PERF-06:
 * numeric Dashboard issue timestamp sorting (zero SimpleDateFormat.parse),
 * formatted renderer + search filter equivalence, and incremental TaskCard updates.
 */
public final class DashboardIssueSortPerformanceTest {

    public void run() {
        Harness.suite("Dashboard numeric issue sorting & incremental task cards (PERF-06)");

        Harness.test("500 and 5,000 issues sort with 0 string parses, >=90% lower allocation, and identical ordering", () -> {
            onEdt(() -> {
                ThreadMXBean tmx = (ThreadMXBean) ManagementFactory.getThreadMXBean();
                List<Issue> warm = makeIssues(200, 99L);
                runLegacySortBench(warm, tmx);
                runNumericSortBench(warm, tmx);

                for (int count : new int[] { 500, 5_000 }) {
                    List<Issue> issues = makeIssues(count, 10_000L + count);

                    SortResult legacy = runLegacySortBench(issues, tmx);
                    DashboardTool.IssueTableModel.STRING_PARSE_COUNT.set(0);
                    SortResult numeric = runNumericSortBench(issues, tmx);
                    int parseCount = DashboardTool.IssueTableModel.STRING_PARSE_COUNT.get();

                    double allocReduction = (legacy.allocBytes - numeric.allocBytes) / (double) legacy.allocBytes;
                    System.out.printf("    [PERF-06] %d issues sort: legacy=%.2f ms (%.3f MiB) -> numeric=%.2f ms (%.4f MiB), allocReduction=%.1f%%, parses=%d%n",
                            count,
                            legacy.elapsedMs, legacy.allocBytes / (1024.0 * 1024.0),
                            numeric.elapsedMs, numeric.allocBytes / (1024.0 * 1024.0),
                            allocReduction * 100.0, parseCount);

                    Expect.equal(parseCount, 0, "zero string-to-date parses during numeric sort (" + count + ")");
                    Expect.isTrue(allocReduction >= 0.90,
                            String.format("expected >=90%% lower sort allocation for %d issues, got %.1f%%",
                                    count, allocReduction * 100.0));
                    Expect.equal(numeric.ordered, legacy.ordered,
                            "exact identical issue ordering including same-second ties (" + count + ")");
                }
            });
        });

        Harness.test("Issues table renderer formats timestamps and text search matches displayed dates", () -> {
            SuiteContext ctx = new SuiteContext();
            HttpService svc = new HttpService("dash-sort.test", 443, true);
            long baseSec = 1_760_000_000_000L;
            Issue older = new Issue("Old issue", Issue.Severity.MEDIUM, Issue.Confidence.FIRM,
                    svc, "/old", "a", "", "", "", null, null);
            setIssueTime(older, baseSec - 3_600_000L);
            Issue tieA = new Issue("Same-second A", Issue.Severity.HIGH, Issue.Confidence.CERTAIN,
                    svc, "/tie-a", "b", "", "", "", null, null);
            setIssueTime(tieA, baseSec + 123L);
            Issue tieB = new Issue("Same-second B", Issue.Severity.LOW, Issue.Confidence.TENTATIVE,
                    svc, "/tie-b", "c", "", "", "", null, null);
            setIssueTime(tieB, baseSec + 789L);

            ctx.addIssue(older);
            ctx.addIssue(tieA);
            ctx.addIssue(tieB);

            onEdt(() -> {
                DashboardTool tool = new DashboardTool();
                tool.init(ctx);
                try {
                    JTable tbl = tool.issuesTable();
                    Expect.equal(tbl.getRowCount(), 3, "all 3 issues visible");

                    SimpleDateFormat expectedFmt = new SimpleDateFormat("HH:mm:ss d MMM yyyy");
                    String expectedTieStr = expectedFmt.format(new Date(baseSec));
                    String expectedOldStr = expectedFmt.format(new Date(baseSec - 3_600_000L));

                    // Verify rendered cell text at view row 0 matches formatted date
                    TableCellRenderer r0 = tbl.getCellRenderer(0, 0);
                    Component comp0 = tbl.prepareRenderer(r0, 0, 0);
                    String shown0 = ((javax.swing.JLabel) comp0).getText();
                    Expect.equal(shown0, expectedTieStr, "Time renderer displays exact formatted timestamp");

                    // Verify descending default sort placed tie cluster before older issue
                    Issue lastShown = tool.issuesModel().issueAt(tbl.convertRowIndexToModel(2));
                    Expect.isTrue(lastShown == older, "descending sort puts oldest issue last");

                    // Verify search filter matches formatted date string (HH:mm:ss)
                    String oldTimeToken = expectedOldStr.substring(0, 8);
                    tool.issuesSearchField().setText(oldTimeToken);
                    Expect.equal(tbl.getRowCount(), 1, "date-string search narrows to matching issue");
                    Expect.isTrue(tool.issuesModel().issueAt(tbl.convertRowIndexToModel(0)) == older,
                            "search matched rendered date of older issue");
                    tool.issuesSearchField().setText("");
                    Expect.equal(tbl.getRowCount(), 3, "clearing search restores all 3 issues");
                } finally {
                    tool.shutdown();
                }
            });
        });

        Harness.test("DashboardView updates TaskCards in place on progress changes and rebuilds on structural changes", () -> {
            AtomicReference<List<TaskDescriptor>> tasksRef = new AtomicReference<>();
            List<Runnable> listeners = new CopyOnWriteArrayList<>();

            TaskDescriptor t1 = task("t1", 1, "Crawl site", TaskState.RUNNING, 0.25, 1, 0, 0, 0, "10 requests");
            TaskDescriptor t2 = task("t2", 2, "Audit API", TaskState.RUNNING, 0.50, 0, 2, 1, 0, "20 requests");
            TaskDescriptor t3 = task("t3", 3, "Passive scan", TaskState.PAUSED, 0.0, 0, 0, 0, 3, "Paused");
            TaskDescriptor t4 = task("t4", 4, "Finished job", TaskState.FINISHED, 1.0, 0, 0, 0, 0, "Done");
            tasksRef.set(new ArrayList<>(List.of(t1, t2, t3, t4)));

            DashboardHost host = new DashboardHost() {
                final SettingsHost sh = SettingsHost.of(new opensuite.core.Settings(), CapabilitySet.all());
                @Override public SettingsHost settingsHost() { return sh; }
                @Override public void onDashboardChanged(Runnable listener) { if (listener != null) listeners.add(listener); }
                @Override public List<TaskDescriptor> tasks() { return tasksRef.get(); }
                @Override public TaskDetailSnapshot detailFor(String taskId) {
                    TaskDescriptor td = tasksRef.get().stream().filter(t -> t.id().equals(taskId)).findFirst().orElse(null);
                    if (td == null) return null;
                    return new TaskDetailSnapshot(td, new SummaryTableData("Summary", "folder", null,
                            new String[]{"Item"}, new int[]{100}, List.of(), List.of(), "Empty", ""),
                            "Config", null, List.of(), false, false, "Progress",
                            List.of(new KeyValue("Progress:", Math.round(td.progress() * 100) + "%")),
                            "Log", "", List.of(), false, false, null);
                }
            };

            onEdt(() -> {
                DashboardView view = new DashboardView(host);
                try {
                    List<DashboardView.TaskCard> initialCards = view.visibleTaskCards();
                    Expect.equal(initialCards.size(), 4, "4 initial task cards");

                    // Update only t2's progress and severity counts -> all 4 TaskCard instances must be reused in place!
                    TaskDescriptor t2Updated = task("t2", 2, "Audit API", TaskState.RUNNING, 0.85, 2, 5, 1, 0, "85 requests");
                    tasksRef.set(new ArrayList<>(List.of(t1, t2Updated, t3, t4)));
                    for (Runnable l : listeners) l.run();

                    List<DashboardView.TaskCard> afterProgress = view.visibleTaskCards();
                    Expect.equal(afterProgress.size(), 4, "still 4 cards");
                    for (int i = 0; i < 4; i++) {
                        Expect.isTrue(afterProgress.get(i) == initialCards.get(i),
                                "TaskCard #" + i + " updated in place without teardown");
                    }
                    Expect.equal(afterProgress.get(1).descriptor().progress(), 0.85, "card descriptor progress updated");
                    Expect.equal(afterProgress.get(1).descriptor().high(), 2, "card severity pill count updated");

                    // Adding a 5th task triggers rebuild cleanly
                    TaskDescriptor t5 = task("t5", 5, "New scan", TaskState.RUNNING, 0.10, 0, 0, 0, 0, "1 request");
                    tasksRef.set(new ArrayList<>(List.of(t1, t2Updated, t3, t4, t5)));
                    for (Runnable l : listeners) l.run();
                    Expect.equal(view.visibleTaskCards().size(), 5, "rebuild adds 5th card");

                    // Reordering tasks triggers rebuild in new order
                    List<DashboardView.TaskCard> beforeReorder = view.visibleTaskCards();
                    tasksRef.set(new ArrayList<>(List.of(t5, t1, t2Updated, t3, t4)));
                    for (Runnable l : listeners) l.run();
                    List<DashboardView.TaskCard> afterReorder = view.visibleTaskCards();
                    Expect.equal(afterReorder.get(0).descriptor().id(), "t5", "reordered task first");
                    Expect.isTrue(afterReorder.get(0) != beforeReorder.get(4), "reorder rebuilt card list");
                } finally {
                    view.shutdown();
                }
            });
        });
    }

    private static TaskDescriptor task(String id, int num, String title, TaskState state, double progress,
                                       int high, int medium, int low, int info, String footer) {
        return new TaskDescriptor(id, num, title, "Description for " + title, "https://example.test",
                "Default", "Scan", state, state.label(), TaskCategory.SCAN, EvidenceProvenance.LIVE_SCAN,
                progress, false, false, false, true, high, medium, low, info, footer, "", "", "", true, false, null, null);
    }

    private static SortResult runLegacySortBench(List<Issue> issues, ThreadMXBean tmx) {
        LegacyIssueModel model = new LegacyIssueModel(issues);
        TableRowSorter<LegacyIssueModel> sorter = new TableRowSorter<>(model);
        sorter.setComparator(0, (x, y) -> Long.compare(legacyMoment(x), legacyMoment(y)));
        long startAlloc = tmx.getCurrentThreadAllocatedBytes();
        long startNs = System.nanoTime();
        sorter.setSortKeys(List.of(new RowSorter.SortKey(0, SortOrder.DESCENDING)));
        long elapsedNs = System.nanoTime() - startNs;
        long alloc = tmx.getCurrentThreadAllocatedBytes() - startAlloc;

        List<Issue> ordered = new ArrayList<>(issues.size());
        for (int vr = 0; vr < sorter.getViewRowCount(); vr++) {
            ordered.add(issues.get(sorter.convertRowIndexToModel(vr)));
        }
        return new SortResult(elapsedNs / 1_000_000.0, alloc, ordered);
    }

    private static SortResult runNumericSortBench(List<Issue> issues, ThreadMXBean tmx) {
        DashboardTool.IssueTableModel model = new DashboardTool.IssueTableModel(
                new String[]{"Time", "Source", "Issue type", "Host", "Path", "Insertion point", "Severity", "Confidence", "Comment"});
        model.setIssues(issues);
        TableRowSorter<DashboardTool.IssueTableModel> sorter = new TableRowSorter<>(model);
        sorter.setComparator(0, (x, y) -> Long.compare(
                DashboardTool.IssueTableModel.moment(x), DashboardTool.IssueTableModel.moment(y)));
        long startAlloc = tmx.getCurrentThreadAllocatedBytes();
        long startNs = System.nanoTime();
        sorter.setSortKeys(List.of(new RowSorter.SortKey(0, SortOrder.DESCENDING)));
        long elapsedNs = System.nanoTime() - startNs;
        long alloc = tmx.getCurrentThreadAllocatedBytes() - startAlloc;

        List<Issue> ordered = new ArrayList<>(issues.size());
        for (int vr = 0; vr < sorter.getViewRowCount(); vr++) {
            ordered.add(model.issueAt(sorter.convertRowIndexToModel(vr)));
        }
        return new SortResult(elapsedNs / 1_000_000.0, alloc, ordered);
    }

    private static long legacyMoment(Object cell) {
        try {
            return new SimpleDateFormat("HH:mm:ss d MMM yyyy").parse(String.valueOf(cell)).getTime();
        } catch (ParseException e) {
            return 0L;
        }
    }

    private static final class LegacyIssueModel extends AbstractTableModel {
        private final List<Issue> rows;
        private final SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss d MMM yyyy");
        LegacyIssueModel(List<Issue> rows) { this.rows = rows; }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return 9; }
        @Override public Object getValueAt(int r, int c) {
            Issue i = rows.get(r);
            return c == 0 ? fmt.format(new Date(i.time())) : i.title();
        }
    }

    private static List<Issue> makeIssues(int count, long seed) {
        Random rnd = new Random(seed);
        HttpService svc = new HttpService("issues.example.test", 443, true);
        long base = 1_760_000_000_000L;
        List<Issue> out = new ArrayList<>(count);
        Issue.Severity[] sevs = Issue.Severity.values();
        for (int i = 0; i < count; i++) {
            Issue.Severity sev = sevs[i % sevs.length];
            Issue is = new Issue("Issue #" + i, sev, Issue.Confidence.CERTAIN,
                    svc, "/endpoint/" + (i % 50), "p" + (i % 7), "", "", "", null, null);
            // Mix randomized timestamps with frequent same-second clusters
            long t = (i % 4 == 0)
                    ? base + (rnd.nextInt(25) * 1000L) + rnd.nextInt(999)
                    : base + (rnd.nextInt(86_400) * 1000L) + rnd.nextInt(999);
            setIssueTime(is, t);
            out.add(is);
        }
        return out;
    }

    private static void setIssueTime(Issue issue, long timeMillis) {
        try {
            java.lang.reflect.Field f = Issue.class.getDeclaredField("time");
            f.setAccessible(true);
            f.setLong(issue, timeMillis);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private record SortResult(double elapsedMs, long allocBytes, List<Issue> ordered) {}

    private static void onEdt(Runnable task) {
        if (SwingUtilities.isEventDispatchThread()) {
            task.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(task);
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException re) throw re;
            if (cause instanceof Error err) throw err;
            throw new AssertionError(cause);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }
}
