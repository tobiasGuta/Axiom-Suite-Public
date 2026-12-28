package opensuite.dashboard;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.MessageStore;
import opensuite.core.ScanTask;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.ui.DashboardView;
import opensuite.ui.Glyphs;
import opensuite.ui.MessageEditor;
import opensuite.ui.PreviewMode;
import opensuite.ui.Theme;
import opensuite.ui.Ui;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * The suite dashboard: desktop adapter over canonical {@link DashboardView}
 * owning the desktop scanning engine, archived investigation view, and scan sub-tabs.
 */
public class DashboardTool implements ToolModule {

    private static Color finishedGreen() { return Theme.OK; }

    private SuiteContext ctx;
    private final JPanel root = new JPanel(new BorderLayout());
    private DashboardView dashboardView;
    private final java.util.List<Runnable> dashboardListeners = new java.util.concurrent.CopyOnWriteArrayList<>();

    // Tasks whose finish has already triggered a project save.
    private final java.util.Set<ScanTask> savedOnFinish =
            java.util.Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    private ScanTask selected;

    // Background scan threads report progress, issues and log lines far faster
    // than the UI needs to redraw. These coalescers collapse each storm into at
    // most one refresh per interval so the event-dispatch thread never floods.
    private final opensuite.ui.Coalescer tasksRefresh  = new opensuite.ui.Coalescer(200, this::rebuildTasks);
    private final opensuite.ui.Coalescer issuesRefresh = new opensuite.ui.Coalescer(200, this::onIssuesChanged);
    private final opensuite.ui.Coalescer logRefresh     = new opensuite.ui.Coalescer(200, this::flushScanLog);
    private final java.util.Queue<LogEntry> logAddQueue = new java.util.concurrent.ConcurrentLinkedQueue<>();
    private volatile boolean logHasUpdates;

    // ---- desktop-only sub-tabs & models hosted inside canonical DashboardView ----
    private JFrame detachedFrame;
    private ScanTask detachedTask;
    private Component desktopAuditItemsTab;
    private Component desktopIssuesTab;
    private Component desktopLoggerTab;
    private Component desktopAuditLogTab;
    private Component desktopDetachedCard;
    private final CrawlGraph crawlGraph = new CrawlGraph();
    private final AuditItemsModel auditItemsModel = new AuditItemsModel();
    private final SitesModel sitesModel = new SitesModel();
    private JPanel sitesCard;
    private JTable sitesTable;
    private JScrollPane sitesScroll;
    private String siteFilter;
    private javax.swing.table.TableRowSorter<AuditItemsModel> auditItemsSorter;
    private javax.swing.table.TableRowSorter<ScanLogModel> taskLogSorter;
    private String auditItemsSearch = "";
    private JTable auditItemsTable;
    private MessageEditor auditBaseRequest;
    private final java.util.Map<ScanTask, LiveTaskDialog.Result> liveTaskSettings = new IdentityHashMap<>();
    private final ScanLogModel scanLogModel = new ScanLogModel();
    private final IssueTableModel summaryModel =
            new IssueTableModel(new String[]{"Issue type", "Host", "Time"});
    private final IssueTableModel issuesModel =
            new IssueTableModel(new String[]{"Time", "Source", "Issue type", "Host", "Path",
                    "Insertion point", "Severity", "Confidence", "Comment"});
    private JTable issuesTable;
    private static final java.util.Set<String> REVIEW_KINDS = java.util.Set.of("FINDING", "LEAD", "HYGIENE");
    private final Map<String, JToggleButton> issueViews = new java.util.LinkedHashMap<>();
    private final java.util.Set<String> kinds = new java.util.HashSet<>(REVIEW_KINDS);

    private JTextField issuesSearchField;
    private final AuditLogModel auditLogModel = new AuditLogModel();
    private JTable auditLogTable;

    private JEditorPane issueDetail;
    private MessageEditor issueRequest;
    private MessageEditor issueResponse;
    private JTabbedPane issueTabs;
    private Issue selectedIssue;
    private JButton inspectExchangeBtn;

    private final java.util.List<MessageEditor> editors = new java.util.ArrayList<>();

    private MessageEditor newEditor(int kind) {
        MessageEditor m = new MessageEditor(ctx, kind, false);
        editors.add(m);
        return m;
    }

    public DashboardTool() {
    }

    /** Returns the canonical shared {@link DashboardView} owned by this desktop tool. */
    public DashboardView canonicalView() {
        ensureView();
        return dashboardView;
    }

    private void ensureView() {
        if (dashboardView != null) return;
        desktopAuditItemsTab = buildAuditItemsTab();
        desktopIssuesTab = buildIssuesTab();
        desktopLoggerTab = buildTaskLoggerTab();
        desktopAuditLogTab = buildAuditLogTab();
        desktopDetachedCard = buildDetachedCard();
        sitesCard = buildSitesCard();
        dashboardView = new DashboardView(new DesktopDashboardHost());
        root.removeAll();
        root.add(dashboardView, BorderLayout.CENTER);
        root.revalidate();
    }

    // ----------------------------------------------------------------- module

    @Override public String name() { return "dashboard"; }

    @Override public boolean alwaysTabbed() { return false; }

    @Override public Tab[] tabs() {
        ensureView();
        return new Tab[]{ new Tab("dashboard", root) };
    }

    private ScanTask liveAudit;
    private int liveInventoryCount;
    /** The default live passive crawl: adds what the Proxy sees, and the links in it, to the site map. */
    private ScanTask liveCrawl;
    private opensuite.analysis.PassiveEngine nativePassiveEngine;

    @Override public void init(SuiteContext ctx) {
        this.ctx = ctx;
        ensureView();
        for (MessageEditor m : editors) m.setContext(ctx);
        if (PreviewMode.ACTIVE) {
            ctx.addProjectEpochListener(() -> {
                if (SwingUtilities.isEventDispatchThread()) discardInvestigation();
                else SwingUtilities.invokeLater(this::discardInvestigation);
            });
        } else {
            registerScanActions(ctx);
        }
        ctx.addIssueListener(new SuiteContext.IssueListener() {
            @Override public void issueAdded(Issue i) { issuesRefresh.request(); }
            @Override public void issueUpdated(Issue i) { issuesRefresh.request(); }
            @Override public void issuesReloaded()    { issuesRefresh.request(); }
        });
        ctx.addTaskListener(t -> {
            tasksRefresh.request();
            if (t.type() != ScanTask.Type.LIVE_PASSIVE && t.state() == ScanTask.State.FINISHED
                    && !ctx.restoring() && !ctx.isTransitionBlocked() && savedOnFinish.add(t)) {
                opensuite.ui.StateIO.autosave(ctx);
            }
        });

        ctx.store().addListener(new MessageStore.Listener() {
            @Override public void entryAdded(LogEntry e) {
                if (isScanEntry(e)) { logAddQueue.add(e); logRefresh.request(); }
                else countLiveRequest(e);
            }
            @Override public void entryUpdated(LogEntry e) {
                if (isScanEntry(e)) { logHasUpdates = true; logRefresh.request(); }
            }
            @Override public void reloaded(List<LogEntry> all) {
                for (LogEntry e : all) if (isScanEntry(e)) logAddQueue.add(e);
                logRefresh.request();
            }
        });

        issueRequest  = newEditor(MessageEditor.REQUEST);
        issueResponse = newEditor(MessageEditor.RESPONSE);
        issueRequestTab.add(issueRequest, BorderLayout.CENTER);
        issueResponseTab.add(issueResponse, BorderLayout.CENTER);

        liveCrawl = new ScanTask(ScanTask.Type.LIVE_PASSIVE,
                "Live passive crawl from Proxy (all traffic)",
                "Add links. Add item itself, same domain and URLs in suite scope.");
        ctx.addTask(liveCrawl);
        opensuite.target.PassiveCrawl.reset();
        opensuite.target.PassiveCrawl.setEnabled(!PreviewMode.ACTIVE);
        opensuite.target.PassiveCrawl.listen(line -> liveCrawl.log(line), crawlRefresh::request);

        liveAudit = new ScanTask(ScanTask.Type.LIVE_PASSIVE,
                "Live audit from Proxy (all traffic)", "Audit checks (passive)");
        if (!PreviewMode.ACTIVE) {
            liveAudit.log("Reviewing eligible exchanges from captured traffic");
        }
        ctx.addTask(liveAudit);

        if (PreviewMode.ACTIVE) {
            liveCrawl.setState(ScanTask.State.PAUSED);
            liveAudit.setState(ScanTask.State.PAUSED);
            liveAudit.log("Restricted preview mode. Passive capture paused.");
        } else {
            nativePassiveEngine = opensuite.analysis.PassiveEngine.createDefault(ctx);
            nativePassiveEngine.registry().bindSettings(ctx.settings());
            ctx.setPassiveEngine(nativePassiveEngine);
            ctx.scanChecks().live(true);
            liveAudit.log("Native passive engine active (profile: "
                    + opensuite.analysis.PassiveProfile.label(nativePassiveEngine.registry().profile())
                    + ", " + nativePassiveEngine.registry().enabledCount()
                    + " of " + nativePassiveEngine.registry().size()
                    + " rule(s) enabled)");
        }

        rebuildTasks();
        onIssuesChanged();
    }

    @Override public void shutdown() {
        if (nativePassiveEngine != null) nativePassiveEngine.shutdown();
        if (dashboardView != null) dashboardView.shutdown();
    }

    // ----------------------------------------------------------------- layout

    /** The Request and Response tabs under the Issues list; their editors are made once the context exists. */
    private final JPanel issueRequestTab = new JPanel(new BorderLayout()), issueResponseTab = new JPanel(new BorderLayout());
    /** The heading over the advisory: the issue's badge and name. */
    private final JLabel issueHeading = new JLabel(" ");
    /** The Log tab under the Issues list: what has happened to the chosen issue. */
    private final javax.swing.table.DefaultTableModel issueLogModel =
            new javax.swing.table.DefaultTableModel(new Object[]{ "Time", "Source", "Action", "Comment" }, 0) {
                @Override public boolean isCellEditable(int r, int c) { return false; }
            };
    private static final int[] ISSUE_COLUMN_WIDTHS = { 150, 75, 300, 150, 300, 150, 110, 110, 125 };

    /** A choice in the Issues filter: a name in a rounded outline, fainter while it is off. */
    private static JToggleButton filterChip(String text, boolean on, java.util.function.Consumer<Boolean> changed) {
        return Ui.chip(text, on, changed);
    }

    /** Where an issue came from, as the Issues filter names it. */
    /** The In-band label's marks: two level arrows, and a chevron after the word drawn by the tab. */
    private static Icon inBandIcon() {
        return opensuite.ui.Glyphs.exchange(14, Theme.MUTED);
    }

    private static String originOf(Issue i) { return "Manual".equals(i.source()) ? "Manually generated" : "Scan checks"; }

    private void registerScanActions(SuiteContext ctx) {
        ctx.setPauseAll(() -> SwingUtilities.invokeLater(this::pauseAllTasks));
        ctx.setResumeAll(() -> SwingUtilities.invokeLater(this::resumeAllTasks));
        opensuite.core.TaskSchedule.start(ctx);
    }

    private InvestigationPanel investigation;
    private boolean archiveMounted;

    private boolean previewContext() {
        return PreviewMode.ACTIVE && ctx != null && ctx.projectEpoch() == 0
                && ctx.projectFile() == null && !ctx.restoring() && !ctx.isTransitionBlocked();
    }

    /** A historical view has no ScanTask, scanner command or IssueStore entry. */
    public void showInvestigation(InvestigationArchive result) {
        if (!SwingUtilities.isEventDispatchThread() || archiveMounted || !previewContext())
            throw new IllegalStateException();
        ensureView();
        investigation = new InvestigationPanel(result, this::previewContext);
        archiveMounted = true;
        dashboardView.refresh();
        dashboardView.selectTask("archive");
    }

    private void discardInvestigation() {
        if (investigation == null) return;
        if (dashboardView != null) dashboardView.unmountCustomCard("archive");
        investigation.discard();
        investigation = null;
        if (dashboardView != null) dashboardView.refresh();
    }

    private ScanTask taskById(String taskId) {
        if (taskId == null || !taskId.startsWith("task-") || ctx == null) return null;
        try {
            int num = Integer.parseInt(taskId.substring(5));
            for (ScanTask t : ctx.tasks()) if (t.number == num) return t;
        } catch (NumberFormatException ignored) {}
        return null;
    }

    private String statusTextOf(ScanTask task) {
        boolean finished = task.state() == ScanTask.State.FINISHED;
        boolean crawl = task.type() == ScanTask.Type.LIVE_ACTIVE;
        boolean audit = task.type() == ScanTask.Type.AUDIT;
        if (task.type() == ScanTask.Type.LIVE_PASSIVE && !finished) {
            return PreviewMode.ACTIVE ? "Paused in restricted preview" : "Capturing";
        }
        if (!finished) {
            if (task.state() == ScanTask.State.PAUSED && !task.note().isEmpty()) return task.note();
            if (task.state() != ScanTask.State.RUNNING || task == liveCrawl) return task.stateLabel();
            if (!task.waiting().isEmpty()) return task.waiting();
            String among = task.sites().summary();
            if (!among.isEmpty()) return among;
            return crawl ? "Crawling" : audit ? "Auditing" : task.stateLabel();
        }
        if (!task.note().isEmpty()) return task.note();
        if (crawl) return "Crawl finished";
        if (!audit) return "Finished";
        if (task.title().startsWith("Passive scan")) return "Passive scan finished";
        return task.title().startsWith("Crawl and audit") ? "Crawl and audit finished" : "Audit finished";
    }

    private final class DesktopDashboardHost implements DashboardHost {
        private final Settings fallbackSettings = new Settings();
        private final SettingsHost fallbackHost = SettingsHost.of(fallbackSettings,
                PreviewMode.ACTIVE ? CapabilitySet.offlinePreview() : CapabilitySet.all());

        @Override public SettingsHost settingsHost() { return ctx != null ? ctx : fallbackHost; }
        @Override public String unavailableReason() {
            return PreviewMode.ACTIVE ? "Unavailable in restricted preview mode" : "Unavailable";
        }
        @Override public void onDashboardChanged(Runnable listener) {
            if (listener != null) dashboardListeners.add(listener);
        }

        @Override public List<TaskDescriptor> tasks() {
            List<TaskDescriptor> out = new ArrayList<>();
            if (investigation != null && previewContext()) {
                String counts = investigation.searchLabel();
                out.add(new TaskDescriptor(
                        "archive", 0, "Offline investigation",
                        "Completed · Historical evidence (read-only archive; security findings ineligible)",
                        "Historical archive", "Offline mathematical comparison", "Historical archive",
                        TaskState.FINISHED, "Completed · Historical evidence",
                        TaskCategory.ARCHIVE, EvidenceProvenance.ARCHIVED_INVESTIGATION,
                        -1.0, false, false, false, false, 0, 0, 0, 0,
                        "Read-only archive", "", "", "",
                        false, false, "offlineTask", "archive"));
            }
            List<ScanTask> liveTasks = ctx == null ? List.of() : ctx.tasks();
            List<ScanTask> newestFirst = new ArrayList<>(liveTasks);
            java.util.Collections.reverse(newestFirst);
            for (ScanTask t : newestFirst) {
                boolean passive = t.type() == ScanTask.Type.LIVE_PASSIVE;
                boolean crawl = t.type() == ScanTask.Type.LIVE_ACTIVE;
                boolean finished = t.state() == ScanTask.State.FINISHED;
                boolean running = t.state() == ScanTask.State.RUNNING;
                TaskState st = switch (t.state()) {
                    case RUNNING -> TaskState.RUNNING;
                    case PAUSED -> TaskState.PAUSED;
                    case FINISHED -> TaskState.FINISHED;
                };
                boolean isLive = passive || liveTaskSettings.containsKey(t);
                String footer = "";
                if (crawl && t != liveCrawl) {
                    int loc = Math.max(0, t.discoveredLocations());
                    footer = "Discovered " + loc + (loc == 1 ? " location, " : " locations, ")
                            + t.requests() + (t.requests() == 1 ? " request" : " requests");
                }
                out.add(new TaskDescriptor(
                        "task-" + t.number, t.number, t.title(), t.configuration(),
                        t.scope(), t.configuration(),
                        t == liveCrawl ? "Live passive crawl" : typeLabel(t.type()),
                        st, statusTextOf(t),
                        isLive ? TaskCategory.LIVE_TASK : TaskCategory.SCAN,
                        PreviewMode.ACTIVE ? EvidenceProvenance.SYNTHETIC_FIXTURE : EvidenceProvenance.LIVE_SCAN,
                        passive || finished ? -1.0 : t.progress(),
                        !passive && !finished && t.progress() < 0 && running,
                        passive && !finished, running,
                        t != liveCrawl && !crawl,
                        t.high(), t.medium(), t.low(), t.info(),
                        footer, t.note(), t.caution(), t.cautionDetail(),
                        !PreviewMode.ACTIVE && !finished, !PreviewMode.ACTIVE,
                        null, null));
            }
            return out;
        }

        @Override public TaskDetailSnapshot detailFor(String taskId) {
            if ("archive".equals(taskId)) {
                if (investigation == null || !previewContext()) return null;
                TaskDescriptor td = tasks().stream().filter(x -> "archive".equals(x.id())).findFirst().orElse(null);
                return new TaskDetailSnapshot(td, null, "Archive", null, List.of(), false, false,
                        "Summary", List.of(), "Log", "", List.of(), false, false, "archive");
            }
            ScanTask t = taskById(taskId);
            if (t == null) return null;
            selected = t;
            if (detachedFrame != null && t == detachedTask) {
                TaskDescriptor td = tasks().stream().filter(x -> taskId.equals(x.id())).findFirst().orElse(null);
                return new TaskDetailSnapshot(td, null, "Task configuration", null, List.of(), false, false,
                        "Task progress", List.of(), "Task log", "", List.of(), false, false, "detached");
            }

            syncSites(t);
            applyIssueTables();
            auditItemsModel.sync(t, allIssues, issuesStamp);
            updateCrawlGraph(t);

            boolean addedFace = t == liveCrawl;
            boolean passive = t.type() == ScanTask.Type.LIVE_PASSIVE;
            boolean crawlKind = t.type() == ScanTask.Type.LIVE_ACTIVE;
            boolean running = t.state() == ScanTask.State.RUNNING;

            SummaryTableData leftTable;
            if (addedFace) {
                List<Object[]> addedRows = new ArrayList<>();
                for (String[] r : opensuite.target.PassiveCrawl.items()) addedRows.add(r);
                leftTable = new SummaryTableData(
                        "Items added to site map", "folder", "View site map",
                        new String[]{ "Host", "Method", "URL", "Status code", "MIME type" },
                        new int[]{ 129, 57, 189, 70, 82 },
                        addedRows, List.of(),
                        "No items to show", "Items found in the crawl will display here.");
            } else {
                List<Object[]> issueRows = new ArrayList<>();
                List<String[]> badges = new ArrayList<>();
                for (int r = 0; r < summaryModel.getRowCount(); r++) {
                    issueRows.add(new Object[]{ summaryModel.getValueAt(r, 0), summaryModel.getValueAt(r, 1), summaryModel.getValueAt(r, 2) });
                    Issue.Severity s = summaryModel.severityAt(r);
                    Issue.Confidence c = summaryModel.confidenceAt(r);
                    badges.add(new String[]{ s == null ? "Information" : s.label(), c == null ? "Certain" : c.label() });
                }
                leftTable = new SummaryTableData(
                        PreviewMode.ACTIVE
                                ? "Synthetic preview examples (not live findings)"
                                : passive ? "Active findings & leads (live)" : "Most serious vulnerabilities found",
                        "warning", "View all",
                        new String[]{ "Issue type", "Host", "Time" },
                        new int[]{ 260, 230, 170 },
                        issueRows, badges,
                        null, null);
            }

            String typeStr = t == liveCrawl ? "Live passive crawl" : typeLabel(t.type());
            String scopeStr = t.scope().isEmpty() ? (passive ? "Proxy (all traffic)" : "-") : t.scope();
            List<KeyValue> cfg = List.of(
                    new KeyValue("Task type:", typeStr),
                    new KeyValue("Scope:", scopeStr),
                    new KeyValue("Configuration:", t.configuration()));

            List<KeyValue> prog = new ArrayList<>();
            if (addedFace) {
                prog.add(new KeyValue("Site map items added:", Integer.toString(opensuite.target.PassiveCrawl.itemsAdded())));
                prog.add(new KeyValue("Responses processed:", Integer.toString(opensuite.target.PassiveCrawl.responsesProcessed())));
                prog.add(new KeyValue("Responses queued:", "0"));
            } else if (passive) {
                prog.add(new KeyValue("Requests observed:", Integer.toString(t.requests())));
                prog.add(new KeyValue("Distinct locations:", Integer.toString(liveLocations.size())));
                if (t == liveAudit && nativePassiveEngine != null) {
                    var stats = nativePassiveEngine.stats().totals();
                    prog.add(new KeyValue("Accepted exchanges:", Long.toString(stats.accepted())));
                    prog.add(new KeyValue("Queued / running:", nativePassiveEngine.queuedCount() + " / "
                            + (nativePassiveEngine.isProcessing() ? "1" : "0")));
                    prog.add(new KeyValue("All rules ran:", Long.toString(stats.completed())));
                    prog.add(new KeyValue("Partial / skipped:", stats.partial() + " / " + stats.skipped()));
                    prog.add(new KeyValue("Dropped / timed out:", stats.dropped() + " / " + stats.timedOut()));
                    prog.add(new KeyValue("Errors:", Long.toString(stats.errors())));
                    var coverage = nativePassiveEngine.stats().coverage();
                    if (coverage.shortened() + coverage.omitted() + coverage.undecoded() > 0)
                        prog.add(new KeyValue("Limited / omitted / undecoded:", coverage.shortened() + " / "
                                + coverage.omitted() + " / " + coverage.undecoded()));
                    if (coverage.changed() > 0)
                        prog.add(new KeyValue("Changed since review:", Long.toString(coverage.changed())));
                    if (coverage.noRules() > 0)
                        prog.add(new KeyValue("No rules enabled:", Long.toString(coverage.noRules())));
                }
            } else {
                double frac = t.progress() < 0 ? 0 : t.progress();
                int pct = (int) Math.max(0, Math.min(100, Math.round(frac * 100)));
                String pctText = t.type() == ScanTask.Type.AUDIT ? pct + "%"
                        : t.state() == ScanTask.State.FINISHED ? "No audit" : "Not started";
                prog.add(new KeyValue("Audit progress:", pctText));
                prog.add(new KeyValue("Requests:", Integer.toString(t.requests())));
            }

            List<String> lines = new ArrayList<>(t.logLines());
            java.util.Collections.reverse(lines);
            StringBuilder logText = new StringBuilder();
            for (String line : lines) logText.append("> ").append(line).append('\n');

            List<EventRow> evs = new ArrayList<>();
            List<ScanTask.Event> rawEvents = t.events();
            String namedHost = null;
            if (siteFilter != null) {
                opensuite.core.SiteProgress.Site st = t.sites().get(siteFilter);
                if (st != null) namedHost = st.host();
            }
            java.text.SimpleDateFormat when = new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy");
            for (int i = rawEvents.size() - 1; i >= 0; i--) {
                ScanTask.Event ev = rawEvents.get(i);
                if (namedHost != null && !ev.line().contains(namedHost)) continue;
                evs.add(new EventRow(when.format(new java.util.Date(ev.at())), eventType(ev.line()),
                        "Task " + t.number, ev.line()));
            }

            TaskDescriptor td = tasks().stream().filter(x -> taskId.equals(x.id())).findFirst().orElse(null);
            return new TaskDetailSnapshot(
                    td, leftTable,
                    "Task configuration", "View configuration", cfg,
                    passive, running,
                    "Task progress", prog,
                    "Task log", logText.toString(),
                    evs, addedFace, crawlKind, null);
        }

        @Override public List<String> sitesFor(String taskId) {
            ScanTask t = taskById(taskId);
            if (t == null || !t.sites().several()) return List.of();
            List<String> hosts = new ArrayList<>();
            for (opensuite.core.SiteProgress.Site s : t.sites().all()) hosts.add(s.host());
            return hosts;
        }
        @Override public String selectedSite() {
            if (siteFilter == null || selected == null) return null;
            opensuite.core.SiteProgress.Site st = selected.sites().get(siteFilter);
            return st == null ? null : st.host();
        }
        @Override public void selectSite(String siteHost) {
            String site = null;
            if (siteHost != null && selected != null) {
                for (opensuite.core.SiteProgress.Site st : selected.sites().all()) {
                    if (st.host().equals(siteHost)) { site = st.site(); break; }
                }
            }
            showSite(site);
        }

        @Override public Component auditItemsTab() { return desktopAuditItemsTab; }
        @Override public Component issuesTab() { return desktopIssuesTab; }
        @Override public Component loggerTab() { return desktopLoggerTab; }
        @Override public Component auditLogTab() { return desktopAuditLogTab; }
        @Override public Component liveCrawlTab() { return crawlGraph; }
        @Override public Component summaryTopExtra() { return sitesCard; }
        @Override public Component customCard(String key) {
            if ("archive".equals(key)) return investigation;
            if ("detached".equals(key)) return desktopDetachedCard;
            return null;
        }

        @Override public boolean canStartNewScan() { return false; }
        @Override public boolean canStartLiveTask() { return !PreviewMode.ACTIVE; }
        @Override public boolean canPauseAllTasks() { return !PreviewMode.ACTIVE; }
        @Override public boolean canOpenGlobalSettings() { return ctx != null; }
        @Override public boolean canOpenHelp() { return ctx != null; }
        @Override public boolean canControlTask(String taskId) {
            ScanTask t = taskById(taskId);
            return !PreviewMode.ACTIVE && t != null && t.state() != ScanTask.State.FINISHED;
        }
        @Override public boolean canOpenTaskConfig(String taskId) { return taskById(taskId) != null; }
        @Override public boolean canOpenSummaryAction(String taskId) { return taskById(taskId) != null; }
        @Override public int inventoryCount(String taskId) {
            return !PreviewMode.ACTIVE && liveAudit != null && ("task-" + liveAudit.number).equals(taskId)
                    ? liveInventoryCount : -1;
        }

        @Override public void newScan() {
            if (PreviewMode.ACTIVE) throw new SecurityException(unavailableReason());
            throw new UnsupportedOperationException("Automated scans are unavailable");
        }
        @Override public void newLiveTask() {
            if (PreviewMode.ACTIVE) throw new SecurityException(unavailableReason());
            DashboardTool.this.newLiveTask();
        }
        @Override public void pauseAllTasks() {
            if (PreviewMode.ACTIVE) throw new SecurityException(unavailableReason());
            DashboardTool.this.pauseAllTasks();
        }
        @Override public void openGlobalSettings(Component anchor) {
            if (ctx != null) opensuite.ui.SettingsDialog.open(ownerFrame(), ctx, "Project > Tasks");
        }
        @Override public void openHelp() {
            opensuite.ui.AboutDialog.open(opensuite.ui.Unbuilt.DOCS_URL);
        }
        @Override public void toggleTaskState(String taskId) {
            if (PreviewMode.ACTIVE) throw new SecurityException(unavailableReason());
            ScanTask t = taskById(taskId);
            if (t == null || t.state() == ScanTask.State.FINISHED) return;
            boolean on = t.state() != ScanTask.State.RUNNING;
            t.setState(on ? ScanTask.State.RUNNING : ScanTask.State.PAUSED);
            if (t == liveAudit) {
                if (ctx != null) ctx.scanChecks().live(on);
                if (nativePassiveEngine != null) nativePassiveEngine.setEnabled(on);
                t.log(on ? "Capture resumed" : "Capture paused");
            }
            if (t == liveCrawl) opensuite.target.PassiveCrawl.setEnabled(on);
            if (ctx != null) ctx.taskChanged(t);
        }
        @Override public void openTaskConfig(String taskId, Component anchor) {
            openTaskSettings(taskById(taskId), anchor);
        }
        @Override public void showTaskMenu(String taskId, Component anchor, int x, int y) {
            if (PreviewMode.ACTIVE) throw new SecurityException(unavailableReason());
            ScanTask t = taskById(taskId);
            if (t == null) return;
            JPopupMenu m = new JPopupMenu();
            boolean finished = t.state() == ScanTask.State.FINISHED;
            boolean running = t.state() == ScanTask.State.RUNNING;
            if (!finished) {
                JMenuItem tog = new JMenuItem(running ? "Pause task" : "Resume task");
                tog.addActionListener(e -> toggleTaskState(taskId));
                m.add(tog);
            }
            JMenuItem det = new JMenuItem("View task details");
            det.addActionListener(e -> selectTask(t));
            m.add(det);
            JMenuItem win = new JMenuItem("Open in new window");
            win.addActionListener(e -> openTaskWindow(t));
            m.add(win);
            m.addSeparator();
            JMenuItem ren = new JMenuItem("Rename task");
            ren.addActionListener(e -> renameTask(t));
            m.add(ren);
            JMenuItem cfg = new JMenuItem("Settings");
            cfg.addActionListener(e -> openTaskSettings(t, anchor));
            m.add(cfg);
            m.addSeparator();
            JMenuItem del = new JMenuItem("Delete");
            del.addActionListener(e -> deleteTask(t));
            m.add(del);
            Ui.showPopup(m, anchor, x, y);
        }
        @Override public void onSummaryAction(String taskId) {
            ScanTask t = taskById(taskId);
            if (t == liveCrawl || t == null) {
                if (ctx != null && ctx.frame() instanceof opensuite.ui.SuiteFrame sf) sf.selectTool("target");
            } else {
                selectIssuesTab();
            }
        }
        @Override public void onInventoryAction(String taskId) {
            if (inventoryCount(taskId) < 0) return;
            dashboardView.selectTask(taskId);
            selectIssuesTab();
            issueViews.get("INVENTORY").doClick(0);
        }
        @Override public void onSummaryRowClicked(String taskId, int modelRow) {
            ScanTask t = taskById(taskId);
            if (t != null && t != liveCrawl) showIssue(summaryModel.issueAt(modelRow));
        }
        @Override public void onTaskSelected(String taskId) {
            ScanTask t = taskById(taskId);
            if (t != null) selected = t;
        }
    }

    private void updateCrawlGraph(ScanTask t) {
        if (t.type() != ScanTask.Type.LIVE_PASSIVE || liveTaskSettings.containsKey(t)) {
            List<LogEntry> latest = new ArrayList<>();
            for (int i = scanLogModel.getRowCount() - 1; i >= 0 && latest.size() < CrawlGraph.HISTORY; i--) {
                LogEntry en = scanLogModel.at(i);
                if (en == null || en.request() == null || en.service() == null || !atShownSite(en.service())
                        || (en.time() != null && en.time().getTime() < t.startedAt())) continue;
                latest.add(en);
            }
            String stage = t.state() == ScanTask.State.FINISHED ? (t.note().isEmpty() ? "Finished" : t.note())
                    : t.state() == ScanTask.State.PAUSED ? (t.note().isEmpty() ? "Paused" : t.note())
                    : !t.waiting().isEmpty() ? t.waiting()
                    : !t.sites().summary().isEmpty() ? t.sites().summary()
                    : t.type() == ScanTask.Type.LIVE_ACTIVE ? "Crawling" : t.type() == ScanTask.Type.AUDIT ? "Auditing" : "Running";
            String session = t.session().isEmpty() ? "No login configured" : t.session();
            opensuite.core.SiteProgress.Site one = siteFilter == null ? null : t.sites().get(siteFilter);
            String found = one == null
                    ? t.discoveredLocations() + (t.discoveredLocations() == 1 ? " location, " : " locations, ")
                            + t.requests() + (t.requests() == 1 ? " request" : " requests")
                    : one.host() + ": " + one.status().label() + ", " + one.locations() + (one.locations() == 1 ? " location" : " locations");
            crawlGraph.setActivity(stage, session, found, latest, t.sessionHeaders());
            crawlGraph.setSites(siteTreeOf(t));
        } else {
            crawlGraph.clear();
        }
        crawlGraph.notLive(t);
    }

    /** True for traffic the engine's crawl or audit produced. */
    private static boolean isScanEntry(LogEntry e) {
        String t = e.tool();
        return "crawl".equals(t) || "audit".equals(t);
    }

    @Override public void resetState() {
        discardInvestigation();
        liveLocations.clear();
        liveTaskSettings.clear();
        opensuite.target.PassiveCrawl.reset();
        if (!PreviewMode.ACTIVE && ctx != null && liveAudit != null && liveAudit.state() == ScanTask.State.RUNNING) {
            ctx.scanChecks().live(true);
        }
        if (nativePassiveEngine != null) nativePassiveEngine.resetForProject();
        if (liveCrawl != null) liveCrawl.resetLiveCounters();
        if (liveAudit != null) liveAudit.resetLiveCounters();
        if (detachedFrame != null) {
            detachedFrame.dispose();
            detachedFrame = null;
            detachedTask = null;
        }
        tasksRefresh.request();
        issuesRefresh.request();
    }

    /** Coalesces the passive crawl's updates: one task refresh per burst of traffic, on the event thread. */
    private final opensuite.ui.Coalescer crawlRefresh = new opensuite.ui.Coalescer(250, () -> {
        if (liveCrawl == null || ctx == null) return;
        liveCrawl.setDiscoveredLocations(opensuite.target.PassiveCrawl.itemsAdded());
        liveCrawl.setItemsDone(opensuite.target.PassiveCrawl.responsesProcessed());
        ctx.taskChanged(liveCrawl);
    });

    // Distinct method + URL pairs the live passive audit has seen: its "locations".
    private final java.util.Set<String> liveLocations = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /**
     * The live passive audit's figures: every in-scope exchange that reaches the
     * engine while capture is on counts as a request, and each distinct method
     * and URL as a discovered location.
     */
    private void countLiveRequest(LogEntry e) {
        if (liveAudit == null || liveAudit.state() != ScanTask.State.RUNNING) return;
        if (e.service() == null || !e.hasRequest() || e.status() == 101) return;
        if (ctx.settings().getBool(opensuite.analysis.PassiveProfile.SETTING_IN_SCOPE_ONLY, false)
                && ctx.scope().isEmpty()) return;
        String path = e.requestPath() == null || e.requestPath().isEmpty() ? "/" : e.requestPath();
        if (!ctx.evaluateScope(opensuite.core.Scope.Operation.PASSIVE_COLLECTION, e.service(), path).allowed()) return;
        liveAudit.addRequests(1);
        String method = e.method();
        liveLocations.add((method == null || method.isEmpty() ? "GET" : method) + " " + e.url());
        liveAudit.setDiscoveredLocations(liveLocations.size());
        ctx.taskChanged(liveAudit);
    }

    private JPanel buildSitesCard() {
        sitesTable = new JTable(sitesModel) {
            @Override public String getToolTipText(java.awt.event.MouseEvent e) {
                opensuite.core.SiteProgress.Site st = sitesModel.at(rowAtPoint(e.getPoint()));
                if (st == null) return null;
                String more = st.note().isEmpty() ? "" : st.note() + ". ";
                return Ui.tip(st.host() + ": " + st.status().label() + ". " + more + "Right-click to show this site alone or to skip it");
            }
        };
        Ui.styleTable(sitesTable);
        Ui.proportionalWidths(sitesTable, 170, 90, 85, 85, 60);
        sitesTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        ToolTipManager.sharedInstance().registerComponent(sitesTable);
        sitesTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { menu(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { menu(e); }
            private void menu(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = sitesTable.rowAtPoint(e.getPoint());
                opensuite.core.SiteProgress.Site st = sitesModel.at(row);
                ScanTask t = selected;
                if (st == null || t == null) return;
                sitesTable.setRowSelectionInterval(row, row);
                JPopupMenu m = new JPopupMenu();
                JMenuItem only = new JMenuItem("Show only " + st.host());
                only.addActionListener(a -> showSite(st.site()));
                JMenuItem every = new JMenuItem("Show all sites");
                every.setEnabled(siteFilter != null);
                every.addActionListener(a -> showSite(null));
                JMenuItem skip = new JMenuItem("Skip " + st.host());
                skip.setEnabled(t.state() != ScanTask.State.FINISHED && !st.status().over() && !st.skipAsked());
                skip.addActionListener(a -> {
                    if (t.sites().skip(st.site())) {
                        t.log("Skipping " + st.host() + ": asked for by the user");
                        if (ctx != null) ctx.taskChanged(t);
                    }
                });
                m.add(only); m.add(every); m.addSeparator(); m.add(skip);
                Ui.showPopup(m, sitesTable, e.getX(), e.getY());
            }
        });
        sitesScroll = framed(sitesTable);
        JPanel sc = card();
        sc.setLayout(new BorderLayout());
        sc.setBorder(Ui.pad(20, 20, 20, 20));
        sc.add(sectionHeader("Sites in this scan", sectionIcon("folder"), null, null), BorderLayout.NORTH);
        sc.add(sitesScroll, BorderLayout.CENTER);
        sc.setVisible(false);
        return sc;
    }

    /** A table in a hairline frame, filling its card. */
    private static JScrollPane framed(JTable t) { return framed(t, null, null); }

    /**
     * The same, with a message in the middle of the table while it is empty:
     * a small drawing of our own (three linked tiles), a heading and a line of text.
     */
    private static JScrollPane framed(JTable t, String emptyTitle, String emptyText) {
        JScrollPane sp = new JScrollPane(t) {
            @Override public void paint(Graphics g) {
                super.paint(g);
                if (emptyTitle == null || t.getRowCount() > 0) return;
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Theme.textSmoothing(g2);
                Rectangle v = getViewport().getBounds();
                float k = Theme.FONT_SIZE / 13f;
                int art = Math.round(69 * k), gap1 = Math.round(49 * k), gap2 = Math.round(41 * k);
                Font big = Ui.BOLD.deriveFont((float) Math.round(19 * k));
                FontMetrics fb = g2.getFontMetrics(big), fp = g2.getFontMetrics(Ui.PLAIN);
                int capBig = Math.round(15 * k), capSmall = Theme.FONT_SIZE;
                int block = art + gap1 + capBig + gap2 + capSmall;
                int cx = v.x + v.width / 2, top = v.y + Math.max(8, (v.height - block) / 2 + Math.round(7 * k));
                if (v.height < block + 16) { g2.dispose(); return; }

                // Three tiles joined by two lines: a little site map.
                g2.translate(cx - Math.round(61 * k), top);
                g2.scale(k, k);
                g2.setColor(Theme.dark ? Theme.BORDER : new Color(0x93, 0xB2, 0xCF));
                g2.setStroke(new BasicStroke(3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                g2.drawLine(22, 16, 61, 16); g2.drawLine(61, 16, 61, 52); g2.drawLine(61, 34, 100, 34); g2.drawLine(61, 52, 78, 52);
                g2.setColor(Theme.CONTROL);
                int[][] tiles = { { 0, 0 }, { 78, 18 }, { 56, 37 } };
                for (int[] at : tiles) {
                    g2.setColor(Theme.CONTROL);
                    g2.fillRoundRect(at[0], at[1], 44, 32, 10, 10);
                    g2.setColor(Theme.dark ? Theme.BG : Color.WHITE);
                    g2.setStroke(new BasicStroke(2.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g2.drawLine(at[0] + 12, at[1] + 12, at[0] + 32, at[1] + 12);
                    g2.drawLine(at[0] + 12, at[1] + 20, at[0] + 26, at[1] + 20);
                }
                g2.dispose();

                g2 = (Graphics2D) g.create();
                Theme.textSmoothing(g2);
                g2.setColor(Theme.dark ? Theme.TEXT : Color.BLACK);
                g2.setFont(big);
                int y = top + art + gap1 + capBig;
                g2.drawString(emptyTitle, cx - fb.stringWidth(emptyTitle) / 2, y);
                g2.setColor(Theme.TEXT);
                g2.setFont(Ui.PLAIN);
                g2.drawString(emptyText, cx - fp.stringWidth(emptyText) / 2, y + gap2 + capSmall - 5);
                g2.dispose();
            }
        };
        t.getModel().addTableModelListener(e -> sp.repaint());
        Theme.bind(sp, () -> {
            sp.setBorder(BorderFactory.createLineBorder(Ui.GRID));
            // On the dark theme the page's own grey is the stripe colour, so the table stands on the darker ground and its rows alternate.
            Color ground = Theme.dark ? Theme.CONTENT : Theme.BG;
            t.setBackground(ground);
            sp.getViewport().setBackground(ground);
        });
        sp.getVerticalScrollBar().setUnitIncrement(16);
        t.setFillsViewportHeight(true);
        return sp;
    }

    /** What the passive crawl has added to the site map. */
    private static final class AddedModel extends AbstractTableModel {
        private final String[] cols = { "Host", "Method", "URL", "Status code", "MIME type" };
        private java.util.List<String[]> rows = java.util.List.of();
        void refresh() {
            java.util.List<String[]> now = new ArrayList<>(opensuite.target.PassiveCrawl.items());
            if (now.size() != rows.size()) { rows = now; fireTableDataChanged(); }
        }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) { return rows.get(r)[c]; }
    }

    /** A human-readable label for a scan task type. */
    private static String typeLabel(ScanTask.Type type) {
        return switch (type) {
            case LIVE_PASSIVE -> "Live audit";
            case LIVE_ACTIVE  -> "Crawl";
            case AUDIT        -> "Audit";
        };
    }

    /** Bring the Issues tab forward with this issue selected and in view. */
    private void showIssue(Issue issue) {
        if (issue == null) return;
        selectIssuesTab();
        if (issuesTable == null) return;
        if (!kinds.contains(issue.kind())) {
            var view = issueViews.get(issue.isInventory() ? "INVENTORY" : "REVIEW");
            if (view != null) view.doClick(0);
        }
        for (int m = 0; m < issuesModel.getRowCount(); m++) {
            if (issuesModel.issueAt(m) != issue) continue;
            int v = issuesTable.convertRowIndexToView(m);
            if (v < 0) return;
            issuesTable.setRowSelectionInterval(v, v);
            issuesTable.scrollRectToVisible(issuesTable.getCellRect(v, 0, true));
            issuesTable.requestFocusInWindow();
            return;
        }
    }

    private void selectIssuesTab() {
        if (dashboardView != null) dashboardView.selectIssuesTab();
    }

    /** Add a component to a vertical box, left-aligned and capped to its height. */
    private static void addLeft(JPanel box, JComponent c) {
        c.setAlignmentX(Component.LEFT_ALIGNMENT);
        c.setMaximumSize(new Dimension(Integer.MAX_VALUE, c.getPreferredSize().height));
        box.add(c);
    }

    /** A flat, softly rounded card in the page colour, set on the white of the summary. */
    private static JPanel card() {
        JPanel p = new JPanel() {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getBackground());
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
                g2.dispose();
            }
        };
        Theme.bind(p, () -> p.setBackground(Theme.BG));
        p.setOpaque(false);
        p.setBorder(Ui.pad(20, 20, 20, 20));
        return p;
    }

    /**
     * A card heading: a mark and a bold title, an optional link at the right,
     * then a hairline 10px under the row and 10px of air beneath that.
     */
    private JPanel sectionHeader(String title, javax.swing.Icon icon, String linkText, Runnable onLink) {
        JPanel row = new JPanel(new BorderLayout());
        row.setOpaque(false);
        JLabel h = Ui.bold(title);
        if (icon != null) { h.setIcon(boxed14(icon)); h.setIconTextGap(10); }
        row.add(h, BorderLayout.WEST);
        if (linkText != null) row.add(accentLink(linkText, onLink), BorderLayout.EAST);
        row.setPreferredSize(new Dimension(10, Math.max(Ui.tall(19), row.getPreferredSize().height)));
        JPanel p = new JPanel(new BorderLayout());
        Theme.bind(p, () -> h.setForeground(Theme.TEXT));
        p.setOpaque(false);
        p.add(row, BorderLayout.NORTH);
        JComponent rule = new JComponent() {
            @Override public Dimension getPreferredSize() { return new Dimension(10, 20); }
            @Override protected void paintComponent(Graphics g) { g.setColor(Theme.BORDER); g.fillRect(0, 9, getWidth(), 1); }
        };
        p.add(rule, BorderLayout.CENTER);
        p.putClientProperty("heading", h);
        return p;
    }

    /** A heading mark cut to its ink and centred in a 14px box, so every title starts at the same place. */
    private static javax.swing.Icon boxed14(javax.swing.Icon icon) {
        if (icon instanceof DynamicSectionIcon dy) return dy.boxed(14 + Ui.fontGrowth());
        javax.swing.Icon t = opensuite.ui.Glyphs.trimmed(icon);
        return new javax.swing.Icon() {
            private final int box = 14 + Ui.fontGrowth();
            @Override public int getIconWidth() { return box; }
            @Override public int getIconHeight() { return box; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                t.paintIcon(c, g, x + (box - t.getIconWidth()) / 2, y + (box - t.getIconHeight()) / 2);
            }
        };
    }

    /** The colour of a link in a card heading: a deep shade of the accent, underlined. */
    private static Color linkColour() { return Theme.dark ? Theme.shade(Theme.ACCENT, 1.45f) : Theme.shade(Theme.ACCENT, 0.8f); }

    /** An underlined link, for a card's action. */
    private static JLabel accentLink(String text, Runnable onClick) {
        JLabel l = new JLabel(text) {
            @Override protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                FontMetrics fm = g.getFontMetrics(getFont());
                Insets in = getInsets();
                int y = in.top + (getHeight() - in.top - in.bottom - fm.getHeight()) / 2 + fm.getAscent() + 2;
                g.setColor(getForeground());
                g.fillRect(in.left, y, fm.stringWidth(getText()), 1);
            }
        };
        l.setFont(Ui.PLAIN);
        Theme.bind(l, () -> l.setForeground(linkColour()));
        l.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        l.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) {
                if (onClick != null) onClick.run();
            }
        });
        return l;
    }

    private void showTaskConfig(ScanTask task, Component near) {
        if (task == null) {
            JOptionPane.showMessageDialog(near, "Select a task first.", "Task configuration",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JPanel g = new JPanel(new GridBagLayout());
        g.setOpaque(false);
        int row = 0;
        addKv(g, row++, "Task:", Ui.label(task.title()));
        addKv(g, row++, "Type:", Ui.label(task.configuration()));
        addKv(g, row++, "Scope:", Ui.label(task.scope()));
        if (task.type() == ScanTask.Type.LIVE_PASSIVE)
            addKv(g, row, "Profile:", Ui.label(LiveTaskDialog.profileSummary(ctx)));
        JPanel body = new JPanel(new BorderLayout());
        body.setBorder(Ui.pad(16, 20, 12, 20));
        body.add(g, BorderLayout.NORTH);
        Window owner = near == null ? null : SwingUtilities.getWindowAncestor(near);
        JDialog d = new JDialog(owner, "Task configuration", Dialog.ModalityType.APPLICATION_MODAL);
        JButton close = Ui.button("Close");
        close.addActionListener(e -> d.dispose());
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 6));
        bar.add(close);
        body.add(bar, BorderLayout.SOUTH);
        d.setContentPane(body);
        d.pack();
        d.setSize(Math.max(460, d.getWidth()), d.getHeight());
        d.setLocationRelativeTo(near);
        d.setVisible(true);
    }

    private static void addKv(JPanel g, int row, String caption, JLabel value) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridy = row; c.anchor = GridBagConstraints.WEST; c.insets = new Insets(2, 0, 2, 0);
        c.gridx = 0; c.insets = new Insets(2, 0, 2, 14); g.add(Ui.bold(caption), c);
        c.gridx = 1; c.insets = new Insets(2, 0, 2, 0); c.weightx = 1; g.add(value, c);
    }

    /** Give the summary table a light header with a bottom rule. */
    private static void lightHeader(JTable t) {
        javax.swing.table.JTableHeader h = t.getTableHeader();
        Theme.bind(h, () -> {
            h.setBackground(Theme.HEADER);
            h.setForeground(Theme.TEXT);
            h.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Ui.GRID));
        });
        h.setReorderingAllowed(false);
    }

    /** The shared issue badge; every issue list in the suite uses the same mark. */
    private static javax.swing.Icon issueGlyphIcon(Issue.Severity sev, Issue.Confidence conf) {
        return Ui.issueBadge(sev, conf);
    }

    private JComponent buildIssuesTab() {
        issuesTable = new JTable(issuesModel);
        Ui.styleTable(issuesTable);
        Ui.distributeWidths(issuesTable, ISSUE_COLUMN_WIDTHS);
        Ui.severityColumn(issuesTable, 6);           // Severity column
        Ui.severityIconColumn(issuesTable, 2, 6, 7);  // the issue badge before the issue type
        javax.swing.table.TableCellRenderer baseTimeRenderer = issuesTable.getDefaultRenderer(String.class);
        issuesTable.getColumnModel().getColumn(0).setCellRenderer(
                (t, value, isSelected, hasFocus, row, col) -> baseTimeRenderer.getTableCellRendererComponent(
                        t, issuesModel.formatTime(value), isSelected, hasFocus, row, col));
        issuesTable.getSelectionModel().addListSelectionListener(this::onIssueRowSelected);
        opensuite.ui.IssueMenu.install(issuesTable, ctx, r -> issuesModel.issueAt(issuesTable.convertRowIndexToModel(r)));
        issuesTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e)
                        && selectedIssue != null && selectedIssue.exchangeId() > 0) {
                    opensuite.ui.IssueMenu.openOriginatingExchange(issuesTable, ctx, selectedIssue);
                }
            }
        });

        // Newest first; the Time column sorts by the moment, not its text.
        javax.swing.table.TableRowSorter<IssueTableModel> sorter = new javax.swing.table.TableRowSorter<>(issuesModel);
        sorter.setComparator(0, (x, y) -> Long.compare(IssueTableModel.moment(x), IssueTableModel.moment(y)));
        issuesTable.setRowSorter(sorter);
        sorter.setSortKeys(java.util.List.of(new javax.swing.RowSorter.SortKey(0, javax.swing.SortOrder.DESCENDING)));

        // Filter state shared by the Filter popup and the Search box.
        final java.util.Set<Issue.Severity> enabled = java.util.EnumSet.allOf(Issue.Severity.class);
        final java.util.Set<Issue.Confidence> sure = java.util.EnumSet.allOf(Issue.Confidence.class);
        final boolean[] hideDismissed = { false };
        final boolean[] verified = { false };
        final java.util.Set<String> origins = new java.util.HashSet<>(java.util.List.of("Scan checks", "Manually generated"));
        final String[] query = { "" };
        final Runnable apply = () -> {
            issueViews.forEach((code, button) -> button.setSelected(code.equals("REVIEW")
                    ? kinds.equals(REVIEW_KINDS) : kinds.size() == 1 && kinds.contains(code)));
            final String q = query[0].toLowerCase();
            sorter.setRowFilter(new RowFilter<IssueTableModel, Integer>() {
                @Override public boolean include(Entry<? extends IssueTableModel, ? extends Integer> e) {
                    Issue is = issuesModel.issueAt(e.getIdentifier());
                    if (is != null) {
                        if (verified[0] && !"CONFIRMED".equals(is.triageState())) return false;
                        if (hideDismissed[0] && is.isDismissed()) return false;
                        if (!kinds.contains(is.kind())) return false;
                        if (!enabled.contains(is.severity()) || !sure.contains(is.confidence())
                                || !origins.contains(originOf(is))) return false;
                    }
                    if (q.isEmpty()) return true;
                    for (int c = 0; c < e.getValueCount(); c++) {
                        Object v = e.getValue(c);
                        if (v == null) continue;
                        String text = (c == 0 && v instanceof Number) ? issuesModel.formatTime(v) : v.toString();
                        if (text.toLowerCase().contains(q)) return true;
                    }
                    return false;
                }
            });
        };

        JButton filter = new JButton("Filter", funnelIcon());
        filter.setFont(Ui.PLAIN);
        filter.setFocusPainted(false);
        filter.setContentAreaFilled(false);
        filter.setBorder(Ui.pad(3, 2, 3, 6));
        filter.addActionListener(e -> {
            // Groups of choices, each a rounded name: kind, severity, confidence, and origin.
            JPanel chips = new JPanel();
            chips.setLayout(new BoxLayout(chips, BoxLayout.Y_AXIS));
            chips.setBackground(Theme.CONTENT);
            chips.setBorder(Ui.pad(8, 6, 8, 8));
            for (String[] kd : new String[][]{ {"FINDING", "Findings"}, {"LEAD", "Leads"}, {"HYGIENE", "Hygiene"}, {"INVENTORY", "Inventory"} }) {
                final String code = kd[0];
                chips.add(filterChip(kd[1], kinds.contains(code), on -> {
                    if (on) kinds.add(code); else kinds.remove(code);
                    apply.run();
                }));
                chips.add(Box.createVerticalStrut(7));
            }
            chips.add(filterChip("Hide dismissed", hideDismissed[0], on -> {
                hideDismissed[0] = on;
                apply.run();
            }));
            chips.add(Box.createVerticalStrut(7));
            chips.add(filterRule());
            for (Issue.Severity sev : Issue.Severity.values()) {
                chips.add(filterChip(sev == Issue.Severity.INFORMATION ? "Info" : sev.label(), enabled.contains(sev), on -> {
                    if (on) enabled.add(sev); else enabled.remove(sev);
                    apply.run();
                }));
                chips.add(Box.createVerticalStrut(7));
            }
            chips.add(filterRule());
            chips.add(filterChip("Confirmed only", verified[0], on -> {
                verified[0] = on;
                apply.run();
            }));
            chips.add(Box.createVerticalStrut(7));
            for (Issue.Confidence conf : Issue.Confidence.values()) {
                chips.add(filterChip(conf.label(), sure.contains(conf), on -> {
                    if (on) sure.add(conf); else sure.remove(conf);
                    apply.run();
                }));
                chips.add(Box.createVerticalStrut(7));
            }
            chips.add(filterRule());
            for (String origin : new String[]{ "Scan checks", "Manually generated" }) {
                chips.add(filterChip(origin, origins.contains(origin), on -> {
                    if (on) origins.add(origin); else origins.remove(origin);
                    apply.run();
                }));
                chips.add(Box.createVerticalStrut(7));
            }
            JPopupMenu m = new JPopupMenu();
            m.setBorder(BorderFactory.createLineBorder(Ui.GRID));
            m.add(chips);
            Ui.showPopup(m, filter, 60, filter.getHeight());
        });
        JPanel filterSide = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        filterSide.setOpaque(false);
        filterSide.add(filter);
        filterSide.add(new JLabel(opensuite.ui.Glyphs.chevron(14, Theme.TEXT, 1)));

        issueViews.clear();
        kinds.clear();
        kinds.addAll(REVIEW_KINDS);
        for (String[] view : new String[][]{{"REVIEW", "Review"}, {"FINDING", "Findings"},
                {"LEAD", "Leads"}, {"INVENTORY", "Inventory"}}) {
            String code = view[0];
            JToggleButton button = filterChip(view[1], code.equals("REVIEW"), on -> {
                kinds.clear();
                if (code.equals("REVIEW")) kinds.addAll(REVIEW_KINDS);
                else kinds.add(code);
                apply.run();
            });
            button.setName("issues." + code);
            button.setToolTipText(switch (code) {
                case "REVIEW" -> "Findings, leads and hygiene checks";
                case "INVENTORY" -> "Context only. Count includes all inventory rows for this task before filters.";
                default -> "Show " + view[1].toLowerCase(java.util.Locale.ROOT);
            });
            issueViews.put(code, button);
            filterSide.add(Box.createHorizontalStrut(5));
            filterSide.add(button);
        }
        apply.run();

        JTextField search = Ui.field("", 12);
        this.issuesSearchField = search;
        search.setBorder(null);
        search.setOpaque(false);
        search.putClientProperty("JTextField.placeholderText", "Search");
        search.getDocument().addDocumentListener(new DocumentListener() {
            private void upd() { query[0] = search.getText().trim(); apply.run(); }
            @Override public void insertUpdate(DocumentEvent e) { upd(); }
            @Override public void removeUpdate(DocumentEvent e) { upd(); }
            @Override public void changedUpdate(DocumentEvent e) { upd(); }
        });
        JPanel searchWrap = new JPanel(new BorderLayout(6, 0));
        Theme.bind(searchWrap, () -> {
            searchWrap.setBackground(Theme.CONTENT);
            searchWrap.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Ui.GRID), Ui.pad(2, 8, 2, 6)));
        });
        searchWrap.add(search, BorderLayout.CENTER);
        searchWrap.add(new JLabel(magnifierIcon()), BorderLayout.EAST);

        issueDetail = opensuite.ui.Advisory.pane();   // wraps to its panel: it scrolls down, never across
        opensuite.ui.Advisory.clickable(issueDetail);
        issueDetail.setEditable(false);
        issueDetail.setFont(Ui.PLAIN);

        // Request and Response each have a tab of their own.
        // The advisory under its heading: the issue's badge and name, and a button that copies the advisory.
        issueHeading.setFont(Ui.BOLD.deriveFont(Ui.BOLD.getSize2D() + 2f));
        issueHeading.setIconTextGap(9);
        JButton copyAdvisory = opensuite.ui.Glyphs.button(opensuite.ui.Glyphs.copy(), "Copy the advisory", () -> {
            try {
                String text = issueHeading.getText() + "\n\n" + issueDetail.getDocument().getText(0, issueDetail.getDocument().getLength()).strip();
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new java.awt.datatransfer.StringSelection(text), null);
            } catch (javax.swing.text.BadLocationException | IllegalStateException ignored) { }
        });
        inspectExchangeBtn = Ui.button("Inspect exchange", "Inspect the originating HTTP exchange for this finding");
        inspectExchangeBtn.setEnabled(false);
        inspectExchangeBtn.addActionListener(e -> {
            if (selectedIssue != null && selectedIssue.exchangeId() > 0) {
                opensuite.ui.IssueMenu.openOriginatingExchange(issuesTable, ctx, selectedIssue);
            }
        });
        JPanel headingActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        headingActions.setOpaque(false);
        headingActions.add(inspectExchangeBtn);
        headingActions.add(copyAdvisory);
        JPanel heading = new JPanel(new BorderLayout());
        Theme.bind(heading, () -> {
            heading.setBackground(Theme.BG);
            heading.setBorder(BorderFactory.createCompoundBorder(Ui.pad(12, 16, 0, 16),
                    BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Ui.GRID), Ui.pad(0, 0, 10, 0))));
        });
        heading.add(issueHeading, BorderLayout.CENTER);
        heading.add(headingActions, BorderLayout.EAST);
        JScrollPane advisoryScroll = Ui.scroll(issueDetail);
        advisoryScroll.setBorder(null);
        JPanel advisory = new JPanel(new BorderLayout());
        advisory.add(heading, BorderLayout.NORTH);
        advisory.add(advisoryScroll, BorderLayout.CENTER);

        // How the scanner reached the issue. The engine does not record a path, so this says so.
        JTable noPath = new JTable(new javax.swing.table.DefaultTableModel(0, 0));
        noPath.setTableHeader(null);
        JScrollPane pathTab = framed(noPath, "No path available", "No modified requests were recorded for this issue.");
        pathTab.setBorder(null);

        JTable issueLog = new JTable(issueLogModel);
        Ui.styleTable(issueLog);
        Ui.distributeWidths(issueLog, 450, 225, 340, 450);

        // Advisory, Path to issue and Log, then "In-band | Request | Response" in one box.
        JTabbedPane detailTabs = new JTabbedPane();
        detailTabs.setUI(new opensuite.ui.theme.GroupedTabbedPaneUI(3));
        detailTabs.setFont(Ui.PLAIN);
        detailTabs.addTab("Advisory", advisory);
        detailTabs.addTab("Path to issue", pathTab);
        detailTabs.addTab("Log", Ui.scroll(issueLog));
        // The messages here are the scanner's own, sent in-band; the label names them and cannot be chosen.
        detailTabs.addTab("In-band  \u2039", inBandIcon(), new JPanel());
        detailTabs.setEnabledAt(3, false);
        issueTabs = detailTabs;
        detailTabs.addTab("Request", issueRequestTab);
        detailTabs.addTab("Response", issueResponseTab);

        JPanel issuesPanel = new JPanel(new BorderLayout());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, issuesPanel, detailTabs);

        // The menu of the three dots, and the list beside or above the detail.
        JButton more = opensuite.ui.Glyphs.button(opensuite.ui.Glyphs.kebab(), "More actions", null);
        // Which columns show, and putting the list back as it was. A column that is hidden
        // keeps its place at no width, so the others keep their numbers.
        more.addActionListener(e -> {
            JPopupMenu m = new JPopupMenu();
            javax.swing.table.TableColumnModel cm = issuesTable.getColumnModel();
            for (int c = 0; c < issuesModel.getColumnCount(); c++) {
                javax.swing.table.TableColumn col = cm.getColumn(issuesTable.convertColumnIndexToView(c));
                int width = ISSUE_COLUMN_WIDTHS[c];
                JCheckBoxMenuItem it = new JCheckBoxMenuItem(issuesModel.getColumnName(c), col.getMaxWidth() > 0);
                it.setFont(Ui.PLAIN);
                it.addActionListener(a -> showColumn(col, it.isSelected(), width));
                m.add(it);
            }
            m.addSeparator();
            JMenuItem restore = new JMenuItem("Restore default layout");
            restore.setFont(Ui.PLAIN);
            restore.addActionListener(a -> {
                for (int c = 0; c < issuesModel.getColumnCount(); c++) {
                    showColumn(cm.getColumn(issuesTable.convertColumnIndexToView(c)), true, ISSUE_COLUMN_WIDTHS[c]);
                }
                sorter.setSortKeys(java.util.List.of(new javax.swing.RowSorter.SortKey(0, javax.swing.SortOrder.DESCENDING)));
            });
            m.add(restore);
            Ui.showPopup(m, more, more.getWidth() - m.getPreferredSize().width, more.getHeight());
        });
        JComponent layout = opensuite.ui.LayoutIcons.createPair(1, mode -> {
            split.setOrientation(mode == 0 ? JSplitPane.HORIZONTAL_SPLIT : JSplitPane.VERTICAL_SPLIT);
            split.setDividerLocation(mode == 0 ? 0.5 : 0.4);
        });
        JPanel tools = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        tools.setOpaque(false);
        tools.add(searchWrap);
        tools.add(more);
        tools.add(layout);

        // Measure the actual controls, including font scaling and the live inventory count.
        JPanel issuesBar = new JPanel(null) {
            private static final int GAP = 4;

            @Override public Dimension getPreferredSize() {
                Dimension left = filterSide.getPreferredSize(), right = tools.getPreferredSize();
                Insets in = getInsets();
                int width = in.left + left.width + GAP + right.width + in.right;
                int available = getParent() == null ? 0 : getParent().getWidth();
                int height = available > 0 && available < width
                        ? left.height + GAP + right.height : Math.max(left.height, right.height);
                return new Dimension(width, height + in.top + in.bottom);
            }

            @Override public void doLayout() {
                Insets in = getInsets();
                int width = Math.max(0, getWidth() - in.left - in.right);
                Dimension left = filterSide.getPreferredSize(), right = tools.getPreferredSize();
                boolean stack = width < left.width + right.width + GAP;
                int height = Math.max(left.height, right.height);
                filterSide.setBounds(in.left, in.top + (stack ? 0 : (height - left.height) / 2),
                        left.width, left.height);
                tools.setBounds(in.left + Math.max(0, width - right.width),
                        in.top + (stack ? left.height + GAP : (height - right.height) / 2),
                        right.width, right.height);
            }
        };
        issuesBar.setOpaque(false);
        issuesBar.setBorder(Ui.pad(8, 8, 8, 8));
        issuesBar.add(filterSide);
        issuesBar.add(tools);
        issuesPanel.add(issuesBar, BorderLayout.NORTH);
        issuesPanel.add(Ui.scroll(issuesTable), BorderLayout.CENTER);

        split.setBorder(null);
        Ui.balance(split, 0.4);
        return split;
    }

    /** A hairline between the groups of the Issues filter. */
    private static JComponent filterRule() {
        JPanel rule = new JPanel();
        rule.setBackground(Ui.GRID);
        rule.setAlignmentX(Component.LEFT_ALIGNMENT);
        rule.setMaximumSize(new Dimension(Integer.MAX_VALUE, 1));
        rule.setPreferredSize(new Dimension(10, 1));
        JPanel spaced = new JPanel(new BorderLayout());
        spaced.setOpaque(false);
        spaced.setBorder(Ui.pad(4, 0, 11, 0));
        spaced.setAlignmentX(Component.LEFT_ALIGNMENT);
        spaced.add(rule, BorderLayout.CENTER);
        spaced.setMaximumSize(new Dimension(Integer.MAX_VALUE, 16));
        return spaced;
    }

    /** Show or hide one column of a table in place. */
    private static void showColumn(javax.swing.table.TableColumn col, boolean show, int width) {
        col.setMinWidth(show ? 15 : 0);
        col.setMaxWidth(show ? Integer.MAX_VALUE : 0);
        col.setPreferredWidth(show ? width : 0);
        col.setResizable(show);
    }

    /**
     * The issues a report from the Issues tab covers: the rows the table is
     * showing, in the order it shows them. The filter and the sort are what the
     * user sees, so a report of a narrowed list is a report of that list.
     *
     * <p>Kept free of Swing so it can be held to a plain case: the caller passes
     * how many rows show, how a shown row maps to a model row, and what the
     * model holds at a row.
     */
    static List<Issue> listedIssues(int rows, java.util.function.IntUnaryOperator viewToModel,
                                    java.util.function.IntFunction<Issue> issueAtModelRow) {
        List<Issue> out = new ArrayList<>();
        for (int i = 0; i < rows; i++) {
            Issue is = issueAtModelRow.apply(viewToModel.applyAsInt(i));
            if (is != null) out.add(is);
        }
        return out;
    }

    private void exportIssuesReport() {
        List<Issue> listed = listedIssues(issuesTable.getRowCount(), issuesTable::convertRowIndexToModel, issuesModel::issueAt);
        String name = "opensuite-report";
        if (siteFilter != null && selected != null) {
            opensuite.core.SiteProgress.Site st = selected.sites().get(siteFilter);
            if (st != null) name += "-" + st.host().replaceAll("[^A-Za-z0-9.-]", "_");
        }
        opensuite.report.Export.reportDialog(ctx == null ? null : ctx.frame(), listed, name);
    }

    /** A line that reports something going wrong is an error; every other line is information. */
    static String eventType(String line) {
        return java.util.regex.Pattern.compile("(?i)\\b(error|failed|could not|was not accepted)\\b").matcher(line).find() ? "Error" : "Info";
    }

    /** A chronological log of findings as they were detected. */
    private JComponent buildAuditLogTab() {
        auditLogTable = new JTable(auditLogModel);
        Ui.styleTable(auditLogTable);
        Ui.distributeWidths(auditLogTable, 48, 150, 80, 90, 200, 150, 130, 130, 85, 85);
        lightHeader(auditLogTable);
        auditLogGlyphColumn(auditLogTable, 4);   // severity/confidence glyph before the issue type
        // Severity column stays plain dark text: the glyph carries the colour.

        javax.swing.table.TableRowSorter<AuditLogModel> sorter =
                new opensuite.ui.NumberSorter<>(auditLogModel);
        auditLogTable.setRowSorter(sorter);
        Ui.newestFirst(auditLogTable, 0);

        // Filter state shared by the Filter popup and the Search box.
        final java.util.Set<Issue.Severity> enabled = java.util.EnumSet.allOf(Issue.Severity.class);
        final String[] query = { "" };
        final Runnable apply = () -> sorter.setRowFilter(new RowFilter<AuditLogModel, Integer>() {
            @Override public boolean include(Entry<? extends AuditLogModel, ? extends Integer> e) {
                Issue is = auditLogModel.issueAt(e.getIdentifier());
                if (is != null && !enabled.contains(is.severity())) return false;
                String q = query[0].toLowerCase();
                if (q.isEmpty()) return true;
                for (int c = 0; c < e.getValueCount(); c++) {
                    Object v = e.getValue(c);
                    if (v != null && v.toString().toLowerCase().contains(q)) return true;
                }
                return false;
            }
        });

        // ---- Filter button (left): a real per-severity filter ----
        JButton filter = new JButton("Filter", funnelIcon());
        filter.setFont(Ui.PLAIN);
        filter.setFocusPainted(false);
        filter.addActionListener(e -> {
            JPopupMenu m = new JPopupMenu();
            for (Issue.Severity s : Issue.Severity.values()) {
                JCheckBoxMenuItem it = new JCheckBoxMenuItem(s.label(), enabled.contains(s));
                it.addActionListener(a -> {
                    if (it.isSelected()) enabled.add(s); else enabled.remove(s);
                    apply.run();
                });
                m.add(it);
            }
            Ui.showPopup(m, filter, 0, filter.getHeight());
        });

        // ---- Search box (right): a real text filter over all columns ----
        JTextField search = new JTextField(16);
        search.setBorder(null);
        search.setOpaque(false);
        search.getDocument().addDocumentListener(new DocumentListener() {
            private void upd() { query[0] = search.getText().trim(); apply.run(); }
            @Override public void insertUpdate(DocumentEvent e) { upd(); }
            @Override public void removeUpdate(DocumentEvent e) { upd(); }
            @Override public void changedUpdate(DocumentEvent e) { upd(); }
        });
        JPanel searchWrap = new JPanel(new BorderLayout(6, 0));
        searchWrap.setBackground(Theme.BG);
        searchWrap.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Ui.GRID), Ui.pad(3, 8, 3, 8)));
        searchWrap.add(search, BorderLayout.CENTER);
        searchWrap.add(new JLabel(magnifierIcon()), BorderLayout.EAST);

        JPanel bar = new JPanel(new BorderLayout());
        bar.setOpaque(false);
        bar.setBorder(Ui.pad(0, 0, 6, 0));
        bar.add(filter, BorderLayout.WEST);
        bar.add(searchWrap, BorderLayout.EAST);

        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setOpaque(false);
        p.setBorder(Ui.pad(4, 4, 4, 4));
        p.add(bar, BorderLayout.NORTH);
        p.add(Ui.scroll(auditLogTable), BorderLayout.CENTER);
        return p;
    }

    /** The severity/confidence glyph disc in front of an audit-log issue type. */
    private void auditLogGlyphColumn(JTable table, int textCol) {
        table.getColumnModel().getColumn(textCol).setCellRenderer(
            new javax.swing.table.DefaultTableCellRenderer() {
                @Override public Component getTableCellRendererComponent(JTable t, Object v,
                        boolean sel, boolean focus, int row, int column) {
                    super.getTableCellRendererComponent(t, v, sel, focus, row, column);
                    Issue is = auditLogModel.issueAt(t.convertRowIndexToModel(row));
                    if (is != null) setIcon(issueGlyphIcon(is.severity(), is.confidence()));
                    setIconTextGap(7);
                    return this;
                }
            });
    }

    /** A small funnel glyph for the Filter button. */
    private static javax.swing.Icon funnelIcon() {
        int s = 14;
        java.awt.image.BufferedImage img =
                new java.awt.image.BufferedImage(s, s, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(Theme.MUTED);
        g.setStroke(new BasicStroke(1.3f));
        g.drawPolygon(new int[]{1, 13, 8, 6}, new int[]{2, 2, 8, 13}, 4);
        g.dispose();
        return new javax.swing.ImageIcon(img);
    }

    /** A small magnifier glyph for the Search box. */
    private static javax.swing.Icon magnifierIcon() {
        int s = 14;
        java.awt.image.BufferedImage img =
                new java.awt.image.BufferedImage(s, s, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(Theme.MUTED);
        g.setStroke(new BasicStroke(1.4f));
        g.drawOval(2, 2, 7, 7);
        g.drawLine(9, 9, 13, 13);
        g.dispose();
        return new javax.swing.ImageIcon(img);
    }

    // ---------------------------------------------------------------- helpers

    private static void accentise(JButton b) {
        // Plain, like every other button in the app (no orange).
        b.setFocusPainted(false);
    }

    /** Small grey line icons for the summary section headings, dynamically matching {@link Theme#TEXT}. */
    private static javax.swing.Icon sectionIcon(String kind) {
        return new DynamicSectionIcon(kind, -1);
    }

    private static final class DynamicSectionIcon implements javax.swing.Icon {
        private final String kind;
        private final int boxSize;
        private int cachedRgb;
        private javax.swing.Icon cached;

        DynamicSectionIcon(String kind, int boxSize) {
            this.kind = kind;
            this.boxSize = boxSize;
        }

        javax.swing.Icon boxed(int box) {
            return new DynamicSectionIcon(kind, box);
        }

        @Override public int getIconWidth() { return boxSize > 0 ? boxSize : 16 + Ui.fontGrowth(); }
        @Override public int getIconHeight() { return boxSize > 0 ? boxSize : 16 + Ui.fontGrowth(); }

        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            int rgb = Theme.TEXT.getRGB();
            if (cached == null || rgb != cachedRgb) {
                cachedRgb = rgb;
                javax.swing.Icon base = render(kind, Theme.TEXT);
                cached = boxSize > 0 ? opensuite.ui.Glyphs.trimmed(base) : base;
            }
            if (boxSize > 0) {
                cached.paintIcon(c, g, x + (boxSize - cached.getIconWidth()) / 2,
                        y + (boxSize - cached.getIconHeight()) / 2);
            } else {
                cached.paintIcon(c, g, x, y);
            }
        }

        private static javax.swing.Icon render(String kind, Color ink) {
            int s = 16 + Ui.fontGrowth();
            java.awt.image.BufferedImage img =
                    new java.awt.image.BufferedImage(s, s, java.awt.image.BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = img.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g.scale(s / 16.0, s / 16.0);
            g.setColor(ink);
            g.setStroke(new BasicStroke(1.2f));
            switch (kind) {
                case "folder" -> {
                    g.drawLine(2, 5, 6, 5); g.drawLine(6, 5, 7, 4);
                    g.drawRoundRect(2, 5, 12, 8, 2, 2);
                }
                case "gear" -> {
                    g.drawOval(5, 5, 6, 6);
                    for (int a = 0; a < 360; a += 45) {
                        double r = Math.toRadians(a);
                        g.drawLine((int) (8 + 4 * Math.cos(r)), (int) (8 + 4 * Math.sin(r)),
                                   (int) (8 + 6.5 * Math.cos(r)), (int) (8 + 6.5 * Math.sin(r)));
                    }
                }
                case "clock" -> {
                    g.drawOval(2, 2, 12, 12);
                    g.drawLine(8, 8, 8, 4); g.drawLine(8, 8, 11, 9);
                }
                case "warning" -> {
                    g.drawPolygon(new int[]{8, 2, 14}, new int[]{2, 13, 13}, 3);
                    g.drawLine(8, 6, 8, 9);
                    g.fillOval(7, 10, 2, 2);
                }
                case "pencil" -> {
                    g.drawLine(3, 13, 11, 5);
                    g.drawLine(11, 5, 13, 7);
                    g.drawLine(13, 7, 5, 15);
                    g.drawLine(3, 13, 5, 15);
                }
                case "pie" -> {
                    g.drawOval(2, 2, 12, 12);
                    g.drawLine(8, 8, 8, 2);
                    g.drawLine(8, 8, 13, 10);
                }
            }
            g.dispose();
            return new javax.swing.ImageIcon(img);
        }
    }

    // ----------------------------------------------------------- task cards

    /**
     * Collapses a burst of refresh requests into at most one refresh per
     * interval on the event-dispatch thread. {@link #request()} may be called
     * from any thread; the action always runs on the EDT.
     */

    /** Apply queued scan-log entries to the table in one batch (runs on the EDT). */
    private void flushScanLog() {
        List<LogEntry> batch = new ArrayList<>();
        for (LogEntry e; (e = logAddQueue.poll()) != null; ) batch.add(e);
        if (!batch.isEmpty()) { scanLogModel.addAll(batch); for (LogEntry e : batch) auditItemsModel.add(e); }
        if (logHasUpdates) { logHasUpdates = false; scanLogModel.refreshRows(); }
    }

    /** The numbers of the tasks the list has shown, to tell a new one when it arrives. */
    private final java.util.Set<Integer> listed = new java.util.HashSet<>();

    private void rebuildTasks() {
        List<ScanTask> tasks = ctx == null ? List.of() : ctx.tasks();
        ScanTask fresh = null;
        for (ScanTask t : tasks) if (!listed.contains(t.number) && !listed.isEmpty()) fresh = t;
        for (ScanTask t : tasks) listed.add(t.number);
        if (fresh != null) {
            selected = fresh;
            if (dashboardView != null) dashboardView.selectTask("task-" + fresh.number);
        }
        for (Runnable r : dashboardListeners) r.run();
    }

    private void selectTask(ScanTask t) {
        selected = t;
        if (dashboardView != null && t != null) dashboardView.selectTask("task-" + t.number);
    }

    private Window ownerFrame() { return ctx == null ? null : ctx.frame(); }

    /** Rename a task to any label the user types. */
    private void renameTask(ScanTask t) {
        Object input = JOptionPane.showInputDialog(ownerFrame(), "Rename task:",
                "Rename task", JOptionPane.PLAIN_MESSAGE, null, null, t.title());
        if (input == null) return;
        String name = input.toString().trim();
        if (name.isEmpty()) return;
        t.setTitle(name);
        if (ctx != null) ctx.taskChanged(t);
    }

    /** Remove a task from the dashboard after confirmation. */
    private void deleteTask(ScanTask t) {
        int ok = JOptionPane.showConfirmDialog(ownerFrame(),
                "Remove task \"" + t.number + ". " + t.title() + "\" from the dashboard?\n"
                + "Any findings it has already reported are kept.",
                "Delete task", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (ok != JOptionPane.OK_OPTION) return;
        // Really stop the task: cancel() signals its scan loop to stop the engine
        // (spider/active scan/AJAX spider) and exit, so nothing keeps running or
        // accumulating memory in the background after the card is gone.
        t.cancel();
        if (t == liveAudit && ctx != null) ctx.scanChecks().live(false);
        if (t == liveAudit && nativePassiveEngine != null) nativePassiveEngine.setEnabled(false);
        if (t == liveCrawl) opensuite.target.PassiveCrawl.setEnabled(false);
        // The task's config and its already-saved marker go with it; leaving
        // them held every task (deleted included) for the whole session.
        savedOnFinish.remove(t);
        if (selected == t) selected = null;
        if (ctx != null) ctx.removeTask(t);
    }


    // ------------------------------------------------------------ live tasks

    /** "New live task": a live audit or live passive crawl over traffic from the chosen tools. */
    private void newLiveTask() {
            if (opensuite.ui.PreviewMode.ACTIVE) return;
        LiveTaskDialog d = new LiveTaskDialog(ctx, ctx == null ? null : ctx.frame(), null);
        d.setVisible(true);
        if (!d.saved()) return;
        LiveTaskDialog.Result r = d.result();
        ScanTask t = new ScanTask(r.passiveCrawl() ? ScanTask.Type.LIVE_ACTIVE : ScanTask.Type.LIVE_PASSIVE,
                r.title(), r.configuration());
        t.setScope(switch (r.scopeMode()) {
            case "suite" -> "Suite scope";
            case "custom" -> r.customScope() == null ? "Custom scope" : describeScope(r.customScope());
            default -> "Everything";
        });
        t.log((r.passiveCrawl() ? "Live passive crawl" : "Live audit") + " started. " + r.title());
        if (r.passiveCrawl()) t.log(r.passiveSummary());
        if (r.dedupe()) t.log("Ignoring duplicate items based on URL and parameter names");
        t.log("Resource pool: " + r.pool().name());
        liveTaskSettings.put(t, r);
        ctx.addTask(t);
        selectTask(t);
    }

    private static String describeScope(opensuite.core.Scope sc) {
        List<String> parts = new ArrayList<>();
        for (opensuite.core.Scope.Rule rule : sc.include()) if (rule.enabled) parts.add(rule.describe());
        return parts.isEmpty() ? "Custom scope" : String.join(", ", parts);
    }

    /** The gear / Settings: live tasks open their editor, scans show their configuration. */
    private void openTaskSettings(ScanTask task, Component near) {
        if (task == null) {
            JOptionPane.showMessageDialog(near, "Select a task first.", "Task settings", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        boolean live = task.type() == ScanTask.Type.LIVE_PASSIVE || task.type() == ScanTask.Type.LIVE_ACTIVE;
        if (!live) { showTaskConfig(task, near); return; }
        LiveTaskDialog d = new LiveTaskDialog(ctx, ownerFrame() instanceof Frame f ? f : null, task);
        d.setVisible(true);
        if (!d.saved()) return;
        LiveTaskDialog.Result r = d.result();
        liveTaskSettings.put(task, r);
        task.setTitle(r.title());
        task.setScope(switch (r.scopeMode()) {
            case "suite" -> "Suite scope";
            case "custom" -> r.customScope() == null ? "Custom scope" : describeScope(r.customScope());
            default -> "Everything";
        });
        task.log("Settings changed: " + r.title() + " (" + r.configuration() + ")");
        ctx.taskChanged(task);
    }

    // ---------------------------------------------------- audit items / logger

    /** Audit items: one row for each address the audit has worked on, with how far the audit of it has got. */
    private JComponent buildAuditItemsTab() {
        auditItemsTable = new JTable(auditItemsModel);
        Ui.styleTable(auditItemsTable);
        Ui.distributeWidths(auditItemsTable, 40, 110, 280, 125, 100, 60, 80, 60, 95, 160, 160, 80);
        lightHeader(auditItemsTable);
        auditItemsTable.getColumnModel().getColumn(AuditItemsModel.RULES).setCellRenderer(new RulesRunRenderer());
        auditBaseRequest = newEditor(MessageEditor.REQUEST);
        JTextField search = Ui.field("");
        search.putClientProperty("JTextField.placeholderText", "Search");
        javax.swing.table.TableRowSorter<AuditItemsModel> sorter = new opensuite.ui.NumberSorter<>(auditItemsModel);
        auditItemsSorter = sorter;
        auditItemsTable.setRowSorter(sorter);
        search.getDocument().addDocumentListener(new DocumentListener() {
            private void go() {
                auditItemsSearch = search.getText().strip();
                filterTaskTables();
            }
            @Override public void insertUpdate(DocumentEvent e) { go(); }
            @Override public void removeUpdate(DocumentEvent e) { go(); }
            @Override public void changedUpdate(DocumentEvent e) { go(); }
        });
        JButton kebab = opensuite.ui.Glyphs.menuButton("Table layout", () -> opensuite.ui.TableLayoutMenu.build(auditItemsTable));
        JPanel bar = new JPanel(new BorderLayout());
        bar.setOpaque(false);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        right.add(search); right.add(kebab);
        bar.add(right, BorderLayout.EAST);
        JScrollPane sp = new JScrollPane(auditItemsTable);
        sp.setBorder(BorderFactory.createLineBorder(Ui.GRID));

        // Lower pane: the base request, the insertion points list, and the inspector the editor carries.
        JPanel points = new JPanel(new BorderLayout(0, 4));
        points.setOpaque(false);
        points.setBorder(Ui.pad(0, 6, 0, 0));
        JPanel chip = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        chip.setOpaque(false);
        chip.add(Ui.bold("Parameters"));
        points.add(chip, BorderLayout.NORTH);
        javax.swing.table.DefaultTableModel pm = new javax.swing.table.DefaultTableModel(new Object[]{"Parameter", "Type"}, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable pt = new JTable(pm);
        Ui.styleTable(pt);
        points.add(Ui.scroll(pt), BorderLayout.CENTER);
        JPanel info = new JPanel(new BorderLayout());
        info.setOpaque(false);
        JLabel infoHead = Ui.bold("Information");
        infoHead.setBorder(Ui.pad(4, 0, 2, 0));
        info.add(infoHead, BorderLayout.NORTH);
        info.add(Ui.note("Select an audit item to see the first request the audit sent to it and the parameters of that request."), BorderLayout.CENTER);
        points.add(info, BorderLayout.SOUTH);
        // Drawn again only when another item is selected, or when the selected item gets its first request:
        // a table that is filling moves its selection about without the choice changing.
        Object[] showing = {null, null};
        Runnable showItem = () -> {
            int r = auditItemsTable.getSelectedRow();
            AuditItem it = r < 0 ? null : auditItemsModel.at(auditItemsTable.convertRowIndexToModel(r));
            if (it == null) return;
            if (it == showing[0] && it.first == showing[1]) return;
            showing[0] = it;
            showing[1] = it.first;
            pm.setRowCount(0);
            if (it.first == null) { auditBaseRequest.setMessage(null, new HttpMessage(new byte[0])); return; }
            auditBaseRequest.setMessage(it.first.service(), it.first.request());
            for (var prm : it.first.request().parameters()) pm.addRow(new Object[]{prm.name(), prm.type()});
        };
        auditItemsTable.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) showItem.run(); });
        auditItemsModel.addTableModelListener(e -> { if (e.getType() == javax.swing.event.TableModelEvent.UPDATE) showItem.run(); });
        JSplitPane lower = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, auditBaseRequest, points);
        lower.setDividerSize(1);
        Ui.balance(lower, 0.6);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, sp, lower);
        split.setDividerSize(1);
        Ui.balance(split, 0.45);
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setOpaque(false);
        p.add(bar, BorderLayout.NORTH);
        p.add(split, BorderLayout.CENTER);
        return p;
    }

    /** One audit item: an address and what the audit did with it. */
    private static final class AuditItem {
        final String host, url;
        LogEntry first;
        int requests, errors;
        int row = -1;              // where it is in the table now, or -1
        java.util.Date start, end;
        AuditItem(String host, String url) { this.host = host; this.url = url; }
    }

    /**
     * The audit items of the selected task. For an audit that reported its
     * rule starts ({@link opensuite.core.RuleProgress}) the rows are the
     * addresses the engine started a rule on, in the order it first did, and
     * each row says how many of the rules that apply to it have been run and
     * how many of the task's findings are at it. A task that has audited
     * nothing yet, one still crawling for instance, has no rows: what other
     * tasks audited is never shown under it.
     *
     * <p>Requests, errors and times come from the audit requests sent to the
     * address itself.
     */
    private final class AuditItemsModel extends AbstractTableModel {
        private static final int STATUS = 3, RULES = 4, ISSUES = 5;
        private final String[] cols = {"#", "Host", "URL", "Status", "Progress",
                "Issues", "Requests", "Errors", "Parameters", "Start time", "End time", "Comment"};
        private final List<AuditItem> all = new ArrayList<>();       // every address audit traffic was seen for, in order
        private final java.util.Map<String, AuditItem> byKey = new java.util.HashMap<>();
        private List<AuditItem> rows = new ArrayList<>();            // the selected task's own addresses
        private final java.text.DateFormat fmt = new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy");
        private ScanTask shown;
        private boolean byRules;
        private int listed, drawn = -1, issuesDrawn = -1;
        private ScanTask.State stateDrawn;
        private java.util.Map<String, Integer> issues = java.util.Map.of();

        AuditItem at(int r) { return r >= 0 && r < rows.size() ? rows.get(r) : null; }
        opensuite.core.RuleProgress progress() { return byRules && shown != null ? shown.rules() : null; }

        private AuditItem item(String key) {
            AuditItem it = byKey.get(key);
            if (it == null) {
                String site = opensuite.core.RuleProgress.site(key);
                String host = site.substring(site.indexOf("://") + 3);
                if (host.lastIndexOf(':') > host.lastIndexOf(']')) host = host.substring(0, host.lastIndexOf(':'));
                it = new AuditItem(host, key);
                byKey.put(key, it);
                all.add(it);
            }
            return it;
        }

        void add(LogEntry e) {
            if (!"audit".equals(e.tool())) return;
            AuditItem it = item(opensuite.core.RuleProgress.key(e.service().url() + e.request().path()));
            if (it.first == null) { it.first = e; it.start = e.time(); }
            it.requests++;
            if (!e.error().isEmpty()) it.errors++;
            it.end = e.time();
            if (it.row >= 0 && it.row < rows.size() && rows.get(it.row) == it) {
                fireTableRowsUpdated(it.row, it.row);
            }
        }

        /** Bring the table in line with the selected task: its rows, and whatever has changed in them. */
        void sync(ScanTask t, List<Issue> allIssues, int issuesStamp) {
            opensuite.core.RuleProgress p = t == null ? null : t.rules();
            boolean now = p != null && p.known();
            if (t != shown || now != byRules) {
                for (AuditItem it : rows) it.row = -1;
                shown = t;
                byRules = now;
                listed = 0;
                drawn = issuesDrawn = -1;
                // A task that has audited nothing yet (still crawling, say) has no rows:
                // the addresses other tasks audited are theirs, not this one's.
                rows = new ArrayList<>();
                fireTableDataChanged();
            }
            if (byRules) {
                List<String> more = p.addresses(listed);
                if (!more.isEmpty()) {
                    int from = rows.size();
                    for (String a : more) { AuditItem it = item(a); it.row = rows.size(); rows.add(it); }
                    listed += more.size();
                    fireTableRowsInserted(from, rows.size() - 1);
                }
            }
            boolean changed = false;
            if (issuesDrawn != issuesStamp) {
                issuesDrawn = issuesStamp;
                java.util.Map<String, Integer> counts = new java.util.HashMap<>();
                if (byRules) {
                    String source = "Scan " + t.number;
                    for (Issue is : allIssues) {
                        if (is.service() == null || !is.foundBy(source)) continue;
                        counts.merge(opensuite.core.RuleProgress.key(is.service().url() + (is.path() == null ? "/" : is.path())), 1, Integer::sum);
                    }
                }
                if (!counts.equals(issues)) { issues = counts; changed = true; }
            }
            int version = p == null ? 0 : p.version();
            ScanTask.State state = t == null ? null : t.state();
            if (version != drawn || state != stateDrawn) { drawn = version; stateDrawn = state; changed = true; }
            if (changed && !rows.isEmpty()) fireTableRowsUpdated(0, rows.size() - 1);
        }

        /** Where an address stands: every rule run on it, or what the scan is doing while some are not. */
        private String status(AuditItem it) {
            opensuite.core.RuleProgress p = progress();
            if (p == null) return "";
            opensuite.core.RuleProgress.Count c = p.count(it.url);
            if (c != null && c.done()) return "Finished";
            return shown.state() == ScanTask.State.RUNNING ? "Scanning" : shown.state() == ScanTask.State.PAUSED ? "Paused" : "Stopped";
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == RULES ? opensuite.core.RuleProgress.Count.class : Object.class; }
        @Override public Object getValueAt(int r, int c) {
            AuditItem it = rows.get(r);
            return switch (c) {
                case 0 -> r + 1;
                case 1 -> it.host;
                case 2 -> it.url;
                case STATUS -> status(it);
                case RULES -> progress() == null ? null : progress().count(it.url);
                case ISSUES -> progress() == null ? "" : issues.getOrDefault(it.url, 0);
                case 6 -> it.requests;
                case 7 -> it.errors;
                case 8 -> it.first == null ? "" : it.first.request().parameters().size();
                case 9 -> it.start == null ? "" : fmt.format(it.start);
                case 10 -> it.end == null ? "" : fmt.format(it.end);
                default -> "";
            };
        }
    }

    /**
     * How far the audit of an address has got: a percentage and a small bar.
     * It is a rough guide: the checks differ a great deal in size, so it does
     * not move evenly.
     */
    private final class RulesRunRenderer extends javax.swing.table.DefaultTableCellRenderer {
        private int percent = -1;

        @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
            super.getTableCellRendererComponent(t, "", sel, f, r, c);
            setToolTipText(null);
            percent = -1;
            AuditItem it = auditItemsModel.at(t.convertRowIndexToModel(r));
            opensuite.core.RuleProgress p = auditItemsModel.progress();
            if (it == null || p == null || !(v instanceof opensuite.core.RuleProgress.Count n)) return this;
            percent = n.total() == 0 ? 100 : n.percent();
            return this;
        }

        @Override protected void paintComponent(Graphics g0) {
            super.paintComponent(g0);
            if (percent < 0) return;
            Graphics2D g = (Graphics2D) g0.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB);
            g.setFont(getFont());
            FontMetrics fm = g.getFontMetrics();
            int pad = Ui.em(6), textW = fm.stringWidth("100%"), gap = Ui.em(6);
            int barH = Math.max(4, Ui.em(5)), barW = Math.max(0, getWidth() - pad * 2 - textW - gap);
            int y = (getHeight() - barH) / 2;
            if (barW >= Ui.em(16)) {
                g.setColor(Theme.BORDER);
                g.fillRoundRect(pad, y, barW, barH, barH, barH);
                int fill = (int) Math.round(barW * percent / 100.0);
                if (fill > 0) {
                    g.setColor(percent >= 100 ? finishedGreen() : Theme.ACCENT);
                    g.fillRoundRect(pad, y, Math.max(barH, fill), barH, barH, barH);
                }
            }
            String text = percent + "%";
            g.setColor(getForeground());
            g.drawString(text, getWidth() - pad - fm.stringWidth(text), (getHeight() - fm.getHeight()) / 2 + fm.getAscent());
            g.dispose();
        }
    }

    private static String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /** Logger: the task's own traffic, the same table and viewer as the crawl window. */
    private JComponent buildTaskLoggerTab() {
        JTable table = new JTable(scanLogModel);
        Ui.styleTable(table);
        Ui.distributeWidths(table, 48, 95, 60, 70, 170, 200, 150, 60, 70);
        lightHeader(table);
        taskLogSorter = new opensuite.ui.NumberSorter<>(scanLogModel);
        table.setRowSorter(taskLogSorter);
        Ui.newestFirst(table, 0);
        MessageEditor req = newEditor(MessageEditor.REQUEST);
        MessageEditor resp = newEditor(MessageEditor.RESPONSE);
        table.getSelectionModel().addListSelectionListener(e -> {
            int row = table.getSelectedRow();
            if (row < 0) return;
            LogEntry en = scanLogModel.at(table.convertRowIndexToModel(row));
            if (en == null) return;
            req.setMessage(en.service(), en.request());
            if (en.response() != null) resp.setMessage(en.service(), en.response(), en.request());
        });
        JButton capture = Ui.filterButton();
        capture.setText("Capture filter: this task's traffic | Capturing requests up to 1MB; capturing responses up to 1MB");
        JCheckBox logging = Ui.check("Logging on", true);
        JPanel captureBar = Ui.filterBar(capture, logging, opensuite.ui.Glyphs.button(opensuite.ui.Glyphs.help(), "Live traffic generated by this task", null));
        JButton view = Ui.filterButton();
        view.setText("View filter: Showing all items");
        JTextField search = Ui.field("");
        search.putClientProperty("JTextField.placeholderText", "Search");
        JButton kebab = opensuite.ui.Glyphs.menuButton("Table layout", () -> opensuite.ui.TableLayoutMenu.build(table));
        JPanel viewBar = Ui.filterBar(view, search, kebab);
        JScrollPane logScroll = new JScrollPane(table);
        logScroll.setBorder(BorderFactory.createLineBorder(Ui.GRID));
        JSplitPane detail = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, req, resp);
        detail.setDividerSize(1);
        Ui.balance(detail, 0.5);
        JSplitPane logger = new JSplitPane(JSplitPane.VERTICAL_SPLIT, logScroll, detail);
        logger.setDividerSize(1);
        Ui.balance(logger, 0.5);
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setOpaque(false);
        p.add(Ui.vbox(captureBar, viewBar), BorderLayout.NORTH);
        p.add(logger, BorderLayout.CENTER);
        return p;
    }

    // ------------------------------------------------------------ detached view

    /** What the main pane shows while the task detail is open in its own window. */
    private JComponent buildDetachedCard() {
        JPanel col = new JPanel();
        col.setLayout(new BoxLayout(col, BoxLayout.Y_AXIS));
        col.setOpaque(false);
        JLabel icon = new JLabel(opensuite.ui.Glyphs.export(56, Theme.BORDER));
        JLabel h = Ui.heading("Task is in detached view");
        JLabel t = Ui.label("Task detail is open in another window.");
        t.setForeground(Theme.MUTED);
        JButton front = Ui.button("Bring to front", "Raise the task window");
        JButton attach = Ui.primaryButton("Re-attach tab", "Return the task detail to the dashboard");
        front.addActionListener(e -> { if (detachedFrame != null) { detachedFrame.toFront(); detachedFrame.requestFocus(); } });
        attach.addActionListener(e -> reattachTask());
        JPanel btns = Ui.row(front, attach);
        for (JComponent c : new JComponent[]{icon, h, t, btns}) { c.setAlignmentX(Component.CENTER_ALIGNMENT); col.add(c); col.add(Box.createVerticalStrut(10)); }
        JPanel wrap = new JPanel(new GridBagLayout());
        wrap.setOpaque(false);
        wrap.add(col, new GridBagConstraints());
        return wrap;
    }

    private void reattachTask() {
        if (detachedFrame == null) return;
        JFrame f = detachedFrame;
        detachedFrame = null;
        detachedTask = null;
        f.getContentPane().removeAll();
        f.dispose();
        if (dashboardView != null) {
            dashboardView.unmountCustomCard("detached");
            dashboardView.refresh();
        }
    }

    /** Open the selected task's detail in its own window; the dashboard shows a placeholder until it is re-attached. */
    private void openTaskWindow(ScanTask t) {
        selectTask(t);
        if (detachedFrame != null) { detachedFrame.toFront(); return; }
        JFrame f = new JFrame(t.number + ". " + t.title());
        f.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        detachedFrame = f;
        detachedTask = t;

        JTextField title = Ui.field(t.title());
        title.setFont(Ui.HEADING);
        title.addActionListener(e -> { String n = title.getText().strip(); if (!n.isEmpty()) { t.setTitle(n); f.setTitle(t.number + ". " + n); ctx.taskChanged(t); } });
        JPanel head = new JPanel(new BorderLayout(8, 0));
        head.setOpaque(false);
        head.setBorder(Ui.pad(8, 10, 4, 10));
        JButton back = Glyphs.button(Glyphs.arrow(16, Theme.ICON, 3), "Re-attach to the dashboard", this::reattachTask);
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.setOpaque(false);
        left.add(back);
        left.add(Ui.label(t.number + "."));
        left.add(title);
        head.add(left, BorderLayout.WEST);
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        controls.setOpaque(false);
        controls.add(Glyphs.button(Glyphs.gear(17, Theme.TEXT), "Task settings", () -> openTaskSettings(t, f.getContentPane())));
        controls.add(Glyphs.button(Glyphs.help(17, Theme.TEXT), "Documentation", () -> opensuite.ui.AboutDialog.open(opensuite.ui.Unbuilt.DOCS_URL)));
        head.add(controls, BorderLayout.EAST);

        JPanel body = new JPanel(new BorderLayout());
        body.add(head, BorderLayout.NORTH);
        body.add(Ui.note("Detached task view: " + t.title()), BorderLayout.CENTER);
        f.setContentPane(body);
        f.setSize(1100, 720);
        f.setLocationRelativeTo(ownerFrame());
        f.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override public void windowClosing(java.awt.event.WindowEvent e) { reattachTask(); }
        });
        if (dashboardView != null) dashboardView.refresh();
        f.setVisible(true);
    }

    private void refreshRight() {
        for (Runnable r : dashboardListeners) r.run();
    }

    // The shared issue list as last seen, and which task's slice the tables show.
    private List<Issue> allIssues = new ArrayList<>();
    private int issuesStamp;
    private ScanTask tablesFor;
    private int tablesStamp = -1;

    /**
     * Fill the Summary, Issues and Audit log tables for the selected task: a
     * scan task shows only what it found, the live audit shows the shared set.
     * Rebuilt only when the task or the issue list has changed, so the
     * once-a-second progress refresh does not reset the tables' selection.
     */
    private static boolean isLiveAuditIssue(Issue is) {
        if (is == null) return false;
        String src = is.source();
        return src != null && (src.startsWith("Passive (") || "Live audit".equals(src));
    }

    private void applyIssueTables() {
        ScanTask t = selected;
        if (t == tablesFor && issuesStamp == tablesStamp) return;
        tablesFor = t;
        tablesStamp = issuesStamp;
        List<Issue> rows = allIssues;
        if (t != null && t.type() != ScanTask.Type.LIVE_PASSIVE) {
            String source = "Scan " + t.number;
            rows = new ArrayList<>();
            for (Issue i : allIssues) if (i.foundBy(source) && atShownSite(i.service())) rows.add(i);
        }
        boolean liveSummary = t != null && t.type() == ScanTask.Type.LIVE_PASSIVE && !PreviewMode.ACTIVE;
        List<Issue> summaryRows = new ArrayList<>();
        int inventory = t == liveAudit ? liveInventoryCount : 0;
        for (Issue i : rows) {
            if (i == null) continue;
            if (i.isInventory()) {
                if (t != liveAudit) inventory++;
                continue;
            }
            if (i.isDismissed()) continue;
            if (liveSummary && !isLiveAuditIssue(i)) continue;
            summaryRows.add(i);
        }
        JToggleButton inventoryView = issueViews.get("INVENTORY");
        if (inventoryView != null) inventoryView.setText("Inventory (" + inventory + ")");
        summaryModel.setIssues(summaryRows);
        issuesModel.setIssues(rows);
        auditLogModel.setIssues(rows);
    }

    private void onIssuesChanged() {
        List<Issue> all = ctx == null ? new ArrayList<>() : ctx.issues();
        all.sort(java.util.Comparator.comparingInt(Issue::rank));
        allIssues = all;
        issuesStamp++;
        // The live audit task badges reflect all active (non-dismissed) live/passive issues, including leads.
        if (liveAudit != null) {
            int h = 0, m = 0, l = 0, i = 0;
            liveInventoryCount = 0;
            for (Issue is : all) {
                if (is == null) continue;
                if (is.isInventory()) { liveInventoryCount++; continue; }
                if (is.isDismissed()) continue;
                if (!PreviewMode.ACTIVE && !isLiveAuditIssue(is)) continue;
                switch (is.severity()) {
                    case HIGH -> h++; case MEDIUM -> m++; case LOW -> l++; default -> i++;
                }
            }
            liveAudit.setCounts(h, m, l, i);
            if (ctx != null) ctx.taskChanged(liveAudit);
        }
        refreshRight();
    }

    private void onIssueRowSelected(ListSelectionEvent e) {
        if (e.getValueIsAdjusting()) return;
        int viewRow = issuesTable.getSelectedRow();
        if (viewRow < 0) {
            if (selectedIssue == null) return;
            selectedIssue = null;
            issueHeading.setText(" ");
            issueHeading.setIcon(null);
            issueDetail.setText("");
            issueLogModel.setRowCount(0);
            for (MessageEditor editor : new MessageEditor[]{issueRequest, issueResponse}) {
                if (editor == null) continue;
                editor.setNote("");
                editor.setMessage(null, null);
                editor.mark();
            }
            if (inspectExchangeBtn != null) {
                inspectExchangeBtn.setEnabled(false);
                inspectExchangeBtn.setText("Inspect exchange");
            }
            return;
        }
        Issue is = issuesModel.issueAt(issuesTable.convertRowIndexToModel(viewRow));
        selectedIssue = is;
        if (inspectExchangeBtn != null) {
            boolean hasEx = is != null && is.exchangeId() > 0;
            inspectExchangeBtn.setEnabled(hasEx);
            inspectExchangeBtn.setText(hasEx ? "Inspect exchange #" + is.exchangeId() : "Inspect exchange");
        }
        if (is == null) return;

        issueHeading.setText(is.title());
        issueHeading.setIcon(issueGlyphIcon(is.severity(), is.confidence()));
        issueDetail.setText(opensuite.ui.Advisory.renderBody(is));
        issueDetail.setCaretPosition(0);
        issueLogModel.setRowCount(0);
        issueLogModel.addRow(new Object[]{ new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy").format(new java.util.Date(is.time())),
                is.source(), "Issue found", is.comment() });

        // Findings on the same engine message now share one request/response
        // pair, so hand the viewer its own copy: the editors are read-only here,
        // but an action that ever mutated the shown message in place must not
        // reach back into the sibling findings' evidence.
        HttpMessage req = is.request() == null ? null : is.request().copy();
        HttpMessage resp = is.response() == null ? null : is.response().copy();
        if ((req == null || resp == null) && is.exchangeId() > 0 && ctx != null) {
            LogEntry orig = ctx.store().byNumber(is.exchangeId());
            if (orig != null) {
                if (req == null && orig.request() != null) req = orig.request().copy();
                if (resp == null && orig.response() != null) resp = orig.response().copy();
            }
        }
        if (issueRequest != null) {
            issueRequest.setMessage(is.service(), req);
        }
        if (issueResponse != null) {
            issueResponse.setMessage(is.service(), resp, req == null ? null : req.copy());
        }
        if (issueTabs != null && is.evidenceSection() != null)
            issueTabs.setSelectedComponent(is.requestEvidence() ? issueRequestTab : issueResponseTab);
        opensuite.ui.IssueMenu.markEvidence(is, issueRequest, issueResponse);
    }

    // --------------------------------------------------------- the sites of a scan

    /** Whether something at this service belongs to what the tabs show: every site, or the one chosen. */
    static final int TREE_PATHS = 200, TREE_ROWS = 20000;

    /** Each site of a scan, with how it stands, over the paths the crawl has found at it. */
    private java.util.Map<String, List<String>> siteTreeOf(ScanTask t) {
        java.util.Map<String, java.util.Set<String>> paths = new java.util.LinkedHashMap<>();
        for (opensuite.core.SiteProgress.Site st : t.sites().all()) paths.put(st.site().toLowerCase(java.util.Locale.ROOT), new java.util.TreeSet<>());
        int looked = 0;
        for (int i = scanLogModel.getRowCount() - 1; i >= 0 && looked < TREE_ROWS; i--, looked++) {
            LogEntry en = scanLogModel.at(i);
            if (en == null || en.service() == null || !"crawl".equals(en.tool())
                    || (en.time() != null && en.time().getTime() < t.startedAt())) continue;
            java.util.Set<String> at = paths.get(en.service().url().toLowerCase(java.util.Locale.ROOT));
            if (at == null || at.size() >= TREE_PATHS) continue;
            String p = en.pathAndQuery();
            int q = p == null ? -1 : p.indexOf('?');
            if (p != null) at.add(q < 0 ? p : p.substring(0, q));
        }
        java.util.Map<String, List<String>> out = new java.util.LinkedHashMap<>();
        for (opensuite.core.SiteProgress.Site st : t.sites().all()) {
            java.util.Set<String> at = paths.get(st.site().toLowerCase(java.util.Locale.ROOT));
            out.put(st.host() + "  (" + st.status().label() + ", " + at.size() + (at.size() == 1 ? " path)" : " paths)"), new ArrayList<>(at));
        }
        return out;
    }

    private boolean atShownSite(HttpService svc) {
        return siteFilter == null || (svc != null && svc.url().equalsIgnoreCase(siteFilter));
    }

    /** Narrow every tab of the selected task to one of its sites, or back to all of them with null. */
    private void showSite(String site) {
        if (java.util.Objects.equals(site, siteFilter)) return;
        siteFilter = site;
        tablesStamp = -1;
        filterTaskTables();
        refreshRight();
    }

    /** The Audit items and Logger tables: what was searched for, at the site shown. */
    private void filterTaskTables() {
        final String site = siteFilter;
        if (auditItemsSorter != null) {
            java.util.List<RowFilter<Object, Object>> both = new ArrayList<>();
            if (!auditItemsSearch.isEmpty()) both.add(RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(auditItemsSearch)));
            if (site != null) both.add(new RowFilter<Object, Object>() {
                @Override public boolean include(Entry<?, ?> en) {
                    AuditItem it = auditItemsModel.at((Integer) en.getIdentifier());
                    return it != null && opensuite.core.RuleProgress.site(it.url).equalsIgnoreCase(opensuite.core.RuleProgress.site(site));
                }
            });
            auditItemsSorter.setRowFilter(both.isEmpty() ? null : RowFilter.andFilter(both));
        }
        if (taskLogSorter != null) {
            taskLogSorter.setRowFilter(site == null ? null : new RowFilter<ScanLogModel, Integer>() {
                @Override public boolean include(Entry<? extends ScanLogModel, ? extends Integer> en) {
                    LogEntry le = scanLogModel.at(en.getIdentifier());
                    return le != null && le.service() != null && le.service().url().equalsIgnoreCase(site);
                }
            });
        }
    }

    private ScanTask sitesSyncedFor;

    /** Bring the multi-site summary table in line with the selected task. */
    private void syncSites(ScanTask t) {
        opensuite.core.SiteProgress sp = t == null ? null : t.sites();
        boolean several = sp != null && sp.several();
        if (t != sitesSyncedFor) {
            sitesSyncedFor = t;
            if (siteFilter != null) { siteFilter = null; tablesStamp = -1; filterTaskTables(); }
        }
        if (sitesCard == null) return;
        sitesModel.sync(several ? t : null);
        if (sitesCard.isVisible() != several) { sitesCard.setVisible(several); sitesCard.revalidate(); }
        if (several) {
            int rowsShown = Math.min(8, sitesModel.getRowCount());
            int h = sitesTable.getTableHeader().getPreferredSize().height + rowsShown * sitesTable.getRowHeight() + 4;
            if (sitesScroll.getPreferredSize().height != h) {
                sitesScroll.setPreferredSize(new Dimension(10, h));
                sitesCard.revalidate();
            }
        }
    }

    /** The sites of a scan of several, one to a row: where each has got to and what it has produced. */
    private final class SitesModel extends AbstractTableModel {
        private final String[] cols = {"Site", "Status", "Locations", "Requests", "Issues"};
        private List<opensuite.core.SiteProgress.Site> rows = List.of();
        private java.util.Map<String, Integer> requests = java.util.Map.of(), issues = java.util.Map.of();

        opensuite.core.SiteProgress.Site at(int r) { return r >= 0 && r < rows.size() ? rows.get(r) : null; }

        void sync(ScanTask t) {
            List<opensuite.core.SiteProgress.Site> now = t == null ? List.of() : t.sites().all();
            java.util.Map<String, Integer> req = new java.util.HashMap<>(), iss = new java.util.HashMap<>();
            if (t != null) {
                // Requests are the scan's own to that site since it started; issues are those this scan found there.
                for (int i = 0; i < scanLogModel.getRowCount(); i++) {
                    LogEntry e = scanLogModel.at(i);
                    if (e == null || e.service() == null || !isScanEntry(e)
                            || (e.time() != null && e.time().getTime() < t.startedAt())) continue;
                    req.merge(e.service().url().toLowerCase(java.util.Locale.ROOT), 1, Integer::sum);
                }
                String source = "Scan " + t.number;
                for (Issue is : allIssues) {
                    if (is.service() == null || !is.foundBy(source)) continue;
                    iss.merge(is.service().url().toLowerCase(java.util.Locale.ROOT), 1, Integer::sum);
                }
            }
            boolean sameRows = now.size() == rows.size();
            if (sameRows) for (int i = 0; i < now.size(); i++) if (now.get(i) != rows.get(i)) { sameRows = false; break; }
            rows = now;
            requests = req;
            issues = iss;
            if (!sameRows) fireTableDataChanged();
            else if (!rows.isEmpty()) fireTableRowsUpdated(0, rows.size() - 1);
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c >= 2 ? Integer.class : String.class; }
        @Override public Object getValueAt(int r, int c) {
            opensuite.core.SiteProgress.Site st = rows.get(r);
            String key = st.site().toLowerCase(java.util.Locale.ROOT);
            return switch (c) {
                case 0 -> st.host();
                case 1 -> st.skipAsked() && !st.status().over() ? "Skipping" : st.status().label();
                case 2 -> st.locations();
                case 3 -> requests.getOrDefault(key, 0);
                default -> issues.getOrDefault(key, 0);
            };
        }
    }

    // --------------------------------------------------------- table model

    /** Package-private accessors for deterministic UI & performance verification. */
    JTable issuesTable() { return issuesTable; }
    IssueTableModel issuesModel() { return issuesModel; }
    JTextField issuesSearchField() { return issuesSearchField; }
    MessageEditor issueResponseEditor() { return issueResponse; }

    /** Backs both the summary and issues tables from a shared issue list. */
    static final class IssueTableModel extends AbstractTableModel {
        static final java.util.concurrent.atomic.AtomicInteger STRING_PARSE_COUNT =
                new java.util.concurrent.atomic.AtomicInteger();

        private final String[] columns;
        private final boolean full;   // the Issues tab: the full column set
        private List<Issue> rows = new ArrayList<>();
        private final java.text.DateFormat fmt = java.text.DateFormat.getTimeInstance(java.text.DateFormat.MEDIUM);
        private final java.text.DateFormat dateFmt = new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy");

        static long secondBucketMillis(long epochMillis) {
            return Math.floorDiv(epochMillis, 1000L) * 1000L;
        }

        /** The moment a Time cell stands for, so the column sorts by time without string parsing. */
        static long moment(Object cell) {
            if (cell instanceof Number n) return secondBucketMillis(n.longValue());
            if (cell == null) return 0L;
            STRING_PARSE_COUNT.incrementAndGet();
            try { return new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy").parse(String.valueOf(cell)).getTime(); }
            catch (java.text.ParseException e) { return 0L; }
        }

        String formatTime(Object value) {
            if (value instanceof Number n) return dateFmt.format(new java.util.Date(n.longValue()));
            return value == null ? "" : value.toString();
        }

        /** The host with its scheme. */
        private static String site(Issue i) { return i.service() == null ? i.host() : i.service().url(); }

        IssueTableModel(String[] columns) {
            this.columns = columns;
            this.full = columns.length >= 9;
        }

        void setIssues(List<Issue> issues) {
            this.rows = issues;
            fireTableDataChanged();
        }

        Issue issueAt(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return columns.length; }
        @Override public String getColumnName(int c) { return columns[c]; }
        @Override public Class<?> getColumnClass(int c) { return (full && c == 0) ? Long.class : String.class; }

        // Only the Comment column of the full Issues table is editable.
        @Override public boolean isCellEditable(int r, int c) { return full && c == 8; }
        @Override public void setValueAt(Object v, int r, int c) {
            if (full && c == 8) rows.get(r).setComment(v == null ? "" : v.toString());
        }

        @Override public Object getValueAt(int r, int c) {
            Issue i = rows.get(r);
            if (full) {
                return switch (c) {
                    case 0 -> Long.valueOf(secondBucketMillis(i.time()));
                    case 1 -> i.source();
                    case 2 -> i.displayTitle();
                    case 3 -> site(i);
                    case 4 -> i.path();
                    case 5 -> i.param() == null ? "" : i.param();
                    case 6 -> i.severityLabel();
                    case 7 -> i.confidence().label();
                    default -> i.comment();
                };
            }
            return switch (c) {
                case 0 -> i.displayTitle();
                case 1 -> site(i);
                case 2 -> dateFmt.format(new java.util.Date(i.time()));
                default -> "";
            };
        }

        Issue.Severity severityAt(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row).severity() : null;
        }

        Issue.Confidence confidenceAt(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row).confidence() : null;
        }
    }

    /** The Audit log: every finding in the order it was detected. */
    private static final class AuditLogModel extends AbstractTableModel {
        private final String[] cols = {"#", "Time", "Source", "Action", "Issue type",
                "Host", "Path", "Insertion point", "Severity", "Confidence"};
        private List<Issue> rows = new ArrayList<>();
        private final java.text.DateFormat fmt = new java.text.SimpleDateFormat("HH:mm:ss dd MMM yyyy");
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Integer.class : String.class; }

        void setIssues(List<Issue> issues) {
            List<Issue> copy = new ArrayList<>(issues);
            copy.sort(java.util.Comparator.comparingLong(Issue::time));
            rows = copy;
            fireTableDataChanged();
        }

        Issue issueAt(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            Issue i = rows.get(r);
            return switch (c) {
                case 0 -> r + 1;
                case 1 -> fmt.format(new java.util.Date(i.time()));
                case 2 -> i.source();
                case 3 -> "Issue present";
                case 4 -> i.title();
                case 5 -> i.host();
                case 6 -> i.path();
                case 7 -> i.param() == null ? "" : i.param();
                case 8 -> i.severityLabel();
                default -> i.confidence().label();
            };
        }
    }

    /** Live model for the crawl window's Logger: the engine's HTTP traffic. */
    private static final class ScanLogModel extends AbstractTableModel {
        /** Upper bound on live-log rows held in memory. A long scan can stream a
         *  huge amount of traffic; keeping only the most recent rows bounds the
         *  table's memory while still showing the live tail. */
        private static final int MAX_ROWS = 50_000;

        private final String[] cols = {"#", "Time", "Tool", "Method", "Host",
                "Path", "Query", "Status", "Length"};
        private final List<LogEntry> rows = new ArrayList<>();
        private final java.text.DateFormat fmt =
                java.text.DateFormat.getTimeInstance(java.text.DateFormat.MEDIUM);

        void add(LogEntry e) {
            rows.add(e);
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
            trim();
        }
        void addAll(List<LogEntry> es) {
            if (es.isEmpty()) return;
            int from = rows.size();
            rows.addAll(es);
            fireTableRowsInserted(from, rows.size() - 1);
            trim();
        }
        /** Drop the oldest rows once the cap is exceeded, so the log cannot grow
         *  without bound during a very long scan. */
        private void trim() {
            if (rows.size() <= MAX_ROWS) return;
            rows.subList(0, rows.size() - MAX_ROWS).clear();
            fireTableDataChanged();
        }
        /** Repaint existing rows in one event, for a batch of in-place updates. */
        void refreshRows() {
            if (!rows.isEmpty()) fireTableRowsUpdated(0, rows.size() - 1);
        }
        void updated(LogEntry e) {
            int i = rows.indexOf(e);
            if (i >= 0) fireTableRowsUpdated(i, i);
        }
        LogEntry at(int r) { return (r >= 0 && r < rows.size()) ? rows.get(r) : null; }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Integer.class : String.class; }
        @Override public Object getValueAt(int r, int c) {
            LogEntry e = rows.get(r);
            return switch (c) {
                case 0 -> e.number();
                case 1 -> fmt.format(e.time());
                case 2 -> e.tool();
                case 3 -> e.request() == null ? "" : e.request().method();
                case 4 -> e.service() == null ? "" : e.service().host();
                case 5 -> e.request() == null ? "" : e.request().path();
                case 6 -> e.request() == null ? "" : e.request().query();
                case 7 -> e.status() == 0 ? "" : String.valueOf(e.status());
                default -> e.responseLen() == 0 ? "" : String.valueOf(e.responseLen());
            };
        }
    }

    /** Set every paused task running again, with the passive work behind the live tasks. */
    private void resumeAllTasks() {
            if (opensuite.ui.PreviewMode.ACTIVE) return;
        if (ctx == null) return;
        for (ScanTask t : ctx.tasks()) if (t.state() == ScanTask.State.PAUSED) {
            t.setState(ScanTask.State.RUNNING);
            if (t == liveAudit) {
                if (nativePassiveEngine != null) nativePassiveEngine.setEnabled(true);
            }
            if (t == liveCrawl) opensuite.target.PassiveCrawl.setEnabled(true);
            ctx.taskChanged(t);
        }
    }

    /** Pause every running task: scans, and the live tasks with the passive work behind them. */
    private void pauseAllTasks() {
        if (ctx == null) return;
        for (ScanTask t : ctx.tasks()) if (t.state() == ScanTask.State.RUNNING) {
            t.setState(ScanTask.State.PAUSED);
            if (t == liveAudit) ctx.scanChecks().live(false);
            if (t == liveAudit && nativePassiveEngine != null) nativePassiveEngine.setEnabled(false);
            if (t == liveCrawl) opensuite.target.PassiveCrawl.setEnabled(false);
            ctx.taskChanged(t);
        }
    }
}
