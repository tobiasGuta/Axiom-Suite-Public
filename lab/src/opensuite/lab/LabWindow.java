package opensuite.lab;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.ui.*;
import opensuite.ui.api.*;
import opensuite.ui.api.SettingsDialogHost.PageSpec;
import opensuite.ui.api.SettingsDialogHost.ScopeKind;
import opensuite.ui.api.WorkbenchHost.ExecutionProfile;
import opensuite.ui.api.WorkbenchHost.TelemetrySnapshot;
import opensuite.ui.api.WorkbenchHost.ToolDescriptor;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.SidePanelSettings;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import static opensuite.lab.Policy.*;

/** Restricted composition root binding the canonical {@link WorkbenchShell} and {@link SettingsWindow}. */
final class LabWindow {
    static final int DASHBOARD=0,TARGET=1,PROXY_TAB=2,REPEATER=4;
    static final String[] TOOLS={"Dashboard","Target","Proxy","Intruder","Repeater","Collaborator",
            "Sequencer","Decoder","Comparer","Logger","Organizer","Extensions","Discover"};
    private static final HttpService ORIGIN_SERVICE = HttpService.parse(ORIGIN);

    final WorkbenchShell shell;
    final JFrame frame;
    final JTabbedPane tabs;
    final SettingsHost settingsHost;
    final Settings settings;
    final CapabilitySet capabilities;
    final SettingsDialogHost settingsDialogHost;
    final DashboardView dashboardView;
    final ProxyView proxyView;
    final TargetView targetView;
    final RepeaterView repeaterView;
    final JTextField filter;
    final JTable history;
    final JTable targets;
    final JTree tree;
    final EditorPair proxy,target;

    private final AtomicBoolean pending=new AtomicBoolean();
    private final AtomicLong sessionEpoch=new AtomicLong(0);
    private final HistorySource historySource;
    private final RepeaterSession repeaterSession;
    private final List<Runnable> proxyChangedListeners=new CopyOnWriteArrayList<>();
    private final List<Runnable> targetChangedListeners=new CopyOnWriteArrayList<>();
    private final List<Runnable> dashboardChangedListeners=new CopyOnWriteArrayList<>();
    private final List<Runnable> repeaterSessionListeners=new CopyOnWriteArrayList<>();
    private final List<Runnable> telemetryListeners=new CopyOnWriteArrayList<>();
    private List<HttpExchange> snapshot=List.of();
    private List<HttpRecord> records=List.of();
    private volatile boolean disposed;
    private final boolean active;

    static LabWindow open(HistorySource history,RepeaterSession repeater,SettingsHost settingsHost,Runnable stop){
        Objects.requireNonNull(history);Objects.requireNonNull(repeater);Objects.requireNonNull(settingsHost);
        // Apply the defaults to the single authoritative Settings instance before constructing widgets.
        ThemeManager.apply(ThemeProfile.slateTeal(),settingsHost.settings());
        return new LabWindow(history,repeater,settingsHost,stop);
    }

    private EditorPair exchange(boolean allowSendToRepeater){
        EditorHost host=new LabEditorHost(allowSendToRepeater);
        HttpEditor req=new HttpEditor(host,HttpEditor.REQUEST,false);
        HttpEditor resp=new HttpEditor(host,HttpEditor.RESPONSE,false);
        return new EditorPair(settingsHost,req,resp);
    }

    private final class LabEditorHost implements EditorHost {
        private final boolean allowSendToRepeater;
        LabEditorHost(boolean allowSendToRepeater){this.allowSendToRepeater=allowSendToRepeater;}
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public boolean canOpenSettings(String page){
            return capabilities.has(Capability.APPEARANCE_SETTINGS) && "User interface > Side panel".equals(page);
        }
        @Override public void openSettings(Component anchor,String page){
            capabilities.require(Capability.APPEARANCE_SETTINGS);
            if(!"User interface > Side panel".equals(page))
                throw new SecurityException("Settings section unavailable in laboratory mode: "+page);
            LabWindow.this.openSettings(page);
        }
        @Override public List<String> sendSinks(){
            return allowSendToRepeater && capabilities.has(Capability.MANUAL_REPEATER) ? List.of("repeater") : List.of();
        }
        @Override public void sendTo(String sink,HttpService svc,HttpMessage req,HttpMessage resp){
            if(!allowSendToRepeater || !"repeater".equals(sink))
                throw new SecurityException("Send-to sink unavailable in laboratory mode: "+sink);
            capabilities.require(Capability.MANUAL_REPEATER);
            if(req==null)return;
            String m=req.method(),p=stripQuery(req.path());
            handoffRequest(svc,m,p,null);
        }
    }

    private final class LabProxyHost implements ProxyHost {
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public EditorHost editorHost(){return new LabEditorHost(true);}
        @Override public List<HttpRecord> history(){return records;}
        @Override public void onHistoryChanged(Runnable listener){if(listener!=null)proxyChangedListeners.add(listener);}
        @Override public boolean hasScope(){return true;}
        @Override public boolean isInScope(HttpRecord item){
            return item!=null && ORIGIN.equals(item.origin()) && PATHS.contains(stripQuery(item.path()));
        }
        @Override public void sendToRepeater(HttpRecord item){
            capabilities.require(Capability.MANUAL_REPEATER);
            if(item==null||!item.hasRequest())return;
            if(!ORIGIN.equals(item.origin()))
                throw new SecurityException("Cross-origin Repeater handoff denied: "+item.origin());
            handoffRequest(item.service(),item.method(),stripQuery(item.path()),item.stableId());
        }
        @Override public boolean canCopyRichActions(){return false;}
    }

    private final class LabTargetHost implements TargetHost {
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public EditorHost editorHost(){return new LabEditorHost(false);}
        @Override public List<HttpRecord> siteMapRecords(){return records;}
        @Override public void onSiteMapChanged(Runnable listener){if(listener!=null)targetChangedListeners.add(listener);}
        @Override public boolean hasScope(){return true;}
        @Override public boolean isInScope(String origin,String p){
            String clean=stripQuery(p);
            return ORIGIN.equals(origin)&&(clean.isEmpty()||PATHS.contains(clean));
        }
        @Override public void sendToRepeater(HttpRecord item){
            capabilities.require(Capability.MANUAL_REPEATER);
            if(item==null||!item.hasRequest())return;
            if(!ORIGIN.equals(item.origin()))
                throw new SecurityException("Cross-origin Repeater handoff denied: "+item.origin());
            handoffRequest(item.service(),item.method(),stripQuery(item.path()),item.stableId());
        }
        @Override public boolean canCopyRichActions(){return false;}
    }

    private final class LabRepeaterHost implements RepeaterHost {
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public EditorHost editorHost(){return new LabEditorHost(false);}
        @Override public long sessionEpoch(){return sessionEpoch.get();}
        @Override public boolean sessionActive(){return !disposed && repeaterSession.active();}
        @Override public boolean isTransitionBlocked(){return disposed;}
        @Override public void onSessionChanged(Runnable listener){if(listener!=null)repeaterSessionListeners.add(listener);}
        @Override public List<String> allowedMethods(){return List.of("GET","HEAD");}
        @Override public List<String> allowedPaths(){return PATHS;}
        @Override public HttpService fixedTarget(){return ORIGIN_SERVICE;}
        @Override public String defaultProtocolLabel(){return "HTTP/1.1";}
        @Override public int maxTabs(){return 6;}
        @Override public int maxHistoryPerTab(){return 4;}
        @Override public int maxRetainedBytes(){return STORE;}
        @Override public byte[] composeBoundedRequest(String method,String path){
            capabilities.require(Capability.MANUAL_REPEATER);
            return Bytes.bytes(new Request(method,path).canonical());
        }
        @Override public boolean permitsHandoff(HttpService svc,String method,String path){
            if(!capabilities.has(Capability.MANUAL_REPEATER))return false;
            if(svc!=null && !ORIGIN.equals(svc.url()))return false;
            return ("GET".equals(method)||"HEAD".equals(method)) && PATHS.contains(stripQuery(path));
        }
        @Override public CancelHandle send(SendRequest request,Consumer<SendOutcome> completion){
            capabilities.require(Capability.MANUAL_REPEATER);
            Objects.requireNonNull(request,"request");
            Objects.requireNonNull(completion,"completion");
            if(!sessionActive())return null;
            Request validated=new Request(request.method(),request.path());
            AtomicBoolean cancelled=new AtomicBoolean(false);
            long startedAt=System.currentTimeMillis();
            boolean accepted=repeaterSession.send(validated.method(),validated.path(),res->{
                if(cancelled.get()||disposed)return;
                long elapsed=Math.max(0L,System.currentTimeMillis()-startedAt);
                HttpExchange ex=res.exchange();
                HttpMessage respMsg=(res.accepted()&&ex!=null&&ex.complete()&&!ex.responseWire().isEmpty())
                        ? new HttpMessage(Bytes.bytes(ex.responseWire())) : null;
                completion.accept(new SendOutcome(
                        request.token(),res.accepted(),false,res.status(),
                        respMsg,ex,"HTTP/1.1",elapsed,0,""));
            });
            if(!accepted)return null;
            return new CancelHandle(){
                @Override public void cancel(){cancelled.set(true);}
                @Override public boolean cancelled(){return cancelled.get();}
            };
        }
    }

    private final class LabDashboardHost implements DashboardHost {
        private final List<Object[]> boundaryRows=List.of(
            new Object[]{"HTTP history and site map","Session only","12 records   /   24,576 bytes"},
            new Object[]{"Repeater","Manual only","Same origin and worker pool"},
            new Object[]{"Scanning, Intruder and groups","Unavailable","Engines and schedulers excluded"},
            new Object[]{"Extensions and scripts","Unavailable","No loaders or execution modules"},
            new Object[]{"Browser and updates","Unavailable","No renderer or installation service"},
            new Object[]{"Projects and archives","Unavailable","No import, save or archive reader"},
            new Object[]{"REST, OAST and upstream routing","Unavailable","No service or alternate transport"},
            new Object[]{"Credentials and keyring","Unavailable","No secret service or login store"});

        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public void onDashboardChanged(Runnable listener){if(listener!=null)dashboardChangedListeners.add(listener);}
        @Override public boolean canOpenSummaryAction(String taskId){
            return "lab-proxy".equals(taskId) || "lab-repeater".equals(taskId);
        }
        @Override public void onSummaryAction(String taskId){
            if("lab-proxy".equals(taskId))select(PROXY_TAB);
            else if("lab-repeater".equals(taskId))select(REPEATER);
            else throw new SecurityException(unavailableReason());
        }

        @Override public List<TaskDescriptor> tasks(){
            List<HttpExchange> current=snapshot;
            long pathCount=current.stream().map(e->stripQuery(e.path())).distinct().count();
            long repCount=current.stream().filter(e->"Repeater".equals(e.source())).count();
            TaskState liveState=active?TaskState.RUNNING:TaskState.PAUSED;
            return List.of(
                new TaskDescriptor(
                    "lab-proxy",1,"Proxy HTTP history",
                    (active?"Listening on 127.0.0.1:"+PROXY:"Offline · No listener")+" · GET and HEAD · HTTP/1.1",
                    ORIGIN,"Allowlisted GET/HEAD · Exact origin","Laboratory proxy",
                    liveState,active?"Listening on 127.0.0.1:"+PROXY:"Offline · No listener",
                    TaskCategory.LIVE_TASK,EvidenceProvenance.LAB_OBSERVATION,
                    -1.0,false,false,active,false,0,0,0,0,
                    current.size()+" exchanges · "+pathCount+" observed paths",
                    "","","",false,false,null,null),
                new TaskDescriptor(
                    "lab-repeater",2,"Repeater",
                    "One manual request per click · No automatic retries or redirects",
                    ORIGIN,"Bounded method/path · Single origin","Manual repeater",
                    liveState,active?"Ready for manual send":"Offline · Send disabled",
                    TaskCategory.LIVE_TASK,EvidenceProvenance.LAB_OBSERVATION,
                    -1.0,false,false,active,false,0,0,0,0,
                    repCount+(repCount==1?" manual exchange":" manual exchanges"),
                    "","","",false,false,null,null),
                new TaskDescriptor(
                    "lab-archive",0,"Offline investigation",
                    "Historical archive reader excluded from restricted laboratory runtime · No live scanner integration",
                    "Unavailable","InvestigationArchive & ZapEngine excluded","Archived investigation",
                    TaskState.UNAVAILABLE,"Unavailable · Archive excluded",
                    TaskCategory.ARCHIVE,EvidenceProvenance.ARCHIVED_INVESTIGATION,
                    -1.0,false,false,false,false,0,0,0,0,
                    "8 runtime boundaries enforced",
                    "","","",false,false,null,null));
        }

        @Override public TaskDetailSnapshot detailFor(String taskId){
            List<TaskDescriptor> all=tasks();
            TaskDescriptor td=all.stream().filter(t->t.id().equals(taskId)).findFirst().orElse(all.get(0));
            List<HttpExchange> current=snapshot;
            long pathCount=current.stream().map(e->stripQuery(e.path())).distinct().count();
            long maxHeapMiB=Runtime.getRuntime().maxMemory()>>20;

            List<EventRow> events=new ArrayList<>();
            for(HttpExchange ex:current.reversed()){
                events.add(new EventRow("Session",
                        ex.complete()?"Info":"Error",
                        ex.source().isEmpty()?"Lab":ex.source(),
                        "#"+ex.ordinal()+" "+ex.method()+" "+ex.path()+" -> "+ex.statusCode()+" ("+ex.wireLength()+" B)"));
            }
            events.add(new EventRow("Session","Info","Policy",
                    "Restricted laboratory session initialized for "+ORIGIN+" (heap cap "+maxHeapMiB+" MiB, workers="+WORKERS+", queue="+QUEUE+")"));

            if("lab-archive".equals(td.id())){
                SummaryTableData boundaries=new SummaryTableData(
                        "Session boundaries","folder",null,
                        new String[]{"Capability","Availability","Enforcement"},
                        new int[]{210,115,245},boundaryRows,List.of(),null,null);
                return new TaskDetailSnapshot(
                        td,boundaries,"Isolation status",null,
                        List.of(
                            new KeyValue("Archive reader:","Excluded (InvestigationArchive absent)"),
                            new KeyValue("Scan engine:","Excluded (ZapEngine & TaskSchedule absent)"),
                            new KeyValue("Evidence separation:","Archived leads never mixed with lab traffic")),
                        false,false,"Evidence posture",
                        List.of(
                            new KeyValue("Archived leads:","Unavailable in laboratory runtime"),
                            new KeyValue("Security evaluation:","Not evaluated (scanning excluded)"),
                            new KeyValue("Observed exchanges:",current.size()+" / "+HISTORY+" (observations only)")),
                        "Session log",
                        "> Historical archive reader is excluded from the restricted laboratory image.\n"
                        +"> Retained laboratory HTTP exchanges are observations only and are never treated as vulnerability findings.\n",
                        events,false,false,null);
            }

            boolean repeaterFocus="lab-repeater".equals(td.id());
            List<Object[]> rows=new ArrayList<>();
            for(HttpExchange ex:current.reversed()){
                if(repeaterFocus && !"Repeater".equals(ex.source()))continue;
                rows.add(new Object[]{ex.ordinal(),ex.source(),ex.method(),ex.path(),ex.statusCode(),ex.wireLength()});
            }
            SummaryTableData table=new SummaryTableData(
                    repeaterFocus?"Repeater exchanges":"Recent exchanges",
                    "folder",
                    repeaterFocus?"Open Repeater":"View Proxy history",
                    new String[]{"#","Source","Method","URL","Status","Bytes"},
                    new int[]{42,76,68,184,66,64},
                    rows,List.of(),
                    "No exchanges retained",
                    repeaterFocus?"Manual Repeater sends will appear here.":"Observed laboratory exchanges will appear here.");

            List<KeyValue> cfg=repeaterFocus
                    ? List.of(
                        new KeyValue("Task type:","Manual Repeater (bounded)"),
                        new KeyValue("Origin:",ORIGIN),
                        new KeyValue("Methods:","GET, HEAD (no raw wire edits)"),
                        new KeyValue("Retries / redirects:","Disabled"))
                    : List.of(
                        new KeyValue("Task type:","Laboratory HTTP observation"),
                        new KeyValue("Origin:",ORIGIN),
                        new KeyValue("Listener:",active?"127.0.0.1:"+PROXY:"Offline · No listener"),
                        new KeyValue("History budget:",HISTORY+" records / "+STORE+" bytes"));

            List<KeyValue> metrics=repeaterFocus
                    ? List.of(
                        new KeyValue("Manual exchanges:",Integer.toString(rows.size())),
                        new KeyValue("Open tabs:",repeaterView==null?"0":repeaterView.openTabs().size()+" / 6"),
                        new KeyValue("Retained UI bytes:",repeaterView==null?"0":repeaterView.retainedBytes()+" / "+STORE),
                        new KeyValue("JVM heap ceiling:",maxHeapMiB+" MiB"))
                    : List.of(
                        new KeyValue("Retained exchanges:",current.size()+" / "+HISTORY),
                        new KeyValue("Observed paths:",Long.toString(pathCount)),
                        new KeyValue("Worker pool:",WORKERS+" workers · queue "+QUEUE),
                        new KeyValue("JVM heap ceiling:",maxHeapMiB+" MiB"));

            StringBuilder log=new StringBuilder();
            for(EventRow er:events)log.append("> [").append(er.source()).append("] ").append(er.message()).append('\n');

            return new TaskDetailSnapshot(
                    td,table,"Task configuration",null,cfg,
                    false,false,"Session metrics",metrics,
                    "Session log",log.toString(),events,false,false,null);
        }
    }

    private final class LabSettingsDialogHost implements SettingsDialogHost {
        private static final String DENIED="Excluded in disposable restricted laboratory mode";
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public String unavailableReason(){return DENIED;}
        @Override public String dialogTitle(){return "Axiom Suite  •  Settings (Disposable laboratory)";}
        @Override public String defaultPagePath(){return "User interface > Appearance";}
        @Override public boolean mergeTitleBar(){return true;}

        @Override public List<PageSpec> pages(){
            List<PageSpec> out=new ArrayList<>();
            // User interface (permitted canonical pages + excluded pages listed disabled)
            out.add(new PageSpec("User interface","Appearance",ScopeKind.USER,
                    capabilities.has(Capability.APPEARANCE_SETTINGS),DENIED,
                    ()->new AppearancePage(settingsHost,ThemeManager.defaultProfilesDir(),capabilities)));
            out.add(new PageSpec("User interface","Display",ScopeKind.USER,
                    capabilities.has(Capability.APPEARANCE_SETTINGS),DENIED,
                    ()->SidePanelSettings.display(settingsHost,()->SettingsWindow.selectPage("User interface > Appearance"))));
            out.add(new PageSpec("User interface","Side panel",ScopeKind.USER,
                    capabilities.has(Capability.APPEARANCE_SETTINGS),DENIED,
                    ()->SidePanelSettings.sidePanel(settings)));
            out.add(new PageSpec("User interface","Message editor",ScopeKind.USER,false,DENIED,null));
            out.add(new PageSpec("User interface","Hotkeys",ScopeKind.USER,false,DENIED,null));
            // Tools (excluded)
            for(String t:List.of("Proxy","Intruder","Repeater","Sequencer","Comparer","Browser"))
                out.add(new PageSpec("Tools",t,ScopeKind.BOTH,false,DENIED,null));
            // Project (excluded)
            for(String p:List.of("Scope","Collaborator","Tasks","Automatic backup","Logging"))
                out.add(new PageSpec("Project",p,ScopeKind.PROJECT,false,DENIED,null));
            out.add(new PageSpec(null,"Sessions",ScopeKind.PROJECT,false,DENIED,null));
            // Network (excluded)
            for(String n:List.of("Connections","DNS","TLS","HTTP"))
                out.add(new PageSpec("Network",n,ScopeKind.BOTH,false,DENIED,null));
            // Suite (excluded)
            for(String s:List.of("REST API","Updates","Performance","Temporary files location","Startup behavior","Shutdown behavior"))
                out.add(new PageSpec("Suite",s,ScopeKind.USER,false,DENIED,null));
            out.add(new PageSpec("Extensions","Core extension settings",ScopeKind.USER,false,DENIED,null));
            return out;
        }
    }

    private final class LabWorkbenchHost implements WorkbenchHost {
        private final Runnable stop;
        LabWorkbenchHost(Runnable stop){this.stop=stop;}
        @Override public SettingsHost settingsHost(){return settingsHost;}
        @Override public SettingsDialogHost settingsDialogHost(){return settingsDialogHost;}
        @Override public ExecutionProfile executionProfile(){return ExecutionProfile.DISPOSABLE_LAB;}
        @Override public String windowTitle(){return "Axiom Suite  •  Disposable restricted laboratory";}
        @Override public String unavailableReason(){return "Unavailable in laboratory mode";}
        @Override public boolean mergeTitleBar(){return true;}
        @Override public boolean showEndSessionAction(){return true;}
        @Override public void requestClose(){stop.run();}

        @Override public String sessionSummary(){
            return (active?"Authorized  •  Proxy 127.0.0.1:"+PROXY:"Offline preflight  •  No listener")
                    +"  •  "+ORIGIN+"  •  Retained "+snapshot.size()+" / "+HISTORY;
        }

        @Override public List<ToolDescriptor> tools(){
            List<ToolDescriptor> out=new ArrayList<>(TOOLS.length);
            for(int i=0;i<TOOLS.length;i++){
                String name=TOOLS[i];
                boolean allowed=WorkbenchView.toolAvailable(capabilities,name);
                JComponent comp=!allowed?null:switch(i){
                    case DASHBOARD->dashboardView;
                    case TARGET->targetView;
                    case PROXY_TAB->proxyView;
                    case REPEATER->repeaterView;
                    default->null;
                };
                out.add(new ToolDescriptor(name.toLowerCase(java.util.Locale.ROOT),name,
                        comp!=null,"Unavailable in laboratory mode",comp));
            }
            return out;
        }

        @Override public void openSettings(Window owner,String initialPath){
            capabilities.require(Capability.APPEARANCE_SETTINGS);
            SettingsWindow.open(owner,settingsDialogHost,initialPath);
        }

        @Override public List<JMenu> extraMenus(){
            List<JMenu> list=new ArrayList<>();
            for(String title:List.of("Project","Intruder","Repeater")){
                JMenu m=new JMenu(title);
                m.setEnabled(false);
                list.add(m);
            }
            return list;
        }

        @Override public TelemetrySnapshot readTelemetry(){
            Runtime vm=Runtime.getRuntime();
            long max=Math.max(1L,vm.maxMemory());
            long used=Math.max(0L,vm.totalMemory()-vm.freeMemory());
            long usedMiB=used>>20,maxMiB=max>>20;
            String label="JVM heap: "+usedMiB+" / "+maxMiB+" MiB";
            String tip="<html><b>Laboratory resource limits</b>"
                    +"<br>JVM heap: "+usedMiB+" / "+maxMiB+" MiB (enforced -Xmx256m ceiling)"
                    +"<br>Container cgroup memory cap: 1 GiB (swap 0)"
                    +"<br>Retained HTTP history: "+snapshot.size()+" / "+HISTORY+" records ("+STORE+" B budget)</html>";
            return new TelemetrySnapshot(" ",label,(double)used/max,tip,true);
        }

        @Override public void onTelemetryChanged(Runnable listener){
            if(listener!=null)telemetryListeners.add(listener);
        }
    }

    private static String stripQuery(String p){
        if(p==null||p.isEmpty())return "/";
        int q=p.indexOf('?');
        return q<0?p:p.substring(0,q);
    }
    private void select(int tab){tabs.setSelectedIndex(tab);}

    private LabWindow(HistorySource historySource,RepeaterSession repeaterSession,SettingsHost settingsHost,Runnable stop){
        this.historySource=historySource;
        this.repeaterSession=repeaterSession;
        this.settingsHost=settingsHost;
        this.settings=settingsHost.settings();
        this.capabilities=historySource.capabilities();
        this.active=repeaterSession.active();
        this.settingsDialogHost=new LabSettingsDialogHost();
        this.proxy=exchange(true);
        this.target=exchange(true);
        this.proxyView=capabilities.has(Capability.PROXY_HISTORY)?new ProxyView(new LabProxyHost(),proxy):null;
        this.targetView=capabilities.has(Capability.TARGET_SITE_MAP)?new TargetView(new LabTargetHost(),target):null;
        this.repeaterView=capabilities.has(Capability.MANUAL_REPEATER)?new RepeaterView(new LabRepeaterHost()):null;
        this.dashboardView=new DashboardView(new LabDashboardHost());
        this.history=proxyView!=null?proxyView.historyView().table():new JTable();
        this.filter=proxyView!=null?proxyView.historyView().quickSearchField():Ui.searchField(22);
        this.targets=targetView!=null?targetView.siteMapView().itemsTable():new JTable();
        this.tree=targetView!=null?targetView.siteMapView().tree():new JTree();

        this.shell=new WorkbenchShell(new LabWorkbenchHost(stop));
        this.frame=shell;
        this.tabs=shell.tabsPane();

        historySource.onChanged(()->{
            if(pending.compareAndSet(false,true))SwingUtilities.invokeLater(()->{
                pending.set(false);if(!disposed)refresh();
            });
        });
        frame.setBounds(0,0,1366,768);
        frame.setVisible(true);
        WorkspaceLayout.applyAll(settings);
        refresh();
        if(targetView!=null)targetView.siteMapView().layoutSplitPanes();
    }

    void openSettings(String path){
        shell.openSettings(path);
    }

    AppearancePage openAppearanceSettings(){
        openSettings("User interface > Appearance");
        return SettingsWindow.findAppearancePage();
    }

    RepeaterTabView repeaterTab(){return repeaterView==null?null:repeaterView.selectedTab();}
    EditorPair repeaterPair(){RepeaterTabView t=repeaterTab();return t==null?null:t.editorPair();}

    void handoffToRepeater(HttpExchange item){
        if(item==null||item.requestWire().isEmpty())return;
        handoffRequest(HttpService.parse(item.origin()),item.method(),stripQuery(item.path()),"lab-"+item.ordinal());
    }

    private void handoffRequest(HttpService svc,String m,String p,String originExchangeId){
        capabilities.require(Capability.MANUAL_REPEATER);
        if(repeaterView==null)throw new SecurityException("Repeater unavailable");
        if(svc!=null && !ORIGIN.equals(svc.url()))
            throw new SecurityException("Cross-origin Repeater handoff denied: "+svc.url());
        if(("GET".equals(m)||"HEAD".equals(m))&&PATHS.contains(p)){
            HttpMessage msg=new HttpMessage(Bytes.bytes(new Request(m,p).canonical()));
            repeaterView.receiveHandoff(ORIGIN_SERVICE,msg,null,originExchangeId);
            select(REPEATER);
        }else{
            throw new SecurityException("Disallowed target for laboratory Repeater: "+m+" "+p);
        }
    }

    void refresh(){
        snapshot=historySource.exchanges();
        records=snapshot.stream().map(HttpRecord::from).toList();
        for(Runnable l:proxyChangedListeners)l.run();
        for(Runnable l:targetChangedListeners)l.run();
        for(Runnable l:dashboardChangedListeners)l.run();
        for(Runnable l:telemetryListeners)l.run();
    }

    void dispose(){
        disposed=true;
        SettingsWindow.closeActiveWindow();
        sessionEpoch.incrementAndGet();
        for(Runnable l:repeaterSessionListeners)l.run();
        if(repeaterView!=null)repeaterView.dispose();
        if(dashboardView!=null)dashboardView.shutdown();
        for(var view:List.of(proxy,target))view.clear();
        records=List.of();snapshot=List.of();
        if(proxyView!=null)proxyView.historyView().model().clear();
        proxyChangedListeners.clear();targetChangedListeners.clear();
        dashboardChangedListeners.clear();repeaterSessionListeners.clear();
        telemetryListeners.clear();
        shell.dispose();
    }
}
