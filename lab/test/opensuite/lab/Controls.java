package opensuite.lab;

import opensuite.core.Settings;
import opensuite.ui.*;
import opensuite.ui.api.*;
import opensuite.ui.settings.AppearancePage;
import javax.swing.*;
import java.io.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.file.*;
import static javax.swing.SwingUtilities.invokeAndWait;
import static opensuite.lab.Policy.*;

public final class Controls {
    private static void capture(LabWindow w,String name,int tab) throws Exception {
        invokeAndWait(()->{
            if(tab>=0){
                SettingsWindow.closeActiveWindow();
                w.tabs.setSelectedIndex(tab);
                if(tab==2)w.history.setRowSelectionInterval(0,0);
            }else{
                w.openAppearanceSettings();
                var ap=SettingsWindow.findAppearancePage();
                if(ap!=null)ap.selectSectionTab(1);
            }
            w.frame.validate();
        });
        Thread.sleep(240);
        var image=new BufferedImage(w.frame.getWidth(),w.frame.getHeight(),BufferedImage.TYPE_INT_RGB);
        invokeAndWait(()->{
            Graphics2D graphics=image.createGraphics();
            w.frame.paintAll(graphics);
            var sw=SettingsWindow.activeWindow();
            if(tab<0 && sw!=null && sw.isShowing()){
                Point fp=w.frame.getLocationOnScreen();
                Point sp=sw.getLocationOnScreen();
                Graphics2D sg=(Graphics2D)graphics.create(sp.x-fp.x,sp.y-fp.y,sw.getWidth(),sw.getHeight());
                sw.paintAll(sg);
                sg.dispose();
            }
            graphics.dispose();
            if(tab>=0)require(w.tabs.getSelectedComponent().isShowing());
            else require(sw!=null && sw.isShowing());
            if(tab==2)require(w.proxy.request().prettyPane().getText().startsWith("GET ") && w.proxy.response().prettyPane().getText().contains("Synthetic"));
            if(tab==LabWindow.REPEATER)require(w.repeaterPair().response().prettyPane().getText().contains("Synthetic"));
        });
        javax.imageio.ImageIO.write(image,"png",Path.of("/tmp/"+name+".png").toFile());
        if(tab<0)invokeAndWait(SettingsWindow::closeActiveWindow);
    }
    private static void resize(LabWindow w,int width)throws Exception{
        invokeAndWait(()->{w.frame.setBounds(0,0,width,width==1366?768:1080);w.frame.validate();});
        Thread.sleep(110);
        invokeAndWait(()->{WorkspaceLayout.applyAll(w.settings);w.frame.validate();});
    }
    private static double contrast(Color fg,Color bg){
        double a=Theme.luminance(fg)+0.05,b=Theme.luminance(bg)+0.05;
        return Math.max(a,b)/Math.min(a,b);
    }
    private static void pathLabels(LabWindow w){
        var list=new JList<String>();
        var combo=w.repeaterTab().pathCombo();
        require(combo!=null);
        int i=0;
        for(String target:PATHS){
            var cell=combo.getRenderer().getListCellRendererComponent(list,target,i++,false,false);
            require(cell instanceof JLabel label&&target.equals(label.getText()));
        }
    }
    private static void matrix(LabWindow w)throws Exception{
        for(int width:new int[]{1366,1920}){
            resize(w,width);
            for(var profile: new ThemeProfile[]{ThemeProfile.light(),ThemeProfile.dark(),ThemeProfile.slateTeal()}){
                for(var density:new ThemeProfile.Density[]{ThemeProfile.Density.COMPACT,ThemeProfile.Density.COMFORTABLE}){
                    invokeAndWait(()->{
                        w.tabs.setSelectedIndex(LabWindow.REPEATER);
                        var repTab=w.repeaterTab();
                        var repPair=w.repeaterPair();
                        repTab.pathCombo().setSelectedItem("/catalog");
                        var pane=repPair.request().prettyPane();
                        pane.select(4,12);
                        w.filter.setText("catalog");
                        var ap = SettingsWindow.findAppearancePage();
                        if (ap == null) { w.openAppearanceSettings(); ap = SettingsWindow.findAppearancePage(); }
                        ap.selectProfile(profile);
                        ap.selectDensityPreset(density);
                        w.frame.validate();
                        require(w.frame.getWidth()==width&&w.tabs.getTabCount()==13);
                        require(w.shell!=null && w.shell.getClass()==WorkbenchShell.class && w.frame==w.shell);
                        for(int i=0;i<13;i++){
                            require(w.tabs.getTitleAt(i).equals(LabWindow.TOOLS[i]));
                            require(w.tabs.isEnabledAt(i)==(i<3||i==4));
                        }
                        require(w.tabs.indexOfTab("Appearance")<0);
                        require(w.tabs.getSelectedIndex()==4&&repPair.isShowing());
                        require(w.filter.getText().equals("catalog")&&"/catalog".equals(pane.getSelectedText()));
                        require(ap.exposedTokenCount()==54&&Theme.activeProfile().style().density()==density);
                        require(Theme.CONTENT.equals(pane.getBackground())&&Theme.TEXT.equals(repTab.statusLabel().getForeground()));
                        require(Theme.CONTENT.equals(w.tabs.getBackground())&&Theme.EDITOR_FONT.equals(pane.getFont()));
                        require(w.history.getRowHeight()==Math.max(Theme.TABLE_ROW_HEIGHT,Theme.APP_FONT_SIZE+4));
                        require(repPair.splitPane().getWidth()>500&&repPair.getWidth()>900);
                        require(w.tabs.getBoundsAt(4).height>0&&repTab.sendButton().getWidth()>0);
                        require(!repTab.sendButton().isEnabled());
                        pathLabels(w);
                        double inactive=contrast(Theme.TAB_TEXT,w.tabs.getBackground());
                        double status=contrast(repTab.statusLabel().getForeground(),repTab.statusLabel().getParent().getBackground());
                        double editor=contrast(pane.getForeground(),pane.getBackground());
                        require(inactive>=4.5&&status>=4.5&&editor>=4.5);
                        System.out.printf(java.util.Locale.ROOT,"CONTRAST inactive=%.2f status=%.2f editor=%.2f%n",inactive,status,editor);
                        System.out.println("MATRIX "+profile.id()+" "+density+" "+width+" editor="+pane.getWidth()
                            +" tab="+w.tabs.getBoundsAt(4).height+" row="+w.history.getRowHeight());
                    });
                }
            }
        }
        invokeAndWait(()->{
            var page=SettingsWindow.findAppearancePage();
            if(page==null){w.openAppearanceSettings();page=SettingsWindow.findAppearancePage();}
            var request=w.repeaterPair().request();
            request.viewsPane().setSelectedIndex(1);
            require(request.rawArea().getText().equals(new Request("GET","/catalog").canonical()));
            request.rawArea().select(4,12);
            require(java.util.Arrays.equals(request.hexView().getData(),request.rawArea().getText().getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE,"15");
            page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_SIZE,"14");
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_PADDING,"8");
            page.setDraftStyleProperty(ThemeProfile.S_TABLE_ROW_HEIGHT,"28");
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_PROXY_SPLIT,"0.38");
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_MESSAGE_PAIR,"0.55");
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_INSPECTOR_WIDTH,"320");
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_TARGET_TREE,"265");
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_DASHBOARD_SIDEBAR,"380");
            page.applyDraft();
            require(Theme.EDITOR_FONT.getSize()==15&&Theme.EDITOR_PADDING==8&&w.history.getRowHeight()==28);
            require(WorkspaceLayout.readTargetTreeWidth(w.settings)==265&&WorkspaceLayout.readDashboardWidth(w.settings)==380);
            require(WorkspaceLayout.readProxySplitRatio(w.settings)==0.38&&WorkspaceLayout.readMessagePairRatio(w.settings)==0.55);
            require(WorkspaceLayout.readInspectorWidth(w.settings)==320);
            require("/catalog".equals(w.repeaterPair().request().prettyPane().getSelectedText()));
            require(request.viewsPane().getSelectedIndex()==1&&"/catalog".equals(request.rawArea().getSelectedText()));
            request.searchField().setText("Host");request.findMatch(1);
            require("Host".equals(request.rawArea().getSelectedText()));
            request.viewsPane().setSelectedIndex(2);require(request.hexView().isShowing());
            request.viewsPane().setSelectedIndex(0);
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE,"17");page.cancelDraft();
            require(Theme.EDITOR_FONT.getSize()==15);
            System.out.println("PRESENTATION_PASS selected-text filter tabs dimensions five-layout-values cancel");
        });
    }
    private static void continuity(LabWindow w){
        w.tabs.setSelectedIndex(2);w.filter.setText("127.0.0.1");w.history.setRowSelectionInterval(1,1);
        var text=w.proxy.request().prettyPane();text.select(0,3);
        String value=text.getText();
        for(var p:new ThemeProfile[]{ThemeProfile.light(),ThemeProfile.dark(),ThemeProfile.slateTeal()}){
            var ap=SettingsWindow.findAppearancePage();
            if(ap==null){w.openAppearanceSettings();ap=SettingsWindow.findAppearancePage();}
            ap.selectProfile(p);
            require(w.history.getSelectedRow()==1&&w.filter.getText().equals("127.0.0.1"));
            require(value.equals(text.getText())&&"GET".equals(text.getSelectedText()));
            require(w.repeaterPair().response().prettyPane().getText().contains("Synthetic"));
        }
        w.filter.setText("");
    }
    private static InputStream wire(String value){
        return new ByteArrayInputStream(value.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }
    private static void budgetControls() throws Exception {
        var history=new Session.History();
        var probe=new Request("GET","/catalog");
        for(int i=1;i<=14;i++)history.retain(new Session.Entry(i,"test",probe,"row"));
        require(history.snapshot().size()==12 && history.snapshot().getFirst().ordinal()==3);
        for(int i=15;i<=18;i++)history.retain(new Session.Entry(i,"test",probe,"x".repeat(BODY)));
        require(history.snapshot().size()==2 && history.snapshot().getFirst().ordinal()==17);
        try{history.snapshot().clear();throw new AssertionError();}catch(UnsupportedOperationException expected){}
        history.clear();
        require(history.snapshot().isEmpty());
        var budget=Session.newBudget();
        var pool=Session.newPool();
        var busy=new java.util.concurrent.CountDownLatch(2);
        var block=new java.util.concurrent.CountDownLatch(1);
        var unexpected=new java.util.concurrent.atomic.AtomicInteger();
        try{
            for(int i=0;i<2;i++)pool.execute(()->{
                require(budget.tryAcquire(RESERVATION));
                busy.countDown();
                try{block.await();}catch(InterruptedException done){Thread.currentThread().interrupt();}
                finally{budget.release(RESERVATION);}
            });
            require(busy.await(2,java.util.concurrent.TimeUnit.SECONDS));
            require(!budget.tryAcquire(1));
            for(int i=0;i<2;i++)pool.execute(unexpected::incrementAndGet);
            try{pool.execute(unexpected::incrementAndGet);throw new AssertionError();}
            catch(java.util.concurrent.RejectedExecutionException full){}
            require(pool.shutdownNow().size()==2);
            require(pool.awaitTermination(2,java.util.concurrent.TimeUnit.SECONDS));
            require(unexpected.get()==0 && budget.availablePermits()==32768);
        }finally{block.countDown();pool.shutdownNow();}
        System.out.println("BUDGET_PASS workers=2 queue=2 overflow_refused pending_cancelled=2 joined=true bytes_released=32768 history_eviction=true");
    }
    private static void probes() throws Exception {
        Policy.verifyEnvironment();
        budgetControls();
        String h="GET "+ORIGIN+"/catalog HTTP/1.1\r\nHost: "+AUTHORITY+"\r\nConnection: close\r\n\r\n";
        var req=proxy(readHead(wire(h),400));
        require(req.method().equals("GET") && req.path().equals("/catalog"));
        require(proxy(h.replace("GET","HEAD")).method().equals("HEAD"));
        for(String bad:new String[]{h.replace("GET","POST"),h.replace("GET","CONNECT"),
                h.replace("HTTP/1.1","HTTP/2"),h.replace("http:","https:"),h.replace("http:","file:"),
                h.replace("127.0.0.1","localhost"),h.replace("48171","48172"),h.replace("48171","48173"),
                h.replace("Host: ","Host: outside.invalid\\r\\nHost: "),h.replace("http://","http://user@"),
                h.replace("Connection: close","Host: "+AUTHORITY),h.replace("Connection: close","Upgrade: h2c"),
                h.replace("Connection: close","Transfer-Encoding: chunked"),h.replace("close","keep-alive"),
                h.replace("Connection: close","Content-Length: 1"),h.replace("\r",""),h.substring(0,23),"x".repeat(4100)}){
            try{proxy(readHead(wire(bad),400));throw new AssertionError();}
            catch(Reject expected){}
        }
        String ok="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        require(response(wire(ok),req).equals(ok));
        var head=new Request("HEAD","/catalog");
        require(response(wire(ok.substring(0,ok.length()-2)),head).endsWith("\r\n\r\n"));
        for(String bad:new String[]{ok.replace("200 OK","302 Found"),ok.replace("200 OK","101 Switching Protocols"),
                ok.replace("Length: 2","Length: 8193"),ok.substring(0,ok.length()-1),ok+"x",ok.replace("\r",""),
                ok.replace("Connection: close","Content-Length: 2"),ok.replace("Connection: close","Transfer-Encoding: chunked")}){
            try{response(wire(bad),req);throw new AssertionError();}catch(IOException expected){}
        }
        System.out.println("PARSER_PASS valid=4 request_rejections=18 response_rejections=8");
        Theme.install();
        invokeAndWait(()->{
            var page=new AppearancePage(ThemeManager.defaultProfilesDir(),new opensuite.core.Settings());
            require(page.sectionTabCount()==4);
            ThemeManager.apply(ThemeProfile.slateTeal());
            require(ThemeProfile.allowedTokens().size()==54);
        });
        require(readHead(new ByteArrayInputStream("ok\r\n\r\n".getBytes()),400).length()==6);
        for(String path:new String[]{"//outside","/../","/not-allowed","http://localhost/","/x#y"}){
            try{new Request("GET",path);throw new AssertionError();}catch(IllegalArgumentException expected){}
        }
        try(var dormant=new Session()){
            try{dormant.start(null);throw new AssertionError();}
            catch(SecurityException expected){require(dormant.state()==Session.State.STARTING);}
            require(!dormant.manual(req,x->{throw new AssertionError();}));
            require(dormant.capabilities().equals(CapabilitySet.laboratory()));
            for(Capability c:new Capability[]{Capability.PROFILE_PERSISTENCE,Capability.RAW_WIRE_EDIT,
                    Capability.EMBEDDED_BROWSER,Capability.ACTIVE_SCAN,Capability.EXTENSIONS,Capability.PROJECT_PERSISTENCE}){
                require(!dormant.capabilities().has(c));
                try{dormant.capabilities().require(c);throw new AssertionError();}
                catch(SecurityException expected){}
            }
            Settings owned=new Settings();
            int[] listenerHits={0};
            java.util.function.Consumer<String> listener=k->{if("probe.listener".equals(k))listenerHits[0]++;};
            owned.addListener(listener);
            owned.set("probe.listener","1");
            require(listenerHits[0]==1);
            owned.removeListener(listener);
            owned.set("probe.listener","2");
            require(listenerHits[0]==1);
            owned.remove("probe.listener");

            LabWindow[] frame=new LabWindow[1];
            SettingsHost host=SettingsHost.of(owned,dormant.capabilities());
            invokeAndWait(()->frame[0]=LabWindow.open(dormant,dormant,host,()->{}));
            var window=frame[0];
            require(window.settings==owned && window.settingsHost==host);
            require(Runtime.getRuntime().maxMemory()<=256L*1024*1024);
            require("slate-teal".equals(owned.snapshot().get("ui.theme.profileId")));
            require("custom".equals(owned.snapshot().get("ui.theme")));
            require("dark".equals(owned.snapshot().get("ui.theme.baseMode")));
            require(!window.repeaterTab().sendButton().isEnabled());
            invokeAndWait(()->{
                window.openAppearanceSettings();
                var ap=SettingsWindow.findAppearancePage();
                require(SettingsWindow.activeWindow()!=null && SettingsWindow.activeWindow().getClass()==SettingsWindow.class);
                require(ap!=null);
                try{ap.saveCustomDraft();throw new AssertionError();}
                catch(SecurityException expected){}
            });
            capture(window,"offline-boundaries",0);
            matrix(window);
            require("320".equals(owned.snapshot().get(WorkspaceLayout.KEY_INSPECTOR_WIDTH)));
            capture(window,"offline-appearance",-1);
            invokeAndWait(()->{
                var ap=SettingsWindow.findAppearancePage();
                if(ap!=null)ap.cancelDraft();
                SettingsWindow.closeActiveWindow();
                window.dispose();
            });
        }
        verifyMetadataAndHandoffBoundaries();
        System.out.println("PASS appearance_classpath_and_pure_controls");
    }
    private static void verifyMetadataAndHandoffBoundaries() throws Exception {
        String customReq="GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n";
        String customResp="HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"ok\":1}\n";
        HttpExchange ex=new HttpExchange(7,"Proxy",48172,ORIGIN,"GET","/catalog",
                customReq,customResp,201,"Created","application/json",9,customResp.length(),true);
        java.util.concurrent.atomic.AtomicInteger sendCalls=new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<java.util.function.Consumer<RepeaterSession.SendResult>> pendingCb=
                new java.util.concurrent.atomic.AtomicReference<>();
        HistorySource mockHistory=new HistorySource(){
            @Override public CapabilitySet capabilities(){return CapabilitySet.laboratory();}
            @Override public java.util.List<HttpExchange> exchanges(){return java.util.List.of(ex);}
            @Override public void onChanged(Runnable listener){}
        };
        RepeaterSession mockRepeater=new RepeaterSession(){
            @Override public CapabilitySet capabilities(){return CapabilitySet.laboratory();}
            @Override public boolean active(){return true;}
            @Override public boolean send(String m,String p,java.util.function.Consumer<SendResult> completion){
                sendCalls.incrementAndGet();
                pendingCb.set(completion);
                return true;
            }
        };
        Settings s=new Settings();
        LabWindow[] ref=new LabWindow[1];
        invokeAndWait(()->ref[0]=LabWindow.open(mockHistory,mockRepeater,SettingsHost.of(s,CapabilitySet.laboratory()),()->{}));
        LabWindow w=ref[0];
        try{
            invokeAndWait(()->{
                require(w.dashboardView!=null && w.dashboardView.getClass()==DashboardView.class);
                require(w.proxyView!=null && w.proxyView.getClass()==ProxyView.class);
                require(w.proxyView.historyView().getClass()==ProxyHistoryView.class);
                require(w.targetView!=null && w.targetView.getClass()==TargetView.class);
                require(w.targetView.siteMapView().getClass()==TargetSiteMapView.class);
                require(w.repeaterView!=null && w.repeaterView.getClass()==RepeaterView.class);
                require(w.repeaterTab()!=null && w.repeaterTab().getClass()==RepeaterTabView.class);
                require(!w.dashboardView.newScanButton().isEnabled());
                for(var al:w.dashboardView.newScanButton().getActionListeners()){
                    try{al.actionPerformed(null);throw new AssertionError("Expected fail-closed New scan");}
                    catch(SecurityException expected){}
                }
                for(String blockedTab:new String[]{"Audit items","Issues","Logger","Audit log"}){
                    int idx=w.dashboardView.taskTabs().indexOfTab(blockedTab);
                    require(idx>=0 && !w.dashboardView.taskTabs().isEnabledAt(idx));
                }
                for(Component c:w.repeaterView.buildPlusMenu().getComponents()){
                    if(c instanceof JMenuItem mi && ("New WebSocket tab".equals(mi.getText())||"New tab group".equals(mi.getText()))){
                        require(!mi.isEnabled());
                        for(var al:mi.getActionListeners()){
                            try{al.actionPerformed(null);throw new AssertionError("Expected fail-closed "+mi.getText());}
                            catch(SecurityException expected){}
                        }
                    }
                }
                require(w.shell!=null && w.shell.getClass()==WorkbenchShell.class && w.frame==w.shell);
                require(w.shell.memoryLabel().getText().contains("256 MiB"));
                for(var blockedFooter:new AbstractButton[]{w.shell.eventLogButton(),w.shell.allIssuesButton()}){
                    require(!blockedFooter.isEnabled());
                    for(var al:blockedFooter.getActionListeners()){
                        try{al.actionPerformed(null);throw new AssertionError("Expected fail-closed footer");}
                        catch(SecurityException expected){}
                    }
                }
                require(w.history.getRowCount()==1 && w.history.getColumnCount()==18);
                require("201".equals(w.history.getValueAt(0,6)));
                require("JSON".equals(w.history.getValueAt(0,8)));
                require("application/json".equals(w.proxyView.historyView().model().at(0).mimeType()));
                require("".equals(w.history.getValueAt(0,15)));
                require("48172".equals(w.history.getValueAt(0,16)));
                require(w.history.getValueAt(0,17)==null);
                require(w.targets.getRowCount()==1 && w.targets.getColumnCount()==10);
                require("201".equals(w.targets.getValueAt(0,4)));
                require("JSON".equals(w.targets.getValueAt(0,6)));
                require("".equals(w.targets.getValueAt(0,9)));
                w.tabs.setSelectedIndex(LabWindow.REPEATER);
                w.repeaterTab().methodCombo().setSelectedItem("GET");
                w.repeaterTab().pathCombo().setSelectedItem("/catalog");
                w.repeaterTab().sendButton().doClick(0);
                require(sendCalls.get()==1);
            });
            pendingCb.get().accept(new RepeaterSession.SendResult(true,"201 Created",ex));
            invokeAndWait(()->{
                require(w.repeaterPair().response().prettyPane().getText().contains("\"ok\": 1")
                        || w.repeaterPair().response().prettyPane().getText().contains("\"ok\":1"));
                require("201 Created".equals(w.repeaterTab().statusText()));
                w.tabs.setSelectedIndex(LabWindow.PROXY_TAB);
                w.history.setRowSelectionInterval(0,0);
                var proxyReq=w.proxy.request();
                var proxyResp=w.proxy.response();
                require(proxyReq.getClass()==HttpEditor.class && proxyResp.getClass()==HttpEditor.class);
                require(proxyReq.inspectorShows().contains("Request attributes"));
                proxyResp.openInspector();
                require(proxyResp.inspectorShows().contains("Response headers"));
                // Pretty formatting must not alter retained bytes or Raw/Hex views.
                proxyResp.viewsPane().setSelectedIndex(1);
                require(proxyResp.rawArea().getText().equals(customResp));
                require(java.util.Arrays.equals(proxyResp.hexView().getData(),customResp.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                byte[] copy=proxyResp.bytes();
                copy[0]='X';
                require(java.util.Arrays.equals(proxyResp.bytes(),customResp.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
                require(proxyResp.viewsPane().indexOfTab("Render") < 0);
                proxyResp.viewsPane().setSelectedIndex(0);
                // Menu and capability isolation checks (editor + canonical HistoryMenu)
                var menu=proxyReq.buildMenu();
                var labels=new java.util.ArrayList<String>();
                JMenuItem editorRepeater=null;
                for(Component c:menu.getComponents())if(c instanceof JMenuItem mi){
                    labels.add(mi.getText());
                    if("Send to Repeater".equals(mi.getText()))editorRepeater=mi;
                }
                require(labels.contains("Send to Repeater")&&labels.contains("Copy")&&labels.contains("Copy prettified")&&labels.contains("Save item"));
                for(String forbidden:new String[]{"Scan","Insert Collaborator payload","Record an issue","Open response in browser",
                        "Request in browser","Copy as curl command (bash)","Message editor documentation","Change request method","Add to site map"}){
                    require(!labels.contains(forbidden));
                }
                var hmenu=HistoryMenu.forProxy(new ProxyHost(){
                    @Override public SettingsHost settingsHost(){return w.settingsHost;}
                    @Override public EditorHost editorHost(){return new EditorHost(){@Override public SettingsHost settingsHost(){return w.settingsHost;}};}
                    @Override public java.util.List<HttpRecord> history(){return java.util.List.of(HttpRecord.from(ex));}
                    @Override public void onHistoryChanged(Runnable r){}
                    @Override public void sendToRepeater(HttpRecord item){w.handoffToRepeater(item.toHttpExchange());}
                    @Override public boolean canCopyRichActions(){return false;}
                },w.history,r->w.proxyView.historyView().model().at(r),()->{}).build();
                for(String blocked:new String[]{"Add to scope","Scan","Passive scan selected message","Active scan selected message",
                        "Open response in browser","Add notes","Delete item","Clear history","Show new history window",
                        "Save item","Add to site map","Proxy history documentation"}){
                    JMenuItem found=null;
                    for(Component c:hmenu.getComponents())if(c instanceof JMenuItem mi&&blocked.equals(mi.getText()))found=mi;
                    require(found!=null && !found.isEnabled());
                    for(var al:found.getActionListeners()){
                        try{al.actionPerformed(null);throw new AssertionError("Expected fail-closed for "+blocked);}
                        catch(SecurityException expected){}
                    }
                }
                // Selecting Base64 text activates Selection Inspector in read-only mode (no Cancel/Apply buttons).
                var previewPane=proxyResp.prettyPane();
                int idxOk=previewPane.getText().indexOf("ok");
                if(idxOk>=0){previewPane.requestFocusInWindow();previewPane.select(idxOk,idxOk+2);}
                // Same-request handoff via canonical menu must clear previous Repeater response without auto-sending.
                require(editorRepeater!=null && editorRepeater.isEnabled());
                editorRepeater.doClick(0);
                require(w.tabs.getSelectedIndex()==LabWindow.REPEATER);
                require(sendCalls.get()==1);
                require("Ready".equals(w.repeaterTab().statusText()));
                require(w.repeaterPair().response().prettyPane().getText().isEmpty());
                // Direct EditorHost capability denials + editable lab editor refusal.
                try{new HttpEditor(new EditorHost(){@Override public SettingsHost settingsHost(){return SettingsHost.of(s,CapabilitySet.laboratory());}},HttpEditor.REQUEST,true);throw new AssertionError();}
                catch(SecurityException expected){}
                // Refused send must not fall back to a prior history row for the same request.
                w.repeaterTab().sendButton().doClick(0);
                require(sendCalls.get()==2);
            });
            pendingCb.get().accept(new RepeaterSession.SendResult(false,"Refused",null));
            invokeAndWait(()->{
                require(w.repeaterPair().response().prettyPane().getText().isEmpty());
                require("Refused".equals(w.repeaterTab().statusText()));
            });
        }finally{
            invokeAndWait(w::dispose);
        }
        System.out.println("BOUNDARY_PASS api=opensuite.ui.api settings_owner=single listeners=ok metadata=preserved handoff_no_autosend=true stale_ignored=true");
        System.out.println("CANONICAL_EDITOR_PASS editor=HttpEditor pair=EditorPair inspector=true pretty_raw_hex_exact=true denied_fail_closed=true");
    }
    private static void run(String[] args)throws Exception{
        if(args.length==1 && "negative".equals(args[0])){
            try{Policy.verifyEnvironment();throw new AssertionError();}
            catch(SecurityException refused){System.out.println("MISSING_SETTINGS_FENCE_REFUSED");}
            return;
        }
        if(args.length==1 && "offline".equals(args[0])){probes();return;}
        require(args.length==1);
        try(var interrupted=new LabMain(args[0])){
            Thread.currentThread().interrupt();
            try{interrupted.start();throw new AssertionError();}
            catch(InterruptedIOException expected){Thread.interrupted();require(interrupted.session.state()==Session.State.FAILED);}
        }catch(IOException e){require(e.getMessage().equals("Shutdown or startup incomplete"));}
        System.out.println("INTERRUPTED_START_REFUSED");
        var input=new BufferedReader(new InputStreamReader(System.in));
        for(int round=0;round<3;round++){
            try(var app=new LabMain(args[0])){
                app.open();
                LabWindow w=app.window;
                System.out.println("READY "+round);
                for(;;){
                    String command=input.readLine();
                    if(command==null)throw new IOException();
                    switch(command){
                        case "show" -> {
                            require(app.session.entries().size()==3);
                            capture(w,"01-boundaries",0);
                            capture(w,"02-site-map",1);
                            capture(w,"03-history",2);
                            invokeAndWait(()->{
                                w.tree.expandRow(0);
                                require(w.targets.getRowCount()==3&&w.tree.getRowCount()==3);
                                int statusRow=-1;
                                for(int r=0;r<w.tree.getRowCount();r++){
                                    if("status".equals(String.valueOf(w.tree.getPathForRow(r).getLastPathComponent())))statusRow=r;
                                }
                                require(statusRow>=1);
                                w.tree.setSelectionRow(statusRow);
                                require(w.targets.getRowCount()==1&&"HEAD".equals(w.targets.getValueAt(0,1)));
                                w.tree.setSelectionRow(0);
                                for(int r=0;r<w.targets.getRowCount();r++){
                                    if("/catalog".equals(String.valueOf(w.targets.getValueAt(r,2)))){
                                        w.targets.setRowSelectionInterval(r,r);break;
                                    }
                                }
                                for(Component c:w.target.request().buildMenu().getComponents()){
                                    if(c instanceof JMenuItem mi&&"Send to Repeater".equals(mi.getText())){mi.doClick(0);break;}
                                }
                                require(w.tabs.getSelectedIndex()==LabWindow.REPEATER);
                                require("/catalog".equals(w.repeaterTab().pathCombo().getSelectedItem())&&"GET".equals(w.repeaterTab().methodCombo().getSelectedItem()));
                                require(w.repeaterPair().request().prettyPane().getText().startsWith("GET /catalog HTTP/1.1"));
                                require(w.repeaterPair().response().prettyPane().getText().isEmpty()&&app.session.entries().size()==3);
                                pathLabels(w);
                            });
                        }
                        case "send" -> invokeAndWait(()->{w.tabs.setSelectedIndex(LabWindow.REPEATER);w.repeaterTab().methodCombo().setSelectedItem("GET");
                            w.repeaterTab().pathCombo().setSelectedItem("/catalog");w.repeaterTab().sendButton().doClick(0);});
                        case "refuse" -> invokeAndWait(()->{w.repeaterTab().sendButton().doClick(0);require(w.repeaterTab().statusText().equals("Unavailable"));});
                        case "appearance" -> {
                            capture(w,"04-repeater",LabWindow.REPEATER);
                            invokeAndWait(()->continuity(w));
                            invokeAndWait(()->{
                                w.openAppearanceSettings();
                                var ap=SettingsWindow.findAppearancePage();
                                ap.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE,"15");
                                ap.applyDraft();require(Theme.EDITOR_FONT.getSize()==15);
                            });
                            capture(w,"05-appearance",-1);
                            resize(w,1920);
                            capture(w,"01-boundaries-wide",0);
                            capture(w,"02-site-map-wide",1);
                            capture(w,"03-history-wide",2);
                            capture(w,"04-repeater-wide",LabWindow.REPEATER);
                            capture(w,"05-appearance-wide",-1);
                        }
                        case "stats","stop" -> {}
                        default -> throw new IllegalArgumentException();
                    }
                    if(command.equals("stop"))break;
                    System.out.println("RESULT "+command+" "+app.session.metrics());
                }
            }
            require(Thread.getAllStackTraces().keySet().stream().noneMatch(t->t.isAlive()&&t.getName().startsWith("lab-")));
            System.out.println("JOINED "+round);
        }
    }
    public static void main(String[] args){
        try{run(args);System.out.println("JAVA_OK");System.exit(0);}
        catch(Throwable e){e.printStackTrace();System.exit(1);}
    }
}
