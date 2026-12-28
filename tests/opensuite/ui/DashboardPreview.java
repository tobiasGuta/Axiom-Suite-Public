package opensuite.ui;

import opensuite.core.SuiteContext;
import opensuite.dashboard.DashboardTool;
import opensuite.dashboard.InvestigationArchive;
import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;
import java.util.Locale;
import static javax.swing.SwingUtilities.invokeAndWait;

public final class DashboardPreview {
    private static final boolean SYNTHETIC=Boolean.getBoolean("opensuite.test.syntheticDashboard");
    private static SuiteContext ctx;
    private static SuiteFrame frame;
    private static long worstDispatch;
    private static final Path SHOTS=Path.of("/screenshots");
    private static void check(boolean ok){if(!ok)throw new AssertionError();}
    private static Component find(Container root,String name){
        for(Component c:root.getComponents()){
            if(name.equals(c.getName()))return c;
            if(c instanceof Container p){Component v=find(p,name);if(v!=null)return v;}
        }
        return null;
    }
    private static JTable table(String n){return (JTable)find(frame,n);}
    private static JComboBox<?> combo(String n){return (JComboBox<?>)find(frame,n);}
    private static JRadioButton choice(int i){return (JRadioButton)find(frame,"review"+i);}
    private static JTextField search(){return (JTextField)find(frame,"leadSearch");}
    private static void tab(String n,int index){((JTabbedPane)find(frame,n)).setSelectedIndex(index);}
    private static void checkIsolation(){
        check(ctx.proxyPort()==-1 && ctx.issues().isEmpty() && ctx.tasks().size()==2);
        PreviewHarness.verifyIsolation(ctx,frame);
        PreviewHarness.verifyPreviewCapturePaused(ctx);
    }
    private static void settle()throws Exception{
        Thread.sleep(260);
        long start=System.nanoTime();
        invokeAndWait(()->{frame.validate();Toolkit.getDefaultToolkit().sync();});
        long ms=(System.nanoTime()-start)/1_000_000;
        worstDispatch=Math.max(worstDispatch,ms);
        check(ms<1500);
    }
    private static void shot(String n)throws Exception{
        settle();
        PreviewHarness.captureWindows(frame,SHOTS.resolve(n+".png"));
    }
    private static void lead(int row){
        var t=table("leads");
        t.setRowSelectionInterval(row,row);
        check(table("measurements").getRowCount()==3 && table("differences").getRowCount()==3);
    }
    private static void evidenceCheck(){
        var t=table("observations");
        if(SYNTHETIC){
            check(t.getRowCount()==2 && table("leads").getRowCount()==1);
            for(int i=0;i<2;i++){
                check(t.getValueAt(i,6).equals("INCOMPLETE") && !t.isCellEditable(i,1));
                check(table("measurements").getValueAt(i,4).equals(Integer.toString(69+i)));
            }
            check(table("differences").getRowCount()==1 && table("differences").getValueAt(0,1).equals("1"));
            return;
        }
        check(t.getRowCount()==10 && table("leads").getRowCount()==2);
        for(int i=0;i<10;i++){
            check(t.getValueAt(i,6).equals("INCOMPLETE"));
            check(!t.isCellEditable(i,1));
        }
        lead(0);
        check(table("measurements").getValueAt(0,4).equals("894") && table("measurements").getValueAt(1,4).equals("2008")
            && table("measurements").getValueAt(2,4).equals("27356"));
        check(table("differences").getValueAt(1,1).equals("26462"));
        lead(1);
        for(int i=0;i<3;i++){
            check(table("measurements").getValueAt(i,4).equals("10455"));
            check(table("differences").getValueAt(i,4).equals("Different"));
        }
        check(t.getValueAt(8,1).equals("HEAD") && t.getValueAt(8,5).equals("471"));
        lead(0);
    }
    public static void main(String[] args){
        try{run();System.out.println("DASHBOARD_PREVIEW_PASS");System.exit(0);}
        catch(Throwable e){e.printStackTrace();System.exit(1);}
    }
    private static void run()throws Exception{
        check(ThemeProfile.SCHEMA_VERSION==2 && ThemeProfile.allowedTokens().size()==54);
        check(PreviewMode.ACTIVE && Boolean.getBoolean("opensuite.test.inMemorySettings"));
        var archive=SYNTHETIC ? opensuite.dashboard.ArchiveChecks.synthetic() : InvestigationArchive.load();
        Theme.install();UiScale.installDefaults();
        invokeAndWait(()->{
            try{
                ctx=new SuiteContext();
                ctx.settings().setBool("rest.enabled",false);
                ctx.settings().setBool("ext.reloadOnStartup",false);
                ctx.settings().setBool("startup.pauseTasks",true);
                ctx.settings().setBool("ui.mergeTitleBar",true);
                ctx.settings().setBool("suite.noConfirmClose",true);
                frame=new SuiteFrame(ctx,Main.TITLE);
                Bootstrap.registerTools(ctx,frame,Path.of(System.getProperty("user.home"),".opensuite"));
                frame.buildUi();
                frame.setBounds(0,0,1920,1080);
                frame.setVisible(true);
                frame.selectTool("dashboard");
                var dashboard=ctx.tools().stream().filter(DashboardTool.class::isInstance).map(DashboardTool.class::cast).findFirst().orElseThrow();
                dashboard.showInvestigation(archive);
                ThemeManager.apply(ThemeProfile.light(),ctx.settings());
            }catch(Exception e){throw new IllegalStateException(e);}
        });
        settle();
        invokeAndWait(()->{
            checkIsolation();evidenceCheck();
            ((JButton)find(frame,"offlineTask")).doClick();
        });
        shot("01-dashboard-classic-light");
        if(SYNTHETIC){
            invokeAndWait(()->{search().setText("dev");combo("category").setSelectedIndex(1);});
            shot("02-filtered-leads");
            invokeAndWait(()->choice(1).doClick(0));
            shot("04-repeat-comparison");
        }else{
            invokeAndWait(()->{search().setText("search");combo("category").setSelectedIndex(1);});
            shot("02-filtered-leads");
            invokeAndWait(()->{search().setText("");combo("category").setSelectedIndex(0);lead(0);choice(1).doClick(0);});
            shot("03-query-comparison");
            invokeAndWait(()->{lead(1);check(choice(0).isSelected());});
            shot("04-repeat-comparison");
        }
        invokeAndWait(()->tab("investigationTabs",1));
        shot("05-observations");
        invokeAndWait(()->{tab("investigationTabs",0);tab("leadSections",1);});
        shot("06-evidence-limitations");
        invokeAndWait(()->{tab("leadSections",0);choice(2).doClick(0);check(choice(2).isSelected());});
        shot("07-session-review");
        invokeAndWait(()->{
            choice(3).doClick(0);
            search().setText("GET");combo("category").setSelectedIndex(SYNTHETIC?1:2);
        });
        int id=8;
        for(int w:new int[]{1920,1366})
            for(var profile:new ThemeProfile[]{ThemeProfile.light(),ThemeProfile.dark(),ThemeProfile.slateTeal()})
                for(var density:new ThemeProfile.Density[]{ThemeProfile.Density.COMPACT,ThemeProfile.Density.COMFORTABLE}){
                    var next=profile.withDensity(density);
                    long start=System.nanoTime();
                    invokeAndWait(()->{
                        frame.setBounds(0,0,w,w==1920?1080:768);
                        ThemeManager.apply(next,ctx.settings());
                    });
                    long elapsed=(System.nanoTime()-start)/1_000_000;
                    settle();
                    invokeAndWait(()->{
                        check(frame.getWidth()==w && frame.getHeight()==(w==1920?1080:768));
                        check(ThemeManager.activeProfile().style().density()==density);
                        check(ThemeManager.activeProfile().id().equals(profile.id()));
                        check(Theme.CONTROL.equals(profile.color(ThemeProfile.T_CONTROL)));
                        check(ctx.proxyPort()==-1 && ctx.issues().isEmpty());
                        check(search().getText().equals("GET") && combo("category").getSelectedIndex()==(SYNTHETIC?1:2));
                        check(table("leads").getRowCount()==1 && table("leads").getSelectedRow()==0);
                        check(choice(3).isSelected() && table("measurements").getValueAt(0,0).equals(SYNTHETIC?"1":"7"));
                        check(table("leads").getRowHeight()==Math.max(Theme.TABLE_ROW_HEIGHT,Theme.APP_FONT_SIZE+4));
                        for(String key:new String[]{"measurements","differences"}){
                            var t=table(key);
                            check(t.getHeight()>=t.getRowHeight()*(SYNTHETIC?t.getRowCount():3) && t.getWidth()>600);
                            check(((JViewport)t.getParent()).getHeight()>=t.getRowHeight()*(SYNTHETIC?t.getRowCount():3));
                        }
                        check(choice(3).getX()+choice(3).getWidth()<=choice(3).getParent().getWidth());
                        check(choice(3).getY()+choice(3).getHeight()<=choice(3).getParent().getHeight());
                        check(table("leads").isShowing() && choice(3).isShowing());
                        System.out.println("STATE_OK "+w+" "+profile.id()+" "+density+" switch_ms="+elapsed+
                            " table_row="+table("leads").getRowHeight()+" body_width="+table("measurements").getWidth());
                    });
                    String name=String.format(Locale.ROOT,"%02d-%s-%s-%d",id++,profile.id(),density.name().toLowerCase(Locale.ROOT),w);
                    PreviewHarness.captureWindows(frame,SHOTS.resolve(name+".png"));
                }
        invokeAndWait(()->{
            var pane=(JScrollPane)find(frame,"comparisonScroll");
            var view=pane.getViewport().getView();
            var point=SwingUtilities.convertPoint(find(frame,"objective"),0,0,view);
            pane.getVerticalScrollBar().setValue(point.y);
        });
        shot("20-small-window-guidance");
        invokeAndWait(()->{
            var pane=(JScrollPane)find(frame,"comparisonScroll");
            var point=SwingUtilities.convertPoint(table("differences"),0,0,pane.getViewport().getView());
            pane.getVerticalScrollBar().setValue(point.y-Theme.TABLE_HEADER_HEIGHT-32);
        });
        shot("21-small-window-pairs");
        invokeAndWait(()->{
            frame.setBounds(0,0,1920,1080);
            ThemeManager.apply(ThemeProfile.dark().withDensity(ThemeProfile.Density.COMFORTABLE)
                .withStyleProperty(ThemeProfile.S_APP_FONT_SIZE,"15"),ctx.settings());
        });
        settle();
        invokeAndWait(()->{
            check(Theme.APP_FONT_SIZE==15 && table("leads").getFont().getSize()==15);
            check(choice(3).isSelected() && search().getText().equals("GET") && combo("category").getSelectedIndex()==(SYNTHETIC?1:2));
            check(table("measurements").getValueAt(0,0).equals(SYNTHETIC?"1":"7"));
            System.out.println("FONT_STATE_OK 15");
        });
        invokeAndWait(()->{
            search().setText("");combo("category").setSelectedIndex(0);
            if(!SYNTHETIC){
                lead(0);check(choice(1).isSelected());
                lead(1);
            }
            check(choice(3).isSelected());
            checkIsolation();
            for(Window win:Window.getWindows())win.dispose();
        });
        System.out.println("MAX_SETTLED_EDT_MS="+worstDispatch);
    }
}
