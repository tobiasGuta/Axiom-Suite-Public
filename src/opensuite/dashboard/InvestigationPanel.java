package opensuite.dashboard;

import opensuite.ui.Theme;
import opensuite.ui.Ui;
import opensuite.ui.theme.FlatTabbedPaneUI;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.List;
import java.util.*;
import static opensuite.dashboard.InvestigationArchive.*;

/** Read-only evidence view. Review choices belong to this panel only. */
final class InvestigationPanel extends JPanel {
    enum Review {
        NEW("Unreviewed"), ACTIVE("Reviewing"), ORDINARY("Reviewed (ordinary behavior)"),
        FOLLOW_UP("Further investigation needed");
        private final String text;
        Review(String text){this.text=text;}
        public String toString(){return text;}
    }
    private final InvestigationArchive data;
    private final Map<String,Review> decisions=new HashMap<>();
    private final JTextField search=new JTextField(17);
    private final JComboBox<String> category=new JComboBox<>();
    private final JTabbedPane tabs=new JTabbedPane(), lower=new JTabbedPane();
    private final JPanel detail=new JPanel(new BorderLayout()), evidence=new JPanel(new BorderLayout());
    private final JTable leads=table("leads","Investigation lead","Endpoint","Category","Sample","Review status");
    private final JTable records=table("observations","No.","Method","Exact target","Status","Media","Export bytes","Evidence");
    private final JLabel count=label("",0);
    private Lead current;
    private boolean adjusting;
    private List<Lead> visible=List.of();

    private final java.util.function.BooleanSupplier authorized;
    private boolean discarded;

    void discard() {
        discarded=true;
        adjusting=true;
        decisions.clear();
        current=null;
        visible=List.of();
        search.setText("");
        ((DefaultTableModel)leads.getModel()).setRowCount(0);
        Theme.unbindSubtree(this);
        removeAll();
    }

    InvestigationPanel(InvestigationArchive data){
        this(data, () -> true);
    }
    InvestigationPanel(InvestigationArchive data, java.util.function.BooleanSupplier authorized){
        super(new BorderLayout());
        this.data=data;
        this.authorized=authorized;
        setMinimumSize(new Dimension(300,240));
        var header=box();
        header.setBorder(Ui.pad(10,22,6,18));
        var title=row();
        title.add(label("Offline investigation",5));
        title.add(label("   /   Historical results    ·    "+human(data.originKind)+"    ·    Generation "+data.generation,0));
        header.add(title);
        var stats=row();
        stats.add(label(quantity(data.leads.size(),"lead")+"     ·     "+quantity(data.observations.size(),"observation")+"     ·     "+
            quantity(data.groups,"group")+"     ·     "+quantity(data.pairCount,"comparison")+"     ·     "+quantity(data.limited,"singleton"),1));
        header.add(stats);
        var provenance=row();
        provenance.add(label("Fidelity "+data.form+"     ·     Coverage "+data.coverage+
           "     ·     Full exported response bytes only     ·     Security findings ineligible",0));
        header.add(provenance);
        add(header,BorderLayout.NORTH);
        tabs.setName("investigationTabs");
        tabs.putClientProperty(FlatTabbedPaneUI.LEFT_INSET,18);
        tabs.addTab("Investigation leads",leadTab());
        tabs.addTab("Observations",observationTab());
        add(tabs);
        var foot=row();
        foot.setBorder(Ui.pad(4,20,5,10));
        foot.add(label("Read-only archive     ·     Raw evidence unavailable     ·     Repeater unavailable     ·     "+data.operator,0));
        add(foot,BorderLayout.SOUTH);
        Theme.bind(this,()->{setBackground(Theme.BG);revalidate();});
        setBackground(Theme.BG);
        refresh();
    }
    private static String quantity(int n,String noun){return n+" "+noun+(n==1?"":"s");}
    String searchLabel(){return "offline investigation historical completed finished "+data.generation;}
    JComponent card(boolean active,Runnable open){
        JButton b=new JButton();
        b.setName("offlineTask");
        b.getAccessibleContext().setAccessibleName("Offline investigation, completed");
        b.setLayout(new BorderLayout());
        b.setContentAreaFilled(false);
        b.setAlignmentX(LEFT_ALIGNMENT);
        b.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1,active?4:1,1,1,
                active?Theme.CONTROL:Theme.BORDER),Ui.pad(12,15,12,12)));
        b.setOpaque(true);
        b.setBackground(active?Theme.CONTROL_TINT:Theme.CARD);
        var text=box();
        text.add(label("Offline investigation",3));
        text.add(Box.createVerticalStrut(6));
        text.add(label("Completed    ·    Historical evidence",1));
        text.add(label(quantity(data.leads.size(),"lead")+"    /    "+quantity(data.observations.size(),"observation"),0));
        b.add(text);
        b.addActionListener(e->open.run());
        b.setMaximumSize(new Dimension(Integer.MAX_VALUE,b.getPreferredSize().height+Theme.COMPONENT_PADDING));
        var inset=new JPanel(new BorderLayout());
        inset.setOpaque(false);
        inset.setBorder(Ui.pad(0,8,0,8));
        inset.add(b);
        inset.setAlignmentX(LEFT_ALIGNMENT);
        inset.setMaximumSize(new Dimension(Integer.MAX_VALUE,b.getMaximumSize().height));
        return inset;
    }
    private static JLabel label(String text,int step){
        var l=new JLabel();
        l.putClientProperty("html.disable",true);
        l.setText(text);
        l.setAlignmentX(LEFT_ALIGNMENT);
        Runnable apply=()->{
            l.setFont(step==0?Theme.FONT:Theme.FONT_BOLD.deriveFont((float)Theme.APP_FONT_SIZE+step));
            l.setForeground(step==0?Theme.MUTED:Theme.TEXT);
        };
        apply.run();Theme.bind(l,apply);
        return l;
    }
    private static JPanel row(){
        var p=new JPanel(new FlowLayout(FlowLayout.LEFT,0,3));
        p.setOpaque(false);p.setAlignmentX(LEFT_ALIGNMENT);return p;
    }
    private static JPanel box(){
        var p=new JPanel();
        p.setLayout(new BoxLayout(p,BoxLayout.Y_AXIS));
        p.setOpaque(false);p.setAlignmentX(LEFT_ALIGNMENT);
        return p;
    }
    private static JTextArea paragraph(String text){
        var t=new JTextArea(text);
        t.setWrapStyleWord(true);t.setLineWrap(true);t.setEditable(false);t.setOpaque(false);
        Runnable apply=()->{t.setFont(Theme.FONT);t.setForeground(Theme.TEXT);};
        apply.run();Theme.bind(t,apply);
        return t;
    }
    private static JTable table(String name,String... columns){
        var t=new JTable(new DefaultTableModel(columns,0){
            @Override public boolean isCellEditable(int r,int c){return false;}
        });
        t.setName(name);
        Ui.styleTable(t);
        t.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
        t.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        t.getTableHeader().setToolTipText(null);
        t.setDefaultRenderer(Object.class,new DefaultTableCellRenderer(){
            {putClientProperty("html.disable",true);}
            @Override public Component getTableCellRendererComponent(JTable table,Object value,boolean selected,
                    boolean focus,int r,int c){
                super.getTableCellRendererComponent(table,value,selected,focus,r,c);
                setFont(Theme.FONT);
                setBackground(selected?Theme.ACCENT_LIGHT:r%2==0?Theme.CONTENT:Theme.BG);
                setForeground(Theme.TEXT);
                setBorder(Ui.pad(0,6,0,4));
                setToolTipText(value==null?null:value.toString());
                return this;
            }
        });
        return t;
    }
    private static void widths(JTable table,int... widths){
        for(int i=0;i<widths.length;i++)table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
    }
    private static JScrollPane scroll(JComponent body){
        var sp=new JScrollPane(body);
        sp.getVerticalScrollBar().setUnitIncrement(24);
        Runnable style=()->{
            sp.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
            sp.getViewport().setBackground(Theme.CONTENT);
            if(body instanceof JTable t)sp.setPreferredSize(new Dimension(120,
                Theme.TABLE_HEADER_HEIGHT+Math.max(2,Math.min(5,t.getRowCount()))*t.getRowHeight()+5));
        };
        style.run(); Theme.bind(sp,style);
        return sp;
    }
    private static String human(String s){
        return s.substring(0,1)+s.substring(1).replace('_',' ').toLowerCase(Locale.ROOT);
    }
    private static void addRow(JTable table,Object... cells){
        ((DefaultTableModel)table.getModel()).addRow(cells);
    }
    private JPanel leadTab(){
        var p=new JPanel(new BorderLayout(0,8));
        p.setOpaque(false);p.setBorder(Ui.pad(8,20,2,20));
        search.setName("leadSearch");
        category.setName("category");
        category.addItem("All categories");
        data.leads.stream().map(l->human(l.type())).distinct().forEach(category::addItem);
        var bar=row();
        bar.add(label("Search   ",1));bar.add(search);bar.add(label("      ",0));bar.add(category);
        bar.add(label("      ",0));bar.add(count);
        widths(leads,313,166,178,62,201);
        var top=new JPanel(new BorderLayout(0,6));
        top.setOpaque(false);
        top.add(bar,BorderLayout.NORTH);
        var grid=scroll(leads);
        Runnable resize=()->grid.setPreferredSize(new Dimension(120,Theme.TABLE_HEADER_HEIGHT+
                Math.max(2,Math.min(5,data.leads.size()))*Math.max(Theme.TABLE_ROW_HEIGHT,Theme.APP_FONT_SIZE+4)+6));
        resize.run();Theme.bind(top,resize);
        top.add(grid);
        p.add(top,BorderLayout.NORTH);
        lower.setName("leadSections");
        lower.addTab("Comparison",detail);
        lower.addTab("Evidence & limitations",evidence);
        p.add(lower);
        search.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){refresh();}
            public void removeUpdate(DocumentEvent e){refresh();}
            public void changedUpdate(DocumentEvent e){refresh();}
        });
        category.addActionListener(e->refresh());
        leads.getSelectionModel().addListSelectionListener(e->{
            if(!adjusting && !e.getValueIsAdjusting() && leads.getSelectedRow()>=0)
                showLead(visible.get(leads.getSelectedRow()));
        });
        return p;
    }
    private void refresh(){
        if(discarded || !authorized.getAsBoolean())return;
        String term=search.getText().strip().toLowerCase(Locale.ROOT);
        var selected=current;
        adjusting=true;
        visible=data.leads.stream().filter(l->category.getSelectedIndex()==0 || human(l.type()).equals(category.getSelectedItem()))
            .filter(l->(l.title()+" "+l.path()+" "+l.method()+" "+l.type()+" "+l.id()).toLowerCase(Locale.ROOT).contains(term)
                || l.observations().stream().anyMatch(o->o.target().toLowerCase(Locale.ROOT).contains(term))).toList();
        ((DefaultTableModel)leads.getModel()).setRowCount(0);
        for(var l:visible)addRow(leads,l.title(),l.method()+" "+l.path(),human(l.type()),l.observations().size(),
                decisions.getOrDefault(l.id(),Review.NEW).toString());
        count.setText(visible.size()+" of "+quantity(data.leads.size(),"lead"));
        int i=Math.max(0,visible.indexOf(selected));
        if(!visible.isEmpty())leads.setRowSelectionInterval(i,i);
        adjusting=false;
        showLead(visible.isEmpty()?null:visible.get(i));
    }
    private static void clear(JPanel p){
        Theme.unbindChildren(p);p.removeAll();p.setOpaque(false);
    }
    private void showLead(Lead l){
        current=l;
        clear(detail);clear(evidence);
        if(l==null){
            detail.add(label("No leads match these filters.",1));evidence.add(label("Select a lead to see evidence.",1));
        }else{
            var title=new JPanel(new BorderLayout());
            title.setOpaque(false);title.setBorder(Ui.pad(5,6,5,6));
            var selected=box();
            selected.add(label(l.title(),2));
            selected.add(label(l.method()+" "+l.path()+"    ·    "+l.observations().size()+" observations",0));
            title.add(selected);
            var state=row();
            state.add(label("Session-only review    ",1));
            var choices=new ButtonGroup();
            for(var choice:Review.values()){
                var radio=Ui.radio(choice.toString(),decisions.getOrDefault(l.id(),Review.NEW)==choice);
                radio.setName("review"+choice.ordinal());
                radio.setFocusable(true);
                radio.addActionListener(e->{
                    if(discarded || !authorized.getAsBoolean() || current!=l || !visible.contains(l))return;
                    decisions.put(l.id(),choice);
                    leads.getModel().setValueAt(choice.toString(),visible.indexOf(l),4);
                });
                choices.add(radio);
                state.add(Box.createHorizontalStrut(10));
                state.add(radio);
            }
            title.add(state,BorderLayout.SOUTH);
            detail.add(title,BorderLayout.NORTH);
            var comparisons=scroll(new Comparison(l));
            comparisons.setName("comparisonScroll");
            detail.add(comparisons);
            evidence.add(scroll(references(l)));
        }
        lower.revalidate();lower.repaint();
    }
    private static JTable samples(Lead lead){
        List<Observation> rows=lead.observations();
        var t=table("measurements","No.","Exact target","Status","Media","Export bytes");
        widths(t,54,295,70,80,202);
        // A display scale uses the published maximum. The byte count is always printed.
        t.getColumnModel().getColumn(4).setCellRenderer(new DefaultTableCellRenderer(){
            private int bytes;
            private final int max=Integer.parseInt(lead.max());
            @Override public Component getTableCellRendererComponent(JTable table,Object v,boolean sel,boolean focus,int r,int c){
                super.getTableCellRendererComponent(table,v,sel,focus,r,c);
                bytes=Integer.parseInt(v.toString());
                setBackground(sel?Theme.ACCENT_LIGHT:r%2==0?Theme.CONTENT:Theme.BG);
                setForeground(Theme.TEXT);setBorder(Ui.pad(0,6,0,4));return this;
            }
            @Override protected void paintComponent(Graphics g){
                super.paintComponent(g);
                int x=getFontMetrics(getFont()).stringWidth("0000000")+16;
                int width=getWidth()-x-12;
                if(width<30 || max==0)return;
                int h=Math.max(3,getHeight()/3),y=(getHeight()-h)/2;
                g.setColor(Theme.SURFACE_2);g.fillRect(x,y,width,h);
                g.setColor(Theme.CONTROL);g.fillRect(x,y,(int)((long)width*bytes/max),h);
            }
        });
        for(var o:rows)addRow(t,o.ordinal(),o.target(),o.status(),o.media(),o.bytes());
        return t;
    }
    private static JTable pairs(Lead l){
        var t=table("differences","Pair","Δ bytes","Relative Δ","Request digest","Response digest","Jaccard");
        widths(t,72,84,102,135,142,73);
        for(var p:l.pairs())addRow(t,p.x()+" → "+p.y(),p.absolute(),p.relative(),human(p.request()),human(p.response()),p.similarity());
        return t;
    }
    private static JPanel section(String title,JComponent body){
        var p=new JPanel(new BorderLayout(0,5));
        p.setOpaque(false);p.setBorder(Ui.pad(6,0,7,0));
        p.add(label(title,1),BorderLayout.NORTH);p.add(body);return p;
    }
    private static class Fluid extends JPanel implements Scrollable {
        Fluid(){super(null);setOpaque(false);}
        public Dimension getPreferredScrollableViewportSize(){return getPreferredSize();}
        public int getScrollableUnitIncrement(Rectangle r,int axis,int d){return 24;}
        public int getScrollableBlockIncrement(Rectangle r,int axis,int d){return Math.max(24,r.height-32);}
        public boolean getScrollableTracksViewportWidth(){return true;}
        public boolean getScrollableTracksViewportHeight(){return false;}
        // Let the outer viewport scroll, never squeeze measurement rows down to their headers.
        private int column(JPanel column,int x,int y,int width,boolean place){
            int pad=Theme.COMPONENT_PADDING+6, top=0;
            for(Component part:column.getComponents()){
                int w=width-2*pad;
                int height;
                if(part instanceof JPanel section){
                    var middle=(JComponent)((BorderLayout)section.getLayout()).getLayoutComponent(BorderLayout.CENTER);
                    var caption=((BorderLayout)section.getLayout()).getLayoutComponent(BorderLayout.NORTH);
                    if(middle instanceof JTextArea area)area.setSize(w,Short.MAX_VALUE);
                    int bodyHeight=middle.getPreferredSize().height;
                    if(middle instanceof JScrollPane sc && sc.getViewport().getView() instanceof JTable t)
                        bodyHeight=Theme.TABLE_HEADER_HEIGHT+Math.min(5,t.getRowCount())*Math.max(Theme.TABLE_ROW_HEIGHT,Theme.APP_FONT_SIZE+4)+6;
                    height=caption.getPreferredSize().height+bodyHeight+18;
                }else height=part.getPreferredSize().height+8;
                if(place)part.setBounds(pad,top,w,height);
                top+=height;
            }
            if(place)column.setBounds(x,y,width,top);
            return top;
        }
        private int arrange(int width,boolean place){
            boolean stacked=width<1150;
            int left=stacked?width:width*58/100;
            int a=column((JPanel)getComponent(0),0,0,left,place);
            int b=column((JPanel)getComponent(1),stacked?0:left,stacked?a:0,stacked?width:width-left,place);
            return (stacked?a+b:Math.max(a,b))+12;
        }
        @Override public Dimension getPreferredSize(){
            int width=Math.max(320,getParent() instanceof JViewport v?v.getExtentSize().width:getWidth());
            return new Dimension(width,arrange(width,false));
        }
        @Override public void doLayout(){arrange(Math.max(320,getWidth()),true);}
    }
    private static final class Comparison extends Fluid {
        Comparison(Lead l){
            var a=new JPanel(null);var b=new JPanel(null);a.setOpaque(false);b.setOpaque(false);
            a.add(section("Recorded responses    ·    full export size",scroll(samples(l))));
            a.add(section("Pair comparisons  /  earlier → later ordinal",scroll(pairs(l))));
            a.add(section("Response size in bytes",paragraph("Min "+l.min()+"     Median "+l.median()+"     Max "+l.max()+
                "     Range "+l.range()+"     IQR "+(l.iqr().equals("UNDEFINED")?"unavailable (n < 4)":l.iqr()))));
            b.add(section("Recorded behavior",paragraph(l.reason())));
            b.add(section("Ordinary explanations",paragraph(l.ordinary())));
            var objective=section("Manual review objective",paragraph(l.objective()));
            objective.setName("objective");
            b.add(objective);
            b.add(section("Limitations",paragraph(l.limitations())));
            b.add(section("Reading the comparison",paragraph("Relative change uses the earlier response as its baseline. Jaccard compares passive feature sets. Equal size or similarity does not establish identical messages.")));
            b.add(label("Review lead only    ·    No vulnerability verdict",1));
            add(a);add(b);
        }
    }
    private JTextArea references(Lead l){
        var s=new StringBuilder();
        s.append(l.title()).append("\n").append(l.limitations()).append("\n\n");
        s.append("Lead        ").append(l.id()).append("\nComparison  ").append(l.group())
            .append("\nOperator    ").append(l.operator()).append("\nDisposition ").append(l.disposition())
            .append("\nGraph       ").append(data.graph).append("\nArtifact    ").append(data.artifact)
            .append("\nContext     ").append(l.observations().getFirst().context())
            .append("\nOrigin      ").append(l.observations().getFirst().origin()).append("\n");
        for(var o:l.observations())s.append("\n#").append(o.ordinal()).append("   ").append(o.method()).append(" ")
            .append(o.target()).append("    ·    ").append(o.state()).append("\nObservation ").append(o.id())
            .append("\nLocator     ").append(o.locator()).append("\nRequest     ").append(o.request())
            .append("\nResponse    ").append(o.response()).append("\n");
        return mono(s.toString());
    }
    private static JTextArea mono(String value){
        var text=new JTextArea(value);
        text.setEditable(false);text.setCaretPosition(0);
        Runnable apply=()->{text.setFont(Theme.EDITOR_FONT);text.setForeground(Theme.TEXT);text.setBackground(Theme.CONTENT);
            int p=Theme.EDITOR_PADDING+Theme.COMPONENT_PADDING;text.setBorder(Ui.pad(p,p,p,p));};
        apply.run();Theme.bind(text,apply);return text;
    }
    private JPanel observationTab(){
        var p=new JPanel(new BorderLayout(0,10));p.setOpaque(false);
        p.setBorder(Ui.pad(15,20,5,20));
        widths(records,55,90,335,85,90,125,145);
        for(var o:data.observations)addRow(records,o.ordinal(),o.method(),o.target(),o.status(),o.media(),o.bytes(),o.state());
        var info=mono("");info.setRows(7);
        records.getSelectionModel().addListSelectionListener(e->{
            int i=records.getSelectedRow();
            if(i<0)return;
            var o=data.observations.get(i);
            info.setText("Ordinal "+o.ordinal()+"   ·   "+o.method()+" "+o.target()+"   ·   "+o.state()+"\nObservation "+o.id()+
                "\nLocator     "+o.locator()+"\nContext     "+o.context()+"\nRequest     "+o.request()+"\nResponse    "+o.response());
            info.setCaretPosition(0);
        });
        records.setRowSelectionInterval(0,0);
        p.add(label("Observation history    /    Records are incomplete because coverage is unknown.",1),BorderLayout.NORTH);
        p.add(scroll(records));p.add(new JScrollPane(info),BorderLayout.SOUTH);
        return p;
    }
}
