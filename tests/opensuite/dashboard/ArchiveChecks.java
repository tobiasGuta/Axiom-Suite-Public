package opensuite.dashboard;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import javax.swing.*;
import java.awt.*;
import opensuite.ui.Theme;
import static opensuite.dashboard.InvestigationArchive.*;

public final class ArchiveChecks {
    private static byte[] raw(String s){return s.getBytes(StandardCharsets.US_ASCII);}
    private static void ok(boolean b){if(!b)throw new AssertionError();}
    private static void reject(String name,String brief,String refs){
        try{decode(raw(brief),raw(refs),digest(raw(brief)),digest(raw(refs)),true);throw new AssertionError(name);}
        catch(IllegalArgumentException expected){System.out.println("REJECTED "+name);}
    }
    private static Component get(Container root,String n){
        for(var c:root.getComponents()){
            if(n.equals(c.getName()))return c;
            if(c instanceof Container child){var v=get(child,n);if(v!=null)return v;}
        }
        return null;
    }
    public static void main(String[] args)throws Exception{
        try{test();System.out.println("SYNTHETIC_PASS");System.exit(0);}
        catch(Throwable t){t.printStackTrace();System.exit(1);}
    }
    public static InvestigationArchive synthetic()throws Exception{
        var b=Files.readString(Path.of("/evidence/brief"));
        var r=Files.readString(Path.of("/evidence/refs"));
        return decode(raw(b),raw(r),"c1778460719401c5b6840fd5534f737e1e1231874277eb12c01c8b2411e8e18f",
            "8ee52e927b48f4ecb1388b2e04b35889819ae15de15fee519c4747ae6ef5e0e6",true);
    }
    private static void test()throws Exception{
        var b=Files.readString(Path.of("/evidence/brief"));
        var r=Files.readString(Path.of("/evidence/refs"));
        var a=synthetic();
        ok(a.observations.size()==2 && a.leads.size()==1 && a.pairCount==1);
        try{load();throw new AssertionError();}catch(IllegalArgumentException expected){System.out.println("REJECTED wrong pins");}
        reject("oversize","x".repeat(1048576)+"\n",r);
        reject("index bound",b,"x".repeat(1048576)+"\n");
        reject("truncated",b.strip(),r);
        reject("malformed",b.replaceFirst("OBS\t1","OBS"),r);
        reject("version",b.replace("axiom.compare/1","axiom.compare/9"),r);
        reject("authority",b.replace("HISTORICAL","CURRENT"),r);
        reject("wrong unit",b.replace("EXPORT_BYTES","WIRE_BYTES"),r);
        reject("html",b.replace("Repeated exports","<html>"),r);
        reject("locator",b,r.replace(a.observations.getFirst().locator(),"0".repeat(64)));
        reject("cross-graph",b,r.replace(a.graph,"1".repeat(64)));
        reject("group membership",b.replace(a.observations.getFirst().id()+",","0".repeat(64)+","),r);
        reject("lead identity",b.replace(a.leads.getFirst().id(),"f".repeat(64)),r);
        reject("pair identity",b.replace("\t1\t2\tREPEAT","\t1\t1\tREPEAT"),r);
        reject("vector mismatch",b.replace("range=1","range=3"),r);
        reject("finding",b.replace("INELIGIBLE\t0","INELIGIBLE\t1"),r);
        reject("disposition",b.replace("NON_VULNERABILITY","CONFIRMED"),r);
        Theme.install();
        SwingUtilities.invokeAndWait(()->{
            var p=new InvestigationPanel(a);
            var table=(JTable)get(p,"leads");
            var search=(JTextField)get(p,"leadSearch");
            ok(!table.isCellEditable(0,0));
            for(int i=0;i<4;i++){var radio=(JRadioButton)get(p,"review"+i);radio.doClick(0);ok(radio.getText().equals(table.getValueAt(0,4)));}
            search.setText("none");
            ok(table.getRowCount()==0 && get(p,"review1")==null);
            search.setText("dev");
            ok(table.getRowCount()==1 && ((JRadioButton)get(p,"review3")).isSelected());
            var second=new InvestigationPanel(a);
            ok(((JRadioButton)get(second,"review0")).isSelected());
            ok(a.leads.getFirst().observations().equals(a.observations));
            Theme.unbindSubtree(p);Theme.unbindSubtree(second);
        });
        ok(b.equals(Files.readString(Path.of("/evidence/brief"))) && r.equals(Files.readString(Path.of("/evidence/refs"))));
    }
}
