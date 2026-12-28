package opensuite.dashboard;

import opensuite.ui.PreviewMode;
import java.awt.EventQueue;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/** A display snapshot. No live handles, file chooser, transport, or object deserialization. */
public final class InvestigationArchive {
    private static final int MAX=1<<20;
    private static final String BRIEF="92707368a1f6404dab9884e4e560da790e866eeb4f80b4da097ae8bf09465ac5";
    private static final String INDEX="0cac9157804b774e994034ea25cf26b73dcc1190896a87d7f5be3efc9601d15e";
    record Observation(String ordinal,String id,String locator,String origin,String context,String targetId,
                       String pathId,String method,String target,String request,String response,String status,
                       String media,String bytes,String state) {}
    record Pair(String x,String y,String request,String response,String absolute,String relative,String similarity) {}
    record Lead(String id,String type,String title,String group,String operator,List<Observation> observations,
                List<Pair> pairs,String method,String path,String min,String median,String max,String range,
                String iqr,String reason,String ordinary,String limitations,String objective,String disposition) {}
    final List<Lead> leads;
    final List<Observation> observations;
    final String originKind,graph,artifact,generation,form,coverage,operator;
    final int groups,limited,pairCount;
    private InvestigationArchive(String[] header,List<Observation> records,List<Lead> results,int groups,int limited,int pairs) {
        originKind=header[4]; graph=header[3]; generation=header[5]; artifact=header[6]; form=header[7]; coverage=header[8]; operator=header[1];
        observations=List.copyOf(records); leads=List.copyOf(results);
        this.groups=groups; this.limited=limited; this.pairCount=pairs;
    }
    private static void require(boolean ok) {
        if(!ok) throw new IllegalArgumentException("Unsupported or inconsistent investigation archive");
    }
    static String digest(byte[] data) {
        try {return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));}
        catch(NoSuchAlgorithmException failure){throw new IllegalStateException(failure);}
    }
    private static String hash(String value){return digest(value.getBytes(StandardCharsets.US_ASCII));}
    private static byte[] read(String name) throws IOException {
        var path=Path.of("/evidence",name);
        require(Files.isRegularFile(path,LinkOption.NOFOLLOW_LINKS) && Files.size(path)<=MAX);
        try(var in=Files.newInputStream(path,LinkOption.NOFOLLOW_LINKS)){return in.readNBytes(MAX+1);}
    }
    public static InvestigationArchive load() throws IOException {
        require(PreviewMode.ACTIVE && Boolean.getBoolean("opensuite.test.inMemorySettings") && !EventQueue.isDispatchThread());
        return decode(read("brief"),read("refs"),BRIEF,INDEX,false);
    }
    private static String[] lines(byte[] input,String pin){
        require(input.length>0 && input.length<=MAX && input[input.length-1]==10 && digest(input).equals(pin));
        int n=0;
        for(byte b:input){
            require(b==9 || b==10 || (b>=32 && b<=126 && b!='<' && b!='>'));
            if(b==10)require(++n<=1540);
        }
        return new String(input,StandardCharsets.US_ASCII).split("\n",-1);
    }
    private static String[] fields(String s,int width){
        String[] f=s.split("\t",-1);
        require(f.length==width);
        for(String v:f)require(!v.isBlank() && v.length()<=65536);
        return f;
    }
    private static void hex(String s){require(s.matches("[a-f0-9]{64}"));}
    private static void measure(String s){require(s.matches("UNDEFINED|-?[0-9]{1,10}(/[1-9][0-9]{0,9})?"));}
    // Only the test driver can exercise synthetic pins. The public entry point fixes both file digests.
    static InvestigationArchive decode(byte[] data,byte[] index,String pin,String indexPin,boolean synthetic){
        require(synthetic || (BRIEF.equals(pin) && INDEX.equals(indexPin)));
        String[] b=lines(data,pin), r=lines(index,indexPin);
        require(b.length>=6 && r.length>=3);
        var h=fields(b[0],11);
        require(h[0].equals("axiom.brief/1") && h[1].equals("axiom.compare/1") && h[2].equals("HISTORICAL")
            && h[4].equals(synthetic?"SYNTHETIC":"LABORATORY") && h[5].matches("[1-9][0-9]{0,8}")
            && h[7].equals("UNKNOWN") && h[8].equals("UNKNOWN") && h[10].equals("EXPORT_BYTES"));
        hex(h[3]); hex(h[6]);
        int count=Integer.parseInt(h[9]);
        require(count>0 && count<=256 && r.length==count+2 && b.length>count+4);
        require(r[0].equals("graph\tordinal\tobservation\tlocator\torigin\tcontext\ttargetId\tpathId"));
        Map<String,Observation> byId=new LinkedHashMap<>();
        Set<String> locators=new HashSet<>(),seen=new HashSet<>();
        for(int i=1;i<=count;i++){
            var f=fields(b[i],17);
            require(f[0].equals("OBS") && f[1].equals(""+i) && locators.add(f[3]));
            for(int k=2;k<=7;k++)hex(f[k]);
            require(r[i].equals(h[3]+"\t"+String.join("\t",Arrays.copyOfRange(f,1,8))));
            require(Set.of("GET","HEAD").contains(f[8]) && f[9].startsWith("/") && f[9].length()<=4096);
            hex(f[10]);hex(f[11]);
            require(f[12].matches("[0-9]{3}") && f[13].matches("[A-Z_]{1,32}") && f[14].matches("[0-9]{1,7}")
                && Integer.parseInt(f[14])<=MAX && f[15].equals("INCOMPLETE"));
            var o=new Observation(f[1],f[2],f[3],f[4],f[5],f[6],f[7],f[8],f[9],f[10],f[11],f[12],f[13],f[14],f[15]);
            require(byId.put(o.id,o)==null);
        }
        int at=count+1,groups=0,limited=0,pairs=0;
        var leads=new ArrayList<Lead>();
        while(at<b.length-3){
            var g=fields(b[at++],18);
            require(g[0].equals("GROUP") && g[1].equals(hash(h[0]+"|"+h[3]+"|"+g[5])));
            var members=new ArrayList<Observation>();
            for(String ref:g[5].split(",",-1)){
                var o=byId.get(ref);
                require(o!=null && seen.add(ref) && o.method.equals(g[3]) && o.target.split("\\?",2)[0].equals(g[4]));
                if(!members.isEmpty()){
                    var a=members.getFirst();
                    require(a.origin.equals(o.origin) && a.context.equals(o.context) && a.pathId.equals(o.pathId)
                            && Integer.parseInt(o.ordinal)>Integer.parseInt(members.getLast().ordinal));
                }
                members.add(o);
            }
            groups++;
            require(g[6].equals(""+members.size()) && g[7].equals(g[6]));
            for(int j=8;j<=14;j++)measure(g[j]);
            require(at<b.length-3);
            if(members.size()==1){
                require(g[2].equals("SINGLE") && b[at++].equals("LIMIT\t"+g[1]+"\tONE_OBSERVATION"));
                limited++; continue;
            }
            require(Set.of("REPEAT","QUERY_VARIANTS","MIXED").contains(g[2]));
            var comparisons=new ArrayList<Pair>();
            var inputs=new StringJoiner(",");
            var results=new StringJoiner(",");
            for(int x=0;x<members.size();x++){
                var a=members.get(x);
                inputs.add(String.join(":",a.ordinal,a.method,a.status,a.media,a.bytes));
                for(int y=x+1;y<members.size();y++){
                    require(++pairs<=512 && at<b.length-3);
                    var p=fields(b[at++],14);
                    var c=members.get(y);
                    require(p[0].equals("PAIR") && p[1].equals(g[1]) && p[2].equals(a.ordinal) && p[3].equals(c.ordinal));
                    require(p[4].equals(a.targetId.equals(c.targetId)?"REPEAT":"QUERY_VARIANT"));
                    for(int k=5;k<=6;k++)require(Set.of("EQUAL","DIFFERENT").contains(p[k]));
                    for(int k=7;k<=9;k++)measure(p[k]);
                    results.add(p[2]+"-"+p[3]+":"+p[7]+":"+p[8]+":"+p[6]+":"+p[9]);
                    comparisons.add(new Pair(p[2],p[3],p[5],p[6],p[7],p[8],p[9]));
                }
            }
            require(at<b.length-3);
            var l=fields(b[at++],16);
            require(l[0].equals("LEAD") && l[1].equals("axiom.lead/1") && l[5].equals(g[1]) && l[6].equals(g[5])
                && l[7].equals(h[1]) && l[10].equals(g[6]) && l[15].equals("NON_VULNERABILITY"));
            require(l[2].equals(hash(String.join("|",l[1],l[7],l[3],g[1]))) && l[8].equals(inputs.toString()));
            require(l[9].equals("range="+g[11]+" status="+g[15]+" media="+g[16]+" pairs="+results));
            require(Set.of("QUERY_EXPORT_VARIATION","REPEATED_EXPORT_VARIATION","DECLARATION_VARIATION","PASSIVE_VARIATION").contains(l[3]));
            for(int k:new int[]{4,11,12,13,14})require(l[k].length()<=512);
            require(l[13].contains("Form "+h[7]+" coverage "+h[8]));
            leads.add(new Lead(l[2],l[3],l[4],g[1],l[7],List.copyOf(members),List.copyOf(comparisons),g[3],g[4],
                g[8],g[10],g[9],g[11],g[14],l[11],l[12],l[13],l[14],l[15]));
        }
        require(!leads.isEmpty() && seen.equals(byId.keySet()) && at==b.length-3);
        require(b[at].equals("UNSUPPORTED\tNO_BODY_DIGEST\tNO_WIRE_CLAIMS\tNO_CAUSAL_INFERENCE\tNO_ANOMALY_CLASSIFICATION")
            && b[at+1].equals("FINDINGS\tINELIGIBLE\t0"));
        return new InvestigationArchive(h,List.copyOf(byId.values()),leads,groups,limited,pairs);
    }
}
