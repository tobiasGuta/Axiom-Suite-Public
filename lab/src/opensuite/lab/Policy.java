package opensuite.lab;

import opensuite.ui.api.CapabilitySet;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

/** No general URL resolver, ambient configuration or transport fallback. */
final class Policy {
    static final String AUTHORITY = "127.0.0.1:48171", ORIGIN = "http://" + AUTHORITY;
    static final int PROXY = 48172;
    static final List<String> PATHS = List.of("/", "/catalog", "/status", "/large", "/redirect",
            "/short", "/broken", "/oversize", "/hold", "/upgrade", "/trailing");
    static final int HEADER = 4096, BODY = 8192;
    static final int WORKERS = 2, QUEUE = 2, HISTORY = 12, STORE = 24576;
    static final int RESERVATION = HEADER * 2 + BODY;
    static final CapabilitySet CAPABILITIES = CapabilitySet.laboratory();
    private Policy() {}
    static void require(boolean ok) {
        if (!ok) throw new SecurityException("Laboratory prerequisite refused");
    }
    static Policy admit(String origin) throws IOException {
        require(ORIGIN.equals(origin));
        Path file = Path.of("/gate/approval");
        require(Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)
                && Files.getPosixFilePermissions(file).equals(Set.of(java.nio.file.attribute.PosixFilePermission.OWNER_READ))
                && Files.readString(file).equals("AX-CANONICAL-UI-01F\n"+ORIGIN+"\n"));
        verifyEnvironment();
        return new Policy();
    }
    static void verifyEnvironment() throws IOException {
        require(Files.readString(Path.of("/gate/verified")).equals("contained\n"));
        for(var cap:Map.of("memory.max","1073741824","memory.swap.max","0","cpu.max","200000 100000","pids.max","192").entrySet())
            require(Files.readString(Path.of("/gate",cap.getKey())).strip().equals(cap.getValue()));
        require(!Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString().equals(Files.readString(Path.of("/gate/parent"))));
        require(Files.readAllLines(Path.of("/proc/self/limits")).stream().anyMatch(line->
                line.startsWith("Max open files") && line.strip().replaceAll(" +"," ").equals("Max open files 256 256 files")));
        String status = Files.readString(Path.of("/proc/self/status"));
        require(status.contains("Seccomp:\t2") && status.contains("NoNewPrivs:\t1")
                && status.contains("CapEff:\t0000000000000000"));
        require(Files.readAllLines(Path.of("/proc/net/route")).size()==1);
        var dev = Files.readAllLines(Path.of("/proc/net/dev"));
        require(dev.size()==3 && dev.get(2).strip().startsWith("lo:"));
        for (String path : List.of("/mnt","/run/user","/run/dbus","/etc/resolv.conf","/sys","/app/src"))
            require(!Files.exists(Path.of(path)));
        for (String key : List.of("DBUS_SESSION_BUS_ADDRESS","SSH_AUTH_SOCK","JAVA_TOOL_OPTIONS","CLASSPATH"))
            require(System.getenv(key)==null);
        require(Runtime.getRuntime().maxMemory()<=256L*1024*1024 && Boolean.getBoolean("opensuite.test.inMemorySettings"));
        require(System.getProperty("java.class.path").equals("/runtime"));
        require(System.getProperty("java.util.prefs.PreferencesFactory").equals("opensuite.ui.PreviewPreferences"));
        for(String name : List.of("ui.MessageEditor","ui.RenderView","ui.MessageActions","proxy.ProxyTool","target.TargetTool","ui.Main","ui.Bootstrap","ui.SuiteFrame","ui.SettingsDialog","core.SuiteContext",
                "engine.ZapEngine","engine.ZapScanner","engine.LivePassiveScanner","core.TaskSchedule",
                "dashboard.DashboardTool","dashboard.InvestigationArchive","extensions.ExtensionLoader",
                "extensions.ScriptRuntime","script.ScriptCompiler","script.ScriptRunner","oast.Collaborator",
                "core.RestApi","proxy.BrowserInstaller","proxy.RenderBrowser","proxy.EmbeddedBrowser",
                "intruder.IntruderTool","intruder.AttackEngine","repeater.GroupSend","repeater.RepeaterTool",
                "ui.StateIO","ui.AutoBackup","core.ProjectStore","core.ProjectObjectFilter","core.StoredScope",
                "engine.LoginStore","engine.FedoraSecretService","core.UpstreamProxyManager","core.HttpClient",
                "core.Http2Client","proxy.ProxyServer","proxy.WebSocketConnection","session.SessionManager",
                "lab.ExchangeView")) {
            try { Class.forName("opensuite."+name,false,Policy.class.getClassLoader()); require(false); }
            catch(ClassNotFoundException blocked) { System.out.println("ABSENT "+name); }
        }
    }
    static InetSocketAddress endpoint(int port) throws IOException {
        return new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}),port);
    }
    record Request(String method,String path) {
        Request {
            if (!("GET".equals(method)||"HEAD".equals(method)) || !PATHS.contains(path))
                throw new IllegalArgumentException("Unavailable in this session");
        }
        String canonical() {return method+" "+path+" HTTP/1.1\r\nHost: "+AUTHORITY+"\r\nConnection: close\r\n\r\n";}
    }
    record ParsedResponse(int statusCode, String reasonPhrase, String mimeType, int bodyLength, String wire) {}
    static final class Reject extends IOException {
        final int code;
        Reject(int code){this.code=code;}
    }
    static String readHead(InputStream input, int error) throws IOException {
        byte[] b=new byte[HEADER];
        for(int i=0;i<b.length;i++){
            int c=input.read();
            if(c<0 || c>126 || (c<32 && c!=13 && c!=10)
                    || (c==10 && (i==0 || b[i-1]!=13)) || (i>0 && b[i-1]==13 && c!=10))
                throw new Reject(error);
            b[i]=(byte)c;
            if(i>=3 && c==10 && b[i-2]==10)
                return new String(b,0,i+1,StandardCharsets.US_ASCII);
        }
        throw new Reject(error==400 ? 431 : error);
    }
    static Request proxy(String head) throws Reject {
        String[] lines=head.split("\r\n");
        String[] start=lines[0].split(" ",-1);
        if(start.length!=3 || !start[2].equals("HTTP/1.1")) throw new Reject(400);
        if(!start[0].equals("GET") && !start[0].equals("HEAD")) throw new Reject(405);
        if(!start[1].startsWith(ORIGIN+"/")) throw new Reject(403);
        boolean host=false,close=false;
        for(int i=1;i<lines.length;i++){
            if(lines[i].equalsIgnoreCase("Host: "+AUTHORITY) && !host) host=true;
            else if(lines[i].equalsIgnoreCase("Connection: close") && !close) close=true;
            else if(lines[i].regionMatches(true,0,"Content-Length:",0,15)) throw new Reject(413);
            else throw new Reject(400);
        }
        String path=start[1].substring(ORIGIN.length());
        if(!host || !PATHS.contains(path)) throw new Reject(403);
        return new Request(start[0],path);
    }
    // Strict fixture response grammar. No redirect, transfer coding, upgrade, cookies or partial evidence.
    static ParsedResponse parseResponse(InputStream stream, Request request) throws IOException {
        String head=readHead(stream,502);
        String[] lines=head.split("\r\n");
        if(lines.length!=4 || !lines[0].equals("HTTP/1.1 200 OK")
                || !lines[1].equals("Content-Type: text/plain")
                || !lines[2].matches("Content-Length: (0|[1-9][0-9]{0,4})")
                || !lines[3].equals("Connection: close")) throw new Reject(502);
        String[] statusParts=lines[0].split(" ",3);
        int statusCode=Integer.parseInt(statusParts[1]);
        String reasonPhrase=statusParts[2];
        String mimeType=lines[1].substring("Content-Type:".length()).strip();
        int length=Integer.parseInt(lines[2].substring(16));
        if(length>BODY) throw new Reject(502);
        if(request.method().equals("HEAD")) length=0;
        byte[] body=new byte[length];
        new DataInputStream(stream).readFully(body);
        if(stream.read()!=-1) throw new Reject(502);
        for(byte c:body)if(c!=10 && (c<32 || c>126))throw new Reject(502);
        String wire=head+new String(body,StandardCharsets.US_ASCII);
        return new ParsedResponse(statusCode,reasonPhrase,mimeType,body.length,wire);
    }
    static String response(InputStream stream, Request request) throws IOException {
        return parseResponse(stream,request).wire();
    }
}
