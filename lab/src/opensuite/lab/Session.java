package opensuite.lab;

import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.HistorySource;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.RepeaterSession;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import static opensuite.lab.Policy.*;
import static java.nio.charset.StandardCharsets.US_ASCII;

/** Single-use owner. One lock protects admission, socket ownership, publication and revocation. */
final class Session implements AutoCloseable, HistorySource, RepeaterSession {
    enum State { STARTING, RUNNING, STOPPING, TERMINAL, FAILED }
    record Entry(int ordinal,String source,Request request,String response,HttpExchange exchange) {
        Entry(int ordinal,String source,Request request,String response){
            this(ordinal,source,request,response,new HttpExchange(ordinal,source,0,ORIGIN,request.method(),
                    request.path(),request.canonical(),response,200,"OK","text/plain",
                    response.length(),response.length(),true));
        }
        int bytes(){return request.canonical().length()+response.length();}
    }
    /** Stores canonical, complete exchanges only. Snapshots never expose a mutable buffer. */
    static final class History {
        private final ArrayDeque<Entry> rows=new ArrayDeque<>();
        private int stored,evicted,maxStored,maxCount;
        List<Entry> snapshot(){return List.copyOf(rows);}
        List<HttpExchange> exchanges(){return rows.stream().map(Entry::exchange).toList();}
        void retain(Entry item){
            require(item.bytes()<=STORE);
            while(rows.size()>=HISTORY || stored+item.bytes()>STORE){
                stored-=rows.removeFirst().bytes();
                evicted++;
            }
            stored+=item.bytes();
            rows.addLast(item);
            maxStored=Math.max(maxStored,stored);
            maxCount=Math.max(maxCount,rows.size());
        }
        void clear(){rows.clear();stored=0;}
        String metrics(){
            return " records="+rows.size()+" stored="+stored+" evicted="+evicted+
                   " peakHistory="+maxStored+" peakRecords="+maxCount;
        }
    }
    private final History history = new History();
    private final Set<Socket> inbound = new HashSet<>(), outbound = new HashSet<>();
    static ThreadPoolExecutor newPool(){
        return new ThreadPoolExecutor(WORKERS,WORKERS,0,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(QUEUE), r->new Thread(r,"lab-exchange"),new ThreadPoolExecutor.AbortPolicy());
    }
    static Semaphore newBudget(){return new Semaphore(WORKERS*RESERVATION);}
    private final ThreadPoolExecutor pool=newPool();
    private final Semaphore buffers=newBudget();
    private ServerSocket listener;
    private final Thread acceptor = new Thread(this::accept,"lab-accept");
    private State state=State.STARTING;
    private int published, rejected, maxIn, maxOut, maxQueue, maxReserved, cancelled;
    private volatile Runnable onChange=()->{};
    synchronized State state(){return state;}
    synchronized List<Entry> entries(){return history.snapshot();}
    @Override public CapabilitySet capabilities(){return CAPABILITIES;}
    @Override public synchronized List<HttpExchange> exchanges(){return history.exchanges();}
    @Override public synchronized boolean active(){return state==State.RUNNING;}
    synchronized void start(Policy authority) throws IOException {
        require(authority!=null);
        require(state==State.STARTING);
        try {
            if(Thread.currentThread().isInterrupted()) throw new InterruptedIOException();
            listener=new ServerSocket();
            listener.setReuseAddress(true);
            listener.bind(endpoint(PROXY),2);
            state=State.RUNNING;
            acceptor.start();
        } catch(IOException | RuntimeException failure){
            state=State.FAILED; revoke(); throw failure;
        }
    }
    void changed(Runnable callback){onChange=Objects.requireNonNull(callback);}
    @Override public void onChanged(Runnable listener){changed(listener);}
    private void accept(){
        try{
            while(state()==State.RUNNING){
                Socket socket=listener.accept();
                synchronized(this){
                    if(state!=State.RUNNING){closeSocket(socket);return;}
                    // One extra accepted descriptor is used only to refuse overload.
                    if(inbound.size()>=WORKERS+QUEUE){rejected++;error(socket,503);closeSocket(socket);continue;}
                    inbound.add(socket);
                    maxIn=Math.max(maxIn,inbound.size());
                    if(!submit(()->exchange(socket,null,null))){
                        inbound.remove(socket);error(socket,503);closeSocket(socket);
                    }
                }
            }
        } catch(IOException failure){
            synchronized(this){
                if(state==State.RUNNING){state=State.FAILED; revoke();}
            }
        }
    }
    private synchronized boolean submit(Runnable task){
        if(state!=State.RUNNING)return false;
        try{
            pool.execute(task);
            maxQueue=Math.max(maxQueue,pool.getQueue().size());
            return true;
        }catch(RejectedExecutionException full){rejected++;return false;}
    }
    @Override public boolean send(String method,String path,Consumer<SendResult> completion){
        CAPABILITIES.require(Capability.MANUAL_REPEATER);
        Objects.requireNonNull(completion);
        Request item=new Request(method,path);
        return submit(()->exchange(null,item,completion));
    }
    boolean manual(Request request,Consumer<String> completion){
        Objects.requireNonNull(request);Objects.requireNonNull(completion);
        return send(request.method(),request.path(),res->completion.accept(res.status()));
    }
    private static void closeSocket(Socket socket){try{socket.close();}catch(IOException ignored){}}
    private static void error(Socket client,int code){
        if(client==null)return;
        try{client.getOutputStream().write(("HTTP/1.1 "+code+" Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").getBytes(US_ASCII));}
        catch(IOException ignored){}
    }
    private void exchange(Socket inboundSocket,Request request,Consumer<SendResult> completion){
        int code=502;
        Socket target=null;
        HttpExchange resultExchange=null;
        boolean reserved=buffers.tryAcquire(RESERVATION);
        try {
            if(!reserved)throw new Reject(503);
            synchronized(this){
                if(state!=State.RUNNING)return;
                maxReserved=Math.max(maxReserved,WORKERS*RESERVATION-buffers.availablePermits());
            }
            if(inboundSocket!=null){
                inboundSocket.setSoTimeout(1500);
                request=Policy.proxy(readHead(inboundSocket.getInputStream(),400));
            }
            // Connect and revoke are serialized. The endpoint never comes from request text.
            synchronized(this){
                if(state!=State.RUNNING)return;
                target=new Socket(Proxy.NO_PROXY);
                outbound.add(target);
                maxOut=Math.max(maxOut,outbound.size());
                target.connect(endpoint(48171),350);
                target.setSoTimeout(2000);
                target.getOutputStream().write(request.canonical().getBytes(US_ASCII));
            }
            ParsedResponse parsed=Policy.parseResponse(target.getInputStream(),request);
            synchronized(this){
                if(state!=State.RUNNING)return;
                int ordinal=++published;
                String source=inboundSocket==null?"Repeater":"Proxy";
                int port=inboundSocket==null?0:PROXY;
                resultExchange=new HttpExchange(ordinal,source,port,ORIGIN,request.method(),request.path(),
                        request.canonical(),parsed.wire(),parsed.statusCode(),parsed.reasonPhrase(),
                        parsed.mimeType(),parsed.bodyLength(),parsed.wire().length(),true);
                Entry item=new Entry(ordinal,source,request,parsed.wire(),resultExchange);
                history.retain(item);
                onChange.run();
            }
            code=parsed.statusCode();
            if(inboundSocket!=null)inboundSocket.getOutputStream().write(parsed.wire().getBytes(US_ASCII));
        }catch(Reject invalid){code=invalid.code;}
        catch(IOException failure){code=502;}
        finally{
            if(code!=200)error(inboundSocket,code);
            if(target!=null)closeSocket(target);
            if(inboundSocket!=null)closeSocket(inboundSocket);
            if(reserved)buffers.release(RESERVATION);
            synchronized(this){
                if(code!=200)rejected++;
                inbound.remove(inboundSocket);outbound.remove(target);
                if(state==State.RUNNING && completion!=null){
                    if(code==200 && resultExchange!=null){
                        completion.accept(new SendResult(true,resultExchange.statusCode()+" "+resultExchange.reasonPhrase(),resultExchange));
                    }else{
                        completion.accept(new SendResult(false,"Refused",null));
                    }
                }
            }
        }
    }
    synchronized String metrics(){
        return "state="+state+" accepted="+published+" refused="+rejected+history.metrics()+
            " in="+inbound.size()+" out="+outbound.size()+" queued="+pool.getQueue().size()+
            " peakIn="+maxIn+" peakOut="+maxOut+
            " peakQueue="+maxQueue+" peakWorkers="+pool.getLargestPoolSize()+" peakBuffers="+maxReserved+
            " cancelled="+cancelled;
    }
    private void revoke(){
        try{if(listener!=null)listener.close();}catch(IOException ignored){}
        cancelled+=pool.shutdownNow().size();
        inbound.forEach(Session::closeSocket);
        outbound.forEach(Session::closeSocket);
    }
    @Override public void close() throws IOException {
        boolean failed;
        synchronized(this){
            if(state==State.TERMINAL)return;
            failed=state==State.FAILED;
            state=State.STOPPING;
            revoke();
        }
        try{
            acceptor.join(2500);
            pool.awaitTermination(2500,TimeUnit.MILLISECONDS);
        }catch(InterruptedException ex){Thread.currentThread().interrupt();failed=true;}
        synchronized(this){
            failed|=acceptor.isAlive() || !pool.isTerminated() || (listener!=null && !listener.isClosed())
                || inbound.stream().anyMatch(s->!s.isClosed()) || outbound.stream().anyMatch(s->!s.isClosed())
                || buffers.availablePermits()!=WORKERS*RESERVATION;
            inbound.clear();outbound.clear();history.clear();onChange=()->{};
            state=failed?State.FAILED:State.TERMINAL;
            if(failed)throw new IOException("Shutdown or startup incomplete");
        }
    }
}
