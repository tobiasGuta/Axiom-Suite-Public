package opensuite.session;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.SessionHook;
import opensuite.core.SuiteContext;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Holds the cookie jar, the macros and the session-handling rules, and drives
 * them as the {@link SessionHook} the HttpClient consults around every send.
 *
 * <p>Any tool that passes this on its send options gets: cookies from the jar
 * applied to matching requests, Set-Cookie responses learned back into the jar,
 * and automatic re-authentication when a rule's trigger fires.
 */
public final class SessionManager implements SessionHook {

    public static final int MAX_SESSION_RULES = 256;
    public static final int MAX_SESSION_MACROS = 256;

    private final SuiteContext ctx;
    private final CookieJar jar = new CookieJar();
    private final List<SessionRule> rules = new CopyOnWriteArrayList<>();
    private final List<Macro> macros = new CopyOnWriteArrayList<>();
    private final AtomicLong sessionEpoch = new AtomicLong(1);
    private final Object lifecycleLock = new Object();

    public SessionManager(SuiteContext ctx) {
        this.ctx = ctx;
        rules.add(defaultRule());
    }

    /** The rule a new project starts with: the scanner's requests carry the jar's cookies. */
    public static SessionRule defaultRule() {
        SessionRule r = new SessionRule();
        r.name = "Use cookies from the cookie jar";
        r.tools.add("scanner");
        r.trigger = SessionRule.Trigger.NONE;
        return r;
    }

    /** The tools whose traffic can update the cookie jar, and whether each does unless set otherwise. */
    public static final String[] JAR_TOOLS = { "proxy", "scanner", "repeater", "intruder", "extensions" };
    public static String jarKey(String tool) { return "sessions.jar." + tool; }

    /** Whether responses this tool receives update the cookie jar. */
    public boolean learnsFrom(String tool) {
        if (tool == null || ctx == null) return true;
        boolean known = false;
        for (String t : JAR_TOOLS) known |= t.equals(tool);
        if (!known) return true;   // discovery and the like have no tick box of their own
        return "true".equals(ctx.settings().get(jarKey(tool), "proxy".equals(tool) ? "true" : "false"));
    }

    // ---- tracer ----

    /** One thing the session handling did, for the sessions tracer. */
    public record Trace(long time, String tool, String url, String rule, String action) {}

    private static final int TRACE_CAP = 1000;
    private final java.util.ArrayDeque<Trace> trace = new java.util.ArrayDeque<>();
    private final List<Runnable> traceListeners = new CopyOnWriteArrayList<>();
    private volatile boolean tracing;

    /** Tracing costs a little on every request, so it only runs while a tracer window is open. */
    public void setTracing(boolean on) { tracing = on; }
    public boolean tracing() { return tracing; }
    public void addTraceListener(Runnable r) { traceListeners.add(r); }
    public void removeTraceListener(Runnable r) { traceListeners.remove(r); }
    public List<Trace> trace() { synchronized (trace) { return new ArrayList<>(trace); } }
    public void clearTrace() { synchronized (trace) { trace.clear(); } for (Runnable r : traceListeners) r.run(); }

    private void traced(String tool, HttpService svc, HttpMessage req, SessionRule rule, String action) {
        if (!tracing) return;
        String url = svc == null ? "" : svc.url() + (req == null ? "" : req.path());
        synchronized (trace) {
            trace.addLast(new Trace(System.currentTimeMillis(), tool == null ? "" : tool, url, rule == null ? "" : rule.name, action));
            while (trace.size() > TRACE_CAP) trace.removeFirst();
        }
        for (Runnable r : traceListeners) r.run();
    }

    public CookieJar jar()          { return jar; }
    public List<SessionRule> rules(){ return rules; }
    public List<Macro> macros()     { return macros; }

    private final List<Runnable> changeListeners = new CopyOnWriteArrayList<>();
    public void addChangeListener(Runnable r) { changeListeners.add(r); }
    private void fireChanged() { for (Runnable r : changeListeners) r.run(); }

    /**
     * Append a request to a macro, used by the "send to session macro" action.
     * Adds to the last macro, creating a "login" macro if there are none, so the
     * action works whether or not the session-handling window is open.
     */
    public void recordToMacro(HttpService svc, HttpMessage req) {
        if (svc == null || req == null) return;
        Macro m = macros.isEmpty() ? null : macros.get(macros.size() - 1);
        if (m == null) { m = new Macro("login"); macros.add(m); }
        m.items.add(new Macro.Item(svc, req.copy()));
        if (ctx != null) ctx.alert("session", "added a request to macro '" + m.name + "'");
        fireChanged();
    }

    public Macro macro(String name) {
        if (name == null) return null;
        for (Macro m : macros) if (name.equals(m.name)) return m;
        return null;
    }

    // ---- SessionHook ----

    @Override public long sessionEpoch() {
        long ctxEpoch = ctx == null ? 0L : ctx.projectEpoch();
        return ctxEpoch * 1_000_003L + sessionEpoch.get();
    }

    @Override public void beforeSend(String tool, HttpService svc, HttpMessage req) {
        if (svc == null || req == null || !req.isRequest()) return;
        if (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked())) return;
        SessionRule apply = null;
        for (SessionRule r : rules) if (r.useCookieJar && r.appliesTo(tool, svc)) { apply = r; break; }
        if (apply == null) return;
        String before = req.header("Cookie");
        String merged = jar.headerFor(svc, req, before);
        if (merged != null && !merged.isEmpty()) req.setHeader("Cookie", merged);
        traced(tool, svc, req, apply, merged == null || merged.isEmpty() || merged.equals(before)
                ? "No cookies in the jar for this request"
                : "Set Cookie header (names: " + summarizeCookieNames(merged) + ")");
    }

    private static String summarizeCookieNames(String cookieHeader) {
        if (cookieHeader == null || cookieHeader.isEmpty()) return "";
        StringBuilder names = new StringBuilder();
        for (String pair : cookieHeader.split(";")) {
            String t = pair.trim();
            if (t.isEmpty()) continue;
            int eq = t.indexOf('=');
            String n = eq < 0 ? t : t.substring(0, eq).trim();
            if (n.isEmpty()) continue;
            if (names.length() > 0) names.append(", ");
            names.append(n);
        }
        return names.toString();
    }

    @Override public boolean afterResponse(String tool, HttpService svc, HttpMessage req, HttpMessage resp) {
        return afterResponse(tool, svc, req, resp, sessionEpoch());
    }

    @Override public boolean afterResponse(String tool, HttpService svc, HttpMessage req, HttpMessage resp, long expectedEpoch) {
        if (svc == null || resp == null) return false;
        if (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked())) return false;
        if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return false;
        synchronized (lifecycleLock) {
            if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return false;
            if (learnsFrom(tool)) {
                jar.updateFrom(svc, req == null ? "/" : req.path(), resp);
                if (tracing && resp.hasHeader("Set-Cookie")) traced(tool, svc, req, null, "Updated the cookie jar from the response");
            }
        }
        for (SessionRule r : rules) {
            if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return false;
            if (r.appliesTo(tool, svc) && r.triggered(resp)) {
                Macro m = macro(r.macroName);
                if (m != null) {
                    traced(tool, svc, req, r, "Session invalid (status " + resp.statusCode() + "); ran macro '" + m.name + "' and resent the request");
                    runMacro(m, expectedEpoch);
                    return expectedEpoch == 0L || expectedEpoch == sessionEpoch(); // re-auth, then retry once if epoch still valid
                }
                traced(tool, svc, req, r, "Session invalid, but macro '" + r.macroName + "' does not exist");
            }
        }
        return false;
    }

    /** Run a macro now, logging its traffic so it is visible in the Logger. */
    public Map<String, String> runMacro(Macro m) {
        return runMacro(m, sessionEpoch());
    }

    public Map<String, String> runMacro(Macro m, long expectedEpoch) {
        if (m == null) return Map.of();
        if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return Map.of();
        Macro.Recorder rec = ctx == null ? null : (svc, rq, rp) -> {
            if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return;
            LogEntry e = new LogEntry("session", svc, rq);
            e.setResponse(rp);
            ctx.store().add(e);
            ctx.siteMapChanged(e);
        };
        Map<String, String> vals = m.run(jar, rec, () -> expectedEpoch == 0L || expectedEpoch == sessionEpoch());
        if (ctx != null && (expectedEpoch == 0L || expectedEpoch == sessionEpoch())) {
            ctx.alert("session", "ran macro '" + m.name + "'"
                    + (vals.isEmpty() ? "" : ", extracted " + vals.keySet()));
        }
        return vals;
    }

    // ---- persistence ----

    public State snapshot() {
        synchronized (lifecycleLock) {
            State s = new State();
            s.jar = jar.all();
            s.rules = new ArrayList<>(rules);
            s.macros = new ArrayList<>(macros);
            return s;
        }
    }

    public void restore(State s) {
        if (s == null) return;
        synchronized (lifecycleLock) {
            sessionEpoch.incrementAndGet();
            jar.clear();
            if (s.jar != null) for (Cookie c : s.jar) jar.set(c);
            rules.clear();
            if (s.rules != null) {
                int added = 0;
                for (SessionRule r : s.rules) {
                    if (r == null || added >= MAX_SESSION_RULES) break;
                    rules.add(r);
                    added++;
                }
            }
            macros.clear();
            if (s.macros != null) {
                int added = 0;
                for (Macro m : s.macros) {
                    if (m == null || added >= MAX_SESSION_MACROS) break;
                    macros.add(m);
                    added++;
                }
            }
        }
        clearTrace();
        fireChanged();
    }

    /** Reset cookies, macros, rules and trace to a clean default project state. */
    public void reset() {
        synchronized (lifecycleLock) {
            sessionEpoch.incrementAndGet();
            jar.clear();
            rules.clear();
            rules.add(defaultRule());
            macros.clear();
        }
        clearTrace();
        fireChanged();
    }

    public static final class State implements Serializable {
        private static final long serialVersionUID = 1L;
        public List<Cookie> jar;
        public List<SessionRule> rules;
        public List<Macro> macros;
    }
}
