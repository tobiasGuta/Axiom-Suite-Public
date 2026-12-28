package opensuite.ui;

import opensuite.core.*;

import javax.swing.*;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Save and restore the project as a single zip, as the original did. */
public final class StateIO {
    private StateIO() {}

    public enum OpenMode { DATA_ONLY, TRUSTED }

    /** Project file extension. */
    public static final String EXT = ".osuite";
    /** The extension project files had before the suite was renamed; they still open. */
    public static final String OLD_EXT = ".otrap";

    /** Whether a file name is a project file's, under the present extension or the old one. */
    public static boolean isProjectName(String name) {
        if (name == null) return false;
        String n = name.toLowerCase();
        return n.endsWith(EXT) || n.endsWith(OLD_EXT);
    }

    /** A timestamped default project name, matching the startup dialog. */
    public static String defaultProjectFileName() {
        return "project-" + java.time.LocalDateTime.now()
                .format(java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + EXT;
    }

    private static File withExtension(File f) {
        if (isProjectName(f.getName())) return f;
        return new File(f.getParentFile(), f.getName() + EXT);
    }

    public static void saveDialog(SuiteContext ctx, java.awt.Component parent) {
        if (restoreInProgress()) {
            JOptionPane.showMessageDialog(parent, "Wait for the current project to finish opening.", "save state",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JFileChooser fc = new opensuite.ui.FileChooser();
        fc.setDialogTitle("save state");
        // Reuse the project file this session is bound to; otherwise pre-fill a
        // timestamped name (like the startup "new project" option does), so a
        // temporary session never has to have a name typed from scratch.
        if (ctx.projectFile() != null) fc.setSelectedFile(ctx.projectFile());
        else fc.setSelectedFile(new File(defaultProjectFileName()));
        if (fc.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) return;
        File f = withExtension(fc.getSelectedFile());
        if (f.exists()) {
            int r = JOptionPane.showConfirmDialog(parent,
                    "This file already exists. Overwrite it?", "confirm", JOptionPane.YES_NO_OPTION);
            if (r != JOptionPane.YES_OPTION) return;
        }
        try {
            saveOrBind(ctx, f, SaveOptions.fromSettings(ctx));
            ctx.setProjectFile(f);   // bind the session, so later saves reuse it
            ctx.alert("suite", "state saved to " + f.getName());
        } catch (Exception e) {
            JOptionPane.showMessageDialog(parent, "An error occurred: " + e.getMessage(),
                    "error", JOptionPane.ERROR_MESSAGE);
        }
    }

    public static void restoreDialog(SuiteContext ctx, java.awt.Component parent) {
        JFileChooser fc = new opensuite.ui.FileChooser();
        fc.setDialogTitle("restore state");
        if (fc.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return;
        final File file = fc.getSelectedFile();
        OpenMode mode = chooseTrust(parent, file);
        if (mode == null) return;
        restoreAsync(ctx, parent, file, mode, n -> {
            if (mode == OpenMode.TRUSTED && ctx.settings().getBool("startup.pauseTasks", true)) ctx.pauseAllTasks();
            ctx.alert("suite", "restored " + n + " items from " + file.getName());
            JOptionPane.showMessageDialog(parent,
                    "Restore completed. " + n + " history items loaded.",
                    "restore state", JOptionPane.INFORMATION_MESSAGE);
        });
    }

    static OpenMode chooseTrust(java.awt.Component parent, File file) {
        String[] choices = {"Open data only", "Trust and open", "Cancel"};
        int selected = JOptionPane.showOptionDialog(parent,
                "Open " + Untrusted.text(file.getName()) + " in a temporary copy, or trust it to use its settings and tool state.\n"
                        + "Trusted files can change network behavior and restore scheduled tasks.",
                "Open project", JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, choices, choices[0]);
        return switch (selected) {
            case 0 -> OpenMode.DATA_ONLY;
            case 1 -> OpenMode.TRUSTED;
            default -> null;
        };
    }

    // One writer at a time: the autosave timer, a finished scan and an explicit
    // save can all ask for a write, and none may interleave with another.
    private static final Object SAVE_LOCK = new Object();
    private static final AtomicBoolean RESTORE_IN_PROGRESS = new AtomicBoolean();
    private static final AtomicInteger RESTORES_ACTIVE = new AtomicInteger();
    private static volatile boolean autosaving;

    /** True while an asynchronous or synchronous project open/switch is active. */
    public static boolean restoreInProgress() {
        return RESTORE_IN_PROGRESS.get() || RESTORES_ACTIVE.get() > 0;
    }

    /**
     * What a write keeps. The session's own project is written with
     * {@link #fromSettings}; a saved copy can narrow it further.
     */
    public static final class SaveOptions {
        /** Only history entries and issues inside the target scope. */
        public boolean inScopeOnly;
        /** The tools whose history is kept, by tool tag; null keeps every tool. */
        public java.util.Set<String> tools;
        /** Keep the scan cards from the dashboard. */
        public boolean includeTasks = true;
        /** Keep the full body of audit probe responses. */
        public boolean keepAuditBodies;
        /** Largest response body kept, in bytes; 0 for no cap. */
        public int bodyCapBytes;

        /** The options the project's settings ask for. */
        boolean filtered() { return inScopeOnly || tools != null; }

        public static SaveOptions fromSettings(SuiteContext ctx) {
            SaveOptions o = new SaveOptions();
            o.keepAuditBodies = opensuite.core.ProjectOptions.keepAuditBodies(ctx.settings());
            o.bodyCapBytes = opensuite.core.ProjectOptions.bodyCapBytes(ctx.settings());
            return o;
        }
    }

    /**
     * Save the session to the project file it is bound to, in the background,
     * if anything has changed since the file was last written. Does nothing for
     * a temporary session or while another autosave runs. A failure is reported
     * once in the event log; a success is silent apart from {@code onSaved},
     * which gets the file's size in bytes on the event thread.
     */
    public static void autosave(SuiteContext ctx, java.util.function.LongConsumer onSaved) {
        if (ctx == null) return;
        File f = ctx.projectFile();
        if (f == null || autosaving || restoreInProgress() || ctx.restoring() || ctx.isTransitionBlocked()) return;
        final long stamp = ctx.changeStamp();
        if (stamp == ctx.savedStamp()) return;
        final long epoch = ctx.projectEpoch();
        autosaving = true;
        final SuiteContext.ProjectWorker[] wref = new SuiteContext.ProjectWorker[1];
        Thread t = new Thread(() -> {
            try {
                if (saveIfCurrent(ctx, f, null, f, epoch)) {
                    ctx.markSavedStamp(stamp);
                    if (onSaved != null) {
                        final long size = f.length();
                        SwingUtilities.invokeLater(() -> {
                            if (ctx.restoring() || ctx.isTransitionBlocked() || ctx.projectEpoch() != epoch) return;
                            onSaved.accept(size);
                        });
                    }
                }
            } catch (Exception e) {
                ctx.alert("suite", "Could not save the project to " + f.getName() + ": " + e.getMessage());
            } finally {
                autosaving = false;
                if (wref[0] != null) ctx.unregisterWorker(wref[0]);
            }
        }, "project-autosave");
        t.setDaemon(true);
        wref[0] = ctx.registerThread("project-autosave", t, null);
        t.start();
    }

    /**
     * Save {@code ctx} to {@code target} only if no project restore is active and
     * {@code ctx} is still bound to {@code expectedProject} at {@code expectedEpoch}.
     */
    static boolean saveIfCurrent(SuiteContext ctx, File target, SaveOptions options,
                                 File expectedProject, long expectedEpoch) throws IOException {
        synchronized (SAVE_LOCK) {
            if (restoreInProgress() || ctx.restoring() || ctx.isTransitionBlocked()
                    || ctx.projectEpoch() != expectedEpoch || !sameFile(ctx.projectFile(), expectedProject)) {
                return false;
            }
            save(ctx, target, options);
            return true;
        }
    }

    /**
     * Write an automatic backup only when the session snapshot is consistent, unbound
     * from any active transition, and strictly newer than any previously recorded backup.
     * Everything (options capture, scope options, stamp check, flush, write) runs under {@code SAVE_LOCK}.
     */
    static File saveBackupIfCurrent(SuiteContext ctx) throws IOException {
        if (ctx == null) return null;
        synchronized (SAVE_LOCK) {
            File project = ctx.projectFile();
            if (project == null || restoreInProgress() || ctx.restoring() || ctx.isTransitionBlocked()) return null;
            long epoch = ctx.projectEpoch();
            long stamp = ctx.changeStamp();
            File target = AutoBackup.fileFor(project);
            boolean targetExists = Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS);
            if (ctx.shouldSkipBackup(epoch, stamp) && targetExists) {
                return null;
            }
            SaveOptions o = SaveOptions.fromSettings(ctx);
            o.inScopeOnly = ctx.settings().getBool(AutoBackup.IN_SCOPE, false);
            saveCopy(ctx, target, o);
            ctx.recordBackup(epoch, stamp);
            return target;
        }
    }

    /**
     * A restart (a scale or theme change replaces this JVM) writes the session
     * to its project file first, exactly as exiting does; without this,
     * everything since the last autosave was lost on the way past. A temporary
     * session with no project file has nothing to write.
     */
    public static void saveBeforeRestart(SuiteContext ctx) {
        if (restoreInProgress()) return;
        File project = ctx.projectFile();
        if (project == null) return;
        try {
            save(ctx, project);
        } catch (Exception e) {
            Debug.error("could not save the project before restarting", e);
            ctx.alert("suite", "could not save the project before restarting: "
                    + e.getMessage() + "; unsaved work will be lost");
        }
    }

    public static void autosave(SuiteContext ctx) { autosave(ctx, null); }

    /** Write the session to {@code file} with the options its settings ask for. */
    public static void save(SuiteContext ctx, File file) throws IOException {
        save(ctx, file, SaveOptions.fromSettings(ctx));
    }

    /**
     * Write the session to {@code file}. When the session is already recording
     * into this file (a v7 project opened or created this run), saving is cheap:
     * the history is already on disk per exchange, so only a fresh session-state
     * snapshot is appended and flushed. Otherwise the project is written to a new
     * single-file store beside its final name and atomic-moved into place, so a
     * crash part-way through never leaves a truncated project behind.
     */
    public static void save(SuiteContext ctx, File file, SaveOptions options) throws IOException {
        writeProject(ctx, file, options, false);
    }

    /** Copies and backups must never append to, or replace, either live store. */
    public static void saveCopy(SuiteContext ctx, File file, SaveOptions options) throws IOException {
        writeProject(ctx, file, options, true);
    }

    private static void rejectAlias(File target, File bound) throws IOException {
        if (bound == null) return;
        if (sameFile(target, bound) || (Files.exists(target.toPath()) && Files.exists(bound.toPath())
                && Files.isSameFile(target.toPath(), bound.toPath()))) {
            throw new IOException("Choose another file. This file is the active project.");
        }
    }

    private static void writeProject(SuiteContext ctx, File file, SaveOptions options, boolean copy) throws IOException {
        final SaveOptions o = options == null ? SaveOptions.fromSettings(ctx) : options;
        synchronized (SAVE_LOCK) {
            if (copy || o.filtered()) {
                rejectAlias(file, ctx.projectFile());
                for (ProjectStore store : new ProjectStore[]{ctx.store().diskStore(), ctx.wsStore().diskStore()}) {
                    if (store != null) rejectAlias(file, store.path().toFile());
                }
            }
            // Drain background body/frame offloaders first so disk snapshots and full writes
            // observe a consistent flushed state.
            ctx.wsStore().flushStore();
            ctx.store().flushStore();
            Path destPath = file.toPath();
            if (Files.exists(destPath, LinkOption.NOFOLLOW_LINKS)) {
                PrivateFiles.requireOwnerOnlyFile(destPath);
            }
            ProjectStore live = ctx.store().diskStore();
            if (live != null && sameFile(live.path().toFile(), file)) {
                // Bound v7 project: the entries are already appended as they were
                // recorded; a save is just the small mutable session state plus fsync.
                live.appendSnapshot(sessionStateBytes(ctx, o));
                live.sync();
                if (sameFile(ctx.projectFile(), file)) ctx.markSavedStamp(ctx.changeStamp());
                // Every changed snapshot leaves the one before it as dead space. Once that is a good part of
                // the file, write the file out afresh, as is done when a bloated project is opened.
                long dead = live.deadSnapshotBytes();
                if (dead > 8L * 1024 * 1024 && dead > live.size() / 4) {
                    try { bindNew(ctx, file, o); }
                    catch (IOException e) { Debug.error("could not compact the project file", e); }
                }
                return;
            }
            var tmp = PrivateFiles.createTempFile(destPath.toAbsolutePath().getParent(), ".project-", ".saving");
            try {
                try (ProjectStore target = new ProjectStore(tmp, 32L * 1024 * 1024)) {
                    writeAllTo(ctx, target, o);
                    target.sync();
                }
                PrivateFiles.replace(tmp, destPath);
                if (sameFile(ctx.projectFile(), file)) ctx.markSavedStamp(ctx.changeStamp());
            } finally {
                java.nio.file.Files.deleteIfExists(tmp);
            }
        }
    }

    /**
     * Save to {@code file}: a cheap snapshot when the session is already bound to
     * it, otherwise write the project there and bind the session to it (a Save As
     * onto a new file), so from then on its saves are cheap too.
     */
    public static void saveOrBind(SuiteContext ctx, File file, SaveOptions options) throws IOException {
        ProjectStore live = ctx.store().diskStore();
        if (live != null && sameFile(live.path().toFile(), file)) save(ctx, file, options);
        else bindNew(ctx, file, options);
    }

    private static boolean sameFile(File a, File b) {
        if (a == null || b == null) return false;
        try { return a.getCanonicalFile().equals(b.getCanonicalFile()); }
        catch (IOException e) { return a.getAbsoluteFile().equals(b.getAbsoluteFile()); }
    }

    /**
     * Create a new single-file project at {@code file} and bind the session to
     * it, so from now on every exchange is appended to this file as it is
     * recorded and saving is a cheap snapshot flush. Any traffic recorded before
     * the project was chosen is migrated into the new file.
     */
    public static void bindNew(SuiteContext ctx, File file, SaveOptions options) throws IOException {
        final SaveOptions o = options == null ? SaveOptions.fromSettings(ctx) : options;
        if (o.filtered()) throw new IOException("Use Save copy for a filtered project.");
        synchronized (SAVE_LOCK) {
            ctx.wsStore().flushStore();
            ctx.store().flushStore();
            // The project the name already holds, if any, is put aside until the new
            // one is whole. A new project starts empty even if the name was reused,
            // but a write that fails part way (a full disk, a tool's state that will
            // not be written) must leave the project that was there in its place,
            // not an empty or half-written file.
            Path destination = file.toPath();
            Path previous = null;
            if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
                PrivateFiles.requireOwnerOnlyFile(destination);
                previous = PrivateFiles.createTempFile(destination.toAbsolutePath().getParent(), ".project-", ".previous");
                try { PrivateFiles.replace(destination, previous); }
                catch (IOException e) {
                    try { Files.deleteIfExists(previous); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                    throw e;
                }
            }
            ProjectStore store = null;
            List<LogEntry> migrated = new ArrayList<>();
            List<WebSocketMessage> frames = new ArrayList<>();
            try {
                store = new ProjectStore(destination, 32L * 1024 * 1024);
                for (LogEntry e : ctx.store().all()) {
                    boolean drop = !o.keepAuditBodies && opensuite.core.ProjectOptions.AUDIT_TOOL.equals(e.tool());
                    LogEntry rec = e.writtenTo(store, drop, o.bodyCapBytes);
                    store.append(ProjectStore.ENTRY, rec.indexBytes());
                    migrated.add(rec);
                }
                for (WebSocketMessage m : ctx.wsStore().all()) {
                    WebSocketMessage rec = m.writtenTo(store);
                    store.append(ProjectStore.WS, rec.indexBytes());
                    frames.add(rec);
                }
                store.append(ProjectStore.SNAPSHOT, sessionStateBytes(ctx, o));
                store.sync();
            } catch (IOException | RuntimeException | Error e) {
                if (store != null) try { store.close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                try {
                    if (previous != null) PrivateFiles.replace(previous, destination);
                    else if (store != null) Files.deleteIfExists(destination);
                } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                throw e;
            }
            if (previous != null) {
                try { Files.deleteIfExists(previous); }
                catch (IOException e) { Debug.error("could not remove the previous project copy", e); }
            }
            ctx.wsStore().useStore(store);
            ctx.wsStore().replaceAll(frames);
            ctx.store().useStore(store);
            if (!migrated.isEmpty()) ctx.store().replaceAll(migrated);
        }
    }

    /**
     * Move/rename the bound project file under {@code SAVE_LOCK} and update any
     * open disk stores so subsequent saves keep using incremental snapshots.
     */
    public static void renameProject(SuiteContext ctx, File current, File target) throws IOException {
        if (current == null || target == null) return;
        synchronized (SAVE_LOCK) {
            if (restoreInProgress() || ctx.restoring() || ctx.isTransitionBlocked()) {
                throw new IOException("Wait for the current project transition to finish.");
            }
            if (!sameFile(ctx.projectFile(), current)) {
                throw new IOException("The active project changed before it could be renamed.");
            }
            ctx.wsStore().flushStore();
            ctx.store().flushStore();
            Path src = current.toPath();
            Path dst = target.toPath();
            if (Files.exists(src, LinkOption.NOFOLLOW_LINKS)) {
                PrivateFiles.requireOwnerOnlyFile(src);
                Files.move(src, dst);
            }
            ProjectStore ds = ctx.store().diskStore();
            if (ds != null && sameFile(ds.path().toFile(), current)) ds.updatePath(dst);
            ProjectStore ws = ctx.wsStore().diskStore();
            if (ws != null && ws != ds && sameFile(ws.path().toFile(), current)) ws.updatePath(dst);
            ctx.setProjectFile(target);
            ctx.resetBackupBaselineForEpoch(ctx.projectEpoch());
        }
    }

    /** The small mutable session state a snapshot record holds (everything but the history). */
    static byte[] sessionStateBytes(SuiteContext ctx, SaveOptions o) throws IOException {
        return sessionStateBytes(ctx, o, ctx.scope());
    }

    private static byte[] sessionStateBytes(SuiteContext ctx, SaveOptions o, Scope scope) throws IOException {
        // Tool snapshots, session cookies, settings and task cards have no per-item scope contract.
        var toolStates = new java.util.LinkedHashMap<String, java.io.Serializable>();
        if (!o.filtered()) {
            for (opensuite.core.ToolModule t : ctx.tools()) {
                java.io.Serializable s = t.saveState();
                if (s != null) toolStates.put(t.name(), s);
            }
        }
        SuiteContext.IssueAndPassiveSnapshot snap = ctx.snapshotIssuesAndPassive();
        return encodeSessionState(scope, ctx.settings(), o.filtered() ? Map.of() : ctx.settings().snapshot(),
                o.filtered() ? null : ctx.sessions().snapshot(), snap.issues(),
                toolStates, !o.filtered() && o.includeTasks ? new ArrayList<>(ctx.taskSnapshots()) : List.of(),
                snap.passiveFindings(), o);
    }

    private static byte[] encodeSessionState(Scope scope, opensuite.core.Settings markSettings,
                                             Map<String, String> settingsSnapshot,
                                             opensuite.session.SessionManager.State session,
                                             List<opensuite.core.Issue> sourceIssues,
                                             Map<String, java.io.Serializable> toolStates,
                                             List<opensuite.core.ScanTask.Snapshot> tasks,
                                             List<opensuite.analysis.api.Finding> sourcePassiveFindings,
                                             SaveOptions o) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        Scope effectiveScope = scope == null ? new Scope() : scope;
        boolean filtered = o.filtered();
        oos.writeObject(filtered ? new Scope() : effectiveScope);
        java.util.Map<String, String> carried = filtered ? new java.util.LinkedHashMap<>() : projectSettings(settingsSnapshot);
        // The installation's mark, signed over the settings it vouches for.
        if (!filtered) carried.put(INSTALL_ID, mark(markSettings, carried));
        oos.writeObject(carried);
        oos.writeObject(filtered ? null : session);
        oos.writeObject(null); // reserved legacy slot
        java.util.Map<String, opensuite.analysis.api.Finding> findingsByKey = new java.util.LinkedHashMap<>();
        if (sourcePassiveFindings != null) {
            for (opensuite.analysis.api.Finding f : sourcePassiveFindings) {
                if (f != null && f.dedupeKey() != null) {
                    findingsByKey.putIfAbsent(f.dedupeKey(), f);
                }
            }
        }
        java.util.Set<String> seenIssuePassiveKeys = new java.util.HashSet<>();
        java.util.Set<String> keptPassiveKeys = new java.util.HashSet<>();
        java.util.Map<HttpMessage, HttpMessage> exportMsgCache = new java.util.IdentityHashMap<>();
        List<opensuite.core.Issue> issues = new ArrayList<>();
        boolean reduced = filtered || o.bodyCapBytes > 0;
        if (sourceIssues != null) {
            java.util.function.BiPredicate<HttpService, String> allowed =
                    o.inScopeOnly ? effectiveScope::isInScope : null;
            for (opensuite.core.Issue i : sourceIssues) {
                if (i == null || (reduced && i.isExchangeBookmark())) continue;
                String pk = i.passiveDedupeKey();
                if (pk != null && !pk.isBlank()) seenIssuePassiveKeys.add(pk);
                if (o.inScopeOnly) {
                    if (!effectiveScope.isInScope(i.service(), i.path())) continue;
                    if (pk != null && !pk.isBlank()) {
                        opensuite.analysis.api.Finding mf = findingsByKey.get(pk);
                        if (mf != null && !isFindingInScope(effectiveScope, mf)) continue;
                    }
                }
                if (pk != null && !pk.isBlank()) keptPassiveKeys.add(pk);
                issues.add(reduced
                        ? i.copyForExport(allowed, o.bodyCapBytes, exportMsgCache)
                        : i);
            }
        }
        oos.writeObject(issues);
        // Repeater drafts and history can contain off-scope exchanges and uncapped bodies.
        var savedTools = new java.util.LinkedHashMap<String, java.io.Serializable>();
        if (!filtered && toolStates != null) savedTools.putAll(toolStates);
        if (o.bodyCapBytes > 0) savedTools.computeIfPresent("repeater",
                (key, state) -> opensuite.repeater.RepeaterTool.cappedDrafts(state, o.bodyCapBytes));
        oos.writeObject(savedTools);
        oos.writeObject(!filtered && o.includeTasks && tasks != null ? new ArrayList<>(tasks) : new ArrayList<>());
        List<opensuite.analysis.api.Finding> passiveFindings = new ArrayList<>();
        if (sourcePassiveFindings != null) {
            for (opensuite.analysis.api.Finding f : sourcePassiveFindings) {
                if (f == null) continue;
                if (o.inScopeOnly) {
                    if (!isFindingInScope(effectiveScope, f)) continue;
                    if (seenIssuePassiveKeys.contains(f.dedupeKey())
                            && !keptPassiveKeys.contains(f.dedupeKey())) {
                        continue;
                    }
                }
                passiveFindings.add(f);
            }
        }
        oos.writeObject(passiveFindings);
        oos.flush();
        return baos.toByteArray();
    }

    private static boolean isFindingInScope(Scope scope, opensuite.analysis.api.Finding f) {
        int port = f.port() > 0 ? f.port() : (f.secure() ? 443 : 80);
        HttpService svc = f.host().isEmpty() ? null : new HttpService(f.host(), port, f.secure());
        return svc != null && scope.isInScope(svc, f.path());
    }

    /**
     * Write every live entry (filtered by scope and tool, bodies slimmed) and a
     * session-state snapshot into {@code target}. The live entries are copied,
     * not moved, so the running session is never disturbed. WebSocket frames
     * are copied whole, like the history.
     */
    static void writeAllTo(SuiteContext ctx, ProjectStore target, SaveOptions o) throws IOException {
        Scope scope = o.inScopeOnly ? ctx.scope().copy() : ctx.scope();
        java.util.function.BiPredicate<HttpService, String> originalAllowed =
                o.inScopeOnly ? scope::isInScope : null;
        for (LogEntry e : ctx.store().all()) {
            if (o.tools != null && !o.tools.contains(e.tool())) continue;
            if (o.inScopeOnly && !scope.isInScope(e)) continue;
            boolean drop = !o.keepAuditBodies && opensuite.core.ProjectOptions.AUDIT_TOOL.equals(e.tool());
            LogEntry rec = e.writtenTo(target, drop, o.bodyCapBytes, originalAllowed);
            target.append(ProjectStore.ENTRY, rec.indexBytes());
        }
        for (WebSocketMessage m : ctx.wsStore().all()) {
            if (o.inScopeOnly && !isWebSocketInScope(scope, m)) continue;
            WebSocketMessage rec = m.writtenTo(target);
            target.append(ProjectStore.WS, rec.indexBytes());
        }
        target.append(ProjectStore.SNAPSHOT, sessionStateBytes(ctx, o, scope));
    }

    private static boolean isWebSocketInScope(Scope scope, WebSocketMessage m) {
        if (scope == null || scope.isEmpty() || !scope.isValid() || m == null) return false;
        String u = m.url();
        if (!u.isEmpty()) {
            try {
                java.net.URI uri = new java.net.URI(u);
                if (uri.getHost() != null) {
                    boolean tls = m.tls() || "wss".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme());
                    int port = uri.getPort() > 0 ? uri.getPort() : (tls ? 443 : 80);
                    String path = uri.getRawPath();
                    return scope.isInScope(new HttpService(uri.getHost(), port, tls),
                            path == null || path.isEmpty() ? "/" : path);
                }
            } catch (Exception ignored) { }
        }
        if (m.host != null && !m.host.isBlank()) {
            return scope.isInScope(new HttpService(m.host, m.tls() ? 443 : 80, m.tls()), "/");
        }
        return false;
    }

    /**
     * Open a project, routing to the single-file store format or, for a file
     * saved by an older build, the previous zip format.
     */
    public static int restore(SuiteContext ctx, File file, OpenMode mode) throws Exception {
        java.util.Objects.requireNonNull(mode, "mode");
        RESTORES_ACTIVE.incrementAndGet();
        try {
            if (mode == OpenMode.TRUSTED) {
                return restoreProject(ctx, file, mode, file);
            }
            Path copy = PrivateFiles.createTempFile(Path.of(System.getProperty("java.io.tmpdir")),
                    "opensuite-import-", ".osuite");
            copy.toFile().deleteOnExit();
            try {
                try (OutputStream out = java.nio.channels.Channels.newOutputStream(PrivateFiles.openForWrite(copy))) {
                    Files.copy(file.toPath(), out);
                }
                int n = restoreProject(ctx, copy.toFile(), mode, null);
                recordImportCopy(ctx, copy);
                ctx.alert("suite", "Opened a temporary copy. Its settings, scope, session rules and tool state were left inactive.");
                return n;
            } catch (Exception | Error e) {
                ProjectStore live = ctx.store().diskStore();
                if (live == null || !live.path().equals(copy)) {
                    try { Files.deleteIfExists(copy); }
                    catch (IOException cleanup) { e.addSuppressed(cleanup); }
                }
                throw e;
            }
        } finally {
            RESTORES_ACTIVE.decrementAndGet();
        }
    }

    private static int restoreProject(SuiteContext ctx, File file, OpenMode mode, File boundFile) throws Exception {
        if (ProjectStore.looksLikeStore(file)) return openV7(ctx, file, mode, boundFile);
        V6Data data = readV6(ctx, file);
        if (mode == OpenMode.TRUSTED && data.state() != null) {
            SettingsPolicy.validateAllForApply(projectSettings(data.state().settings()), false);
        }
        int max = 0;
        for (LogEntry le : data.entries()) max = Math.max(max, le.number());
        MigratedV6 migrated = null;
        try {
            migrated = migrateV6ToStore(ctx, file, data, mode);
        } catch (IOException e) {
            if (mode == OpenMode.DATA_ONLY) throw e;
            Debug.error("could not migrate project to the single-file format", e);
        }
        if (migrated != null) {
            try {
                commitTransition(ctx, boundFile, migrated.store(), migrated.entries(), new ArrayList<>(), data.state(), mode, max);
            } catch (Exception | Error e) {
                ProjectStore live = ctx.store().diskStore();
                if (live != migrated.store()) {
                    try { migrated.store().close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                }
                throw e;
            }
            return migrated.entries().size();
        }
        commitTransition(ctx, boundFile, null, data.entries(), new ArrayList<>(), data.state(), mode, max);
        return data.entries().size();
    }

    private record MigratedV6(ProjectStore store, List<LogEntry> entries) {}

    private static MigratedV6 migrateV6ToStore(SuiteContext ctx, File file, V6Data data, OpenMode mode) throws IOException {
        SaveOptions opts = saveOptionsForMigration(ctx, data.state(), mode);
        Path destination = file.toPath();
        Path parent = destination.toAbsolutePath().getParent();
        Path staged = PrivateFiles.createTempFile(parent, ".project-", ".migrate");
        List<LogEntry> migrated = new ArrayList<>();
        try {
            try (ProjectStore tmpStore = new ProjectStore(staged, 32L * 1024 * 1024)) {
                for (LogEntry e : data.entries()) {
                    boolean drop = !opts.keepAuditBodies && opensuite.core.ProjectOptions.AUDIT_TOOL.equals(e.tool());
                    LogEntry rec = e.writtenTo(tmpStore, drop, opts.bodyCapBytes);
                    tmpStore.append(ProjectStore.ENTRY, rec.indexBytes());
                    migrated.add(rec);
                }
                byte[] snap;
                if (mode == OpenMode.DATA_ONLY) {
                    snap = encodeSessionState(new Scope(), ctx.settings(), baselineSettings(ctx),
                            new opensuite.session.SessionManager(null).snapshot(),
                            data.state().issues(),
                            new java.util.LinkedHashMap<>(), new ArrayList<>(),
                            data.state().passiveFindings(), opts);
                } else {
                    snap = encodeSessionState(data.state().scope(), ctx.settings(), data.state().settings(),
                            data.state().session(), data.state().issues(),
                            data.state().toolStates(), data.state().tasks(),
                            data.state().passiveFindings(), opts);
                }
                tmpStore.append(ProjectStore.SNAPSHOT, snap);
                tmpStore.sync();
            }
            Path previous = null;
            if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
                PrivateFiles.requireOwnerOnlyFile(destination);
                previous = PrivateFiles.createTempFile(parent, ".project-", ".previous");
                try { PrivateFiles.replace(destination, previous); }
                catch (IOException e) {
                    try { Files.deleteIfExists(previous); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                    throw e;
                }
            }
            try {
                PrivateFiles.replace(staged, destination);
            } catch (IOException | RuntimeException | Error e) {
                if (previous != null) {
                    try { PrivateFiles.replace(previous, destination); }
                    catch (IOException cleanup) { e.addSuppressed(cleanup); }
                }
                throw e;
            }
            if (previous != null) {
                try { Files.deleteIfExists(previous); }
                catch (IOException e) { Debug.error("could not remove the previous project copy", e); }
            }
            ProjectStore live = new ProjectStore(destination, 32L * 1024 * 1024);
            List<LogEntry> boundEntries = new ArrayList<>(migrated.size());
            try {
                for (LogEntry rec : migrated) {
                    boundEntries.add(LogEntry.fromIndex(rec.indexBytes(), live));
                }
            } catch (Exception e) {
                try { live.close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
                throw new IOException("could not reopen migrated project store", e);
            }
            return new MigratedV6(live, boundEntries);
        } finally {
            Files.deleteIfExists(staged);
        }
    }

    private static SaveOptions saveOptionsForMigration(SuiteContext ctx, SessionState state, OpenMode mode) {
        SaveOptions o = new SaveOptions();
        Map<String, String> src = mode == OpenMode.TRUSTED && state != null && state.settings() != null
                ? state.settings() : baselineSettings(ctx);
        o.keepAuditBodies = Boolean.parseBoolean(src.getOrDefault(ProjectOptions.KEEP_AUDIT_BODIES, "false"));
        int kb = 0;
        try { kb = Integer.parseInt(src.getOrDefault(ProjectOptions.BODY_CAP_KB, "0")); }
        catch (Exception ignored) {}
        if (kb <= 0) o.bodyCapBytes = 0;
        else {
            long bytes = kb * 1024L;
            o.bodyCapBytes = bytes >= Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) bytes;
        }
        return o;
    }

    /**
     * Read the history out of a project file without opening it as the project:
     * nothing in the running project changes. The store is handed to
     * {@code keep} and must stay open for as long as the items are looked at,
     * since their bodies are read from it when wanted.
     */
    public static List<LogEntry> readHistory(File file, java.util.function.Consumer<java.io.Closeable> keep) throws Exception {
        if (!ProjectStore.looksLikeStore(file)) throw new IOException("Not an Axiom Suite project file.");
        ProjectStore store = ProjectStore.readOnly(file.toPath(), 8L * 1024 * 1024);
        keep.accept(store);
        java.util.LinkedHashMap<Integer, LogEntry> byNumber = new java.util.LinkedHashMap<>();
        store.scan((type, offset, data) -> {
            try {
                if (type == ProjectStore.ENTRY) {
                    LogEntry le = LogEntry.fromIndex(data, store);
                    byNumber.put(le.number(), le);
                } else if (type == ProjectStore.TOMBSTONE) {
                    byNumber.remove(((data[0] & 0xFF) << 24) | ((data[1] & 0xFF) << 16) | ((data[2] & 0xFF) << 8) | (data[3] & 0xFF));
                }
            } catch (Exception ex) {
                Debug.error("skipping a project record at " + offset + " that could not be read", ex);
            }
        }, false);   // read-only: looking at a file must not cut it
        return new ArrayList<>(byNumber.values());
    }

    /**
     * Open a v7 single-file project: scan the record log to rebuild the history
     * index (reading only the small index records, seeking over the bodies) and
     * the latest session-state snapshot, then keep recording into the same file.
     */
    static int openV7(SuiteContext ctx, File file, OpenMode mode) throws Exception {
        return openV7(ctx, file, mode, mode == OpenMode.TRUSTED ? file : null);
    }

    private static int openV7(SuiteContext ctx, File file, OpenMode mode, File boundFile) throws Exception {
        ProjectStore curStore = ctx.store().diskStore();
        ProjectStore curWs = ctx.wsStore().diskStore();
        if ((curStore != null && sameFile(curStore.path().toFile(), file))
                || (curWs != null && sameFile(curWs.path().toFile(), file))) {
            ctx.wsStore().flushStore();
            ctx.store().flushStore();
        }
        ProjectStore store = new ProjectStore(file.toPath(), 32L * 1024 * 1024);
        java.util.LinkedHashMap<Integer, LogEntry> byNumber = new java.util.LinkedHashMap<>();
        List<WebSocketMessage> frames = new ArrayList<>();
        byte[][] snapshot = { null };
        int[] refused = { 0 };
        try {
            store.scan((type, offset, data) -> {
                try {
                    if (type == ProjectStore.ENTRY) {
                        LogEntry le = LogEntry.fromIndex(data, store);
                        byNumber.put(le.number(), le);
                    } else if (type == ProjectStore.TOMBSTONE) {
                        int n = ((data[0] & 0xFF) << 24) | ((data[1] & 0xFF) << 16)
                                | ((data[2] & 0xFF) << 8) | (data[3] & 0xFF);
                        byNumber.remove(n);
                    } else if (type == ProjectStore.WS) {
                        frames.add(WebSocketMessage.fromIndex(data, store));
                    } else if (type == ProjectStore.SNAPSHOT) {
                        snapshot[0] = data;
                    }
                } catch (InvalidClassException ice) {
                    // One record holding something a project file has no business holding:
                    // nothing of it was created, so it is left out and the rest still opens.
                    refused[0]++;
                    Debug.error("skipped a project record at " + offset + " that contains a class not allowed in project files", ice);
                } catch (Exception ex) {
                    Debug.error("skipping a corrupt project record at " + offset, ex);
                }
            });
            // The settings block is all or nothing: it is decoded in full, with
            // its casts, before anything live is touched.
            SessionState state = snapshot[0] != null ? readSessionState(snapshot[0]) : null;
            if (mode == OpenMode.TRUSTED && state != null) {
                SettingsPolicy.validateAllForApply(projectSettings(state.settings()), false);
            }
            if (refused[0] > 0) {
                ctx.alert("suite", refused[0] + (refused[0] == 1 ? " record" : " records") + " in this project file contained data "
                        + "that is not allowed in project files and " + (refused[0] == 1 ? "was" : "were") + " excluded.");
            }
            List<LogEntry> entries = new ArrayList<>(byNumber.values());
            int max = 0;
            for (LogEntry le : entries) max = Math.max(max, le.number());
            commitTransition(ctx, boundFile, store, entries, frames, state, mode, max);
            if (mode == OpenMode.TRUSTED && shouldCompact(file, entries)) {
                try { bindNew(ctx, file, SaveOptions.fromSettings(ctx)); }
                catch (IOException e) { Debug.error("compaction on open failed", e); }
            }
            return entries.size();
        } catch (Exception | Error e) {
            ProjectStore live = ctx.store().diskStore();
            if (live != store) {
                try { store.close(); } catch (IOException cleanup) { e.addSuppressed(cleanup); }
            }
            throw e;
        }
    }

    /** True when {@code file} holds enough dead space to be worth rewriting on open. */
    private static boolean shouldCompact(File file, List<LogEntry> entries) {
        long live = 0;
        for (LogEntry e : entries) live += e.bytes();
        long size = file.length();
        // Only for files large enough to matter, and only when more than half is dead.
        return size > 16L * 1024 * 1024 && size > live * 2 + 4L * 1024 * 1024;
    }

    /** Compatibility marker for Axiom Suite project readers. It does not grant trust here. */
    public static final String INSTALL_ID = "suite.installId";

    /** This installation's signing key for its marks. It never goes into a project file ("suite." settings stay here). */
    public static final String INSTALL_SECRET = "suite.installSecret";

    /**
     * The mark a project file saved here carries: a keyed hash, with a secret
     * that never leaves this installation, over the settings it carries. A mark
     * copied from one of our files onto other settings does not match them, so
     * a file cannot claim to be ours by quoting our mark.
     */
    static String mark(opensuite.core.Settings s, java.util.Map<String, String> settings) {
        String secret = s.get(INSTALL_SECRET, "");
        if (secret.isEmpty()) {
            byte[] k = new byte[32];
            new java.security.SecureRandom().nextBytes(k);
            secret = java.util.HexFormat.of().formatHex(k);
            s.set(INSTALL_SECRET, secret);
        }
        java.util.TreeMap<String, String> sorted = new java.util.TreeMap<>();
        if (settings != null) for (var e : settings.entrySet())
            if (e.getKey() != null && !e.getKey().equals(INSTALL_ID)) sorted.put(e.getKey(), e.getValue() == null ? "" : e.getValue());
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(java.util.HexFormat.of().parseHex(secret), "HmacSHA256"));
            for (var e : sorted.entrySet()) {
                // Each part with its length, so no two maps read the same.
                for (String part : new String[]{ e.getKey(), e.getValue() }) {
                    byte[] b = part.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    mac.update(java.nio.ByteBuffer.allocate(4).putInt(b.length).array());
                    mac.update(b);
                }
            }
            return "2:" + java.util.HexFormat.of().formatHex(mac.doFinal());
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Settings families that remain installation-local (authorities, interception startup,
     * local host folders, secrets, credentials, REST API, extensions, unknown keys).
     */
    static final String[] STAYS_HERE = {
            "proxy.intercept.", "repeater.introHidden", "browser.logFolder" };

    /**
     * Keep credentials, secret tokens, local paths and trust choices installation-local.
     * Importing a different destination while retaining a local credential could send it to the wrong server.
     */
    static boolean localOnly(String key) {
        if (key == null) return true;
        SettingsPolicy.OwnershipClass cls = SettingsPolicy.classify(key);
        if (cls == SettingsPolicy.OwnershipClass.CREDENTIAL_SECRET_REF
                || cls == SettingsPolicy.OwnershipClass.RUNTIME_ONLY) {
            return true;
        }
        return key.equals(NetworkConfig.TLS_VERIFY) || key.equals(INSTALL_SECRET)
                || key.startsWith("tls.ca.") || key.startsWith("tls.java.")
                || key.startsWith("auth.") || key.startsWith("upstream.") || key.startsWith("socks.")
                || key.startsWith("tls.client.")
                || key.equals(RestApi.KEYS) || key.startsWith("rest.")
                || key.startsWith("ext.") || key.startsWith("temp.") || key.startsWith("logging.")
                || key.equals("perf.debugId") || key.startsWith("perf.log")
                || key.equals("intruder.lists.dir")
                || key.equals("startup.trustProjects") || key.equals("browser.relaxSecurity")
                || key.equals("browser.noSandbox") || key.equals("browser.storeData")
                || key.equals("browser.dataFolder") || key.equals("browser.activeProfile")
                || SettingsPolicy.hasSecretKeySegment(key);
    }

    /** Summary of a settings export or import after explicit allowlist filtering. */
    record SettingsTransferResult(
            Map<String, String> settings,
            int excludedSensitiveOrUnallowlisted,
            int excludedOtherCategory) {
        int totalExcluded() { return excludedSensitiveOrUnallowlisted + excludedOtherCategory; }
    }

    static boolean isSafeUserExportKey(String key) {
        if (key == null || key.equals(INSTALL_ID) || localOnly(key)) return false;
        return SettingsPolicy.USER_EXPORT_EXACT.contains(key);
    }

    static boolean isSafeProjectExportKey(String key) {
        if (key == null || key.equals(INSTALL_ID) || localOnly(key)) return false;
        for (String prefix : STAYS_HERE) if (key.startsWith(prefix)) return false;
        return SettingsPolicy.PROJECT_EXPORT_EXACT.contains(key);
    }

    /** Explicitly allowlisted settings for one portable category ("user" or "project"); never installation mark or secret. */
    static Map<String, String> exportableSettings(Map<String, String> all, String kind) {
        return planSettingsTransfer(all, kind).settings();
    }

    static SettingsTransferResult planSettingsTransfer(Map<String, String> all, String kind) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        int excludedSensitive = 0;
        int excludedOther = 0;
        boolean wantUser = "user".equals(kind);
        boolean wantProject = "project".equals(kind);
        if (all != null) {
            for (var e : all.entrySet()) {
                String k = e.getKey();
                String v = e.getValue();
                if (k == null || v == null) continue;
                if (wantUser) {
                    if (isSafeUserExportKey(k)) out.put(k, v);
                    else if (isSafeProjectExportKey(k)) excludedOther++;
                    else excludedSensitive++;
                } else if (wantProject) {
                    if (isSafeProjectExportKey(k)) out.put(k, v);
                    else if (isSafeUserExportKey(k)) excludedOther++;
                    else excludedSensitive++;
                } else {
                    excludedSensitive++;
                }
            }
        }
        return new SettingsTransferResult(out, excludedSensitive, excludedOther);
    }

    /** Collect every non-null preference currently stored in memory or Java Preferences. */
    static Map<String, String> collectSettings(opensuite.core.Settings s) {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        if (s == null) return out;
        out.putAll(s.snapshot());
        for (String k : s.keys()) {
            if (k == null || out.containsKey(k)) continue;
            String v = s.get(k, null);
            if (v != null) out.put(k, v);
        }
        return out;
    }

    /** Export only allowlisted settings of {@code kind} to {@code file} with owner-only permissions. */
    static SettingsTransferResult exportSettingsToFile(opensuite.core.Settings s, String kind, Path file) throws IOException {
        if (file == null) throw new IOException("No export file specified");
        SettingsTransferResult plan = planSettingsTransfer(collectSettings(s), kind);
        Map<String, String> safe = new java.util.LinkedHashMap<>();
        int withheldValues = 0;
        for (var e : plan.settings().entrySet()) {
            if (SettingsPolicy.classify(e.getKey()) == SettingsPolicy.OwnershipClass.APPEARANCE_ONLY) {
                try {
                    SettingsPolicy.validateSettingValue(e.getKey(), e.getValue(), true);
                } catch (IOException invalidAppearance) {
                    withheldValues++;
                    continue;
                }
            }
            if (SettingsPolicy.containsSensitiveOrExecutableContent(e.getValue())) {
                withheldValues++;
            } else {
                safe.put(e.getKey(), e.getValue());
            }
        }
        SettingsTransferResult filtered = withheldValues == 0 ? plan
                : new SettingsTransferResult(safe, plan.excludedSensitiveOrUnallowlisted() + withheldValues, plan.excludedOtherCategory());
        java.util.Properties p = new java.util.Properties();
        p.putAll(filtered.settings());
        var contents = new java.io.StringWriter();
        p.store(contents, "Axiom Suite " + kind + " settings");
        opensuite.core.PrivateFiles.writeBytes(file, contents.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return filtered;
    }

    /**
     * Import only allowlisted settings of {@code kind} from a regular bounded {@code .properties} file.
     * Duplicate keys and invalid/unsafe values reject the import atomically before modifying settings.
     */
    static SettingsTransferResult importSettingsFromFile(opensuite.core.Settings s, String kind, Path file) throws IOException {
        Map<String, String> read = SettingsPolicy.readPropertiesBounded(file);
        SettingsTransferResult plan = planSettingsTransfer(read, kind);
        SettingsPolicy.validateAllForApply(plan.settings(), true);
        if (s != null) {
            clearObsoletePassiveRuleChunks(s, plan.settings());
            for (var e : plan.settings().entrySet()) s.set(e.getKey(), e.getValue());
        }
        return plan;
    }

    private static void clearObsoletePassiveRuleChunks(opensuite.core.Settings s, Map<String, String> incoming) {
        if (incoming == null) return;
        boolean hasProfile = incoming.containsKey("passive.profile");
        for (String base : new String[] { "passive.disabledRules", "passive.enabledRules" }) {
            boolean mentionsFamily = hasProfile || incoming.containsKey(base);
            if (!mentionsFamily) {
                for (int i = 1; i < opensuite.analysis.api.PassiveRuleRegistry.MAX_PREF_CHUNKS; i++) {
                    if (incoming.containsKey(base + "." + i)) {
                        mentionsFamily = true;
                        break;
                    }
                }
            }
            if (!mentionsFamily) continue;
            if (hasProfile && !incoming.containsKey(base)) {
                s.remove(base);
            }
            for (int i = 1; i < opensuite.analysis.api.PassiveRuleRegistry.MAX_PREF_CHUNKS; i++) {
                String key = base + "." + i;
                if (!incoming.containsKey(key)) {
                    s.remove(key);
                }
            }
        }
    }

    /** The portable settings a project file carries. */
    static java.util.Map<String, String> projectSettings(java.util.Map<String, String> all) {
        java.util.Map<String, String> out = new java.util.LinkedHashMap<>();
        if (all != null) for (var e : all.entrySet()) {
            if (!staysHere(e.getKey()) && e.getValue() != null) out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    /**
     * Whether a setting is installation-local and excluded from project snapshots.
     * Closed explicit set: unknown keys always stay local rather than piggybacking on prefixes.
     */
    static boolean staysHere(String key) {
        if (key == null) return true;
        if (key.equals(INSTALL_ID)) return false;
        for (String prefix : STAYS_HERE) if (key.startsWith(prefix)) return true;
        if (SettingsPolicy.hasSecretKeySegment(key)) return true;
        return !SettingsPolicy.PROJECT_SNAPSHOT_EXACT.contains(key);
    }

    /**
     * Per-context baseline of the user's own project settings before a trusted
     * project file overlaid them, and any active temporary data-only import copy.
     */
    private static final Map<SuiteContext, Map<String, String>> BEFORE_PROJECT = new IdentityHashMap<>();
    private static final Map<SuiteContext, Path> IMPORT_COPIES = new IdentityHashMap<>();

    private static synchronized void recordImportCopy(SuiteContext ctx, Path copy) {
        if (ctx != null && copy != null) IMPORT_COPIES.put(ctx, copy);
    }

    private static synchronized Path takeImportCopy(SuiteContext ctx) {
        return ctx == null ? null : IMPORT_COPIES.remove(ctx);
    }

    private static void deleteUnusedImportCopy(SuiteContext ctx, Path copy) {
        if (copy == null) return;
        ProjectStore live = ctx.store().diskStore();
        if (live == null || !live.path().equals(copy)) {
            try { Files.deleteIfExists(copy); }
            catch (IOException e) { Debug.error("could not remove the previous temporary import copy", e); }
        }
    }

    /** Whether a key is one of a project's settings, which a project file sets and closing it takes back. */
    private static boolean projectKey(String k) {
        return k != null && !k.equals(INSTALL_ID) && !k.equals(INSTALL_SECRET) && !staysHere(k);
    }

    /** Note the user's own project settings before a file's are put over them; only the first file opened counts. */
    private static synchronized void rememberUserSettings(SuiteContext ctx) {
        if (ctx == null || BEFORE_PROJECT.containsKey(ctx)) return;
        opensuite.core.Settings s = ctx.settings();
        java.util.Map<String, String> m = new java.util.HashMap<>();
        for (String k : s.keys()) if (projectKey(k)) m.put(k, s.get(k, null));
        BEFORE_PROJECT.put(ctx, m);
    }

    private static synchronized Map<String, String> baselineSettings(SuiteContext ctx) {
        Map<String, String> snap = ctx == null ? new java.util.HashMap<>() : ctx.settings().snapshot();
        Map<String, String> before = ctx == null ? null : BEFORE_PROJECT.get(ctx);
        if (before == null) return snap;
        Map<String, String> out = new java.util.HashMap<>(snap);
        out.keySet().removeIf(StateIO::projectKey);
        for (var e : before.entrySet()) {
            if (e.getValue() != null) out.put(e.getKey(), e.getValue());
        }
        return out;
    }

    private static synchronized void closeProjectSettings(SuiteContext ctx) {
        if (ctx == null) return;
        Map<String, String> beforeProject = BEFORE_PROJECT.remove(ctx);
        if (beforeProject == null) return;
        opensuite.core.Settings s = ctx.settings();
        for (String k : s.keys()) if (projectKey(k) && !beforeProject.containsKey(k)) s.remove(k);
        for (var e : beforeProject.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else if (!e.getValue().equals(s.get(e.getKey(), null))) s.set(e.getKey(), e.getValue());
        }
    }

    /**
     * The project is closing (after it has been saved): put the user's own
     * project settings back as they were before it opened, so none of the
     * project's stays in the user's store.
     */
    public static void closeProject(SuiteContext ctx) {
        if (ctx == null) return;
        ctx.setRestoring(true);
        try {
            ctx.revokeProjectAuthority();
            List<String> stuck = ctx.cancelAndAwaitWorkers(ctx.workerQuiesceTimeoutMs());
            if (!stuck.isEmpty()) {
                ctx.setTransitionBlocked(true);
                ctx.alert("suite", "Project close blocked: background workers did not stop within budget ("
                        + String.join(", ", stuck) + ").");
            } else {
                ctx.setTransitionBlocked(false);
            }
            boolean hadScope;
            Path copy = null;
            synchronized (SAVE_LOCK) {
                opensuite.core.PlatformAuth.clearSessionCache();
                closeProjectSettings(ctx);
                hadScope = !ctx.scope().isEmpty();
                ctx.scope().replaceFrom(null);
                ctx.sessions().reset();
                ctx.clearHeldToolStates();
                ctx.restoreIssues(null);
                ctx.restorePassiveFindings(null);
                ctx.restoreTasks(null);
                ctx.store().replaceAll(List.of());
                ctx.wsStore().replaceAll(List.of());
                ctx.setProjectFile(null);
                ctx.resetBackupBaselineForEpoch(ctx.projectEpoch());
                ctx.markSavedStamp(ctx.changeStamp());
                synchronized (StateIO.class) {
                    Path candidate = IMPORT_COPIES.get(ctx);
                    if (candidate != null) {
                        ProjectStore live = ctx.store().diskStore();
                        if (live == null || !live.path().equals(candidate)) {
                            IMPORT_COPIES.remove(ctx);
                            copy = candidate;
                        }
                    }
                }
            }
            if (copy != null) deleteUnusedImportCopy(ctx, copy);
            resetToolStates(ctx);
            if (hadScope) ctx.scopeChanged();
            ctx.siteMapReloaded(List.of());
        } finally {
            ctx.setRestoring(false);
        }
    }

    /** Apply the portable settings and session rules of a project the user chose to trust. */
    static void applySettings(SuiteContext ctx, java.util.Map<String, String> settings,
                              opensuite.session.SessionManager.State session) {
        var portable = projectSettings(settings);
        portable.remove(INSTALL_ID);
        try {
            SettingsPolicy.validateAllForApply(portable, false);
        } catch (IOException ex) {
            throw new IllegalArgumentException("Invalid persisted project settings: " + ex.getMessage(), ex);
        }
        rememberUserSettings(ctx);
        ctx.settings().restore(portable);
        if (session != null) ctx.sessions().restore(session);
    }

    /** A decoded session-state snapshot (everything but the history). */
    private record SessionState(Scope scope, java.util.Map<String, String> settings,
                                opensuite.session.SessionManager.State session,
                                java.util.List<opensuite.core.Issue> issues,
                                java.util.Map<String, java.io.Serializable> toolStates,
                                java.util.List<opensuite.core.ScanTask.Snapshot> tasks,
                                java.util.List<opensuite.analysis.api.Finding> passiveFindings) {}

    /** Decode a session-state snapshot, validating generic container element types without applying any of it. */
    @SuppressWarnings("unchecked")
    static SessionState readSessionState(byte[] block) throws Exception {
        try (ObjectInputStream ois = ProjectObjectFilter.forSnapshot(new ByteArrayInputStream(block))) {
            Scope scope = (Scope) ois.readObject();
            Map<?, ?> rawSettings = (Map<?, ?>) ois.readObject();
            Map<String, String> cleanSettings = null;
            if (rawSettings != null) {
                cleanSettings = new java.util.LinkedHashMap<>(rawSettings.size());
                for (var e : rawSettings.entrySet()) {
                    if (!(e.getKey() instanceof String k) || (e.getValue() != null && !(e.getValue() instanceof String))) {
                        throw new InvalidObjectException("non-string entry in snapshot settings map");
                    }
                    if (e.getValue() != null) cleanSettings.put(k, (String) e.getValue());
                }
            }
            var session = (opensuite.session.SessionManager.State) ois.readObject();
            Object reservedSlot = ois.readObject();
            if (reservedSlot != null && (!(reservedSlot instanceof List<?> list) || !list.isEmpty())) {
                throw new InvalidObjectException("unsupported legacy slot in snapshot");
            }
            var issues = checkTypedList((List<?>) ois.readObject(), opensuite.core.Issue.class, "issues");
            Map<?, ?> rawToolStates = (Map<?, ?>) ois.readObject();
            Map<String, java.io.Serializable> cleanToolStates = null;
            if (rawToolStates != null) {
                cleanToolStates = new java.util.LinkedHashMap<>(rawToolStates.size());
                for (var e : rawToolStates.entrySet()) {
                    if (!(e.getKey() instanceof String k) || (e.getValue() != null && !(e.getValue() instanceof java.io.Serializable))) {
                        throw new InvalidObjectException("invalid entry in snapshot toolStates map");
                    }
                    cleanToolStates.put(k, (java.io.Serializable) e.getValue());
                }
            }
            var tasks = checkTypedList((List<?>) ois.readObject(), opensuite.core.ScanTask.Snapshot.class, "tasks");
            List<opensuite.analysis.api.Finding> passiveFindings;
            try {
                passiveFindings = checkTypedList((List<?>) ois.readObject(),
                        opensuite.analysis.api.Finding.class, "passiveFindings");
            } catch (java.io.EOFException | java.io.OptionalDataException legacy) {
                passiveFindings = new ArrayList<>();
            }
            return new SessionState(scope, cleanSettings, session, issues, cleanToolStates, tasks, passiveFindings);
        }
    }

    private static <T> List<T> checkTypedList(List<?> raw, Class<T> type, String label) throws InvalidObjectException {
        if (raw == null) return null;
        List<T> out = new ArrayList<>(raw.size());
        for (Object item : raw) {
            if (item != null && !type.isInstance(item)) {
                throw new InvalidObjectException("unexpected element type in snapshot " + label + " list");
            }
            out.add(type.cast(item));
        }
        return out;
    }

    /** Apply a session-state snapshot (everything but the history) to the context. */
    static void applySessionState(SuiteContext ctx, byte[] block) throws Exception {
        applySessionState(ctx, readSessionState(block), OpenMode.DATA_ONLY);
    }

    /** Restore project records and apply operational state only with consent. */
    private static void applySessionState(SuiteContext ctx, SessionState state, OpenMode mode) {
        if (mode == OpenMode.TRUSTED) {
            Scope scope = state.scope();
            if (scope != null) {
                java.util.List<String> errors = scope.validate();
                if (errors.isEmpty()) {
                    ctx.scope().replaceFrom(scope);
                } else {
                    ctx.scope().replaceFrom(null);
                    String summary = String.join("; ", errors);
                    Debug.error("ignored invalid persisted scope in project snapshot: " + summary, null);
                    ctx.alert("suite", "Ignored invalid persisted scope rules in project file (" + errors.get(0) + ")");
                }
            }
            applySettings(ctx, state.settings(), state.session());
        }
        ctx.restoreSessionIssuesAndFindings(state.issues(), state.passiveFindings());
        ctx.restoreTasks(mode == OpenMode.TRUSTED ? state.tasks() : null);
    }

    /**
     * Commit a validated project transition under the writer lock, resetting
     * outgoing project-scoped state first, then update Swing tool components
     * outside the lock to preserve EDT ordering.
     */
    private static void commitTransition(SuiteContext ctx, File boundFile, ProjectStore store,
                                         List<LogEntry> entries, List<WebSocketMessage> frames,
                                         SessionState state, OpenMode mode, int maxEntryNumber) throws IOException {
        ctx.setRestoring(true);
        try {
            // 1. Revoke previous operational authority and drain registered project workers BEFORE
            //    acquiring SAVE_LOCK or mutating live state. Fail closed if any worker misses budget.
            ctx.revokeProjectAuthority();
            List<String> stuck = ctx.cancelAndAwaitWorkers(ctx.workerQuiesceTimeoutMs());
            if (!stuck.isEmpty()) {
                ctx.setTransitionBlocked(true);
                String why = "Project transition aborted: background workers did not terminate within timeout: "
                        + String.join(", ", stuck);
                ctx.alert("suite", why);
                throw new IOException(why);
            }

            final Path oldImportCopy;
            final boolean hadScope;
            synchronized (SAVE_LOCK) {
                ctx.setTransitionBlocked(false);
                ctx.advanceProjectEpoch();
                ctx.setProjectFile(boundFile);
                ctx.resetBackupBaselineForEpoch(ctx.projectEpoch());
                ctx.wsStore().useStore(store);
                ctx.store().useStore(store);
                oldImportCopy = takeImportCopy(ctx);
                hadScope = !ctx.scope().isEmpty();
                opensuite.core.PlatformAuth.clearSessionCache();
                closeProjectSettings(ctx);
                ctx.scope().replaceFrom(null);
                ctx.sessions().reset();
                ctx.clearHeldToolStates();
                ctx.store().replaceAll(entries);
                ctx.wsStore().replaceAll(frames);
                if (state != null) applySessionState(ctx, state, mode);
                else {
                    ctx.restoreIssues(null);
                    ctx.restorePassiveFindings(null);
                    ctx.restoreTasks(null);
                }
                LogEntry.setCounter(maxEntryNumber);
                ctx.markSavedStamp(ctx.changeStamp());
            }
            deleteUnusedImportCopy(ctx, oldImportCopy);
            resetToolStates(ctx);
            if (mode == OpenMode.TRUSTED && state != null) restoreToolStates(ctx, state.toolStates());
            if (mode == OpenMode.TRUSTED || hadScope) ctx.scopeChanged();
            ctx.siteMapReloaded(entries);
            ctx.markSavedStamp(ctx.changeStamp());
        } finally {
            ctx.setRestoring(false);
        }
    }

    private static void resetToolStates(SuiteContext ctx) {
        for (ToolModule t : ctx.tools()) {
            if (!runOnEdt(t.name(), "reset", t::resetState)) return;
        }
    }

    /**
     * Give every tool the state the file saved for it. One whose tool is not
     * registered, an extension that is not loaded yet or is not installed
     * here, is kept by the context until the tool registers rather than
     * dropped.
     */
    private static void restoreToolStates(SuiteContext ctx, java.util.Map<String, java.io.Serializable> toolStates) {
        if (toolStates == null) return;
        java.util.Map<String, ToolModule> byName = new java.util.HashMap<>();
        for (ToolModule t : ctx.tools()) byName.putIfAbsent(t.name(), t);
        for (java.util.Map.Entry<String, java.io.Serializable> saved : toolStates.entrySet()) {
            ToolModule t = byName.get(saved.getKey());
            if (t == null) {
                ctx.holdToolState(saved.getKey(), saved.getValue());
                continue;
            }
            final java.io.Serializable value = saved.getValue();
            if (!runOnEdt(t.name(), "restore", () -> t.restoreState(value))) return;
        }
    }

    private static boolean runOnEdt(String toolName, String action, Runnable work) {
        Runnable put = () -> {
            try { work.run(); }
            catch (Exception ex) {
                Debug.error("tool '" + toolName + "' failed to " + action + " its saved state", ex);
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            put.run();
            return true;
        }
        try {
            SwingUtilities.invokeAndWait(put);
            return true;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        } catch (java.lang.reflect.InvocationTargetException ex) {
            Debug.error("tool '" + toolName + "' failed to " + action + " its saved state", ex.getCause());
            return true;
        }
    }

    private record V6Data(List<LogEntry> entries, SessionState state) {}

    static int restoreV6(SuiteContext ctx, File file, OpenMode mode) throws Exception {
        V6Data data = readV6(ctx, file);
        int max = 0;
        for (LogEntry le : data.entries()) max = Math.max(max, le.number());
        commitTransition(ctx, mode == OpenMode.TRUSTED ? file : null, null, data.entries(), new ArrayList<>(), data.state(), mode, max);
        return ctx.store().all().size();
    }

    /** Package/test hook to override the v6 archive expanded byte budget (defaults to {@link ResourceBudgets#MAX_V6_EXPANDED_BYTES}). */
    static volatile long v6ExpandedLimitBytes = 0;

    @SuppressWarnings("unchecked")
    private static V6Data readV6(SuiteContext ctx, File file) throws Exception {
        long maxExpanded = v6ExpandedLimitBytes > 0 ? v6ExpandedLimitBytes : ResourceBudgets.MAX_V6_EXPANDED_BYTES;
        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(new FileInputStream(file)))) {
            ZipEntry e = zis.getNextEntry();
            if (e == null) throw new IOException("Input file is not in correct format");
            if (!ResourceBudgets.isSafeArchiveEntry(e.getName())) {
                throw new IOException("Unsafe archive entry path in project file");
            }
            byte[] stateBytes = ResourceBudgets.readBounded(zis, maxExpanded, "Legacy project archive");
            long totalExpanded = stateBytes.length;
            int zipEntries = 1;
            ZipEntry extra;
            while ((extra = zis.getNextEntry()) != null) {
                zipEntries++;
                if (zipEntries > ResourceBudgets.MAX_V6_ARCHIVE_ENTRIES) {
                    throw new IOException("Legacy project archive exceeds entry limit");
                }
                if (!ResourceBudgets.isSafeArchiveEntry(extra.getName())) {
                    throw new IOException("Unsafe archive entry path in project file");
                }
                if (!extra.isDirectory()) {
                    byte[] drained = ResourceBudgets.readBounded(zis, maxExpanded - totalExpanded, "Legacy project archive");
                    totalExpanded += drained.length;
                }
            }
            ObjectInputStream ois = ProjectObjectFilter.forArchive(new ByteArrayInputStream(stateBytes));
            int version = ois.readInt();
            if (version > 6) {
                ctx.alert("suite", "This file was saved by a later version; restore may fail");
            }
            List<LogEntry> entries = (List<LogEntry>) ois.readObject();
            Scope scope = (Scope) ois.readObject();
            java.util.Map<String, String> settings = (java.util.Map<String, String>) ois.readObject();
            opensuite.session.SessionManager.State session = null;
            if (version >= 2) {
                session = (opensuite.session.SessionManager.State) ois.readObject();
            }
            if (version >= 3) {
                Object reservedSlot = ois.readObject();
                if (reservedSlot != null && (!(reservedSlot instanceof List<?> list) || !list.isEmpty())) {
                    throw new InvalidObjectException("unsupported legacy slot in archive");
                }
            }
            java.util.List<opensuite.core.Issue> savedIssues = null;
            java.util.Map<String, java.io.Serializable> toolStates = null;
            if (version >= 4) {
                savedIssues = (java.util.List<opensuite.core.Issue>) ois.readObject();
                toolStates = (java.util.Map<String, java.io.Serializable>) ois.readObject();
            }
            java.util.List<opensuite.core.ScanTask.Snapshot> savedTasks = null;
            if (version >= 5) {
                savedTasks = (java.util.List<opensuite.core.ScanTask.Snapshot>) ois.readObject();
            }

            List<LogEntry> loaded = entries == null ? new ArrayList<>() : entries;
            SessionState state = new SessionState(scope, settings, session, savedIssues, toolStates, savedTasks, new ArrayList<>());
            return new V6Data(loaded, state);
        }
    }

    /**
     * Restore off the event thread, with a small progress dialog, so a large
     * project never freezes the window. The UI fans the restored data out in
     * bulk on the event thread. {@code onDone} runs on the event thread with
     * the number of history items restored.
     */
    public static void restoreAsync(SuiteContext ctx, java.awt.Component parent, File file, OpenMode mode,
                                    java.util.function.IntConsumer onDone) {
        if (!RESTORE_IN_PROGRESS.compareAndSet(false, true)) {
            JOptionPane.showMessageDialog(parent, "Wait for the current project to finish opening.", "Open project",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        try {
            startRestore(ctx, parent, file, mode, onDone);
        } catch (RuntimeException | Error e) {
            RESTORE_IN_PROGRESS.set(false);
            throw e;
        }
    }

    private static void startRestore(SuiteContext ctx, java.awt.Component parent, File file, OpenMode mode,
                                     java.util.function.IntConsumer onDone) {
        java.awt.Window owner = parent == null ? null : SwingUtilities.getWindowAncestor(parent);
        if (owner == null && parent instanceof java.awt.Window w) owner = w;
        final JDialog progress = new JDialog(owner, "Opening project", java.awt.Dialog.ModalityType.MODELESS);
        JProgressBar bar = new JProgressBar();
        bar.setIndeterminate(true);
        JLabel label = Ui.label("Reading " + file.getName() + " (" + (file.length() / (1024 * 1024)) + " MB)...");
        JPanel body = new JPanel(new java.awt.BorderLayout(0, 8));
        body.setBorder(Ui.pad(16, 20, 16, 20));
        body.add(label, java.awt.BorderLayout.NORTH);
        body.add(bar, java.awt.BorderLayout.CENTER);
        progress.setContentPane(body);
        progress.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        progress.pack();
        progress.setSize(Math.max(380, progress.getWidth()), progress.getHeight());
        progress.setLocationRelativeTo(owner);
        progress.setVisible(true);

        Thread t = new Thread(() -> {
            int n = -1;
            Exception failure = null;
            // An Error (running out of memory, say) must still close the "Opening project" window.
            try { n = restore(ctx, file, mode); }
            catch (Exception e) { failure = e; }
            catch (Throwable e) { failure = new Exception(e.toString(), e); }
            final int count = n;
            final Exception err = failure;
            SwingUtilities.invokeLater(() -> {
                RESTORE_IN_PROGRESS.set(false);
                progress.dispose();
                if (err != null) {
                    JOptionPane.showMessageDialog(parent, "An error occurred: " + err.getMessage(),
                            "error", JOptionPane.ERROR_MESSAGE);
                } else if (onDone != null) {
                    onDone.accept(count);
                }
            });
        }, "project-restore");
        t.setDaemon(true);
        t.start();
    }
}
