package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.LogEntryRecord;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.TargetHost;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Verifies PERF-03 selection stability: zero redundant editor reloads on unrelated
 * traffic arrivals (both incremental and full reloads), viewer refresh when a
 * response mutates under the same exchange identity, and single refreshIssues() per reload.
 */
public final class TargetSelectionStabilityTest {

    public void run() {
        Harness.suite("Target selection stability & single refreshIssues (PERF-03)");

        Harness.test("zero redundant editor reloads on unrelated arrivals, refreshes on mutated response, single issues refresh", () -> {
            Settings settings = new Settings();
            SettingsHost sh = SettingsHost.of(settings, CapabilitySet.all());
            EditorHost eh = new EditorHost() {
                @Override public SettingsHost settingsHost() { return sh; }
            };
            HttpService svc = new HttpService("stable.test", 443, true);
            List<HttpRecord> backing = new ArrayList<>();
            List<Runnable> changeListeners = new CopyOnWriteArrayList<>();
            List<Consumer<List<HttpRecord>>> addListeners = new CopyOnWriteArrayList<>();
            AtomicInteger issuesCalls = new AtomicInteger();

            LogEntry selectedEntry = new LogEntry("proxy", svc, new HttpMessage(
                    Bytes.bytes("GET /selected HTTP/1.1\r\nHost: stable.test\r\n\r\n")));
            selectedEntry.setResponse(new HttpMessage(
                    Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst-body")));
            LogEntryRecord selectedRecord = new LogEntryRecord(selectedEntry, false);
            backing.add(selectedRecord);

            TargetHost host = new TargetHost() {
                @Override public SettingsHost settingsHost() { return sh; }
                @Override public EditorHost editorHost() { return eh; }
                @Override public List<HttpRecord> siteMapRecords() { return List.copyOf(backing); }
                @Override public void onSiteMapChanged(Runnable l) { if (l != null) changeListeners.add(l); }
                @Override public void onSiteMapRecordsAdded(Consumer<List<HttpRecord>> l) { if (l != null) addListeners.add(l); }
                @Override public boolean canViewIssues() { return true; }
                @Override public List<Issue> issues() {
                    issuesCalls.incrementAndGet();
                    return List.of();
                }
            };

            onEdt(() -> {
                CountingEditorPair pair = new CountingEditorPair(sh, eh);
                TargetSiteMapView view = new TargetSiteMapView(host, pair);
                Expect.equal(view.itemsTable().getRowCount(), 1, "initial row selected");
                int initialShows = pair.showCount;
                Expect.isTrue(initialShows >= 1, "initial selection loaded into editor");

                // Expand /selected node so we verify tree expansion stays intact
                view.tree().expandRow(1);
                boolean expandedBefore = view.tree().isExpanded(1);

                // 1. Deliver 50 unrelated records incrementally
                pair.showCount = 0;
                for (int i = 0; i < 50; i++) {
                    LogEntry other = new LogEntry("proxy", svc, new HttpMessage(
                            Bytes.bytes("GET /other/item" + i + " HTTP/1.1\r\nHost: stable.test\r\n\r\n")));
                    other.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nok")));
                    LogEntryRecord rec = new LogEntryRecord(other, false);
                    backing.add(rec);
                    for (Consumer<List<HttpRecord>> l : addListeners) l.accept(List.of(rec));
                }
                Expect.equal(pair.showCount, 0, "zero redundant pair.show() calls on 50 incremental arrivals");
                Expect.equal(view.tree().isExpanded(1), expandedBefore, "tree expansion preserved");

                // 2. Trigger a full reloadRecords() while same entry is unchanged
                issuesCalls.set(0);
                for (Runnable l : changeListeners) l.run();
                Expect.equal(pair.showCount, 0, "zero redundant pair.show() calls on reloadRecords() with unchanged selection");
                Expect.equal(issuesCalls.get(), 1, "reloadRecords() invokes refreshIssues() exactly once");

                // 3. Mutate the response under the SAME LogEntry (same stableId, same body length!)
                selectedEntry.setResponse(new HttpMessage(
                        Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nsecondBody")));
                for (Runnable l : changeListeners) l.run();
                Expect.equal(pair.showCount, 1, "pair.show() refreshes when response mutates under same stableId");
                Expect.isTrue(pair.response().prettyPane().getText().contains("secondBody"),
                        "viewer displays mutated response body");

                // 4. Mutate raw bytes in-place on the same HttpMessage instance
                byte[] respRaw = selectedEntry.response().raw().clone();
                System.arraycopy(Bytes.bytes("third_Body"), 0, respRaw, respRaw.length - 10, 10);
                selectedEntry.response().setRaw(respRaw);
                for (Runnable l : changeListeners) l.run();
                Expect.equal(pair.showCount, 2, "pair.show() refreshes when HttpMessage.setRaw() mutates bytes");
                Expect.isTrue(pair.response().prettyPane().getText().contains("third_Body"),
                        "viewer displays in-place mutated response body");
            });
        });
    }

    private static final class CountingEditorPair extends EditorPair {
        int showCount;

        CountingEditorPair(SettingsHost sh, EditorHost eh) {
            super(sh, new HttpEditor(eh, HttpEditor.REQUEST, false),
                    new HttpEditor(eh, HttpEditor.RESPONSE, false));
        }

        @Override public void show(HttpRecord record) {
            showCount++;
            super.show(record);
        }
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) { throw new RuntimeException(e); }
    }
}
