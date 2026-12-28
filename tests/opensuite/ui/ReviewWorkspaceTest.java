package opensuite.ui;

import opensuite.analysis.AnalysisStats;
import opensuite.core.*;
import opensuite.repeater.RepeaterTool;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.*;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.util.List;

public final class ReviewWorkspaceTest {
    private static final HttpService SITE = new HttpService("review.invalid", 443, true);
    private static HttpMessage request() { return new HttpMessage(Bytes.bytes("GET /one HTTP/1.1\r\nHost: review.invalid\r\n\r\n")); }
    private static HttpMessage response() { return new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nfirst first")); }
    private static Issue issue() {
        var i = Issue.builder("Same title").service(SITE).path("/one").request(request()).response(response()).low().certain().build();
        i.initializeManual(Issue.Review.EMPTY, false, response().bodyOffset() + 6, response().length());
        return i;
    }
    private static Issue.Attachment attachment(HttpMessage response) {
        return new Issue.Attachment(1, "PRIVATE_EVIDENCE", SITE, request(), response, false, 0, 4, null);
    }
    public void run() {
        Harness.suite("Manual review and local evidence");
        Harness.test("attachments are independent, searchable and guarded against stale updates", () -> {
            var ctx = new SuiteContext();
            var a = issue();
            var b = issue();
            Expect.isTrue(ctx.addIssue(a) && ctx.addIssue(b), "same title can represent distinct records");
            var original = response();
            var item = attachment(original);
            original.setRaw(new byte[0]);
            Expect.isTrue(item.response().isReadOnly() && item.response().length() > 0, "frozen exchange");
            var previous = b.review();
            Expect.isTrue(ctx.updateReview(b, previous, previous.attach(item)), "attached");
            Expect.isFalse(ctx.updateReview(b, previous, previous), "stale write rejected");
            Expect.isTrue(a.review().items().isEmpty(), "correct identity");
            Expect.isTrue(ReviewWorkspace.matches(b, "private_evidence"), "description searchable");
            Expect.isFalse(ReviewWorkspace.matches(b, "first first"), "raw bodies excluded from search");
            ctx.removeIssuesWhere(i -> i == b);
            Expect.isFalse(ctx.updateReview(b, b.review(), previous), "removed issue cannot be updated");
        });
        Harness.test("private evidence and exact second occurrence survive full save but attachments stay out of reduced copies", () -> {
            try {
                var ctx = new SuiteContext();
                var item = issue();
                ctx.addIssue(item);
                var out = new ByteArrayOutputStream();
                javax.imageio.ImageIO.write(new java.awt.image.BufferedImage(2, 3, 1), "png", out);
                var screenshot = new Issue.Attachment(2, "screenshot", null, null, null, false, -1, -1, out.toByteArray());
                var data = item.review().change("PRIVATE_NOTE", "team", true, true,
                        List.of(attachment(response()), screenshot), "saved");
                ctx.updateReview(item, item.review(), data);
                var file = Files.createTempFile("review", ".osuite");
                try {
                    // The full-save case must be independent of body caps left by other suites.
                    StateIO.save(ctx, file.toFile(), new StateIO.SaveOptions());
                    var loaded = new SuiteContext();
                    StateIO.restore(loaded, file.toFile(), StateIO.OpenMode.TRUSTED);
                    var restored = loaded.issues().getFirst();
                    var result = restored.review();
                    Expect.equal(result.items().size(), 2, "both attachments");
                    Expect.equal(ReviewWorkspace.decode(result.items().getLast().png()).getHeight(), 3, "PNG decoded");
                    Expect.isTrue(result.queued() && result.bookmarked(), "queue and bookmark");
                    Expect.equal(result.notes(), "PRIVATE_NOTE", "notes");
                    Expect.equal(restored.evidenceRange(restored.response(), false)[0], response().bodyOffset() + 6, "highlight");
                    var options = new StateIO.SaveOptions();
                    var bookmark = issue();
                    bookmark.setKind("INVENTORY");
                    ctx.addIssue(bookmark);
                    var reportOptions = new opensuite.report.Report.Options();
                    reportOptions.includeInventory = true;
                    Expect.equal(opensuite.report.Report.chosen(ctx.issues(), reportOptions).size(), 1, "bookmarks stay private");
                    options.bodyCapBytes = 1;
                    try (var in = ProjectObjectFilter.forSnapshot(new java.io.ByteArrayInputStream(StateIO.sessionStateBytes(ctx, options)))) {
                        for (int i = 0; i < 4; i++) in.readObject();
                        Expect.equal(((List<?>) in.readObject()).size(), 1, "capped bookmark");
                    }
                    var reduced = Bytes.str(StateIO.sessionStateBytes(ctx, options));
                    Expect.isFalse(reduced.contains("PRIVATE_NOTE") || reduced.contains("PRIVATE_EVIDENCE"), "cap");
                    options.bodyCapBytes = 0;
                    options.inScopeOnly = true;
                    ctx.scope().includeSite(SITE);
                    Expect.isFalse(Bytes.str(StateIO.sessionStateBytes(ctx, options)).contains("PRIVATE_EVIDENCE"), "scope");
                    var report = opensuite.report.Report.html(loaded.issues(), new opensuite.report.Report.Options());
                    Expect.isFalse(report.contains("PRIVATE_NOTE") || report.contains("PRIVATE_EVIDENCE"), "report private");
                } finally { Files.deleteIfExists(file); }
            } catch (Exception e) { throw new AssertionError(e); }
        });
        Harness.test("raw selection retains a repeated occurrence across actual byte boundaries", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    var editor = new MessageEditor(new SuiteContext(), HttpEditor.RESPONSE, false);
                    editor.setMessage(SITE, response());
                    editor.viewsPane().setSelectedIndex(editor.viewsPane().indexOfTab("Raw"));
                    int offset = editor.rawArea().getText().lastIndexOf("first");
                    editor.rawArea().select(offset, offset + 5);
                    var range = editor.selectedEvidenceRange();
                    Expect.notNull(range, "range");
                    Expect.equal(range[0], response().bodyOffset() + 6, "second occurrence");
                });
            } catch (Exception e) { throw new AssertionError(e); }
        });
        Harness.test("Repeater history round-trips in project state without replacing a draft", () -> {
            try {
                SwingUtilities.invokeAndWait(() -> {
                    try {
                        var ctx = new SuiteContext();
                        var tool = new RepeaterTool();
                        tool.init(ctx);
                        tool.tabs();
                        ctx.registerTool(tool);
                        var tab = (RepeaterTabView) tool.canonicalView().tabsPane().getComponentAt(0);
                        var entry = new RepeaterTabView.HistoryEntry(2, null, SITE, request().raw(), response(),
                                "PRIVATE_HISTORY", "10", "HTTP/1");
                        Expect.isTrue(entry.matchesRequest(SITE, request().raw()), "original pair");
                        Expect.isFalse(entry.matchesRequest(SITE, Bytes.bytes("changed")), "changed draft");
                        Expect.isFalse(entry.matchesRequest(new HttpService("other.invalid", 443, true), request().raw()), "changed target");
                        tab.pushHistory(entry);
                        var notes = tab.getClass().getDeclaredField("notes");
                        notes.setAccessible(true);
                        notes.set(tab, "PRIVATE_TAB");
                        var snapshots = tab.getClass().getDeclaredField("snapshots");
                        snapshots.setAccessible(true);
                        @SuppressWarnings("unchecked")
                        var named = (List<RepeaterTabView.HistoryEntry>) snapshots.get(tab);
                        named.add(entry);
                        tab.requestEditor().setMessage(SITE, new HttpMessage(Bytes.bytes("GET /draft HTTP/1.1\r\n\r\n")));
                        var options = new StateIO.SaveOptions();
                        byte[] state = StateIO.sessionStateBytes(ctx, options);
                        StateIO.readSessionState(state);
                        try (var in = ProjectObjectFilter.forSnapshot(new java.io.ByteArrayInputStream(state))) {
                            for (int i = 0; i < 5; i++) in.readObject();
                            var map = (java.util.Map<?,?>) in.readObject();
                            tool.restoreState((java.io.Serializable) map.get(tool.name()));
                        }
                        var restored = (RepeaterTabView) tool.canonicalView().tabsPane().getComponentAt(0);
                        Expect.equal(restored.historyEntries().size(), 1, "saved history");
                        Expect.equal(restored.requestEditor().message().path(), "/draft", "draft unchanged");
                        Expect.equal(notes.get(restored), "PRIVATE_TAB", "notes saved");
                        Expect.equal(((List<?>) snapshots.get(restored)).size(), 1, "snapshot saved");
                        options.bodyCapBytes = 1;
                        String limited = Bytes.str(StateIO.sessionStateBytes(ctx, options));
                        Expect.isTrue(limited.contains("/draft") && !limited.contains("PRIVATE_TAB")
                                && !limited.contains("PRIVATE_HISTORY"), "cap preserves draft only");
                        options.bodyCapBytes = 0;
                        options.inScopeOnly = true;
                        Expect.isFalse(Bytes.str(StateIO.sessionStateBytes(ctx, options)).contains("PRIVATE_HISTORY"), "scoped copy");
                        var pane = tool.canonicalView().tabsPane();
                        pane.remove(restored);
                        var reopen = RepeaterTool.class.getDeclaredMethod("reopenClosed");
                        reopen.setAccessible(true);
                        reopen.invoke(tool);
                        var reopened = (RepeaterTabView) pane.getSelectedComponent();
                        Expect.equal(reopened.historyEntries().size(), 1, "reopened history");
                        Expect.equal(reopened.requestEditor().message().path(), "/draft", "reopened draft");
                        Expect.equal(notes.get(reopened), "PRIVATE_TAB", "reopened notes");
                        tool.resetState();
                    } catch (Exception e) { throw new AssertionError(e); }
                });
            } catch (Exception e) { throw new AssertionError(e); }
        });
        Harness.test("no review sample differs from zero percent", () -> {
            Expect.isNull(AnalysisStats.percent(0, 0), "empty sample");
            Expect.equal(AnalysisStats.percent(0, 8), 0.0, "zero");
            Expect.equal(AnalysisStats.percent(1, 3), 33.3, "percentage");
        });
    }
}
