package opensuite.intruder;

import opensuite.core.ResourcePool;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.*;
import javax.swing.table.TableModel;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Local fixtures only. No HTTP client or server is involved. */
public final class RunStatisticsTest {
    private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

    public void run() {
        Harness.suite("Intruder result accounting");
        Harness.test("oversized combination arrays and labels are refused before allocation", () -> {
            var budget = new RunMemory(RunMemory.PREPARATION);
            exceeds(() -> budget.combinations(AttackType.SNIPER, Integer.MAX_VALUE,
                    java.util.List.of(java.util.List.of("sample")), true));
            Expect.equal(budget.remaining(), RunMemory.PREPARATION, "rejection does not wrap or consume credit");
            exceeds(() -> new RunMemory(10).joinedLabel(new String[]{"a", "b"}));
            exceeds(() -> budget.charge(-1));
        });
        Harness.test("temporary generator lists stop before retaining oversized data", () -> {
            String item = "x".repeat(4096);
            var list = RunMemory.strings();
            int count = (int)(RunMemory.PREPARATION / RunMemory.text(item));
            for (int i = 0; i < count; i++) list.add(item);
            exceeds(() -> list.add(item));
            Expect.equal(list.size(), count, "overflowing entry rejected");
        });
        Harness.test("history and extracted strings count against the cumulative limit", () -> {
            var budget = new RunMemory(4096);
            budget.result(100, 1024, null, new Object[0]);
            exceeds(() -> budget.result(100, 1024, null, new Object[0]));
            exceeds(() -> budget.result(0, 0, "", new Object[]{"x".repeat(1000)}));
        });
        Harness.test("active rate excludes pause time and averages exclude failures", () -> {
            RunStatistics stats = new RunStatistics(8, false, 0);
            Expect.equal(stats.snapshot(0, false).remaining(), -1L, "no estimate at startup");
            stats.record(RunStatistics.Outcome.RESPONSE, 60);
            stats.record(RunStatistics.Outcome.TIMEOUT, 1000);
            stats.pause(true, SECOND);
            Expect.equal(stats.snapshot(3 * SECOND, false).remaining(), -1L, "paused");
            stats.pause(false, 3 * SECOND);
            stats.record(RunStatistics.Outcome.ERROR, 80);
            stats.record(RunStatistics.Outcome.RESPONSE, 140);
            var snapshot = stats.snapshot(4 * SECOND, false);
            Expect.equal(snapshot.elapsed(), 4L, "wall seconds");
            Expect.equal(snapshot.rate(), 2.0, "results per active second");
            Expect.equal(snapshot.remaining(), 2L, "seconds remaining");
            Expect.equal(snapshot.average(), 100L, "average response time");
            Expect.equal(snapshot.timeouts(), 1, "timeouts");
            Expect.equal(snapshot.errors(), 1, "other errors");
            Expect.equal(stats.snapshot(4 * SECOND, true).remaining(), -1L, "ended");
            var chain = new RunStatistics(80, true, 0);
            chain.record(RunStatistics.Outcome.RESPONSE, 10);
            Expect.equal(chain.snapshot(SECOND, false).remaining(), -1L, "total is an upper bound");
        });
        Harness.test("timeout variants are exclusive of errors", () -> {
            for (String msg : new String[]{"timeout", "HTTP connect timed out", "Read TIMEOUT"}) {
                var row = row(0, msg);
                Object[] cells = ResultsWindow.cells(row, RunStatistics.outcome(msg), ResultsWindow.FIXED);
                Expect.equal(cells[6], false, msg);
                Expect.equal(cells[7], true, msg);
            }
            Expect.equal(RunStatistics.outcome("Connection refused"), RunStatistics.Outcome.ERROR, "failure");
            Expect.equal(RunStatistics.outcome(null), RunStatistics.Outcome.RESPONSE, "response");
        });
        Harness.test("missing times stay blank even if a completed response was discarded", () -> {
            Object[] cells = ResultsWindow.cells(row(1, null), RunStatistics.Outcome.RESPONSE, ResultsWindow.FIXED);
            Expect.isNull(cells[3], "unknown send time");
            Expect.isNull(cells[4], "unknown first byte");
            Expect.equal(cells[5], 25L, "completion");
            Expect.equal(cells[8], 42, "response size");
            AttackFilter filter = new AttackFilter();
            filter.discardUnanswered = true;
            Expect.isTrue(filter.accepts(row(1, null), "", false), "answered without retained bytes");
        });
        Harness.test("runs share a ceiling and a throttle pauses the pool before another admission", () -> {
            ResourcePool settings = ResourcePool.defaultPool();
            settings.setConcurrent(1);
            settings.setThrottleOther("503, 504");
            PoolGuard guard = PoolGuard.forPool(settings);
            AtomicInteger pauses = new AtomicInteger();
            var first = guard.new Run(settings, code -> pauses.incrementAndGet());
            var other = PoolGuard.forPool(settings).new Run(settings, code -> pauses.incrementAndGet());
            first.register();
            other.register();
            try {
                Expect.isTrue(first.acquire(() -> false, () -> false), "first slot");
                AtomicInteger checks = new AtomicInteger();
                Expect.isFalse(other.acquire(() -> false, () -> checks.incrementAndGet() > 1), "second run blocked");
                first.release(429);
                Expect.equal(pauses.get(), 2, "both paused");
                Expect.isTrue(other.acquire(() -> false, () -> false), "slot released");
                other.release(504);
                Expect.equal(pauses.get(), 4, "custom code");
                first.close();
                Expect.isTrue(other.acquire(() -> false, () -> false), "remaining run");
                other.release(200);
                Expect.equal(pauses.get(), 4, "ordinary response");
            } catch (InterruptedException ex) { throw new AssertionError(ex); }
            finally { first.close(); other.close(); }
        });
        Harness.test("pool delay holds across releases and can be cancelled", () -> {
            ResourcePool settings = ResourcePool.defaultPool();
            settings.setDelayOn(true);
            settings.setDelayMs(10000);
            var run = PoolGuard.forPool(settings).new Run(settings, code -> {});
            run.register();
            try {
                Expect.isTrue(run.acquire(() -> false, () -> false), "available");
                run.release(200);
                AtomicInteger polls = new AtomicInteger();
                Expect.isFalse(run.acquire(() -> false, () -> polls.incrementAndGet() > 1), "spacing enforced");
            } catch (InterruptedException ex) { throw new AssertionError(ex); }
            finally { run.close(); }
        });
        if (!java.awt.GraphicsEnvironment.isHeadless()) {
            Harness.test("stopping while paused discards queued work without reporting it complete", () -> stopQueued(false));
            Harness.test("the preparation budget stops a run before any dispatch", () -> stopQueued(true));
            Harness.test("a burst produces bounded table events and drains before finish", this::burst);
        }
    }

    private static void exceeds(Runnable action) {
        try { action.run(); }
        catch (RunMemory.Limit expected) { return; }
        throw new AssertionError("expected an allocation to be refused");
    }

    private static ResultsWindow.Result row(int number, String error) {
        return new ResultsWindow.Result(number, "", null, null, null, error == null ? 200 : 0, 42, 25, error, new Object[0]);
    }

    private static Object field(ResultsWindow w, String name) {
        try {
            var f = ResultsWindow.class.getDeclaredField(name);
            f.setAccessible(true);
            return f.get(w);
        } catch (ReflectiveOperationException ex) { throw new AssertionError(ex); }
    }

    private void stopQueued(boolean overBudget) {
        CountDownLatch done = new CountDownLatch(1);
        ResultsWindow[] box = new ResultsWindow[1];
        try {
            SwingUtilities.invokeAndWait(() -> {
                SuiteContext suite = new SuiteContext();
                var w = box[0] = new ResultsWindow(suite, 1, ResponseGrep.none(), null);
                ((JLabel) field(w, "status")).addPropertyChangeListener("text", e -> {
                    String expected = overBudget ? "Finished: memory limit during preparation" : "Finished: stopped";
                    if (String.valueOf(e.getNewValue()).startsWith(expected)) done.countDown();
                });
                var opts = new AttackEngine.Options();
                opts.resourcePool = ResourcePool.defaultPool();
                if (overBudget) opts.preparationRemaining = 1;
                var engine = new AttackEngine(suite, null, "", AttackType.SNIPER, 1,
                        java.util.List.of(java.util.List.of("a", "b", "c")), ResponseGrep.none(),
                        1, false, 0, null, w, opts);
                engine.setPaused(true);
                engine.start();
                if (!overBudget) engine.stop();
            });
            Expect.isTrue(done.await(5, TimeUnit.SECONDS), "stop completed");
            SwingUtilities.invokeAndWait(() -> {
                var w = box[0];
                if (!overBudget)
                    Expect.isTrue(((JLabel) field(w, "metrics")).getText().contains("0 / 3"), "cancelled count");
                Expect.equal(((TableModel) field(w, "model")).getRowCount(), 0, "no rows");
                Expect.isFalse(((Timer) field(w, "refresh")).isRunning(), "no pending updates");
            });
        } catch (Exception ex) { throw new AssertionError(ex); }
        finally { SwingUtilities.invokeLater(() -> { if (box[0] != null) box[0].dispose(); }); }
    }

    private void burst() {
        CountDownLatch done = new CountDownLatch(1);
        AtomicInteger events = new AtomicInteger(), history = new AtomicInteger();
        ResultsWindow[] box = new ResultsWindow[1];
        try {
            SwingUtilities.invokeAndWait(() -> {
                var w = box[0] = new ResultsWindow(new SuiteContext(), 1, ResponseGrep.none(), null);
                ((JLabel) field(w, "status")).addPropertyChangeListener("text", e -> {
                    if ("Finished".equals(e.getNewValue())) done.countDown();
                });
                ((TableModel) field(w, "model")).addTableModelListener(e -> events.incrementAndGet());
                w.setTotal(514);
                for (int i = 0; i < 513; i++) w.completed(row(i, null), 25, null, history::incrementAndGet);
                w.completed(null, 12, "timeout", history::incrementAndGet);
                w.finished();
            });
            Expect.isTrue(done.await(5, TimeUnit.SECONDS), "finished");
            SwingUtilities.invokeAndWait(() -> {
                var w = box[0];
                Expect.equal(((TableModel) field(w, "model")).getRowCount(), 513, "all stored rows");
                Expect.equal(history.get(), 514, "all history callbacks");
                Expect.isTrue(events.get() > 1 && events.get() < 10, "batched inserts");
                Expect.isTrue(((JLabel) field(w, "metrics")).getText().contains("514 / 514"), "all counted");
                Expect.isFalse(((Timer) field(w, "refresh")).isRunning(), "timer stopped");
            });
        } catch (Exception ex) { throw new AssertionError(ex); }
        finally { SwingUtilities.invokeLater(() -> { if (box[0] != null) box[0].dispose(); }); }
    }
}
