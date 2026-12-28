package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.time.LocalDateTime;
import java.util.List;

/** Settings > Tasks > Schedule tasks: which rows fall due, and which are spent once run. */
public final class TaskScheduleTest {

    public void run() {
        Harness.suite("task schedule");

        Harness.test("rows are read from the stored table and written back the same", () -> {
            String stored = "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/\n\t\t\nbad";
            List<TaskSchedule.Entry> e = TaskSchedule.parse(stored);
            Expect.equal(e.size(), 2, "blank and short rows dropped");
            Expect.isTrue(e.get(0).daily(), "daily");
            Expect.isFalse(e.get(1).daily(), "once");
            Expect.equal(TaskSchedule.format(e), "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/", "round trip");
        });

        Harness.test("a row falls due once its time passes, and only then", () -> {
            List<TaskSchedule.Entry> e = TaskSchedule.parse("09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\tResume tasks\n25:99\tOnce\tPause tasks");
            LocalDateTime a = LocalDateTime.of(2026, 12, 1, 9, 29, 40), b = LocalDateTime.of(2026, 12, 1, 9, 30, 10);
            Expect.equal(TaskSchedule.due(e, a, b).size(), 1, "the 09:30 row");
            Expect.equal(TaskSchedule.due(e, a, b).get(0).task(), "Pause tasks", "which one");
            Expect.equal(TaskSchedule.due(e, b, b.plusSeconds(30)).size(), 0, "not twice");
            Expect.equal(TaskSchedule.due(e, LocalDateTime.of(2026, 12, 1, 13, 59, 50), LocalDateTime.of(2026, 12, 1, 14, 0, 20)).get(0).task(), "Resume tasks", "the dated row on its day");
            Expect.equal(TaskSchedule.due(e, LocalDateTime.of(2026, 12, 2, 13, 59, 50), LocalDateTime.of(2026, 12, 2, 14, 0, 20)).size(), 0, "not on another day");
            Expect.equal(TaskSchedule.due(e, LocalDateTime.of(2026, 12, 2, 23, 59, 50), LocalDateTime.of(2026, 12, 3, 9, 30, 0)).size(), 1, "a daily row across midnight");
        });

        Harness.test("a row that does not repeat is spent once it has run", () -> {
            List<TaskSchedule.Entry> e = TaskSchedule.parse("09:30\tDaily\tPause tasks\n10:00\tOnce\tResume tasks");
            List<TaskSchedule.Entry> left = TaskSchedule.remaining(e, e);
            Expect.equal(left.size(), 1, "one left");
            Expect.equal(left.get(0).repeat(), "Daily", "the daily one");
        });

        Harness.test("scheduled automated scan refuses empty or invalid scope and allows explicit in-scope target", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                java.util.List<String> launched = new java.util.ArrayList<>();
                ctx.setScanLauncher((url, audit) -> launched.add(url + "|" + audit));
                TaskSchedule.Entry entry = new TaskSchedule.Entry("09:00", "Once", "https://app.test/api/v1");

                // Empty scope must fail closed for scheduled automation.
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 0, "empty scope must not launch scheduled automated scan");

                // Invalid scope must also fail closed.
                ctx.scope().include().add(new Scope.Rule("https", "bad[host", "", ""));
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 0, "invalid scope rule refuses scheduled automated scan");

                // Out-of-scope target refused.
                ctx.scope().include().clear();
                ctx.scope().include().add(Scope.Rule.prefix("https://other.test/", false));
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 0, "out-of-scope target refused");

                // Explicit valid in-scope target allowed when operational.
                ctx.scope().include().clear();
                ctx.scope().include().add(Scope.Rule.prefix("https://app.test/api", false));
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 1, "explicitly authorized in-scope target launches");
                Expect.equal(launched.get(0), "https://app.test/api/v1|true", "launched expected target");

                // Blocked during restore/transition failure.
                ctx.setRestoring(true);
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 1, "restoring blocks scheduled scan");
                ctx.setRestoring(false);
                ctx.setTransitionBlocked(true);
                TaskSchedule.run(ctx, entry);
                Expect.equal(launched.size(), 1, "transitionBlocked blocks scheduled scan");
            } finally {
                ctx.scanChecks().close();
            }
        });
    }
}
