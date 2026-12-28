package opensuite.engine;

import opensuite.core.RuleProgress;
import opensuite.core.ScanTask;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.ArrayList;
import java.util.List;

/** An audit's figures for each address come from what the engine did there, and from nothing else. */
public final class RuleProgressTest {

    private static final String SITE = "http://shop.test:8080";

    private static String rule(int id, String kind, String state, boolean skipped, boolean missed, String name) {
        return SITE + "\t" + id + "\t" + kind + "\t" + state + "\t" + (skipped ? 1 : 0) + "\t" + (missed ? 1 : 0) + "\t" + name;
    }

    /** What the add-on answers, as Open Suite reads it. */
    public void run() {
        Harness.suite("RuleProgress");

        Harness.test("a rule whose first starts were not heard counts only once the engine reports it complete", () -> {
            RuleProgress p = new RuleProgress();
            p.started("Rule B", SITE + "/a");
            p.rules(List.of(new RuleProgress.Rule(SITE, 1, "Rule A", false, 'R', false, true),
                    new RuleProgress.Rule(SITE, 2, "Rule B", false, 'R', false, false)));
            Expect.equal(p.count(SITE + "/a").toString(), "1 of 2", "running and not heard: not counted");
            p.rules(List.of(new RuleProgress.Rule(SITE, 1, "Rule A", false, 'C', false, true),
                    new RuleProgress.Rule(SITE, 2, "Rule B", false, 'C', false, false)));
            Expect.equal(p.count(SITE + "/a").toString(), "2 of 2", "complete: counted");
        });

        Harness.test("addresses and sites are written one way", () -> {
            Expect.equal(RuleProgress.key("HTTP://Shop.Test:80/Basket?x=1"), "http://shop.test/Basket", "the usual port is dropped, the path kept as it is");
            Expect.equal(RuleProgress.key("https://shop.test:443"), "https://shop.test/", "no path is the root");
            Expect.equal(RuleProgress.key("https://shop.test:8443/a#b"), "https://shop.test:8443/a", "another port stays");
            Expect.equal(RuleProgress.site("https://shop.test/a"), "https://shop.test:443", "a site always has its port");
            Expect.equal(RuleProgress.site("http://shop.test:8080"), "http://shop.test:8080", "as the engine writes it");
        });

        Harness.test("a task keeps its figures in a project", () -> {
            ScanTask t = new ScanTask(ScanTask.Type.AUDIT, "t", "c");
            t.rules().started("Rule A", SITE + "/a");
            t.rules().started("Rule B", SITE + "/a");
            t.rules().started("Rule A", SITE + "/b");
            t.rules().rules(List.of(new RuleProgress.Rule(SITE, 1, "Rule A", false, 'C', false, false),
                    new RuleProgress.Rule(SITE, 2, "Rule B", false, 'R', false, false),
                    new RuleProgress.Rule(SITE, 3, "Site rule", true, 'P', false, false)));
            ScanTask back = ScanTask.fromSnapshot(t.snapshot());
            Expect.equal(back.rules().count(SITE + "/a").toString(), "2 of 2", "the first address");
            Expect.equal(back.rules().count(SITE + "/b").toString(), "1 of 2", "the second");
            Expect.equal(back.rules().waiting(SITE + "/b"), List.of("Rule B"), "and what it was waiting for");
            Expect.isTrue(!new ScanTask(ScanTask.Type.AUDIT, "u", "c").rules().known(), "a task with no audit has none");
            Expect.isTrue(!ScanTask.fromSnapshot(new ScanTask(ScanTask.Type.AUDIT, "v", "c").snapshot()).rules().known(), "and none after a project");
        });
    }
}
