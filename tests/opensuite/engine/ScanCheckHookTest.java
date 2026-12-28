package opensuite.engine;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.ScanTask;
import opensuite.core.SuiteContext;
import opensuite.script.EnabledScripts;
import opensuite.script.ScriptKind;
import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.BooleanSupplier;

/**
 * The scanner and the live audit hand their messages to the scan checks: a
 * scan's crawl and baseline messages, not the engine's attack requests, and the
 * proxy's own traffic as it passes, whether or not the engine could start.
 */
public final class ScanCheckHookTest {

    private static final String GOOD = "return List.of(Issue.of(\"found\", Issue.Severity.LOW).dedupe(Issue.Dedupe.PARAM));";

    private static boolean await(BooleanSupplier condition, long millis) {
        long end = System.nanoTime() + millis * 1_000_000;
        while (System.nanoTime() < end) {
            if (condition.getAsBoolean()) return true;
            try { Thread.sleep(10); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
        }
        return condition.getAsBoolean();
    }

    private static JsonValue record(String path) {
        return JsonValue.parse("{\"requestHeader\":\"GET http://example.test" + path + " HTTP/1.1\\r\\nHost: example.test\\r\\n\\r\\n\","
                + "\"requestBody\":\"\",\"responseHeader\":\"HTTP/1.1 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\n\",\"responseBody\":\"hello\"}");
    }

    /** A suite whose library holds one switched-on check, in a home folder of its own. */
    private interface WithCheck { void run(SuiteContext ctx); }

    private static void withCheck(WithCheck body) {
        String home = System.getProperty("user.home");
        try {
            Path tmp = Files.createTempDirectory("hook-home-");
            System.setProperty("user.home", tmp.toString());
            Path dir = tmp.resolve(".opensuite").resolve("scripts").resolve("scan-check");
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("found.java"), GOOD);
            SuiteContext ctx = new SuiteContext();
            ctx.settings().remove(EnabledScripts.key(ScriptKind.SCAN_CHECK));
            ctx.scanChecks().enabled().enable("found", GOOD);
            try { body.run(ctx); } finally { ctx.scanChecks().close(); }
        } catch (IOException e) {
            throw new AssertionError(e);
        } finally {
            System.setProperty("user.home", home);
        }
    }

    public void run() {
        Harness.suite("scan check hooks");

        Harness.test("live audit hands over the proxy's traffic, with or without the engine, and stops when off", () -> {
            withCheck(ctx -> {
                ctx.scope().includeSite(new HttpService("example.test", 80, false));
                ctx.scanChecks().live(true);
                LogEntry e = new LogEntry("proxy", new HttpService("example.test", 80, false),
                        new HttpMessage(Bytes.bytes("GET /live HTTP/1.1\r\nHost: example.test\r\n\r\n")));
                e.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nhi")));
                ctx.store().add(e);
                Expect.isTrue(await(() -> !ctx.issues().isEmpty(), 5000), "checked although there is no engine");
                Expect.equal(ctx.issues().get(0).source(), "Live audit", "source");
                ctx.scanChecks().live(false);
                LogEntry later = new LogEntry("proxy", new HttpService("example.test", 80, false),
                        new HttpMessage(Bytes.bytes("GET /later HTTP/1.1\r\nHost: example.test\r\n\r\n")));
                later.setResponse(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\n\r\nhi")));
                ctx.store().add(later);
                pause(300);
                Expect.equal(ctx.issues().size(), 1, "nothing after it is turned off");
            });
        });
    }

    private static void pause(long millis) {
        try { Thread.sleep(millis); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
