package opensuite.v1;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;

import static opensuite.v1.V1BoundedExchangeStore.Disposition.*;
import static opensuite.v1.V1BoundedExchangeStore.Provenance.*;

/** Offline only. Exercise the actual ordered store without starting a session or UI. */
public final class V1StageB2EvidenceTest {
    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static void require(boolean ok) {
        if (!ok) throw new AssertionError("B-2 evidence mismatch");
    }

    private static void joinChecks() throws InterruptedException {
        var release = new CountDownLatch(1);
        Thread worker = Thread.ofPlatform().daemon().start(() -> {
            try {
                release.await();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        });
        try {
            V1StageB2Controls.requireJoined(worker, Duration.ofMillis(5));
            throw new AssertionError("Live controller accepted");
        } catch (IllegalStateException expected) {
            require(expected.getMessage().contains("still alive"));
        } finally {
            release.countDown();
        }
        System.out.println("PASS join-timeout");
        V1StageB2Controls.requireJoined(worker, Duration.ofSeconds(2));
        require(!worker.isAlive());
        System.out.println("PASS join-complete");
    }

    private final V1BoundedExchangeStore store = new V1BoundedExchangeStore(12, 24576);

    private String snapshot() {
        String summary = V1StageB2Controls.historyEvidence(store);
        require(summary.length() < 100 && !summary.contains("private"));
        return summary;
    }

    private void record(String path, boolean direct, boolean failed) {
        boolean head = path.equals("/status");
        String body = switch (path) {
            case "/" -> "Synthetic laboratory\n\nLocal fixture is ready.\nOnly disposable sample data is available.\n";
            case "/catalog" -> "Synthetic catalog\n\nA-01    Notebook     12 units\nB-02    Pencil       24 units\nC-03    Folder       18 units\n";
            case "/large" -> "x".repeat(8192);
            case "/status" -> "Synthetic status\nReady\n";
            default -> throw new AssertionError();
        };
        var request = new HttpMessage(ascii((head ? "HEAD " : "GET ") + path
                + " HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nConnection: close\r\n\r\n"));
        var response = failed ? null : new HttpMessage(ascii(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + body.length()
                + "\r\nConnection: close\r\n\r\n" + (head ? "" : body)));
        require(store.publish("private-gate", "private-session", 1,
                direct ? V1_REPEATER : V1_PROXY, failed ? TRANSPORT_ERROR : COMPLETE,
                direct ? 0 : 48172, HttpService.parse("https://127.0.0.1:48171"),
                request, response, "private-detail").published());
        System.out.println("ROW " + snapshot());
    }

    private void run(boolean trust) {
        record("/", false, false);
        record("/status", false, false);
        record("/catalog", false, false);
        record("/catalog", true, false);
        require(snapshot().startsWith("4:0:4:905:"));
        if (trust) {
            record("/catalog", true, true);
            record("/catalog", false, false);
            record("/catalog", true, true);
            record("/catalog", true, false);
            require(snapshot().startsWith("8:0:8:1561:"));
            System.out.println("PASS trust-history");
        } else {
            for (int i = 0; i < 14; i++) record("/", false, false);
            require(snapshot().startsWith("18:6:12:2784:"));
            for (int i = 0; i < 3; i++) record("/large", false, false);
            String before = snapshot();
            record("/large", false, false);
            require(snapshot().startsWith("22:20:2:16686:"));
            require(!before.substring(before.lastIndexOf(':')).equals(snapshot().substring(snapshot().lastIndexOf(':'))));
            System.out.println("PASS history-eviction");
        }
    }

    public static void main(String[] args) throws InterruptedException {
        joinChecks();
        require(!V1StageB2Controls.isCustodyDisposed(null, null));
        System.out.println("PASS absent-custody");
        new V1StageB2EvidenceTest().run(true);
        new V1StageB2EvidenceTest().run(false);
    }
}
