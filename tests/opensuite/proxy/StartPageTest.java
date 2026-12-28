package opensuite.proxy;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Unbuilt;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class StartPageTest {
    private static StartPage.Page get(String path) {
        try {
            return StartPage.page(path);
        } catch (IOException e) {
            throw new AssertionError("Cannot serve " + path, e);
        }
    }

    public void run() {
        Harness.suite("start page");
        Harness.test("browser routes project actions to Axiom and credits to the bundled handbook", () -> {
            String html = new String(get("/").body(), StandardCharsets.UTF_8);
            Expect.isTrue(html.contains("<title>Axiom Suite</title>") && html.contains("<h1>"), "brand");
            Expect.isFalse(html.contains("{{") || html.contains(Unbuilt.UPSTREAM_URL), "no stray template or upstream link");
            for (String target : new String[]{Unbuilt.sourceUrl(), Unbuilt.PROJECT_URL + "/issues",
                    Unbuilt.PROJECT_URL + "/releases", "/docs/", "/docs/#guide-getting-started",
                    "/docs/#guide-origins", "/cert/download", "/cert/pem"}) {
                Expect.isTrue(html.contains("href=\"" + target + "\""), "destination " + target);
            }
            Expect.isTrue(html.contains("Open Suite") && html.contains("GNU AGPL") && html.contains("without warranty"),
                    "retain attribution and license");
            Expect.isFalse(html.contains("src=\"http") || html.contains("url(http") || html.contains("<script"),
                    "no remote assets or scripts");
        });

        Harness.test("the local guide and artwork ship with the browser home", () -> {
            String docs = new String(get("/docs/").body(), StandardCharsets.UTF_8);
            Expect.isTrue(docs.contains("id=\"guide-getting-started\"") && docs.contains("id=\"guide-origins\""),
                    "handbook anchors");
            Expect.isTrue(docs.contains(Unbuilt.UPSTREAM_URL), "project history credits Open Suite");
            Expect.isTrue(get("/docs").headers().contains("cache-control: no-store"), "no stale local page");
            for (String path : new String[]{"/prism.png", "/favicon.ico"}) {
                StartPage.Page page = get(path);
                Expect.isTrue(page.type().equals("image/png") && page.body()[0] == (byte) 0x89, "PNG " + path);
            }
        });
    }
}
