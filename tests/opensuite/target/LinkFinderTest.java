package opensuite.target;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.SwingUtilities;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

/** Tests the link extraction behind the live passive crawl. */
public final class LinkFinderTest {

    public void run() {
        Harness.suite("link finder");

        Harness.test("href, src and action values are resolved against the page", () -> {
            List<String> l = LinkFinder.links("http://example.com/a/page.html",
                    "<a href=\"/x\">x</a><img src='img/y.png'><form action=../post><script src=//cdn.example.net/s.js></script>");
            Expect.equal(l, List.of("http://example.com/x", "http://example.com/a/img/y.png",
                    "http://example.com/post", "http://cdn.example.net/s.js"), "resolved links in document order");
        });

        Harness.test("fragments are dropped and repeats collapse", () -> {
            List<String> l = LinkFinder.links("https://example.com/", "<a href='/a#top'></a><a href=\"/a\"></a><a href='#here'></a>");
            Expect.equal(l, List.of("https://example.com/a"), "one link");
        });

        Harness.test("non-web schemes are ignored", () -> {
            List<String> l = LinkFinder.links("http://example.com/",
                    "<a href='javascript:void(0)'></a><a href='mailto:a@example.com'></a><img src='data:image/png;base64,AAAA'><a href='ftp://example.com/f'></a>");
            Expect.isTrue(l.isEmpty(), "nothing kept");
        });

        Harness.test("queries are kept, entities decoded and default ports omitted", () -> {
            List<String> l = LinkFinder.links("http://example.com:80/", "<a href='/s?q=1&amp;id=2'></a><a href='http://EXAMPLE.com:8080/z'></a>");
            Expect.equal(l, List.of("http://example.com/s?q=1&id=2", "http://example.com:8080/z"), "normalised");
        });

        Harness.test("a link that is only a query keeps the page's path", () -> {
            List<String> l = LinkFinder.links("http://example.com/products", "<a href=\"?page=2\">2</a>");
            Expect.equal(l, List.of("http://example.com/products?page=2"), "the page's path with the new query");
            List<String> q = LinkFinder.links("http://example.com/products?sort=asc", "<a href='?page=3'>3</a>");
            Expect.equal(q, List.of("http://example.com/products?page=3"), "the page's own query is replaced");
        });

        Harness.test("a query-only reference resolves as RFC 3986 section 5.4.1 gives it", () -> {
            URI base = URI.create("http://a/b/c/d;p?q");
            Expect.equal(LinkFinder.resolve(base, "?y"), "http://a/b/c/d;p?y", "?y");
            Expect.equal(LinkFinder.resolve(base, "g?y"), "http://a/b/c/g?y", "g?y");
        });

        Harness.test("an attribute name inside another word is not a link", () -> {
            List<String> l = LinkFinder.links("http://example.com/", "<div data-nosrc=\"/no\" xhref='/no2'><a href='/yes'></a></div>");
            Expect.equal(l, List.of("http://example.com/yes"), "only the real attribute");
        });

        Harness.test("pathOn gives the path only for the same origin", () -> {
            Expect.equal(LinkFinder.pathOn("http://example.com", "http://example.com/a?b=1"), "/a?b=1", "same site");
            Expect.equal(LinkFinder.pathOn("http://example.com", "http://example.com.evil.net/a"), null, "prefix of another host");
            Expect.equal(LinkFinder.pathOn("http://example.com", "https://example.com/a"), null, "other scheme");
            Expect.equal(LinkFinder.pathOn("http://example.com", "http://example.com:8080/a"), null, "other port");
        });

        Harness.test("a link broken over two lines is still one link", () -> {
            List<String> l = LinkFinder.links("http://example.com/products",
                    "<a href=\"/offers/spring\n?page=2\">x</a><a href='/a\t/b'>y</a>");
            Expect.equal(l, List.of("http://example.com/offers/spring?page=2", "http://example.com/a/b"),
                    "the line break and the tab are not part of either URL");
        });

        Harness.test("bad input gives no links", () -> {
            Expect.isTrue(LinkFinder.links(null, "<a href='/x'>").isEmpty(), "no base");
            Expect.isTrue(LinkFinder.links("http://example.com/", null).isEmpty(), "no body");
            Expect.isTrue(LinkFinder.links("http://example.com/", "<a href='http://[bad'>").isEmpty(), "unparseable");
        });

        Harness.test("jsEndpoints extracts API routes and source maps while filtering noise", () -> {
            String js = """
                    const a = "/rest/products/search";
                    const b = '/api/Users/';
                    const c = "./profile/image/file";
                    const d = `${this.hostServer}/rest/orders/search?q=${t}`;
                    const img = "/assets/logo.png";
                    const css = "/styles/main.css";
                    const nm = "./node_modules/pkg/index.js";
                    const tmpl = `/api/items/${id}`;
                    const nonRoute1 = `Hello ${user}`;
                    const nonRoute2 = `${a} + ${b}`;
                    const sp = "/not a route";
                    const tiny = "/a";
                    const comment = "//not-a-route";
                    const nums = "/2026/01/02";
                    //# sourceMappingURL=main.js.map
                    """;
            List<String> eps = LinkFinder.jsEndpoints("http://example.com/app/main.js", js);
            Expect.isTrue(eps.contains("http://example.com/app/main.js.map"), "sourceMappingURL extracted");
            Expect.isTrue(eps.contains("http://example.com/rest/products/search"), "/rest route extracted");
            Expect.isTrue(eps.contains("http://example.com/api/Users/"), "/api route extracted");
            Expect.isTrue(eps.contains("http://example.com/app/profile/image/file"), "relative route resolved");
            Expect.isTrue(eps.contains("http://example.com/rest/orders/search"), "template route with leading host expr extracted");
            Expect.isTrue(eps.contains("http://example.com/api/items/"), "template route prefix extracted");
            Expect.isFalse(eps.stream().anyMatch(u -> u.endsWith(".png") || u.endsWith(".css")), "static media/css ignored");
            Expect.isFalse(eps.stream().anyMatch(u -> u.contains("node_modules")), "node_modules ignored");
            Expect.isFalse(eps.stream().anyMatch(u -> u.contains("${") || u.contains("Hello") || u.contains("+")),
                    "non-route template expressions ignored");
            Expect.isFalse(eps.stream().anyMatch(u -> u.contains("2026/01")), "numeric-only path ignored");
            Expect.isFalse(eps.stream().anyMatch(u -> u.endsWith("/a")), "tiny single-segment path ignored");
            Expect.isTrue(LinkFinder.jsEndpoints(null, js).isEmpty(), "null base yields empty");
            Expect.isTrue(LinkFinder.jsEndpoints("http://example.com/", null).isEmpty(), "null js yields empty");
        });

        Harness.test("TargetTool passive crawl decodes >600 KiB gzipped JS bundles and adds endpoints to Site Map", () -> {
            PassiveCrawl.reset();
            PassiveCrawl.setEnabled(true);
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            try {
                target.init(ctx);
                StringBuilder sb = new StringBuilder(700 * 1024);
                sb.append("/* ");
                while (sb.length() < 650 * 1024) {
                    sb.append("0123456789abcdef");
                }
                sb.append(" */\n");
                sb.append("this.http.get(`${this.hostServer}/rest/secret-endpoint?q=${t}`);\n");
                sb.append("const p = '/api/hidden-admin';\n");

                ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
                try (GZIPOutputStream gz = new GZIPOutputStream(gzOut)) {
                    gz.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
                byte[] gzBytes = gzOut.toByteArray();

                HttpService svc = new HttpService("spa.example", 80, false);
                HttpMessage req = new HttpMessage(Bytes.bytes("GET /main.js HTTP/1.1\r\nHost: spa.example\r\n\r\n"));
                byte[] head = Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=UTF-8\r\n"
                        + "Content-Encoding: gzip\r\nContent-Length: " + gzBytes.length + "\r\n\r\n");
                byte[] rawResp = new byte[head.length + gzBytes.length];
                System.arraycopy(head, 0, rawResp, 0, head.length);
                System.arraycopy(gzBytes, 0, rawResp, head.length, gzBytes.length);

                LogEntry entry = new LogEntry("proxy", svc, req);
                entry.setResponse(new HttpMessage(rawResp));
                ctx.siteMapChanged(entry);

                long deadline = System.currentTimeMillis() + 10_000L;
                while (System.currentTimeMillis() < deadline) {
                    SwingUtilities.invokeAndWait(() -> {});
                    if (target.isCrawlIdle()) break;
                    Thread.sleep(25);
                }
                SwingUtilities.invokeAndWait(() -> {});

                Set<String> urls = new LinkedHashSet<>();
                for (SiteMap.Node hn : target.siteMap().root().children.values()) {
                    for (LogEntry le : hn.entries()) {
                        urls.add(le.url());
                    }
                }
                Expect.isTrue(urls.contains("http://spa.example/rest/secret-endpoint"),
                        "siteMap contains template route from >600 KiB gzipped JS: " + urls);
                Expect.isTrue(urls.contains("http://spa.example/api/hidden-admin"),
                        "siteMap contains quoted route from >600 KiB gzipped JS: " + urls);
            } catch (Exception ex) {
                throw new AssertionError(ex);
            } finally {
                target.shutdown();
                PassiveCrawl.reset();
            }
        });

        Harness.test("TargetTool passive crawl mines uncompressed 1.2 MiB JS bundle into Site Map", () -> {
            PassiveCrawl.reset();
            PassiveCrawl.setEnabled(true);
            SuiteContext ctx = new SuiteContext();
            TargetTool target = new TargetTool();
            try {
                target.init(ctx);
                StringBuilder sb = new StringBuilder(1280 * 1024);
                sb.append("/* ");
                while (sb.length() < 1200 * 1024) {
                    sb.append("0123456789abcdef");
                }
                sb.append(" */\n");
                sb.append("const r = '/api/large-bundle-route';\n");
                sb.append("this.http.get(`${this.hostServer}/rest/large-template-route?q=${t}`);\n");

                byte[] jsBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
                HttpService svc = new HttpService("spa.example", 80, false);
                HttpMessage req = new HttpMessage(Bytes.bytes("GET /main.js HTTP/1.1\r\nHost: spa.example\r\n\r\n"));
                byte[] head = Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=UTF-8\r\n"
                        + "Content-Length: " + jsBytes.length + "\r\n\r\n");
                byte[] rawResp = new byte[head.length + jsBytes.length];
                System.arraycopy(head, 0, rawResp, 0, head.length);
                System.arraycopy(jsBytes, 0, rawResp, head.length, jsBytes.length);

                LogEntry entry = new LogEntry("proxy", svc, req);
                entry.setResponse(new HttpMessage(rawResp));
                ctx.siteMapChanged(entry);

                long deadline = System.currentTimeMillis() + 10_000L;
                while (System.currentTimeMillis() < deadline) {
                    SwingUtilities.invokeAndWait(() -> {});
                    if (target.isCrawlIdle()) break;
                    Thread.sleep(25);
                }
                SwingUtilities.invokeAndWait(() -> {});

                Set<String> urls = new LinkedHashSet<>();
                for (SiteMap.Node hn : target.siteMap().root().children.values()) {
                    for (LogEntry le : hn.entries()) {
                        urls.add(le.url());
                    }
                }
                Expect.isTrue(urls.contains("http://spa.example/api/large-bundle-route"),
                        "siteMap contains route from 1.2 MiB uncompressed JS: " + urls);
                Expect.isTrue(urls.contains("http://spa.example/rest/large-template-route"),
                        "siteMap contains template route from 1.2 MiB uncompressed JS: " + urls);
            } catch (Exception ex) {
                throw new AssertionError(ex);
            } finally {
                target.shutdown();
                PassiveCrawl.reset();
            }
        });
    }
}
