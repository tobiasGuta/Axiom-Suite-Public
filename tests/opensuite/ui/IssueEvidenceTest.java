package opensuite.ui;

import opensuite.analysis.DefaultPassiveRules;
import opensuite.analysis.PassiveEngine;
import opensuite.analysis.api.*;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.report.Report;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/** Synthetic exchanges only. Verify the claim and the actual rendered evidence separately. */
public final class IssueEvidenceTest {
    private final PassiveRuleRegistry rules = DefaultPassiveRules.createDefaultRegistry();
    private static final HttpService SITE = new HttpService("fixture.example", 443, true);
    private static final String JS = "application/javascript";
    private static final String JSON = "application/json";
    private static final String TEXT = "text/plain";
    private static final String HTML = "text/html";

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static String token(String header, String payload) {
        var b64 = Base64.getUrlEncoder().withoutPadding();
        return b64.encodeToString(bytes(header)) + "." + b64.encodeToString(bytes(payload)) + ".AA";
    }
    private static PassiveContext exchange(String path, String request, String type, String headers, String body) {
        return PassiveContext.of(1, ProvenanceSource.PROXY, SITE.host(), 443, true, true,
                bytes("GET " + path + " HTTP/1.1\r\nHost: " + SITE.host() + "\r\n" + request + "\r\n"),
                bytes("HTTP/1.1 200 OK\r\nContent-Type: " + type + "; charset=UTF-8\r\n" + headers + "\r\n" + body));
    }
    private static PassiveContext body(String type, String text) {
        return exchange("/page", "", type, "", text);
    }
    private List<Finding> check(String id, PassiveContext ctx) {
        return rules.find(id).orElseThrow().analyze(ctx);
    }
    private static LogEntry submit(SuiteContext ctx, PassiveEngine engine, PassiveContext exchange) {
        LogEntry entry = new LogEntry("proxy", SITE, new HttpMessage(exchange.rawRequestBytes()));
        entry.setResponse(new HttpMessage(exchange.rawResponseBytes()));
        ctx.store().add(entry);
        try {
            Expect.isTrue(engine.awaitIdle(5000), "exchange completed");
            Expect.equal(engine.ruleErrorCount(), 0L, "no rule failures");
        } catch (InterruptedException ex) { throw new AssertionError(ex); }
        return entry;
    }

    public void run() {
        Harness.suite("Passive detection precision and evidence");
        Harness.test("Site map respects origin and complete path segments", () -> {
            var node = new SiteTreeData.Node("api", false);
            node.service = new HttpService("unit.example", 443, true);
            node.path = "/api";
            var issue = opensuite.core.Issue.builder("fixture").service(node.service).path("/api/item").build();
            Expect.isTrue(TargetSiteMapView.matchesNode(issue, node), "child");
            node.path = "/ap";
            Expect.isFalse(TargetSiteMapView.matchesNode(issue, node), "partial segment");
            node.path = "/api";
            node.service = new HttpService("unit.example", 443, false);
            Expect.isFalse(TargetSiteMapView.matchesNode(issue, node), "scheme");
            node.service = new HttpService("unit.example", 8443, true);
            Expect.isFalse(TargetSiteMapView.matchesNode(issue, node), "port");
        });
        rules.applyProfile(opensuite.analysis.PassiveProfile.PENTEST);
        Harness.test("Authority labels require a complete host across HTML and JS", () -> {
            for (String host : List.of("docs.corp.example", "a.corporate.example", "a.internal-news.example",
                    "a.localize.example", "a.s3.amazonaws.com.example", "a.blob.core.windows.net.example",
                    "a.firebaseio.com.example", "service.internal@www.example")) {
                String text = "let href='https://" + host + "/article'";
                for (var x : List.of(body(JS, text), body(HTML, "<script>" + text + "</script>")))
                    Expect.isTrue(check("AX-SIGNAL-JS-001", x).isEmpty(), host);
            }
            var positives = check("AX-SIGNAL-JS-001", body(JS, "['https://unit.internal:8080/x','https://files.s3.amazonaws.com/logo']"));
            Expect.equal(positives.size(), 2, "independent reference kinds");
            Expect.isTrue(positives.stream().allMatch(x -> x.severity() == FindingSeverity.INFO), "informational");
        });
        Harness.test("Inert script examples and read-only expressions are not executable evidence", () -> {
            for (var x : List.of(body(JS, "// window.addEventListener('message', fn)"),
                    body(JS, "const note='//# sourceMappingURL=sample.map';"),
                    body(JS, "function len(){return box.innerHTML.length} function other(){return location.hash}"),
                    body(HTML, "<script type='application/json'>{\"text\":\"window.addEventListener('message',fn)\"}</script>")))
                Expect.isTrue(check("AX-SIGNAL-JS-001", x).isEmpty(), "inert example");
        });
        Harness.test("Only exact top-level JSON members determine token findings", () -> {
            String h = "{\"alg\":\"RS256\"}";
            for (String json : List.of("{\"sub\":", "{\"\\u0065xp\":1234}", "{\"exp\":12}", "{\"exp\":1,\"exp\":2}"))
                Expect.isTrue(check("AX-SIGNAL-JWT-001", body(TEXT, token(h, json))).isEmpty(), json);
            String nested = token("{\"alg\":\"RS256\",\"other\":{\"alg\":\"none\"}}", "{\"exp\":12}");
            Expect.isTrue(check("AX-PASSIVE-AUTH-002", exchange("/", "Authorization: Bearer " + nested + "\r\n",
                    TEXT, "", "")).isEmpty(), "nested algorithm");
            String actual = token(h, "{\"meta\":{\"exp\":1}}");
            var c = exchange("/", "", TEXT, "Set-Cookie: theme=light\r\nSet-Cookie: pref=" + actual + "; Secure\r\n", "");
            var f = check("AX-SIGNAL-JWT-001", c).getFirst();
            var ev = f.evidence();
            Expect.equal(c.responseHeaderText().substring(ev.startOffset(), ev.endOffset()), actual, "second cookie token");
            Expect.isFalse(ev.snippet().contains(actual), "masked display");
            Expect.equal(f.confidence(), FindingConfidence.TENTATIVE, "no assertion of indefinite validity");
        });
        Harness.test("Ambiguous CORS fields cannot establish credentialed browser access", () -> {
            String origin = "Access-Control-Allow-Origin: null\r\n";
            String yes = "Access-Control-Allow-Credentials: true\r\n";
            for (String headers : List.of(origin + yes.toUpperCase(), origin.toUpperCase() + yes,
                    origin + yes + origin, origin + yes + "Access-Control-Allow-Credentials: false\r\n"))
                Expect.isTrue(check("AX-PASSIVE-CORS-002", exchange("/", "", TEXT, headers, "")).isEmpty(), headers);
        });
        Harness.test("Document shape distinguishes examples from exposed documents", () -> {
            List<PassiveContext> examples = List.of(body(JSON, "{\"__schema\":{},\"other\":{\"queryType\":\"simple\"}}"),
                    body(JSON, "{\"libraries\":{\"openapi\":\"3.1.0\"}}"),
                    body(HTML, "<pre>Example:\nref: refs/heads/main\n</pre>"),
                    body(TEXT, "DB_PASSWORD=$" + "{DB_PASSWORD}"),
                    body(JSON, "{\"_links\":{\"self\":{\"href\":\"/profile\"}},\"health\":\"ok\"}"),
                    body(HTML, "<title>Index of /recipes</title><h1>Cookbook</h1>"));
            for (int k = 0; k < examples.size(); k++)
                Expect.isTrue(check("AX-RULE-EXP-00" + (k + 1), examples.get(k)).isEmpty(), "shape " + k);
            Expect.isTrue(check("AX-PASSIVE-SEC-001", body(TEXT, "Example: -----BEGIN PRIVATE KEY-----")).isEmpty(), "delimiter alone");
        });
        Harness.test("Parameter substrings and cache status hostnames do not establish a match", () -> {
            var x = exchange("/?response_type=notoken&viewstate=example", "Cookie: session=demo\r\n", TEXT,
                    "X-Cache: MISS from white-cache\r\n", "hello");
            for (String id : List.of("AX-SIGNAL-OAUTH-001","AX-SIGNAL-HUNT-006","AX-SIGNAL-CACHE-001"))
                Expect.isTrue(check(id, x).isEmpty(), id);
        });
        Harness.test("Dismissal stays with the original reference and survives exact repetition", () -> {
            SuiteContext ctx = new SuiteContext();
            try (var engine = new PassiveEngine(ctx, rules)) {
                var first = body(JS, "const a='https://a.internal/x';");
                submit(ctx, engine, first);
                ctx.updateIssuesTriage(ctx.issues(), TriageState.FALSE_POSITIVE);
                submit(ctx, engine, first);
                submit(ctx, engine, body(JS, "const b='https://b.internal/y';"));
                Expect.equal(ctx.issues().size(), 2, "different host at the same path");
                var options = new Report.Options();
                Expect.isTrue(Report.chosen(ctx.issues(), options).isEmpty(), "inventory excluded by default");
                options.includeInventory = true;
                var visible = Report.chosen(ctx.issues(), options);
                Expect.equal(visible.size(), 1, "only the first was dismissed");
                Expect.isTrue(visible.getFirst().evidence().contains("b.internal"), "new reference is visible");
            }
        });
        Harness.test("A late match resolves only against the same live version of the analyzed exchange", () -> {
            SuiteContext ctx = new SuiteContext();
            try (var engine = new PassiveEngine(ctx, rules)) {
                var entry = submit(ctx, engine, body(JS, " ".repeat(70000) + "'https://service.internal/view'"));
                var i = ctx.issues().getFirst();
                Expect.equal(i.response().body().length, 65536, "snapshot remains bounded");
                Expect.isTrue(i.evidenceRange(i.response(), false) == null, "no invented range");
                Expect.notNull(i.evidenceRange(i.evidenceSource().get(), false), "live fallback");
                entry.setResponse(new HttpMessage(bytes("HTTP/1.1 200 OK\r\n\r\nnew")));
                Expect.isTrue(i.evidenceSource().get() == null, "changed source rejected");
            }
        });
        Harness.test("Default reports omit wire data, raw opt-in marks exact bytes only", () -> {
            SuiteContext ctx = new SuiteContext();
            try (var engine = new PassiveEngine(ctx, rules)) {
                submit(ctx, engine, exchange("/", "Cookie: secret=QA_COOKIE_VALUE\r\n", TEXT, "",
                        "Help: [REDACTED]\nDB_PASSWORD=QA_SAMPLE_VALUE\n" + "z".repeat(1400)));
                var opts = new Report.Options();
                var all = ctx.issues();
                Expect.equal(all.size(), 1, "positive control");
                String combined = Report.html(all, opts) + Report.xml(all, opts);
                Expect.isFalse(combined.contains("QA_SAMPLE_VALUE") || combined.contains("QA_COOKIE_VALUE")
                        || combined.contains("<requestresponse>"), "location only by default");
                opts.includeInventory = true;
                opts.responses = Report.Messages.EXTRACT;
                String rendered = Report.html(all, opts);
                Expect.isTrue(rendered.contains("<mark>DB_PASSWORD=QA_SAMPLE_VALUE</mark>"), "explicit extract");
                Expect.isFalse(rendered.contains("<mark>[REDACTED]</mark>"), "no fabricated evidence");
                Expect.isFalse(Report.xml(all, opts).contains("<request base64="), "request stays private");
            }
        });
        Harness.test("Swing selects the recorded occurrence in UTF-8 and clears stale highlights", () -> {
            SuiteContext ctx = new SuiteContext();
            try (var engine = new PassiveEngine(ctx, rules)) {
                String url = "https://service.internal/home";
                submit(ctx, engine, exchange("/", "Referer: " + url + "\r\n", HTML, "",
                        "<p>café " + url + "</p><script>let u='" + url + "';</script>"));
                Issue i = ctx.issues().getFirst();
                SwingUtilities.invokeAndWait(() -> {
                    MessageEditor req = new MessageEditor(null, HttpEditor.REQUEST, false);
                    MessageEditor resp = new MessageEditor(null, HttpEditor.RESPONSE, false);
                    req.setMessage(SITE, i.request());
                    resp.setMessage(SITE, i.response());
                    IssueMenu.markEvidence(i, req, resp);
                    for (MessageEditor editor : List.of(req, resp)) {
                        var views = editor.viewsPane();
                        views.setSelectedIndex(views.indexOfTab("Raw"));
                        var a = editor.rawArea();
                        var spans = java.util.Arrays.stream(a.getHighlighter().getHighlights())
                                .filter(h -> h.getEndOffset() > h.getStartOffset()).toList();
                        Expect.equal(spans.size(), editor == req ? 0 : 1, "one correct side");
                        if (editor == resp) Expect.equal(spans.getFirst().getStartOffset(), a.getText().lastIndexOf(url), "exact second occurrence");
                    }
                });
            } catch (Exception e) { throw new AssertionError(e.getCause() == null ? e : e.getCause()); }
        });
    }
}
