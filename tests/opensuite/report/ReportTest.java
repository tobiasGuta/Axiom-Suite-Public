package opensuite.report;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.List;
import java.util.Set;

/** The report: what is included, how messages are cut down, and what is marked. */
public final class ReportTest {
    private static Issue issue(String title, Issue.Severity s, String path, String evidence) {
        String body = "x".repeat(2000) + " before " + evidence + " after " + "y".repeat(2000);
        return Issue.builder(title).severity(s).certain().service(HttpService.parse("http://app.example/")).path(path)
                .detail("Detail of " + title).background("Background of " + title).remediation("Fix " + title)
                .references("https://example.org/ref").cwe(79).tags("OWASP_2021_A03").evidence(evidence)
                .request(new HttpMessage(Bytes.bytes("GET " + path + " HTTP/1.1\r\nHost: app.example\r\n\r\n")))
                .response(new HttpMessage(Bytes.bytes("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + body))).build();
    }

    public void run() {
        Harness.suite("report");
        Harness.test("review export keeps confirmed findings and explicitly selected groups", () -> {
            Issue confirmed = issue("Confirmed case", Issue.Severity.LOW, "/a", "a");
            confirmed.setTriageState("CONFIRMED");
            Issue open = issue("Unverified case", Issue.Severity.LOW, "/b", "b");
            Issue lead = issue("Lead case", Issue.Severity.LOW, "/c", "c");
            Issue inventory = issue("Observation", Issue.Severity.LOW, "/d", "d");
            Issue hygiene = issue("Hardening", Issue.Severity.LOW, "/e", "e");
            lead.setKind("LEAD");
            inventory.setKind("INVENTORY");
            hygiene.setKind("HYGIENE");
            var all = List.of(open, confirmed, lead, inventory, hygiene);
            var options = new Report.Options();
            options.includeOpen = false;
            Expect.equal(Report.chosen(all, options), List.of(confirmed), "confirmed only");
            for (String data : List.of(Report.xml(all, options), Report.html(all, options))) {
                Expect.isTrue(data.contains(confirmed.title()), "confirmed present");
                for (var other : List.of(open, lead, inventory, hygiene))
                    Expect.isFalse(data.contains(other.title()), "omitted " + other.title());
            }
            options.includeLeads = true;
            Expect.equal(Report.chosen(all, options).size(), 2, "include leads");
            options.includeInventory = options.includeHygiene = options.includeOpen = true;
            Expect.equal(Report.chosen(all, options).size(), all.size(), "all groups");
        });

        Harness.test("it has a summary, contents, and each issue with its parts", () -> {
            Report.Options extract = new Report.Options();
            extract.requests = Report.Messages.FULL;
            extract.responses = Report.Messages.EXTRACT;
            Issue selected = issue("SQL injection", Issue.Severity.HIGH, "/a", "syntax error");
            int offset = selected.response().bodyOffset() + selected.response().bodyText().indexOf("syntax error");
            selected.initializeManual(Issue.Review.EMPTY, false, offset, offset + "syntax error".length());
            String html = Report.html(List.of(selected,
                    issue("SQL injection", Issue.Severity.HIGH, "/b", "syntax error"),
                    issue("Cookie without flag", Issue.Severity.LOW, "/", "Set-Cookie")), extract);
            for (String part : new String[]{">Summary<", ">Contents<", "1. SQL injection", "There are 2 instances of this issue", "Issue background",
                    "Issue remediation", "References", "Vulnerability classifications", "CWE-79: Improper", "OWASP Top 10 A03:2021 Injection",
                    ">Issue detail<", ">Request<", ">Response<", "<mark>syntax error</mark>", "...[SNIP]..."}) {
                Expect.isTrue(html.contains(part), "the report has: " + part);
            }
            Expect.isTrue(!html.contains("x".repeat(600)), "the relevant extract leaves most of a long body out");
            Expect.isTrue(!html.contains("src=\"http") && !html.contains("<script"), "one self-contained file");
        });

        Harness.test("missing ranges never export a fallback header and paths are safe in every grouping", () -> {
            var request = new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nX-Pad: " + "a".repeat(140)
                    + "\r\nCookie: sample=AFTER_LIMIT\r\n\r\n"));
            Issue i = Issue.builder("Manual").service(HttpService.parse("http://app.example/"))
                    .path("/safe?token=QUERY_MARKER#FRAGMENT_MARKER").request(request).low().certain().build();
            i.initializeManual(Issue.Review.EMPTY, true, -1, -1);
            i.addLocation("/other?value=OTHER_MARKER", "");
            var o = new Report.Options();
            o.requests = Report.Messages.EXTRACT;
            o.requestLimit = 100;
            o.base64 = false;
            for (var group : Report.Organise.values()) {
                o.organise = group;
                String data = Report.html(List.of(i), o) + Report.xml(List.of(i), o);
                Expect.isTrue(data.contains("/safe") && !data.contains("_MARKER"), "redacted path in " + group);
                Expect.isFalse(data.contains("AFTER_LIMIT") || data.contains("X-Pad"), "no extract without coordinates");
            }
            Expect.isTrue(Report.previewBytes(i, true, o.requests, 100).contains("omitted"), "preview explains omission");
        });

        Harness.test("raw selections respect the same byte budget in HTML and XML on both sides", () -> {
            for (boolean request : List.of(true, false)) {
                String prefix = (request ? "GET / HTTP/1.1" : "HTTP/1.1 200 OK") + "\r\nX-Pad: " + "x".repeat(300);
                String wire = prefix + "MARK" + "y".repeat(300) + "\r\n\r\n";
                var m = new HttpMessage(Bytes.bytes(wire));
                var i = Issue.builder("Header selection").request(m).response(m).low().certain().build();
                i.initializeManual(Issue.Review.EMPTY, request, prefix.length(), prefix.length() + 4);
                for (int limit : new int[]{2, 4, 100, 500}) {
                    var o = new Report.Options();
                    o.requests = o.responses = Report.Messages.EXTRACT;
                    o.requestLimit = o.responseLimit = limit;
                    String html = Report.html(List.of(i), o);
                    String xml = Report.xml(List.of(i), o);
                    var tag = java.util.regex.Pattern.compile("<(request|response) base64=\"true\">([^<]+)").matcher(xml);
                    Expect.isTrue(tag.find(), "extract present");
                    Expect.equal(tag.group(1), request ? "request" : "response", "side");
                    String bytes = Bytes.str(java.util.Base64.getDecoder().decode(tag.group(2)));
                    Expect.isTrue(bytes.length() <= limit && !tag.find(), "only the selected side within budget");
                    String snippet = html.substring(html.indexOf("<pre>") + 5, html.indexOf("</pre>"))
                            .replaceAll("(?s)<span class=\"snip\">.*?</span>|</?mark>", "");
                    Expect.equal(snippet, bytes, "same selected bytes");
                    Expect.equal(html.contains("<mark>MARK</mark>"), limit >= 4, "highlight only the whole range");
                }
            }
        });

        Harness.test("the choices decide what is left out", () -> {
            Issue real = issue("SQL injection", Issue.Severity.HIGH, "/a", "syntax error");
            Issue wrong = issue("Cookie without flag", Issue.Severity.LOW, "/", "Set-Cookie");
            wrong.setFalsePositive(true);
            Report.Options o = new Report.Options();
            Expect.equal(Report.chosen(List.of(real, wrong), o).size(), 1, "false positives are left out unless asked for");
            o.falsePositives = true;
            Expect.equal(Report.chosen(List.of(real, wrong), o).size(), 2, "and included when asked for");
            o.types = Set.of("Cookie without flag");
            Expect.equal(Report.chosen(List.of(real, wrong), o).size(), 1, "an unticked type is left out");
            o = new Report.Options();
            o.background = false; o.classifications = false; o.requests = Report.Messages.NONE; o.responses = Report.Messages.FULL; o.responseLimit = 100;
            String html = Report.html(List.of(real), o);
            Expect.isTrue(!html.contains("Issue background") && !html.contains("Vulnerability classifications") && !html.contains(">Request<"), "unticked parts are gone");
            Expect.isTrue(html.contains(">Response<") && !html.contains("x".repeat(200)), "the response is cut at the limit");
        });

        Harness.test("a finding from a custom check says so, in the report and its XML", () -> {
            Issue i = Issue.builder("Leaked key").severity(Issue.Severity.HIGH).certain().service(HttpService.parse("http://app.example/"))
                    .path("/a").detail("d").check("Leaked AWS key").build();
            Report.Options o = new Report.Options();
            Expect.isTrue(Report.html(List.of(i), o).contains("Raised by"), "the report has the row");
            Expect.isTrue(Report.html(List.of(i), o).contains("custom check Leaked AWS key"), "and the name");
            Expect.isTrue(Report.xml(List.of(i), o).contains("<raisedBy>custom check Leaked AWS key</raisedBy>"), "the XML has it");
            Issue plain = issue("SQL injection", Issue.Severity.HIGH, "/a", "x");
            Expect.isFalse(Report.html(List.of(plain), o).contains("Raised by"), "none for a built-in finding");
        });

        Harness.test("issue data as XML carries the messages, Base64-encoded when asked", () -> {
            Report.Options o = new Report.Options();
            o.requests = o.responses = Report.Messages.FULL;
            String xml = Report.xml(List.of(issue("SQL injection", Issue.Severity.HIGH, "/a", "syntax error")), o);
            Expect.isTrue(xml.contains("<name>SQL injection</name>") && xml.contains("<request base64=\"true\">R0VUIC9h"), "encoded request");
            o.base64 = false;
            Expect.isTrue(Report.xml(List.of(issue("x", Issue.Severity.LOW, "/a", "e")), o).contains("<request base64=\"false\">GET /a HTTP/1.1"), "plain request");
        });
    }
}
