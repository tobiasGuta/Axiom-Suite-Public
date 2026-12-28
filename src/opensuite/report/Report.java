package opensuite.report;

import opensuite.core.Classifications;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The issue report: a summary table of severity against confidence, a bar
 * chart, a table of contents, then every issue with what was chosen of its
 * background, remediation, references, classifications, and its requests and
 * responses with the relevant part marked. One self-contained HTML file.
 */
public final class Report {
    private Report() {}

    public enum Messages { NONE, EVIDENCE, EXTRACT, FULL }
    public enum Organise { BY_TYPE, BY_SEVERITY, BY_SITE }

    /** Everything the report wizard lets the user choose. */
    public static final class Options {
        public boolean html = true;
        public boolean base64 = true;
        public boolean background = true, remediation = true, references = true, detail = true, classifications = true;
        public Messages requests = Messages.EVIDENCE, responses = Messages.EVIDENCE;
        public int requestLimit = 0, responseLimit = 0;    // 0: no limit
        public java.util.Set<String> types = null;          // null: every type
        public boolean falsePositives = false;
        public boolean includeOpen = true, includeLeads, includeInventory, includeHygiene;
        public String title = "Axiom Suite Scanner Report";
        public Organise organise = Organise.BY_TYPE;
        public int contentsLevels = 2;
        public boolean summaryTable = true, summaryChart = true;
    }

    /** The issues the options let through, most serious first. */
    public static List<Issue> chosen(List<Issue> issues, Options o) {
        List<Issue> out = new ArrayList<>();
        for (Issue i : issues) {
            if (i.isDismissed() && !o.falsePositives) continue;
            if (i.isExchangeBookmark()) continue;
            if (i.isInventory() && !o.includeInventory) continue;
            if (i.isHygiene() && !o.includeHygiene) continue;
            if (i.isLead() && !o.includeLeads) continue;
            if ("FINDING".equals(i.kind()) && !i.isDismissed() && !o.includeOpen
                    && !"CONFIRMED".equals(i.triageState())) continue;
            if (o.types != null && !o.types.contains(i.title())) continue;
            out.add(i);
        }
        out.sort(java.util.Comparator.comparingInt(Report::order).thenComparing(Issue::title));
        return out;
    }

    private static int order(Issue i) { return i.isDismissed() ? 99 : i.severity().ordinal() * 3 + i.confidence().ordinal(); }

    private static final String[] SEV = {"High", "Medium", "Low", "Information", "False positive", "Suppressed"};
    private static final String[] SEV_COLOUR = {"#D51F3D", "#FF6633", "#26649D", "#B0AFAF", "#C9CDD2", "#B8BEC6"};
    private static final String[] CONF = {"Certain", "Firm", "Tentative"};

    private static int sevIndex(Issue i) {
        if (i.falsePositive()) return 4;
        if ("SUPPRESSED".equals(i.triageState())) return 5;
        return i.severity().ordinal();
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    /** esc() for XML 1.0 output: also drops characters the format forbids (C0 controls other than tab, CR, LF; U+FFFE/U+FFFF; unpaired surrogates). */
    static String xmlEsc(String s) { return stripInvalidXml(esc(s)); }

    static String stripInvalidXml(String s) {
        StringBuilder b = null;
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            if (Character.isHighSurrogate(c) && k + 1 < s.length() && Character.isLowSurrogate(s.charAt(k + 1))) {
                if (b != null) b.append(c).append(s.charAt(k + 1));
                k++;
                continue;
            }
            boolean ok = c >= 0x20 && !Character.isSurrogate(c) && c != 0xFFFE && c != 0xFFFF || c == '\t' || c == '\n' || c == '\r';
            if (!ok && b == null) b = new StringBuilder(s.length()).append(s, 0, k);
            else if (ok && b != null) b.append(c);
        }
        return b == null ? s : b.toString();
    }

    private static String siteOf(Issue i) { return i.service() != null ? i.service().url() : i.host() == null ? "" : i.host(); }

    /** The top-level heading an issue goes under, by the chosen organisation. */
    private static String groupOf(Issue i, Options o) {
        return switch (o.organise) {
            case BY_TYPE -> i.title();
            case BY_SEVERITY -> SEV[sevIndex(i)];
            case BY_SITE -> siteOf(i);
        };
    }

    static String safePath(Issue issue) {
        return opensuite.analysis.api.EvidenceRef.redactUrl(issue.path());
    }

    private static String entryTitle(Issue i, Options o) {
        String where = siteOf(i) + safePath(i) + (i.param() == null || i.param().isBlank() ? "" : " [" + i.param() + "]");
        return o.organise == Organise.BY_TYPE ? where : i.title() + (o.organise == Organise.BY_SITE ? " " + safePath(i) : " " + where);
    }

    private static final String LOGO = opensuite.ui.AppIcon.inlineMark();

    public static String html(List<Issue> all, Options o) {
        List<Issue> issues = chosen(all, o);
        Map<String, List<Issue>> groups = new LinkedHashMap<>();
        for (Issue i : issues) groups.computeIfAbsent(groupOf(i, o), k -> new ArrayList<>()).add(i);

        StringBuilder b = new StringBuilder(64 * 1024);
        b.append("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<title>").append(esc(o.title)).append("</title>\n<style>\n")
         .append("body{font:14px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c2733;margin:0;background:#fff}\n")
         .append(".page{max-width:1100px;margin:0 auto;padding:10px 40px 60px}\n")
         .append(".top{text-align:center;padding:34px 0 22px;border-bottom:2px solid #26639C}\n")
         .append(".brand{display:inline-flex;align-items:center;gap:10px;font-size:30px;font-weight:700;letter-spacing:-.5px;color:#414143}.brand span{color:#26639C}\n")
         .append(".top h1{margin:14px 0 0;font-size:24px;color:#414143}.top p{margin:6px 0 0;color:#5b6877}\n")
         .append("table.m,table.chart{margin:14px auto}\n")
         .append("h1.s{font-size:22px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid #dde3ea;color:#414143}\n")
         .append("h2{font-size:19px;margin:30px 0 8px}h3{font-size:16px;margin:24px 0 6px}h4{font-size:14px;margin:18px 0 6px;color:#0B0B1E}\n")
         .append("table.m{border-collapse:collapse}table.m th,table.m td{padding:6px 14px;text-align:center;border:1px solid #dde3ea}table.m th{background:#f3f5f8;font-weight:600}\n")
         .append("table.m td.l,table.m th.l{text-align:left}\n")
         .append(".b{display:inline-block;min-width:34px;padding:2px 8px;border-radius:3px;color:#fff;font-weight:600}\n")
         .append(".bar{height:18px;border-radius:2px;display:inline-block;vertical-align:middle}.chart td{padding:4px 10px 4px 0}\n")
         .append("table.k{border-collapse:collapse}table.k td{padding:3px 18px 3px 0;vertical-align:top}table.k td:first-child{color:#5b6877}\n")
         .append("ul.toc{list-style:none;padding-left:0}ul.toc ul{list-style:none;padding-left:22px}ul.toc a{color:#1c2733;text-decoration:none}ul.toc a:hover{text-decoration:underline}\n")
         .append("pre{background:#f6f8fa;border:1px solid #dde3ea;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace}\n")
         .append("mark{background:#FFD9A8;color:inherit;padding:1px 0}.snip{color:#8a94a0}.rule{border-top:1px solid #dde3ea;margin:30px 0 0}\n")
         .append(".nav{font-size:12px;float:right}.nav a{color:#26639C;margin-left:10px}a{color:#215789}\n")
         .append("</style></head><body>\n")
         .append("<div class=\"page\">\n<div class=\"top\"><div class=\"brand\">").append(LOGO).append("<div>Axiom <span>Suite</span></div></div><h1>")
         .append(esc(o.title)).append("</h1><p>Generated ")
         .append(esc(new java.text.SimpleDateFormat("d MMMM yyyy, HH:mm").format(new java.util.Date())))
         .append(" &middot; ").append(issues.size()).append(issues.size() == 1 ? " issue" : " issues").append("</p></div>\n");

        int[][] grid = new int[SEV.length][CONF.length];
        for (Issue i : issues) grid[sevIndex(i)][i.confidence().ordinal()]++;
        int rows = o.falsePositives ? SEV.length : 4;

        if (o.summaryTable || o.summaryChart) b.append("<h1 class=\"s\">Summary</h1>\n");
        if (o.summaryTable) {
            b.append("<p>The table below shows the numbers of issues identified in different categories. Issues are classified ")
             .append("according to severity as High, Medium, Low or Information. This reflects the likely impact of each issue for a ")
             .append("typical organisation. Issues are also classified according to confidence as Certain, Firm or Tentative. This ")
             .append("reflects how reliable the technique was that identified the issue.</p>\n")
             .append("<table class=\"m\"><tr><th></th><th></th><th colspan=\"3\">Confidence</th><th></th></tr>\n")
             .append("<tr><th></th><th></th><th>Certain</th><th>Firm</th><th>Tentative</th><th>Total</th></tr>\n");
            for (int s = 0; s < rows; s++) {
                b.append("<tr>");
                if (s == 0) b.append("<th rowspan=\"").append(rows).append("\">Severity</th>");
                b.append("<th class=\"l\">").append(SEV[s]).append("</th>");
                int total = 0;
                for (int c = 0; c < CONF.length; c++) {
                    total += grid[s][c];
                    b.append("<td><span class=\"b\" style=\"background:").append(SEV_COLOUR[s]).append(";opacity:").append(c == 0 ? "1" : c == 1 ? ".8" : ".6")
                     .append("\">").append(grid[s][c]).append("</span></td>");
                }
                b.append("<td><b>").append(total).append("</b></td></tr>\n");
            }
            b.append("</table>\n");
        }
        if (o.summaryChart) {
            int max = 1;
            int[] totals = new int[SEV.length];
            for (int s = 0; s < rows; s++) { for (int c = 0; c < CONF.length; c++) totals[s] += grid[s][c]; max = Math.max(max, totals[s]); }
            b.append("<p>The chart below shows the aggregated numbers of issues identified in each category. Solid colour bars ")
             .append("represent issues with a confidence level of Certain, and the bars fade as the confidence level falls.</p>\n<table class=\"chart\">\n");
            for (int s = 0; s < rows; s++) {
                b.append("<tr><td>").append(SEV[s]).append("</td><td>");
                for (int c = 0; c < CONF.length; c++) {
                    int w = (int) Math.round(600.0 * grid[s][c] / max);
                    if (w > 0) b.append("<span class=\"bar\" title=\"").append(CONF[c]).append(": ").append(grid[s][c]).append("\" style=\"width:").append(w)
                            .append("px;background:").append(SEV_COLOUR[s]).append(";opacity:").append(c == 0 ? "1" : c == 1 ? ".7" : ".45").append("\"></span>");
                }
                b.append(" ").append(totals[s]).append("</td></tr>\n");
            }
            b.append("</table>\n");
        }

        if (o.contentsLevels > 0) {
            b.append("<h1 class=\"s\">Contents</h1>\n<ul class=\"toc\">\n");
            int g = 0;
            for (Map.Entry<String, List<Issue>> en : groups.entrySet()) {
                g++;
                b.append("<li><a href=\"#g").append(g).append("\">").append(g).append(". ").append(esc(en.getKey())).append("</a>");
                if (o.contentsLevels > 1 && (en.getValue().size() > 1 || o.organise != Organise.BY_TYPE)) {
                    b.append("<ul>");
                    int n = 0;
                    for (Issue i : en.getValue()) {
                        n++;
                        b.append("<li><a href=\"#g").append(g).append("i").append(n).append("\">").append(g).append('.').append(n).append(". ")
                         .append(esc(entryTitle(i, o))).append("</a></li>");
                    }
                    b.append("</ul>");
                }
                b.append("</li>\n");
            }
            b.append("</ul>\n");
        }

        int g = 0;
        for (Map.Entry<String, List<Issue>> en : groups.entrySet()) {
            g++;
            List<Issue> list = en.getValue();
            b.append("<div class=\"rule\"></div>\n<h2 id=\"g").append(g).append("\">").append(g).append(". ").append(esc(en.getKey())).append("</h2>\n");
            boolean byType = o.organise == Organise.BY_TYPE;
            if (byType) {
                if (list.size() > 1) b.append("<p>There are ").append(list.size()).append(" instances of this issue.</p>\n");
                common(b, list.get(0), o);
            }
            int n = 0;
            for (Issue i : list) {
                n++;
                b.append("<h3 id=\"g").append(g).append("i").append(n).append("\"><span class=\"nav\">")
                 .append(n > 1 ? "<a href=\"#g" + g + "i" + (n - 1) + "\">Previous</a>" : "")
                 .append(n < list.size() ? "<a href=\"#g" + g + "i" + (n + 1) + "\">Next</a>" : "")
                 .append("</span>").append(g).append('.').append(n).append(". ").append(esc(entryTitle(i, o))).append("</h3>\n");
                b.append("<h4>Summary</h4>\n<table class=\"k\">")
                 .append("<tr><td>Severity:</td><td><b style=\"color:").append(SEV_COLOUR[sevIndex(i)]).append("\">").append(esc(i.severityLabel())).append("</b></td></tr>")
                 .append("<tr><td>Kind</td><td>").append(esc(i.kind())).append("</td></tr>")
                 .append("<tr><td>Confidence:</td><td><b>").append(i.confidence().label()).append("</b></td></tr>")
                 .append("<tr><td>Host:</td><td><b>").append(esc(siteOf(i))).append("</b></td></tr>")
                 .append("<tr><td>Path:</td><td><b>").append(esc(safePath(i))).append("</b></td></tr>");
                if (i.param() != null && !i.param().isBlank()) b.append("<tr><td>Parameter:</td><td><b>").append(esc(i.param())).append("</b></td></tr>");
                if (i.check() != null) b.append("<tr><td>Raised by:</td><td><b>custom check ").append(esc(i.check())).append("</b></td></tr>");
                b.append("</table>\n");
                if (i.locationCount() > 1) {
                    b.append("<h4>Affected locations (").append(i.locationCount()).append(i.locationsCapped() ? "+" : "").append(")</h4>\n<ul>");
                    for (String loc : i.locations()) b.append("<li>").append(esc(siteOf(i))).append(esc(opensuite.analysis.api.EvidenceRef.redactQueryAndFragmentInText(loc))).append("</li>");
                    b.append("</ul>\n");
                }
                if (o.detail) text(b, "Issue detail", opensuite.analysis.api.EvidenceRef.redactDetailText(i.detail()));
                if (!byType) common(b, i, o);
                message(b, i, true, "Request", i.request(), o.requests, o.requestLimit);
                message(b, i, false, "Response", i.response(), o.responses, o.responseLimit);
            }
        }
        b.append("<div class=\"rule\"></div>\n<p style=\"color:#8a94a0;font-size:12px\">Report generated by Axiom Suite.</p>\n</div></body></html>\n");
        return b.toString();
    }

    /** What is the same for every instance of a type: background, remediation, references, classifications. */
    private static void common(StringBuilder b, Issue i, Options o) {
        if (o.background) text(b, "Issue background", i.background());
        if (o.remediation) text(b, "Issue remediation", i.remediation());
        if (o.references) {
            List<String> refs = Classifications.references(i);
            if (!refs.isEmpty()) {
                b.append("<h4>References</h4>\n<ul>");
                for (String r : refs) b.append("<li>").append(link(r, r)).append("</li>");
                b.append("</ul>\n");
            }
        }
        if (o.classifications) {
            List<Classifications.Entry> cs = Classifications.of(i);
            if (!cs.isEmpty()) {
                b.append("<h4>Vulnerability classifications</h4>\n<ul>");
                for (Classifications.Entry c : cs) b.append("<li>").append(link(c.label(), c.link())).append("</li>");
                b.append("</ul>\n");
            }
        }
    }

    private static String link(String text, String to) {
        if (to == null || !(to.startsWith("http://") || to.startsWith("https://"))) return esc(text);
        return "<a href=\"" + esc(to) + "\">" + esc(text) + "</a>";
    }

    private static void text(StringBuilder b, String title, String body) {
        if (body == null || body.isBlank()) return;
        b.append("<h4>").append(title).append("</h4>\n");
        for (String para : body.trim().split("\\R\\s*\\R")) b.append("<p>").append(esc(para.trim()).replace("\n", "<br>")).append("</p>\n");
    }

    private static void message(StringBuilder b, Issue issue, boolean request, String title, HttpMessage m, Messages how, int limit) {
        if (m == null || how == Messages.NONE) return;
        if (how == Messages.EVIDENCE) {
            if (issue.evidenceSection() != null && request == issue.requestEvidence())
                b.append("<h4>Evidence location</h4><p><mark>").append(esc(issue.evidenceLocationSummary())).append("</mark></p>");
            return;
        }
        Slice slice = select(issue, request, m, how, limit);
        if (slice == null) return;
        String text = new String(m.raw(), slice.from(), slice.length(), StandardCharsets.ISO_8859_1);
        b.append("<h4>").append(title).append("</h4>\n<pre>");
        if (slice.from() > 0) b.append(SNIP);
        if (slice.markStart() >= 0) {
            b.append(esc(text.substring(0, slice.markStart()))).append("<mark>")
                    .append(esc(text.substring(slice.markStart(), slice.markEnd()))).append("</mark>")
                    .append(esc(text.substring(slice.markEnd())));
        } else b.append(esc(text));
        if (slice.to() < m.length()) b.append(SNIP);
        b.append("</pre>\n");
    }

    private static final String SNIP = "<span class=\"snip\">\n...[SNIP]...\n</span>";
    private static final int CONTEXT_BYTES = 240;

    /** Offsets are in the source message. Mark offsets are relative to the selected slice. */
    private record Slice(int from, int to, int markStart, int markEnd) {
        int length() { return to - from; }
    }

    private static Slice select(Issue issue, boolean request, HttpMessage message, Messages mode, int limit) {
        if (message == null || mode == Messages.NONE || mode == Messages.EVIDENCE) return null;
        int[] range = issue.evidenceRange(message, request);
        int start = 0, end = message.length();
        if (mode == Messages.EXTRACT) {
            if (range == null) return null;
            start = Math.max(0, range[0] - CONTEXT_BYTES);
            end = range[1] + Math.min(CONTEXT_BYTES, end - range[1]);
            if (limit > 0 && end - start > limit) {
                // Keep the whole highlight where possible. Never invent a shorter match.
                start = Math.max(start, Math.min(range[0], range[1] - limit));
            }
        }
        if (limit > 0 && end - start > limit) end = start + limit;
        boolean marked = range != null && start <= range[0] && range[1] <= end;
        return new Slice(start, end, marked ? range[0] - start : -1, marked ? range[1] - start : -1);
    }

    static String previewBytes(Issue issue, boolean request, Messages mode, int limit) {
        String side = request ? "Request" : "Response";
        Slice slice = select(issue, request, request ? issue.request() : issue.response(), mode, limit);
        if (slice == null) return side + (mode == Messages.EXTRACT
                ? " extract omitted (no retained evidence range)" : " has no raw bytes selected");
        return side + " includes " + slice.length() + " raw bytes starting at offset " + slice.from();
    }

    /** Issue data as XML, with requests and responses, Base64-encoded when asked. */
    public static String xml(List<Issue> all, Options o) {
        StringBuilder b = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<issues exportTime=\"")
                .append(esc(java.time.Instant.now().toString())).append("\">\n");
        for (Issue i : chosen(all, o)) {
            b.append("  <issue>\n");
            el(b, "name", i.title());
            el(b, "host", siteOf(i));
            el(b, "path", safePath(i));
            el(b, "parameter", i.param());
            if (i.check() != null) el(b, "raisedBy", "custom check " + i.check());
            el(b, "severity", i.severityLabel());
            el(b, "kind", i.kind());
            el(b, "confidence", i.confidence().label());
            if (i.locationCount() > 1) {
                b.append("    <locations>\n");
                for (String loc : i.locations()) b.append("  ").append(tag("location", opensuite.analysis.api.EvidenceRef.redactQueryAndFragmentInText(loc)));
                b.append("    </locations>\n");
            }
            if (o.background) el(b, "issueBackground", i.background());
            if (o.remediation) el(b, "remediationBackground", i.remediation());
            if (o.detail) el(b, "issueDetail", opensuite.analysis.api.EvidenceRef.redactDetailText(i.detail()));
            if (o.references) el(b, "references", String.join("\n", Classifications.references(i)));
            if (o.classifications) {
                StringBuilder c = new StringBuilder();
                for (Classifications.Entry e : Classifications.of(i)) c.append(e.label()).append('\n');
                el(b, "vulnerabilityClassifications", c.toString().trim());
            }
            Messages side = i.requestEvidence() ? o.requests : o.responses;
            if (i.evidenceSection() != null && side != Messages.NONE)
                el(b, "evidenceLocation", i.evidenceLocationSummary());
            if (side == Messages.FULL && (i.requestEvidence() ? o.requestLimit : o.responseLimit) == 0)
                el(b, "evidence", i.evidence());
            byte[] req = xmlBytes(i, true, i.request(), o.requests, o.requestLimit);
            byte[] resp = xmlBytes(i, false, i.response(), o.responses, o.responseLimit);
            if (req != null || resp != null) {
                b.append("    <requestresponse>\n");
                if (req != null) raw(b, "request", req, o.base64);
                if (resp != null) raw(b, "response", resp, o.base64);
                b.append("    </requestresponse>\n");
            }
            b.append("  </issue>\n");
        }
        return b.append("</issues>\n").toString();
    }

    private static byte[] xmlBytes(Issue i, boolean request, HttpMessage message, Messages mode, int limit) {
        Slice slice = select(i, request, message, mode, limit);
        if (slice == null) return null;
        byte[] raw = message.raw();
        return slice.length() == raw.length ? raw : java.util.Arrays.copyOfRange(raw, slice.from(), slice.to());
    }

    private static void raw(StringBuilder b, String tag, byte[] bytes, boolean base64) {
        b.append("      <").append(tag).append(" base64=\"").append(base64).append("\">")
         .append(base64 ? java.util.Base64.getEncoder().encodeToString(bytes) : xmlEsc(new String(bytes, StandardCharsets.ISO_8859_1)))
         .append("</").append(tag).append(">\n");
    }

    private static void el(StringBuilder b, String tag, String value) { if (value != null && !value.isBlank()) b.append(tag(tag, value)); }
    private static String tag(String tag, String value) { return "    <" + tag + ">" + xmlEsc(value) + "</" + tag + ">\n"; }
}
