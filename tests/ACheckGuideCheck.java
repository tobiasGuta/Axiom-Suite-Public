import opensuite.analysis.ACheck;
import opensuite.core.HttpService;
import opensuite.ui.Handbook;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.ISO_8859_1;

/** Run from the repository root with java -cp dist/opensuite.jar tests/ACheckGuideCheck.java */
public final class ACheckGuideCheck {
    private static final HttpService ORIGIN = new HttpService("example.invalid", 443, true);

    private static List<String> blocks(String text, String lang) {
        String fence = "`".repeat(3);
        return Pattern.compile("(?ms)^" + fence + lang + "\\n(.*?)^" + fence + "$")
                .matcher(text).results().map(m -> m.group(1)).toList();
    }

    private static void check(ACheck rule, String request, String response, String highlight) {
        var result = rule.preview(ORIGIN, request.getBytes(ISO_8859_1), response.getBytes(ISO_8859_1));
        String id = rule.rule().id();
        if (!result.complete() || result.matches().size() != (highlight == null ? 0 : 1))
            throw new AssertionError(id + " expected " + highlight + ", got " + result);
        if (highlight == null) return;
        var match = result.matches().get(0);
        String message = match.request() ? request : response;
        if (match.start() < 0 || !message.substring(match.start(), match.end()).equals(highlight))
            throw new AssertionError(id + " wrong highlight for " + highlight);
        String excerpt = match.finding().evidence().snippet();
        String expected = rule.rule().spec().matchType().equals("PARAM_NAME") ? highlight + "=[REDACTED]" : "[REDACTED]";
        if (!expected.equals(excerpt)) throw new AssertionError(id + " excerpt " + excerpt);
    }

    public static void main(String[] args) throws Exception {
        String page = Files.readString(Path.of("docs/docs/acheck.md")).replace("\r\n", "\n");
        var http = blocks(page, "http").stream().map(s -> s.replace("\n", "\r\n")).toList();
        if (http.size() != 3) throw new AssertionError("Expected the request, response and JSON request");
        String request = http.get(0), response = http.get(1);
        var ids = new HashSet<String>();
        for (String source : blocks(page, "json")) {
            ACheck rule = ACheck.parse(source);
            String id = rule.rule().id();
            if (!ids.add(id)) throw new AssertionError("Duplicate example " + id);
            switch (id) {
                case "LOCAL-BUILD-LABEL" -> {
                    check(rule, request, response, "Build label");
                    check(rule, request, response.replace("Build label: sample", "Welcome"), null);
                    String draft = response.replace("sample", "draft");
                    check(rule, request, draft, "Build label");
                    ACheck edited = ACheck.parse(source.replace("\"regex\": \"Build label\"", "\"regex\": \"Build label: sample\""));
                    check(edited, request, response, "Build label: sample");
                    check(edited, request, draft, null);
                }
                case "LOCAL-RELEASE-NOTE" -> {
                    check(rule, request, response, "Build label: sample");
                    check(rule, request, response + "Example only", null);
                    check(rule, request, response.replace("200 OK", "201 Created"), null);
                    check(rule, request, response.replace("text/plain", "text/html"), null);
                    check(rule, request.replace("/gallery", "/gallery.css"), response, null);
                }
                case "LOCAL-EDITION" -> {
                    check(rule, request, response, "X-Edition: 42");
                    check(rule, request, response.replace("42", "preview"), null);
                }
                case "LOCAL-VIEW" -> {
                    check(rule, request, response, "X-View: compact");
                    check(rule, request.replace("compact", "expanded"), response, null);
                }
                case "LOCAL-GALLERY-PATH" -> {
                    check(rule, request, response, "/gallery");
                    check(rule, request.replace("/gallery", "/gallery/archive"), response, null);
                }
                case "LOCAL-GALLERY-QUERY" -> {
                    check(rule, request, response, "/gallery?palette=blue");
                    check(rule, request.replace("blue", "green"), response, null);
                }
                case "LOCAL-PALETTE" -> {
                    check(rule, request, response, "palette");
                    check(rule, request.replace("blue", "green&note=blue"), response, null);
                    check(rule, http.get(2), response, "palette");
                    check(rule, http.get(2).replace("blue", "green"), response, null);
                    var rows = Pattern.compile("(?m)^\\| `(NAME|VALUE|EITHER|BOTH)` \\| (.*) \\|$").matcher(page);
                    int count = 0;
                    while (rows.find()) {
                        ACheck mode = ACheck.parse(source.replace("\"BOTH\"", "\"" + rows.group(1) + "\""));
                        String[] results = rows.group(2).split(" \\| ");
                        int i = 0;
                        for (String field : List.of("palette=blue", "palette=green", "note=blue", "note=green")) {
                            String expected = results[i++].equals("Yes") ? field.split("=")[0] : null;
                            check(mode, request.replace("palette=blue", field), response, expected);
                            count++;
                        }
                    }
                    if (count != 16) throw new AssertionError("Missing parameter mode cases");
                }
                default -> throw new AssertionError("Add a case for " + id);
            }
        }
        if (ids.size() != 7) throw new AssertionError("Missing examples " + ids);
        try (var stream = Handbook.class.getResourceAsStream(Handbook.RESOURCE)) {
            byte[] local = Files.readAllBytes(Path.of("resources/axiom-handbook.html"));
            if (stream == null || !java.util.Arrays.equals(stream.readAllBytes(), local))
                throw new AssertionError("Missing or stale packaged handbook");
            String html = new String(local, java.nio.charset.StandardCharsets.UTF_8);
            if (!html.contains("id=\"guide-acheck\"")) throw new AssertionError("Missing ACheck chapter");
            var diagrams = Pattern.compile("data-diagram=\"([a-z-]+)\"").matcher(html);
            int count = 0;
            while (diagrams.find()) {
                var png = Handbook.class.getResource("/opensuite/diagrams/" + diagrams.group(1) + ".png");
                if (png == null || javax.imageio.ImageIO.read(png) == null)
                    throw new AssertionError("Missing diagram " + diagrams.group(1));
                count++;
            }
            if (count == 0) throw new AssertionError("Missing diagram references");
        }
        System.out.println(ids.size() + " AChecks, all 16 parameter cases and offline guide passed");
    }
}
