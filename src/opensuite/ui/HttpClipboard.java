package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Urls;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Service-free HTTP clipboard and command formatting helpers shared across desktop
 * and restricted laboratory menus.
 */
public final class HttpClipboard {

    private static final Pattern LINK = Pattern.compile(
            "(?:href|src|action)\\s*=\\s*[\"']([^\"'#>\\s]+)", Pattern.CASE_INSENSITIVE);

    private HttpClipboard() {}

    public static void clip(String s) {
        if (s == null) return;
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null);
    }

    public static String curl(HttpService service, HttpMessage request) {
        if (request == null) return "";
        StringBuilder b = new StringBuilder("curl -i -s -k ");
        String method = request.method();
        b.append("-X ").append(method.matches("[A-Za-z0-9_-]+") ? method
                : "'" + method.replace("'", "'\\''") + "'").append(' ');
        for (String line : request.headerLines()) {
            int c = line.indexOf(':');
            if (c < 0) continue;
            String n = line.substring(0, c).trim();
            if (n.equalsIgnoreCase("content-length")) continue;
            b.append("-H '").append(line.replace("'", "'\\''")).append("' ");
        }
        if (request.body().length > 0) {
            b.append("--data-raw '").append(request.bodyText().replace("'", "'\\''")).append("' ");
        }
        String url = (service == null ? "" : service.url()) + request.requestTarget();
        b.append('\'').append(url.replace("'", "'\\''")).append('\'');
        return b.toString();
    }

    public static String linksIn(HttpMessage response, String base) {
        if (response == null) return "";
        Set<String> out = new LinkedHashSet<>();
        Matcher m = LINK.matcher(response.bodyText());
        while (m.find()) {
            String raw = m.group(1).trim();
            if (raw.isEmpty()) continue;
            String low = raw.toLowerCase();
            if (low.startsWith("javascript:") || low.startsWith("data:")
                    || low.startsWith("mailto:") || low.startsWith("tel:")) continue;
            out.add(resolve(base, raw));
        }
        return String.join("\n", out);
    }

    private static String resolve(String base, String ref) {
        try {
            return Urls.resolve(URI.create(base), URI.create(ref)).toString();
        } catch (Exception e) {
            return ref;
        }
    }
}
