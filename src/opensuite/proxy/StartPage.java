package opensuite.proxy;

import opensuite.ui.AppIcon;
import opensuite.ui.Handbook;
import opensuite.ui.SplashWindow;
import opensuite.ui.Unbuilt;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/** Built-in browser home and local assets. Both HTTP versions use the same fixed routes. */
final class StartPage {
    private StartPage() {}

    private static final String HTML = "text/html; charset=utf-8";
    record Page(String type, byte[] body) {
        String headers() {
            return "content-type: " + type + "\r\ncache-control: no-store\r\n"
                    + "referrer-policy: no-referrer\r\n"
                    + "content-length: " + body.length + "\r\n";
        }
    }

    static Page page(String path) throws IOException {
        return switch (path) {
            case "/docs", "/docs/" -> new Page(HTML, resource(Handbook.RESOURCE));
            case "/prism.png" -> new Page("image/png", resource(SplashWindow.RESOURCE_PATH));
            case "/favicon.ico" -> new Page("image/png", resource("/opensuite/ui/icons/opensuite_32.png"));
            default -> new Page(HTML, html().getBytes(StandardCharsets.UTF_8));
        };
    }

    private static byte[] resource(String name) throws IOException {
        try (InputStream in = StartPage.class.getResourceAsStream(name)) {
            if (in == null) throw new IOException("Missing bundled resource " + name);
            return in.readAllBytes();
        }
    }

    static String html() throws IOException {
        return new String(resource("start.html"), StandardCharsets.UTF_8)
                .replace("{{mark}}", AppIcon.inlineMark())
                .replace("{{source}}", Unbuilt.sourceUrl())
                .replace("{{project}}", Unbuilt.PROJECT_URL);
    }
}
