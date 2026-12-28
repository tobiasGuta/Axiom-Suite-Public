package opensuite.ui;

import javax.swing.*;
import javax.swing.event.HyperlinkEvent;
import java.awt.*;

/**
 * The about box: the logo, the build, what it runs on, and where the project
 * lives. The handbook stays inside Axiom. External links open in the desktop browser.
 */
public final class AboutDialog {

    private AboutDialog() {}

    private static final String REPO = Unbuilt.PROJECT_URL;

    public static void show(Component parent) {
        JPanel panel = new JPanel(new BorderLayout(18, 0));
        panel.setOpaque(false);
        panel.setBorder(Ui.pad(6, 6, 6, 10));

        JLabel logo = new JLabel(AppIcon.icon(96));
        logo.setVerticalAlignment(SwingConstants.TOP);
        panel.add(logo, BorderLayout.WEST);

        JEditorPane text = new JEditorPane("text/html", html());
        text.setEditable(false);
        text.setOpaque(false);
        text.setFont(Ui.PLAIN);
        text.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
        text.addHyperlinkListener(e -> {
            if (e.getEventType() == HyperlinkEvent.EventType.ACTIVATED) open(e.getURL().toString());
        });
        panel.add(text, BorderLayout.CENTER);

        JOptionPane.showMessageDialog(parent, panel, "About Axiom Suite", JOptionPane.PLAIN_MESSAGE);
    }

    private static String html() {
        String accent = String.format("#%06x", Theme.ACCENT.getRGB() & 0xFFFFFF);
        String muted = String.format("#%06x", Theme.MUTED.getRGB() & 0xFFFFFF);
        StringBuilder sb = new StringBuilder();
        sb.append("<html><body style='font-family:Dialog;font-size:12pt;width:380px'>");
        sb.append("<div style='font-size:16pt;font-weight:bold'>Axiom Suite</div>");
        sb.append("<p>An independent modification of Open Suite by open-web-security and its contributors. Maintained by @tobiasGuta.</p>");
        sb.append("<table cellpadding='1' cellspacing='0'>");
        row(sb, "Build", Main.VERSION);
        row(sb, "Passive analysis", "Built-in native rules (in-process)");
        row(sb, "Java", System.getProperty("java.vendor") + " " + System.getProperty("java.version"));
        row(sb, "System", System.getProperty("os.name") + " " + System.getProperty("os.version")
                + " (" + System.getProperty("os.arch") + ")");
        row(sb, "Licence", "GNU AGPL v3.0");
        sb.append("</table>");
        sb.append("<p>");
        link(sb, accent, Unbuilt.sourceUrl(), "Axiom Suite source code");
        link(sb, accent, REPO + "/issues", "Axiom Suite issues");
        link(sb, accent, REPO + "/releases", "Releases");
        link(sb, accent, Unbuilt.DOCS_URL, "Handbook");
        link(sb, accent, Unbuilt.UPSTREAM_URL, "Original Open Suite project");
        link(sb, accent, REPO + "/blob/main/CONTRIBUTORS.md", "Contributors");
        link(sb, accent, REPO + "/blob/main/CHANGES.md", "Changes from Open Suite");
        link(sb, accent, REPO + "/blob/main/LICENSE", "GNU AGPL v3.0");
        link(sb, accent, REPO + "/blob/main/THIRD-PARTY-NOTICES.md", "Library notices");
        sb.append("</p>");
        sb.append("<div style='color:").append(muted).append("'>Provided without warranty. You may modify and redistribute this software under the GNU AGPL v3.0.</div>");
        sb.append("</body></html>");
        return sb.toString();
    }

    private static void row(StringBuilder sb, String k, String v) {
        sb.append("<tr><td style='padding-right:14px'><b>").append(k).append("</b></td><td>")
          .append(v == null ? "-" : v).append("</td></tr>");
    }

    private static void link(StringBuilder sb, String colour, String url, String label) {
        sb.append("<a href='").append(url).append("' style='color:").append(colour)
          .append("'>").append(label).append("</a><br>");
    }


    public static void open(String url) {
        if (Unbuilt.DOCS_URL.equals(url)) {
            Handbook.open(KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow(), "guide-home");
            return;
        }
        try {
            if (Desktop.isDesktopSupported()
                    && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(java.net.URI.create(url));
                return;
            }
        } catch (Exception ignored) {}
        // Desktop.browse is frequently a no-op on Linux (especially Wayland), so
        // fall back to the system URL opener.
        String[][] openers = opensuite.core.Os.MAC
                ? new String[][]{{"/usr/bin/open", url}}
                : new String[][]{{"xdg-open", url}, {"gio", "open", url}, {"x-www-browser", url}};
        for (String[] cmd : openers) {
            try { new ProcessBuilder(cmd).start(); return; } catch (Exception ignored) {}
        }
    }
}
