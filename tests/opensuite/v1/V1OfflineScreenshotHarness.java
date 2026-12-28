package opensuite.v1;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.ui.SettingsWindow;
import opensuite.ui.Theme;
import opensuite.ui.ThemeProfile;
import opensuite.ui.api.HttpRecord;

import javax.imageio.ImageIO;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.awt.Robot;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Captures genuine offline Swing screenshots of the hardened V1 Desktop workbench
 * WITHOUT -Dopensuite.fontSize, proving fresh-profile Slate Teal 13px/15px defaults
 * at both 1366x768 and 1920x1080.
 */
public final class V1OfflineScreenshotHarness {

    public static void main(String[] args) throws Exception {
        Path outDir = Path.of(args.length > 0 ? args[0] : "/screenshots");
        Files.createDirectories(outDir);

        String propFont = System.getProperty("opensuite.fontSize");
        if (propFont != null && !propFont.isBlank()) {
            throw new IllegalStateException("V1OfflineScreenshotHarness must run WITHOUT -Dopensuite.fontSize, saw: " + propFont);
        }

        Settings fresh = new Settings();
        V1ConsentGate gate = new V1ConsentGate();
        List<HttpRecord> records = syntheticRecords();

        V1WorkbenchWindow[] winRef = new V1WorkbenchWindow[1];
        SwingUtilities.invokeAndWait(() -> {
            winRef[0] = V1WorkbenchWindow.openInert(gate, fresh, null, records, null, null);
            V1WorkbenchWindow w = winRef[0];
            if (Theme.APP_FONT_SIZE != 13 || Theme.EDITOR_FONT.getSize() != 15) {
                throw new IllegalStateException("Expected V1 default 13/15px, got app="
                        + Theme.APP_FONT_SIZE + " editor=" + Theme.EDITOR_FONT.getSize());
            }
            if (!ThemeProfile.V1_DEFAULT_ID.equals(Theme.activeProfile().id())) {
                throw new IllegalStateException("Expected profile " + ThemeProfile.V1_DEFAULT_ID
                        + ", got " + Theme.activeProfile().id());
            }
            w.shell().setSize(new Dimension(1366, 768));
            w.shell().setLocation(0, 0);
            w.shell().setVisible(true);
        });

        Robot robot = new Robot();
        V1WorkbenchWindow w = winRef[0];

        captureSet(w, robot, outDir, "1366", 1366, 768);
        captureSet(w, robot, outDir, "1920", 1920, 1080);

        SwingUtilities.invokeAndWait(() -> {
            SettingsWindow.closeActiveWindow();
            w.disposeInert();
        });
        System.out.println("V1_SCREENSHOTS_OK appFont=" + Theme.APP_FONT_SIZE + " editorFont=" + Theme.EDITOR_FONT.getSize());
    }

    private static void captureSet(V1WorkbenchWindow w, Robot robot, Path outDir, String tag, int width, int height) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            SettingsWindow.closeActiveWindow();
            w.shell().setSize(new Dimension(width, height));
            w.shell().setLocation(0, 0);
            w.shell().validate();
            w.shell().repaint();
        });
        settle(robot);

        String[][] views = {
                {"v1-01-dashboard-" + tag + ".png", "Dashboard"},
                {"v1-02-proxy-" + tag + ".png", "Proxy"},
                {"v1-03-target-" + tag + ".png", "Target"},
                {"v1-04-repeater-" + tag + ".png", "Repeater"}
        };
        for (String[] v : views) {
            SwingUtilities.invokeAndWait(() -> {
                w.shell().selectToolById(v[1]);
                if ("Repeater".equals(v[1]) && w.repeaterView().openTabs().isEmpty()) {
                    HttpService svc = new HttpService("127.0.0.1", 48171, false);
                    HttpMessage req = new HttpMessage(("GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    w.repeaterView().receiveHandoff(svc, req, "Catalog", "v1-offline-1");
                }
                w.shell().validate();
                w.shell().repaint();
            });
            settle(robot);
            captureFrame(w.shell(), outDir.resolve(v[0]));
        }

        SwingUtilities.invokeAndWait(() -> w.shell().openSettings("User interface > Appearance"));
        settle(robot);
        JFrame settingsWin = SettingsWindow.activeWindow();
        if (settingsWin != null) {
            SwingUtilities.invokeAndWait(() -> {
                settingsWin.setSize(new Dimension(Math.min(width - 40, 1060), Math.min(height - 40, 720)));
                settingsWin.setLocation(20, 20);
                settingsWin.validate();
                settingsWin.repaint();
            });
            settle(robot);
            captureFrame(settingsWin, outDir.resolve("v1-05-appearance-" + tag + ".png"));
        }
        SwingUtilities.invokeAndWait(SettingsWindow::closeActiveWindow);
        settle(robot);
    }

    private static void settle(Robot robot) {
        robot.waitForIdle();
        try { Thread.sleep(250); } catch (InterruptedException ignored) {}
    }

    private static void captureFrame(JFrame frame, Path file) throws Exception {
        BufferedImage img = new BufferedImage(frame.getWidth(), frame.getHeight(), BufferedImage.TYPE_INT_ARGB);
        SwingUtilities.invokeAndWait(() -> frame.paint(img.getGraphics()));
        ImageIO.write(img, "png", file.toFile());
        System.out.println("CAPTURED " + file.getFileName() + " " + img.getWidth() + "x" + img.getHeight());
    }

    private static List<HttpRecord> syntheticRecords() {
        HttpService svc = new HttpService("127.0.0.1", 48171, false);
        byte[] req1 = "GET / HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nUser-Agent: Axiom-V1-Offline\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] resp1 = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 45\r\n\r\n<html><body><h1>Axiom V1</h1></body></html>\n".getBytes(StandardCharsets.UTF_8);
        byte[] req2 = "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\nAccept: application/json\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] resp2 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 32\r\n\r\n{\"items\":[\"alpha\",\"beta\"],\"ok\":true}".getBytes(StandardCharsets.UTF_8);

        String wReq1 = new String(req1, StandardCharsets.US_ASCII);
        String wResp1 = new String(resp1, StandardCharsets.UTF_8);
        String wReq2 = new String(req2, StandardCharsets.US_ASCII);
        String wResp2 = new String(resp2, StandardCharsets.UTF_8);
        return List.of(
                HttpRecord.from(
                        new opensuite.ui.api.HttpExchange(1, "Synthetic", 8080, svc.url(), "GET", "/",
                                wReq1, wResp1, 200, "OK", "text/html", 45, wResp1.length(), true)),
                HttpRecord.from(
                        new opensuite.ui.api.HttpExchange(2, "Synthetic", 8080, svc.url(), "GET", "/catalog",
                                wReq2, wResp2, 200, "OK", "application/json", 32, wResp2.length(), true)));
    }
}
