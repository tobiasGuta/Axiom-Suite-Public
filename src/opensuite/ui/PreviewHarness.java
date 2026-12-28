package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.ScanTask;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.proxy.ProxyListener;
import opensuite.proxy.ProxyTool;
import opensuite.ui.settings.AppearancePage;

import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Restricted visual-preview driver for AX-THEME-04.
 * Instantiates real Axiom-Suite Swing windows and tools without invoking Main.main(),
 * exercises theme profiles, typography, density & component dimensions, bounded workspace
 * layout dividers, Cancel rollback, 1920x1080 and 1366x768 window sizes, large-font safety,
 * and captures all 11 genuine Swing PNG screenshots.
 */
public final class PreviewHarness {

    private static final int DEFAULT_W = 1920;
    private static final int DEFAULT_H = 1080;

    private PreviewHarness() {}

    public static void main(String[] args) throws Exception {
        if (!PreviewMode.ACTIVE) {
            throw new IllegalStateException("Refusing to run PreviewHarness without -Dopensuite.preview.restricted=true");
        }
        if (!Boolean.getBoolean("opensuite.test.inMemorySettings")) {
            throw new IllegalStateException("Refusing to run PreviewHarness without -Dopensuite.test.inMemorySettings=true");
        }
        if (args.length < 1) {
            throw new IllegalArgumentException("Usage: PreviewHarness <screenshots-dir>");
        }
        Path outDir = Path.of(args[0]);
        Files.createDirectories(outDir);

        System.out.println("PREVIEW_START user.home=" + System.getProperty("user.home"));
        System.out.println("PREVIEW_DISPLAY=" + System.getenv("DISPLAY") + " WAYLAND_DISPLAY=" + System.getenv("WAYLAND_DISPLAY"));

        Theme.install();
        UiScale.installDefaults();

        AtomicReference<SuiteContext> ctxRef = new AtomicReference<>();
        AtomicReference<SuiteFrame> frameRef = new AtomicReference<>();

        SwingUtilities.invokeAndWait(() -> {
            try {
                SuiteContext ctx = new SuiteContext();
                ctx.settings().setBool("rest.enabled", false);
                ctx.settings().setBool("ext.reloadOnStartup", false);
                ctx.settings().setBool("startup.pauseTasks", true);
                ctx.settings().setBool("ui.mergeTitleBar", true);
                ctx.settings().setBool("suite.noConfirmClose", true);

                SuiteFrame frame = new SuiteFrame(ctx, Main.TITLE);
                Path home = Path.of(System.getProperty("user.home"), ".opensuite");
                Bootstrap.registerTools(ctx, frame, home);
                frame.buildUi();

                seedSyntheticDemo(ctx);

                frame.setBounds(0, 0, DEFAULT_W, DEFAULT_H);
                frame.setVisible(true);
                frame.toFront();

                ctxRef.set(ctx);
                frameRef.set(frame);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });

        SuiteContext ctx = ctxRef.get();
        SuiteFrame frame = frameRef.get();

        pauseUi(900);
        verifyIsolation(ctx, frame);
        verifyPreviewCapturePaused(ctx);

        // Seed Proxy HTTP history selection + Repeater unsaved request & selection before lifecycle checks.
        AtomicReference<String> expectedRepeaterText = new AtomicReference<>();
        AtomicInteger expectedSelStart = new AtomicInteger();
        AtomicInteger expectedSelEnd = new AtomicInteger();
        AtomicInteger initialTabCount = new AtomicInteger();

        SwingUtilities.invokeAndWait(() -> {
            frame.selectTool("proxy");
            selectInnerTab(frame, "HTTP history");
            frame.validate();
            selectFirstTableRow(frame);

            frame.selectTool("repeater");
            JTextPane editor = findEditableRepeaterPane(frame);
            if (editor == null) throw new AssertionError("Editable Repeater JTextPane not found");
            try {
                String current = editor.getDocument().getText(0, editor.getDocument().getLength());
                int eol = current.indexOf('\n');
                int insertAt = eol >= 0 ? eol + 1 : current.length();
                String marker = "X-Preview-Unsaved: ax-theme-04-live-check\n";
                editor.getDocument().insertString(insertAt, marker, null);
                editor.select(insertAt, insertAt + "X-Preview-Unsaved".length());
                expectedRepeaterText.set(editor.getDocument().getText(0, editor.getDocument().getLength()));
                expectedSelStart.set(editor.getSelectionStart());
                expectedSelEnd.set(editor.getSelectionEnd());
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            initialTabCount.set(countToolTabs(frame));
        });

        // 1. Updated Appearance settings overview (Slate Teal + sticky controls + Colors tab)
        int bindsBefore = Theme.boundListenerCount();
        SwingUtilities.invokeAndWait(() -> {
            ThemeManager.apply(ThemeProfile.slateTeal(), ctx.settings());
            frame.selectTool("dashboard");
            SettingsDialog.open(frame, ctx, "User interface > Appearance");
        });
        pauseUi(650);
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            if (page == null || page.sectionTabCount() != 4 || page.exposedTokenCount() != 54) {
                throw new AssertionError("Updated AppearancePage missing expected 4 section tabs / 54 tokens");
            }
            page.selectSectionTab(0);
        });
        pauseUi(450);
        captureWindows(frame, outDir.resolve("01-appearance-settings-overview.png"));

        // 2. Typography configuration tab
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            page.selectSectionTab(1);
            String monoFam = ThemeProfile.resolveInstalledFontFamily("DejaVu Sans Mono", Font.MONOSPACED);
            String appFam = ThemeProfile.resolveInstalledFontFamily("SansSerif", "Dialog");
            page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_FAMILY, appFam);
            page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_SIZE, "13");
            page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_WEIGHT, ThemeProfile.FontWeight.MEDIUM.name());
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, monoFam);
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "14");
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_LINE_SPACING, "1.3");
            page.setDraftStyleProperty(ThemeProfile.S_EDITOR_PADDING, "10");
            page.setDraftStyleProperty(ThemeProfile.S_INSPECTOR_FONT_SIZE, "12");
            page.setDraftStyleProperty(ThemeProfile.S_TABLE_HEADER_FONT_SIZE, "13");
            page.setDraftStyleProperty(ThemeProfile.S_TABLE_HEADER_BOLD, "true");
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("02-typography-configuration.png"));

        // 4. Component dimension controls tab (with custom overrides)
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            page.selectSectionTab(2);
            page.selectDensityPreset(ThemeProfile.Density.COMFORTABLE);
            page.setDraftStyleProperty(ThemeProfile.S_TABLE_SHOW_GRID, "true");
            page.setDraftStyleProperty(ThemeProfile.S_BUTTON_CORNER_RADIUS, "8");
            page.setDraftStyleProperty(ThemeProfile.S_TAB_INDICATOR_THICKNESS, "4");
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("04-component-dimension-controls.png"));

        // Exercise Cancel rollback of BOTH colors, typography/dimensions, AND workspace layout!
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            page.selectSectionTab(3);
            page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, "540");
        });
        pauseUi(300);
        captureWindows(frame, outDir.resolve("12-workspace-layout.png"));
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            page.cancelDraft();
            if (!"slate-teal".equals(ThemeManager.activeProfile().id())
                    || ThemeManager.activeProfile().style().density() != ThemeProfile.Density.DEFAULT
                    || !page.committedLayoutMap().isEmpty()) {
                throw new AssertionError("Cancel rollback failed to revert style/dimensions/layout");
            }
            closeSecondaryWindows(frame);
        });
        pauseUi(450);

        // 3. HTTP editor font customization (Repeater at 1920x1080 with custom font, 14px, 1.4 spacing, 12px padding)
        SwingUtilities.invokeAndWait(() -> {
            String monoFam = ThemeProfile.resolveInstalledFontFamily("DejaVu Sans Mono", Font.MONOSPACED);
            ThemeProfile edProf = ThemeProfile.slateTeal()
                    .withStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, monoFam)
                    .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "14")
                    .withStyleProperty(ThemeProfile.S_EDITOR_LINE_SPACING, "1.4")
                    .withStyleProperty(ThemeProfile.S_EDITOR_PADDING, "12")
                    .withStyleProperty(ThemeProfile.S_INSPECTOR_FONT_SIZE, "12")
                    .withStyleProperty(ThemeProfile.S_INSPECTOR_SPACING, "12");
            ThemeManager.apply(edProf, ctx.settings());
            frame.selectTool("repeater");
        });
        pauseUi(550);
        verifyLiveStatePreserved(ctx, frame, expectedRepeaterText.get(), expectedSelStart.get(), expectedSelEnd.get(), initialTabCount.get());
        captureWindows(frame, outDir.resolve("03-http-editor-font-customization.png"));

        // 5. Compact Dashboard (1920x1080, Classic Dark + Compact density)
        SwingUtilities.invokeAndWait(() -> {
            ThemeManager.apply(ThemeProfile.dark().withDensity(ThemeProfile.Density.COMPACT), ctx.settings());
            frame.selectTool("dashboard");
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("05-compact-dashboard.png"));

        // 6. Comfortable Dashboard at 1366x768 with larger application font (15px) to verify no overflowing/clipped controls
        SwingUtilities.invokeAndWait(() -> {
            frame.setBounds(0, 0, 1366, 768);
            ThemeProfile big = ThemeProfile.light()
                    .withDensity(ThemeProfile.Density.COMFORTABLE)
                    .withStyleProperty(ThemeProfile.S_APP_FONT_SIZE, "15")
                    .withStyleProperty(ThemeProfile.S_BUTTON_HEIGHT, "30");
            ThemeManager.apply(big, ctx.settings());
            frame.selectTool("dashboard");
        });
        pauseUi(600);
        captureWindows(frame, outDir.resolve("06-comfortable-dashboard.png"));

        // Restore 1920x1080 for remaining captures
        SwingUtilities.invokeAndWait(() -> frame.setBounds(0, 0, DEFAULT_W, DEFAULT_H));
        pauseUi(350);

        // 7. Customized Proxy history (Dark + bold headers, 28px rows, visible grid, custom split)
        SwingUtilities.invokeAndWait(() -> {
            ThemeProfile proxyProf = ThemeProfile.dark()
                    .withToken(ThemeProfile.T_ACCENT, "#14B8A6")
                    .withStyleProperty(ThemeProfile.S_TABLE_ROW_HEIGHT, "28")
                    .withStyleProperty(ThemeProfile.S_TABLE_HEADER_HEIGHT, "30")
                    .withStyleProperty(ThemeProfile.S_TABLE_HEADER_FONT_SIZE, "13")
                    .withStyleProperty(ThemeProfile.S_TABLE_HEADER_BOLD, "true")
                    .withStyleProperty(ThemeProfile.S_TABLE_SHOW_GRID, "true");
            ThemeManager.apply(proxyProf, ctx.settings());
            WorkspaceLayout.writeProxySplitRatio(ctx.settings(), 0.36);
            WorkspaceLayout.writeMessagePairRatio(ctx.settings(), 0.48);
            WorkspaceLayout.applyAll(ctx.settings());
            frame.selectTool("proxy");
            selectInnerTab(frame, "HTTP history");
            selectFirstTableRow(frame);
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("07-customized-proxy-history.png"));

        // 8. Customized Repeater (Slate Teal custom accent #0EA5E9, rounded buttons radius 9, thick tab underline, Inspector width)
        SwingUtilities.invokeAndWait(() -> {
            ThemeProfile repProf = ThemeProfile.slateTeal()
                    .withToken(ThemeProfile.T_ACCENT, "#0EA5E9")
                    .withToken(ThemeProfile.T_CODE_START, "#F472B6")
                    .withStyleProperty(ThemeProfile.S_BUTTON_CORNER_RADIUS, "9")
                    .withStyleProperty(ThemeProfile.S_BUTTON_HEIGHT, "26")
                    .withStyleProperty(ThemeProfile.S_TAB_INDICATOR_THICKNESS, "5")
                    .withStyleProperty(ThemeProfile.S_SCROLLBAR_WIDTH, "12")
                    .withStyleProperty(ThemeProfile.S_INSPECTOR_SPACING, "10");
            ThemeManager.apply(repProf, ctx.settings());
            WorkspaceLayout.writeInspectorWidth(ctx.settings(), 390);
            WorkspaceLayout.applyAll(ctx.settings());
            frame.selectTool("repeater");
        });
        pauseUi(550);
        verifyLiveStatePreserved(ctx, frame, expectedRepeaterText.get(), expectedSelStart.get(), expectedSelEnd.get(), initialTabCount.get());
        captureWindows(frame, outDir.resolve("08-customized-repeater.png"));

        // 9. Workspace divider restoration (customize sidebar -> open Layout tab -> Restore default layout -> verify)
        SwingUtilities.invokeAndWait(() -> {
            ThemeManager.apply(ThemeProfile.slateTeal(), ctx.settings());
            frame.selectTool("dashboard");
            WorkspaceLayout.writeDashboardWidth(ctx.settings(), 580);
            WorkspaceLayout.writeTargetTreeWidth(ctx.settings(), 460);
            WorkspaceLayout.applyAll(ctx.settings());
            SettingsDialog.open(frame, ctx, "User interface > Appearance");
        });
        pauseUi(500);
        SwingUtilities.invokeAndWait(() -> {
            AppearancePage page = findAppearancePage();
            page.selectSectionTab(3);
            page.restoreDefaultWorkspaceLayout();
            page.applyDraft();
            if (WorkspaceLayout.readDashboardWidth(ctx.settings()) != WorkspaceLayout.defaultDashboardSidebarWidth()) {
                throw new AssertionError("Workspace divider restoration did not reset dashboard width");
            }
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("09-workspace-divider-restoration.png"));

        // 10. Slate Teal consistency (Target site map + tree + request/response + issues panel)
        SwingUtilities.invokeAndWait(() -> {
            closeSecondaryWindows(frame);
            ThemeManager.apply(ThemeProfile.slateTeal(), ctx.settings());
            frame.selectTool("target");
            selectInnerTab(frame, "Site map");
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("10-slate-teal-consistency.png"));

        // 11. Secondary tool appearance coverage (Decoder with migrated stage pane + semantic Base64 decode stage in Dark)
        SwingUtilities.invokeAndWait(() -> {
            ThemeManager.apply(ThemeProfile.dark(), ctx.settings());
            frame.selectTool("decoder");
            List<JComboBox> combos = new ArrayList<>();
            collect(frame, JComboBox.class, combos);
            for (JComboBox cb : combos) {
                if (cb.isShowing() && cb.getItemCount() > 1 && String.valueOf(cb.getItemAt(0)).toLowerCase().contains("decode")) {
                    for (int i = 1; i < cb.getItemCount(); i++) {
                        if (String.valueOf(cb.getItemAt(i)).toLowerCase().contains("base64")) {
                            cb.setSelectedIndex(i);
                            return;
                        }
                    }
                }
            }
        });
        pauseUi(550);
        captureWindows(frame, outDir.resolve("11-secondary-tools-appearance.png"));

        // Repeated switch leak check
        SwingUtilities.invokeAndWait(() -> ThemeManager.apply(ThemeProfile.light(), ctx.settings()));
        pauseUi(300);
        int bindsAfter = Theme.boundListenerCount();
        for (int i = 0; i < 4; i++) {
            SwingUtilities.invokeAndWait(() -> ThemeManager.apply(ThemeProfile.dark().withDensity(ThemeProfile.Density.COMPACT), ctx.settings()));
            SwingUtilities.invokeAndWait(() -> ThemeManager.apply(ThemeProfile.light(), ctx.settings()));
        }
        int bindsRepeat = Theme.boundListenerCount();
        if (bindsRepeat > bindsAfter + 4) {
            throw new AssertionError("Listener growth across repeated switches: after=" + bindsAfter + " repeat=" + bindsRepeat);
        }
        verifyLiveStatePreserved(ctx, frame, expectedRepeaterText.get(), expectedSelStart.get(), expectedSelEnd.get(), initialTabCount.get());

        System.out.println("LIFECYCLE_TYPOGRAPHY_DIMENSIONS_LAYOUT_ROLLBACK_OK");
        System.out.println("LIVE_SWITCH_CHECK_OK bindsBefore=" + bindsBefore
                + " bindsAfter=" + bindsAfter + " bindsRepeat=" + bindsRepeat);

        verifyIsolation(ctx, frame);
        SwingUtilities.invokeAndWait(() -> {
            for (Window w : Window.getWindows()) w.dispose();
        });
        System.out.println("PREVIEW_COMPLETED_OK");
        System.exit(0);
    }

    private static AppearancePage findAppearancePage() {
        for (Window w : Window.getWindows()) {
            if (!w.isShowing()) continue;
            List<AppearancePage> pages = new ArrayList<>();
            collect(w, AppearancePage.class, pages);
            if (!pages.isEmpty()) return pages.get(0);
        }
        return null;
    }

    static void verifyPreviewCapturePaused(SuiteContext ctx) {
        for (ScanTask t : ctx.tasks()) {
            if (t.state() == ScanTask.State.RUNNING) {
                throw new AssertionError("Restricted preview task unexpectedly RUNNING: " + t.title());
            }
        }
        System.out.println("PREVIEW_CAPTURE_PAUSED_OK tasks=" + ctx.tasks().size());
    }

    private static void verifyLiveStatePreserved(SuiteContext ctx, SuiteFrame frame,
                                                 String expectedText, int selStart, int selEnd, int expectedTabs) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            String prevTool = frame.selectedTool();
            try {
                if (ctx.projectFile() != null) {
                    throw new AssertionError("Project file mutated during live theme switch");
                }
                if (countToolTabs(frame) != expectedTabs) {
                    throw new AssertionError("Open tool tabs changed across theme switch");
                }
                JTextPane editor = findEditableRepeaterPane(frame);
                if (editor == null) throw new AssertionError("Repeater editor missing after live switch");
                try {
                    String actual = editor.getDocument().getText(0, editor.getDocument().getLength());
                    if (!expectedText.equals(actual)) {
                        throw new AssertionError("Repeater unsaved text altered across live theme switch");
                    }
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                if (editor.getSelectionStart() != selStart || editor.getSelectionEnd() != selEnd) {
                    throw new AssertionError("Repeater selection/caret lost across live theme switch");
                }
                frame.selectTool("proxy");
                selectInnerTab(frame, "HTTP history");
                if (!hasSelectedTableRow(frame)) {
                    throw new AssertionError("Proxy HTTP history selection lost across live theme switch");
                }
            } finally {
                if (prevTool != null && !prevTool.isEmpty()) frame.selectTool(prevTool);
            }
        });
    }

    private static void closeSecondaryWindows(SuiteFrame mainFrame) {
        for (Window w : Window.getWindows()) {
            if (w != mainFrame && w.isShowing()) w.dispose();
        }
    }

    private static int countToolTabs(SuiteFrame frame) {
        List<JTabbedPane> panes = new ArrayList<>();
        collect(frame, JTabbedPane.class, panes);
        return panes.isEmpty() ? 0 : panes.get(0).getTabCount();
    }

    private static JTextPane findEditableRepeaterPane(SuiteFrame frame) {
        frame.selectTool("repeater");
        List<MessageEditor> editors = new ArrayList<>();
        collect(frame, MessageEditor.class, editors);
        for (MessageEditor me : editors) {
            List<JTextPane> panes = new ArrayList<>();
            collect(me, JTextPane.class, panes);
            for (JTextPane p : panes) {
                if (p.isEditable() && p.getDocument().getLength() > 0) return p;
            }
        }
        return null;
    }

    private static boolean hasSelectedTableRow(Container root) {
        List<JTable> tables = new ArrayList<>();
        collect(root, JTable.class, tables);
        for (JTable t : tables) {
            if (t.getRowCount() > 0 && t.getSelectedRow() >= 0) return true;
        }
        return false;
    }

    private static void selectFirstTableRow(Container root) {
        List<JTable> tables = new ArrayList<>();
        collect(root, JTable.class, tables);
        for (JTable t : tables) {
            if (t.isShowing() && t.getRowCount() > 0) {
                t.setRowSelectionInterval(0, 0);
                return;
            }
        }
        for (JTable t : tables) {
            if (t.getRowCount() > 0) {
                t.setRowSelectionInterval(0, 0);
                return;
            }
        }
    }

    private static void seedSyntheticDemo(SuiteContext ctx) {
        Scope.Rule rule = Scope.Rule.prefix("https://preview-app.example.invalid", true);
        if (rule != null) ctx.scope().include().add(rule);

        HttpService svc = new HttpService("preview-app.example.invalid", 443, true);

        addSyntheticExchange(ctx, svc,
                "GET / HTTP/1.1\r\nHost: preview-app.example.invalid\r\nUser-Agent: AxiomPreview/1.0\r\nAccept: text/html\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 92\r\n\r\n"
                        + "<html><head><title>Synthetic Preview Portal</title></head><body>Demo Landing</body></html>",
                18);

        HttpMessage loginReq = new HttpMessage(Bytes.bytes(
                "GET /login HTTP/1.1\r\nHost: preview-app.example.invalid\r\nUser-Agent: AxiomPreview/1.0\r\nAccept: text/html\r\n\r\n"));
        HttpMessage loginResp = new HttpMessage(Bytes.bytes(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 99\r\n\r\n"
                        + "<html><head><title>Synthetic Sign In</title></head><body><form action=\"/api/v1/session\"></form></body></html>"));
        addSyntheticExchange(ctx, svc, loginReq, loginResp, 24);

        addSyntheticExchange(ctx, svc,
                "POST /api/v1/session HTTP/1.1\r\nHost: preview-app.example.invalid\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n"
                        + "{\"user\":\"demo-preview\",\"mode\":\"synthetic\"}",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 71\r\n\r\n"
                        + "{\"status\":\"synthetic-ok\",\"role\":\"viewer\",\"note\":\"FICTIONAL DEMO DATA\"}",
                31);

        HttpMessage profileReq = new HttpMessage(Bytes.bytes(
                "GET /api/v1/profile?id=42 HTTP/1.1\r\nHost: preview-app.example.invalid\r\nX-Preview: synthetic-profile\r\nAccept: application/json\r\n\r\n"));
        HttpMessage profileResp = new HttpMessage(Bytes.bytes(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 72\r\n\r\n"
                        + "{\"id\":42,\"display\":\"Synthetic Preview User\",\"env\":\"fictional-offline\"}"));
        addSyntheticExchange(ctx, svc, profileReq, profileResp, 15);

        ctx.store().replaceAll(ctx.store().all());
        ctx.sendTo("repeater", svc, profileReq.copy(), profileResp.copy(), "Synthetic 1");
        ctx.sendTo("intruder", svc, profileReq.copy(), profileResp.copy(), "Synthetic 1");
        ctx.sendTo("decoder", null, new HttpMessage(Bytes.bytes("example=U3ludGhldGlj")), null, null);
        ctx.alert("suite", "SYNTHETIC RESTRICTED PREVIEW: proxy listeners, extensions, and external network disabled");
    }

    private static void addSyntheticExchange(SuiteContext ctx, HttpService svc, String reqRaw, String respRaw, long ms) {
        addSyntheticExchange(ctx, svc, new HttpMessage(Bytes.bytes(reqRaw)), new HttpMessage(Bytes.bytes(respRaw)), ms);
    }

    private static void addSyntheticExchange(SuiteContext ctx, HttpService svc, HttpMessage req, HttpMessage resp, long ms) {
        LogEntry e = new LogEntry("proxy", svc, req);
        e.setResponse(resp);
        e.setDurationMillis(ms);
        e.setRemoteIp("192.0.2.10"); // RFC 5737 TEST-NET-1 documentation IP
        e.setNotes("SYNTHETIC DEMO ENTRY");
        ctx.store().add(e);
        ctx.siteMapChanged(e);
    }

    static void verifyIsolation(SuiteContext ctx, SuiteFrame frame) {
        if (ctx.canScan() || ctx.proxyPort() != -1)
            throw new AssertionError("Operational routing active in restricted preview");
        for (ToolModule m : ctx.tools()) {
            if (m instanceof ProxyTool pt && pt.server() != null) {
                for (ProxyListener l : pt.server().listeners()) {
                    if (l.running) throw new AssertionError("ProxyListener unexpectedly marked running: " + l.port);
                }
            }
        }
        List<String> threadNames = new ArrayList<>();
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            String n = t.getName();
            threadNames.add(n);
            String nl = n.toLowerCase(java.util.Locale.ROOT);
            if (nl.contains("live-passive") || nl.contains("zapengine")
                    || nl.contains("extension-load") || nl.contains("opensuite-schedule")) {
                throw new AssertionError("Disallowed background service thread active: " + n);
            }
        }
        System.out.println("ISOLATION_CHECK_OK proxyPort=-1 threads=" + threadNames.size());
    }

    static void captureWindows(SuiteFrame mainFrame, Path file) throws Exception {
        int capW = Math.max(800, mainFrame.getWidth());
        int capH = Math.max(600, mainFrame.getHeight());
        BufferedImage img = new BufferedImage(capW, capH, BufferedImage.TYPE_INT_ARGB);
        SwingUtilities.invokeAndWait(() -> {
            Graphics2D g = img.createGraphics();
            try {
                Object hints = Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
                if (hints instanceof Map<?, ?> m) g.addRenderingHints(m);
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Theme.textSmoothing(g);

                g.setColor(Theme.BG);
                g.fillRect(0, 0, capW, capH);

                mainFrame.validate();
                mainFrame.paintAll(g);

                for (Window w : Window.getWindows()) {
                    if (w == mainFrame || !w.isShowing()) continue;
                    w.validate();
                    Rectangle b = w.getBounds();
                    if (b.width <= 0 || b.height <= 0) continue;
                    g.setColor(new Color(0, 0, 0, 28));
                    g.fillRect(0, 0, capW, capH);
                    g.setColor(new Color(0, 0, 0, 48));
                    g.fillRoundRect(b.x + 4, b.y + 6, b.width, b.height, 8, 8);
                    Graphics2D wg = (Graphics2D) g.create(b.x, b.y, b.width, b.height);
                    try {
                        w.paintAll(wg);
                    } finally {
                        wg.dispose();
                    }
                }
            } finally {
                g.dispose();
            }
        });

        long varianceCheck = 0;
        int first = img.getRGB(10, 10);
        for (int y = 0; y < capH; y += 20) {
            for (int x = 0; x < capW; x += 20) {
                if (img.getRGB(x, y) != first) varianceCheck++;
            }
        }
        if (varianceCheck < 50) {
            throw new AssertionError("Captured frame appears blank/uniform (non-matching samples=" + varianceCheck + ")");
        }
        File f = file.toFile();
        if (!ImageIO.write(img, "png", f)) {
            throw new IllegalStateException("Failed to write PNG: " + file);
        }
        System.out.println("CAPTURED " + file.getFileName() + " dims=" + capW + "x" + capH
                + " size=" + Files.size(file) + " nonUniformSamples=" + varianceCheck);
    }

    private static void pauseUi(long ms) throws Exception {
        Thread.sleep(ms);
        SwingUtilities.invokeAndWait(() -> {
            for (Window w : Window.getWindows()) {
                w.validate();
                w.repaint();
            }
        });
        Thread.sleep(150);
    }

    private static void selectInnerTab(Container root, String title) {
        List<JTabbedPane> panes = new ArrayList<>();
        collect(root, JTabbedPane.class, panes);
        for (JTabbedPane tp : panes) {
            for (int i = 0; i < tp.getTabCount(); i++) {
                String t = tp.getTitleAt(i);
                if (t != null && t.equalsIgnoreCase(title)) {
                    tp.setSelectedIndex(i);
                    return;
                }
            }
        }
    }

    private static <T extends Component> void collect(Container root, Class<T> cls, List<T> out) {
        for (Component c : root.getComponents()) {
            if (cls.isInstance(c)) out.add(cls.cast(c));
            if (c instanceof Container ct) collect(ct, cls, out);
        }
    }
}
