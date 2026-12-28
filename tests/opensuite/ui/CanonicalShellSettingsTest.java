package opensuite.ui;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.SettingsDialogHost;
import opensuite.ui.api.SettingsDialogHost.PageSpec;
import opensuite.ui.api.SettingsDialogHost.ScopeKind;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.WorkbenchHost;
import opensuite.ui.api.WorkbenchHost.ExecutionProfile;
import opensuite.ui.api.WorkbenchHost.ToolDescriptor;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.SidePanelSettings;

import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import java.awt.Rectangle;
import java.awt.Window;
import java.awt.image.BufferedImage;
import java.awt.event.WindowEvent;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Verifies canonical shell consolidation (WorkbenchShell + SettingsWindow)
 * across offline preview and restricted laboratory hosts, Settings lifecycle,
 * keyboard shortcuts, telemetry truthfulness, and fail-closed capability gates.
 */
public final class CanonicalShellSettingsTest implements Runnable {

    @Override
    public void run() {
        System.setProperty("opensuite.test.inMemorySettings", "true");
        System.setProperty("opensuite.test.syntheticDashboard", "true");
        System.setProperty("opensuite.preview.restricted", "true");
        Harness.suite("CanonicalShellSettingsTest");
        Harness.test("shared_shell_class_identity", () -> {
            try { verifySharedShellClassIdentity(); } catch (Throwable e) {
                Throwable root = e.getCause() != null ? e.getCause() : e;
                root.printStackTrace();
                throw new RuntimeException(root);
            }
        });
        Harness.test("settings_lifecycle_and_rollback", () -> {
            try { verifySettingsLifecycleAndRollback(); } catch (Throwable e) {
                Throwable root = e.getCause() != null ? e.getCause() : e;
                root.printStackTrace();
                throw new RuntimeException(root);
            }
        });
        Harness.test("fail_closed_host_contracts", CanonicalShellSettingsTest::verifyFailClosedHostContracts);
        Harness.test("keyboard_navigation_and_telemetry", () -> {
            try { verifyKeyboardNavigationAndTelemetry(); } catch (Exception e) { throw new RuntimeException(e); }
        });
        Harness.test("destination tabs show independent activity without shifting", () -> {
            try { verifyTabActivity(); } catch (Exception e) { throw new AssertionError(e); }
        });
        System.out.println("CANONICAL_SHELL_SETTINGS_PASS");
    }

    private static int[] tabPixels(JTabbedPane tabs, int index, boolean dot) {
        Rectangle bounds = tabs.getBoundsAt(index);
        var image = new BufferedImage(tabs.getWidth(), bounds.y + bounds.height, BufferedImage.TYPE_INT_RGB);
        var g = image.createGraphics();
        try { tabs.printAll(g); } finally { g.dispose(); }
        int split = bounds.width - Theme.TAB_PADDING;
        return image.getRGB(bounds.x + (dot ? split : 0), bounds.y, dot ? Theme.TAB_PADDING : split,
                bounds.height, null, 0, dot ? Theme.TAB_PADDING : split);
    }

    private static void verifyToolIcons(JTabbedPane tabs) {
        var shapes = new java.util.HashSet<String>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            Icon icon = tabs.getIconAt(i);
            String title = tabs.getTitleAt(i);
            Expect.notNull(icon, "icon for " + title);
            int size = icon.getIconWidth();
            Expect.equal(icon.getIconHeight(), size, "square icon for " + title);
            var image = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
            var g = image.createGraphics();
            try { icon.paintIcon(tabs, g, 0, 0); } finally { g.dispose(); }
            int[] pixels = image.getRGB(0, 0, size, size, null, 0, size);
            Expect.isTrue(java.util.Arrays.stream(pixels).anyMatch(rgb -> rgb != 0), "visible icon for " + title);
            Expect.isTrue(shapes.add(java.util.Arrays.toString(pixels)), "distinct icon for " + title);
        }
    }

    private static void verifyHandbook(SuiteFrame frame) {
        JTabbedPane tabs = frame.tabsPane();
        int original = tabs.getSelectedIndex();
        try {
            int diagrams = 0;
            for (var chapter : Handbook.chapters()) {
                Expect.isTrue(!chapter.html().contains("flowchart TD"), "Mermaid stays out of article text");
                for (var entry : chapter.sources().entrySet()) {
                    Expect.isTrue(chapter.html().contains("#source-" + entry.getKey()), "source available on demand");
                    Expect.isTrue(!entry.getValue().isBlank(), "diagram source retained");
                    diagrams++;
                }
            }
            Expect.isTrue(diagrams > 0, "reader discovered diagrams");
        } catch (java.io.IOException e) { throw new AssertionError(e); }
        int index = tabs.indexOfTab("handbook");
        Expect.equal(index, tabs.indexOfTab("extensions") + 1, "handbook follows extensions");
        frame.selectTool("handbook");
        Expect.equal(tabs.getSelectedIndex(), index, "selects the native handbook tab");
        var book = (Handbook) tabs.getSelectedComponent();
        Expect.isTrue(book.getComponent(0) instanceof HandbookReader, "native reader loaded");
        var reader = book.getComponent(0);
        Handbook.open(frame, "guide-acheck");
        Expect.isTrue(book.getComponent(0) == reader, "chapter links reuse the reader");
        tabs.setSelectedIndex(original);
    }

    private static void verifyNarrowNavigation(JTabbedPane tabs) {
        int selected = tabs.getSelectedIndex();
        var original = tabs.getSize();
        try {
            tabs.setSize(original.width / 2, original.height);
            tabs.doLayout();
            int right = tabs.getWidth() - tabs.getInsets().right;
            JButton forward = null;
            for (var child : tabs.getComponents()) {
                if (child instanceof JButton arrow && arrow.isVisible()) {
                    Expect.isTrue(arrow.getX() + arrow.getWidth() <= right, "scroll arrow clears toolbar");
                    if (arrow.isEnabled()) forward = arrow;
                }
            }
            Expect.notNull(forward, "can scroll to hidden tools");
            int left = tabs.getBoundsAt(0).x;
            forward.doClick(0);
            Expect.isTrue(tabs.getBoundsAt(0).x < left, "scroll reveals later tools");
        } finally {
            tabs.setSize(original);
            tabs.doLayout();
            Expect.equal(tabs.getSelectedIndex(), selected, "resizing keeps selected tool");
        }
    }

    private static void verifyTabActivity() throws Exception {
        var ctx = new SuiteContext();
        var frame = new AtomicReference<SuiteFrame>();
        var before = new AtomicReference<int[]>();
        var dots = new AtomicReference<int[]>();
        var position = new AtomicReference<Rectangle>();
        try {
            SwingUtilities.invokeAndWait(() -> {
                var sf = new SuiteFrame(ctx, Main.TITLE);
                frame.set(sf);
                for (String id : List.of("source", "alpha", "beta", "quiet")) {
                    sf.register(new ToolModule() {
                        public String name() { return id; }
                        public Tab[] tabs() { return new Tab[]{new Tab(id, new JPanel())}; }
                    });
                    if (!id.equals("quiet")) ctx.registerSink(id, (svc, req, resp, caption) -> {});
                }
                sf.buildUi();
                sf.setSize(1100, 600);
                sf.addNotify();
                sf.validate();
            });
            SwingUtilities.invokeAndWait(() -> {
                JTabbedPane tabs = frame.get().tabsPane();
                Expect.notNull(tabs.getIconAt(1), "a contributed tool has a fallback icon");
                before.set(tabPixels(tabs, 1, false));
                dots.set(tabPixels(tabs, 1, true));
                position.set(tabs.getBoundsAt(2));
            });
            ctx.sendTo("alpha", null, null, null, null);
            ctx.sendTo("alpha", null, null, null, null);
            ctx.sendFrame("beta", null, null);
            ctx.sendTo("quiet", null, null, null, null);
            SwingUtilities.invokeAndWait(() -> {
                var sf = frame.get();
                var tabs = sf.tabsPane();
                Expect.equal(sf.selectedTool(), "source", "notification leaves focus in place");
                Expect.equal(tabs.getTitleAt(1), "alpha", "no title decoration");
                Expect.equal(tabs.getBoundsAt(2), position.get(), "neighbour position");
                Expect.isFalse(java.util.Arrays.equals(before.get(), tabPixels(tabs, 1, false)), "text illuminated");
                Expect.isFalse(java.util.Arrays.equals(dots.get(), tabPixels(tabs, 1, true)), "dot visible");
                Expect.isTrue(java.util.Arrays.equals(dots.get(), tabPixels(tabs, 3, true)), "no sink, no activity");
                var beta = tabPixels(tabs, 2, false);
                Icon icon = tabs.getIconAt(1);
                tabs.updateUI();
                sf.validate();
                Expect.isTrue(tabs.getIconAt(1) == icon, "theme refresh preserves the tool icon");
                sf.countTool("alpha", 4);
                Expect.isTrue(tabs.getIconAt(1) == icon, "count changes preserve the tool icon");
                sf.countTool("alpha", 0);
                sf.validate();
                Expect.isFalse(java.util.Arrays.equals(before.get(), tabPixels(tabs, 1, false)), "send survives UI and count changes");
                sf.selectTool("alpha");
                ctx.sendTo("alpha", null, null, null, null);
                sf.selectTool("source");
                Expect.isTrue(java.util.Arrays.equals(before.get(), tabPixels(tabs, 1, false)), "opening clears activity");
                Expect.isTrue(java.util.Arrays.equals(beta, tabPixels(tabs, 2, false)), "second destination stays marked");
                sf.selectTool("beta");
                sf.selectTool("source");
                Expect.isFalse(java.util.Arrays.equals(beta, tabPixels(tabs, 2, false)), "frame mark clears independently");
            });
        } finally {
            if (frame.get() != null) SwingUtilities.invokeAndWait(frame.get()::dispose);
        }
    }

    private static void verifySharedShellClassIdentity() throws Exception {
        // 1. Desktop / offline preview SuiteFrame must be a WorkbenchShell subclass
        Expect.isTrue(WorkbenchShell.class.isAssignableFrom(SuiteFrame.class),
                "SuiteFrame extends canonical WorkbenchShell");

        SuiteContext ctx = new SuiteContext();
        ctx.settings().setBool("ext.reloadOnStartup", false);
        ctx.settings().setBool("startup.pauseTasks", true);
        ctx.settings().setBool("suite.noConfirmClose", true);
        AtomicReference<SuiteFrame> previewRef = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            SuiteFrame sf = new SuiteFrame(ctx, Main.TITLE);
            try {
                Bootstrap.registerTools(ctx, sf, Path.of("/tmp/nonexistent-opensuite-home"));
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
            sf.buildUi();
            sf.setBounds(0, 0, 1366, 768);
            sf.setVisible(true);
            previewRef.set(sf);
        });
        SuiteFrame sf = previewRef.get();
        try {
            SwingUtilities.invokeAndWait(() -> {
                ExecutionProfile expectedProfile = PreviewMode.ACTIVE
                        ? ExecutionProfile.OFFLINE_PREVIEW : ExecutionProfile.DESKTOP;
                Expect.equal(sf.host().executionProfile(), expectedProfile,
                        "execution profile matches PreviewMode.ACTIVE");
                Expect.isTrue(sf.getTitle().startsWith("Axiom Suite"),
                        "Axiom Suite brand in preview title");
                Expect.isTrue(sf.profileBadgeLabel().getText().contains(expectedProfile.label()),
                        "profile badge identifies " + expectedProfile.label());
                Expect.equal(sf.tabsPane().getTabCount(), 10, "desktop tools plus the handbook");
                verifyHandbook(sf);
                verifyToolIcons(sf.tabsPane());
                verifyNarrowNavigation(sf.tabsPane());
                Expect.isTrue(sf.tabsPane().indexOfTab("Appearance") < 0,
                        "no extra Appearance tab in canonical shell");
                Expect.equal(sf.browserActionButton().isEnabled(), !PreviewMode.ACTIVE,
                        "Browser action gated by PreviewMode.ACTIVE");
                if (PreviewMode.ACTIVE) {
                    Expect.isTrue(sf.allIssuesButton().getToolTipText().contains("synthetic preview items"),
                            "All issues tooltip identifies synthetic preview items");
                }
                // Open SettingsWindow from canonical SuiteFrame
                sf.openSettings("User interface > Appearance");
                SettingsWindow sw = SettingsWindow.activeWindow();
                Expect.notNull(sw, "SettingsWindow opens from SuiteFrame");
                Expect.equal(sw.getClass(), SettingsWindow.class, "canonical SettingsWindow class");
                Expect.isTrue(sw.getTitle().startsWith("Axiom Suite"),
                        "Axiom Suite brand in SettingsWindow title");
                Expect.notNull(SettingsWindow.findAppearancePage(), "AppearancePage mounted in SettingsWindow");
                SettingsWindow.closeActiveWindow();
            });
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                SettingsWindow.closeActiveWindow();
                sf.dispose();
            });
        }
    }

    private static void verifySettingsLifecycleAndRollback() throws Exception {
        Settings settings = new Settings();
        ThemeManager.apply(ThemeProfile.slateTeal(), settings);
        SettingsHost host = SettingsHost.of(settings, CapabilitySet.laboratory());
        AtomicInteger constructedForbidden = new AtomicInteger();

        SettingsDialogHost labDialogHost = new SettingsDialogHost() {
            @Override public SettingsHost settingsHost() { return host; }
            @Override public List<PageSpec> pages() {
                List<PageSpec> out = new ArrayList<>();
                out.add(new PageSpec("User interface", "Appearance", ScopeKind.USER, true, "",
                        () -> new AppearancePage(host, Path.of("/tmp/nonexistent-profiles"), CapabilitySet.laboratory())));
                out.add(new PageSpec("User interface", "Display", ScopeKind.USER, true, "",
                        () -> SidePanelSettings.display(host, () -> SettingsWindow.selectPage("User interface > Appearance"))));
                out.add(new PageSpec("User interface", "Side panel", ScopeKind.USER, true, "",
                        () -> SidePanelSettings.sidePanel(settings)));
                out.add(new PageSpec("Tools", "Proxy", ScopeKind.BOTH, false, "Excluded in lab",
                        () -> { constructedForbidden.incrementAndGet(); return new JPanel(); }));
                return out;
            }
        };

        AtomicReference<WorkbenchShell> shellRef = new AtomicReference<>();
        AtomicBoolean closed = new AtomicBoolean();
        WorkbenchHost labShellHost = new WorkbenchHost() {
            @Override public SettingsHost settingsHost() { return host; }
            @Override public SettingsDialogHost settingsDialogHost() { return labDialogHost; }
            @Override public ExecutionProfile executionProfile() { return ExecutionProfile.DISPOSABLE_LAB; }
            @Override public String windowTitle() { return "Axiom Suite  •  Disposable restricted laboratory"; }
            @Override public List<ToolDescriptor> tools() {
                return List.of(
                        new ToolDescriptor("dashboard", "Dashboard", true, "", new JPanel()),
                        new ToolDescriptor("target", "Target", true, "", new JPanel()),
                        new ToolDescriptor("proxy", "Proxy", true, "", new JPanel()),
                        new ToolDescriptor("intruder", "Intruder", false, "Excluded", null),
                        new ToolDescriptor("repeater", "Repeater", true, "", new JPanel())
                );
            }
            @Override public boolean showEndSessionAction() { return true; }
            @Override public void requestClose() { closed.set(true); }
            @Override public void openSettings(Window owner, String initialPath) {
                SettingsWindow.open(owner, labDialogHost, initialPath);
            }
        };

        SwingUtilities.invokeAndWait(() -> {
            WorkbenchShell sh = new WorkbenchShell(labShellHost);
            sh.setBounds(0, 0, 1366, 768);
            sh.setVisible(true);
            shellRef.set(sh);
        });
        WorkbenchShell sh = shellRef.get();
        try {
            SwingUtilities.invokeAndWait(() -> {
                Expect.isTrue(sh.tabsPane().indexOfTab("handbook") == -1, "restricted tool set unchanged");
                // Click gear button to open SettingsWindow
                sh.settingsActionButton().doClick(0);
                SettingsWindow sw = SettingsWindow.activeWindow();
                Expect.notNull(sw, "gear button opens SettingsWindow");
                AppearancePage ap = SettingsWindow.findAppearancePage();
                Expect.notNull(ap, "AppearancePage active");

                // Prohibited Tools > Proxy page must never invoke its factory
                SettingsWindow.selectPage("Tools > Proxy");
                Expect.equal(constructedForbidden.get(), 0, "disabled page never constructs backend");

                // Switch back to Appearance, apply Light + 15px editor font + 5 layout keys
                SettingsWindow.selectPage("User interface > Appearance");
                ap = SettingsWindow.findAppearancePage();
                ap.selectProfile(ThemeProfile.light());
                ap.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "15");
                ap.setDraftWorkspaceLayout(WorkspaceLayout.KEY_INSPECTOR_WIDTH, "310");
                ap.applyDraft();
                Expect.equal(Theme.activeProfile().id(), "classic-light-custom", "applied light theme");
                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "applied 15px editor font");

                // Custom profile persistence must fail closed in laboratory mode
                try {
                    ap.saveCustomDraft();
                    throw new AssertionError("saveCustomDraft must fail closed without PROFILE_PERSISTENCE");
                } catch (SecurityException expected) {}

                // Make dirty draft then close window -> must roll back to committed light / 15px
                ap.selectProfile(ThemeProfile.dark());
                ap.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "18");
                Expect.isTrue(ap.isDirty(), "draft is dirty before window close");
                sw.dispatchEvent(new WindowEvent(sw, WindowEvent.WINDOW_CLOSING));
                sw.dispose();
                Expect.equal(Theme.activeProfile().id(), "classic-light-custom", "window close rolls back theme");
                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "window close rolls back font size");

                // End session action must trigger host.requestClose()
                sh.endSessionButton().doClick(0);
                Expect.isTrue(closed.get(), "End session invokes requestClose");
            });
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                SettingsWindow.closeActiveWindow();
                sh.dispose();
            });
        }
    }

    private static void verifyFailClosedHostContracts() {
        Settings settings = new Settings();
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.laboratory());
        SettingsDialogHost dh = new SettingsDialogHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public List<PageSpec> pages() { return List.of(); }
        };
        WorkbenchHost wh = new WorkbenchHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public SettingsDialogHost settingsDialogHost() { return dh; }
            @Override public ExecutionProfile executionProfile() { return ExecutionProfile.DISPOSABLE_LAB; }
            @Override public String windowTitle() { return "Axiom Suite"; }
            @Override public List<ToolDescriptor> tools() { return List.of(); }
        };

        assertSecurityException(() -> wh.openBrowser(null));
        assertSecurityException(() -> wh.openCommandPalette(null));
        assertSecurityException(() -> wh.openSearch(null));
        assertSecurityException(wh::eventLogPanel);
        assertSecurityException(wh::allIssuesPanel);
        assertSecurityException(() -> dh.buildManageGlobalMenu(null, java.util.Map.of()));
        assertSecurityException(() -> dh.buildSectionGearMenu(null, java.util.Map.of(), "p", true));
        assertSecurityException(dh::buildConfigLibrary);
    }

    private static void assertSecurityException(Runnable action) {
        try {
            action.run();
            throw new AssertionError("Expected SecurityException");
        } catch (SecurityException expected) {
            // Expected fail-closed behavior
        }
    }

    private static void verifyKeyboardNavigationAndTelemetry() throws Exception {
        Settings settings = new Settings();
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.laboratory());
        SettingsDialogHost dh = new SettingsDialogHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public List<PageSpec> pages() { return List.of(); }
        };
        WorkbenchHost wh = new WorkbenchHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public SettingsDialogHost settingsDialogHost() { return dh; }
            @Override public ExecutionProfile executionProfile() { return ExecutionProfile.DISPOSABLE_LAB; }
            @Override public String windowTitle() { return "Axiom Suite"; }
            @Override public List<ToolDescriptor> tools() {
                return List.of(
                        new ToolDescriptor("dashboard", "Dashboard", true, "", new JPanel()),
                        new ToolDescriptor("target", "Target", true, "", new JPanel()),
                        new ToolDescriptor("proxy", "Proxy", true, "", new JPanel()),
                        new ToolDescriptor("intruder", "Intruder", false, "Excluded", null),
                        new ToolDescriptor("repeater", "Repeater", true, "", new JPanel())
                );
            }
            @Override public TelemetrySnapshot readTelemetry() {
                return new TelemetrySnapshot(" ", "JVM heap: 64.0MB / 256 MiB", 0.25,
                        "JVM heap: 64.0MB of 256 MiB", true);
            }
        };

        AtomicReference<WorkbenchShell> ref = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            WorkbenchShell shell = new WorkbenchShell(wh);
            ref.set(shell);
            Expect.equal(shell.tabsPane().getSelectedIndex(), 0, "starts on Dashboard");
            verifyToolIcons(shell.tabsPane());
            shell.cycleEnabledTab(1);
            Expect.equal(shell.tabsPane().getSelectedIndex(), 1, "cycles to Target");
            shell.cycleEnabledTab(1);
            Expect.equal(shell.tabsPane().getSelectedIndex(), 2, "cycles to Proxy");
            shell.cycleEnabledTab(1);
            Expect.equal(shell.tabsPane().getSelectedIndex(), 4, "skips disabled Intruder to Repeater");
            shell.selectNthEnabledTab(2);
            Expect.equal(shell.tabsPane().getSelectedIndex(), 2, "Alt+3 selects 3rd enabled tab (Proxy)");
            Expect.isTrue(shell.memoryLabel().getText().contains("JVM heap:")
                    && shell.memoryLabel().getText().contains("256 MiB"),
                    "truthful JVM heap telemetry");
        });
        SwingUtilities.invokeAndWait(() -> ref.get().dispose());
    }

    public static void main(String[] args) {
        new CanonicalShellSettingsTest().run();
        System.exit(Harness.report());
    }
}
