package opensuite.ui;

import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.DashboardHost;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.ProxyHost;
import opensuite.ui.api.SettingsHost;
import opensuite.ui.api.TargetHost;

import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Verifies all six owner visual review corrections (Defects A-F) for AX-CANONICAL-UI-01E.
 */
public final class CanonicalVisualDefects01ETest implements Runnable {

    @Override
    public void run() {
        System.setProperty("opensuite.test.inMemorySettings", "true");
        Harness.suite("CanonicalVisualDefects01ETest");
        Harness.test("defect_a_tabstrip_contrast_all_themes", () -> {
            try { verifyDefectA_TabStripContrastAllThemes(); } catch (Exception e) { throw new RuntimeException(e); }
        });
        Harness.test("defect_b_target_narrow_reversible_stacking", () -> {
            try { verifyDefectB_TargetNarrowReversibleStacking(); } catch (Throwable e) {
                Throwable root = e.getCause() != null ? e.getCause() : e;
                root.printStackTrace();
                throw new RuntimeException(root);
            }
        });
        Harness.test("defect_c_proxy_settings_gear_icon", () -> {
            try { verifyDefectC_ProxySettingsGearIcon(); } catch (Exception e) { throw new RuntimeException(e); }
        });
        Harness.test("defect_d_normalized_mime_preserving_raw", CanonicalVisualDefects01ETest::verifyDefectD_NormalizedMimePreservingRaw);
        Harness.test("defect_e_popup_clamping_narrow_viewport", () -> {
            try { verifyDefectE_PopupClampingNarrowViewport(); } catch (Exception e) { throw new RuntimeException(e); }
        });
        Harness.test("defect_f_provenance_labels", () -> {
            try { verifyDefectF_ProvenanceLabels(); } catch (Throwable e) {
                Throwable root = e.getCause() != null ? e.getCause() : e;
                root.printStackTrace();
                throw new RuntimeException(root);
            }
        });
        System.out.println("CANONICAL_VISUAL_DEFECTS_01E_PASS");
    }

    private static void verifyDefectA_TabStripContrastAllThemes() throws Exception {
        Settings settings = new Settings();
        ThemeManager.apply(ThemeProfile.dark(), settings);
        AtomicReference<JTabbedPane> ref = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            JTabbedPane strip = new JTabbedPane();
            JPanel p1 = new JPanel();
            JPanel p2 = new JPanel();
            strip.addTab("1", p1);
            strip.addTab("2", p2);
            TabStrip.closable(strip, 0);
            TabStrip.closable(strip, 1);
            TabStrip.setGroupColor(strip.getTabComponentAt(1), new Color(0xD9, 0x77, 0x06));
            ref.set(strip);
        });
        JTabbedPane strip = ref.get();
        // Live switch Dark -> Light -> Slate Teal and check tab 0 contrast >= 4.5:1
        for (ThemeProfile p : new ThemeProfile[]{ ThemeProfile.light(), ThemeProfile.dark(), ThemeProfile.slateTeal() }) {
            SwingUtilities.invokeAndWait(() -> {
                ThemeManager.apply(p, settings);
                JComponent tab0 = (JComponent) strip.getTabComponentAt(0);
                JLabel lbl = firstLabel(tab0);
                Expect.notNull(lbl, "TabStrip label present");
                Color bg = strip.getSelectedIndex() == 0 ? Theme.SURFACE : Theme.CONTENT;
                double ratio = Ui.contrastRatio(lbl.getForeground(), bg);
                Expect.isTrue(ratio >= 4.5, "TabStrip contrast >= 4.5 in " + p.id() + ", got " + ratio);
            });
        }
    }

    private static void verifyDefectB_TargetNarrowReversibleStacking() throws Exception {
        Settings settings = new Settings();
        ThemeManager.apply(ThemeProfile.light(), settings);
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.laboratory());
        EditorHost eh = () -> sh;
        String bResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":1}";
        HttpRecord rec = HttpRecord.from(new HttpExchange(
                1, "Proxy", 48172, "http://127.0.0.1:48171", "GET", "/catalog",
                "GET /catalog HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n",
                bResp,
                200, "OK", "application/json", 8, bResp.length(), true));
        TargetHost th = new TargetHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public EditorHost editorHost() { return eh; }
            @Override public List<HttpRecord> siteMapRecords() { return List.of(rec); }
            @Override public void onSiteMapChanged(Runnable r) {}
            @Override public boolean canViewIssues() { return true; }
        };

        AtomicReference<JFrame> fRef = new AtomicReference<>();
        AtomicReference<TargetSiteMapView> tRef = new AtomicReference<>();
        AtomicReference<EditorPair> pRef = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            EditorPair pair = new EditorPair(sh,
                    new HttpEditor(eh, HttpEditor.REQUEST, false),
                    new HttpEditor(eh, HttpEditor.RESPONSE, false));
            TargetSiteMapView view = new TargetSiteMapView(th, pair);
            JFrame f = new JFrame("Target narrow test");
            f.setLayout(new BorderLayout());
            f.add(view, BorderLayout.CENTER);
            f.setBounds(0, 0, 1366, 768);
            f.setVisible(true);
            f.validate();
            view.tree().expandRow(0);
            if (view.itemsTable().getRowCount() > 0) view.itemsTable().setRowSelectionInterval(0, 0);
            pair.response().openInspector();
            view.setIssuesExpanded(true, true);
            f.validate();
            view.layoutSplitPanes();
            fRef.set(f);
            tRef.set(view);
            pRef.set(pair);
        });
        JFrame f = fRef.get();
        TargetSiteMapView view = tRef.get();
        EditorPair pair = pRef.get();
        try {
            SwingUtilities.invokeAndWait(() -> {
                Expect.equal(pair.mode(), 1,
                        "1366x768 with tree+issues expanded switches EditorPair to stacked mode=1");
                Expect.equal(pair.userPreferredMode(), 0,
                        "userPreferredMode preserved at side-by-side 0");

                // Resize to 1920x1080 -> must reversibly restore side-by-side mode=0
                f.setBounds(0, 0, 1920, 1080);
                f.validate();
                view.layoutSplitPanes();
                Expect.equal(pair.mode(), 0,
                        "1920x1080 restores EditorPair to side-by-side mode=0");
            });
        } finally {
            SwingUtilities.invokeAndWait(f::dispose);
        }
    }

    private static void verifyDefectC_ProxySettingsGearIcon() throws Exception {
        Settings settings = new Settings();
        ThemeManager.apply(ThemeProfile.light(), settings);
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.laboratory());
        EditorHost eh = () -> sh;
        ProxyHost ph = new ProxyHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public EditorHost editorHost() { return eh; }
            @Override public List<HttpRecord> history() { return List.of(); }
            @Override public void onHistoryChanged(Runnable r) {}
        };
        SwingUtilities.invokeAndWait(() -> {
            EditorPair pair = new EditorPair(sh,
                    new HttpEditor(eh, HttpEditor.REQUEST, false),
                    new HttpEditor(eh, HttpEditor.RESPONSE, false));
            ProxyView pv = new ProxyView(ph, pair);
            int idx = pv.tabsPane().indexOfTab("Proxy settings");
            Expect.isTrue(idx >= 0, "Proxy settings tab present");
            Expect.isTrue(!pv.tabsPane().isEnabledAt(idx), "Proxy settings disabled in lab");
            Icon lightIcon = pv.tabsPane().getIconAt(idx);
            Expect.notNull(lightIcon, "Proxy settings gear icon present");
            ThemeManager.apply(ThemeProfile.dark(), settings);
            Icon darkIcon = pv.tabsPane().getIconAt(idx);
            Expect.notNull(darkIcon, "Proxy settings gear icon rebound on theme switch");
        });
    }

    private static void verifyDefectD_NormalizedMimePreservingRaw() {
        Expect.equal(HttpRecord.normalizeDisplayMime("application/json"), "JSON", "application/json -> JSON");
        Expect.equal(HttpRecord.normalizeDisplayMime("text/plain; charset=utf-8"), "Text", "text/plain -> Text");
        Expect.equal(HttpRecord.normalizeDisplayMime("text/html"), "HTML", "text/html -> HTML");
        Expect.equal(HttpRecord.normalizeDisplayMime(""), "", "empty stays empty");

        String dResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";
        HttpExchange ex = new HttpExchange(1, "Proxy", 48172, "http://127.0.0.1:48171", "GET", "/api",
                "GET /api HTTP/1.1\r\nHost: 127.0.0.1:48171\r\n\r\n",
                dResp,
                200, "OK", "application/json", 2, dResp.length(), true);
        HttpRecord rec = HttpRecord.from(ex);
        Expect.equal(rec.displayMimeType(), "JSON", "displayMimeType normalized");
        Expect.equal(rec.mimeType(), "application/json", "raw mimeType unmutated");
        Expect.equal(rec.mimeCategory(), "JSON", "mimeCategory preserved");
    }

    private static void verifyDefectE_PopupClampingNarrowViewport() throws Exception {
        AtomicReference<JFrame> fRef = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            JFrame f = new JFrame("Popup clamp");
            JButton anchor = new JButton("Menu");
            f.add(anchor, BorderLayout.SOUTH);
            f.setBounds(40, 40, 800, 520);
            f.setVisible(true);
            fRef.set(f);

            JPopupMenu menu = new JPopupMenu();
            for (int i = 0; i < 32; i++) {
                menu.add(new JMenuItem("Context action item number " + i));
            }
            Ui.showPopup(menu, anchor, 780, 10);
            Expect.isTrue(menu.isVisible(), "popup visible");
            Point loc = menu.getLocationOnScreen();
            Rectangle win = f.getBounds();
            Rectangle scr = f.getGraphicsConfiguration().getBounds();
            Expect.isTrue(loc.x >= win.x && loc.x + menu.getWidth() <= scr.x + scr.width,
                    "popup horizontally inside viewport");
            Expect.isTrue(menu.getHeight() <= win.height,
                    "tall popup clamped inside 520px viewport height");
            menu.setVisible(false);
        });
        SwingUtilities.invokeAndWait(() -> fRef.get().dispose());
    }

    private static void verifyDefectF_ProvenanceLabels() throws Exception {
        Settings settings = new Settings();
        SettingsHost sh = SettingsHost.of(settings, CapabilitySet.offlinePreview());
        DashboardHost previewHost = new DashboardHost() {
            @Override public SettingsHost settingsHost() { return sh; }
            @Override public void onDashboardChanged(Runnable r) {}
            @Override public List<TaskDescriptor> tasks() {
                return List.of(new TaskDescriptor(
                        "syn-1", 1, "Synthetic fixture", "Preview item",
                        "http://127.0.0.1:48171", "Fixture only", "Synthetic fixture",
                        TaskState.PAUSED, "Paused", TaskCategory.LIVE_TASK,
                        EvidenceProvenance.SYNTHETIC_FIXTURE, -1.0,
                        false, false, false, true, 1, 2, 0, 0,
                        "0 / 0", "", "", "", false, false, null, null));
            }
            @Override public TaskDetailSnapshot detailFor(String taskId) {
                TaskDescriptor td = tasks().get(0);
                SummaryTableData tbl = new SummaryTableData(
                        "Synthetic", "folder", "", new String[]{"#"}, new int[]{40},
                        List.of(), List.of(), "Empty", "None");
                return new TaskDetailSnapshot(
                        td, tbl, "Config", null, List.of(),
                        false, false, "Metrics", List.of(),
                        "Log", "", List.of(), false, false, null);
            }
        };
        SwingUtilities.invokeAndWait(() -> {
            DashboardView dv = new DashboardView(previewHost);
            dv.selectTask("syn-1");
            List<JLabel> labels = new ArrayList<>();
            collectLabels(dv, labels);
            boolean hasSyntheticPillLabel = labels.stream()
                    .anyMatch(l -> "Synthetic:".equals(l.getText()));
            Expect.isTrue(hasSyntheticPillLabel,
                    "SYNTHETIC_FIXTURE task uses 'Synthetic:' label instead of 'Issues:'");
            Expect.isTrue(!dv.provenanceLabel().getText().isEmpty(),
                    "provenance badge populated");
        });
    }

    private static JLabel firstLabel(Container c) {
        for (Component ch : c.getComponents()) {
            if (ch instanceof JLabel l) return l;
            if (ch instanceof Container sub) {
                JLabel found = firstLabel(sub);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static void collectLabels(Component c, List<JLabel> out) {
        if (c instanceof JLabel l) out.add(l);
        if (c instanceof Container ct) {
            for (Component ch : ct.getComponents()) collectLabels(ch, out);
        }
    }

    public static void main(String[] args) {
        new CanonicalVisualDefects01ETest().run();
        System.exit(Harness.report());
    }
}
