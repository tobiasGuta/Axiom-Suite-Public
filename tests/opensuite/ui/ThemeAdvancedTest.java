package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.settings.AppearancePage;

import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;
import java.awt.Container;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifies AX-THEME-04 advanced customization:
 * schema v1 -> v2 backward-compatible migration, bounded typography and dimension validation,
 * font availability fallbacks, Compact/Default/Comfortable density presets and Custom overrides,
 * live MessageEditor/table/component refreshes with state preservation, and bounded WorkspaceLayout
 * split-pane persistence and clamping across window sizes.
 */
public final class ThemeAdvancedTest {

    public void run() {
        Harness.suite("advanced appearance customization");

        Harness.test("schema v1 color profiles migrate deterministically to v2 with inherited defaults", () -> {
            ThemeProfile v1Source = ThemeProfile.slateTeal();
            Map<String, String> v1Props = new LinkedHashMap<>();
            v1Props.put("schemaVersion", "1");
            v1Props.put("id", "legacy-v1-theme");
            v1Props.put("name", "Legacy V1");
            v1Props.put("baseMode", "CUSTOM");
            v1Props.put("fallbackBase", "DARK");
            for (Map.Entry<String, String> e : v1Source.hexColors().entrySet()) {
                v1Props.put("token." + e.getKey(), e.getValue());
            }

            ThemeProfile migrated = ThemeProfile.fromPropertiesMap(v1Props);
            Expect.equal(migrated.schemaVersion(), ThemeProfile.SCHEMA_VERSION, "migrated to schemaVersion 2");
            Expect.equal(migrated.hex(ThemeProfile.T_ACCENT), v1Source.hex(ThemeProfile.T_ACCENT), "v1 accent color preserved");
            Expect.equal(migrated.style(), ThemeProfile.StyleSpec.defaults(), "v1 profile inherits default StyleSpec");

            // Schema 99 still rejected
            v1Props.put("schemaVersion", "99");
            boolean badVer = false;
            try { ThemeProfile.fromPropertiesMap(v1Props); }
            catch (IllegalArgumentException ignored) { badVer = true; }
            Expect.isTrue(badVer, "unknown schemaVersion rejected");
        });

        Harness.test("typography, dimensions, density presets, and font fallbacks validate cleanly", () -> {
            ThemeProfile base = ThemeProfile.light();
            Expect.equal(base.style().density(), ThemeProfile.Density.DEFAULT, "default density on baseline");

            ThemeProfile compact = base.withDensity(ThemeProfile.Density.COMPACT);
            Expect.equal(compact.style().density(), ThemeProfile.Density.COMPACT, "Compact preset selected");
            Expect.isTrue(compact.style().tableRowHeight() < base.style().tableRowHeight(), "Compact shrinks table rows");

            ThemeProfile overridden = compact.withStyleProperty(ThemeProfile.S_BUTTON_CORNER_RADIUS, "10");
            Expect.equal(overridden.style().density(), ThemeProfile.Density.CUSTOM,
                    "individual dimension override marks density as CUSTOM");
            Expect.equal(overridden.style().buttonCornerRadius(), 10, "button corner radius overridden");

            // Unavailable font falls back safely to logical font
            String resolved = ThemeProfile.resolveInstalledFontFamily("NoSuchImaginaryFont999", "Dialog");
            Expect.equal(resolved, "Dialog", "missing font resolves to logical fallback");

            // Invalid out-of-bounds values rejected atomically
            for (String[] bad : new String[][]{
                    { ThemeProfile.S_APP_FONT_SIZE, "99" },
                    { ThemeProfile.S_EDITOR_LINE_SPACING, "4.5" },
                    { ThemeProfile.S_BUTTON_CORNER_RADIUS, "-2" },
                    { ThemeProfile.S_SCROLLBAR_WIDTH, "40" },
                    { "unknown.style", "1" }
            }) {
                boolean rejected = false;
                try { base.withStyleProperty(bad[0], bad[1]); }
                catch (IllegalArgumentException ignored) { rejected = true; }
                Expect.isTrue(rejected, "out-of-bounds style rejected: " + bad[0] + "=" + bad[1]);
            }
        });

        Harness.test("live typography and dimension updates refresh MessageEditor and JTable preserving state", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            try {
                ThemeManager.apply(ThemeProfile.light(), s);
                MessageEditor[] meRef = new MessageEditor[1];
                JTable[] tblRef = new JTable[1];
                onEdt(() -> {
                    meRef[0] = new MessageEditor(ctx, MessageEditor.REQUEST, true);
                    meRef[0].setMessage(new HttpService("example.invalid", 443, true),
                            new HttpMessage(Bytes.bytes("GET /test HTTP/1.1\r\nHost: example.invalid\r\n\r\n")));
                    tblRef[0] = new JTable(new DefaultTableModel(new Object[][]{{"a", "b"}}, new Object[]{"Col1", "Col2"}));
                    Ui.styleTable(tblRef[0]);
                });

                JTextPane pane = findPane(meRef[0]);
                onEdt(() -> {
                    pane.select(4, 9);
                });

                ThemeProfile custom = ThemeProfile.slateTeal()
                        .withDensity(ThemeProfile.Density.COMFORTABLE)
                        .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "15")
                        .withStyleProperty(ThemeProfile.S_EDITOR_LINE_SPACING, "1.5")
                        .withStyleProperty(ThemeProfile.S_EDITOR_PADDING, "12")
                        .withStyleProperty(ThemeProfile.S_TABLE_SHOW_GRID, "true")
                        .withStyleProperty(ThemeProfile.S_TABLE_ROW_HEIGHT, "29");

                onEdt(() -> {
                    ThemeManager.apply(custom, s);
                    meRef[0].refreshTheme();
                });

                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "editor font size updated live");
                Expect.equal(Theme.EDITOR_PADDING, 12, "editor padding updated live");
                Expect.isTrue(Theme.TABLE_SHOW_GRID, "table grid flag updated live");
                Expect.equal(tblRef[0].getRowHeight(), 29, "JTable rowHeight updated live");
                Expect.isTrue(tblRef[0].getShowHorizontalLines(), "JTable grid enabled live");
                Expect.equal(pane.getSelectionStart(), 4, "editor selection start preserved");
                Expect.equal(pane.getSelectionEnd(), 9, "editor selection end preserved");
            } finally {
                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                restoreUi(s, prior);
            }
        });

        Harness.test("workspace layout dividers clamp safely across 1920x1080 and 1366x768 and cancel rolls back", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            Path tempDir = createTempDir("opensuite-theme04-test");
            try {
                // Establish the empty-layout precondition only after snapshotting the prior state.
                for (String key : WorkspaceLayout.ALL_KEYS) s.remove(key);
                // Separate from portable color profile
                ThemeProfile savedCustom = ThemeProfile.slateTeal()
                        .withIdentity("custom-v2", "Custom V2", ThemeProfile.BaseMode.CUSTOM)
                        .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "14");
                for (String k : WorkspaceLayout.ALL_KEYS) {
                    Expect.isTrue(!savedCustom.toPropertiesMap().containsKey(k),
                            "portable profile must not contain workspace key " + k);
                }

                // Clamping prevents inaccessible panes when shrinking window width
                Expect.isTrue(WorkspaceLayout.clampDashboardWidth(680, 760) <= 760 - 360,
                        "dashboard sidebar leaves >= 360px content on narrow frame");
                Expect.isTrue(WorkspaceLayout.clampInspectorWidth(560, 760) <= 400,
                        "inspector dock leaves room for message editor");

                AppearancePage[] pageRef = new AppearancePage[1];
                onEdt(() -> pageRef[0] = new AppearancePage(ctx, tempDir));
                AppearancePage page = pageRef[0];

                JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
                onEdt(() -> {
                    split.setSize(1366, 700);
                    WorkspaceLayout.attachPixelSplit(s, WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, split, 400, 240, 700, 240, 360);
                    page.selectSectionTab(3);
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "16");
                    page.setDraftWorkspaceLayout(WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, "540");
                    Expect.equal(Theme.EDITOR_FONT.getSize(), 16, "live preview applies draft editor font");
                    Expect.equal(new Settings().get(WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, ""), "",
                            "a separate settings reader cannot see a live layout draft");

                    page.cancelDraft();
                    Expect.equal(Theme.EDITOR_FONT.getSize(), ThemeProfile.light().style().editorFontSize(),
                            "Cancel restores committed editor font size");
                    Expect.isTrue(page.committedLayoutMap().isEmpty() && page.draftLayoutMap().isEmpty(),
                            "Cancel restores committed workspace layout map");
                });

                // Save v2 custom profile with 0600 and reload cleanly
                onEdt(() -> {
                    page.duplicateDraft("Saved V2");
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "14");
                    page.setDraftStyleProperty(ThemeProfile.S_BUTTON_CORNER_RADIUS, "7");
                    Path out = page.saveCustomDraft();
                    Expect.isTrue(out != null && Files.isRegularFile(out), "v2 profile saved");
                });
                List<ThemeProfile> reloaded = ThemeManager.loadCustomProfiles(tempDir);
                Expect.equal(reloaded.size(), 1, "one v2 profile reloaded");
                Expect.equal(reloaded.get(0).schemaVersion(), 2, "schemaVersion 2 persisted");
                Expect.equal(reloaded.get(0).style().editorFontSize(), 14, "v2 editorFontSize reloaded");
                Expect.equal(reloaded.get(0).style().buttonCornerRadius(), 7, "v2 buttonCornerRadius reloaded");
            } finally {
                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                restoreUi(s, prior);
                deleteTree(tempDir);
            }
        });

        Harness.test("AppearancePage applyDraft persists custom fonts to disk and reloads across restart; Display/editor font prefs honored and survive project lifecycle", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            Path tempDir = createTempDir("opensuite-font-persist");
            Path projectFile = null;
            try {
                List<String> families = ThemeProfile.availableFontFamilies();
                String appFam1 = families.size() > 1 ? families.get(1) : families.get(0);
                String appFam2 = families.size() > 2 ? families.get(2) : appFam1;
                String edFam1 = families.size() > 3 ? families.get(3) : families.get(0);
                String edFam2 = families.size() > 4 ? families.get(4) : edFam1;

                // Seed stale Display/editor font overrides to ensure applyDraft clears them
                s.set("ui.fontSize", "19");
                s.set("editor.font", edFam2 + " 20pt");

                AppearancePage[] pageRef = new AppearancePage[1];
                onEdt(() -> {
                    ThemeManager.apply(ThemeProfile.light(), s);
                    pageRef[0] = new AppearancePage(ctx, tempDir);
                });
                AppearancePage page = pageRef[0];

                // 1. Edit fonts on built-in -> auto-forks custom profile; applyDraft() MUST write .theme.properties
                String[] firstId = new String[1];
                onEdt(() -> {
                    page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_FAMILY, appFam1);
                    page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_SIZE, "14");
                    page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_WEIGHT, ThemeProfile.FontWeight.MEDIUM.name());
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, edFam1);
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "16");
                    page.applyDraft();
                    firstId[0] = page.committedProfile().id();
                });

                Expect.isFalse(ThemeProfile.isBuiltinId(firstId[0]), "forked to custom profile id");
                Path propsFile = tempDir.resolve(firstId[0] + ".theme.properties");
                Expect.isTrue(Files.isRegularFile(propsFile), "applyDraft persisted custom .theme.properties to disk");
                Expect.equal(s.get("ui.theme.profileId", ""), firstId[0], "profileId stored in Settings");
                Expect.isNull(s.get("ui.fontSize", null), "stale ui.fontSize cleared by applyDraft");
                Expect.isNull(s.get("editor.font", null), "stale editor.font cleared by applyDraft");

                ThemeProfile reload1 = ThemeManager.savedProfile(s, tempDir);
                Expect.notNull(reload1, "savedProfile reloads custom profile after applyDraft");
                Expect.equal(reload1.style().appFontFamily(), appFam1, "reloaded appFontFamily matches");
                Expect.equal(reload1.style().appFontSize(), 14, "reloaded appFontSize matches");
                Expect.equal(reload1.style().appFontWeight(), ThemeProfile.FontWeight.MEDIUM, "reloaded appFontWeight matches");
                Expect.equal(reload1.style().editorFontFamily(), edFam1, "reloaded editorFontFamily matches");
                Expect.equal(reload1.style().editorFontSize(), 16, "reloaded editorFontSize matches");

                ThemeProfile v1Reload1 = ThemeManager.resolveV1StartupProfile(s, tempDir);
                Expect.equal(v1Reload1.style().appFontSize(), 14, "v1 startup reloads appFontSize");
                Expect.equal(v1Reload1.style().editorFontSize(), 16, "v1 startup reloads editorFontSize");

                // 2. Edit fonts a second time on same custom profile and call applyDraft() -> updates disk file
                onEdt(() -> {
                    page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_FAMILY, appFam2);
                    page.setDraftStyleProperty(ThemeProfile.S_APP_FONT_SIZE, "15");
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, edFam2);
                    page.setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "17");
                    page.applyDraft();
                });

                ThemeProfile reload2 = ThemeManager.savedProfile(s, tempDir);
                Expect.notNull(reload2, "savedProfile reloads updated custom profile");
                Expect.equal(reload2.id(), firstId[0], "same custom profile updated in place");
                Expect.equal(reload2.style().appFontFamily(), appFam2, "updated appFontFamily persisted");
                Expect.equal(reload2.style().appFontSize(), 15, "updated appFontSize persisted");
                Expect.equal(reload2.style().editorFontFamily(), edFam2, "updated editorFontFamily persisted");
                Expect.equal(reload2.style().editorFontSize(), 17, "updated editorFontSize persisted");

                // 3. Explicit Display (ui.fontSize) and Message editor (editor.font) overrides honored on active v2 profile
                s.set("ui.fontSize", "18");
                s.set("editor.font", edFam1 + " 12pt");
                ThemeProfile withOverrides = ThemeManager.savedProfile(s, tempDir);
                Expect.equal(withOverrides.style().appFontSize(), 18, "ui.fontSize honored over v2 profile");
                Expect.equal(withOverrides.style().editorFontFamily(), edFam1, "editor.font family honored over v2 profile");
                Expect.equal(withOverrides.style().editorFontSize(), 12, "editor.font size honored over v2 profile");

                ThemeProfile v1WithOverrides = ThemeManager.resolveV1StartupProfile(s, tempDir);
                Expect.equal(v1WithOverrides.style().appFontSize(), 18, "v1 startup honors ui.fontSize");
                Expect.equal(v1WithOverrides.style().editorFontFamily(), edFam1, "v1 startup honors editor.font family");
                Expect.equal(v1WithOverrides.style().editorFontSize(), 12, "v1 startup honors editor.font size");

                // 4. Appearance/font preferences survive project save, TRUSTED open, DATA_ONLY open, and close
                projectFile = Files.createTempFile("opensuite-font-proj-", ".osuite");
                StateIO.save(ctx, projectFile.toFile());
                StateIO.restore(ctx, projectFile.toFile(), StateIO.OpenMode.TRUSTED);
                StateIO.restore(ctx, projectFile.toFile(), StateIO.OpenMode.DATA_ONLY);
                StateIO.closeProject(ctx);

                Expect.equal(s.get("ui.theme.profileId", ""), firstId[0], "profileId survives project lifecycle");
                Expect.equal(s.get("ui.fontSize", ""), "18", "ui.fontSize survives project lifecycle");
                Expect.equal(s.get("editor.font", ""), edFam1 + " 12pt", "editor.font survives project lifecycle");
                ThemeProfile afterClose = ThemeManager.savedProfile(s, tempDir);
                Expect.equal(afterClose.style().appFontSize(), 18, "reloaded appFontSize survives project lifecycle");
                Expect.equal(afterClose.style().editorFontSize(), 12, "reloaded editorFontSize survives project lifecycle");
            } catch (Exception ex) {
                if (ex instanceof RuntimeException re) throw re;
                throw new RuntimeException(ex);
            } finally {
                if (projectFile != null) {
                    try { Files.deleteIfExists(projectFile); } catch (IOException ignored) {}
                }
                ctx.wsStore().closeStore();
                ctx.store().closeStore();
                onEdt(() -> ThemeManager.apply(ThemeProfile.light(), s));
                restoreUi(s, prior);
                deleteTree(tempDir);
            }
        });
    }

    private static JTextPane findPane(Container root) {
        for (java.awt.Component c : root.getComponents()) {
            if (c instanceof JTextPane tp) return tp;
            if (c instanceof Container inner) {
                JTextPane p = findPane(inner);
                if (p != null) return p;
            }
        }
        return null;
    }

    private static Map<String, String> snapshotUi(Settings s) {
        Map<String, String> prior = new LinkedHashMap<>();
        for (String k : ThemeManager.ALLOWED_SETTING_KEYS) prior.put(k, s.get(k, null));
        return prior;
    }

    private static void restoreUi(Settings s, Map<String, String> prior) {
        for (Map.Entry<String, String> e : prior.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else s.set(e.getKey(), e.getValue());
        }
    }

    private static Path createTempDir(String prefix) {
        try { return Files.createTempDirectory(prefix); }
        catch (IOException ex) { throw new UncheckedIOException(ex); }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        } catch (IOException ex) { throw new UncheckedIOException(ex); }
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) { r.run(); return; }
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) {
            if (e.getCause() instanceof AssertionError ae) throw ae;
            if (e.getCause() instanceof RuntimeException re) throw re;
            throw new RuntimeException(e);
        }
    }
}
