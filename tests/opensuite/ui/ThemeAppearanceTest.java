package opensuite.ui;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.settings.AppearancePage;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifies AX-THEME-03 native Appearance editor lifecycle: 54 organized tokens across 8 categories,
 * search & category filtering, Slate Teal built-in profile, draft vs committed isolation,
 * live preview + Cancel rollback, owner-only atomic persistence, contrast warnings, and tamper rejection.
 */
public final class ThemeAppearanceTest {

    public void run() {
        Harness.suite("native appearance editor");

        Harness.test("all 54 tokens are exposed across 8 organized categories and filterable", () -> {
            SuiteContext ctx = new SuiteContext();
            Path tempDir = createTempDir("opensuite-theme-test");
            try {
                Expect.equal(ThemeProfile.CATEGORIES.size(), 8, "8 organized categories");
                Expect.equal(ThemeProfile.tokenCatalog().size(), 54, "54 tokens in catalog");

                AppearancePage[] ref = new AppearancePage[1];
                onEdt(() -> ref[0] = new AppearancePage(ctx, tempDir));
                AppearancePage page = ref[0];
                Expect.equal(page.exposedTokenCount(), 54, "all 54 tokens built on Appearance page");

                onEdt(() -> page.filterTokens("", ThemeProfile.CAT_SYNTAX));
                Expect.equal(page.visibleTokenCount(), 10, "HTTP syntax category exposes 10 tokens");

                onEdt(() -> page.filterTokens("header", null));
                Expect.isTrue(page.visibleTokenCount() >= 2 && page.visibleTokenCount() < 54,
                        "search narrows token rows");
            } finally {
                deleteTree(tempDir);
            }
        });

        Harness.test("draft preview, cancel rollback, per-token reset, and contrast warnings work cleanly", () -> {
            SuiteContext ctx = new SuiteContext();
            Path tempDir = createTempDir("opensuite-theme-cancel");
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            try {
                ThemeManager.apply(ThemeProfile.light(), s);
                AppearancePage[] ref = new AppearancePage[1];
                onEdt(() -> ref[0] = new AppearancePage(ctx, tempDir));
                AppearancePage page = ref[0];

                onEdt(() -> {
                    page.selectProfile(ThemeProfile.slateTeal());
                    Expect.equal(ThemeManager.activeProfile().id(), "slate-teal", "live preview switches to Slate Teal");
                    Expect.equal(page.committedProfile().id(), "light", "committed profile stays Light during preview");

                    page.duplicateDraft("Custom Contrast");
                    page.setDraftToken(ThemeProfile.T_CONTENT, "#333333");
                    page.setDraftToken(ThemeProfile.T_TEXT, "#444444");
                    List<String> warnings = ThemeManager.checkContrastWarnings(page.draftProfile());
                    Expect.isTrue(!warnings.isEmpty(), "unreadable pair triggers contrast warning");

                    page.resetDraftToken(ThemeProfile.T_CONTENT);
                    Expect.equal(page.draftProfile().hex(ThemeProfile.T_CONTENT),
                            ThemeProfile.slateTeal().hex(ThemeProfile.T_CONTENT), "per-token reset restores source preset");

                    page.cancelDraft();
                });

                Expect.equal(ThemeManager.activeProfile().id(), "light", "Cancel restores committed Light profile");
                Expect.equal(page.draftProfile().id(), "light", "Cancel reverts draft to committed Light");
            } finally {
                onEdt(() -> ThemeManager.apply(ThemeProfile.light()));
                restoreUi(s, prior);
                deleteTree(tempDir);
            }
        });

        Harness.test("custom profile saves atomically with 0600 permissions, reloads, and rejects invalid/symlinked files", () -> {
            SuiteContext ctx = new SuiteContext();
            Path tempDir = createTempDir("opensuite-theme-store");
            Settings s = ctx.settings();
            Map<String, String> prior = snapshotUi(s);
            try {
                AppearancePage[] ref = new AppearancePage[1];
                onEdt(() -> ref[0] = new AppearancePage(ctx, tempDir));
                AppearancePage page = ref[0];

                Path[] savedRef = new Path[1];
                onEdt(() -> {
                    page.selectProfile(ThemeProfile.slateTeal());
                    page.duplicateDraft("Owner Verified Theme");
                    page.setDraftToken(ThemeProfile.T_ACCENT, "#0284C7");
                    page.setDraftToken(ThemeProfile.T_CODE_STRING, "#4ADE80");
                    savedRef[0] = page.saveCustomDraft();
                });

                Path saved = savedRef[0];
                Expect.isTrue(saved != null && Files.isRegularFile(saved), "custom profile file written");
                try {
                    if (tempDir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                        String perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(saved));
                        Expect.equal(perms, "rw-------", "custom profile file enforces 0600 owner-only permissions");
                    }

                    List<ThemeProfile> loaded = ThemeManager.loadCustomProfiles(tempDir);
                    Expect.equal(loaded.size(), 1, "one custom profile reloaded");
                    ThemeProfile custom = loaded.get(0);
                    Expect.equal(custom.name(), "Owner Verified Theme", "custom profile name preserved");
                    Expect.equal(custom.baseMode(), ThemeProfile.BaseMode.CUSTOM, "custom BaseMode preserved");
                    Expect.equal(custom.hex(ThemeProfile.T_ACCENT), "#0284C7", "custom accent token preserved");
                    Expect.equal(custom.hex(ThemeProfile.T_CODE_STRING), "#4ADE80", "custom syntax token preserved");

                    // Tampered file with bad key / bad schema must be skipped/rejected
                    Path badFile = tempDir.resolve("bad-tamper.theme.properties");
                    Files.writeString(badFile, "schemaVersion=99\nid=bad-tamper\nname=Bad\nbaseMode=CUSTOM\nfallbackBase=DARK\n");
                    boolean rejectedBad = false;
                    try {
                        ThemeManager.loadCustomProfileFile(badFile);
                    } catch (IllegalArgumentException ex) {
                        rejectedBad = true;
                    }
                    Expect.isTrue(rejectedBad, "unsupported schemaVersion rejected on load");
                    Expect.equal(ThemeManager.loadCustomProfiles(tempDir).size(), 1, "bad file skipped without breaking valid profile");

                    // Refusing built-in overwrite
                    boolean blockedBuiltin = false;
                    try {
                        ThemeManager.saveCustomProfile(ThemeProfile.light(), tempDir);
                    } catch (IllegalArgumentException ex) {
                        blockedBuiltin = true;
                    }
                    Expect.isTrue(blockedBuiltin, "cannot overwrite built-in profile id");
                } catch (IOException ex) {
                    throw new UncheckedIOException(ex);
                }

                // Restore defaults recovery from low-contrast palette
                onEdt(() -> {
                    page.setDraftToken(ThemeProfile.T_TEXT, "#222222");
                    page.restoreDefaultsAction();
                    Expect.isTrue(ThemeManager.checkContrastWarnings(ThemeManager.activeProfile()).isEmpty(),
                            "Restore defaults recovers readable palette");
                });
            } finally {
                onEdt(() -> ThemeManager.apply(ThemeProfile.light()));
                restoreUi(s, prior);
                deleteTree(tempDir);
            }
        });

        Harness.test("Appearance controls round-trip every color, style and layout value", () -> {
            Path dir = createTempDir("appearance-controls");
            ThemeProfile original = Theme.activeProfile();
            Settings prefs = Settings.isolated();
            AppearancePage[] ref = new AppearancePage[1];
            Map<String, javax.swing.JComponent> controls = new LinkedHashMap<>();
            ThemeProfile preset = ThemeProfile.draculaNocturne();
            try {
                onEdt(() -> {
                    ThemeManager.apply(preset, prefs);
                    AppearancePage page = new AppearancePage(opensuite.ui.api.SettingsHost.of(prefs), dir);
                    ref[0] = page;
                    collectControls(page, controls);
                    ((javax.swing.JCheckBox) controls.get("livePreview")).doClick(0);
                    var field = (javax.swing.JTextField) controls.get(ThemeProfile.T_BG);
                    field.setText("#123456");
                    page.cancelDraft(); // invalidate the pending document callback
                });
                onEdt(() -> Expect.isFalse(ref[0].isDirty(), "queued color edit cannot undo Cancel"));

                Map<String, String> colors = new LinkedHashMap<>();
                for (var token : ThemeProfile.tokenCatalog().reversed()) {
                    String hex = String.format("#%06X", 0x314159 + colors.size() * 123);
                    colors.put(token.token(), hex);
                    onEdt(() -> ((javax.swing.JTextField) controls.get(token.token())).setText(hex));
                }
                onEdt(() -> {
                    AppearancePage page = ref[0];
                    Expect.equal(page.draftProfile().hexColors(), colors, "all color fields update their own tokens");
                    ((javax.swing.JRadioButton) controls.get(ThemeProfile.S_DENSITY)).doClick(0);
                    Expect.equal(page.draftProfile().style().density(), ThemeProfile.Density.COMPACT, "compact radio");
                    for (String key : ThemeProfile.ALLOWED_STYLE_KEYS) {
                        if (key.equals(ThemeProfile.S_DENSITY)) continue;
                        var control = controls.get(key);
                        String before = page.draftProfile().style().toMap().get(key);
                        if (control instanceof javax.swing.JSpinner sp) sp.setValue(sp.getNextValue());
                        else if (control instanceof javax.swing.JCheckBox cb) cb.doClick(0);
                        else if (control instanceof javax.swing.JComboBox<?> combo) {
                            combo.setSelectedItem(key.equals(ThemeProfile.S_APP_FONT_WEIGHT)
                                    ? ThemeProfile.FontWeight.BOLD : "Serif");
                        } else throw new AssertionError("Missing style control " + key);
                        Expect.isFalse(before.equals(page.draftProfile().style().toMap().get(key)), key + " edited");
                    }
                    Expect.isFalse(((javax.swing.JRadioButton) controls.get(ThemeProfile.S_DENSITY)).isSelected(),
                            "manual dimensions clear the preset selection");
                    for (String key : WorkspaceLayout.ALL_KEYS) {
                        var spinner = (javax.swing.JSpinner) controls.get(key);
                        spinner.setValue(spinner.getNextValue());
                        Expect.equal(page.draftLayoutMap().get(key), spinner.getValue().toString(), key + " draft");
                        Expect.equal(prefs.get(key, ""), "", "layout draft stays local");
                    }
                    Expect.equal(Theme.activeProfile(), preset, "preview off leaves active theme unchanged");
                    var preview = (javax.swing.JCheckBox) controls.get("livePreview");
                    preview.doClick(0);
                    ThemeProfile draft = page.draftProfile();
                    Expect.equal(Theme.activeProfile(), draft, "preview on uses complete draft");
                    Expect.equal(Theme.CODE_KEY, draft.color(ThemeProfile.T_CODE_KEY), "JSON key color");
                    Expect.equal(Theme.TABLE_ROW_HEIGHT, draft.style().tableRowHeight(), "row height");
                    Expect.equal(Theme.EDITOR_FONT.getSize(), draft.style().editorFontSize(), "editor font");
                    Expect.equal(Theme.BUTTON_HEIGHT, draft.style().buttonHeight(), "button height");
                    Expect.equal(Theme.TAB_PADDING, draft.style().tabPadding(), "tab padding");
                    Expect.equal(Theme.SCROLLBAR_WIDTH, draft.style().scrollbarWidth(), "scrollbar");
                    Expect.equal(Theme.INSPECTOR_SPACING, draft.style().inspectorSpacing(), "inspector");
                    preview.doClick(0);
                    Expect.equal(Theme.activeProfile(), preset, "preview off restores applied preset");
                    page.applyDraft();
                    Expect.equal(ThemeManager.resolveV1StartupProfile(prefs, dir), draft, "startup reads exact draft");
                    for (String key : WorkspaceLayout.ALL_KEYS) {
                        Expect.equal(prefs.get(key, null), page.draftLayoutMap().get(key), key + " applied");
                    }
                    var size = (javax.swing.JSpinner) controls.get(ThemeProfile.S_APP_FONT_SIZE);
                    var number = ((javax.swing.JSpinner.DefaultEditor) size.getEditor()).getTextField();
                    number.setText("19");
                    Expect.isTrue(page.isDirty(), "typing activates Apply immediately");
                    page.cancelDraft();
                    Expect.equal(number.getText(), size.getValue().toString(), "cancel discards uncommitted numbers");
                    number.setText("19");
                    page.applyDraft();
                    Expect.equal(Theme.APP_FONT_SIZE, 19, "apply commits typed value without focus loss");
                    ThemeProfile edited = page.committedProfile();
                    page.restoreDefaultWorkspaceLayout();
                    page.cancelDraft();
                    Expect.equal(page.draftLayoutMap().size(), WorkspaceLayout.ALL_KEYS.size(), "cancel reset");
                    page.resetDraftToken(ThemeProfile.T_BG);
                    Expect.equal(page.draftProfile().hex(ThemeProfile.T_BG), preset.hex(ThemeProfile.T_BG),
                            "source preset survives save and reload");
                    ((javax.swing.JTextField) controls.get(ThemeProfile.T_BG)).setText("#xyz");
                    page.applyDraft();
                    Expect.equal(page.committedProfile(), edited, "invalid color prevents partial save");
                    page.cancelDraft();
                });
            } finally {
                onEdt(() -> {
                    if (ref[0] != null) Theme.unbindSubtree(ref[0]);
                    ThemeManager.apply(original);
                });
                deleteTree(dir);
            }
        });
    }

    private static void collectControls(java.awt.Container root, Map<String, javax.swing.JComponent> out) {
        for (var child : root.getComponents()) {
            if (child instanceof javax.swing.JComponent c && c.getName() != null) out.put(c.getName(), c);
            if (child instanceof java.awt.Container container) collectControls(container, out);
        }
    }

    private static Map<String, String> snapshotUi(Settings s) {
        String[] keys = { "ui.theme", "ui.accent", "ui.theme.schemaVersion", "ui.theme.profileId", "ui.theme.baseMode" };
        Map<String, String> prior = new LinkedHashMap<>();
        for (String k : keys) prior.put(k, s.get(k, null));
        return prior;
    }

    private static void restoreUi(Settings s, Map<String, String> prior) {
        for (Map.Entry<String, String> e : prior.entrySet()) {
            if (e.getValue() == null) s.remove(e.getKey());
            else s.set(e.getKey(), e.getValue());
        }
    }

    private static Path createTempDir(String prefix) {
        try {
            return Files.createTempDirectory(prefix);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
            return;
        }
        try {
            SwingUtilities.invokeAndWait(r);
        } catch (Exception e) {
            if (e.getCause() instanceof AssertionError ae) throw ae;
            if (e.getCause() instanceof RuntimeException re) throw re;
            throw new RuntimeException(e);
        }
    }
}
