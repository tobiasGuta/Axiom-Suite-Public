package opensuite.ui;

import opensuite.core.Settings;
import opensuite.core.SuiteContext;
import opensuite.dashboard.ArchiveChecks;
import opensuite.dashboard.DashboardTool;
import opensuite.dashboard.InvestigationArchive;
import javax.swing.*;
import java.awt.*;
import java.nio.file.*;
import java.util.Map;
import java.util.Set;
import static javax.swing.SwingUtilities.invokeAndWait;

/** Separate restricted-process checks. No application startup or live project is needed. */
public final class WorkbenchChecks {
    private static void check(boolean b) { if (!b) throw new AssertionError(); }

    private static void appearance(Path tmp) throws Exception {
        Settings s = new Settings();
        for (String key : ThemeManager.ALLOWED_SETTING_KEYS)
            check(SettingsPolicy.classify(key) == SettingsPolicy.OwnershipClass.APPEARANCE_ONLY);
        check(ThemeProfile.allowedTokens().size() == 54);
        for (var preset : ThemeManager.builtins().values()) {
            ThemeProfile desired = preset.withDensity(ThemeProfile.Density.COMPACT);
            invokeAndWait(() -> ThemeManager.apply(desired,s));
            check(ThemeManager.savedProfile(new Settings()).equals(desired));
        }
        var custom = ThemeManager.duplicateProfile(ThemeProfile.slateTeal(), "Local sample", Set.of())
                .withDensity(ThemeProfile.Density.COMFORTABLE)
                .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE,"15");
        ThemeManager.saveCustomProfile(custom,ThemeManager.defaultProfilesDir());
        invokeAndWait(() -> ThemeManager.apply(custom,s));
        WorkspaceLayout.writeDashboardWidth(s,455);
        WorkspaceLayout.writeInspectorWidth(s,326);
        WorkspaceLayout.writeTargetTreeWidth(s,295);
        WorkspaceLayout.writeProxySplitRatio(s,0.37);
        WorkspaceLayout.writeMessagePairRatio(s,0.59);
        String colors = String.join(",",custom.hexColors().entrySet().stream()
                .map(e -> e.getKey()+"="+e.getValue()).toList());
        s.set("ui.theme.customColors",colors);
        for (String key : new String[]{"ui.theme.future","ui.layout.future","auth.password","scope.future",
                                        "upstream.password","tasks.autostart","ext.reloadOnStartup"})
            s.set(key,"excluded-marker");
        Path portable = tmp.resolve("portable.properties");
        Map<String,String> allowed = StateIO.exportSettingsToFile(s,"user",portable).settings();
        check(allowed.keySet().containsAll(WorkspaceLayout.ALL_KEYS));
        check(colors.equals(allowed.get("ui.theme.customColors")));
        check(!Files.readString(portable).contains("excluded-marker"));
        check(StateIO.projectSettings(allowed).isEmpty());
        check(StateIO.exportSettingsToFile(s,"project",tmp.resolve("project.properties")).settings()
                .keySet().stream().noneMatch(ThemeManager.ALLOWED_SETTING_KEYS::contains));
        for (String k : allowed.keySet()) s.remove(k);
        Settings fresh = new Settings();
        check(StateIO.importSettingsFromFile(fresh,"user",portable).settings().equals(allowed));
        check(WorkspaceLayout.readDashboardWidth(fresh)==455 && WorkspaceLayout.readInspectorWidth(fresh)==326
                && WorkspaceLayout.readTargetTreeWidth(fresh)==295 && WorkspaceLayout.readProxySplitRatio(fresh)==0.37
                && WorkspaceLayout.readMessagePairRatio(fresh)==0.59);
        invokeAndWait(Theme::install);
        check(ThemeManager.activeProfile().equals(custom));
        for (String bad : new String[]{"unknown=#123456","accent=#121212,accent=#ababab"}) {
            fresh.set("ui.theme.customColors",bad);
            check(!StateIO.exportSettingsToFile(fresh,"user",portable).settings().containsKey("ui.theme.customColors"));
            Files.writeString(portable,"ui.theme=light\nui.theme.customColors="+bad+"\n");
            try { StateIO.importSettingsFromFile(fresh,"user",portable); throw new AssertionError(); }
            catch (java.io.IOException rejected) { check(!fresh.get("ui.theme","").equals("light")); }
        }
        fresh.set("ui.theme.profileId","../other");
        check(ThemeManager.savedProfile(fresh)==null);
        for (String key : StateIO.collectSettings(fresh).keySet()) fresh.remove(key);
        invokeAndWait(Theme::install);
        System.out.println("PORTABILITY_OK presets=3 custom=1 tokens=54 layouts=5 keys="
                +ThemeManager.ALLOWED_SETTING_KEYS.size());
    }

    private static Component find(Container root, String key) {
        for (Component c : root.getComponents()) {
            if (key.equals(c.getName())) return c;
            if (c instanceof Container child) {
                var result = find(child,key);
                if (result != null) return result;
            }
        }
        return null;
    }

    private static void reject(DashboardTool tool, InvestigationArchive a) {
        try { tool.showInvestigation(a); throw new AssertionError(); }
        catch (IllegalStateException expected) { }
    }

    private static void transition(Path project, String action) throws Exception {
        var archive = ArchiveChecks.synthetic();
        var ctx = new SuiteContext();
        DashboardTool[] dashboard = new DashboardTool[1];
        AbstractButton[] stale = new AbstractButton[2];
        JTable[] rows = new JTable[1];
        invokeAndWait(() -> {
            var tool = new DashboardTool();
            dashboard[0] = tool;
            ctx.registerTool(tool);
            tool.init(ctx);
            ctx.setRestoring(true);
            reject(tool,archive);
            ctx.setRestoring(false);
            ctx.setTransitionBlocked(true);
            reject(tool,archive);
            ctx.setTransitionBlocked(false);
            tool.showInvestigation(archive);
            reject(tool,archive);
            var root = tool.tabs()[0].component();
            check(((JRadioButton)find(root,"review0")).isSelected());
            ((JTextField)find(root,"leadSearch")).setText("dev");
            ((JRadioButton)find(root,"review2")).doClick(0);
            stale[0] = (AbstractButton)find(root,"offlineTask");
            stale[1] = (AbstractButton)find(root,"review1");
            rows[0] = (JTable)find(root,"leads");
            check(!ctx.canScan() && ctx.scope().isEmpty() && ctx.store().all().isEmpty());
        });
        var tool = dashboard[0];
        check(tool.saveState()==null);
        long epoch = ctx.projectEpoch();
        switch (action) {
            case "close" -> StateIO.closeProject(ctx);
            case "bind" -> ctx.setProjectFile(project.toFile());
            case "blocked" -> {
                SuiteContext.ProjectWorker stuck = new SuiteContext.ProjectWorker() {
                    public String name(){return "unavailable";}
                    public void cancel(){}
                    public boolean awaitTermination(long ms){return false;}
                };
                ctx.registerWorker(stuck);
                try { StateIO.restore(ctx,project.toFile(),StateIO.OpenMode.TRUSTED); throw new AssertionError(); }
                catch (java.io.IOException expected) { check(ctx.isTransitionBlocked()); }
                finally { ctx.unregisterWorker(stuck); }
            }
            default -> StateIO.restore(ctx, project.toFile(), StateIO.OpenMode.valueOf(action));
        }
        invokeAndWait(() -> {
            var root = tool.tabs()[0].component();
            for (var button : stale) button.doClick(0);
            reject(tool,archive);
            check(ctx.projectEpoch()>epoch && !ctx.canScan());
            check(find(root,"leadSearch")==null && find(root,"offlineTask")==null && find(root,"review2")==null);
            check(rows[0].getRowCount()==0 && ctx.store().all().isEmpty() && ctx.issues().isEmpty());
            tool.shutdown();
        });
        StateIO.closeProject(ctx);
        ctx.wsStore().useStore(null);
        ctx.store().useStore(null);
        ctx.scanChecks().close();
        System.out.println("ISOLATION_OK "+action);
    }

    public static void main(String[] args) {
        try {
            check(PreviewMode.ACTIVE && Boolean.getBoolean("opensuite.test.inMemorySettings"));
            Theme.install();
            Path tmp = Files.createTempDirectory("workbench");
            appearance(tmp);
            var source = new SuiteContext();
            Path path = tmp.resolve("sample.osuite");
            StateIO.save(source,path.toFile());
            source.scanChecks().close();
            for (String action : new String[]{"TRUSTED","DATA_ONLY","close","bind","blocked"})
                transition(path,action);
            System.out.println("INTEGRATION_PASS");
            System.exit(0);
        } catch (Throwable e) {
            e.printStackTrace();
            System.exit(1);
        }
    }
}
