import opensuite.testkit.Harness;
public final class DashboardRegression {
    public static void main(String[] args) {
        if(!opensuite.ui.PreviewMode.ACTIVE)throw new IllegalStateException();
        opensuite.ui.Theme.install();
        new opensuite.ui.ThemePaletteTest().run();
        new opensuite.ui.ThemeLiveTest().run();
        new opensuite.ui.ThemeAppearanceTest().run();
        new opensuite.ui.ThemeAdvancedTest().run();
        new opensuite.ui.AccentColourTest().run();
        new opensuite.ui.settings.AccentPickerTest().run();
        new opensuite.ui.TabbedPaneListenerTest().run();
        new opensuite.dashboard.PageImageTest().run();
        new opensuite.dashboard.IssuesReportTest().run();
        System.exit(Harness.report());
    }
}
