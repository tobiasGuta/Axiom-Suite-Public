import opensuite.testkit.Harness;
import opensuite.ui.*;
public final class OrderCheck {
    public static void main(String[] args) {
        if (!Boolean.getBoolean("opensuite.test.inMemorySettings")) throw new IllegalStateException();
        Theme.install();
        for (char suite : args[0].toCharArray()) {
            switch (suite) {
                case 'C' -> new ConfigurationBoundaryTest().run();
                case 'P' -> new ProjectTrustTest().run();
                case 'T' -> new ThemeAdvancedTest().run();
                default -> throw new IllegalArgumentException();
            }
        }
        System.exit(Harness.report());
    }
}
