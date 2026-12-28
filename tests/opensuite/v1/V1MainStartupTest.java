package opensuite.v1;

import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;
import opensuite.ui.Theme;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Regression test for {@link V1Main} startup path: ensures permanent V1 lockdown
 * sealing followed by canonical inert window construction does not self-collide
 * with a double-seal {@link SecurityException}, and that the permanent seal
 * remains irreversible afterward.
 */
public final class V1MainStartupTest {

    public static void main(String[] args) {
        new V1MainStartupTest().run();
        System.exit(Harness.report());
    }

    public void run() {
        Harness.suite("V1Main startup & permanent seal regression");

        Harness.test("V1Main startup seals runtime permanently and opens inert canonical window without SecurityException", () -> {
            Path themesDir = null;
            AtomicReference<V1WorkbenchWindow> winRef = new AtomicReference<>();
            try {
                themesDir = Files.createTempDirectory("v1-main-startup-themes-");
                V1ConsentGate gate = new V1ConsentGate();
                Settings settings = new Settings();

                V1Main.prepareSealedInert(gate, settings, themesDir);
                Expect.isTrue(V1TlsRoutePolicy.isPermanentlyLocked(), "V1 runtime lockdown permanently sealed");
                Expect.equal(gate.state(), V1ConsentGate.State.APP_OPEN_INERT, "gate opened inert during prepareSealedInert");

                final Path dir = themesDir;
                SwingUtilities.invokeAndWait(() ->
                        winRef.set(V1Main.openSealedInertWindow(gate, settings, dir, () -> {})));

                V1WorkbenchWindow win = winRef.get();
                Expect.notNull(win, "inert V1WorkbenchWindow opened");
                Expect.notNull(win.shell(), "canonical WorkbenchShell created");
                Expect.isTrue(win.consentGate() == gate, "window bound to prepared V1ConsentGate");
                Expect.equal(gate.state(), V1ConsentGate.State.APP_OPEN_INERT, "gate remains APP_OPEN_INERT");
                Expect.equal(win.workbenchHost().tools().size(), 9, "canonical 9-tool workbench strip present");
                Expect.equal(Theme.APP_FONT_SIZE, 13, "Slate Teal 13px application typography active");
                Expect.equal(Theme.EDITOR_FONT.getSize(), 15, "Slate Teal 15px editor typography active");
            } catch (Exception e) {
                throw new AssertionError("V1Main startup path failed: " + e.getMessage(), e);
            } finally {
                V1WorkbenchWindow win = winRef.get();
                if (win != null) {
                    try {
                        SwingUtilities.invokeAndWait(win::disposeInert);
                    } catch (Exception ignored) {}
                }
                deleteTree(themesDir);
            }
        });

        Harness.test("V1Main permanent seal remains irreversible against re-seal or openInert", () -> {
            V1ConsentGate rogueGate = new V1ConsentGate();
            Settings s2 = new Settings();

            expectSecurity(() -> V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(rogueGate, s2, null),
                    "re-sealing V1TlsRoutePolicy rejected after V1Main startup seal");
            expectSecurity(() -> V1TlsRoutePolicy.enforceV1RuntimeLockdown(rogueGate, s2, null),
                    "enforceV1RuntimeLockdown rejected after V1Main startup seal");
            expectSecurity(() -> {
                try {
                    SwingUtilities.invokeAndWait(() ->
                            V1WorkbenchWindow.openInert(rogueGate, s2, null, List.of(), null, null));
                } catch (InvocationTargetException ite) {
                    if (ite.getCause() instanceof RuntimeException re) throw re;
                    throw new RuntimeException(ite.getCause());
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(ie);
                }
            }, "V1WorkbenchWindow.openInert rejected after V1Main startup seal");
        });
    }

    private static void expectSecurity(Runnable action, String message) {
        boolean threw = false;
        try {
            action.run();
        } catch (SecurityException expected) {
            threw = true;
        }
        Expect.isTrue(threw, message);
    }

    private static void deleteTree(Path dir) {
        if (dir == null || !Files.exists(dir)) return;
        try (var walk = Files.walk(dir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        } catch (IOException ignored) {}
    }
}
