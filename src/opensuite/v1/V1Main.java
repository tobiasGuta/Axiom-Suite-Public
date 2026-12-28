package opensuite.v1;

import opensuite.core.Settings;
import opensuite.ui.ThemeManager;

import javax.swing.SwingUtilities;
import java.awt.Dimension;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * Inert-first entry point for the hardened V1 Desktop execution profile.
 *
 * <p>Opens only the canonical presentation shell in {@link V1ConsentGate.State#APP_OPEN_INERT}
 * using the accepted Slate Teal 13px/15px default appearance. Zero proxy listeners,
 * zero scan engines, zero extensions, zero browsers, and zero REST endpoints are
 * constructed or activated at startup.
 */
public final class V1Main {

    private V1Main() {}

    static void prepareSealedInert(V1ConsentGate gate, Settings settings, Path themesDir) {
        Objects.requireNonNull(gate, "gate");
        Objects.requireNonNull(settings, "settings");
        if (gate.state() == V1ConsentGate.State.UNINITIALIZED) {
            gate.openApplicationInert();
        }
        V1DefaultAppearance.install(settings, themesDir);
        V1ListenerPolicy.rejectInheritedBroadeningSettings(settings);
        V1TlsRoutePolicy.sealV1RuntimeLockdownPermanently(gate, settings, null);
    }

    static V1WorkbenchWindow openSealedInertWindow(
            V1ConsentGate gate,
            Settings settings,
            Path themesDir,
            Runnable onClose) {
        Objects.requireNonNull(gate, "gate");
        Objects.requireNonNull(settings, "settings");
        V1BoundedExchangeStore store = new V1BoundedExchangeStore(
                V1TransportConfig.DEFAULT_MAX_HISTORY_RECORDS,
                V1TransportConfig.DEFAULT_MAX_HISTORY_BYTES);
        return V1WorkbenchWindow.openWithPreboundGate(
                gate, settings, themesDir, List.of(),
                new V1ListenerPolicy.InertStageAActivator(),
                store, onClose);
    }

    public static void main(String[] args) {
        V1ConsentGate gate = new V1ConsentGate();
        Settings settings = new Settings();
        Path themesDir = ThemeManager.defaultProfilesDir();
        prepareSealedInert(gate, settings, themesDir);
        SwingUtilities.invokeLater(() -> {
            V1WorkbenchWindow win = openSealedInertWindow(
                    gate, settings, themesDir,
                    () -> {
                        gate.cancelOrClose("user-close");
                        System.exit(0);
                    });
            win.shell().setSize(new Dimension(1366, 768));
            win.shell().setLocationRelativeTo(null);
            win.shell().setVisible(true);
        });
    }
}
