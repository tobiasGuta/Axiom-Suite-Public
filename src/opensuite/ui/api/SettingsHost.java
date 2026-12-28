package opensuite.ui.api;

import opensuite.core.Settings;

import java.util.Objects;

/**
 * Service-independent owner of workbench {@link Settings} and granted UI capabilities.
 */
public interface SettingsHost {

    Settings settings();

    default CapabilitySet capabilities() {
        return CapabilitySet.all();
    }

    static SettingsHost of(Settings settings) {
        Objects.requireNonNull(settings, "settings");
        return () -> settings;
    }

    static SettingsHost of(Settings settings, CapabilitySet capabilities) {
        Objects.requireNonNull(settings, "settings");
        CapabilitySet caps = capabilities == null ? CapabilitySet.none() : capabilities;
        return new SettingsHost() {
            @Override public Settings settings() { return settings; }
            @Override public CapabilitySet capabilities() { return caps; }
        };
    }

    static SettingsHost nullable(Settings settings, CapabilitySet capabilities) {
        CapabilitySet caps = capabilities == null ? CapabilitySet.none() : capabilities;
        return new SettingsHost() {
            @Override public Settings settings() { return settings; }
            @Override public CapabilitySet capabilities() { return caps; }
        };
    }
}
