package opensuite.v1;

import opensuite.core.Settings;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Installs the owner-approved V1 default appearance ({@link ThemeProfile#v1Default()},
 * Slate Teal 13px application / 15px HTTP editor) for fresh V1 profiles while
 * preserving existing customized user profiles and legacy light/dark choices.
 */
public final class V1DefaultAppearance {

    private V1DefaultAppearance() {}

    public static ThemeProfile install(Settings settings, Path customProfilesDir) {
        Objects.requireNonNull(settings, "settings");
        ThemeProfile profile = ThemeManager.resolveV1StartupProfile(settings, customProfilesDir);
        Theme.configure(profile);
        Theme.installLookAndFeelDefaults();
        ThemeManager.apply(profile, settings);
        return profile;
    }
}
