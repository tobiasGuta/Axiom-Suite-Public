package opensuite.ui.api;

import opensuite.core.Settings;

import javax.swing.JComponent;
import javax.swing.JPopupMenu;
import java.awt.Window;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Narrow, service-independent host contract for the canonical {@code SettingsWindow}.
 *
 * <p>Permitted settings pages are supplied lazily through {@link PageSpec#factory()}.
 * Excluded sections remain visibly disabled in navigation and never construct
 * restricted or desktop-only backend services. All unsupported management and
 * persistence operations fail closed with {@link SecurityException}.
 */
public interface SettingsDialogHost {

    enum ScopeKind {
        USER,
        PROJECT,
        BOTH
    }

    /** Immutable descriptor for a page in the canonical Settings tree. */
    record PageSpec(
            String section,
            String name,
            ScopeKind scopeKind,
            boolean enabled,
            String unavailableReason,
            Supplier<JComponent> factory) {

        public PageSpec {
            name = Objects.requireNonNull(name, "name");
            scopeKind = scopeKind == null ? ScopeKind.BOTH : scopeKind;
            unavailableReason = unavailableReason == null ? "" : unavailableReason;
        }

        public String path() {
            return section == null || section.isEmpty() ? name : section + " > " + name;
        }
    }

    SettingsHost settingsHost();

    default Settings settings() { return settingsHost().settings(); }

    default CapabilitySet capabilities() { return settingsHost().capabilities(); }

    default String unavailableReason() { return "Unavailable in this execution profile"; }

    default String dialogTitle() { return "Axiom Suite Settings"; }

    default boolean mergeTitleBar() {
        return settings().getBool("ui.mergeTitleBar", !opensuite.core.Os.MAC);
    }

    List<PageSpec> pages();

    default String defaultPagePath() { return "User interface > Appearance"; }

    default String resolvePath(String categoryOrPath) {
        if (categoryOrPath == null || categoryOrPath.isBlank()) return defaultPagePath();
        return switch (categoryOrPath) {
            case "General" -> "User interface > Display";
            case "Appearance" -> "User interface > Appearance";
            case "Proxy", "Intruder", "Repeater", "Comparer", "Browser", "Scanner" -> "Tools > " + categoryOrPath;
            case "Project" -> "Project > Logging";
            case "Scope" -> "Project > Scope";
            case "Tasks" -> "Project > Tasks";
            case "Sessions" -> "Sessions";
            case "Suite" -> "Suite > Performance";
            case "Extensions" -> "Extensions > Core extension settings";
            case "Configuration library" -> "Configuration library";
            default -> categoryOrPath.contains(" > ") ? categoryOrPath : defaultPagePath();
        };
    }

    // ---- Capability gates (fail-closed defaults) ----

    default boolean canManageGlobalSettings() { return false; }

    default boolean canOpenConfigLibrary() { return false; }

    default boolean canPersistProfiles() { return capabilities().has(Capability.PROFILE_PERSISTENCE); }

    // ---- Fail-closed host actions ----

    default JPopupMenu buildManageGlobalMenu(Window owner, Map<String, JComponent> builtPages) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException(unavailableReason());
    }

    default JPopupMenu buildSectionGearMenu(Window owner, Map<String, JComponent> builtPages, String path, boolean userPage) {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException(unavailableReason());
    }

    default JComponent buildConfigLibrary() {
        capabilities().require(Capability.PROJECT_PERSISTENCE);
        throw new SecurityException(unavailableReason());
    }
}
