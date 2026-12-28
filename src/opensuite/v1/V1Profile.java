package opensuite.v1;

import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;

import java.util.List;
import java.util.Set;

/**
 * Explicit capability, subsystem-exclusion, and closed-world dependency boundary
 * for the hardened V1 desktop execution profile.
 */
public final class V1Profile {

    private V1Profile() {}

    /** Capabilities permitted in the hardened V1 desktop profile (active scanning, extensions, Chromium, OAST, REST excluded). */
    public static final CapabilitySet CAPABILITIES = CapabilitySet.of(
            Capability.PROXY_HISTORY,
            Capability.TARGET_SITE_MAP,
            Capability.MANUAL_REPEATER,
            Capability.APPEARANCE_SETTINGS,
            Capability.PROFILE_PERSISTENCE);

    /** Subsystems temporarily excluded from the initial V1 execution profile (fail closed on any call). */
    public static final Set<String> EXCLUDED_SUBSYSTEMS = Set.of(
            "ExtensionLoader",
            "ScriptRuntime",
            "ZapEngine",
            "EmbeddedBrowser",
            "RenderBrowser",
            "Collaborator",
            "Interactsh",
            "RestApi",
            "AutoUpdater",
            "ExtensionMarketplace");

    /** Inherited prohibited classes that must remain absent from the closed-world V1 runtime artifact (43/43). */
    public static final List<String> PROHIBITED_CLASSES = List.of(
            "opensuite.ui.Main",
            "opensuite.ui.Bootstrap",
            "opensuite.ui.SuiteFrame",
            "opensuite.ui.SettingsDialog",
            "opensuite.ui.MessageEditor",
            "opensuite.ui.RenderView",
            "opensuite.ui.MessageActions",
            "opensuite.ui.StateIO",
            "opensuite.ui.AutoBackup",
            "opensuite.core.SuiteContext",
            "opensuite.core.RestApi",
            "opensuite.core.ExtensionCaller",
            "opensuite.core.TaskSchedule",
            "opensuite.core.ProjectStore",
            "opensuite.core.ProjectObjectFilter",
            "opensuite.engine.ZapEngine",
            "opensuite.engine.ZapScanner",
            "opensuite.engine.LivePassiveScanner",
            "opensuite.extensions.ExtensionLoader",
            "opensuite.extensions.ScriptRuntime",
            "opensuite.script.ScriptCompiler",
            "opensuite.script.ScriptRunner",
            "opensuite.script.ScriptEngine",
            "opensuite.script.ScanChecks",
            "opensuite.oast.Collaborator",
            "opensuite.oast.Interactsh",
            "opensuite.proxy.BrowserInstaller",
            "opensuite.proxy.RenderBrowser",
            "opensuite.proxy.EmbeddedBrowser",
            "opensuite.proxy.ProxyServer",
            "opensuite.proxy.WebSocketConnection",
            "opensuite.intruder.IntruderTool",
            "opensuite.intruder.AttackEngine",
            "opensuite.repeater.GroupSend",
            "opensuite.repeater.RepeaterTool",
            "opensuite.proxy.ProxyTool",
            "opensuite.target.TargetTool",
            "opensuite.dashboard.DashboardTool",
            "opensuite.dashboard.InvestigationArchive",
            "opensuite.engine.LoginStore",
            "opensuite.session.SessionManager",
            "opensuite.lab.LabMain",
            "opensuite.lab.ExchangeView");

    public static CapabilitySet capabilities() {
        return CAPABILITIES;
    }

    public static boolean isExcludedSubsystem(String name) {
        return name != null && EXCLUDED_SUBSYSTEMS.contains(name.strip());
    }

    /** Fails closed whenever an excluded V1 capability or subsystem is requested. */
    public static <T> T denyExcluded(String subsystem) {
        throw new SecurityException("Capability excluded in V1 hardened profile: " + subsystem);
    }
}
