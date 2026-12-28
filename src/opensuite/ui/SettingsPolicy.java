package opensuite.ui;

import opensuite.core.NetworkConfig;
import opensuite.core.PrivateFiles;
import opensuite.core.RestApi;
import opensuite.core.StoredScope;
import opensuite.core.TaskSchedule;
import opensuite.ui.settings.InterfacePages;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Closed configuration allowlists, ownership classifications, bounded property reading,
 * and atomic value validation for portable settings export/import and project snapshots.
 *
 * <p>No wildcard prefix admits unknown future keys; unknown keys remain strictly local
 * and non-exportable unless explicitly reviewed and classified here.
 */
public final class SettingsPolicy {

    private SettingsPolicy() {}

    /** Ownership and confidentiality classification for every configuration key. */
    public enum OwnershipClass {
        APPEARANCE_ONLY,
        USER_GLOBAL,
        PROJECT_LOCAL,
        OPERATIONAL_AUTHORIZATION,
        CREDENTIAL_SECRET_REF,
        RUNTIME_ONLY
    }

    public static final int MAX_IMPORT_BYTES = 1024 * 1024;
    public static final int MAX_IMPORT_ENTRIES = 2048;
    public static final int MAX_KEY_LENGTH = 128;
    public static final int MAX_VALUE_LENGTH = 262_144;

    private static final Pattern HEX_COLOR = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern URL_USERINFO_SECRET = Pattern.compile("https?://[^/\\s:@]+:[^/\\s@]+@", Pattern.CASE_INSENSITIVE);
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile("-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?PRIVATE KEY-----");
    private static final Pattern AUTH_HEADER_OR_BEARER = Pattern.compile("(?i)(?:^|[\\r\\n\\s])(?:authorization|proxy-authorization)\\s*:\\s*\\S|\\bBearer\\s+[A-Za-z0-9._\\-+/=]{8,}");
    private static final Pattern EXECUTABLE_CONTENT = Pattern.compile("(?i)<script\\b|javascript:|javax\\.script\\.|java\\.lang\\.Runtime|ProcessBuilder");

    /** Explicit non-sensitive appearance preferences (compatible with AX-THEME-04 v1/v2 & workspace splits). */
    static final Set<String> APPEARANCE_EXACT;
    static {
        Set<String> s = new LinkedHashSet<>(Set.of(
                "ui.theme", "ui.accent", "ui.fontSize", "ui.scale", "ui.mergeTitleBar",
                "ui.zebra", "ui.issueEvidence", "ui.expandEvidence", "ui.titleActions",
                "ui.theme.profileId", "ui.theme.baseMode", "ui.theme.schemaVersion",
                "ui.theme.density", "ui.theme.customColors",
                WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, WorkspaceLayout.KEY_PROXY_SPLIT,
                WorkspaceLayout.KEY_MESSAGE_PAIR, WorkspaceLayout.KEY_INSPECTOR_WIDTH,
                WorkspaceLayout.KEY_TARGET_TREE,
                "sidepanel.position", "sidepanel.mode",
                "inspector.order", "inspector.headers.open",
                "editor.request.order", "editor.response.order",
                "editor.font", "editor.charset", "editor.charset.name",
                "editor.display.highlightRequest", "editor.display.highlightResponse",
                "editor.display.prettyByDefault", "editor.display.hideDecodedOnHover",
                "editor.search.caseSensitive", "editor.search.regex", "editor.search.autoScroll",
                "editor.hideRequestHeaders", "editor.hideRequestHeaders.list",
                "editor.hideResponseHeaders", "editor.hideResponseHeaders.list",
                "comparer.syncViews"));
        for (String w : InterfacePages.INSPECTOR_WIDGETS) {
            for (String prop : new String[]{"show", "open", "wrap"}) {
                s.add(InterfacePages.inspectorKey(w, prop));
            }
        }
        for (String v : InterfacePages.REQUEST_VIEWS) {
            for (String prop : new String[]{"show", "wrap"}) {
                s.add(InterfacePages.viewKey("editor.request.", v, prop));
            }
        }
        for (String v : InterfacePages.RESPONSE_VIEWS) {
            for (String prop : new String[]{"show", "wrap"}) {
                s.add(InterfacePages.viewKey("editor.response.", v, prop));
            }
        }
        for (Hotkeys.Action a : Hotkeys.ACTIONS) {
            s.add(Hotkeys.key(a));
        }
        APPEARANCE_EXACT = Collections.unmodifiableSet(s);
    }

    /** Explicit non-sensitive user-global operational/workspace preferences safe for portable user exports. */
    static final Set<String> USER_OTHER_EXACT = Set.of(
            "proxy.intercept.startup", "proxy.intercept.last", "proxy.listener.startup", "repeater.introHidden",
            "intruder.side.position", "intruder.side.mode", "intruder.autoPlace",
            "intruder.newTab", "intruder.close.finished", "intruder.close.running",
            "intruder.lists", "intruder.introHidden", "intruder.payloads.introHidden",
            "intruder.followRedirects", "intruder.threads", "intruder.throttleMs",
            "updates.channel", "startup.pauseTasks", "suite.noConfirmClose",
            "perf.memory.mode", "perf.memory.mb",
            "backup.auto", "backup.minutes", "backup.inScopeOnly",
            "backup.progress", "backup.deleteOnExit",
            "passive.profile", "passive.disabledRules", "passive.enabledRules",
            "passive.disabledRules.1", "passive.disabledRules.2", "passive.disabledRules.3",
            "passive.disabledRules.4", "passive.disabledRules.5", "passive.disabledRules.6", "passive.disabledRules.7",
            "passive.enabledRules.1", "passive.enabledRules.2", "passive.enabledRules.3",
            "passive.enabledRules.4", "passive.enabledRules.5", "passive.enabledRules.6", "passive.enabledRules.7");

    static final Set<String> USER_EXPORT_EXACT;
    static {
        Set<String> s = new LinkedHashSet<>(APPEARANCE_EXACT);
        s.addAll(USER_OTHER_EXACT);
        USER_EXPORT_EXACT = Collections.unmodifiableSet(s);
    }

    /** Explicit portable project settings permitted in .properties export/import (excludes auto-execution). */
    static final Set<String> PROJECT_EXPORT_EXACT = Set.of(
            "project.name", "project.auditMemoryMb", "project.bodyCapKb",
            "project.keepAuditBodies", "project.wsMemoryMb",
            "scope.advanced", "scope.dropOutOfScope", "scope.outOfScope.mode",
            "scope.outOfScope.advanced", "scope.outOfScope.custom",
            "proxy.logOutOfScope", "proxy.outOfScopeChoice",
            "proxy.tls.passthrough", "proxy.tls.passthrough.autoadd",
            "proxy.opt.interceptRequests", "proxy.opt.fixNewlines", "proxy.opt.clRequests",
            "proxy.opt.interceptResponses", "proxy.opt.clResponses",
            "proxy.opt.wsClientToServer", "proxy.opt.wsServerToClient", "proxy.opt.wsInScopeOnly",
            "proxy.opt.highlightUnhidden", "proxy.opt.unhide", "proxy.opt.stripSecurityHeaders",
            "proxy.opt.enableDisabled", "proxy.opt.removeLimits", "proxy.opt.removeJsValidation",
            "proxy.opt.removeAllJs", "proxy.opt.removeObjects", "proxy.opt.httpsToHttp",
            "proxy.opt.removeSecure", "proxy.opt.http10", "proxy.opt.http10Responses",
            "proxy.opt.closeResponses", "proxy.opt.closeRequests", "proxy.opt.stripProxyHeaders",
            "proxy.opt.removeEncodings", "proxy.opt.stripWsExtensions", "proxy.opt.unpackRequests",
            "proxy.opt.disableWebInterface", "proxy.opt.suppressErrors", "proxy.opt.dontLog",
            "repeater.alpnOverride", "repeater.follow", "repeater.h1Reuse", "repeater.h2Reuse",
            "repeater.normaliseLineEndings", "repeater.redirectCookies", "repeater.redirectProtocol",
            "repeater.streamTimeout", "repeater.stripConnection", "repeater.unpack",
            "repeater.updateContentLength",
            "http.100.remove", "http.100.understand", "http.http2", "http.keepAlive",
            "http.unpackGzip", "http.timeout",
            "http.redirect.3xx", "http.redirect.anyLocation", "http.redirect.javascript",
            "http.redirect.metaRefresh", "http.redirect.refreshHeader",
            "http.streaming.advanced", "http.streaming.eventStream", "http.streaming.scope",
            "http.streaming.store", "http.streaming.stripChunked",
            "timeout.connect", "timeout.read", "timeout.openEnded", "timeout.dns", "timeout.dnsFailed",
            "dns.mode", "dns.overrides",
            "tls.protocols", "tls.custom.ciphers", "tls.custom.protocols",
            "tls.noSessionResume", "tls.unsafeRenegotiation", "tls.server.rows",
            "sessions.jar.proxy", "sessions.jar.scanner", "sessions.jar.repeater",
            "sessions.jar.intruder", "sessions.jar.extensions",
            "browser.gpu", "browser.log",
            "passive.inScopeOnly");

    /** Keys permitted inside explicit OpenMode.TRUSTED .osuite project snapshots (adds task scheduling). */
    static final Set<String> PROJECT_SNAPSHOT_EXACT;
    static {
        Set<String> s = new LinkedHashSet<>(PROJECT_EXPORT_EXACT);
        s.add("tasks.autostart");
        s.add("tasks.schedule");
        PROJECT_SNAPSHOT_EXACT = Collections.unmodifiableSet(s);
    }

    private static final Set<String> BOOLEAN_KEYS;
    static {
        Set<String> b = new LinkedHashSet<>(Set.of(
                "ui.mergeTitleBar", "ui.zebra", "ui.issueEvidence", "ui.expandEvidence", "ui.titleActions",
                "editor.display.highlightRequest", "editor.display.highlightResponse",
                "editor.display.prettyByDefault", "editor.display.hideDecodedOnHover",
                "editor.search.caseSensitive", "editor.search.regex", "editor.search.autoScroll",
                "editor.hideRequestHeaders", "editor.hideResponseHeaders",
                "comparer.syncViews",
                "proxy.intercept.last", "repeater.introHidden",
                "intruder.autoPlace", "intruder.introHidden", "intruder.payloads.introHidden",
                "intruder.followRedirects", "startup.pauseTasks", "suite.noConfirmClose",
                "backup.auto", "backup.inScopeOnly", "backup.progress", "backup.deleteOnExit",
                "project.keepAuditBodies", "scope.advanced", "scope.dropOutOfScope", "scope.outOfScope.advanced",
                "proxy.logOutOfScope", "proxy.tls.passthrough.autoadd",
                "proxy.opt.interceptRequests", "proxy.opt.fixNewlines", "proxy.opt.clRequests",
                "proxy.opt.interceptResponses", "proxy.opt.clResponses",
                "proxy.opt.wsClientToServer", "proxy.opt.wsServerToClient", "proxy.opt.wsInScopeOnly",
                "proxy.opt.highlightUnhidden", "proxy.opt.unhide", "proxy.opt.stripSecurityHeaders",
                "proxy.opt.enableDisabled", "proxy.opt.removeLimits", "proxy.opt.removeJsValidation",
                "proxy.opt.removeAllJs", "proxy.opt.removeObjects", "proxy.opt.httpsToHttp",
                "proxy.opt.removeSecure", "proxy.opt.http10", "proxy.opt.http10Responses",
                "proxy.opt.closeResponses", "proxy.opt.closeRequests", "proxy.opt.stripProxyHeaders",
                "proxy.opt.removeEncodings", "proxy.opt.stripWsExtensions", "proxy.opt.unpackRequests",
                "proxy.opt.disableWebInterface", "proxy.opt.suppressErrors", "proxy.opt.dontLog",
                "repeater.h1Reuse", "repeater.h2Reuse", "repeater.normaliseLineEndings",
                "repeater.redirectCookies", "repeater.redirectProtocol", "repeater.stripConnection",
                "repeater.unpack", "repeater.updateContentLength",
                "http.100.remove", "http.100.understand", "http.http2", "http.keepAlive",
                "http.unpackGzip",
                "http.redirect.3xx", "http.redirect.anyLocation", "http.redirect.javascript",
                "http.redirect.metaRefresh", "http.redirect.refreshHeader",
                "http.streaming.advanced", "http.streaming.eventStream", "http.streaming.store",
                "http.streaming.stripChunked",
                "tls.noSessionResume", "tls.unsafeRenegotiation",
                "sessions.jar.proxy", "sessions.jar.scanner", "sessions.jar.repeater",
                "sessions.jar.intruder", "sessions.jar.extensions",
                "browser.gpu", "browser.log",
                "passive.inScopeOnly"));
        for (String w : InterfacePages.INSPECTOR_WIDGETS) {
            for (String prop : new String[]{"show", "open", "wrap"}) b.add(InterfacePages.inspectorKey(w, prop));
        }
        b.add("inspector.headers.open");
        for (String v : InterfacePages.REQUEST_VIEWS) {
            for (String prop : new String[]{"show", "wrap"}) b.add(InterfacePages.viewKey("editor.request.", v, prop));
        }
        for (String v : InterfacePages.RESPONSE_VIEWS) {
            for (String prop : new String[]{"show", "wrap"}) b.add(InterfacePages.viewKey("editor.response.", v, prop));
        }
        BOOLEAN_KEYS = Collections.unmodifiableSet(b);
    }

    /** Classify any configuration key by ownership and sensitivity. */
    public static OwnershipClass classify(String key) {
        if (key == null || key.isEmpty()) return OwnershipClass.RUNTIME_ONLY;
        if (hasSecretKeySegment(key)
                || key.equals(StateIO.INSTALL_SECRET)
                || key.equals(RestApi.KEYS)
                || key.startsWith("auth.")
                || key.startsWith("upstream.")
                || key.startsWith("socks.")
                || key.startsWith("tls.client.")
                || key.startsWith("tls.ca.")) {
            return OwnershipClass.CREDENTIAL_SECRET_REF;
        }
        if (key.equals(NetworkConfig.TLS_VERIFY)
                || key.equals("startup.trustProjects")
                || key.equals("browser.noSandbox")
                || key.equals("browser.relaxSecurity")
                || key.equals("tasks.autostart")
                || key.equals("tasks.schedule")
                || key.startsWith("rest.")
                || key.startsWith("tls.java.")
                || key.equals("ext.reloadOnStartup")
                || key.equals("ext.updateOnStartup")) {
            return OwnershipClass.OPERATIONAL_AUTHORIZATION;
        }
        if (APPEARANCE_EXACT.contains(key)) return OwnershipClass.APPEARANCE_ONLY;
        if (USER_OTHER_EXACT.contains(key)) return OwnershipClass.USER_GLOBAL;
        if (PROJECT_EXPORT_EXACT.contains(key)) return OwnershipClass.PROJECT_LOCAL;
        // Browser profile paths/selection (browser.activeProfile, browser.dataFolder, browser.storeData)
        // stay strictly installation-local as RUNTIME_ONLY.
        return OwnershipClass.RUNTIME_ONLY;
    }

    static boolean hasSecretKeySegment(String key) {
        String lower = key.toLowerCase(Locale.ROOT);
        for (String seg : lower.split("[._\\-\\s]+")) {
            if ("password".equals(seg) || "passwd".equals(seg) || "passphrase".equals(seg)
                    || "secret".equals(seg) || "token".equals(seg) || "apikey".equals(seg)
                    || "privatekey".equals(seg) || "credential".equals(seg) || "credentials".equals(seg)) {
                return true;
            }
        }
        return false;
    }

    /** Checks whether a string value carries credential/key/auth/executable content. */
    static boolean containsSensitiveOrExecutableContent(String value) {
        if (value == null || value.isEmpty()) return false;
        return PEM_PRIVATE_KEY.matcher(value).find()
                || URL_USERINFO_SECRET.matcher(value).find()
                || AUTH_HEADER_OR_BEARER.matcher(value).find()
                || EXECUTABLE_CONTENT.matcher(value).find();
    }

    /**
     * Read a regular non-symlink UTF-8 {@code .properties} file within strict size and entry limits,
     * rejecting duplicate keys and malformed escapes cleanly.
     */
    static Map<String, String> readPropertiesBounded(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(file)) {
            throw new IOException("Refusing non-regular settings file: " + file);
        }
        long size = Files.size(file);
        if (size > MAX_IMPORT_BYTES) {
            throw new IOException("Settings file exceeds maximum size (" + MAX_IMPORT_BYTES + " bytes)");
        }
        String raw = Files.readString(file, StandardCharsets.UTF_8);
        Set<String> duplicates = new LinkedHashSet<>();
        Properties p = new Properties() {
            @Override public synchronized Object put(Object key, Object value) {
                String k = String.valueOf(key);
                if (containsKey(key)) duplicates.add(k);
                if (size() >= MAX_IMPORT_ENTRIES && !containsKey(key)) {
                    throw new IllegalArgumentException("Settings file exceeds entry limit (" + MAX_IMPORT_ENTRIES + ")");
                }
                return super.put(key, value);
            }
        };
        try {
            p.load(new StringReader(raw));
        } catch (IllegalArgumentException bad) {
            throw new IOException("Malformed settings file: " + bad.getMessage(), bad);
        }
        if (!duplicates.isEmpty()) {
            throw new IOException("Conflicting duplicate property key(s): " + duplicates.iterator().next());
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (String k : p.stringPropertyNames()) {
            String v = p.getProperty(k);
            if (k.length() > MAX_KEY_LENGTH || v.length() > MAX_VALUE_LENGTH) {
                throw new IOException("Setting entry exceeds length limit: " + k);
            }
            out.put(k, v);
        }
        return out;
    }

    /**
     * Atomically validate all entries destined for import or trusted snapshot restore before
     * any setting is written. Throws {@link IOException} on invalid types, out-of-range numbers,
     * malformed scope blobs, secret/credential leaks, or executable content.
     */
    static void validateAllForApply(Map<String, String> entries, boolean isPortableTransfer) throws IOException {
        if (entries == null) return;
        for (var e : entries.entrySet()) {
            validateSettingValue(e.getKey(), e.getValue(), isPortableTransfer);
        }
    }

    /** Validate a single allowlisted setting value before persistence or application. */
    static void validateSettingValue(String key, String value, boolean isPortableTransfer) throws IOException {
        if (key == null || value == null) throw new IOException("Null key or value");
        if (key.length() > MAX_KEY_LENGTH || value.length() > MAX_VALUE_LENGTH) {
            throw new IOException("Setting length out of bounds: " + key);
        }
        if (key.indexOf('\0') >= 0 || value.indexOf('\0') >= 0) {
            throw new IOException("NUL character disallowed in setting: " + key);
        }
        if (isPortableTransfer && containsSensitiveOrExecutableContent(value)) {
            throw new IOException("Rejected credential, secret token, or executable content in portable setting: " + key);
        }
        // Reject PEM/PKCS private keys or inline script payloads even inside trusted snapshot settings.
        if (!isPortableTransfer && (PEM_PRIVATE_KEY.matcher(value).find() || EXECUTABLE_CONTENT.matcher(value).find())) {
            throw new IOException("Rejected private key or executable content in setting: " + key);
        }

        if (BOOLEAN_KEYS.contains(key)) {
            String t = value.trim().toLowerCase(Locale.ROOT);
            if (!"true".equals(t) && !"false".equals(t)) {
                throw new IOException("Expected boolean for setting '" + key + "'");
            }
            return;
        }
        switch (key) {
            case "ui.theme", "ui.theme.profileId" -> {
                if (!value.isEmpty() && !SAFE_ID.matcher(value.trim()).matches()) {
                    throw new IOException("Invalid theme identifier for '" + key + "'");
                }
            }
            case "ui.theme.baseMode" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "light", "dark", "custom");
            }
            case "ui.theme.density" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "compact", "default", "comfortable", "custom");
            }
            case "ui.theme.schemaVersion" -> checkIntRange(key, value, 1, 2);
            case "ui.theme.customColors" -> validateCustomColors(value);
            case "ui.accent" -> {
                String h = value.trim();
                if (!h.isEmpty() && !HEX_COLOR.matcher(h).matches() && !HEX_COLOR.matcher("#" + h).matches()) {
                    throw new IOException("Invalid hex color for ui.accent");
                }
            }
            case "ui.fontSize" -> checkIntRange(key, value, 8, 36);
            case "ui.scale" -> checkDoubleRange(key, value, 0.5, 4.0);
            case WorkspaceLayout.KEY_DASHBOARD_SIDEBAR -> checkIntRange(key, value, 240, 700);
            case WorkspaceLayout.KEY_TARGET_TREE -> checkIntRange(key, value, 180, 620);
            case WorkspaceLayout.KEY_INSPECTOR_WIDTH -> checkIntRange(key, value, 220, 560);
            case WorkspaceLayout.KEY_PROXY_SPLIT -> checkDoubleRange(key, value, 0.15, 0.80);
            case WorkspaceLayout.KEY_MESSAGE_PAIR -> checkDoubleRange(key, value, 0.20, 0.80);
            case "sidepanel.position", "intruder.side.position" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "left", "right", "top", "bottom");
            }
            case "sidepanel.mode", "intruder.side.mode" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "auto", "collapsed", "expanded");
            }
            case "intruder.close.finished" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "ask", "save", "memory", "delete");
            }
            case "intruder.close.running" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "ask", "background", "delete");
            }
            case "intruder.threads" -> checkIntRange(key, value, 1, 256);
            case "intruder.throttleMs" -> checkIntRange(key, value, 0, 600_000);
            case "backup.minutes" -> checkIntRange(key, value, 1, 10_080);
            case "perf.memory.mode" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "half", "custom");
            }
            case "perf.memory.mb" -> checkIntRange(key, value, 256, 131_072);
            case "updates.channel" -> {
                if (!value.isEmpty()) checkEnum(key, value, "Stable", "Early Adopter");
            }
            case "proxy.intercept.startup" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "always", "never", "last", "true", "false");
            }
            case "proxy.listener.startup" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "auto", "inert");
            }
            case "project.auditMemoryMb", "project.wsMemoryMb" -> checkIntRange(key, value, 1, 65_536);
            case "project.bodyCapKb" -> checkIntRange(key, value, 0, Integer.MAX_VALUE);
            case "scope.outOfScope.mode" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "suite", "custom");
            }
            case "proxy.outOfScopeChoice" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "ask", "keep", "stop");
            }
            case "scope.outOfScope.custom", "http.streaming.scope" -> {
                if (!value.isEmpty()) {
                    try {
                        StoredScope.decodeAndValidate(value);
                    } catch (ClassNotFoundException e) {
                        throw new IOException("Invalid persisted scope class in '" + key + "'", e);
                    }
                }
            }
            case "timeout.connect", "timeout.read", "timeout.openEnded", "timeout.dns",
                 "timeout.dnsFailed", "http.timeout", "repeater.streamTimeout" -> checkIntRange(key, value, 0, 86_400_000);
            case "dns.mode" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "system", "ipv4", "ipv6");
            }
            case "tasks.autostart" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "start", "pause");
            }
            case "tasks.schedule" -> validateSchedule(value);
            case "passive.profile" -> {
                if (!value.isEmpty()) checkEnum(key, value.trim().toLowerCase(Locale.ROOT), "pentest", "compliance", "custom");
            }
            case "passive.disabledRules", "passive.enabledRules",
                 "passive.disabledRules.1", "passive.disabledRules.2", "passive.disabledRules.3",
                 "passive.disabledRules.4", "passive.disabledRules.5", "passive.disabledRules.6", "passive.disabledRules.7",
                 "passive.enabledRules.1", "passive.enabledRules.2", "passive.enabledRules.3",
                 "passive.enabledRules.4", "passive.enabledRules.5", "passive.enabledRules.6", "passive.enabledRules.7" -> {
                if (value.length() > 16384 || !value.matches("^[A-Za-z0-9,._\\s-]*$")) {
                    throw new IOException("Invalid rule ID list for '" + key + "'");
                }
            }
            default -> {
                // Single-line scalar check for remaining reviewed text/list/enum keys
                if (!"dns.overrides".equals(key) && !"tls.server.rows".equals(key)
                        && !"proxy.tls.passthrough".equals(key)
                        && (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0)) {
                    throw new IOException("Unexpected newline in scalar setting '" + key + "'");
                }
            }
        }
    }

    private static void validateCustomColors(String value) throws IOException {
        if (value.isBlank()) return;
        Set<String> seen = new LinkedHashSet<>();
        for (String pair : value.split("[,;\\n]+")) {
            String trimmed = pair.trim();
            if (trimmed.isEmpty()) continue;
            int eq = trimmed.indexOf('=');
            if (eq <= 0 || eq == trimmed.length() - 1) {
                throw new IOException("Invalid ui.theme.customColors entry");
            }
            String token = trimmed.substring(0, eq).trim();
            String hex = trimmed.substring(eq + 1).trim();
            if (!ThemeProfile.allowedTokens().contains(token) || !seen.add(token) || !HEX_COLOR.matcher(hex).matches()) {
                throw new IOException("Invalid token or color in ui.theme.customColors");
            }
        }
    }

    private static void validateSchedule(String value) throws IOException {
        if (value.isBlank()) return;
        var parsed = TaskSchedule.parse(value);
        if (parsed.size() > 256) throw new IOException("tasks.schedule exceeds maximum entries (256)");
        for (TaskSchedule.Entry entry : parsed) {
            if (containsSensitiveOrExecutableContent(entry.task())) {
                throw new IOException("Unsafe credential or executable content in tasks.schedule");
            }
        }
    }

    private static void checkIntRange(String key, String value, int min, int max) throws IOException {
        try {
            int v = Integer.parseInt(value.trim());
            if (v < min || v > max) throw new IOException("Value out of range for '" + key + "': " + v);
        } catch (NumberFormatException e) {
            throw new IOException("Invalid integer for '" + key + "'", e);
        }
    }

    private static void checkDoubleRange(String key, String value, double min, double max) throws IOException {
        try {
            double v = Double.parseDouble(value.trim());
            if (!Double.isFinite(v) || v < min || v > max) {
                throw new IOException("Value out of range for '" + key + "': " + value);
            }
        } catch (NumberFormatException e) {
            throw new IOException("Invalid number for '" + key + "'", e);
        }
    }

    private static void checkEnum(String key, String value, String... allowed) throws IOException {
        for (String a : allowed) if (a.equals(value)) return;
        throw new IOException("Invalid value '" + value + "' for '" + key + "'");
    }
}
