package opensuite.ui;

import opensuite.core.BodyEncoding;
import opensuite.core.Debug;
import opensuite.core.ExtensionHooks;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.EditorHost;
import opensuite.ui.api.SettingsHost;

import javax.swing.*;
import java.awt.Component;
import java.awt.Window;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

/**
 * Full-desktop adapter for the canonical {@link HttpEditor}, binding {@link SuiteContext},
 * extension tabs, {@link CustomActionsPanel}, hotkeys, and desktop tool actions.
 * Excluded from restricted laboratory runtime closures.
 */
public class MessageEditor extends HttpEditor {

    private static final CapabilitySet DESKTOP_UNBOUND_CAPS = CapabilitySet.of(
            Capability.RAW_WIRE_EDIT, Capability.APPEARANCE_SETTINGS);

    private SuiteContext ctx;
    /** Kept directly on MessageEditor for tests inspecting declared field "views". */
    @SuppressWarnings("unused")
    private final JTabbedPane views = viewsPane();

    public MessageEditor(SuiteContext ctx, int flags, boolean editable) {
        super(new DesktopHost(ctx), flags, editable);
        this.ctx = ctx;
    }

    /** Create the canonical full-desktop {@link EditorHost} bound to {@code ctx}. */
    public static EditorHost desktopHost(SuiteContext ctx) {
        return new DesktopHost(ctx);
    }

    /** Supply the context to a viewer that was built before one was available, so its menu works. */
    public void setContext(SuiteContext ctx) {
        this.ctx = ctx;
        if (host() instanceof DesktopHost dh) dh.setContext(ctx);
        setHost(host());
    }

    SuiteContext context() { return ctx; }

    public void showRequest(LogEntry e) {
        setNote(null);
        setMessage(e.service(), e.request() == null ? new HttpMessage(new byte[0]) : e.request().copy());
    }

    public void showResponse(LogEntry e) {
        setMessage(e.service(), e.response() == null ? new HttpMessage(new byte[0]) : e.response().copy(), e.request());
        setNote(e.bodyNote());
    }

    public void pairWith(MessageEditor request) { super.pairWith(request); }

    MessageEditor requestSource() {
        HttpEditor src = requestSourceEditor();
        return src instanceof MessageEditor me ? me : this;
    }

    private static final class DesktopHost implements EditorHost {
        private SuiteContext ctx;

        DesktopHost(SuiteContext ctx) {
            this.ctx = ctx;
        }

        void setContext(SuiteContext ctx) {
            this.ctx = ctx;
        }

        @Override public SettingsHost settingsHost() {
            return ctx != null ? ctx : SettingsHost.nullable(null, DESKTOP_UNBOUND_CAPS);
        }

        @Override public boolean canOpenSettings(String page) { return true; }

        @Override public void openSettings(Component anchor, String page) {
            Window w = SwingUtilities.getWindowAncestor(anchor);
            SettingsDialog.open(w, ctx, page);
        }

        @Override public boolean canOpenDocs() { return true; }

        @Override public void openDocs(Component anchor, String topic) {
            AboutDialog.open(Unbuilt.DOCS_URL);
        }

        @Override public JComponent createCustomActionsPanel(JComponent editorHostPanel) {
            return editorHostPanel instanceof MessageEditor me ? new CustomActionsPanel(me) : null;
        }

        @Override public List<ExtensionTabHandle> createExtensionTabs(boolean request, boolean editable) {
            if (ctx == null) return List.of();
            List<ExtensionTabHandle> out = new ArrayList<>();
            for (ExtensionHooks.EditorTabFactory f : ctx.editorTabFactories()) {
                try {
                    ExtensionHooks.EditorTab t = f.create(request, editable);
                    if (t == null) continue;
                    out.add(new ExtensionTabHandle() {
                        @Override public String caption() { return t.caption(); }
                        @Override public JComponent component() { return t.component(); }
                        @Override public boolean enabledFor(HttpService svc, HttpMessage copy) { return t.enabledFor(svc, copy); }
                        @Override public void setMessage(HttpService svc, HttpMessage copy) { t.setMessage(svc, copy); }
                        @Override public HttpMessage edited() { return t.edited(); }
                    });
                } catch (RuntimeException e) {
                    Debug.error("an extension's editor tab could not be made", e);
                }
            }
            return out;
        }

        @Override public void installHotkeys(JComponent editor, Supplier<JPopupMenu> menu,
                                             Runnable searchFocus, Runnable nextMatch, Runnable prevMatch) {
            editor.putClientProperty(Hotkeys.MENU, menu);
            Hotkeys.act(editor, "Search in editor", searchFocus);
            Hotkeys.act(editor, "Next search result in editor", nextMatch);
            Hotkeys.act(editor, "Previous search result in editor", prevMatch);
        }

        @Override public KeyStroke hotkeyFor(String actionName) {
            return Hotkeys.keyStroke(Hotkeys.bindingOf(settings(), actionName));
        }

        @Override public void diagnostic(String message, Throwable error) {
            Debug.error(message, error);
        }

        @Override public boolean hasScannerSink() { return ctx != null && ctx.hasSink("scanner"); }

        @Override public void scanMessage(HttpService service, HttpMessage req, HttpMessage resp, boolean active) {
            if (ctx == null) return;
            ctx.sendTo("scanner", service, req, resp, active ? "active" : "passive");
        }

        @Override public List<String> sendSinks() { return ctx == null ? List.of() : ctx.sinkNames(); }

        @Override public boolean sinkTakesSingleItem(String sink) { return ctx != null && ctx.sinkTakesSingleItem(sink); }

        @Override public void sendTo(String sink, HttpService service, HttpMessage req, HttpMessage resp) {
            if (ctx != null) ctx.sendTo(sink, service, req, resp, null);
        }

        @Override public boolean isEngagementSink(String sink) { return Engagement.isEngagement(sink); }

        @Override public String engagementLabel(String sink) { return Engagement.label(sink); }

        @Override public boolean canRecordIssue() { return ctx != null; }

        @Override public void recordIssue(Component anchor, HttpService service, HttpMessage req, HttpMessage resp) {
            if (ctx != null) ManualIssue.record(anchor, ctx, service, req, resp);
        }

        @Override public boolean canManageEvidence() { return ctx != null; }
        @Override public void saveEvidence(Component anchor, HttpService service, HttpMessage req, HttpMessage resp,
                                           boolean requestSide, int[] range, boolean bookmark) {
            if (bookmark) ManualIssue.bookmark(anchor, ctx, service, req, resp, requestSide, range);
            else ManualIssue.attach(anchor, ctx, service, req, resp, requestSide, range);
        }

        @Override public boolean canOpenInBrowser() { return true; }

        @Override public void openResponseInBrowser(Component anchor, HttpService service, HttpMessage req, HttpMessage resp) {
            MessageActions.openResponseInBrowser(anchor, ctx, service, req, resp);
        }

        @Override public void openRequestInBrowser(Component anchor, HttpService service, HttpMessage req) {
            MessageActions.openRequestInBrowser(anchor, service, req);
        }

        @Override public JMenu extensionMenu(String toolDocs, HttpService service, HttpMessage message, int selStart, int selEnd) {
            if (ctx == null) return null;
            return ExtensionMenus.menu(ctx, ExtensionHooks.MenuContext.ofEditor(toolDocs, service, message, selStart, selEnd));
        }

        @Override public boolean canConvertBodyEncoding() { return true; }

        @Override public boolean convertBodyEncoding(HttpMessage message, BodyEncodingKind kind) {
            BodyEncoding.Kind target = switch (kind) {
                case FORM -> BodyEncoding.Kind.FORM;
                case MULTIPART -> BodyEncoding.Kind.MULTIPART;
                case JSON -> BodyEncoding.Kind.JSON;
            };
            return BodyEncoding.convert(message, target, BodyEncoding.newBoundary());
        }

        @Override public boolean canFormatShellAndLinks() { return true; }

        @Override public String copyAsCurl(HttpService service, HttpMessage req) {
            return MessageActions.curl(service, req);
        }

        @Override public String copyLinksInResponse(HttpMessage resp, String baseUrl) {
            return MessageActions.linksIn(resp, baseUrl);
        }

        @Override public boolean canAddToSiteMap() { return ctx != null; }

        @Override public void addToSiteMap(HttpService service, HttpMessage req, HttpMessage resp) {
            if (ctx != null) MessageActions.addToSiteMap(ctx, service, req, resp);
        }
    }
}
