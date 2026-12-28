package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.ui.api.Capability;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.RepeaterHost;

import javax.swing.*;
import java.awt.*;
import java.awt.event.ContainerAdapter;
import java.awt.event.ContainerEvent;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

/**
 * Canonical service-independent Repeater multi-tab presentation container shared across
 * desktop preview, full desktop, and restricted laboratory modes.
 *
 * <p>Uses {@link TabStrip} pills, inline tab renaming, bounded tab/closed-tab memory
 * accounting, copy-only handoff without automatic request execution, and fail-closed
 * menus for unavailable capabilities.
 */
public class RepeaterView extends JPanel {

    /** Optional factory allowing desktop {@code RepeaterTool} to instantiate its {@link RepeaterTabView} subclass. */
    @FunctionalInterface
    public interface TabFactory {
        RepeaterTabView create(RepeaterHost host, HttpService svc, HttpMessage req);
    }

    private record ClosedTab(HttpService svc, byte[] requestBytes, String method, String path) {
        int bytes() { return requestBytes == null ? 0 : requestBytes.length; }
    }

    private final RepeaterHost host;
    private final TabFactory tabFactory;
    private final JTabbedPane tabs = new JTabbedPane();
    private final AtomicInteger counter = new AtomicInteger(0);
    private final ArrayDeque<ClosedTab> closedStack = new ArrayDeque<>();
    private final List<RepeaterTabView> allManagedTabs = new ArrayList<>();
    private int retainedBytes;
    private boolean suppressingClose;

    public RepeaterView(RepeaterHost host) {
        this(host, (h, svc, req) -> new RepeaterTabView(h, svc, req), true);
    }

    public RepeaterView(RepeaterHost host, TabFactory tabFactory, boolean installDefaultStrip) {
        super(new BorderLayout());
        this.host = Objects.requireNonNull(host, "host");
        this.tabFactory = Objects.requireNonNull(tabFactory, "tabFactory");
        tabs.setFont(Ui.PLAIN);

        if (installDefaultStrip) {
            TabStrip.tabMenu(tabs, this::buildTabMenu, c -> TabStrip.editTitle(tabs, tabs.indexOfComponent(c)));
            tabs.addContainerListener(new ContainerAdapter() {
                @Override public void componentRemoved(ContainerEvent e) {
                    if (suppressingClose) return;
                    if (e.getChild() instanceof RepeaterTabView tab) {
                        onTabClosed(tab);
                    }
                }
            });
            add(TabStrip.wrap(tabs, this::newBlankTab, this::buildPlusMenu), BorderLayout.CENTER);
            newBlankTab();
        } else {
            add(tabs, BorderLayout.CENTER);
        }

        host.onSessionChanged(() -> SwingUtilities.invokeLater(this::notifySessionChanged));
    }

    public JTabbedPane tabsPane() { return tabs; }
    public RepeaterHost host() { return host; }
    public int retainedBytes() { return retainedBytes; }

    /** Allows desktop adapters with custom tab-group strips to mount their wrapped strip inside this canonical view. */
    public void setStripContent(JComponent wrappedStrip) {
        removeAll();
        add(Objects.requireNonNull(wrappedStrip, "wrappedStrip"), BorderLayout.CENTER);
        revalidate();
        repaint();
    }

    public RepeaterTabView selectedTab() {
        return tabs.getSelectedComponent() instanceof RepeaterTabView t ? t : null;
    }

    public List<RepeaterTabView> openTabs() {
        List<RepeaterTabView> out = new ArrayList<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (tabs.getComponentAt(i) instanceof RepeaterTabView t) out.add(t);
        }
        return out;
    }

    public RepeaterTabView newBlankTab() {
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (!host.canEditRawRequest() && !host.allowedMethods().isEmpty() && !host.allowedPaths().isEmpty()) {
            String m = host.allowedMethods().get(0);
            String p = host.allowedPaths().get(0);
            byte[] req = host.composeBoundedRequest(m, p);
            return openNewTab(host.fixedTarget(), new HttpMessage(req), null, null);
        }
        return openNewTab(new HttpService("", 80, false), new HttpMessage(new byte[0]), null, null);
    }

    /**
     * Copy-only handoff from Proxy or Target. Preserves originating exchange identity,
     * clears any prior response, enforces host authorization policy, and NEVER auto-sends.
     */
    public RepeaterTabView receiveHandoff(HttpRecord record) {
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (record == null || !record.hasRequest()) return null;
        return receiveHandoff(record.service(), record.request(), null, record.stableId());
    }

    /** Copy-only handoff from an immutable {@link HttpExchange}. */
    public RepeaterTabView receiveHandoff(HttpExchange exchange) {
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (exchange == null || exchange.requestWire().isEmpty()) return null;
        return receiveHandoff(HttpRecord.from(exchange));
    }

    /** Copy-only handoff preserving request bytes/policy and originating exchange identity. */
    public RepeaterTabView receiveHandoff(HttpService svc, HttpMessage req, String caption, String originExchangeId) {
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (req == null) return null;
        String method = req.method();
        String cleanPath = RepeaterTabView.stripQuery(req.path());
        if (!host.permitsHandoff(svc, method, cleanPath)) {
            throw new SecurityException("Disallowed target for Repeater handoff: " + method + " " + cleanPath);
        }

        HttpService effectiveSvc = host.fixedTarget() != null ? host.fixedTarget()
                : (svc != null ? svc : new HttpService("127.0.0.1", 80, false));
        HttpMessage effectiveReq;
        if (!host.canEditRawRequest() && !host.allowedMethods().isEmpty()) {
            effectiveReq = new HttpMessage(host.composeBoundedRequest(method, cleanPath));
        } else {
            effectiveReq = req.copy();
        }

        // Reuse the untouched starter tab 1 when it is still the only tab (canonical UX).
        List<RepeaterTabView> current = openTabs();
        if (current.size() == 1 && current.get(0).unused()) {
            RepeaterTabView first = current.get(0);
            first.loadRequest(effectiveSvc, effectiveReq, originExchangeId);
            if (caption != null && !caption.isBlank()) {
                int idx = tabs.indexOfComponent(first);
                if (idx >= 0) TabStrip.rename(tabs, idx, caption);
            }
            tabs.setSelectedComponent(first);
            return first;
        }
        return openNewTab(effectiveSvc, effectiveReq, caption, originExchangeId);
    }

    public RepeaterTabView openNewTab(HttpService svc, HttpMessage req, String caption, String originExchangeId) {
        host.capabilities().require(Capability.MANUAL_REPEATER);
        enforceTabLimit();
        RepeaterTabView tab = tabFactory.create(host, svc, req == null ? new HttpMessage(new byte[0]) : req.copy());
        tab.setBudgetHooks(this::adjustRetainedBytes, this::enforceByteBudget);
        if (originExchangeId != null) {
            tab.loadRequest(svc, req, originExchangeId);
        }
        allManagedTabs.add(tab);
        String title = caption != null && !caption.isBlank() ? caption : String.valueOf(counter.incrementAndGet());
        int at = beforePlusIndex();
        tabs.insertTab(title, null, tab, null, at);
        TabStrip.closable(tabs, tabs.indexOfComponent(tab));
        tabs.setSelectedComponent(tab);
        return tab;
    }

    private void enforceTabLimit() {
        int cap = Math.max(1, host.maxTabs());
        List<RepeaterTabView> current = openTabs();
        while (current.size() >= cap) {
            // Evict the oldest idle non-selected tab so open tabs stay strictly bounded.
            RepeaterTabView victim = null;
            for (RepeaterTabView t : current) {
                if (!t.isSending() && t != selectedTab()) { victim = t; break; }
            }
            if (victim == null) victim = current.get(0);
            if (victim.isSending()) {
                throw new IllegalStateException("Repeater tab limit reached (" + cap + ") while sends are active");
            }
            closeSingleTab(victim, false);
            current = openTabs();
        }
    }

    private void adjustRetainedBytes(int delta) {
        retainedBytes = Math.max(0, retainedBytes + delta);
    }

    private void enforceByteBudget() {
        int budget = Math.max(4096, host.maxRetainedBytes());
        while (retainedBytes > budget && !closedStack.isEmpty()) {
            ClosedTab dropped = closedStack.removeLast();
            adjustRetainedBytes(-dropped.bytes());
        }
        int guard = 0;
        while (retainedBytes > budget && guard++ < 512) {
            boolean evicted = false;
            for (RepeaterTabView t : openTabs()) {
                if (t.evictOldestHistoryEntry()) {
                    evicted = true;
                    if (retainedBytes <= budget) break;
                }
            }
            if (!evicted) break;
        }
    }

    public void closeTab(RepeaterTabView tab) {
        if (tab == null || TabStrip.count(tabs) <= 1) return;
        int idx = tabs.indexOfComponent(tab);
        if (idx >= 0) tabs.remove(idx);
    }

    private void closeSingleTab(RepeaterTabView tab, boolean remember) {
        int idx = tabs.indexOfComponent(tab);
        if (idx < 0) return;
        suppressingClose = true;
        try {
            tabs.remove(idx);
        } finally {
            suppressingClose = false;
        }
        if (remember) rememberClosed(tab);
        tab.disposeTab();
        allManagedTabs.remove(tab);
    }

    private void onTabClosed(RepeaterTabView tab) {
        rememberClosed(tab);
        tab.disposeTab();
        allManagedTabs.remove(tab);
    }

    private void rememberClosed(RepeaterTabView tab) {
        byte[] bytes = tab.requestEditor().bytes();
        String m = tab.methodCombo() != null ? String.valueOf(tab.methodCombo().getSelectedItem()) : null;
        String p = tab.pathCombo() != null ? String.valueOf(tab.pathCombo().getSelectedItem()) : null;
        ClosedTab c = new ClosedTab(tab.service(), bytes, m, p);
        closedStack.push(c);
        adjustRetainedBytes(c.bytes());
        while (closedStack.size() > Math.min(20, host.maxTabs())) {
            ClosedTab old = closedStack.removeLast();
            adjustRetainedBytes(-old.bytes());
        }
        enforceByteBudget();
    }

    public void reopenClosedTab() {
        ClosedTab c = closedStack.poll();
        if (c == null) return;
        adjustRetainedBytes(-c.bytes());
        openNewTab(c.svc(), new HttpMessage(c.requestBytes()), null, null);
    }

    public void closeAllTabs() {
        suppressingClose = true;
        try {
            for (RepeaterTabView tab : openTabs()) {
                rememberClosed(tab);
                int idx = tabs.indexOfComponent(tab);
                if (idx >= 0) tabs.remove(idx);
                tab.disposeTab();
                allManagedTabs.remove(tab);
            }
        } finally {
            suppressingClose = false;
        }
        newBlankTab();
    }

    private void closeTabsMatching(Predicate<RepeaterTabView> predicate) {
        for (RepeaterTabView t : openTabs()) {
            if (predicate.test(t) && TabStrip.count(tabs) > 1) {
                int idx = tabs.indexOfComponent(t);
                if (idx >= 0) tabs.remove(idx);
            }
        }
    }

    public void notifySessionChanged() {
        for (RepeaterTabView t : openTabs()) {
            t.onSessionChanged();
        }
    }

    public void dispose() {
        suppressingClose = true;
        try {
            for (RepeaterTabView t : new ArrayList<>(allManagedTabs)) {
                t.disposeTab();
            }
            allManagedTabs.clear();
            closedStack.clear();
            retainedBytes = 0;
        } finally {
            suppressingClose = false;
        }
    }

    /** Canonical "+" menu matching desktop Repeater, capability-gated and fail-closed. */
    public JPopupMenu buildPlusMenu() {
        JPopupMenu m = new JPopupMenu();
        addItem(m, "New HTTP tab", Glyphs.plus(15, Theme.ICON), this::newBlankTab, host.canCreateTab());
        addItem(m, "New WebSocket tab", Glyphs.websocket(15, Theme.ICON), host::createWebSocketTab, host.canCreateWebSocketTab());
        addItem(m, "New tab group", Glyphs.tabGroup(15, Theme.ICON), () -> host.createTabGroup(this, null), host.canManageGroups());
        m.addSeparator();
        addItem(m, "Close all tabs", Glyphs.trash(15, Theme.ICON), this::closeAllTabs, true);
        m.addSeparator();
        JMenuItem reopen = addItem(m, "Reopen closed tab", Glyphs.restore(15, Theme.ICON), this::reopenClosedTab, !closedStack.isEmpty());
        reopen.setEnabled(!closedStack.isEmpty());
        return m;
    }

    /** Canonical right-click tab menu matching desktop Repeater, capability-gated and fail-closed. */
    public JPopupMenu buildTabMenu(Component c) {
        JPopupMenu m = new JPopupMenu();
        if (!(c instanceof RepeaterTabView tab)) return m;
        int index = tabs.indexOfComponent(c);
        addItem(m, "Rename tab", null, () -> TabStrip.editTitle(tabs, index), true);
        addItem(m, "Duplicate tab", null, () -> openNewTab(tab.service(), new HttpMessage(tab.requestEditor().bytes()), null, null), host.canCreateTab());
        m.addSeparator();
        addItem(m, "Send all tabs in sequence (separate connections)", null, () -> host.sendAllTabs(false), host.canGroupSend());
        addItem(m, "Send all tabs in parallel", null, () -> host.sendAllTabs(true), host.canGroupSend());
        m.addSeparator();
        List<RepeaterTabView> shown = openTabs();
        boolean many = TabStrip.count(tabs) > 1;
        addItem(m, "Close tab", null, () -> closeTabsMatching(t -> t == tab), many);
        addItem(m, "Close other tabs", null, () -> closeTabsMatching(t -> t != tab), many);
        addItem(m, "Close tabs to the left", null,
                () -> closeTabsMatching(t -> tabs.indexOfComponent(t) < tabs.indexOfComponent(tab)),
                shown.contains(tab) && shown.indexOf(tab) > 0);
        addItem(m, "Close tabs to the right", null,
                () -> closeTabsMatching(t -> tabs.indexOfComponent(t) > tabs.indexOfComponent(tab)),
                shown.contains(tab) && shown.indexOf(tab) < shown.size() - 1);
        addItem(m, "Reopen closed tab", null, this::reopenClosedTab, !closedStack.isEmpty());
        m.addSeparator();
        JMenu join = new JMenu("Add tab to group");
        join.setFont(Ui.PLAIN);
        join.setEnabled(host.canManageGroups());
        if (!host.canManageGroups()) join.setToolTipText(host.unavailableReason());
        JMenuItem fresh = new JMenuItem("New tab group");
        fresh.setFont(Ui.PLAIN);
        fresh.setEnabled(host.canManageGroups());
        fresh.addActionListener(e -> host.createTabGroup(this, tab.tabId()));
        join.add(fresh);
        m.add(join);
        return m;
    }

    private JMenuItem addItem(JPopupMenu m, String text, Icon icon, Runnable action, boolean enabled) {
        JMenuItem mi = icon != null ? new JMenuItem(text, icon) : new JMenuItem(text);
        mi.setFont(Ui.PLAIN);
        mi.setEnabled(enabled);
        if (!enabled) mi.setToolTipText(host.unavailableReason());
        mi.addActionListener(e -> action.run());
        m.add(mi);
        return mi;
    }

    private int beforePlusIndex() {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if ("+".equals(tabs.getTitleAt(i)) && !TabStrip.isGroupHeader(tabs, i)) return i;
        }
        return tabs.getTabCount();
    }
}
