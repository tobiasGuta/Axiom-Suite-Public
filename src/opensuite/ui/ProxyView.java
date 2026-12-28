package opensuite.ui;

import opensuite.ui.api.Capability;
import opensuite.ui.api.ProxyHost;

import javax.swing.*;
import java.awt.*;

/**
 * Canonical 5-tab Proxy workspace container ("Intercept", "HTTP history",
 * "WebSockets history", "Match and replace", "Proxy settings"), capability-gated
 * across full desktop, offline preview, and restricted laboratory modes.
 */
public final class ProxyView extends JPanel {

    private final JTabbedPane tabs = new JTabbedPane();
    private final ProxyHistoryView historyView;

    public ProxyView(ProxyHost host, EditorPair historyPair) {
        super(new BorderLayout());
        host.capabilities().require(Capability.PROXY_HISTORY);
        this.historyView = new ProxyHistoryView(host, historyPair);
        tabs.setFont(Ui.PLAIN);
        addTab("Intercept", host.interceptTab(), host.unavailableReason());
        tabs.addTab("HTTP history", historyView);
        addTab("WebSockets history", host.webSocketsTab(), host.unavailableReason());
        addTab("Match and replace", host.matchReplaceTab(), host.unavailableReason());
        addTab("Proxy settings", host.proxySettingsTab(), host.unavailableReason());
        int settingsIdx = tabs.getTabCount() - 1;
        Runnable syncSettingsIcon = () -> {
            tabs.setIconAt(settingsIdx, Glyphs.settingsTabIcon(tabs.isEnabledAt(settingsIdx)));
            tabs.setDisabledIconAt(settingsIdx, Glyphs.settingsTabIcon(false));
        };
        syncSettingsIcon.run();
        Theme.bind(tabs, syncSettingsIcon);
        tabs.setSelectedComponent(historyView);
        add(tabs, BorderLayout.CENTER);
    }

    private void addTab(String title, Component component, String unavailableReason) {
        boolean enabled = component != null;
        tabs.addTab(title, enabled ? component : new JPanel());
        int idx = tabs.getTabCount() - 1;
        tabs.setEnabledAt(idx, enabled);
        if (!enabled && unavailableReason != null) {
            tabs.setToolTipTextAt(idx, unavailableReason);
        }
    }

    public JTabbedPane tabsPane() { return tabs; }
    public ProxyHistoryView historyView() { return historyView; }
}
