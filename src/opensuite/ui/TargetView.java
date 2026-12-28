package opensuite.ui;

import opensuite.ui.api.Capability;
import opensuite.ui.api.TargetHost;

import javax.swing.*;
import java.awt.*;

/**
 * Canonical 3-tab Target workspace container ("Site map", "Scope", "Issues")
 * shared across desktop preview and restricted laboratory runtimes.
 */
public final class TargetView extends JPanel {

    private final JTabbedPane tabs = new JTabbedPane();
    private final TargetSiteMapView siteMapView;

    public TargetView(TargetHost host, EditorPair siteMapPair) {
        super(new BorderLayout());
        host.capabilities().require(Capability.TARGET_SITE_MAP);
        this.siteMapView = new TargetSiteMapView(host, siteMapPair);
        tabs.setFont(Ui.PLAIN);
        tabs.addTab("Site map", siteMapView);
        addTab("Scope", host.scopeTab(), host.unavailableReason());
        addTab("Issues", host.issuesTab(), host.unavailableReason());
        tabs.setSelectedComponent(siteMapView);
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
    public TargetSiteMapView siteMapView() { return siteMapView; }
}
