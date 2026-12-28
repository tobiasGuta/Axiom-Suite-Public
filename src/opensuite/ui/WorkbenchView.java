package opensuite.ui;

import opensuite.core.Settings;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import javax.swing.*;
import java.awt.*;

/** Service-free presentation shared by the ordinary and restricted workbenches. */
public final class WorkbenchView {
    private WorkbenchView() {}
    /** Width reserved at the right of the tab row for the tool icons. */
    private static final int TAB_ROW_RESERVE = 124;

    /**
     * The main tab strip. The right end of its tab row is kept clear for the
     * top-right tool icons (browser, console, search, settings).
     * The reserve is an empty right border, which is what the
     * scrolling tab layout sizes its tab viewport and scroll buttons from; the
     * content area is widened back by the same amount so pages still fill the
     * window. Re-applied on updateUI so it survives a theme switch.
     */
    public static JTabbedPane navigation() {
        return new JTabbedPane() {
            @Override public void updateUI() {
                setUI(new NavigationUI());
                setBorder(BorderFactory.createEmptyBorder(0, 0, 0, TAB_ROW_RESERVE));
            }

            @Override public void doLayout() {
                if (getUI() instanceof NavigationUI ui) ui.fitPadding();
                super.doLayout();
                // Swing reserves the right inset for the viewport but positions its arrows
                // against the outer edge, underneath the browser and settings buttons.
                for (Component child : getComponents()) {
                    if (child instanceof TabArrow arrow && arrow.isVisible()) {
                        int rowHeight = arrow.getY() + arrow.getHeight();
                        arrow.setLocation(arrow.getX() - getInsets().right, (rowHeight - arrow.getHeight()) / 2);
                    }
                }
            }
        };
    }

    private static final class TabArrow extends JButton implements javax.swing.plaf.UIResource {
        TabArrow(int direction) {
            int chevron = direction == SwingConstants.WEST ? 3 : 0;
            setIcon(Glyphs.chevron(16, Theme.ICON, chevron));
            setDisabledIcon(Glyphs.chevron(16, Theme.DISABLED_TEXT, chevron));
            setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));
            setContentAreaFilled(false);
            setFocusable(false);
            getAccessibleContext().setAccessibleName(direction == SwingConstants.WEST ? "Scroll tabs left" : "Scroll tabs right");
        }
    }

    private static final class NavigationUI extends opensuite.ui.theme.FlatTabbedPaneUI {
        private int padding = Theme.TAB_PADDING;

        // Use Swing's own measurement, including the icon, current font and any counts.
        // Compress only the side margins, then let the scroll buttons take over.
        void fitPadding() {
            padding = Theme.TAB_PADDING;
            int count = tabPane.getTabCount();
            if (count == 0 || tabPane.getWidth() == 0) return;
            FontMetrics metrics = tabPane.getFontMetrics(tabPane.getFont());
            Insets insets = tabPane.getInsets();
            int overflow = insets.left + insets.right - tabPane.getWidth();
            for (int i = 0; i < count; i++)
                overflow += calculateTabWidth(tabPane.getTabPlacement(), i, metrics);
            if (overflow > 0) {
                int reduction = Math.ceilDiv(overflow, 2 * count);
                padding = Math.max(Math.min(8, padding), padding - reduction);
            }
        }

        @Override protected JButton createScrollButton(int direction) { return new TabArrow(direction); }

        @Override protected int labelInset() { return padding; }

        @Override protected Insets getTabInsets(int placement, int index) {
            Insets base = super.getTabInsets(placement, index);
            return new Insets(base.top, padding, base.bottom, padding);
        }

        @Override protected Icon getIconForTab(int i) {
            // Keep the original vector when disabled. Swing would rasterize it in gray.
            Icon icon = tabPane.getIconAt(i);
            return icon instanceof ToolIcons.TabIcon ? icon : super.getIconForTab(i);
        }

        @Override protected void paintIcon(Graphics g, int placement, int i, Icon icon,
                                           Rectangle bounds, boolean selected) {
            if (icon instanceof ToolIcons.TabIcon tool) {
                Color ink = !tabPane.isEnabledAt(i) ? Theme.DISABLED_TEXT
                        : selected ? attentionInk(Theme.ACCENT, Theme.BG)
                        : hasAttention(i) ? attentionInk(Theme.ACCENT, tabPane.getBackground())
                        : Theme.ICON;
                tool.paint(g, bounds.x, bounds.y, ink);
            } else {
                super.paintIcon(g, placement, i, icon, bounds, selected);
            }
        }

        @Override protected void installDefaults() {
            super.installDefaults();
            textIconGap = 6;
            // The top-level row is white; the selected tab takes the page
            // colour. Set here because a layout-policy change reinstalls
            // the defaults and would otherwise put the page colour back.
            tabPane.setBackground(Theme.CONTENT);
            contentBorderInsets = new Insets(contentBorderInsets.top, contentBorderInsets.left,
                    contentBorderInsets.bottom, -TAB_ROW_RESERVE);
        }
    }

    public static JComponent center(JTabbedPane tabs, JPanel tools) {
        final JLayeredPane layer = new JLayeredPane();
        layer.setLayout(null);
        layer.add(tabs, JLayeredPane.DEFAULT_LAYER);
        layer.add(tools, JLayeredPane.PALETTE_LAYER);
        layer.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentResized(java.awt.event.ComponentEvent e) {
                int w = layer.getWidth(), h = layer.getHeight();
                tabs.setBounds(0, 0, w, h);
                tabs.doLayout();
                Dimension ts = tools.getPreferredSize();
                Rectangle tb = tabs.getTabCount() > 0 ? tabs.getUI().getTabBounds(tabs, 0) : null;
                int rowH = tb != null ? tb.height : ts.height;
                tools.setBounds(w - ts.width - 11, Math.max(0, (rowH - ts.height) / 2), ts.width, ts.height);
            }
        });
        return layer;
    }


    public static JSplitPane dashboard(Settings settings, Component left, Component right) {
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setBorder(null);
        split.setDividerSize(1);
        WorkspaceLayout.attachPixelSplit(settings,
                WorkspaceLayout.KEY_DASHBOARD_SIDEBAR, split,
                WorkspaceLayout.defaultDashboardSidebarWidth(), 240, 700, 240, 360);
        return split;
    }

    public static JSplitPane target(Settings settings, Component treeScroll, Component rightmost) {
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeScroll, rightmost);
        split.setDividerSize(1);
        WorkspaceLayout.attachPixelSplit(settings,
                WorkspaceLayout.KEY_TARGET_TREE, split,
                WorkspaceLayout.defaultTargetTreeWidth(), 180, 620, 180, 400);
        return split;
    }

    public static JSplitPane proxy(Settings settings, Component tableScroll, Component detail) {
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, detail);
        split.setDividerSize(1);
        WorkspaceLayout.attachRatioSplit(settings,
                WorkspaceLayout.KEY_PROXY_SPLIT, split,
                WorkspaceLayout.defaultProxySplitRatio(), 0.15, 0.80, 120, 140);
        return split;
    }

    public static JSplitPane pair(Settings settings, Component req, Component resp) {
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, req, resp);
        split.setBorder(null);
        WorkspaceLayout.attachRatioSplit(settings,
                WorkspaceLayout.KEY_MESSAGE_PAIR, split,
                WorkspaceLayout.defaultMessagePairRatio(), 0.20, 0.80, 180, 180);
        return split;
    }

    public static JPanel actions(Runnable appearance) {
        return actions(CapabilitySet.laboratory(), null, null, appearance);
    }

    public static JPanel actions(CapabilitySet capabilities, Runnable browser, Runnable console, Runnable appearance) {
        CapabilitySet caps = capabilities == null ? CapabilitySet.none() : capabilities;
        var bar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        bar.setOpaque(false);
        bar.add(actionButton(ToolIcons.browser(), "Open browser", caps, Capability.EMBEDDED_BROWSER, browser));
        bar.add(actionButton(ToolIcons.console(), "Command palette", caps, Capability.CONSOLE_LOG, console));
        bar.add(actionButton(ToolIcons.gear(), "Settings", caps, Capability.APPEARANCE_SETTINGS, appearance));
        return bar;
    }

    private static JButton actionButton(Icon icon, String label, CapabilitySet caps, Capability required, Runnable action) {
        boolean enabled = caps.has(required) && action != null;
        var button = new JButton(icon);
        button.setBorder(Ui.pad(3, 4, 3, 4));
        button.setContentAreaFilled(false);
        button.setEnabled(enabled);
        button.setToolTipText(enabled ? label : "Unavailable in laboratory mode");
        button.addActionListener(e -> {
            caps.require(required);
            if (action != null) action.run();
        });
        return button;
    }

    public static boolean toolAvailable(CapabilitySet capabilities, String toolName) {
        if (capabilities == null || toolName == null) return false;
        return switch (toolName) {
            case "Dashboard" -> true;
            case "Target" -> capabilities.has(Capability.TARGET_SITE_MAP);
            case "Proxy" -> capabilities.has(Capability.PROXY_HISTORY);
            case "Repeater" -> capabilities.has(Capability.MANUAL_REPEATER);
            default -> false;
        };
    }
}
