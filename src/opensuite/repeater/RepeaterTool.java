package opensuite.repeater;

import opensuite.core.*;
import opensuite.ui.*;
import opensuite.ui.api.*;
import opensuite.proxy.WebSocketConnection;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.ArrayList;
import opensuite.ui.RepeaterTabView.HistoryEntry;
import java.util.concurrent.atomic.AtomicInteger;

/** Manual request editing and reissue, backed by canonical {@link RepeaterView} and {@link RepeaterTabView}. */
public class RepeaterTool implements ToolModule {

    private SuiteContext ctx;
    private final DesktopRepeaterHost repeaterHost = new DesktopRepeaterHost();
    private final RepeaterView view = new RepeaterView(repeaterHost, (h, svc, req) -> new RepeaterTab(svc, req), false);
    private final JTabbedPane tabs = view.tabsPane();
    private final AtomicInteger counter = new AtomicInteger(0);

    public RepeaterTool() {}

    /** Canonical shared Repeater presentation container owned by this desktop tool. */
    public RepeaterView canonicalView() { return view; }

    private final class DesktopRepeaterHost implements RepeaterHost {
        private final Settings fallbackSettings = new Settings();
        private final SettingsHost fallbackSettingsHost = SettingsHost.of(fallbackSettings, CapabilitySet.all());
        private final EditorHost fallbackEditorHost = new EditorHost() {
            @Override public SettingsHost settingsHost() { return fallbackSettingsHost; }
        };

        @Override public SettingsHost settingsHost() { return ctx != null ? ctx : fallbackSettingsHost; }
        @Override public EditorHost editorHost() { return ctx != null ? MessageEditor.desktopHost(ctx) : fallbackEditorHost; }
        @Override public long sessionEpoch() { return ctx == null ? 0L : ctx.projectEpoch(); }
        @Override public boolean sessionActive() { return !PreviewMode.ACTIVE; }
        @Override public boolean isTransitionBlocked() { return ctx != null && (ctx.restoring() || ctx.isTransitionBlocked()); }
        @Override public boolean canSend() { return !PreviewMode.ACTIVE && !isTransitionBlocked(); }
        @Override public boolean canEditRawRequest() { return true; }
        @Override public boolean canEditTarget() { return true; }
        @Override public boolean canCreateTab() { return true; }
        @Override public boolean canCreateWebSocketTab() { return !PreviewMode.ACTIVE; }
        @Override public boolean canManageGroups() { return true; }
        @Override public boolean canGroupSend() { return !PreviewMode.ACTIVE; }
        @Override public boolean canConfigureTabSettings() { return true; }
        @Override public boolean canSwitchProtocol() { return true; }
        @Override public boolean canSaveHistory() { return true; }
        @Override public boolean canOpenDocs() { return !PreviewMode.ACTIVE; }
        @Override public String defaultProtocolLabel() { return "HTTP/1"; }
        @Override public java.util.List<String> availableProtocols() {
            java.util.List<String> out = new java.util.ArrayList<>();
            for (HttpMode m : HttpMode.values()) out.add(String.valueOf(m));
            return out;
        }
        @Override public void installTabHotkeys(JComponent tabComponent, Runnable onSend) {
            java.util.function.Supplier<JPopupMenu> forHotkeys = () -> {
                JPopupMenu menu = new JPopupMenu();
                JMenuItem send = new JMenuItem("Send Repeater request");
                send.addActionListener(e -> onSend.run());
                menu.add(send);
                return menu;
            };
            tabComponent.putClientProperty(Hotkeys.MENU, forHotkeys);
        }
    }

    /** Each exchange as its request, a blank line, its response, and a line of equals signs between exchanges. */
    static void writeHistory(java.util.List<byte[][]> exchanges, java.io.OutputStream out) throws java.io.IOException {
        byte[] gap = "\n\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] rule = "======================================================\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        for (int i = 0; i < exchanges.size(); i++) {
            if (i > 0) { out.write(gap); out.write(rule); }
            out.write(exchanges.get(i)[0]);
            if (exchanges.get(i)[1] != null) { out.write(gap); out.write(exchanges.get(i)[1]); }
        }
    }

    @Override public String name() { return "repeater"; }

    @Override public void init(SuiteContext ctx) {
        this.ctx = ctx;
        tabs.addPropertyChangeListener("indexForTitle", e -> {
            if (e.getNewValue() instanceof Integer i && i >= 0 && i < tabs.getTabCount()
                    && tabs.getComponentAt(i) instanceof RepeaterTab tab) tab.lastTitle = tabs.getTitleAt(i);
        });
        ctx.addTransitionStateListener(this::scheduleRefreshTabActionStates);
        ctx.registerSink("repeater", new SuiteContext.MessageSink() {
            @Override public void receive(HttpService service, HttpMessage request, HttpMessage response, String caption) {
                SwingUtilities.invokeLater(() -> receiveRequest(service, request, caption));
            }
            @Override public void receiveFrame(WebSocketMessage frame, WebSocketConnection conn) {
                SwingUtilities.invokeLater(() -> sendFrameToTab(frame, conn));
            }
        });
        SettingsDialog.register("Repeater", () -> new RepeaterSettingsPanel(ctx.settings()));
        opensuite.ui.TabStrip.tabMenu(tabs, this::tabMenu, c -> renameTab(tabs.indexOfComponent(c)));
        // Remember a closed tab's request so it can be reopened.
        tabs.addContainerListener(new java.awt.event.ContainerAdapter() {
            @Override public void componentRemoved(java.awt.event.ContainerEvent e) {
                // A tab being moved or folded away is not one the user closed.
                if (restoring || movingTab || groupChanging) return;
                Component child = e.getChild();
                if (!(child instanceof RepeaterTab) && !(child instanceof WebSocketTab)) return;
                TabGroup g = groupOf.remove(child);
                if (g != null) {
                    g.members.remove(child);
                    forgetHidden(g, child);
                    updateGroupHeader(g);
                    if (g.members.isEmpty()) removeGroup(g);
                }
                rememberClosed(child);
                if (child instanceof RepeaterTab rt) { rt.cancelActive(); rt.disposeTab(); }
            }
        });
        // A group's block is not a page: choosing it by keyboard opens its first tab.
        tabs.addChangeListener(e -> {
            TabGroup g = headerGroup.get(tabs.getSelectedComponent());
            if (g == null || g.collapsed || selectingHeader) return;
            selectingHeader = true;
            try { selectFirstMember(g); } finally { selectingHeader = false; }
        });
    }

    private record Closed(TabState http, String webSocketUrl) {}
    private final java.util.ArrayDeque<Closed> closed = new java.util.ArrayDeque<>();
    private boolean restoring;

    /** A named set of tabs, shown as one coloured block in the strip. */
    static final class TabGroup {
        String name;
        Color color;
        boolean collapsed;
        final java.util.List<Component> members = new java.util.ArrayList<>();
        /** Members taken out of the strip while the group is folded away. */
        final java.util.List<Hidden> hidden = new java.util.ArrayList<>();
        JPanel headerBody;
        GroupHeader header;
        JLabel note;
        /** What Send does in this group's tabs, chosen under the Send arrow. */
        SendMode mode = SendMode.CURRENT;
        TabGroup(String name, Color color) { this.name = name; this.color = color; }
    }

    /** The choices under the Send arrow of a grouped tab. */
    enum SendMode {
        CURRENT("Send (current tab)"),
        SEQUENCE_SINGLE("Send group in sequence (single connection)"),
        SEQUENCE_SEPARATE("Send group in sequence (separate connections)"),
        PARALLEL("Send group in parallel");
        final String title;
        SendMode(String title) { this.title = title; }
    }

    /** A member's title and header, kept while its group is folded away. */
    private static final class Hidden {
        final String title;
        final Component tab;
        final Component tabComponent;
        final String tooltip;
        Hidden(String title, Component tab, Component tabComponent, String tooltip) {
            this.title = title; this.tab = tab; this.tabComponent = tabComponent; this.tooltip = tooltip;
        }
    }

    /** Colours new groups take, in turn. */
    /** The colours a group may take: seven soft, a grey, seven strong. */
    private static final Color[] GROUP_COLORS = {
            new Color(0xDD, 0xDD, 0xFB), new Color(0xFB, 0xD9, 0xD9), new Color(0xFB, 0xE2, 0xCC), new Color(0xD2, 0xEE, 0xD2),
            new Color(0xDB, 0xE7, 0xFB), new Color(0xCD, 0xF1, 0xF6), new Color(0xF8, 0xD8, 0xF2), new Color(0xB9, 0xB9, 0xB9),
            new Color(0x8E, 0x8E, 0xEE), new Color(0xE6, 0x62, 0x78), new Color(0xE6, 0x9E, 0x48), new Color(0x5D, 0xB6, 0x5D),
            new Color(0x6A, 0x8D, 0xCE), new Color(0x5D, 0xC4, 0xD4), new Color(0xD6, 0x68, 0x98)};

    private final java.util.List<TabGroup> tabGroups = new java.util.ArrayList<>();
    private final java.util.Map<Component, TabGroup> groupOf = new java.util.HashMap<>();
    private final java.util.Map<Component, TabGroup> headerGroup = new java.util.HashMap<>();
    /** A tab is being reordered, not closed. */
    private boolean movingTab;
    /** A group is folding or unfolding, not closing its tabs. */
    private boolean groupChanging;
    private boolean selectingHeader;

    /** Rename a tab in the tab itself. */
    private void renameTab(int i) { opensuite.ui.TabStrip.editTitle(tabs, i); }

    private void reopenClosed() {
        Closed c = closed.poll();
        if (c == null) return;
        if (c.webSocketUrl() != null) newWebSocketTab(c.webSocketUrl());
        else restoreHttp(c.http());
    }

    /** The menu of the "+" tab: what can be opened, and what can be done to the strip. */
    private JPopupMenu plusMenu() {
        JPopupMenu m = new JPopupMenu();
        // The marks: a plain plus, a bin, a curved arrow; a rule above and below Close all tabs.
        add(m, "New HTTP tab", Glyphs.plus(15, Theme.ICON), this::newBlankTab);
        add(m, "New WebSocket tab", Glyphs.websocket(15, Theme.ICON), this::newWebSocketTab);
        add(m, "New tab group", Glyphs.tabGroup(15, Theme.ICON), () -> newGroupDialog(null));
        m.addSeparator();
        add(m, "Close all tabs", Glyphs.trash(15, Theme.ICON), this::closeAllTabs);
        m.addSeparator();
        JMenuItem reopen = add(m, "Reopen closed tab", Glyphs.restore(15, Theme.ICON), this::reopenClosed);
        reopen.setEnabled(!closed.isEmpty());
        return m;
    }

    /** Close every request tab, leaving one blank one, as the "+" menu's item does. */
    private void closeAllTabs() {
        groupChanging = true;
        try {
            java.util.Set<Component> remembered = new java.util.HashSet<>();
            // A folded-away tab is not in the strip, but it is still one to close.
            for (TabGroup g : tabGroups) {
                for (Component m : g.members) {
                    if ((m instanceof RepeaterTab || m instanceof WebSocketTab) && remembered.add(m)) {
                        if (tabs.indexOfComponent(m) < 0 && m instanceof WebSocketTab ws) ws.disconnect();
                        rememberClosed(m);
                    }
                }
            }
            for (int i = tabs.getTabCount() - 1; i >= 0; i--) {
                if ("+".equals(tabs.getTitleAt(i)) && !TabStrip.isGroupHeader(tabs, i)) continue;
                Component c = tabs.getComponentAt(i);
                if ((c instanceof RepeaterTab || c instanceof WebSocketTab) && remembered.add(c)) {
                    rememberClosed(c);
                }
                tabs.remove(i);
            }
            tabGroups.clear();
            groupOf.clear();
            headerGroup.clear();
        } finally {
            groupChanging = false;
        }
        newBlankTab();
    }

    // ---------------- tab groups ----------------

    /** The index just before "+", or the end when the strip is not wrapped yet. */
    private int beforePlusIndex() {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if ("+".equals(tabs.getTitleAt(i))) return i;
        }
        return tabs.getTabCount();
    }

    private int firstIndex(java.util.List<Component> members) {
        int first = -1;
        for (Component m : members) {
            int i = tabs.indexOfComponent(m);
            if (i >= 0 && (first < 0 || i < first)) first = i;
        }
        return first;
    }

    private int lastMemberIndex(TabGroup g) {
        int last = -1;
        for (Component m : g.members) {
            int i = tabs.indexOfComponent(m);
            if (i > last) last = i;
        }
        return last;
    }

    /** Open the "Create new group" window; {@code seed} is ticked beforehand. */
    private void newGroupDialog(Component seed) { groupDialog(null, seed); }

    /** Open the same window for an existing group. */
    private void editGroupDialog(TabGroup g) { groupDialog(g, null); }

    /**
     * "Create new group": a name, a tick list of the tabs to add, and a row of
     * colours. The same window edits an existing group.
     */
    private void groupDialog(TabGroup editing, Component seed) {
        JTextField name = Ui.field(editing != null ? editing.name : "Group " + (tabGroups.size() + 1));
        java.util.LinkedHashMap<JCheckBox, Component> choices = new java.util.LinkedHashMap<>();
        JPanel list = new JPanel();
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
        list.setOpaque(false);
        for (Object[] row : logicalTabs()) {
            Component tab = (Component) row[0];
            String title = (String) row[1];
            JCheckBox box = Ui.check(title,
                    editing != null ? groupOf.get(tab) == editing : tab == seed);
            box.setOpaque(false);
            box.setFont(Ui.PLAIN);
            choices.put(box, tab);
            list.add(box);
        }
        JScrollPane scroll = new JScrollPane(list);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setPreferredSize(new Dimension(390, Math.min(190, Math.max(72, choices.size() * 24 + 8))));

        JPanel colors = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 2));
        colors.setOpaque(false);
        ButtonGroup colorChoice = new ButtonGroup();
        int pick = editing != null ? nearestColor(editing.color) : tabGroups.size() % GROUP_COLORS.length;
        JToggleButton[] swatches = new JToggleButton[GROUP_COLORS.length];
        for (int k = 0; k < GROUP_COLORS.length; k++) {
            JToggleButton b = new JToggleButton();
            b.setIcon(swatch(GROUP_COLORS[k], false));
            b.setSelectedIcon(swatch(GROUP_COLORS[k], true));
            b.setSelected(k == pick);
            b.setToolTipText("Colour " + (k + 1));
            b.setContentAreaFilled(false);
            b.setBorderPainted(false);
            b.setFocusPainted(false);
            b.setPreferredSize(new Dimension(26, 26));
            colorChoice.add(b);
            colors.add(b);
            swatches[k] = b;
        }

        // The window: the name, the tick list with Select all at its right,
        // the row of colours, then Cancel and the one coloured button.
        JLabel all = new JLabel("<html><u>Select all</u></html>");
        all.setFont(Ui.PLAIN);
        all.setForeground(Ui.ACCENT);
        all.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        all.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) { for (JCheckBox box : choices.keySet()) box.setSelected(true); }
        });
        JPanel listHead = new JPanel(new BorderLayout());
        listHead.setOpaque(false);
        listHead.add(Ui.label("Add tabs to group:"), BorderLayout.WEST);
        listHead.add(all, BorderLayout.EAST);
        JPanel nameHead = new JPanel(new BorderLayout());
        nameHead.setOpaque(false);
        nameHead.add(Ui.label("Group name:"), BorderLayout.WEST);
        JPanel form = Ui.vbox(
                nameHead,
                Box.createVerticalStrut(6),
                name,
                Box.createVerticalStrut(12),
                listHead,
                Box.createVerticalStrut(4),
                new JSeparator(),
                scroll,
                new JSeparator(),
                Box.createVerticalStrut(6),
                colors);
        String title = editing == null ? "Create new group" : "Edit group";
        JButton cancel = Ui.button("Cancel"), create = Ui.primaryButton(editing == null ? "Create" : "Save", null);
        Object[] options = { cancel, create };
        for (int k = 0; k < options.length; k++) {
            int value = k;
            ((JButton) options[k]).addActionListener(e -> {
                JOptionPane pane = (JOptionPane) SwingUtilities.getAncestorOfClass(JOptionPane.class, (Component) e.getSource());
                if (pane != null) pane.setValue(options[value]);
            });
        }
        int chosen = JOptionPane.showOptionDialog(ctx == null ? null : ctx.frame(), form, title,
                JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, options, create);
        if (chosen != 1) return;
        String groupName = name.getText().trim();
        if (groupName.isEmpty()) {
            JOptionPane.showMessageDialog(ctx == null ? null : ctx.frame(),
                    "A tab group needs a name.", title, JOptionPane.WARNING_MESSAGE);
            return;
        }
        for (TabGroup other : tabGroups) {
            if (other != editing && other.name.equalsIgnoreCase(groupName)) {
                JOptionPane.showMessageDialog(ctx == null ? null : ctx.frame(),
                        "There is already a tab group called \"" + other.name + "\".", title, JOptionPane.WARNING_MESSAGE);
                return;
            }
        }
        int colorIndex = 0;
        for (int k = 0; k < swatches.length; k++) if (swatches[k].isSelected()) colorIndex = k;
        java.util.List<Component> members = new java.util.ArrayList<>();
        for (java.util.Map.Entry<JCheckBox, Component> e : choices.entrySet()) {
            if (e.getKey().isSelected()) members.add(e.getValue());
        }
        if (members.isEmpty()) {
            JOptionPane.showMessageDialog(ctx == null ? null : ctx.frame(),
                    "Tick at least one tab to put in the group.", title, JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (editing == null) createGroup(groupName, GROUP_COLORS[colorIndex], members);
        else applyGroup(editing, groupName, GROUP_COLORS[colorIndex], members);
    }

    /** Create a group and put its block in the strip where the first tab was. */
    TabGroup createGroup(String name, Color color, java.util.List<Component> members) {
        TabGroup g = new TabGroup(name, color);
        tabGroups.add(g);
        ensureHeader(g, firstIndex(members));
        for (Component m : members) joinGroup(g, m);
        updateGroupHeader(g);
        return g;
    }

    /** Apply the "Edit group" window: rename, recolour and change the members. */
    private void applyGroup(TabGroup g, String name, Color color, java.util.List<Component> chosen) {
        g.name = name;
        g.color = color;
        for (Component m : new java.util.ArrayList<>(g.members)) {
            if (!chosen.contains(m)) detach(g, m);
        }
        for (Component m : chosen) {
            if (groupOf.get(m) != g) joinGroup(g, m);
        }
        if (g.headerBody == null) ensureHeader(g, -1);
        updateGroupHeader(g);
        int i = tabs.indexOfComponent(g.headerBody);
        if (i >= 0) tabs.setTitleAt(i, g.name);
    }

    /** Put a tab in a group, keeping the group's tabs together after its block. */
    void joinGroup(TabGroup g, Component tab) {
        if (g == null || tab == null || groupOf.get(tab) == g) return;
        TabGroup old = groupOf.get(tab);
        if (old != null) {
            detach(old, tab);
            if (old.members.isEmpty()) removeGroup(old);
        }
        if (g.collapsed) {
            int i = tabs.indexOfComponent(tab);
            if (i >= 0) {
                Hidden h = new Hidden(tabs.getTitleAt(i), tab, tabs.getTabComponentAt(i), tabs.getToolTipTextAt(i));
                movingTab = true;
                try {
                    hideInGroup(tab);
                    tabs.remove(i);
                } finally { movingTab = false; }
                g.hidden.add(h);
            }
            g.members.add(tab);
            groupOf.put(tab, g);
            updateGroupHeader(g);
            return;
        }
        if (g.headerBody == null) ensureHeader(g, tabs.indexOfComponent(tab));
        int last = lastMemberIndex(g);
        int target = last >= 0 ? last + 1 : tabs.indexOfComponent(g.headerBody) + 1;
        moveTab(tab, target);
        g.members.add(tab);
        groupOf.put(tab, g);
        updateGroupHeader(g);
    }

    /** Take a tab out of its group and leave the group in place. */
    private void leaveGroup(Component tab) {
        TabGroup g = groupOf.get(tab);
        if (g == null) return;
        detach(g, tab);
        if (g.members.isEmpty()) removeGroup(g);
    }

    private void detach(TabGroup g, Component tab) {
        groupOf.remove(tab);
        g.members.remove(tab);
        Hidden hidden = takeHidden(g, tab);
        if (hidden != null) {
            // A folded-away tab that leaves its group comes back into the strip.
            int at = tabs.indexOfComponent(g.headerBody) + 1;
            movingTab = true;
            try {
                tabs.insertTab(hidden.title, null, hidden.tab, hidden.tooltip, at);
                tabs.setTabComponentAt(at, hidden.tabComponent);
                showInGroup(hidden.tab);
            } finally { movingTab = false; }
        }
        if (g.collapsed) moveTab(tab, beforePlusIndex());
        else if (!g.members.isEmpty()) {
            int last = lastMemberIndex(g);
            if (last >= 0) moveTab(tab, last + 1);
        }
        updateGroupHeader(g);
    }

    /** Remove every tab's membership and the group's block, leaving the tabs. */
    private void ungroup(TabGroup g) {
        int at = g.headerBody == null ? -1 : tabs.indexOfComponent(g.headerBody);
        if (g.collapsed) {
            int insert = at < 0 ? beforePlusIndex() : at + 1;
            groupChanging = true;
            try {
                for (Hidden h : g.hidden) {
                    tabs.insertTab(h.title, null, h.tab, h.tooltip, insert);
                    tabs.setTabComponentAt(insert, h.tabComponent);
                    showInGroup(h.tab);
                    insert++;
                }
            } finally { groupChanging = false; }
            g.hidden.clear();
            g.collapsed = false;
        }
        for (Component m : g.members) groupOf.remove(m);
        g.members.clear();
        removeGroup(g);
    }

    /** Close every tab of a group, and the group itself. */
    private void closeGroup(TabGroup g) {
        groupChanging = true;
        try {
            for (Component m : g.members) {
                int i = tabs.indexOfComponent(m);
                if (i >= 0) {
                    if (m instanceof RepeaterTab || m instanceof WebSocketTab) rememberClosed(m);
                    tabs.remove(i);
                } else if (m instanceof RepeaterTab || m instanceof WebSocketTab) {
                    // Folded away, so it is not in the strip, but it is still a tab to close.
                    if (m instanceof WebSocketTab ws) ws.disconnect();
                    rememberClosed(m);
                }
            }
            g.members.clear();
            g.hidden.clear();
            removeGroup(g);
        } finally { groupChanging = false; }
        if (TabStrip.count(tabs) == 0) newBlankTab();
    }

    private void rememberClosed(Component tab) {
        if (tab instanceof RepeaterTab http) {
            TabState saved = new TabState();
            saved.title = http.lastTitle;
            capture(http, saved, repeaterHost.maxRetainedBytes());
            closed.push(new Closed(saved, null));
        } else if (tab instanceof WebSocketTab ws) closed.push(new Closed(null, ws.url()));
        else return;
        long retained = closed.stream().filter(c -> c.http() != null).mapToLong(c -> c.http().bytes()).sum();
        while (closed.size() > 20 || retained > repeaterHost.maxRetainedBytes()) {
            var removed = closed.removeLast();
            if (removed.http() != null) retained -= removed.http().bytes();
        }
    }

    /** Remove a group's block and forget it; its tabs are left ungrouped. */
    private void removeGroup(TabGroup g) {
        for (Component m : g.members) groupOf.remove(m);
        g.members.clear();
        g.hidden.clear();
        int i = g.headerBody == null ? -1 : tabs.indexOfComponent(g.headerBody);
        if (i >= 0) tabs.remove(i);
        headerGroup.remove(g.headerBody);
        tabGroups.remove(g);
        applyGroupColors(g);   // anything left standalone goes back to a plain pill
    }

    /** Add a group's block, unless it is already there. */
    private void ensureHeader(TabGroup g, int at) {
        if (g.headerBody != null) { updateGroupHeader(g); return; }
        GroupHeader head = new GroupHeader(g);
        head.putClientProperty(TabStrip.GROUP_HEADER, Boolean.TRUE);
        JPanel body = new JPanel(new BorderLayout());
        body.setBackground(Theme.BG);
        JLabel note = Ui.label("");
        note.setHorizontalAlignment(SwingConstants.CENTER);
        body.add(note, BorderLayout.CENTER);
        g.headerBody = body;
        g.header = head;
        g.note = note;
        headerGroup.put(body, g);
        if (at < 0 || at > tabs.getTabCount()) at = beforePlusIndex();
        tabs.insertTab(g.name, null, body, "Tab group: " + g.name, at);
        tabs.setTabComponentAt(at, head);
        updateGroupHeader(g);
    }

    /** Repaint every member of a group, and the standalone look of anything no longer in it. */
    private void applyGroupColors(TabGroup g) {
        for (int i = 0; i < tabs.getTabCount(); i++) {
            Component c = tabs.getComponentAt(i);
            if (TabStrip.isGroupHeader(tabs, i)) continue;
            TabGroup owner = groupOf.get(c);
            TabStrip.setGroupColor(tabs.getTabComponentAt(i), owner == null ? null : owner.color);
        }
        tabs.repaint();
        refreshSendArrows();   // a grouped tab's Send has the arrow, a standalone one has not
    }

    private void updateGroupHeader(TabGroup g) {
        applyGroupColors(g);
        int i = g.headerBody == null ? -1 : tabs.indexOfComponent(g.headerBody);
        if (i >= 0) {
            tabs.setTitleAt(i, g.name);
            tabs.setToolTipTextAt(i, "Tab group: " + g.name
                    + " (" + g.members.size() + (g.members.size() == 1 ? " tab)" : " tabs)"));
        }
        if (g.header != null) {
            g.header.setToolTipText("Tab group: " + g.name);
            g.header.invalidate();
            g.header.revalidate();
            g.header.repaint();
        }
        if (g.note != null) {
            g.note.setText(g.collapsed
                    ? "Group \"" + g.name + "\" is folded away. Click its block in the tab strip to unfold it."
                    : "Group \"" + g.name + "\"");
        }
    }

    /** Fold a group's tabs away, or bring them back. */
    void setGroupCollapsed(TabGroup g, boolean collapsed) {
        if (g == null || g.collapsed == collapsed) return;
        Component selected = tabs.getSelectedComponent();
        boolean selectedInside = g.members.contains(selected);
        groupChanging = true;
        try {
            if (collapsed) {
                g.hidden.clear();
                for (Component m : g.members) {
                    int i = tabs.indexOfComponent(m);
                    if (i < 0) continue;
                    g.hidden.add(new Hidden(tabs.getTitleAt(i), m, tabs.getTabComponentAt(i), tabs.getToolTipTextAt(i)));
                    hideInGroup(m);
                    tabs.remove(i);
                }
                g.collapsed = true;
            } else {
                int at = tabs.indexOfComponent(g.headerBody) + 1;
                for (Hidden h : g.hidden) {
                    tabs.insertTab(h.title, null, h.tab, h.tooltip, at);
                    tabs.setTabComponentAt(at, h.tabComponent);
                    showInGroup(h.tab);
                    at++;
                }
                g.hidden.clear();
                g.collapsed = false;
            }
        } finally { groupChanging = false; }
        updateGroupHeader(g);
        if (collapsed) {
            if (selectedInside) selectNearestVisible(g);
        } else if (selectedInside || tabs.getSelectedComponent() == g.headerBody) {
            selectFirstMember(g);
        }
        tabs.revalidate();
        tabs.repaint();
    }

    private void selectFirstMember(TabGroup g) {
        for (Component m : g.members) {
            if (tabs.indexOfComponent(m) >= 0) { tabs.setSelectedComponent(m); return; }
        }
    }

    /** With a group folded away, choose the closest tab still shown. */
    private void selectNearestVisible(TabGroup g) {
        int h = g.headerBody == null ? -1 : tabs.indexOfComponent(g.headerBody);
        for (int i = h + 1; i >= 0 && i < tabs.getTabCount(); i++) {
            if (tabs.getComponentAt(i) instanceof RepeaterTab) { tabs.setSelectedComponent(tabs.getComponentAt(i)); return; }
        }
        for (int i = h - 1; i >= 0; i--) {
            if (tabs.getComponentAt(i) instanceof RepeaterTab) { tabs.setSelectedComponent(tabs.getComponentAt(i)); return; }
        }
        if (h >= 0) tabs.setSelectedComponent(g.headerBody);
    }

    /** Move a tab within the strip without its counting as closed. */
    private void moveTab(Component tab, int target) {
        int from = tabs.indexOfComponent(tab);
        if (from < 0) return;
        if (target > from) target--;
        if (target < 0) target = 0;
        if (target > tabs.getTabCount()) target = tabs.getTabCount();
        if (target == from) return;
        String title = tabs.getTitleAt(from);
        String tip = tabs.getToolTipTextAt(from);
        Component head = tabs.getTabComponentAt(from);
        boolean selected = tabs.getSelectedComponent() == tab;
        movingTab = true;
        try {
            hideInGroup(tab);
            tabs.remove(from);
            tabs.insertTab(title, null, tab, tip, target);
            tabs.setTabComponentAt(target, head);
            showInGroup(tab);
        } finally { movingTab = false; }
        if (selected) tabs.setSelectedComponent(tab);
        tabs.revalidate();
    }

    /** A WebSocket tab being folded away or reordered must not lose its socket. */
    private static void hideInGroup(Component c) {
        if (c instanceof WebSocketTab ws) ws.setHiddenByGroup(true);
    }

    private static void showInGroup(Component c) {
        if (c instanceof WebSocketTab ws) { ws.setHiddenByGroup(false); ws.refreshAfterMove(); }
    }

    private Hidden takeHidden(TabGroup g, Component tab) {
        for (java.util.Iterator<Hidden> it = g.hidden.iterator(); it.hasNext();) {
            Hidden h = it.next();
            if (h.tab == tab) { it.remove(); return h; }
        }
        return null;
    }

    /** Forget a folded-away member that was closed for good. */
    private void forgetHidden(TabGroup g, Component tab) {
        for (java.util.Iterator<Hidden> it = g.hidden.iterator(); it.hasNext();) {
            if (it.next().tab == tab) it.remove();
        }
    }

    /** Every tab in the order it should be saved, whether folded away or not. */
    private java.util.List<Object[]> logicalTabs() {
        java.util.List<Object[]> out = new java.util.ArrayList<>();
        java.util.Set<Component> seen = new java.util.HashSet<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            Component c = tabs.getComponentAt(i);
            TabGroup g = headerGroup.get(c);
            if (g != null) {
                for (Component m : g.members) {
                    if (seen.add(m)) out.add(new Object[]{m, titleOf(g, m), g});
                }
            } else if (!"+".equals(tabs.getTitleAt(i)) && !groupOf.containsKey(c)) {
                if (seen.add(c)) out.add(new Object[]{c, tabs.getTitleAt(i), null});
            }
        }
        for (TabGroup g : tabGroups) {
            for (Component m : g.members) {
                if (seen.add(m)) out.add(new Object[]{m, titleOf(g, m), g});
            }
        }
        return out;
    }

    private String titleOf(TabGroup g, Component tab) {
        int i = tabs.indexOfComponent(tab);
        if (i >= 0) return tabs.getTitleAt(i);
        for (Hidden h : g.hidden) if (h.tab == tab) return h.title;
        return "";
    }

    /** Look at a group from a test or another part of the tool. */
    TabGroup groupOfTab(Component tab) { return groupOf.get(tab); }
    java.util.List<TabGroup> groups() { return java.util.Collections.unmodifiableList(tabGroups); }
    Component headerOf(TabGroup g) { return g.header; }

    private static int nearestColor(Color c) {
        for (int i = 0; i < GROUP_COLORS.length; i++) if (GROUP_COLORS[i].equals(c)) return i;
        return 0;
    }

    private static Color contrast(Color c) { return TabStrip.contrastOn(c); }

    /**
     * The block a tab group shows in the strip: its colour, its name, how many
     * tabs it holds, and a chevron that folds it away.
     */
    private final class GroupHeader extends JPanel {
        private final TabGroup group;

        GroupHeader(TabGroup group) {
            this.group = group;
            setOpaque(false);
            setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            setToolTipText("Tab group: " + group.name);
            addMouseListener(new java.awt.event.MouseAdapter() {
                @Override public void mousePressed(java.awt.event.MouseEvent e) {
                    if (e.isPopupTrigger()) { showMenu(e); return; }
                    if (!SwingUtilities.isLeftMouseButton(e)) return;
                    if (chevronArea().contains(e.getPoint()) || group.collapsed) {
                        setGroupCollapsed(group, !group.collapsed);
                        return;
                    }
                    // Choosing the block brings the group's first tab to the front.
                    int i = tabs.indexOfComponent(group.headerBody);
                    if (i >= 0) tabs.setSelectedIndex(i);
                }

                @Override public void mouseReleased(java.awt.event.MouseEvent e) {
                    if (e.isPopupTrigger()) showMenu(e);
                }

                private void showMenu(java.awt.event.MouseEvent e) {
                    Ui.showPopup(groupMenu(group), e.getComponent(), e.getX(), e.getY());
                }
            });
        }

        /** The right-hand part of the block where the chevron is drawn. */
        private Rectangle chevronArea() {
            return new Rectangle(Math.max(0, getWidth() - 26), 0, 26, getHeight());
        }

        @Override public Dimension getPreferredSize() {
            FontMetrics fm = getFontMetrics(groupFont());
            String count = String.valueOf(group.members.size());
            FontMetrics bm = getFontMetrics(groupFont().deriveFont(Font.BOLD));
            int w = 8 + 14 + 9 + fm.stringWidth(group.name) + 10 + Math.max(30, bm.stringWidth(count) + 18) + 10 + 12 + 10;
            // As tall as the tabs beside it, so the block and its tabs line up as one bar.
            return new Dimension(Math.max(52, w), opensuite.ui.theme.PillTabbedPaneUI.HEIGHT);
        }

        @Override public Dimension getMinimumSize() { return getPreferredSize(); }

        @Override protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            boolean open = !group.collapsed && !group.members.isEmpty();
            // One bar with its tabs: the group's colour inside a hairline of a
            // deeper shade. An open group's tabs continue the bar, so this part runs on past its right edge.
            java.awt.geom.RoundRectangle2D.Float bar = new java.awt.geom.RoundRectangle2D.Float(0, 0, open ? w + 20 : w, h, 8, 8);
            g.clipRect(0, 0, w, h);
            g.setColor(group.color);
            g.fill(bar);
            Color line = TabStrip.groupLine(group.color);
            g.setColor(line);
            g.setStroke(new BasicStroke(1f));
            g.draw(new java.awt.geom.RoundRectangle2D.Float(0.5f, 0.5f, bar.width - 1, h - 1, 8, 8));

            // A filled folder, the name, and the count in bold on a badge of the deeper shade.
            Color ink = contrast(group.color);
            g.setColor(line);
            java.awt.geom.Path2D folder = new java.awt.geom.Path2D.Double();
            int fx = 8, fy = h / 2 - 6;
            folder.moveTo(fx, fy + 12); folder.lineTo(fx, fy); folder.lineTo(fx + 5, fy); folder.lineTo(fx + 7, fy + 2.5);
            folder.lineTo(fx + 14, fy + 2.5); folder.lineTo(fx + 14, fy + 12); folder.closePath();
            g.fill(folder);
            g.setColor(ink);
            g.setFont(groupFont());
            FontMetrics fm = g.getFontMetrics();
            int y = (h - fm.getHeight()) / 2 + fm.getAscent();
            int nameAt = fx + 14 + 9;
            g.drawString(group.name, nameAt, y);
            int nameEnd = nameAt + fm.stringWidth(group.name);
            String count = String.valueOf(group.members.size());
            Font bold = groupFont().deriveFont(Font.BOLD);
            FontMetrics bm = g.getFontMetrics(bold);
            int bw = Math.max(30, bm.stringWidth(count) + 18), bh = 18, bx = nameEnd + 10, by = (h - bh) / 2;
            g.setColor(line);
            g.fillRoundRect(bx, by, bw, bh, bh, bh);
            g.setColor(ink);
            g.setFont(bold);
            g.drawString(count, bx + (bw - bm.stringWidth(count)) / 2, y);

            // The chevron points left while the group is open (it folds the tabs away) and right when folded.
            int cx = w - 17, cy = h / 2;
            java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
            if (group.collapsed) {
                p.moveTo(cx - 2, cy - 4);
                p.lineTo(cx + 2, cy);
                p.lineTo(cx - 2, cy + 4);
            } else {
                p.moveTo(cx + 2, cy - 4);
                p.lineTo(cx - 2, cy);
                p.lineTo(cx + 2, cy + 4);
            }
            g.setColor(contrast(group.color));
            g.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.draw(p);
            g.dispose();
        }
    }

    private static Font groupFont() { return Ui.PLAIN; }

    private static Icon swatch(Color c, boolean selected) {
        return new Icon() {
            @Override public int getIconWidth() { return 20; }
            @Override public int getIconHeight() { return 20; }
            @Override public void paintIcon(Component comp, Graphics g0, int x, int y) {
                Graphics2D g = (Graphics2D) g0.create();
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g.setColor(c);
                g.fillRoundRect(x + 1, y + 1, 18, 18, 6, 6);
                if (selected) {
                    g.setColor(contrast(c));
                    g.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g.drawLine(x + 6, y + 11, x + 9, y + 14);
                    g.drawLine(x + 9, y + 14, x + 15, y + 6);
                }
                g.dispose();
            }
        };
    }

    /** Every request tab, in order (the "+" tab is not one). */
    private java.util.List<RepeaterTab> requestTabs() {
        java.util.List<RepeaterTab> out = new java.util.ArrayList<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (tabs.getComponentAt(i) instanceof RepeaterTab t) out.add(t);
        }
        return out;
    }

    /** Every request or WebSocket tab, in strip order (the "+" tab is not one). */
    private java.util.List<Component> visibleTabs() {
        java.util.List<Component> out = new java.util.ArrayList<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            Component c = tabs.getComponentAt(i);
            if (c instanceof RepeaterTab || c instanceof WebSocketTab) out.add(c);
        }
        return out;
    }

    private void closeTabs(java.util.function.Predicate<Component> which) {
        for (Component t : visibleTabs()) {
            if (which.test(t) && opensuite.ui.TabStrip.count(tabs) > 1) tabs.remove(t);
        }
    }

    /**
     * Send every tab's request one after another, each on its own connection,
     * waiting for a response before the next is sent. This is what a multi-step
     * process (log in, then act) needs.
     */
    private void sendAllInSequence() {
        sendInSequence(requestTabs(), Boolean.FALSE);
    }

    /**
     * Send tabs one after another, each waiting for the answer before the next. {@code oneConnection}
     * true keeps the connection open for the next request; false gives each request a connection of its own.
     */
    private void sendInSequence(java.util.List<RepeaterTab> all, Boolean oneConnection) {
        if (groupSending) return;   // a group is already on its way; Send twice does not send it twice
        final long epoch = ctx == null ? 0L : ctx.projectEpoch();
        groupSending = true;
        final SuiteContext.ProjectWorker[] wref = new SuiteContext.ProjectWorker[1];
        Thread t = new Thread(() -> {
            try {
                for (RepeaterTab tab : all) {
                    if (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked() || ctx.projectEpoch() != epoch)) return;
                    try {
                        SwingUtilities.invokeAndWait(() -> tab.sendNow(oneConnection, false));
                        Thread w = tab.worker;
                        if (w != null) w.join();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    } catch (Exception e) {
                        Debug.log("repeater sequence: " + e);
                    }
                }
            } finally {
                groupSending = false;
                if (ctx != null && wref[0] != null) ctx.unregisterWorker(wref[0]);
            }
        }, "repeater-sequence");
        t.setDaemon(true);
        if (ctx != null) wref[0] = ctx.registerThread("repeater-sequence", t, null);
        t.start();
    }

    private GroupSend groupSend;

    /** A group is being sent one tab after another; a second Send while it runs is refused. */
    private volatile boolean groupSending;

    private GroupSend groupSend() {
        if (groupSend == null) groupSend = new GroupSend(ctx, opensuite.race.Sender.http());
        return groupSend;
    }

    /** The request tabs of a group, in order; folded-away ones count. */
    private java.util.List<RepeaterTab> requestMembers(TabGroup g) {
        java.util.List<RepeaterTab> out = new java.util.ArrayList<>();
        for (Component m : g.members) if (m instanceof RepeaterTab t) out.add(t);
        return out;
    }

    /** Send pressed in a grouped tab whose group is set to send as a group. */
    void sendGroup(TabGroup g) {
        java.util.List<RepeaterTab> members = requestMembers(g);
        switch (g.mode) {
            case SEQUENCE_SINGLE -> sendInSequence(members, Boolean.TRUE);
            case SEQUENCE_SEPARATE -> sendInSequence(members, Boolean.FALSE);
            case PARALLEL -> groupSend().send(members);
            default -> { }
        }
    }

    /** The parallel label names how the requests are held, which depends on the protocol of the tab. */
    static String parallelTitle(HttpMode mode) {
        String how = switch (mode) {
            case HTTP_1 -> "last-byte sync";
            case HTTP_2, HTTP_2_IGNORE_ALPN -> "single-packet attack";
            // Auto may negotiate either protocol, so it cannot promise one packet before the connection is made.
            case AUTO -> "start together";
        };
        return SendMode.PARALLEL.title + " (" + how + ")";
    }

    /** After a tab joins or leaves a group: show or hide each tab's Send arrow. */
    private void refreshSendArrows() {
        for (Component c : allRequestComponents()) if (c instanceof RepeaterTab t) t.refreshSendArrow();
    }

    /** Every request tab, shown or folded away in a group. */
    private java.util.List<Component> allRequestComponents() {
        java.util.List<Component> out = new java.util.ArrayList<>();
        for (int i = 0; i < tabs.getTabCount(); i++) out.add(tabs.getComponentAt(i));
        for (TabGroup g : tabGroups) for (Hidden h : g.hidden) out.add(h.tab);
        return out;
    }

    /** Send every tab's request at the same moment, each on its own connection. */
    private void sendAllInParallel() {
        for (RepeaterTab tab : requestTabs()) tab.send();
    }

    /** The right-click menu of one tab's header. */
    private JPopupMenu tabMenu(Component c) {
        TabGroup header = headerGroup.get(c);
        if (header != null) return groupMenu(header);
        JPopupMenu m = new JPopupMenu();
        boolean http = c instanceof RepeaterTab;
        boolean webSocket = c instanceof WebSocketTab;
        if (!http && !webSocket) { addGroupMenu(m, c); return m; }

        int index = tabs.indexOfComponent(c);
        add(m, "Rename tab", () -> renameTab(index));
        if (http) {
            RepeaterTab tab = (RepeaterTab) c;
            add(m, "Notes and snapshots", () -> reviewTab(tab));
            add(m, "Duplicate tab", () -> newTab(tab.service(), new HttpMessage(tab.reqEditor.bytes()), null));
            m.addSeparator();
            add(m, "Send all tabs in sequence (separate connections)", this::sendAllInSequence);
            add(m, "Send all tabs in parallel", this::sendAllInParallel);
        } else {
            WebSocketTab tab = (WebSocketTab) c;
            add(m, "Duplicate tab", () -> newWebSocketTab(tab.url()));
        }
        m.addSeparator();
        JMenuItem close = add(m, "Close tab", () -> closeTabs(t -> t == c));
        JMenuItem others = add(m, "Close other tabs", () -> closeTabs(t -> t != c));
        JMenuItem left = add(m, "Close tabs to the left",
                () -> closeTabs(t -> tabs.indexOfComponent(t) < tabs.indexOfComponent(c)));
        JMenuItem right = add(m, "Close tabs to the right",
                () -> closeTabs(t -> tabs.indexOfComponent(t) > tabs.indexOfComponent(c)));
        JMenuItem reopen = add(m, "Reopen closed tab", this::reopenClosed);
        java.util.List<Component> shown = visibleTabs();
        boolean many = opensuite.ui.TabStrip.count(tabs) > 1;
        close.setEnabled(many);
        others.setEnabled(many);
        left.setEnabled(shown.contains(c) && shown.indexOf(c) > 0);
        right.setEnabled(shown.contains(c) && shown.indexOf(c) < shown.size() - 1);
        reopen.setEnabled(!closed.isEmpty());
        addGroupMenu(m, c);
        return m;
    }

    /**
     * "Add tab to group", always offered on a tab, with a new group first.
     * A tab belongs to one group at a time.
     */
    private void addGroupMenu(JPopupMenu m, Component tab) {
        if (m.getComponentCount() > 0) m.addSeparator();
        JMenu join = new JMenu("Add tab to group");
        join.setFont(Ui.PLAIN);
        JMenuItem fresh = new JMenuItem("New tab group");
        fresh.setFont(Ui.PLAIN);
        fresh.addActionListener(e -> newGroupDialog(tab));
        join.add(fresh);
        if (!tabGroups.isEmpty()) join.addSeparator();
        for (TabGroup g : tabGroups) {
            JCheckBoxMenuItem mi = new JCheckBoxMenuItem(g.name, groupOf.get(tab) == g);
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> joinGroup(g, tab));
            join.add(mi);
        }
        m.add(join);
        TabGroup mine = groupOf.get(tab);
        if (mine != null) add(m, "Remove from tab group", () -> leaveGroup(tab));
    }

    /** The right-click menu of a group's block. */
    private JPopupMenu groupMenu(TabGroup g) {
        JPopupMenu m = new JPopupMenu();
        add(m, g.collapsed ? "Expand group" : "Collapse group", () -> setGroupCollapsed(g, !g.collapsed));
        add(m, "Edit group", () -> editGroupDialog(g));
        m.addSeparator();
        add(m, "Ungroup tabs", () -> ungroup(g));
        add(m, "Close group", () -> closeGroup(g));
        return m;
    }

    private static JMenuItem add(JPopupMenu m, String text, Runnable action) {
        JMenuItem mi = new JMenuItem(text);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> action.run());
        m.add(mi);
        return mi;
    }

    private static JMenuItem add(JPopupMenu m, String text, Icon icon, Runnable action) {
        JMenuItem mi = new JMenuItem(text, icon);
        mi.setFont(Ui.PLAIN);
        mi.addActionListener(e -> action.run());
        m.add(mi);
        return mi;
    }

    @Override public Tab[] tabs() {
        tabs.setFont(Ui.PLAIN);
        // Before anything has been sent here the page that says how to begin is in front.
        boolean fresh = tabs.getTabCount() == 0 && ctx != null && !ctx.settings().getBool(INTRO_HIDDEN, false);
        if (tabs.getTabCount() == 0) newBlankTab();
        view.setStripContent(opensuite.ui.TabStrip.wrap(tabs, () -> newBlankTab(), this::plusMenu));
        pages.setOpaque(false);
        pages.add(view, "tabs");
        pages.add(new opensuite.ui.ToolIntro("Repeater",
                "Change single requests and send them again, to see how your input alters the server's response.",
                opensuite.ui.ToolIntro.arrows(), 51, 268, this::closeIntro, () -> {
            ctx.settings().setBool(INTRO_HIDDEN, true);
            closeIntro();
        }), "intro");
        introShown = fresh;
        pageCards.show(pages, fresh ? "intro" : "tabs");
        return new Tab[]{ new Tab("repeater", pages) };
    }

    /** Set once "Don't show this again" is chosen on the Repeater's first page. */
    static final String INTRO_HIDDEN = "repeater.introHidden";
    private final CardLayout pageCards = new CardLayout();
    private final JPanel pages = new JPanel(pageCards);
    private boolean introShown;

    /** Put the tabs in front; anything that arrives in the Repeater does this too. */
    private void closeIntro() {
        if (!introShown) return;
        introShown = false;
        pageCards.show(pages, "tabs");
    }

    // Snapshots take priority over recent history. Keep only a suffix containing the current entry.
    private long capture(RepeaterTab rt, TabState s, long room) {
        s.host = rt.hostField.getText();
        try { s.port = Integer.parseInt(rt.portField.getText().trim()); } catch (NumberFormatException invalid) { s.port = 80; }
        s.secure = rt.sslBox.isSelected();
        s.req = rt.reqEditor.bytes();
        s.resp = rt.respEditor.bytes();
        s.favorite = rt.favorite;
        s.notes = rt.notes;
        s.snapshots = new ArrayList<>(rt.snapshots);
        s.history = new ArrayList<>();
        var entries = rt.historyEntries();
        long retained = 0;
        for (int i = entries.size() - 1; i >= 0; i--) {
            var h = entries.get(i);
            if (retained + h.retainedBytes() > room) break;
            s.history.add(0, h);
            retained += h.retainedBytes();
        }
        s.position = rt.historyPosition() - (entries.size() - s.history.size());
        if (s.position < 0) { s.history.clear(); return 0; }
        return retained;
    }

    private RepeaterTab restoreHttp(TabState s) {
        HttpService svc = new HttpService(s.host == null ? "" : s.host, s.port, s.secure);
        RepeaterTab rt = newTab(svc, new HttpMessage(s.req), s.title);
        if (s.resp != null && s.resp.length > 0)
            rt.respEditor.setMessage(svc, new HttpMessage(s.resp), rt.reqEditor.message());
        rt.notes = s.notes == null ? "" : s.notes;
        rt.favorite = s.favorite;
        if (s.snapshots != null) {
            long left = repeaterHost.maxRetainedBytes();
            for (var h : s.snapshots) {
                if (h == null || h.service() == null || h.retainedBytes() > left) continue;
                rt.snapshots.add(h);
                left -= h.retainedBytes();
            }
        }
        rt.loadHistory(s);
        rt.refreshTargetState();
        return rt;
    }

    @Override public java.io.Serializable saveState() {
        long historyRoom = repeaterHost.maxRetainedBytes();
        java.util.ArrayList<TabState> rows = new java.util.ArrayList<>();
        for (Object[] row : logicalTabs()) {
            TabGroup g = (TabGroup) row[2];
            TabState s = new TabState();
            s.title = (String) row[1];
            s.group = g == null ? null : g.name;
            s.next = counter.get();
            if (row[0] instanceof RepeaterTab rt) {
                historyRoom -= capture(rt, s, historyRoom);
            } else if (row[0] instanceof WebSocketTab wt) {
                s.webSocket = true;
                s.wsUrl = wt.url();
                s.wsFrames = wt.history();
            } else {
                continue;
            }
            rows.add(s);
        }
        java.util.ArrayList<GroupState> groups = new java.util.ArrayList<>();
        for (TabGroup g : tabGroups) {
            if (g.members.isEmpty()) continue;
            GroupState gs = new GroupState();
            gs.name = g.name;
            gs.rgb = g.color.getRGB();
            gs.collapsed = g.collapsed;
            groups.add(gs);
        }
        if (rows.isEmpty() && groups.isEmpty()) return null;
        // With no groups the tab list is all there is, so it is saved in the
        // shape earlier builds already read: a group-free project still opens
        // in a build that has no tab groups at all.
        if (groups.isEmpty()) return rows;
        Snapshot snap = new Snapshot();
        snap.tabs = rows;
        snap.groups = groups;
        return snap;
    }

    /** Keep the current HTTP drafts without persisting history or misleading partial responses. */
    public static java.io.Serializable cappedDrafts(java.io.Serializable state, int cap) {
        List<?> rows = state instanceof Snapshot snap ? snap.tabs : state instanceof List<?> list ? list : null;
        if (rows == null || cap <= 0) return null;
        var drafts = new ArrayList<TabState>();
        for (var row : rows) {
            if (!(row instanceof TabState source)) continue;
            if (source.webSocket) {
                drafts.add(source);
                continue;
            }
            TabState tab = new TabState();
            tab.title = source.title;
            tab.group = source.group;
            tab.next = source.next;
            tab.host = source.host;
            tab.port = source.port;
            tab.secure = source.secure;
            tab.favorite = source.favorite;
            tab.req = source.req;
            if (source.resp != null && source.resp.length - new HttpMessage(source.resp).bodyOffset() <= cap)
                tab.resp = source.resp;
            drafts.add(tab);
        }
        if (!(state instanceof Snapshot snap)) return drafts;
        Snapshot result = new Snapshot();
        result.tabs = drafts;
        result.groups = snap.groups;
        return result;
    }

    @Override public void restoreState(java.io.Serializable state) {
        java.util.List<?> rows;
        java.util.List<?> savedGroups = java.util.Collections.emptyList();
        if (state instanceof Snapshot snap) {
            rows = snap.tabs == null ? java.util.Collections.emptyList() : snap.tabs;
            savedGroups = snap.groups == null ? java.util.Collections.emptyList() : snap.groups;
        } else if (state instanceof java.util.List<?> list) {
            // A project saved before tab groups existed.
            rows = list;
        } else {
            return;
        }
        if (rows.isEmpty() && savedGroups.isEmpty()) return;

        clearTabsAndGroups();
        closed.clear();

        int next = 0;
        java.util.List<Component> madeTabs = new java.util.ArrayList<>();
        java.util.List<String> groupNames = new java.util.ArrayList<>();
        for (Object o : rows) {
            if (!(o instanceof TabState s)) continue;
            Component made;
            if (s.webSocket) {
                WebSocketTab wt = webSocketTab(s.wsUrl);
                wt.setHistory(s.wsFrames);
                String title = s.title == null || s.title.isBlank()
                        ? String.valueOf(counter.incrementAndGet()) : s.title;
                addTab(title, wt);
                made = wt;
            } else {
                made = restoreHttp(s);
            }
            madeTabs.add(made);
            groupNames.add(s.group);
            // Continue numbering where the project left off. A project saved
            // before the counter was kept falls back to its numbered titles.
            next = Math.max(next, s.next);
            if (s.title != null) {
                try { next = Math.max(next, Integer.parseInt(s.title.trim())); }
                catch (NumberFormatException renamed) { }
            }
        }

        java.util.Map<String, TabGroup> byName = new java.util.LinkedHashMap<>();
        for (Object o : savedGroups) {
            if (!(o instanceof GroupState gs) || gs.name == null || gs.name.isBlank()) continue;
            TabGroup g = new TabGroup(gs.name, new Color(gs.rgb, true));
            tabGroups.add(g);
            byName.put(gs.name, g);
        }
        for (int i = 0; i < madeTabs.size(); i++) {
            TabGroup g = groupNames.get(i) == null ? null : byName.get(groupNames.get(i));
            if (g != null) joinGroup(g, madeTabs.get(i));
        }
        for (TabGroup g : tabGroups) if (g.headerBody == null) ensureHeader(g, -1);
        for (Object o : savedGroups) {
            if (o instanceof GroupState gs && gs.collapsed) {
                TabGroup g = byName.get(gs.name);
                if (g != null) setGroupCollapsed(g, true);
            }
        }
        counter.accumulateAndGet(next, Math::max);
    }

    @Override public void resetState() {
        if (groupSend != null) groupSend.cancel();
        clearTabsAndGroups();
        closed.clear();
        counter.set(0);
        if (tabs.getTabCount() > 0) newBlankTab();
    }

    private void scheduleRefreshTabActionStates() {
        if (SwingUtilities.isEventDispatchThread()) refreshTabActionStates();
        else SwingUtilities.invokeLater(this::refreshTabActionStates);
    }

    private void refreshTabActionStates() {
        for (Component c : allRequestComponents()) {
            if (c instanceof RepeaterTab rt) {
                rt.refreshTargetState();
            }
        }
    }

    private void clearTabsAndGroups() {
        restoring = true;
        groupChanging = true;
        try {
            // Keep the "+" tab: it belongs to the strip, not to the project.
            for (int i = tabs.getTabCount() - 1; i >= 0; i--) {
                if ("+".equals(tabs.getTitleAt(i)) && !TabStrip.isGroupHeader(tabs, i)) continue;
                Component comp = tabs.getComponentAt(i);
                if (comp instanceof RepeaterTab rt) rt.cancelActive();
                else if (comp instanceof WebSocketTab ws) ws.disconnect();
                tabs.remove(i);
            }
            // Folded-away tabs are not in the strip; close their sockets too.
            for (TabGroup g : tabGroups) {
                for (Component m : g.members) {
                    if (tabs.indexOfComponent(m) < 0) {
                        if (m instanceof RepeaterTab rt) rt.cancelActive();
                        else if (m instanceof WebSocketTab ws) ws.disconnect();
                    }
                }
            }
            tabGroups.clear();
            groupOf.clear();
            headerGroup.clear();
        } finally {
            restoring = false;
            groupChanging = false;
        }
    }

    /** The state of one project: its request tabs and the groups that hold them. */
    private static final class Snapshot implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        java.util.List<TabState> tabs;
        java.util.List<GroupState> groups;
    }

    private static final class TabState implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        String title; String host; int port; boolean secure; byte[] req; byte[] resp;
        String notes;
        boolean favorite;
        int position;
        List<HistoryEntry> snapshots, history;
        long bytes() {
            return (long) req.length + resp.length + snapshots.stream().mapToLong(HistoryEntry::retainedBytes).sum()
                    + history.stream().mapToLong(HistoryEntry::retainedBytes).sum();
        }
        /** A WebSocket tab, with its URL and frame history, kept instead of an HTTP request. */
        boolean webSocket; String wsUrl; java.util.List<WebSocketTab.FrameState> wsFrames;
        /** The tab counter as it stood, so numbering continues when the project is opened again. */
        int next;
        /** The group this tab belonged to, or null when it stood on its own. */
        String group;
    }

    /** A tab group as the project keeps it: its name, colour and whether it was folded away. */
    private static final class GroupState implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        String name;
        int rgb;
        boolean collapsed;
    }

    @Override public boolean alwaysTabbed() { return false; }

    /** The Repeater menu: the front tab's settings, then its request's actions. Filled each time it opens. */
    @Override public JMenu[] menus() {
        JMenu menu = new JMenu("repeater");
        menu.addMenuListener(new javax.swing.event.MenuListener() {
            @Override public void menuSelected(javax.swing.event.MenuEvent e) { fillMenu(menu); }
            @Override public void menuDeselected(javax.swing.event.MenuEvent e) { }
            @Override public void menuCanceled(javax.swing.event.MenuEvent e) { }
        });
        fillMenu(menu);
        return new JMenu[]{ menu };
    }

    /** Move a popup's rows into a menu, from the row at {@code from}. */
    private static void move(JPopupMenu from, int first, JMenu into) {
        java.awt.Component[] rows = from.getComponents();
        for (int k = first; k < rows.length; k++) {
            if (rows[k] instanceof JMenuItem mi) { mi.setFont(Ui.PLAIN); into.add(mi); }
            else if (rows[k] instanceof JSeparator) into.addSeparator();
        }
    }

    private static void addMenuAction(JMenu menu, String name, Runnable action) {
        var item = new JMenuItem(name);
        item.setFont(Ui.PLAIN);
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    private void findTab() {
        long epoch = ctx.projectEpoch();
        var entries = logicalTabs();
        entries.sort(java.util.Comparator.comparing(row -> !(row[0] instanceof RepeaterTab rt && rt.favorite)));
        var matches = new ArrayList<Object[]>();
        var field = Ui.field("");
        var favorites = Ui.check("Favorites only", false);
        var list = new JList<String>();
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setVisibleRowCount(12);
        var labels = new ArrayList<String>();
        for (var row : entries) {
            String group = row[2] instanceof TabGroup g ? g.name + " / " : "";
            String label = group + row[1];
            if (row[0] instanceof RepeaterTab rt) {
                var sent = rt.historyEntries();
                String edited = !sent.isEmpty() && !sent.getLast().matchesRequest(rt.service(), rt.reqEditor.bytes())
                        ? "   [edited since send]" : "";
                label = (rt.favorite ? "★  " : "") + label + "   " + rt.hostField.getText() + edited;
            }
            labels.add(label);
        }
        Runnable filter = () -> {
            var visible = new ArrayList<String>();
            matches.clear();
            String query = field.getText().strip().toLowerCase(java.util.Locale.ROOT);
            for (int n = 0; n < entries.size(); n++) {
                var row = entries.get(n);
                RepeaterTab rt = row[0] instanceof RepeaterTab tab ? tab : null;
                if (favorites.isSelected() && (rt == null || !rt.favorite)) continue;
                String text = labels.get(n) + " " + (rt == null ? "" : rt.notes);
                if (!text.toLowerCase(java.util.Locale.ROOT).contains(query)) continue;
                matches.add(row);
                visible.add("  " + labels.get(n));
            }
            list.setListData(visible.toArray(String[]::new));
            if (!matches.isEmpty()) list.setSelectedIndex(0);
        };
        field.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void changedUpdate(javax.swing.event.DocumentEvent e) { filter.run(); }
            public void insertUpdate(javax.swing.event.DocumentEvent e) { filter.run(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { filter.run(); }
        });
        favorites.addActionListener(e -> filter.run());
        filter.run();
        var scroll = Ui.scroll(list);
        scroll.setPreferredSize(new Dimension(520, 260));
        if (JOptionPane.showConfirmDialog(tabs, new Object[]{"Search title, group, host or notes", field, favorites, scroll},
                "Find tab", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION
                || list.getSelectedIndex() < 0 || ctx.projectEpoch() != epoch) return;
        var row = matches.get(list.getSelectedIndex());
        if (row[2] instanceof TabGroup g) setGroupCollapsed(g, false);
        Component target = (Component) row[0];
        if (tabs.indexOfComponent(target) >= 0) tabs.setSelectedComponent(target);
    }

    private void reviewTab(RepeaterTab tab) {
        long epoch = ctx.projectEpoch();
        var notes = new JTextArea(tab.notes, 4, 42);
        notes.setFont(Theme.FONT);
        notes.setLineWrap(true);
        notes.setWrapStyleWord(true);
        var favorite = Ui.check("Favorite", tab.favorite);
        var named = new ArrayList<>(tab.snapshots);
        var history = tab.historyEntries();
        var all = new ArrayList<HistoryEntry>();
        var list = new JList<String>();
        var scroll = Ui.scroll(list);
        scroll.setPreferredSize(new Dimension(595, 185));
        var capture = Ui.button("Save snapshot");
        var open = Ui.button("Open in new tab");
        var compare = Ui.button("Compare responses");
        var delete = Ui.button("Remove snapshot");
        Runnable enable = () -> {
            int[] selected = list.getSelectedIndices();
            open.setEnabled(selected.length == 1);
            delete.setEnabled(selected.length == 1 && selected[0] < named.size());
            compare.setEnabled(selected.length == 2 && all.get(selected[0]).response() != null
                    && all.get(selected[1]).response() != null);
        };
        list.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) enable.run(); });
        Runnable rebuild = () -> {
            list.clearSelection();
            all.clear();
            all.addAll(named);
            all.addAll(history);
            var labels = new ArrayList<String>();
            for (int n = 0; n < all.size(); n++) {
                var h = all.get(n);
                String title = n < named.size() ? h.statusText() : "History " + (n - named.size() + 1);
                labels.add("#" + (n + 1) + "    " + title + "    " + h.service() + "    "
                        + (h.response() == null ? "No response" : h.response().statusCode() + "   " + h.response().length() + " bytes"));
            }
            list.setListData(labels.toArray(String[]::new));
            enable.run();
        };
        rebuild.run();
        capture.addActionListener(e -> {
            String name = JOptionPane.showInputDialog(list, "Snapshot name");
            if (name == null || name.isBlank()) return;
            if (name.length() > 120 || named.size() >= 50 || tab.service() == null || tab.service().host().isBlank()) {
                JOptionPane.showMessageDialog(list, "Set a target and use a name up to 120 characters. Each tab holds up to 50 snapshots.");
                return;
            }
            var draft = tab.reqEditor.bytes();
            var service = tab.service();
            var response = tab.respEditor.message();
            var sent = tab.historyEntries();
            int pos = tab.historyPosition();
            HttpMessage paired = null;
            if (response != null && response.length() > 0) {
                if (pos >= 0 && pos < sent.size() && sent.get(pos).matchesRequest(service, draft)
                        && sent.get(pos).response() != null
                        && java.util.Arrays.equals(sent.get(pos).response().raw(), response.raw())) {
                    paired = sent.get(pos).response();
                } else if (JOptionPane.showConfirmDialog(list,
                        "The displayed response cannot be matched to this draft. Save the request alone?",
                        "Save snapshot", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
            }
            var h = new HistoryEntry(tab.revisionId(), tab.originatingExchangeId(), service, draft,
                    paired, name.strip(), "", tab.modeCombo.getSelectedItem().toString());
            if (named.stream().mapToLong(HistoryEntry::retainedBytes).sum() + h.retainedBytes() > repeaterHost.maxRetainedBytes()) {
                JOptionPane.showMessageDialog(list, "This snapshot exceeds the tab memory budget.");
                return;
            }
            named.add(h);
            rebuild.run();
            list.setSelectedIndex(named.size() - 1);
        });
        delete.addActionListener(e -> {
            int index = list.getSelectedIndex();
            list.clearSelection();
            named.remove(index);
            rebuild.run();
        });
        open.addActionListener(e -> {
            if (ctx.projectEpoch() != epoch) return;
            int index = list.getSelectedIndex();
            var h = all.get(index);
            var copy = newTab(h.service(), new HttpMessage(h.requestBytes()), index < named.size() ? h.statusText() : null);
            if (h.response() != null) copy.respEditor.setMessage(h.service(), h.response(), copy.reqEditor.message());
            ctx.touch();
        });
        compare.addActionListener(e -> {
            int[] sel = list.getSelectedIndices();
            var a = all.get(sel[0]).response();
            var b = all.get(sel[1]).response();
            if ((long) a.length() + b.length() > 2 * 1024 * 1024) {
                JOptionPane.showMessageDialog(list, "Quick compare supports responses up to 2 MiB combined.");
                return;
            }
            opensuite.comparer.ComparerTool.compareResponses(ctx.frame(), sel[0] + 1, a.raw(), sel[1] + 1, b.raw());
        });
        var actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        for (var b : List.of(capture, open, compare, delete)) actions.add(b);
        var fields = new Object[]{favorite, "Tab notes", Ui.scroll(notes), "Select two saved responses to compare", scroll, actions,
                ProjectOptions.bodyCapBytes(ctx.settings()) > 0
                        ? "Body limit enabled. Tab notes, history and snapshots will be lost on reload."
                        : "OK saves notes and snapshots. Opening a copy leaves this draft unchanged."};
        while (JOptionPane.showConfirmDialog(tabs, fields, "Notes and snapshots",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            if (ctx.projectEpoch() != epoch || tab.isClosed()) return;
            if (notes.getText().length() > 32768) {
                JOptionPane.showMessageDialog(tabs, "Notes exceed 32,768 characters.");
                continue;
            }
            tab.notes = notes.getText();
            tab.favorite = favorite.isSelected();
            tab.snapshots.clear();
            tab.snapshots.addAll(named);
            ctx.touch();
            break;
        }
    }

    private void fillMenu(JMenu menu) {
        menu.removeAll();
        addMenuAction(menu, "Find tab", this::findTab);
        if (tabs.getSelectedComponent() instanceof RepeaterTab t) {
            addMenuAction(menu, "Notes and snapshots", () -> reviewTab(t));
            // The first two rows of the tab's own menu are its heading; the last is the HTTP version, which the tab shows as a chip.
            JPopupMenu settings = t.tabSettingsMenu();
            java.awt.Component[] rows = settings.getComponents();
            for (int k = 2; k < rows.length - 1; k++) if (rows[k] instanceof JMenuItem mi) menu.add(mi);
            menu.addSeparator();
            JMenu action = new JMenu("Action");
            action.setFont(Ui.PLAIN);
            move(t.reqEditor.buildMenu(), 0, action);
            menu.add(action);
            menu.addSeparator();
        }
        JMenuItem seq = new JMenuItem("Send all tabs in sequence (separate connections)");
        seq.addActionListener(e -> sendAllInSequence());
        JMenuItem par = new JMenuItem("Send all tabs in parallel");
        par.addActionListener(e -> sendAllInParallel());
        JMenuItem reopen = new JMenuItem("Reopen closed tab");
        reopen.addActionListener(e -> reopenClosed());
        for (JMenuItem m : new JMenuItem[]{ seq, par, reopen }) { m.setFont(Ui.PLAIN); menu.add(m); }
    }

    /**
     * A request sent here from another tool. It goes into the untouched tab 1 Repeater starts with,
     * when that is still the only tab, rather than opening tab 2 beside an empty tab 1.
     */
    RepeaterTab receiveRequest(HttpService svc, HttpMessage req, String caption) {
        HttpService effective = svc == null ? new HttpService("127.0.0.1", 80, false) : svc;
        if (TabStrip.count(tabs) == 1) {
            for (int i = 0; i < tabs.getTabCount(); i++) {
                if (!(tabs.getComponentAt(i) instanceof RepeaterTab blank) || !blank.unused() || groupOf.get(blank) != null) continue;
                String title = caption != null && !caption.isBlank() ? caption : tabs.getTitleAt(i);
                RepeaterTab tab = new RepeaterTab(effective,
                        req == null ? new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: " + effective.host() + "\r\n\r\n")) : req);
                movingTab = true;   // the empty tab is replaced, not closed: it is not offered for reopening
                try {
                    tabs.remove(i);
                    closeIntro();
                    tab.lastTitle = title;
                    tabs.insertTab(title, null, tab, null, i);
                    TabStrip.closable(tabs, i);
                    tabs.setSelectedComponent(tab);
                } finally { movingTab = false; }
                return tab;
            }
        }
        return newTab(svc, req, caption);
    }

    /** Settings > Repeater: how a reissued request is prepared and followed. */
    /** A tab as the "+" makes it: no request yet and no target, to be filled in or pasted into. */
    private void newBlankTab() {
        newTab(new HttpService("", 80, false), new HttpMessage(new byte[0]), null);
    }

    private RepeaterTab newTab(HttpService svc, HttpMessage req, String caption) {
        if (svc == null) svc = new HttpService("127.0.0.1", 80, false);
        if (req == null) req = new HttpMessage(Bytes.bytes("GET / HTTP/1.1\r\nHost: " + svc.host() + "\r\n\r\n"));
        RepeaterTab tab = new RepeaterTab(svc, req);
        String title = caption != null && !caption.isBlank() ? caption : String.valueOf(counter.incrementAndGet());
        addTab(title, tab);
        return tab;
    }

    /** Add a request or WebSocket tab to the strip with its close mark, and bring it to the front. */
    private void addTab(String title, Component tab) {
        closeIntro();
        // Keep the "+" tab last.
        if (tab instanceof RepeaterTab http) http.lastTitle = title;
        tabs.insertTab(title, null, tab, null, beforePlusIndex());
        opensuite.ui.TabStrip.closable(tabs, tabs.indexOfComponent(tab));
        tabs.setSelectedComponent(tab);
    }

    /**
     * "New WebSocket tab": an empty tab, and the
     * "Select WebSocket" window over it at once. New WebSocket there offers
     * the HTTP tab in front's host first.
     */
    void newWebSocketTab() {
        String seed = seedWebSocketUrl();
        WebSocketTab tab = webSocketTab("");
        tab.suggestedUrl = seed == null ? "" : seed;
        addTab(String.valueOf(counter.incrementAndGet()), tab);
        if (!java.awt.GraphicsEnvironment.isHeadless()) SwingUtilities.invokeLater(tab::selectWebSocket);
    }

    /** A WebSocket tab for a known URL, as reopening and project loading need. */
    void newWebSocketTab(String url) {
        addTab(String.valueOf(counter.incrementAndGet()), webSocketTab(url));
    }

    /** Every WebSocket tab is made here, so its history rows get Repeater's menu. */
    private WebSocketTab webSocketTab(String url) {
        WebSocketTab tab = new WebSocketTab(ctx, url);
        tab.rowMenu = this::webSocketRowMenu;
        return tab;
    }

    /** The right-click menu on a WebSocket tab's history row, in order. */
    private JPopupMenu webSocketRowMenu(WebSocketTab tab) {
        JPopupMenu m = new JPopupMenu();
        boolean row = tab.hasSelection();
        add(m, "New HTTP tab", Glyphs.plus(15, Theme.ICON), this::newBlankTab);
        add(m, "New WebSocket tab", Glyphs.plus(15, Theme.ICON), this::newWebSocketTab);
        add(m, "New tab group", Glyphs.tabGroup(15, Theme.ICON), () -> newGroupDialog(tab));
        m.addSeparator();
        add(m, "Rename tab", Glyphs.pencil(15, Theme.ICON), () -> renameTab(tabs.indexOfComponent(tab)));
        JMenuItem close = add(m, "Close tab", Glyphs.cross(15, Theme.ICON), () -> closeTabs(t -> t == tab));
        m.addSeparator();
        add(m, "Edit and resend", tab::editAndResend).setEnabled(row);
        m.addSeparator();
        JMenuItem toRepeater = add(m, "Send to Repeater", () -> {
            WebSocketMessage msg = tab.selectedMessage();
            if (msg != null) ctx.sendFrame("repeater", msg, tab.attachedConnection());
        });
        toRepeater.setEnabled(row);
        KeyStroke ks = opensuite.ui.Hotkeys.keyStroke(opensuite.ui.Hotkeys.bindingOf(ctx.settings(), "Send to Repeater"));
        if (ks != null) toRepeater.setAccelerator(ks);
        java.util.List<String> sinks = ctx.sinkNames();
        for (String t : new String[]{"comparer", "decoder"}) {
            if (!sinks.contains(t)) continue;
            add(m, "Send to " + Character.toUpperCase(t.charAt(0)) + t.substring(1), () -> {
                byte[] p = tab.selectedPayload();
                if (p != null) ctx.sendTo(t, tab.serviceForTools(), new HttpMessage(p), null, null);
            }).setEnabled(row);
        }
        m.addSeparator();
        add(m, "Close all tabs", Glyphs.trash(15, Theme.ICON), this::closeAllTabs);
        JMenuItem others = add(m, "Close other tabs", Glyphs.cross(15, Theme.ICON), () -> closeTabs(t -> t != tab));
        java.util.List<Component> shown = visibleTabs();
        JMenuItem left = add(m, "Close tabs to the left",
                () -> closeTabs(t -> tabs.indexOfComponent(t) < tabs.indexOfComponent(tab)));
        JMenuItem right = add(m, "Close tabs to the right",
                () -> closeTabs(t -> tabs.indexOfComponent(t) > tabs.indexOfComponent(tab)));
        boolean many = opensuite.ui.TabStrip.count(tabs) > 1;
        close.setEnabled(many);
        others.setEnabled(many);
        left.setEnabled(shown.contains(tab) && shown.indexOf(tab) > 0);
        right.setEnabled(shown.contains(tab) && shown.indexOf(tab) < shown.size() - 1);
        m.addSeparator();
        TabGroup mine = groupOf.get(tab);
        JMenu join = new JMenu("Add tab to group");
        join.setIcon(Glyphs.tabGroup(15, Theme.ICON));
        join.setFont(Ui.PLAIN);
        JMenuItem fresh = new JMenuItem("New tab group");
        fresh.setFont(Ui.PLAIN);
        fresh.addActionListener(e -> newGroupDialog(tab));
        join.add(fresh);
        JMenu move = new JMenu("Move tab to group");
        move.setIcon(Glyphs.tabGroup(15, Theme.ICON));
        move.setFont(Ui.PLAIN);
        for (TabGroup g : tabGroups) {
            JMenuItem to = new JMenuItem(g.name);
            to.setFont(Ui.PLAIN);
            to.addActionListener(e -> joinGroup(g, tab));
            if (mine == null) {
                if (join.getItemCount() == 1) join.addSeparator();
                join.add(to);
            } else if (g != mine) {
                move.add(to);
            }
        }
        join.setEnabled(mine == null);
        move.setEnabled(mine != null && move.getItemCount() > 0);
        m.add(join);
        m.add(move);
        add(m, "Remove tab from group", () -> leaveGroup(tab)).setEnabled(mine != null);
        add(m, "Close other tabs in group", () -> closeTabs(t -> t != tab && groupOf.get(t) == mine)).setEnabled(mine != null && mine.members.size() > 1);
        m.addSeparator();
        add(m, "Reopen closed tab", Glyphs.restore(15, Theme.ICON), this::reopenClosed).setEnabled(!closed.isEmpty());
        m.addSeparator();
        JMenuItem copy = add(m, "Copy", Glyphs.copy(15, Theme.ICON), tab::copySelected);
        copy.setAccelerator(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_C, Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()));
        copy.setEnabled(row);
        add(m, "Save selected text to file", Glyphs.save(15, Theme.ICON), tab::saveSelected).setEnabled(row);
        add(m, "Delete item", Glyphs.trash(15, Theme.ICON), tab::deleteSelected).setEnabled(row);
        m.addSeparator();
        add(m, "Clear history", tab::clearHistory);
        m.addSeparator();
        add(m, "Repeater documentation", () -> opensuite.ui.AboutDialog.open(opensuite.ui.Unbuilt.DOCS_URL));
        return m;
    }

    /**
     * A frame sent from the proxy history opens a WebSocket tab for the live
     * connection it rode, attaches to that relay, and loads the frame into the
     * editor for the operator to edit and send again. A frame whose relay has
     * gone away still opens the tab, so the operator can look at it and send it.
     */
    private void sendFrameToTab(WebSocketMessage frame, WebSocketConnection conn) {
        if (frame == null) return;
        WebSocketTab tab = webSocketTab(conn != null ? conn.webSocketUrl() : frameUrl(frame));
        addTab(String.valueOf(counter.incrementAndGet()), tab);
        if (conn != null) tab.attachLive(conn);
        tab.loadFrame(frame);
    }

    /** The ws:// or wss:// URL to open a tab for when no live connection is at hand. */
    private String frameUrl(WebSocketMessage frame) {
        String url = frame.url();
        if (url.startsWith("https://")) return "wss://" + url.substring(8);
        if (url.startsWith("http://")) return "ws://" + url.substring(7);
        String host = frame.host == null ? "" : frame.host;
        return "ws://" + (host.isBlank() ? "" : host);
    }

    private String seedWebSocketUrl() {
        Component front = tabs.getSelectedComponent();
        if (front instanceof WebSocketTab ws) return ws.url();
        if (front instanceof RepeaterTab t) {
            String host = t.hostField.getText().trim();
            if (!host.isEmpty()) {
                String port = t.portField.getText().trim();
                boolean secure = t.sslBox.isSelected();
                boolean defaultPort = (secure && "443".equals(port)) || (!secure && "80".equals(port));
                return (secure ? "wss://" : "ws://") + host + (defaultPort ? "" : ":" + port) + "/";
            }
        }
        return "ws://";
    }

    class RepeaterTab extends RepeaterTabView {
        private String notes = "", lastTitle;
        private boolean favorite;
        private final List<HistoryEntry> snapshots = new ArrayList<>();
        private void loadHistory(TabState state) { restoreHistory(state.history, state.position); }
        private final MessageEditor reqEditor;
        private final MessageEditor respEditor;
        // Reflection-compatible aliases referencing the canonical RepeaterTabView widgets directly.
        private final JTextField hostField;
        private final JTextField portField;
        private final JCheckBox sslBox;
        private final JComboBox<HttpMode> modeCombo = Ui.combo(HttpMode.values());
        private final JLabel status;
        private final JLabel lengthLabel;
        private final JButton go;
        private final JButton sendArrow;
        private final JButton cancel;
        private boolean overrideSni;
        private boolean desktopSending;
        private volatile Thread worker;
        /** Ends the send now out, if any; set and cleared on the event thread. */
        private HttpClient.Cancel sendCancel;

        /** Show the protocol the tab is set to send with; a response over HTTP/2 corrects it. */
        private void refreshVersion() {
            Object m = modeCombo.getSelectedItem();
            setProtocolLabel(m == HttpMode.HTTP_2 || m == HttpMode.HTTP_2_IGNORE_ALPN ? "HTTP/2" : "HTTP/1");
        }

        /** Every request this tab has sent and the response to each, in order, to one file. */
        @Override protected void saveEntireHistory() {
            java.util.List<HistoryEntry> hist = historyEntries();
            if (hist.isEmpty()) {
                JOptionPane.showMessageDialog(this, "This tab has not sent anything yet.", "Save entire history", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            JFileChooser fc = new opensuite.ui.FileChooser();
            fc.setDialogTitle("Save entire history");
            if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
            try (java.io.OutputStream out = java.nio.file.Files.newOutputStream(fc.getSelectedFile().toPath())) {
                writeHistory(hist.stream().map(h -> new byte[][]{h.requestBytes(), h.response() == null ? null : h.response().raw()}).toList(), out);
            } catch (java.io.IOException ex) {
                JOptionPane.showMessageDialog(this, "Could not write the file: " + ex.getMessage(), "Save entire history", JOptionPane.ERROR_MESSAGE);
            }
        }

        /** "Configure target details": host, SNI override, port, HTTPS. */
        private void configureTarget() {
            // With no target yet, offer the request's own Host header.
            String known = hostField.getText().trim();
            if (known.isEmpty()) {
                String h = new HttpMessage(reqEditor.bytes()).header("Host");
                if (h != null) known = h.trim().replaceFirst(":\\d+$", "");
            }
            JTextField host = Ui.field(known);
            host.addAncestorListener(new javax.swing.event.AncestorListener() {
                @Override public void ancestorAdded(javax.swing.event.AncestorEvent e) {
                    // After the window has given the focus to its default button.
                    javax.swing.Timer focus = new javax.swing.Timer(120, t -> { host.requestFocusInWindow(); host.selectAll(); });
                    focus.setRepeats(false);
                    focus.start();
                }
                @Override public void ancestorRemoved(javax.swing.event.AncestorEvent e) {}
                @Override public void ancestorMoved(javax.swing.event.AncestorEvent e) {}
            });
            JCheckBox sni = Ui.check("Override SNI", overrideSni);
            JTextField port = Ui.field(portField.getText());
            JCheckBox https = Ui.check("Use HTTPS", sslBox.isSelected());
            https.addActionListener(e -> {
                String p = port.getText().trim();
                if (p.equals("80") && https.isSelected()) port.setText("443");
                else if (p.equals("443") && !https.isSelected()) port.setText("80");
            });
            // Laid out as: the note on two lines, a gap, the
            // two inputs at one width with their tick boxes set in under them, and
            // room above the buttons.
            JTextArea about = Ui.note("The server this request is sent to.");
            Ui.sizeNote(about, 290);
            for (JCheckBox box : new JCheckBox[]{ sni, https }) {
                box.setBorder(BorderFactory.createCompoundBorder(Ui.pad(0, 8, 0, 0), box.getBorder()));
            }
            JPanel form = Ui.vbox(about, Box.createVerticalStrut(16),
                    Ui.form("Host:", host), sni, Box.createVerticalStrut(8), Ui.form("Port:", port), https);
            form.setBorder(Ui.pad(0, 0, 22, 0));
            form.setPreferredSize(new Dimension(291, form.getPreferredSize().height));
            // OK comes first and Cancel after it here. Option windows lay their
            // buttons out last to first, so the choices are given in that order.
            String[] choices = { "Cancel", "OK" };
            int chosen = JOptionPane.showOptionDialog(this, form, "Configure target details", JOptionPane.DEFAULT_OPTION,
                    JOptionPane.PLAIN_MESSAGE, null, choices, choices[1]);
            if (chosen != 1) return;
            hostField.setText(host.getText().trim());
            portField.setText(port.getText().trim());
            sslBox.setSelected(https.isSelected());
            overrideSni = sni.isSelected();
            refreshTarget();
        }

        /** This tab's value of a Repeater setting: its own override, else the project's, else the default. */
        private String setting(String key) {
            String mine = overrides.get(key);
            return mine != null ? mine : ctx.settings().get(key, RepeaterSettingsPanel.defaultOf(key));
        }
        private boolean on(String key) { return "true".equals(setting(key)); }

        private JCheckBoxMenuItem toggle(String text, String key) {
            JCheckBoxMenuItem it = new JCheckBoxMenuItem(text, on(key));
            it.addActionListener(e -> overrides.put(key, String.valueOf(it.isSelected())));
            return it;
        }

        /** The per-tab settings menu: the project defaults can be overridden here for this tab only. */
        private JPopupMenu tabSettingsMenu() {
            JPopupMenu m = new JPopupMenu();
            JPanel head = new JPanel(new BorderLayout(10, 0));
            head.setOpaque(false);
            head.setBorder(Ui.pad(4, 10, 4, 10));
            head.add(Ui.bold("Repeater settings for this tab"), BorderLayout.WEST);
            JButton restore = Ui.button("Restore global defaults");
            restore.addActionListener(e -> { overrides.clear(); m.setVisible(false); });
            head.add(restore, BorderLayout.EAST);
            m.add(head);
            m.addSeparator();
            JMenu follow = new JMenu("Follow redirections");
            ButtonGroup fg = new ButtonGroup();
            for (int i = 0; i < RepeaterSettingsPanel.FOLLOW_VALUES.length; i++) {
                String value = RepeaterSettingsPanel.FOLLOW_VALUES[i];
                JRadioButtonMenuItem r = new JRadioButtonMenuItem(RepeaterSettingsPanel.FOLLOW_LABELS[i],
                        value.equals(setting(RepeaterSettingsPanel.FOLLOW)));
                r.addActionListener(e -> overrides.put(RepeaterSettingsPanel.FOLLOW, value));
                fg.add(r); follow.add(r);
            }
            JMenu timeout = new JMenu("Streaming response timeout");
            ButtonGroup tg = new ButtonGroup();
            String current = setting(RepeaterSettingsPanel.STREAM_TIMEOUT);
            String[] names = { "30 seconds", "1 minute", "5 minutes", "10 minutes", "Never" };
            String[] seconds = { "30", "60", "300", "600", "0" };
            boolean listed = false;
            for (int i = 0; i < names.length; i++) {
                String value = seconds[i];
                JRadioButtonMenuItem r = new JRadioButtonMenuItem(names[i], value.equals(current));
                listed |= value.equals(current);
                r.addActionListener(e -> overrides.put(RepeaterSettingsPanel.STREAM_TIMEOUT, value));
                tg.add(r); timeout.add(r);
            }
            JRadioButtonMenuItem custom = new JRadioButtonMenuItem(listed ? "Custom..." : "Custom (" + current + " seconds)...", !listed);
            custom.addActionListener(e -> {
                String typed = JOptionPane.showInputDialog(ctx.frame(), "Streaming response timeout in seconds (0 for never)", current);
                if (typed == null) return;
                try { overrides.put(RepeaterSettingsPanel.STREAM_TIMEOUT, String.valueOf(Math.max(0, Integer.parseInt(typed.trim())))); }
                catch (NumberFormatException ex) { status.setText("Invalid number of seconds: " + typed.trim()); }
            });
            tg.add(custom); timeout.add(custom);
            JMenu version = new JMenu("HTTP version");
            ButtonGroup vg = new ButtonGroup();
            for (HttpMode mode : HttpMode.values()) {
                JRadioButtonMenuItem r = new JRadioButtonMenuItem(String.valueOf(mode), mode == modeCombo.getSelectedItem());
                r.addActionListener(e -> modeCombo.setSelectedItem(mode));
                vg.add(r); version.add(r);
            }
            for (JMenuItem it : new JMenuItem[] {
                    toggle("Update Content-Length", RepeaterSettingsPanel.UPDATE_LENGTH),
                    toggle("Unpack compressed responses", RepeaterSettingsPanel.UNPACK),
                    follow,
                    toggle("Process cookies in redirections", RepeaterSettingsPanel.REDIRECT_COOKIES),
                    toggle("Enforce protocol choice on cross-domain redirections", RepeaterSettingsPanel.REDIRECT_PROTOCOL),
                    toggle("Normalize HTTP/1 line endings", RepeaterSettingsPanel.NORMALISE),
                    toggle("Enable HTTP/1 connection reuse", RepeaterSettingsPanel.H1_REUSE),
                    toggle("Enable HTTP/2 connection reuse", RepeaterSettingsPanel.H2_REUSE),
                    toggle("Strip Connection header over HTTP/2", RepeaterSettingsPanel.STRIP_CONNECTION),
                    toggle("Allow HTTP/2 ALPN override", RepeaterSettingsPanel.ALPN_OVERRIDE),
                    timeout, version }) { it.setFont(Ui.PLAIN); m.add(it); }
            return m;
        }

        /** Repeater settings this tab has changed for itself, by key. */
        private final java.util.Map<String, String> overrides = new java.util.concurrent.ConcurrentHashMap<>();

        private static MessagePair desktopPair(SuiteContext c) {
            return new MessagePair(new MessageEditor(c, MessageEditor.REQUEST, true),
                    new MessageEditor(c, MessageEditor.RESPONSE, false));
        }

        RepeaterTab(HttpService svc, HttpMessage req) {
            super(repeaterHost, svc, req, desktopPair(ctx), null, null);
            this.reqEditor = (MessageEditor) super.reqEditor;
            this.respEditor = (MessageEditor) super.respEditor;
            this.hostField = super.hostField();
            this.portField = super.portField();
            this.sslBox = super.sslBox();
            this.status = super.statusLabel();
            this.lengthLabel = super.lengthLabel;
            this.go = super.sendButton();
            this.sendArrow = super.sendArrowButton();
            this.cancel = super.cancelButton();

            modeCombo.setToolTipText("HTTP/1 is raw and byte-exact; HTTP/2 and auto use the JDK transport");
            modeCombo.addActionListener(e -> refreshVersion());
            refreshVersion();

            // "Default to HTTP/2 if the server supports it": asked off the event thread, and
            // only applied while the tab is still on the protocol it opened with.
            if (svc != null && svc.secure() && !PreviewMode.ACTIVE && ctx != null
                    && ctx.settings().getBool(NetworkConfig.HTTP2_DEFAULT, true)) {
                Thread ask = new Thread(() -> {
                    HttpMode mode = NetworkConfig.defaultMode(svc);
                    if (mode != HttpMode.HTTP_1) SwingUtilities.invokeLater(() -> {
                        if (modeCombo.getSelectedItem() == HttpMode.HTTP_1 && historyEntries().isEmpty()) {
                            modeCombo.setSelectedItem(mode);
                        }
                    });
                }, "repeater-http2-default");
                ask.setDaemon(true);
                ask.start();
            }
        }

        @Override protected void onSendAction() { send(); }

        @Override protected void onCancelAction() {
            if (worker != null) worker.interrupt();
            HttpClient.Cancel c = sendCancel;
            if (c != null) {
                sendCancel = null;
                c.cancel();
                showFailure("Cancelled");
            }
            if (groupSend != null) groupSend.cancel();
        }

        @Override protected void onGearAction() {
            Ui.showPopup(tabSettingsMenu(), gearButton(), 0, gearButton().getHeight());
        }

        @Override protected void onConfigureTargetAction() { configureTarget(); }

        @Override protected void onSendArrowAction() {
            Ui.showPopup(sendMenu(), go, 0, go.getHeight());
        }

        @Override protected void onVersionChipPressed() {
            JPopupMenu m = new JPopupMenu();
            for (HttpMode mode : HttpMode.values()) {
                JRadioButtonMenuItem r = new JRadioButtonMenuItem(String.valueOf(mode), mode == modeCombo.getSelectedItem());
                r.setFont(Ui.PLAIN);
                r.addActionListener(a -> modeCombo.setSelectedItem(mode));
                m.add(r);
            }
            Ui.showPopup(m, versionChip(), 0, versionChip().getHeight());
        }

        /** What one send needs, read from the tab as it stands. */
        record Prepared(HttpService svc, HttpMessage req, HttpClient.Options opt) { }

        /** Whether this tab's send is still out: Send is off until an answer, Cancel or the group puts it back. */
        boolean sending() { return desktopSending || activeOperationId() != 0L; }

        /** Refresh target header visibility and Send/Cancel button states from the tab's host. */
        void refreshTargetState() {
            refreshTarget();
            updateActionStates();
        }

        @Override public void updateActionStates() {
            boolean sending = sending();
            boolean canSendNow = !isClosed() && host.canSend() && !sending;
            sendButton().setEnabled(canSendNow);
            cancelButton().setEnabled(!isClosed() && sending);
        }

        /** Send, or in a group set to send as a group, the group's send. */
        private void send() {
            TabGroup g = groupOfTab(this);
            if (g != null && g.mode != SendMode.CURRENT) { sendGroup(g); return; }
            sendNow(null, true);
        }

        /**
         * Send this tab's request. {@code keepAlive} overrides whether the connection is kept for the next
         * request (null keeps the setting); {@code askForTarget} asks for a target when there is none.
         */
        void cancelActive() {
            desktopSending = false;
            HttpClient.Cancel c = sendCancel;
            sendCancel = null;
            if (c != null) c.cancel();
            Thread w = worker;
            if (w != null) w.interrupt();
            if (SwingUtilities.isEventDispatchThread()) updateActionStates();
        }

        void sendNow(Boolean keepAlive, boolean askForTarget) {
            if (sending() || isClosed()) return;   // one send per tab: a second Send waits for the answer rather than racing it
            if (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked())) return;
            Prepared p = prepare(askForTarget);
            if (p == null) return;
            if (keepAlive != null) p.opt().keepAlive = keepAlive;
            markSending();
            final long epoch = ctx == null ? 0L : ctx.projectEpoch();
            final long rev = revisionId();
            HttpClient.Cancel mine = new HttpClient.Cancel();
            p.opt().cancel = mine;
            sendCancel = mine;
            final SuiteContext.ProjectWorker[] wref = new SuiteContext.ProjectWorker[1];
            worker = new Thread(() -> {
                try {
                    long t0 = System.currentTimeMillis();
                    HttpClient.Result r = new HttpClient().send(p.svc(), p.req(), p.opt());
                    long ms = System.currentTimeMillis() - t0;
                    SwingUtilities.invokeLater(() -> {
                        if (isClosed() || mine.cancelled() || revisionId() != rev
                                || (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked() || ctx.projectEpoch() != epoch))) return;
                        sendCancel = null;
                        show(p, r, ms);
                    });
                } catch (Exception e) {
                    if (mine.cancelled()) return;
                    // Without this the Go button stays disabled and the tab
                    // reads "waiting" forever; nothing else would report it.
                    Debug.error("repeater request failed", e);
                    SwingUtilities.invokeLater(() -> {
                        if (isClosed() || mine.cancelled() || revisionId() != rev
                                || (ctx != null && (ctx.restoring() || ctx.isTransitionBlocked() || ctx.projectEpoch() != epoch))) return;
                        sendCancel = null;
                        showFailure(e.getMessage());
                    });
                } finally {
                    if (ctx != null && wref[0] != null) ctx.unregisterWorker(wref[0]);
                }
            }, "repeater-send");
            worker.setDaemon(true);
            if (ctx != null) wref[0] = ctx.registerThread("repeater-send", worker, mine::cancel);
            worker.start();
        }

        /** Never used: no target, nothing typed and nothing sent, as the tab Repeater starts with. */
        @Override public boolean unused() {
            return !favorite && notes.isBlank() && snapshots.isEmpty() && hostField.getText().trim().isEmpty()
                    && reqEditor.bytes().length == 0 && historyEntries().isEmpty();
        }

        /** The arrow shows on a grouped tab only, joined to Send. */
        void refreshSendArrow() {
            boolean grouped = groupOfTab(this) != null;
            if (sendArrow.isVisible() == grouped) return;
            sendArrow.setVisible(grouped);
            go.putClientProperty(opensuite.ui.theme.FlatButtonUI.JOINED, grouped ? "right" : null);
            go.repaint();
            revalidate();
        }

        /** The Send arrow's menu: a heading row, then the four ways to send, the chosen one ticked. */
        JPopupMenu sendMenu() {
            TabGroup g = groupOfTab(this);
            JPopupMenu m = new JPopupMenu();
            JMenuItem options = new JMenuItem("Group send options", opensuite.ui.Glyphs.help(16, Theme.TEXT));
            options.setFont(Ui.PLAIN);
            options.addActionListener(e -> JOptionPane.showMessageDialog(ctx == null ? null : ctx.frame(),
                    "<html><body style='width:380px'>A grouped tab's Send can send the whole group.<br><br>"
                    + "<b>In sequence (single connection)</b>: one request after another over one connection.<br>"
                    + "<b>In sequence (separate connections)</b>: one after another, each on a new connection.<br>"
                    + "<b>In parallel</b>: every request arrives at the same moment, to test race conditions. "
                    + "Over HTTP/1 the last byte of each is held back; over HTTP/2 all final frames are released in one write.</body></html>",
                    "Group send options", JOptionPane.INFORMATION_MESSAGE));
            m.add(options);
            m.addSeparator();
            ButtonGroup choice = new ButtonGroup();
            for (SendMode mode : SendMode.values()) {
                String title = mode == SendMode.PARALLEL ? parallelTitle((HttpMode) modeCombo.getSelectedItem()) : mode.title;
                JRadioButtonMenuItem item = new JRadioButtonMenuItem(title, g != null && g.mode == mode);
                item.setFont(Ui.PLAIN);
                if (mode == SendMode.CURRENT) {
                    KeyStroke ks = opensuite.ui.Hotkeys.keyStroke(opensuite.ui.Hotkeys.bindingOf(ctx.settings(), "Send Repeater request"));
                    if (ks != null) item.setAccelerator(ks);
                }
                item.addActionListener(e -> { if (g != null) g.mode = mode; });
                choice.add(item);
                m.add(item);
            }
            return m;
        }

        /**
         * Read the tab on the event thread: where it goes, what is sent and how, as the settings stand now.
         * Null, with the reason in the status, when it cannot be sent. With {@code askForTarget} a tab with
         * no target asks for one; without it the tab says it has none.
         */
        Prepared prepare(boolean askForTarget) {
            if (hostField.getText().trim().isEmpty()) {
                if (!askForTarget) { status.setText("No target"); return null; }
                configureTarget();
                if (hostField.getText().trim().isEmpty()) return null;
            }
            HttpService svc;
            try {
                svc = new HttpService(hostField.getText().trim(),
                        Integer.parseInt(portField.getText().trim()), sslBox.isSelected());
            } catch (NumberFormatException ex) {
                status.setText("Invalid port number");
                return null;
            }
            HttpMode chosen = (HttpMode) modeCombo.getSelectedItem();
            byte[] typed = reqEditor.bytes();
            if (chosen == HttpMode.HTTP_1 && on(RepeaterSettingsPanel.NORMALISE)) typed = HttpClient.normaliseLineEndings(typed);
            HttpMessage req = new HttpMessage(typed);
            boolean updateLength = on(RepeaterSettingsPanel.UPDATE_LENGTH);
            if (updateLength && req.body().length > 0) req.updateContentLength();
            // The settings are read here, on the event thread, as they stand when Send is pressed.
            String follow = setting(RepeaterSettingsPanel.FOLLOW);
            HttpClient.Options opt = new HttpClient.Options();
            opt.updateContentLength = updateLength;
            opt.unpackGzip = on(RepeaterSettingsPanel.UNPACK);
            opt.followRedirects = !"never".equals(follow);
            if ("onsite".equals(follow)) {
                opt.redirectFilter = (from, to) -> from.host().equalsIgnoreCase(to.host()) && from.port() == to.port();
            } else if ("inscope".equals(follow)) {
                opt.redirectFilter = (from, to) -> ctx.scope().isInScope(to, "/");
                opt.redirectPathFilter = (to, path) -> ctx.scope().isInScope(to, path);
            }
            opt.cookiesInRedirects = on(RepeaterSettingsPanel.REDIRECT_COOKIES);
            opt.modeAcrossHosts = on(RepeaterSettingsPanel.REDIRECT_PROTOCOL);
            opt.keepAlive = on(RepeaterSettingsPanel.H1_REUSE);
            opt.h2Reuse = on(RepeaterSettingsPanel.H2_REUSE);
            opt.h2StripConnection = on(RepeaterSettingsPanel.STRIP_CONNECTION);
            int seconds;
            try { seconds = Integer.parseInt(setting(RepeaterSettingsPanel.STREAM_TIMEOUT).trim()); }
            catch (NumberFormatException ex) { seconds = 600; }
            opt.streamTimeoutMs = (int) Math.min(Integer.MAX_VALUE, Math.max(0, seconds) * 1000L);
            opt.session = ctx.sessions();
            opt.sessionTool = "repeater";
            opt.mode = chosen == HttpMode.HTTP_2 && on(RepeaterSettingsPanel.ALPN_OVERRIDE) ? HttpMode.HTTP_2_IGNORE_ALPN : chosen;

            return new Prepared(svc, req, opt);
        }

        /** The tab while its request is out. */
        void markSending() {
            desktopSending = true;
            status.setText("Waiting");
            lengthLabel.setText("");
            updateActionStates();
        }

        /** Put a finished send in the tab: the response, the status line, the history, the Logger and the site map. */
        void show(Prepared p, HttpClient.Result r, long ms) {
            desktopSending = false;
            updateActionStates();
            if (!r.ok()) {
                status.setText(r.error);
                return;
            }
            HttpService svc = p.svc();
            HttpMessage req = p.req();
            respEditor.setMessage(svc, r.response, req);
            String proto = r.response.startLine().startsWith("HTTP/2") ? "HTTP/2" : "HTTP/1";
            setProtocolLabel(proto);
            int redirs = r.redirectsFollowed;
            String statusText = "Done" + (redirs > 0 ? " (followed " + redirs + " redirect"
                    + (redirs == 1 ? "" : "s") + ")" : "");
            if (!r.note.isEmpty()) statusText += ". " + r.note;
            String size = String.format("%,d bytes | %,d millis", r.response.length(), ms);
            status.setText(statusText);
            lengthLabel.setText(size);
            pushHistory(new HistoryEntry(revisionId(), originatingExchangeId(), svc,
                    req.raw(), r.response, statusText, size, proto));

            LogEntry entry = new LogEntry("repeater", svc, req);
            entry.setResponse(r.response);
            entry.setRemoteIp(r.remoteIp);
            entry.setDurationMillis(ms);
            ctx.store().add(entry);
            ctx.siteMapChanged(entry);
        }

        void showFailure(String message) {
            desktopSending = false;
            updateActionStates();
            status.setText("Failed: " + message);
        }

        /** The status line, for tests and for the results window. */
        @Override public String statusText() { return status.getText(); }

        /** A group send is over: a tab that never got an answer is no longer waiting. */
        void stopWaiting() {
            if (!desktopSending && go.isEnabled()) return;
            desktopSending = false;
            updateActionStates();
            status.setText("Not sent");
        }
    }
}
