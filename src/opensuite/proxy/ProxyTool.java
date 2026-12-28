package opensuite.proxy;

import opensuite.core.*;
import opensuite.ui.*;
import opensuite.ui.settings.SettingsPage;

import javax.swing.*;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.nio.file.Path;
import java.util.List;

/** The proxy tool: intercept, HTTP history, and options. */
public class ProxyTool implements ToolModule {

    public static final String LISTENER_STARTUP = "proxy.listener.startup";
    public static final String INERT_PROPERTY = "opensuite.proxy.inert";
    public static volatile boolean deferListenerStartupUntilConsent = false;

    public static boolean startInertAtLaunch(Settings s) {
        if (Boolean.getBoolean(INERT_PROPERTY)) return true;
        return s != null && "inert".equalsIgnoreCase(s.get(LISTENER_STARTUP, "auto"));
    }

    private ProxyServer server;
    private SuiteContext ctx;

    private InterceptPanel interceptPanel;
    private HistoryPanel historyPanel;
    private opensuite.websocket.WebSocketsPanel wsPanel;

    public ProxyTool() {}

    public ProxyServer server() { return server; }

    @Override public String name() { return "proxy"; }
    @Override public boolean alwaysTabbed() { return true; }

    @Override public void init(SuiteContext ctx) {
        this.ctx = ctx;
        try {
            Path home = Path.of(System.getProperty("user.home"), ".opensuite");
            this.server = new ProxyServer(ctx, home.resolve("ca"));
        } catch (Exception e) {
            ctx.alert("proxy", "failed to initialise proxy: " + e.getMessage());
            return;
        }
        server.unpackGzip = ctx.settings().getBool("http.unpackGzip", true);
        // Out-of-scope logging is a project setting, so the banner, the settings
        // pane and a restored project all drive the one flag on the server.
        // The flag is a preference as well, so it can arrive from an earlier
        // session; with no scope defined it has nothing to apply to, and would
        // otherwise read as "record nothing", so it is cleared.
        if (ctx.scope().isEmpty() && !ProjectOptions.logOutOfScope(ctx.settings())) {
            ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, true);
        }
        server.logOutOfScope = ProjectOptions.logOutOfScope(ctx.settings());
        ctx.settings().addListener(key -> {
            if (ProjectOptions.LOG_OUT_OF_SCOPE.equals(key)) server.logOutOfScope = ProjectOptions.logOutOfScope(ctx.settings());
        });
        lastIncludeCount = ctx.scope().include().size();
        ctx.addScopeListener(this::scopeEdited);
        publishRoutingInfo();
        if (opensuite.ui.PreviewMode.ACTIVE || startInertAtLaunch(ctx.settings()) || deferListenerStartupUntilConsent) {
            for (ProxyListener l : server.listeners()) l.running = false;
        } else {
            startListenersAndPublish();
        }
    }

    /** Returns true when {@code l} satisfies {@code V1ListenerPolicy} for automatic binding. */
    static boolean isAutoBindAllowedByV1Policy(ProxyListener l) {
        try {
            opensuite.v1.V1ListenerPolicy.validateForV1(l);
            return true;
        } catch (SecurityException denied) {
            return false;
        }
    }

    /** Activates listeners after explicit project consent unless inert startup is configured. */
    public void activateAfterConsent() {
        if (server == null || opensuite.ui.PreviewMode.ACTIVE) return;
        if (startInertAtLaunch(ctx.settings())) {
            for (ProxyListener l : new java.util.ArrayList<>(server.listeners())) server.stop(l);
            ctx.alert("proxy", "proxy started inert (no listeners bound); start a listener in Proxy settings or Intercept banner");
            publishRoutingInfo();
            return;
        }
        for (ProxyListener l : server.listeners()) l.running = isAutoBindAllowedByV1Policy(l);
        startListenersAndPublish();
    }

    private void startListenersAndPublish() {
        if (server == null) return;
        server.startAll();
        publishRoutingInfo();
    }

    private void publishRoutingInfo() {
        if (server == null) return;
        // Publish routing info for the browser crawler.
        try {
            for (ProxyListener l : server.listeners()) if (l.running) { ctx.setProxyPort(l.port); break; }
            ctx.setCaSpki(server.ca().spkiFingerprint());
            ctx.setBrowserBinary(opensuite.proxy.EmbeddedBrowser.findBinary());
        } catch (Exception e) { Debug.log("could not publish proxy routing info: " + e); }
    }

    @Override public void shutdown() { server.stopAll(); }

    private volatile int lastIncludeCount;

    /**
     * When an item is added to the scope while out-of-scope traffic is still
     * being recorded, offer to stop recording it. The
     * answer can be remembered ("always take the same action in future"), and
     * is then applied without asking; the choice lives under Settings >
     * Project. A scope arriving from an opened project never asks.
     */
    private void scopeEdited() {
        int now = ctx.scope().include().size();
        boolean grew = now > lastIncludeCount;
        lastIncludeCount = now;
        // The last include rule gone: there is no scope to restrict logging to.
        if (now == 0 && !ProjectOptions.logOutOfScope(ctx.settings())) {
            ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, true);
        }
        if (!grew || ctx.restoring() || server == null || !server.logOutOfScope) return;
        String choice = ProjectOptions.outOfScopeChoice(ctx.settings());
        if ("keep".equals(choice)) return;
        if ("stop".equals(choice)) { ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, false); return; }
        SwingUtilities.invokeLater(this::askOutOfScope);
    }

    private void askOutOfScope() {
        if (!server.logOutOfScope) return;
        JTextArea text = Ui.note(
                "You have added an item to the target scope. Should the Proxy stop sending out-of-scope items to the history and the other tools?\n\nChoosing \"yes\" keeps out-of-scope items from building up in the project.");
        Ui.sizeNote(text, 440);
        JCheckBox always = Ui.check("Always take the same action in future", false);
        JPanel body = new JPanel(new BorderLayout(0, 10));
        body.add(text, BorderLayout.CENTER);
        body.add(always, BorderLayout.SOUTH);
        int r = JOptionPane.showOptionDialog(ctx.frame(), body, "Proxy history logging",
                JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE, null,
                new Object[]{"Yes", "No"}, "Yes");
        if (r == JOptionPane.CLOSED_OPTION) return;
        boolean stop = r == JOptionPane.YES_OPTION;
        if (always.isSelected()) ctx.settings().set(ProjectOptions.OUT_OF_SCOPE_CHOICE, stop ? "stop" : "keep");
        if (stop) {
            ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, false);
            ctx.alert("proxy", "no longer recording out-of-scope traffic");
        }
    }

    /** The history filter, custom columns, and configured listeners travel with trusted projects. */
    @Override public java.io.Serializable saveState() {
        if (historyPanel == null && server == null) return null;
        HistoryFilter filter = null;
        CustomColumnState state = null;
        CustomColumnState wsState = null;
        if (historyPanel != null) {
            historyPanel.filter.pinScript(ctx.settings());
            filter = historyPanel.filter.copy();
            state = TableLayoutMenu.save(historyPanel.table, ctx.settings());
            wsState = wsPanel == null ? null : TableLayoutMenu.save(wsPanel.table(), ctx.settings());
        }
        return new ProxyState(filter, state, wsState, snapshotListeners());
    }

    private List<ProxyListener> snapshotListeners() {
        if (server == null) return null;
        List<ProxyListener> copy = new java.util.ArrayList<>();
        for (ProxyListener l : server.listeners()) {
            if (l == null) continue;
            ProxyListener c = l.copy();
            c.certPassword = "";
            copy.add(c);
        }
        return copy;
    }

    private boolean isSingleDefaultLoopbackListener(List<ProxyListener> list) {
        if (list == null || list.size() != 1) return false;
        ProxyListener l = list.get(0);
        return l != null && l.port == ProxyServer.defaultPort()
                && l.bind == ProxyListener.Bind.LOOPBACK
                && !l.invisible
                && (l.redirectHost == null || l.redirectHost.isBlank())
                && l.redirectPort == 0;
    }

    private void restoreListeners(List<ProxyListener> saved) {
        if (server == null || saved == null || saved.isEmpty()) return;
        java.util.LinkedHashMap<Integer, ProxyListener> sanitized = new java.util.LinkedHashMap<>();
        for (ProxyListener raw : saved) {
            if (raw == null || raw.port < 1 || raw.port > 65535) continue;
            if (sanitized.containsKey(raw.port)) continue;
            ProxyListener c = raw.copy();
            if (c.bind == null) c.bind = ProxyListener.Bind.LOOPBACK;
            if (c.cert == null) c.cert = ProxyListener.Cert.PER_HOST;
            c.certPassword = "";
            sanitized.put(c.port, c);
        }
        if (sanitized.isEmpty()) return;
        for (ProxyListener cur : new java.util.ArrayList<>(server.listeners())) {
            server.stop(cur);
        }
        server.listeners().clear();
        boolean inert = opensuite.ui.PreviewMode.ACTIVE
                || startInertAtLaunch(ctx.settings())
                || deferListenerStartupUntilConsent;
        List<String> blocked = new java.util.ArrayList<>();
        for (ProxyListener l : sanitized.values()) {
            boolean wantRunning = l.running;
            l.running = false;
            server.listeners().add(l);
            if (!inert && wantRunning) {
                if (isAutoBindAllowedByV1Policy(l)) {
                    server.start(l);
                } else {
                    blocked.add(l.interfaceLabel());
                }
            }
        }
        if (!blocked.isEmpty()) {
            ctx.alert("proxy", "restored non-loopback/restricted listener(s) in a stopped state ("
                    + String.join(", ", blocked) + "); enable manually in Proxy settings when ready");
        }
        server.notifyListenersChanged();
        publishRoutingInfo();
    }

    @Override public void restoreState(java.io.Serializable state) {
        if (!(state instanceof ProxyState ps)) return;
        if (server != null && ps.listeners != null && !ps.listeners.isEmpty()) {
            restoreListeners(ps.listeners);
        }
        if (historyPanel == null || ps.filter == null) return;
        HistoryFilter f = ps.filter;
        CustomColumnState columns = ps.columns;
        f.scope = ctx.scope();
        if (!historyPanel.filter.copyFromProject(f, ctx.settings()))
            ctx.alert("proxy", "This project's history filter is a script, which was not run because the project was not saved here. To run it, open the filter settings and click Apply.");
        CustomColumnState saved = columns, wsSaved = ps.wsColumns;
        SwingUtilities.invokeLater(() -> {
            historyPanel.applyFilter();
            restoreColumns(saved, wsSaved);
        });
    }

    /** Put the saved columns back, running only scripts this installation pinned. The columns of the project open before do not carry over. */
    private void restoreColumns(CustomColumnState saved, CustomColumnState wsSaved) {
        int held = TableLayoutMenu.restore(historyPanel.table, historyPanel.rows(), saved, ctx.settings());
        if (wsPanel != null) held += TableLayoutMenu.restore(wsPanel.table(), wsPanel.rows(), wsSaved, ctx.settings());
        String note = TableLayoutMenu.heldNote(held);
        if (note != null) ctx.alert("proxy", note);
    }

    @Override public void resetState() {
        if (server != null) {
            server.interceptQueue().resolveAll(InterceptQueue.Action.DROP);
            if (!isSingleDefaultLoopbackListener(server.listeners())) {
                for (ProxyListener cur : new java.util.ArrayList<>(server.listeners())) {
                    server.stop(cur);
                }
                server.listeners().clear();
                ProxyListener def = new ProxyListener(ProxyServer.defaultPort());
                if (opensuite.ui.PreviewMode.ACTIVE
                        || startInertAtLaunch(ctx.settings())
                        || deferListenerStartupUntilConsent) {
                    def.running = false;
                    server.listeners().add(def);
                } else {
                    server.listeners().add(def);
                    server.startAll();
                }
                server.notifyListenersChanged();
                publishRoutingInfo();
            }
        }
        if (historyPanel == null) return;
        historyPanel.filter.copyFrom(HistoryFilter.proxyDefaults());
        historyPanel.filter.scope = ctx == null ? null : ctx.scope();
        historyPanel.applyFilter();
        TableLayoutMenu.clear(historyPanel.table);
        if (wsPanel != null) TableLayoutMenu.clear(wsPanel.table());
    }

    /** The saved filter, custom columns, and configured listeners, as one state object. */
    static final class ProxyState implements java.io.Serializable {
        private static final long serialVersionUID = 1L;
        final HistoryFilter filter;
        final CustomColumnState columns;
        /** The WebSockets history's custom columns. */
        final CustomColumnState wsColumns;
        /** Configured proxy listeners (nullable in legacy snapshots; passwords stripped). */
        final List<ProxyListener> listeners;
        ProxyState(HistoryFilter filter, CustomColumnState columns, CustomColumnState wsColumns) {
            this(filter, columns, wsColumns, null);
        }
        ProxyState(HistoryFilter filter, CustomColumnState columns, CustomColumnState wsColumns,
                   List<ProxyListener> listeners) {
            this.filter = filter; this.columns = columns; this.wsColumns = wsColumns;
            this.listeners = listeners;
        }
    }

    @Override public Tab[] tabs() {
        if (server == null) {
            try {
                Path home = Path.of(System.getProperty("user.home"), ".opensuite");
                server = new ProxyServer(ctx, home.resolve("ca"));
            } catch (Exception e) {
                // init() already reported this once and left the proxy for a
                // retry; if it still fails, degrade to an explanatory tab
                // rather than killing the whole suite at startup.
                ctx.alert("proxy", "failed to initialise proxy: " + e.getMessage());
                final String why = "The proxy could not start: " + e.getMessage()
                        + ". Resolve the problem and restart Axiom Suite.";
                // Its settings page says so too, in place of an empty page.
                SettingsDialog.register("Proxy", () -> {
                    JPanel p = new JPanel(new BorderLayout());
                    p.setOpaque(false);
                    p.add(Ui.note(why), BorderLayout.NORTH);
                    return p;
                });
                return new Tab[] { new Tab("proxy", Ui.note(why)) };
            }
        }
        interceptPanel = new InterceptPanel(ctx, server);
        historyPanel = new HistoryPanel(ctx, server);
        // The proxy and browser settings live in the suite Settings dialog, so
        // each setting has one home; the tab here opens the dialog at Proxy.
        OptionsPanel options = new OptionsPanel(ctx, server);
        SettingsDialog.register("Proxy", () -> options);
        SettingsDialog.register("Browser", () -> new BrowserSettingsPanel(ctx));
        return new Tab[]{
            new Tab("Intercept", interceptPanel),
            new Tab("HTTP history", historyPanel),
            new Tab("WebSockets history", wsPanel = new opensuite.websocket.WebSocketsPanel(ctx)),
            new Tab("Match and replace", new MatchReplacePanel(server)),
            new Tab("Proxy settings", SettingsDialog.launcher(ctx, "Proxy", "Proxy settings",
                    "Listeners, interception, response modification and the upstream proxy "
                    + "are configured under Settings > Proxy. The testing browser is configured under "
                    + "Settings > Browser."))
        };
    }

    // ---------------- intercept tab ----------------

    /**
     * The Intercept tab: a toolbar with the
     * intercept toggle, Forward, Drop and Action on the left and Open browser on
     * the right; below it either a centred idle card (intercept state, what it
     * does, the listener status and an Open browser button) or, while a message
     * is held, the message editor.
     */
    /**
     * Shown over the Intercept tab while no proxy listener is running, which is
     * usually because another program already has the port: a pale band that
     * says so, with a button that starts the listeners again.
     */
    static final class NoListenersBanner extends JPanel {
        private final JLabel text = Ui.label("No proxy listeners are currently running");
        private final JButton enable = Ui.button("Enable", "Start the proxy listeners");
        private static Color bandColor() { return Theme.dark ? Theme.CONTROL_TINT : new Color(0xEB, 0xF1, 0xF6); }

        NoListenersBanner(SuiteContext ctx, ProxyServer server) {
            super(null);
            Theme.bind(this, () -> setBackground(Theme.BG));
            enable.setBorder(BorderFactory.createEmptyBorder());
            enable.setEnabled(!opensuite.ui.PreviewMode.ACTIVE);
            enable.addActionListener(e -> {
                if (opensuite.ui.PreviewMode.ACTIVE) return;
                for (ProxyListener l : new java.util.ArrayList<>(server.listeners())) server.start(l);
                ctx.touch();
                // Still nothing listening: the port is taken, so show where it is chosen.
                if (!server.anyRunning()) opensuite.ui.SettingsDialog.open(SwingUtilities.getWindowAncestor(this), ctx, "Tools > Proxy");
            });
            add(text);
            add(enable);
            Runnable show = () -> { setVisible(!server.anyRunning()); revalidate(); };
            server.onListenersChanged(show);
            show.run();
        }

        @Override public Dimension getPreferredSize() {
            int h = Math.max(text.getPreferredSize().height, enable.getPreferredSize().height);
            return new Dimension(10, Math.max(31, h + 10));
        }

        @Override public void doLayout() {
            int w = getWidth(), h = getHeight();
            Dimension t = text.getPreferredSize();
            Dimension eb = enable.getPreferredSize();
            int ew = Math.max(86, eb.width), eh = Math.max(24, eb.height);
            int iconW = 19, iconGap = 8, btnGap = 12;
            int total = iconW + iconGap + t.width + btnGap + ew;
            int startX = Math.max(16, (w - total) / 2);
            int bandY = 4, bandH = Math.max(26, h - 5);
            text.setBounds(startX + iconW + iconGap, bandY + (bandH - t.height) / 2, t.width, t.height);
            enable.setBounds(startX + iconW + iconGap + t.width + btnGap, bandY + (bandH - eh) / 2, ew, eh);
        }

        @Override protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            int bandH = Math.max(26, getHeight() - 5);
            g2.setColor(bandColor());
            g2.fillRect(10, 4, getWidth() - 21, bandH);
            // Our own information mark: a ring with a lower-case i, 19px.
            int x = Math.max(16, text.getX() - 27), y = 4 + (bandH - 18) / 2;
            g2.setColor(Theme.TEXT);
            g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.draw(new java.awt.geom.Ellipse2D.Double(x + 0.75, y + 0.75, 17.5, 17.5));
            g2.draw(new java.awt.geom.Line2D.Double(x + 9.5, y + 8.7, x + 9.5, y + 13.4));
            g2.fill(new java.awt.geom.Ellipse2D.Double(x + 8.5, y + 4.8, 2, 2));
            g2.dispose();
        }
    }

    public static class InterceptPanel extends JPanel implements InterceptQueue.Presenter, WsInterceptor {
        /** The idle card's illustration: our own signal head with its lower lamp lit, 109 by 77. */
        private static Icon trafficLights() {
            return new Icon() {
                @Override public int getIconWidth() { return 109; }
                @Override public int getIconHeight() { return 77; }
                @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                    Graphics2D g = (Graphics2D) gr.create();
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.translate(x, y);
                    // Soft strokes around the head.
                    g.setColor(Theme.dark ? Theme.BORDER : new Color(0xE2, 0xE2, 0xE2));
                    g.setStroke(new BasicStroke(3.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g.drawLine(2, 6, 24, 22); g.drawLine(84, 6, 107, 22); g.drawLine(2, 62, 24, 50); g.drawLine(84, 62, 107, 50);
                    // Pole.
                    g.setColor(Theme.dark ? Theme.SURFACE_3 : new Color(0xCF, 0xCF, 0xCF));
                    g.fillRoundRect(52, 56, 5, 20, 4, 4);
                    // Body: a control-accent slab with a lighter face, tilted a little.
                    g.rotate(Math.toRadians(-8), 54, 34);
                    g.setColor(Theme.CONTROL);
                    g.fillRoundRect(37, 2, 34, 60, 12, 12);
                    g.setColor(Theme.ACCENT_LIGHT);
                    g.fillRoundRect(42, 6, 25, 52, 9, 9);
                    g.setColor(Theme.dark ? Theme.MUTED : new Color(0x9F, 0xB4, 0xCC)); g.fillOval(47, 12, 15, 15);
                    g.setColor(Theme.OK); g.fillOval(47, 36, 15, 15);
                    g.dispose();
                }
            };
        }

        /** The mark on the intercept button: a small switch, its knob left when off and right when on. */
        private static Icon switchIcon(boolean on) {
            return new Icon() {
                @Override public int getIconWidth() { return 16; }
                @Override public int getIconHeight() { return 12; }
                @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                    Graphics2D g = (Graphics2D) gr.create();
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                    g.translate(x, y);
                    g.setColor(Theme.TEXT);
                    g.setStroke(new BasicStroke(1.3f));
                    g.draw(new java.awt.geom.RoundRectangle2D.Double(1, 1.5, 14, 9, 9, 9));
                    g.draw(new java.awt.geom.Ellipse2D.Double(on ? 8.6 : 3.4, 3.9, 4.2, 4.2));
                    g.dispose();
                }
            };
        }

        private static Icon globeIcon() {
            return new Icon() {
                @Override public int getIconWidth() { return 16; }
                @Override public int getIconHeight() { return 16; }
                @Override public void paintIcon(Component c, Graphics gr, int x, int y) {
                    Graphics2D g = (Graphics2D) gr.create();
                    g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g.translate(x, y);
                    g.setColor(Theme.ICON);
                    g.setStroke(new BasicStroke(1.3f));
                    g.drawOval(1, 1, 13, 13); g.drawOval(5, 1, 5, 13); g.drawLine(1, 8, 14, 8);
                    g.dispose();
                }
            };
        }

        /** A button and its dropdown chevron drawn as one control. */
        /**
         * The Forward / Drop pair: one rounded shape carrying a label and a
         * chevron.
         *
         * <p>There are two styles: Forward as a flat grey slab, and
         * Drop as white with a hairline and a divider before its chevron. The
         * style is fixed per button rather than following enablement. The
         * whole shape is
         * painted here rather than assembled from bordered panels, so there is
         * no second box around the chevron.
         */
        private static JComponent splitButton(JButton main, JButton menu, int width, boolean filled) {
            JPanel p = new JPanel(new BorderLayout(0, 0)) {
                @Override protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    int w = getWidth(), h = getHeight(), arc = Theme.RADIUS;
                    g2.setColor(filled ? (Theme.dark ? Theme.SURFACE : Theme.BORDER) : Theme.CARD);
                    g2.fillRoundRect(0, 0, w - 1, h - 1, arc, arc);
                    if (!filled || Theme.dark) {
                        g2.setColor(Theme.BORDER);
                        g2.drawRoundRect(0, 0, w - 1, h - 1, arc, arc);
                        int x = w - menu.getPreferredSize().width;
                        g2.drawLine(x, 3, x, h - 4);
                    }
                    g2.dispose();
                }
            };
            p.setOpaque(false);
            for (JButton b : new JButton[]{main, menu}) {
                b.setContentAreaFilled(false);
                b.setBorderPainted(false);
                b.setOpaque(false);
                b.setFocusPainted(false);
            }
            p.add(main, BorderLayout.CENTER);
            p.add(menu, BorderLayout.EAST);
            p.setPreferredSize(new Dimension(width, BUTTON_HEIGHT));
            p.setMaximumSize(p.getPreferredSize());
            return p;
        }

        private static Color splitChevronColor() {
            return Theme.dark ? Theme.shade(Theme.MUTED, 1.35f) : Theme.MUTED;
        }
        private static final int BUTTON_HEIGHT = Ui.tall(22);
        /** The three left-hand buttons: 158 wide at the smallest font, 181 at the usual 13px. */
        private static final int BUTTON_WIDTH = 158 + Math.round(11.5f * Ui.fontGrowth());
        private final SuiteContext ctx;
        private final ProxyServer server;
        private final MessageEditor editor;
        /** The editor for a held WebSocket message: Pretty, Raw and Hex of the payload, with the Inspector. */
        private final MessageEditor wsEditor;
        private final JToggleButton toggle;
        private final JButton forward, drop, action;
        private final JLabel status = Ui.label(" ");
        private final CardLayout cards = new CardLayout();
        private final JPanel body = new JPanel(cards);
        private InterceptQueue.Pending current;
        /** Every message held, oldest first, as the queue table lists them. */
        private final java.util.List<InterceptQueue.Pending> rows = new java.util.ArrayList<>();
        /** Edits made to a held message that is not the one on show, kept until it is forwarded or dropped. */
        private final java.util.Map<InterceptQueue.Pending, byte[]> drafts = new java.util.IdentityHashMap<>();
        private final QueueModel queueModel = new QueueModel();
        private final JTable queue = new JTable(queueModel);
        private final CardLayout editorCards = new CardLayout();
        private final JPanel editors = new JPanel(editorCards);
        private boolean refilling;

        /** The queue of held messages: Time, Type, Direction, Method, URL, Status code, Length. */
        private final class QueueModel extends javax.swing.table.AbstractTableModel {
            private final String[] cols = {"Time", "Type", "Direction", "Method", "URL", "Status code", "Length"};
            private final java.text.SimpleDateFormat time = new java.text.SimpleDateFormat("HH:mm:ss d MMM yyyy");
            @Override public int getRowCount() { return rows.size(); }
            @Override public int getColumnCount() { return cols.length; }
            @Override public String getColumnName(int c) { return cols[c]; }
            @Override public Object getValueAt(int r, int c) {
                InterceptQueue.Pending p = rows.get(r);
                boolean ws = p.frame != null;
                return switch (c) {
                    case 0 -> time.format(new java.util.Date(p.heldAt));
                    case 1 -> ws ? "WS" : "HTTP";
                    case 2 -> ws ? (p.isRequest ? "To server" : "To client") : (p.isRequest ? "Request" : "Response");
                    case 3 -> ws ? "" : p.isRequest ? p.message.method() : p.relatedRequest == null ? "" : p.relatedRequest.method();
                    case 4 -> ws ? (p.webSocketUrl == null ? "" : p.webSocketUrl) : url(p);
                    case 5 -> ws || p.isRequest ? "" : String.valueOf(p.message.statusCode());
                    default -> String.valueOf(drafts.containsKey(p) ? drafts.get(p).length : p.message.length());
                };
            }
            private String url(InterceptQueue.Pending p) {
                if (p.service == null) return "";
                HttpMessage req = p.isRequest ? p.message : p.relatedRequest;
                String path = req == null ? "" : req.path() + (req.query().isEmpty() ? "" : "?" + req.query());
                String base = p.service.url();
                if (base.endsWith("/")) base = base.substring(0, base.length() - 1);
                return base + (path.startsWith("/") ? path : "/" + path);
            }
        }

        /** The Direction column: an arrow toward the server or the client, then the words. */
        private static final class DirectionCell extends javax.swing.table.DefaultTableCellRenderer {
            private Icon out, in;
            private int lastRgb;
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                int rgb = Theme.TEXT.getRGB();
                if (out == null || rgb != lastRgb) {
                    lastRgb = rgb;
                    out = opensuite.ui.Glyphs.arrow(13, Theme.TEXT, 0);
                    in = opensuite.ui.Glyphs.arrow(13, Theme.TEXT, 3);
                }
                setIcon("To server".equals(v) || "Request".equals(v) ? out : in);
                setIconTextGap(6);
                return this;
            }
        }

        public InterceptPanel(SuiteContext ctx, ProxyServer server) {
            super(new BorderLayout());
            this.ctx = ctx;
            this.server = server;
            this.editor = new MessageEditor(ctx, MessageEditor.REQUEST | MessageEditor.RESPONSE, true);
            this.wsEditor = new MessageEditor(ctx, MessageEditor.REQUEST | MessageEditor.RESPONSE, true);
            wsEditor.setTitleVisible(false);
            wsEditor.setHeaderless();
            wsEditor.setCharset(java.nio.charset.StandardCharsets.UTF_8);
            wsEditor.setSendToRepeater(() -> {
                InterceptQueue.Pending p = current;
                if (p == null || p.frame == null) return;
                WebSocketConnection conn = null;
                for (WebSocketConnection c : WebSocketConnection.seen()) if (c.id == p.frame.connectionId) { conn = c; break; }
                ctx.sendFrame("repeater", p.frame, conn);
            });

            Runnable launchBrowser = () -> BrowserSetup.open(this, ctx, server);

            // Toolbar.
            toggle = new JToggleButton("Intercept off", false);
            toggle.setFont(Ui.BOLD);
            toggle.setIcon(switchIcon(false));
            toggle.setSelectedIcon(switchIcon(true));
            final boolean usual = Ui.fontGrowth() > 0;
            toggle.setIconTextGap(usual ? 10 : 8);
            // At the usual 13px the switch and its words stand 5px left of centre.
            if (usual) toggle.setBorder(Ui.pad(3, 16, 3, 26));
            toggle.setToolTipText("Toggle message interception");
            toggle.setPreferredSize(new Dimension(BUTTON_WIDTH, BUTTON_HEIGHT));
            forward = Ui.button("Forward", "Forward the displayed message");
            forward.setFont(Ui.BOLD);
            forward.setIcon(opensuite.ui.Glyphs.arrow(14, Theme.ICON, 0));
            forward.setIconTextGap(usual ? 12 : 8);
            drop = Ui.button("Drop", "Drop the displayed message");
            drop.setFont(Ui.BOLD);
            action = Ui.button("Action", "Perform additional actions");
            forward.setEnabled(false); drop.setEnabled(false); action.setEnabled(false);
            status.setForeground(Theme.MUTED);
            Color chev = splitChevronColor();
            JButton forwardMenu = opensuite.ui.Glyphs.button(usual ? opensuite.ui.Glyphs.fold(chev, false, 1.1f) : opensuite.ui.Glyphs.chevron(14, chev, 1, 1.2f), "Forward options", null);
            forwardMenu.addActionListener(ev -> {
                JPopupMenu m = new JPopupMenu();
                JMenuItem all = new JMenuItem("Forward all");
                all.setFont(Ui.PLAIN);
                all.addActionListener(x -> server.interceptQueue().releaseAll());
                m.add(all);
                m.show(forwardMenu, 0, forwardMenu.getHeight());
            });
            JButton dropMenu = opensuite.ui.Glyphs.button(usual ? opensuite.ui.Glyphs.fold(chev, false, 1.1f) : opensuite.ui.Glyphs.chevron(14, chev, 1, 1.2f), "Drop options", null);
            dropMenu.addActionListener(ev -> {
                JPopupMenu m = new JPopupMenu();
                JMenuItem all = new JMenuItem("Drop all");
                all.setFont(Ui.PLAIN);
                all.addActionListener(x -> server.interceptQueue().resolveAll(InterceptQueue.Action.DROP));
                m.add(all);
                m.show(dropMenu, 0, dropMenu.getHeight());
            });

            forwardMenu.setPreferredSize(new Dimension(usual ? 30 : 28, BUTTON_HEIGHT));
            dropMenu.setPreferredSize(new Dimension(usual ? 30 : 28, BUTTON_HEIGHT));
            JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
            left.setOpaque(false);
            left.add(toggle);
            left.add(Box.createHorizontalStrut(10));
            left.add(splitButton(forward, forwardMenu, BUTTON_WIDTH + (usual ? 1 : 0), true));
            left.add(Box.createHorizontalStrut(usual ? 9 : 10));
            left.add(splitButton(drop, dropMenu, BUTTON_WIDTH, false));
            left.add(Box.createHorizontalStrut(10));
            status.setMinimumSize(new Dimension(0, BUTTON_HEIGHT));
            JButton openBrowser = Ui.button("Open browser",
                    "Launch a browser routed through the proxy, with the CA already trusted");
            openBrowser.setFont(Ui.BOLD);
            openBrowser.setIcon(globeIcon());
            openBrowser.setIconTextGap(8);
            openBrowser.setBorder(Ui.pad(3, 11, 3, 11));   // keeps balanced spacing inside the split button
            int naturalBrowserW = openBrowser.getPreferredSize().width;
            int mainBrowserW = Math.max(Ui.column(134, openBrowser.getFont(), "Open browser"), naturalBrowserW + 4);
            openBrowser.setPreferredSize(new Dimension(mainBrowserW, BUTTON_HEIGHT));
            openBrowser.addActionListener(ev -> launchBrowser.run());
            JButton browserMenu = opensuite.ui.Glyphs.button(
                    usual ? opensuite.ui.Glyphs.fold(chev, false, 1.1f) : opensuite.ui.Glyphs.chevron(14, chev, 1, 1.2f),
                    "Choose browser profile", null);
            int browserMenuW = usual ? 30 : 28;
            browserMenu.setPreferredSize(new Dimension(browserMenuW, BUTTON_HEIGHT));
            browserMenu.addActionListener(ev -> buildBrowserProfileMenu().show(browserMenu, 0, browserMenu.getHeight()));
            Theme.bind(this, () -> {
                forward.setIcon(opensuite.ui.Glyphs.arrow(14, Theme.ICON, 0));
                status.setForeground(Theme.MUTED);
                Color c = splitChevronColor();
                Icon foldIcon = usual ? opensuite.ui.Glyphs.fold(c, false, 1.1f) : opensuite.ui.Glyphs.chevron(14, c, 1, 1.2f);
                forwardMenu.setIcon(foldIcon);
                dropMenu.setIcon(foldIcon);
                browserMenu.setIcon(foldIcon);
            });
            JComponent browserSplit = splitButton(openBrowser, browserMenu, mainBrowserW + browserMenuW, false);
            JButton help = opensuite.ui.Glyphs.button(opensuite.ui.Glyphs.help(20, Theme.TEXT), "About interception", () -> JOptionPane.showMessageDialog(this,
                    "When interception is on, each request and response from the browser is held here until it is forwarded or dropped.\n"
                  + "The rules under Settings > Tools > Proxy determine which messages are held.", "Intercept", JOptionPane.INFORMATION_MESSAGE));
            help.setPreferredSize(new Dimension(20, BUTTON_HEIGHT));
            JButton more = opensuite.ui.Glyphs.menuButton("More", () -> {
                JPopupMenu m = current == null ? new JPopupMenu() : editor.buildMenu();
                if (m.getComponentCount() > 0) m.addSeparator();
                JMenuItem settings = new JMenuItem("Proxy settings");
                settings.setFont(Ui.PLAIN);
                settings.addActionListener(ev -> SettingsDialog.open(SwingUtilities.getWindowAncestor(this), ctx, "Proxy"));
                m.add(settings);
                return m;
            });
            more.setPreferredSize(new Dimension(18, BUTTON_HEIGHT));
            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            right.setOpaque(false);
            right.add(browserSplit);
            right.add(Box.createHorizontalStrut(19));
            right.add(help);
            right.add(Box.createHorizontalStrut(10));
            right.add(more);
            JPanel bar = new JPanel(new BorderLayout(8, 0));
            bar.setOpaque(false);
            bar.setBorder(Ui.pad(20, 20, 14, 20));
            bar.add(left, BorderLayout.WEST);
            bar.add(status, BorderLayout.CENTER);
            bar.add(right, BorderLayout.EAST);

            // Idle cards, one for each state of the switch.
            for (boolean on : new boolean[] { false, true }) {
                JButton idleBrowser = Ui.primaryButton("Open browser",
                        "Launch a browser routed through the proxy, with the CA already trusted");
                idleBrowser.addActionListener(ev -> launchBrowser.run());
                body.add(opensuite.ui.EmptyState.of(trafficLights(), 34, on ? "Intercept is on" : "Intercept is off",
                        on ? "Waiting for a message. Requests and responses going through the proxy stop here for you to read, edit, forward or drop."
                           : "With Intercept on, messages passing between Axiom Suite's browser and your target servers stop here, where you can study and change them before forwarding them.",
                        520, Theme.BG, opensuite.ui.Unbuilt.learnMore(), idleBrowser), on ? "idleOn" : "idleOff");
            }

            body.setOpaque(false);
            editors.setOpaque(false);
            editors.add(editor, "message");
            editors.add(wsEditor, "webSocketMessage");
            Ui.styleTable(queue);
            queue.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            queue.getColumnModel().getColumn(2).setCellRenderer(new DirectionCell());
            // In fixed proportions; the columns fill the width.
            queue.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
            int[] widths = {158, 89, 214, 144, 1610, 215, 146};
            for (int i = 0; i < widths.length; i++) queue.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
            queue.getSelectionModel().addListSelectionListener(e -> {
                if (e.getValueIsAdjusting() || refilling) return;
                int r = queue.getSelectedRow();
                if (r >= 0 && r < rows.size()) show(rows.get(r));
            });
            JScrollPane queueScroll = Ui.scrollPlain(queue);
            queueScroll.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
            JSplitPane held = new JSplitPane(JSplitPane.VERTICAL_SPLIT, queueScroll, editors);
            held.setDividerSize(1);
            Ui.balance(held, 0.5);
            body.add(held, "held");

            add(Ui.vbox(new NoListenersBanner(ctx, server), outOfScopeBanner(ctx), bar), BorderLayout.NORTH);
            add(body, BorderLayout.CENTER);

            // "Default Proxy interception state": on from the start when the setting says so.
            if (interceptAtStartup(ctx.settings())) SwingUtilities.invokeLater(() -> { if (!toggle.isSelected()) toggle.doClick(); });
            forward.addActionListener(e -> resolve(InterceptQueue.Action.FORWARD));
            drop.addActionListener(e -> resolve(InterceptQueue.Action.DROP));
            // The two Intercept hotkeys work from anywhere in the window, not only with the focus in this tab.
            addHierarchyListener(e -> {
                JRootPane root = getRootPane();
                if (root == null) return;
                opensuite.ui.Hotkeys.act(root, "Forward intercepted message", () -> { if (forward.isEnabled()) forward.doClick(); });
                opensuite.ui.Hotkeys.act(root, "Toggle interception on/off", toggle::doClick);
            });
            toggle.addActionListener(e -> {
                boolean on = toggle.isSelected();
                toggle.setText(on ? "Intercept on" : "Intercept off");
                server.interceptingEnabled = on;
                // One switch holds WebSocket messages as well, by the rules under Proxy settings.
                WebSocketConnection.intercepting = on;
                ctx.settings().setBool(INTERCEPT_LAST, on);
                if (!on) server.interceptQueue().releaseAll();
                if (!on || current == null) showIdle();
            });
            action.addActionListener(e -> {
                JPopupMenu m = (current != null && current.frame != null ? wsEditor : editor).buildMenu();
                if (current != null && current.isRequest && current.frame == null) {
                    m.addSeparator();
                    JMenu dont = new JMenu("Don't intercept requests");
                    dont.setFont(Ui.PLAIN);
                    for (InterceptExclusion.Kind k : InterceptExclusion.Kind.values()) {
                        if (!InterceptExclusion.applies(k, current.message)) continue;
                        JMenuItem mi = new JMenuItem(
                                InterceptExclusion.label(k, current.service, current.message));
                        mi.setFont(Ui.PLAIN);
                        mi.addActionListener(x -> {
                            if (InterceptExclusion.add(server.requestRules, k, current.service, current.message)) {
                                ctx.alert("proxy", "added an interception rule: "
                                        + InterceptExclusion.label(k, current.service, current.message));
                            }
                            resolve(InterceptQueue.Action.FORWARD);
                        });
                        dont.add(mi);
                    }
                    m.add(dont);
                }
                m.show(action, 0, action.getHeight());
            });

            server.interceptQueue().setPresenter(this);
            WebSocketConnection.setInterceptor(this);
            server.setObserver(new ProxyServer.Observer() {
                public void exchangeLogged(LogEntry entry) {}
                public void statusChanged(String text) {}
            });
            // Keep the port on screen: refresh the idle card whenever a listener
            // starts or stops, unless an intercepted message is being shown.
            server.onListenersChanged(() -> { if (current == null) showIdle(); });
            showIdle();
        }

        private void showIdle() {
            SwingUtilities.invokeLater(() -> {
                if (!rows.isEmpty()) return;   // messages are still held: the queue stays on show
                current = null;
                cardsShowHeld = false;
                boolean on = toggle.isSelected();
                status.setText(" ");
                editor.setMessage(null, new HttpMessage(new byte[0]));
                forward.setEnabled(false); drop.setEnabled(false); action.setEnabled(false);
                cards.show(body, on ? "idleOn" : "idleOff");
            });
        }

        /** Called on any thread with the messages now held: refill the queue and keep the chosen one on show. */
        @Override public void heldChanged(java.util.List<InterceptQueue.Pending> snapshot) {
            SwingUtilities.invokeLater(() -> {
                // The queue is the truth, not the list this was told with. Two messages
                // arriving together tell twice, and the older of the two runnables can run
                // last: applying its list left the tab showing one held message while two
                // were held, and nothing told it again. So read the queue now.
                java.util.List<InterceptQueue.Pending> held = server.interceptQueue().held();
                stash();
                InterceptQueue.Pending keep = current;
                refilling = true;
                rows.clear();
                rows.addAll(held);
                java.util.Set<InterceptQueue.Pending> still = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
                still.addAll(held);
                drafts.keySet().retainAll(still);
                queueModel.fireTableDataChanged();
                if (rows.isEmpty()) { refilling = false; showIdle(); return; }
                int i = keep == null ? -1 : indexOf(keep);
                if (i < 0) { i = 0; current = null; }
                queue.setRowSelectionInterval(i, i);
                refilling = false;
                show(rows.get(i));
            });
        }

        private int indexOf(InterceptQueue.Pending p) {
            for (int i = 0; i < rows.size(); i++) if (rows.get(i) == p) return i;
            return -1;
        }

        /** Keep the edits made to the message on show, so choosing another row does not lose them. */
        private void stash() {
            if (current != null) drafts.put(current, (current.frame != null ? wsEditor : editor).bytes());
        }

        /** Put a held message in the editor, with any edits already made to it. */
        private void show(InterceptQueue.Pending p) {
            if (p == current && cardsShowHeld) return;
            stash();
            current = p;
            cardsShowHeld = true;
            byte[] draft = drafts.get(p);
            HttpMessage m = draft == null ? p.message : new HttpMessage(draft);
            if (p.frame != null) {
                status.setText("WebSockets message " + (p.isRequest ? "to " : "from ") + shortUrl(p.webSocketUrl));
                wsEditor.setMessage(p.service, m);
                editorCards.show(editors, "webSocketMessage");
            } else {
                status.setText((p.isRequest ? "Request to " : "Response from ") + p.service.url());
                editor.setMessage(p.service, m, p.relatedRequest);
                editorCards.show(editors, "message");
            }
            forward.setEnabled(true); drop.setEnabled(true); action.setEnabled(true);
            cards.show(body, "held");
        }

        private boolean cardsShowHeld;

        /** The address without its query, as the status line shows it. */
        private static String shortUrl(String url) {
            if (url == null) return "";
            int q = url.indexOf('?');
            return q < 0 ? url : url.substring(0, q);
        }

        /** Called on a WebSocket relay thread: hold the message in the same queue as HTTP until it is forwarded or dropped. */
        @Override public WsInterceptor.Decision intercept(opensuite.core.WebSocketMessage frame) {
            if (!server.interceptingEnabled) return WsInterceptor.Decision.forward();
            WebSocketConnection conn = null;
            for (WebSocketConnection c : WebSocketConnection.live()) if (c.id == frame.connectionId) { conn = c; break; }
            HttpService svc = conn == null ? null : conn.service;
            String url = conn == null ? frame.url() : conn.fullUrl();
            InterceptQueue.Pending p = new InterceptQueue.Pending(svc, frame, url);
            InterceptQueue.Action a = server.interceptQueue().submit(p);
            if (a == InterceptQueue.Action.DROP) return WsInterceptor.Decision.drop();
            return p.wasEdited() ? WsInterceptor.Decision.edit(p.editedBytes()) : WsInterceptor.Decision.forward();
        }

        private JPopupMenu buildBrowserProfileMenu() {
            JPopupMenu m = new JPopupMenu();
            JMenuItem ephemeral = new JMenuItem("Ephemeral (new temporary session)");
            ephemeral.setFont(Ui.PLAIN);
            ephemeral.addActionListener(ev -> BrowserSetup.open(this, ctx, server, null));
            m.add(ephemeral);

            List<BrowserProfiles.ProfileInfo> profiles = BrowserProfiles.listProfiles();
            java.util.Set<String> running = EmbeddedBrowser.runningProfileSlugs();
            if (!profiles.isEmpty()) {
                m.addSeparator();
                for (BrowserProfiles.ProfileInfo p : profiles) {
                    boolean active = running.contains(p.slug());
                    String text = p.slug() + (active ? " (running)" : "");
                    JMenuItem item = new JMenuItem(text, BrowserProfiles.swatchIcon(p.highlightColor(), 10));
                    item.setFont(Ui.PLAIN);
                    item.addActionListener(ev -> BrowserSetup.open(this, ctx, server, p.slug()));
                    m.add(item);
                }
            }

            m.addSeparator();
            JMenuItem create = new JMenuItem("New profile...");
            create.setFont(Ui.PLAIN);
            create.addActionListener(ev -> {
                boolean[] launchNow = { true };
                BrowserProfiles.ProfileInfo info = BrowserSetup.showNewProfileDialog(this, true, launchNow);
                if (info != null && launchNow[0]) {
                    BrowserSetup.open(this, ctx, server, info.slug());
                }
            });
            m.add(create);

            JMenuItem manage = new JMenuItem("Manage profiles...");
            manage.setFont(Ui.PLAIN);
            manage.addActionListener(ev -> SettingsDialog.open(SwingUtilities.getWindowAncestor(this), ctx, "Browser"));
            m.add(manage);
            return m;
        }

        private void resolve(InterceptQueue.Action a) {
            InterceptQueue.Pending p = current;
            if (p == null) return;
            byte[] edited = a == InterceptQueue.Action.FORWARD ? (p.frame != null ? wsEditor.bytes() : editor.bytes()) : null;
            // Release this message; completed() refills the queue, which shows the next one or the idle card.
            drafts.remove(p);
            current = null;
            cardsShowHeld = false;
            p.resolve(a, edited);
            server.interceptQueue().completed(p);
        }
    }

    // ---------------- history tab ----------------

    static OutOfScopeBanner outOfScopeBanner(SuiteContext ctx) {
        return new OutOfScopeBanner(
                () -> ctx != null && !ctx.scope().isEmpty() && !ProjectOptions.logOutOfScope(ctx.settings()),
                () -> { if (ctx != null) ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, true); },
                cb -> {
                    if (ctx == null) return;
                    ctx.settings().addListener(key -> {
                        if (ProjectOptions.LOG_OUT_OF_SCOPE.equals(key)) cb.run();
                    });
                    ctx.addScopeListener(cb::run);
                });
    }

    public static class HistoryPanel extends JPanel {
        private record PendingAppend(long epoch, opensuite.ui.api.HttpRecord record) {}

        private final SuiteContext ctx;
        final JTable table;
        final HistoryFilter filter = HistoryFilter.proxyDefaults();
        private final MessageEditor reqView, respView;
        private final opensuite.ui.MessagePair pair;
        private final ProxyHistoryView view;
        private final java.util.List<opensuite.ui.api.HttpRecord> records = new java.util.ArrayList<>();
        private final java.util.List<Runnable> historyListeners = new java.util.concurrent.CopyOnWriteArrayList<>();
        private final java.util.List<java.util.function.Consumer<java.util.List<opensuite.ui.api.HttpRecord>>> historyAppendListeners =
                new java.util.concurrent.CopyOnWriteArrayList<>();
        private final java.util.List<Runnable> scopeListeners = new java.util.concurrent.CopyOnWriteArrayList<>();
        private final java.util.concurrent.ConcurrentLinkedQueue<PendingAppend> pendingAppends =
                new java.util.concurrent.ConcurrentLinkedQueue<>();
        private final java.util.concurrent.atomic.AtomicBoolean drainScheduled =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        private final java.util.concurrent.atomic.AtomicLong historyEpoch =
                new java.util.concurrent.atomic.AtomicLong(0L);
        private long appliedEpoch = 0L;

        /** How a custom column gets the message behind one history row. */
        ColumnRows rows() {
            return new ColumnRows() {
                @Override public Object key(int row) {
                    opensuite.ui.api.HttpRecord rec = view.model().at(row);
                    return rec instanceof LogEntryRecord lr ? lr.entry() : rec;
                }
                @Override public opensuite.script.api.HttpRequestResponse message(int row) {
                    opensuite.ui.api.HttpRecord rec = view.model().at(row);
                    if (!(rec instanceof LogEntryRecord lr)) return null;
                    LogEntry e = lr.entry();
                    if (e == null || e.request() == null) return null;
                    return new opensuite.script.api.HttpRequestResponse(
                            opensuite.script.api.HttpRequest.of(e.service(), e.request()),
                            e.response() == null ? null : opensuite.script.api.HttpResponse.of(e.response()));
                }
            };
        }

        /** Select the row with the given exchange ordinal in HTTP history, clearing filters if needed. */
        boolean selectExchange(int ordinal) {
            return view.selectRecordByOrdinal(ordinal);
        }

        public ProxyHistoryView historyView() {
            return view;
        }

        public void enqueueExchange(LogEntry entry) {
            if (entry != null && "proxy".equals(entry.tool())) {
                long ep = historyEpoch.get();
                pendingAppends.add(new PendingAppend(ep, new LogEntryRecord(entry)));
                scheduleDrain();
            }
        }

        private void scheduleDrain() {
            if (drainScheduled.compareAndSet(false, true)) {
                SwingUtilities.invokeLater(this::drainPendingAppends);
            }
        }

        private void drainPendingAppends() {
            drainScheduled.set(false);
            long curEpoch = historyEpoch.get();
            if (curEpoch != appliedEpoch) return;
            java.util.List<opensuite.ui.api.HttpRecord> batch = null;
            PendingAppend item;
            while ((item = pendingAppends.poll()) != null) {
                if (item.epoch() != curEpoch) continue;
                if (batch == null) batch = new java.util.ArrayList<>();
                batch.add(item.record());
            }
            if (batch != null && !batch.isEmpty() && historyEpoch.get() == curEpoch) {
                synchronized (records) { records.addAll(batch); }
                fireHistoryAppended(java.util.Collections.unmodifiableList(batch));
            }
            if (!pendingAppends.isEmpty() && historyEpoch.get() == appliedEpoch) {
                scheduleDrain();
            }
        }

        private void fireHistoryAppended(java.util.List<opensuite.ui.api.HttpRecord> batch) {
            if (!historyAppendListeners.isEmpty()) {
                for (var l : historyAppendListeners) l.accept(batch);
            } else {
                fireHistoryChanged();
            }
        }

        public void clearHistory() {
            long ep = historyEpoch.incrementAndGet();
            appliedEpoch = ep;
            pendingAppends.clear();
            synchronized (records) { records.clear(); }
            fireHistoryChanged();
        }

        public HistoryPanel(SuiteContext ctx, ProxyServer server) {
            super(new BorderLayout());
            this.ctx = ctx;
            this.filter.scope = ctx.scope();
            this.reqView = new MessageEditor(ctx, MessageEditor.REQUEST, false);
            this.respView = new MessageEditor(ctx, MessageEditor.RESPONSE, false);
            this.pair = new opensuite.ui.MessagePair(reqView, respView);
            this.view = new ProxyHistoryView(new DesktopProxyHost(), pair);
            this.table = view.table();
            add(view, BorderLayout.CENTER);

            server.setObserver(new ProxyServer.Observer() {
                public void exchangeLogged(LogEntry entry) {
                    enqueueExchange(entry);
                }
                public void statusChanged(String text) {}
            });
            ctx.store().addListener(new MessageStore.Listener() {
                @Override public void entryAdded(LogEntry e) {}
                @Override public void entryUpdated(LogEntry e) {}
                @Override public void reloaded(java.util.List<LogEntry> all) {
                    long ep = historyEpoch.incrementAndGet();
                    pendingAppends.clear();
                    java.util.List<opensuite.ui.api.HttpRecord> rebuilt = new java.util.ArrayList<>();
                    for (LogEntry e : all) {
                        if ("proxy".equals(e.tool())) rebuilt.add(new LogEntryRecord(e));
                    }
                    Runnable applyReload = () -> {
                        if (historyEpoch.get() != ep) return;
                        appliedEpoch = ep;
                        synchronized (records) {
                            records.clear();
                            records.addAll(rebuilt);
                        }
                        fireHistoryChanged();
                        if (!pendingAppends.isEmpty()) scheduleDrain();
                    };
                    if (SwingUtilities.isEventDispatchThread()) applyReload.run();
                    else SwingUtilities.invokeLater(applyReload);
                }
            });
            ctx.addScopeListener(() -> {
                Runnable refilter = () -> {
                    filter.scope = ctx.scope();
                    view.filterSpec().copyFrom(FilterDialog.toSpec(filter));
                    fireScopeChanged();
                };
                if (SwingUtilities.isEventDispatchThread()) refilter.run();
                else SwingUtilities.invokeLater(refilter);
            });
            applyFilter();
        }

        void applyFilter() {
            view.filterSpec().copyFrom(FilterDialog.toSpec(filter));
            view.applyFilter();
        }

        private void fireHistoryChanged() {
            for (Runnable r : historyListeners) r.run();
        }

        private void fireScopeChanged() {
            for (Runnable r : scopeListeners) r.run();
        }

        private final class DesktopProxyHost implements opensuite.ui.api.ProxyHost {
            @Override public opensuite.ui.api.SettingsHost settingsHost() { return ctx; }
            @Override public opensuite.ui.api.EditorHost editorHost() { return opensuite.ui.MessageEditor.desktopHost(ctx); }
            @Override public java.util.List<opensuite.ui.api.HttpRecord> history() {
                synchronized (records) { return java.util.List.copyOf(records); }
            }
            @Override public void onHistoryChanged(Runnable l) { if (l != null) historyListeners.add(l); }
            @Override public void onHistoryRecordsAdded(java.util.function.Consumer<java.util.List<opensuite.ui.api.HttpRecord>> l) {
                if (l != null) historyAppendListeners.add(l);
            }
            @Override public boolean isInScope(opensuite.ui.api.HttpRecord item) {
                opensuite.core.Scope s = filter.scope != null ? filter.scope : ctx.scope();
                if (s == null || item == null) return false;
                if (item instanceof LogEntryRecord lr) return s.isInScope(lr.entry());
                return s.isInScope(item.service(), item.path());
            }
            @Override public boolean hasScope() { return ctx.scope() != null && !ctx.scope().isEmpty(); }
            @Override public void onScopeChanged(Runnable l) { if (l != null) scopeListeners.add(l); }
            @Override public boolean showOutOfScopeBanner() {
                return ctx != null && !ctx.scope().isEmpty() && !ProjectOptions.logOutOfScope(ctx.settings());
            }
            @Override public void reenableOutOfScopeLogging() {
                ctx.settings().setBool(ProjectOptions.LOG_OUT_OF_SCOPE, true);
            }
            @Override public boolean canMutateScope() { return true; }
            @Override public void includeInScope(java.util.List<opensuite.ui.api.HttpRecord> items) {
                for (var item : items) {
                    String p = item.request() == null ? "/" : item.request().path();
                    ctx.scope().includeUrl(item.service(), p, false);
                }
                ctx.scopeChanged();
            }
            @Override public void removeFromScope(opensuite.ui.api.HttpRecord item) {
                String p = item.request() == null ? "/" : item.request().path();
                ctx.scope().removeUrl(item.service(), p, false);
                ctx.scopeChanged();
            }
            @Override public void sendToRepeater(opensuite.ui.api.HttpRecord item) {
                if (item == null || item.request() == null) return;
                ctx.sendTo("repeater", item.service(), item.request().copy(),
                        item.response() == null ? null : item.response().copy(), null);
            }
            @Override public java.util.List<String> extraSendSinks() {
                java.util.List<String> out = new java.util.ArrayList<>();
                java.util.List<String> sinks = ctx.sinkNames();
                for (String t : java.util.List.of("intruder", "repeater", "comparer", "decoder")) {
                    if (sinks.contains(t)) out.add(t);
                }
                return out;
            }
            @Override public boolean sinkTakesSingleItem(String sink) { return ctx.sinkTakesSingleItem(sink); }
            @Override public void sendToSink(String sink, java.util.List<opensuite.ui.api.HttpRecord> items, boolean reqOnly, boolean respOnly) {
                for (var item : items) {
                    HttpMessage req = respOnly || item.request() == null ? null : item.request().copy();
                    HttpMessage resp = reqOnly || item.response() == null ? null : item.response().copy();
                    ctx.sendTo(sink, item.service(), req, resp, null);
                }
            }
            @Override public boolean canScan() { return ctx.hasSink("scanner"); }
            @Override public void scan(java.util.List<opensuite.ui.api.HttpRecord> items, boolean active) {
                if (!ctx.hasSink("scanner")) {
                    ctx.alert("proxy", "The scanner is not available in this window");
                    return;
                }
                for (var item : items) {
                    if (item.request() == null) continue;
                    ctx.sendTo("scanner", item.service(), item.request().copy(),
                            item.response() == null ? null : item.response().copy(), active ? "active" : "passive");
                }
            }
            @Override public boolean canRecordIssues() { return true; }
            @Override public void createIssue(Component anchor, opensuite.ui.api.HttpRecord e) {
                opensuite.ui.ManualIssue.record(anchor, ctx, e.service(), e.request(), e.response());
            }
            @Override public void addToExistingIssue(Component anchor, opensuite.ui.api.HttpRecord e) {
                opensuite.ui.ManualIssue.attach(anchor, ctx, e.service(), e.request(), e.response(), true, null);
            }
            @Override public boolean canOpenInBrowser() { return true; }
            @Override public void openResponseInBrowser(Component anchor, opensuite.ui.api.HttpRecord item) {
                opensuite.ui.MessageActions.openResponseInBrowser(anchor, ctx, item.service(), item.request(), item.response());
            }
            @Override public void openRequestInBrowser(Component anchor, opensuite.ui.api.HttpRecord item) {
                try { java.awt.Desktop.getDesktop().browse(java.net.URI.create(item.url())); }
                catch (Exception ex) {
                    opensuite.ui.HttpClipboard.clip(item.url());
                    JOptionPane.showMessageDialog(anchor, "Could not open a browser. The URL has been copied to the clipboard.", "Open in browser", JOptionPane.INFORMATION_MESSAGE);
                }
            }
            @Override public boolean canMutateAnnotations() { return true; }
            @Override public void setNotes(opensuite.ui.api.HttpRecord item, String notes) {
                if (item instanceof LogEntryRecord lr) lr.entry().setNotes(notes);
                fireHistoryChanged();
            }
            @Override public void setHighlight(java.util.List<opensuite.ui.api.HttpRecord> items, String color) {
                for (var item : items) if (item instanceof LogEntryRecord lr) lr.entry().setHighlight(color);
                fireHistoryChanged();
            }
            @Override public boolean canMutateHistory() { return true; }
            @Override public void removeItems(java.util.List<opensuite.ui.api.HttpRecord> items) {
                synchronized (records) { records.removeAll(items); }
                fireHistoryChanged();
            }
            @Override public void clearHistory() {
                HistoryPanel.this.clearHistory();
            }
            @Override public boolean canSaveItems() { return true; }
            @Override public void saveItems(Component anchor, java.util.List<opensuite.ui.api.HttpRecord> items) {
                java.util.List<LogEntry> entries = new java.util.ArrayList<>();
                for (var r : items) if (r instanceof LogEntryRecord lr) entries.add(lr.entry());
                if (entries.size() == 1) {
                    LogEntry e = entries.get(0);
                    JFileChooser fc = new opensuite.ui.FileChooser();
                    fc.setSelectedFile(new java.io.File("item-" + e.number() + ".txt"));
                    if (fc.showSaveDialog(anchor) != JFileChooser.APPROVE_OPTION) return;
                    try (java.io.FileOutputStream out = new java.io.FileOutputStream(fc.getSelectedFile())) {
                        if (e.request() != null) out.write(e.request().raw());
                        out.write("\n\n".getBytes());
                        if (e.response() != null) out.write(e.response().raw());
                    } catch (java.io.IOException ex) {
                        JOptionPane.showMessageDialog(anchor, "Could not save: " + ex.getMessage());
                    }
                } else if (!entries.isEmpty()) {
                    opensuite.report.Export.saveItemsDialog(anchor, entries);
                }
            }
            @Override public boolean canAddToSiteMap() { return true; }
            @Override public void addToSiteMap(java.util.List<opensuite.ui.api.HttpRecord> items) {
                for (var r : items) if (r instanceof LogEntryRecord lr) ctx.siteMapChanged(lr.entry());
            }
            @Override public boolean canOpenNewHistoryWindow() { return true; }
            @Override public void openNewHistoryWindow(Component anchor) {
                JFrame f = new JFrame("Proxy history");
                HttpRecordTableModel copyModel = new HttpRecordTableModel();
                copyModel.setRecords(history());
                JTable t = new JTable(copyModel);
                Ui.styleTable(t);
                f.setContentPane(Ui.scroll(t));
                f.setSize(1000, 600);
                f.setLocationRelativeTo(anchor);
                f.setVisible(true);
            }
            @Override public boolean canOpenDocs() { return true; }
            @Override public void openDocs(Component anchor) { opensuite.ui.Unbuilt.openProject(anchor); }
            @Override public boolean canScriptFilter() { return true; }
            @Override public boolean matchesScriptFilter(String script, opensuite.ui.api.HttpRecord record) {
                filter.script = script;
                return record instanceof LogEntryRecord lr && filter.test(lr.entry());
            }
            @Override public String filterScriptSignature() { return opensuite.script.ScriptKind.FILTER.signature; }
            @Override public boolean filterCompilerAvailable() { return opensuite.script.ScriptCompiler.shared().available(); }
            @Override public java.util.List<String> compileFilterScript(String script) {
                opensuite.script.Compiled<opensuite.script.FilterFn> c =
                        opensuite.script.ScriptCompiler.shared().compileFilter(script);
                if (!c.ok()) return c.errors();
                filter.script = script;
                filter.scriptFn = c.fn();
                return java.util.List.of();
            }
            @Override public java.util.Map<String, String> filterLibraryScripts() {
                return new opensuite.script.ScriptLibrary(
                        opensuite.script.ScriptKind.FILTER.dir(opensuite.script.ScriptKind.root())).scripts();
            }
            @Override public String convertFilterToScript(opensuite.ui.api.HistoryFilterSpec spec) {
                HistoryFilter tmp = new HistoryFilter();
                FilterDialog.fromSpec(spec, tmp);
                return tmp.toScript();
            }
            @Override public void onFilterApplied(opensuite.ui.api.HistoryFilterSpec spec) {
                FilterDialog.fromSpec(spec, filter);
            }
            @Override public boolean canCustomColumns() { return true; }
            @Override public JPopupMenu decorateTableLayoutMenu(JTable t, JPopupMenu menu) {
                return opensuite.ui.TableLayoutMenu.build(t, rows());
            }
            @Override public KeyStroke hotkeyFor(String label, String fallback) {
                String bound = opensuite.ui.Hotkeys.bindingOf(ctx.settings(), label);
                return opensuite.ui.Hotkeys.keyStroke(bound.isEmpty() && fallback != null
                        && opensuite.ui.Hotkeys.bound(ctx.settings(), fallback) == null ? fallback : bound);
            }
            @Override public void installTableHotkeys(JTable t, java.util.function.Supplier<JPopupMenu> menu) {
                t.putClientProperty(opensuite.ui.Hotkeys.MENU, menu);
            }
            @Override public JMenu extensionMenu(Component anchor, java.util.List<opensuite.ui.api.HttpRecord> selected) {
                java.util.List<LogEntry> sel = new java.util.ArrayList<>();
                for (var r : selected) if (r instanceof LogEntryRecord lr) sel.add(lr.entry());
                return opensuite.ui.ExtensionMenus.menu(ctx,
                        opensuite.core.ExtensionHooks.MenuContext.ofItems("proxy", sel));
            }
            @Override public JMenu engagementMenu(Component anchor, opensuite.ui.api.HttpRecord item) {
                JMenu eng = new JMenu("Engagement tools");
                eng.setFont(Ui.PLAIN);
                for (String t : ctx.sinkNames()) {
                    if (!opensuite.ui.Engagement.isEngagement(t)) continue;
                    JMenuItem mi = new JMenuItem(opensuite.ui.Engagement.label(t));
                    mi.setFont(Ui.PLAIN);
                    mi.addActionListener(e -> ctx.sendTo(t, item.service(),
                            item.request() == null ? null : item.request().copy(),
                            item.response() == null ? null : item.response().copy(), null));
                    eng.add(mi);
                }
                JMenuItem sched = new JMenuItem("Schedule task");
                sched.setFont(Ui.PLAIN);
                sched.addActionListener(e -> JOptionPane.showMessageDialog(anchor,
                        "Scheduled tasks are configured under Settings > Tasks > Schedule tasks.",
                        "Schedule task", JOptionPane.INFORMATION_MESSAGE));
                eng.add(sched);
                return eng;
            }
            @Override public boolean isEngagementSink(String sink) { return opensuite.ui.Engagement.isEngagement(sink); }
            @Override public String engagementLabel(String sink) { return opensuite.ui.Engagement.label(sink); }
        }
    }

    // ---------------- options tab ----------------

    static class OptionsPanel extends JPanel {

        /** A tick box kept in the settings under {@code key} and applied to the proxy now and on every change. */
        private static JCheckBox option(opensuite.core.Settings s, String key, boolean def, String text, java.util.function.Consumer<Boolean> apply) {
            JCheckBox box = SettingsPage.check(s, "proxy.opt." + key, def, text);
            apply.accept(box.isSelected());
            box.addItemListener(e -> apply.accept(box.isSelected()));
            return box;
        }

        /** 5px more under a block that ends in tick boxes below a table. */
        private static JComponent tail() {
            JPanel p = new JPanel(null);
            p.setOpaque(false);
            p.setPreferredSize(new Dimension(1, 0));
            return p;
        }

        OptionsPanel(SuiteContext ctx, ProxyServer server) {
            super(new BorderLayout());
            opensuite.core.Settings s = ctx.settings();
            SettingsPage page = new SettingsPage();
            page.setMinWidth(969);

            page.block("Proxy listeners", SettingsPage.Kind.PROJECT,
                    "A listener is an address and port where the Proxy accepts requests from your browser. Set your browser to use one of them as its proxy server.",
                    null, new ListenersPanel(ctx, server));

            // The two chains, each with its own switch. The chain itself is evaluated by ProxyRule.
            JCheckBox interceptReq = option(s, "interceptRequests", true, "Intercept requests based on the following rules:", v -> server.interceptRequests = v);
            page.block("Request interception rules", SettingsPage.Kind.PROJECT,
                    "Which requests are held in the Intercept tab, so that you can read and edit them before they are sent on.",
                    null,
                    new InterceptRulesPanel(server, false, interceptReq),
                    Sections.gap(5),
                    option(s, "fixNewlines", false, "Automatically fix missing or superfluous new lines at end of request", v -> server.fixRequestNewlines = v),
                    option(s, "clRequests", true, "Automatically update Content-Length header when the request is edited", v -> server.updateContentLengthRequests = v),
                    tail());

            JCheckBox interceptResp = option(s, "interceptResponses", false, "Intercept responses based on the following rules:", v -> server.interceptResponses = v);
            page.block("Response interception rules", SettingsPage.Kind.PROJECT,
                    "Which responses are held in the Intercept tab, so that you can read and edit them before they reach the browser.",
                    null,
                    new InterceptRulesPanel(server, true, interceptResp),
                    Sections.gap(5),
                    option(s, "clResponses", true, "Automatically update Content-Length header when the response is edited", v -> server.updateContentLengthResponses = v),
                    tail());

            WebSocketConnection.inScope = host -> {
                if (host == null || host.isBlank()) return false;
                try {
                    for (boolean secure : new boolean[]{ true, false })
                        if (ctx.scope().isInScope(new opensuite.core.HttpService(host, secure ? 443 : 80, secure), "/")) return true;
                } catch (RuntimeException ignored) { }
                return false;
            };
            page.block("WebSocket interception rules", SettingsPage.Kind.PROJECT,
                    "Which WebSocket messages are held in the Intercept tab, so that you can read and edit them before they are passed on.",
                    null,
                    option(s, "wsClientToServer", true, "Intercept client-to-server messages", v -> WebSocketConnection.interceptClientToServer = v),
                    option(s, "wsServerToClient", true, "Intercept server-to-client messages", v -> WebSocketConnection.interceptServerToClient = v),
                    option(s, "wsInScopeOnly", false, "Only intercept in-scope messages", v -> WebSocketConnection.interceptInScopeOnly = v));

            JCheckBox highlight = option(s, "highlightUnhidden", false, "Prominently highlight unhidden fields", v -> server.highlightUnhidden = v);
            JCheckBox unhide = option(s, "unhide", false, "Unhide hidden form fields", v -> { server.unhideHiddenFields = v; highlight.setEnabled(v); });
            highlight.setEnabled(unhide.isSelected());
            JCheckBox stripSec = option(s, "stripSecurityHeaders", false, "Strip CSP and other selected security headers from browser responses",
                    v -> server.stripSecurityHeaders = v);
            stripSec.addActionListener(e -> ctx.alert("proxy", stripSec.isSelected()
                    ? "stripping response security headers for the browser; the scanner still audits the server's original response"
                    : "no longer stripping response security headers"));
            page.block("Response modification rules", SettingsPage.Kind.PROJECT,
                    "Changes the Proxy makes to responses by itself, before they reach the browser.",
                    null,
                    unhide,
                    OptionsPage.indent(highlight, 19),
                    option(s, "enableDisabled", false, "Enable disabled form fields", v -> server.enableDisabledFields = v),
                    option(s, "removeLimits", false, "Remove input field length limits", v -> server.removeLengthLimits = v),
                    option(s, "removeJsValidation", false, "Remove JavaScript form validation", v -> server.removeJsValidation = v),
                    option(s, "removeAllJs", false, "Remove all JavaScript", v -> server.removeAllJavaScript = v),
                    option(s, "removeObjects", false, "Remove <object> tags", v -> server.removeObjectTags = v),
                    option(s, "httpsToHttp", false, "Convert HTTPS links to HTTP", v -> server.httpsLinksToHttp = v),
                    option(s, "removeSecure", false, "Remove secure flag from cookies", v -> server.removeSecureFlag = v),
                    stripSec,
                    Sections.text("Stripping security headers allows an injected payload to execute in the browser, so that you can build and demonstrate a working "
                            + "proof of concept. Only the response delivered to the browser is affected; the scanner always audits the server's original response."));

            page.block("HTTP match and replace rules", SettingsPage.Kind.PROJECT,
                    "Rules that find parts of the requests and responses going through the Proxy and replace them.",
                    null, MatchReplacePanel.block(server, false));

            page.block("WebSocket match and replace rules", SettingsPage.Kind.PROJECT,
                    "Rules that find parts of the WebSocket messages going through the Proxy and replace them.",
                    null, MatchReplacePanel.block(server, true));

            page.block("TLS pass through", SettingsPage.Kind.PROJECT,
                    "For the web servers listed here, the Proxy hands the TLS connection on untouched. It cannot read that traffic, so none of it appears in the Intercept tab or the history.",
                    null, new TlsPassThroughPanel(ctx));

            // What happens to out-of-scope history when something is added to the target scope.
            JRadioButton[] onScope = SettingsPage.radios(s, ProjectOptions.OUT_OF_SCOPE_CHOICE, "ask", new String[]{ "stop", "ask", "keep" },
                    "Stop logging out-of-scope items", "Ask the user what to do", "Do nothing");
            page.block("Proxy history logging", SettingsPage.Kind.PROJECT,
                    "When you add a target to the scope, Axiom Suite can stop sending out-of-scope items to the history and the other tools from then on. Choose whether it does.",
                    () -> { s.set(ProjectOptions.OUT_OF_SCOPE_CHOICE, "ask"); onScope[1].setSelected(true); },
                    onScope[0], onScope[1], onScope[2]);

            JRadioButton[] listenerStartup = SettingsPage.radios(s, LISTENER_STARTUP, "auto", new String[]{ "auto", "inert" },
                    "Start configured listeners when a project opens",
                    "Start inert (do not bind listeners until started manually)");
            page.block("Default Proxy listener startup", SettingsPage.Kind.USER,
                    "Whether proxy listeners bind automatically once a project is selected or opened, or wait until you start them.",
                    () -> { s.set(LISTENER_STARTUP, "auto"); listenerStartup[0].setSelected(true); },
                    listenerStartup[0], listenerStartup[1]);

            JRadioButton[] startup = SettingsPage.radios(s, INTERCEPT_STARTUP, "never", new String[]{ "always", "never", "restore" },
                    "Always enable", "Always disable", "Restore setting from when Axiom Suite was last closed");
            page.block("Default Proxy interception state", SettingsPage.Kind.USER,
                    "Whether interception is on when Axiom Suite starts.",
                    () -> { s.set(INTERCEPT_STARTUP, "never"); startup[1].setSelected(true); },
                    Sections.caption("Enable interception at startup:"),
                    startup[0], startup[1], startup[2]);

            // "Don't send items ... if out of scope" is the one switch the scope prompt also sets.
            JCheckBox notOutOfScope = Ui.check("Don't send items to Proxy history or live tasks, if out of scope", !ProjectOptions.logOutOfScope(s));
            notOutOfScope.addActionListener(e -> s.setBool(ProjectOptions.LOG_OUT_OF_SCOPE, !notOutOfScope.isSelected()));
            s.addListener(key -> {
                if (ProjectOptions.LOG_OUT_OF_SCOPE.equals(key))
                    SwingUtilities.invokeLater(() -> notOutOfScope.setSelected(!ProjectOptions.logOutOfScope(s)));
            });
            JCheckBox unpack = SettingsPage.check(s, "http.unpackGzip", true, "Unpack gzip / deflate in responses");
            page.block("Miscellaneous", SettingsPage.Kind.PROJECT,
                    "Further details of how the Proxy behaves.",
                    null,
                    option(s, "http10", false, "Use HTTP/1.0 in requests to server", v -> server.http10 = v),
                    option(s, "http10Responses", false, "Use HTTP/1.0 in responses to client", v -> server.http10Responses = v),
                    option(s, "closeResponses", false, "Set response header \"Connection: close\"", v -> server.closeResponses = v),
                    option(s, "closeRequests", false, "Set \"Connection: close\" on incoming requests", v -> server.closeRequests = v),
                    option(s, "stripProxyHeaders", true, "Strip Proxy-* headers in incoming requests", v -> server.stripProxyHeaders = v),
                    option(s, "removeEncodings", true, "Remove unsupported encodings from Accept-Encoding headers in incoming requests", v -> server.removeUnsupportedEncodings = v),
                    option(s, "stripWsExtensions", true, "Strip Sec-WebSocket-Extensions headers in incoming requests", v -> server.stripWsExtensions = v),
                    option(s, "unpackRequests", false, "Unpack gzip / deflate in requests", v -> server.unpackRequests = v),
                    unpack,
                    option(s, "disableWebInterface", false, "Disable web interface at http://axiom and http://opensuite", v -> server.disableWebInterface = v),
                    option(s, "suppressErrors", false, "Suppress Axiom Suite error messages in browser", v -> server.suppressErrors = v),
                    option(s, "dontLog", false, "Don't send items to Proxy history or live tasks", v -> server.dontLog = v),
                    notOutOfScope);

            add(page, BorderLayout.CENTER);
        }
    }

    /** Settings > Tools > Proxy > Default Proxy interception state. */
    static final String INTERCEPT_STARTUP = "proxy.intercept.startup", INTERCEPT_LAST = "proxy.intercept.last";

    /** Whether interception starts switched on, by that setting. */
    static boolean interceptAtStartup(opensuite.core.Settings s) {
        return switch (s.get(INTERCEPT_STARTUP, "never")) {
            case "always" -> true;
            case "restore" -> s.getBool(INTERCEPT_LAST, false);
            default -> false;
        };
    }

    /** Select the given exchange number in the HTTP history panel. Returns true if found. */
    public boolean showExchangeInHistory(int exchangeNumber) {
        return historyPanel != null && historyPanel.selectExchange(exchangeNumber);
    }

    @Override public JMenu[] menus() { return null; }

    // small helper
    static class SimpleDoc implements javax.swing.event.DocumentListener {
        private final Runnable r;
        SimpleDoc(Runnable r) { this.r = r; }
        public void insertUpdate(javax.swing.event.DocumentEvent e)  { r.run(); }
        public void removeUpdate(javax.swing.event.DocumentEvent e)  { r.run(); }
        public void changedUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
    }
}
