package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Settings;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.HttpRecord;
import opensuite.ui.api.SettingsHost;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Canonical side-by-side / stacked / tabbed request and response editor pair,
 * decoupled from unrestricted runtime services via {@link SettingsHost} and
 * {@link HttpEditor}.
 */
public class EditorPair extends JPanel {
    protected final HttpEditor req, resp;
    private final JSplitPane split;
    private final JPanel body = new JPanel(new BorderLayout());
    private final CardLayout cards = new CardLayout();
    private final JPanel blank = new JPanel();
    private final JComponent dock;
    private final List<Runnable> modeListeners = new ArrayList<>();
    private JTabbedPane tabs;
    private SettingsHost settingsHost;
    private int currentMode;
    private int userPreferredMode;
    private int adaptiveModeOverride = -1;

    public EditorPair(SettingsHost settingsHost, HttpEditor req, HttpEditor resp) {
        this.settingsHost = settingsHost;
        this.req = req;
        this.resp = resp;
        req.setRelatedResponse(resp::message);
        setLayout(cards);
        split = WorkbenchView.pair(settingsHost == null ? null : settingsHost.settings(), req, resp);
        resp.setTitleTrailing(LayoutIcons.create(this::setUserMode));
        resp.pairWith(req);
        body.add(split, BorderLayout.CENTER);
        dock = resp.detachDock();
        if (dock != null) body.add(dock, resp.dockSide());
        blank.setBackground(Theme.CONTENT);
        Theme.bind(blank, () -> blank.setBackground(Theme.CONTENT));
        Theme.bind(this, () -> setBackground(Theme.BG));
        add(blank, "blank");
        add(body, "pair");
        cards.show(this, "blank");
        body.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentResized(java.awt.event.ComponentEvent e) {
                adaptDockWidth();
            }
        });
    }

    /** Temporarily clamps the Inspector flyout width in narrow side-by-side containers so toolbars stay unclipped. */
    public void adaptDockWidth() {
        int bw = body.getWidth();
        if (bw <= 0 || currentMode != 0) {
            resp.setAdaptiveDockMaxWidth(0);
            return;
        }
        if (bw < 1040) {
            int maxDock = Math.max(228, Math.min(255, bw - 650));
            resp.setAdaptiveDockMaxWidth(maxDock);
        } else {
            resp.setAdaptiveDockMaxWidth(0);
        }
    }

    /** The colour of the pane while nothing is shown in it. */
    public void setBlankBackground(Color c) { blank.setBackground(c); }

    public HttpEditor request() { return req; }
    public HttpEditor response() { return resp; }
    public JSplitPane splitPane() { return split; }
    public JComponent dockComponent() { return dock; }

    protected void updateSettingsHost(SettingsHost host) {
        this.settingsHost = host;
    }

    /** Show immutable copies of a request/response exchange from any transport source. */
    public void show(HttpService service, HttpMessage request, HttpMessage response, String responseNote) {
        if (request == null && response == null) {
            clear();
            return;
        }
        req.setNote(null);
        req.setMessage(service, request == null ? new HttpMessage(new byte[0]) : request.copy());
        resp.setMessage(service, response == null ? new HttpMessage(new byte[0]) : response.copy(), request);
        resp.setNote(responseNote);
        setBlank(false);
    }

    /** Show an immutable {@link HttpExchange} while preserving completeness metadata cleanly. */
    public void show(HttpExchange exchange) {
        if (exchange == null) {
            clear();
            return;
        }
        HttpService svc = HttpService.parse(exchange.origin());
        HttpMessage requestMsg = new HttpMessage(Bytes.bytes(exchange.requestWire()));
        String rw = exchange.responseWire();
        HttpMessage responseMsg = (rw == null || rw.isEmpty()) ? null : new HttpMessage(Bytes.bytes(rw));
        String note = null;
        if (!exchange.complete() && exchange.reasonPhrase() != null && !exchange.reasonPhrase().isEmpty()) {
            note = "Incomplete exchange: " + exchange.reasonPhrase();
        }
        show(svc, requestMsg, responseMsg, note);
    }

    /** Show an {@link HttpRecord} preserving exact retained wire bytes and completeness note. */
    public void show(HttpRecord record) {
        if (record == null) {
            clear();
            return;
        }
        show(record.service(), record.request(), record.response(), record.bodyNote());
    }

    public int mode() { return currentMode; }

    public int userPreferredMode() { return userPreferredMode; }

    /** Applies a transient responsive orientation override (-1 restores {@link #userPreferredMode()}). */
    public void setAdaptiveModeOverride(int modeOrNegative) {
        int next = modeOrNegative < 0 ? userPreferredMode : modeOrNegative;
        this.adaptiveModeOverride = modeOrNegative;
        if (next != currentMode) {
            applyModeInternal(next, false);
        }
    }

    private void setUserMode(int mode) {
        this.userPreferredMode = mode;
        this.adaptiveModeOverride = -1;
        applyModeInternal(mode, true);
    }

    public void addModeListener(Runnable listener) {
        if (listener != null) modeListeners.add(listener);
    }

    /** Clear both panes and return the pair to its blank state without retaining old wire bytes. */
    public void clear() {
        req.setNote(null);
        resp.setNote(null);
        req.setMessage(null, new HttpMessage(new byte[0]));
        resp.setMessage(null, new HttpMessage(new byte[0]), null);
        setBlank(true);
    }

    public void setBlank(boolean blank) { cards.show(this, blank ? "blank" : "pair"); }

    /** 0 side by side, 1 stacked, 2 one at a time. */
    public void setMode(int mode) {
        setUserMode(mode);
    }

    private void applyModeInternal(int mode, boolean notify) {
        currentMode = mode;
        if (tabs != null) { body.remove(tabs); tabs.removeAll(); tabs = null; }
        if (mode == 2) {
            body.remove(split);
            split.setLeftComponent(null);
            split.setRightComponent(null);
            tabs = new JTabbedPane();
            tabs.setFont(Ui.PLAIN);
            tabs.addTab("Request", req);
            tabs.addTab("Response", resp);
            body.add(tabs, BorderLayout.CENTER);
        } else {
            split.setOrientation(mode == 0 ? JSplitPane.HORIZONTAL_SPLIT : JSplitPane.VERTICAL_SPLIT);
            split.setLeftComponent(req);
            split.setRightComponent(resp);
            if (split.getParent() != body) body.add(split, BorderLayout.CENTER);
            body.revalidate();
            if (body.getWidth() > 0 && body.getHeight() > 0) body.doLayout();
            Settings settings = settingsHost != null ? settingsHost.settings() : req.hostSettings();
            if (mode == 0) {
                double ratio = WorkspaceLayout.readMessagePairRatio(settings);
                split.setResizeWeight(ratio);
                if (split.getWidth() > 0) {
                    split.setDividerLocation(ratio);
                    split.doLayout();
                } else {
                    Ui.balance(split, ratio);
                }
            } else {
                split.setResizeWeight(0.45);
                if (split.getHeight() > 0) {
                    split.setDividerLocation(0.45);
                    split.doLayout();
                } else {
                    Ui.balance(split, 0.45);
                }
            }
        }
        body.revalidate();
        body.repaint();
        adaptDockWidth();
        if (notify) {
            for (Runnable r : modeListeners) r.run();
        }
    }
}
