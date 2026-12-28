package opensuite.ui;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.ui.api.Capability;
import opensuite.ui.api.HttpExchange;
import opensuite.ui.api.RepeaterHost;

import javax.swing.*;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntConsumer;

/**
 * Canonical service-independent Repeater tab shared by desktop preview, full desktop,
 * and restricted laboratory modes.
 *
 * <p>Preserves stable identities for tab, request revision, originating HTTP exchange,
 * session/project epoch, and asynchronous send operation. Responses are accepted only
 * when all correlation fields match the active in-flight operation.
 */
public class RepeaterTabView extends JPanel {

    private static final AtomicLong TAB_SEQ = new AtomicLong(0);
    private static final AtomicLong OP_SEQ = new AtomicLong(0);

    /** Immutable per-tab send history snapshot (defensive copies; separate from live drafts). */
    public record HistoryEntry(
            long revisionId,
            String originatingExchangeId,
            HttpService service,
            byte[] requestBytes,
            HttpMessage response,
            String statusText,
            String sizeText,
            String protocol) implements java.io.Serializable {
        public HistoryEntry {
            if (response != null && !response.isReadOnly()) response = response.copy().freeze();
            requestBytes = requestBytes == null ? new byte[0] : requestBytes.clone();
            statusText = statusText == null ? "" : statusText;
            sizeText = sizeText == null ? "" : sizeText;
            protocol = protocol == null ? "HTTP/1" : protocol;
        }
        @Override public byte[] requestBytes() { return requestBytes.clone(); }
        public boolean matchesRequest(HttpService target, byte[] request) {
            return service != null && service.equals(target) && java.util.Arrays.equals(requestBytes, request);
        }
        public int retainedBytes() {
            return requestBytes.length + (response == null ? 0 : response.length());
        }
    }

    /** Downward chevron rendered on the joined Send dropdown button for grouped desktop tabs. */
    public static final class SendArrowMark implements Icon {
        @Override public int getIconWidth() { return 10; }
        @Override public int getIconHeight() { return 6; }
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
            g2.setColor(c.isEnabled() ? Theme.ON_ACCENT : Theme.DISABLED_TEXT);
            g2.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            java.awt.geom.Path2D.Float p = new java.awt.geom.Path2D.Float();
            p.moveTo(x + 1, y + 1);
            p.lineTo(x + 5, y + 5);
            p.lineTo(x + 9, y + 1);
            g2.draw(p);
            g2.dispose();
        }
    }

    protected final RepeaterHost host;
    protected final HttpEditor reqEditor;
    protected final HttpEditor respEditor;
    protected final EditorPair pair;

    protected final JTextField hostField;
    protected final JTextField portField;
    protected final JCheckBox sslBox;

    protected final JButton sendButton = Ui.primaryButton("Send", "Send the request");
    protected final JButton sendArrowButton = Ui.primaryButton("", "Group send options");
    protected final JButton cancelButton = Ui.button("Cancel");
    protected final JButton gearButton;
    protected final SplitButton prevButton = new SplitButton(false, "Previous request and response in this tab");
    protected final SplitButton nextButton = new SplitButton(true, "Next request and response in this tab");
    protected final JLabel histLabel = Ui.label("");
    protected final JLabel targetLabel = Ui.bold("");
    protected final JButton pencilButton;
    protected final JLabel versionChip = new JLabel("HTTP/1");
    protected final JButton helpButton;
    protected final JLabel statusLabel = Ui.label("Ready");
    protected final JLabel lengthLabel = Ui.label("");

    /** Inline bounded method/path selectors shown only when raw wire editing is disallowed. */
    protected final JComboBox<String> methodCombo;
    protected final JComboBox<String> pathCombo;
    private boolean adjustingBounded;

    private final JComponent versionBar = new JComponent() {
        @Override public Dimension getPreferredSize() { return new Dimension(1, Ui.tall(23)); }
        @Override protected void paintComponent(Graphics g) { g.setColor(Theme.BORDER); g.fillRect(0, 0, 1, getHeight()); }
    };
    private final Component versionGap = Box.createHorizontalStrut(11);
    private final Component versionGap2 = Box.createHorizontalStrut(10);
    private final Component tailGap = Box.createHorizontalStrut(1);

    private final String tabId = "rep-tab-" + TAB_SEQ.incrementAndGet();
    private long revisionId = 1L;
    private long activeOperationId;
    private long boundSessionEpoch;
    private String originatingExchangeId;
    private String activeProtocol;
    private boolean closed;
    private boolean programmaticLoad;
    private RepeaterHost.CancelHandle activeCancel;

    private final List<HistoryEntry> history = new ArrayList<>();
    private int historyPos = -1;
    private IntConsumer onRetainedBytesChanged = delta -> {};
    private Runnable onHistoryBudgetCheck = () -> {};

    public RepeaterTabView(RepeaterHost host, HttpService initialService, HttpMessage initialRequest) {
        this(host, initialService, initialRequest, null, null, null);
    }

    protected RepeaterTabView(RepeaterHost host, HttpService initialService, HttpMessage initialRequest,
                              EditorPair customPair, String initialMethod, String initialPath) {
        super(new BorderLayout());
        this.host = Objects.requireNonNull(host, "host");
        this.boundSessionEpoch = host.sessionEpoch();
        this.activeProtocol = host.defaultProtocolLabel();

        HttpService effectiveSvc = initialService != null ? initialService
                : (host.fixedTarget() != null ? host.fixedTarget() : new HttpService("", 80, false));
        boolean rawEditable = host.canEditRawRequest();
        if (customPair != null) {
            this.pair = customPair;
            this.reqEditor = customPair.request();
            this.respEditor = customPair.response();
        } else {
            this.reqEditor = new HttpEditor(host.editorHost(), HttpEditor.REQUEST, rawEditable);
            this.respEditor = new HttpEditor(host.editorHost(), HttpEditor.RESPONSE, false);
            this.pair = new EditorPair(host.settingsHost(), reqEditor, respEditor);
        }

        for (HttpEditor ed : new HttpEditor[]{ reqEditor, respEditor }) {
            ed.setToolDocs("Repeater");
            if (host.canSaveHistory()) ed.setHistorySaver(this::saveEntireHistory);
        }
        if (host.canEditTarget()) {
            reqEditor.setTargetSetter(this::applyTarget);
        }

        hostField = Ui.field(effectiveSvc.host());
        portField = Ui.shortField(String.valueOf(effectiveSvc.port()));
        sslBox = Ui.check("SSL", effectiveSvc.secure());

        boolean boundedMode = !rawEditable && !host.allowedMethods().isEmpty() && !host.allowedPaths().isEmpty();
        if (boundedMode) {
            methodCombo = Ui.combo(host.allowedMethods().toArray(String[]::new));
            // Request targets must never undergo sentence-case normalization.
            pathCombo = new JComboBox<>(host.allowedPaths().toArray(String[]::new));
            pathCombo.setFont(Ui.PLAIN);
            if (initialMethod != null && host.allowedMethods().contains(initialMethod)) {
                methodCombo.setSelectedItem(initialMethod);
            }
            if (initialPath != null && host.allowedPaths().contains(initialPath)) {
                pathCombo.setSelectedItem(initialPath);
            }
            methodCombo.addActionListener(e -> { if (!adjustingBounded) composeFromBoundedControls(); });
            pathCombo.addActionListener(e -> { if (!adjustingBounded) composeFromBoundedControls(); });
        } else {
            methodCombo = null;
            pathCombo = null;
        }

        HttpMessage seedReq = initialRequest;
        if (seedReq == null && boundedMode) {
            seedReq = new HttpMessage(host.composeBoundedRequest(
                    String.valueOf(methodCombo.getSelectedItem()),
                    String.valueOf(pathCombo.getSelectedItem())));
        } else if (seedReq == null) {
            seedReq = new HttpMessage(new byte[0]);
        }

        programmaticLoad = true;
        try {
            reqEditor.setMessage(effectiveSvc, seedReq.copy());
            respEditor.setMessage(effectiveSvc, new HttpMessage(new byte[0]), seedReq);
        } finally {
            programmaticLoad = false;
        }

        reqEditor.setChangeListener(this::onDraftEdited);
        host.installTabHotkeys(this, this::onSendAction);

        // ---- Canonical top toolbar ----
        cancelButton.setEnabled(false);
        prevButton.setEnabled(false);
        nextButton.setEnabled(false);
        prevButton.onAction(() -> navigate(-1));
        nextButton.onAction(() -> navigate(1));
        prevButton.onMenu(() -> showHistoryMenu(prevButton, -1));
        nextButton.onMenu(() -> showHistoryMenu(nextButton, 1));

        gearButton = new JButton(Glyphs.gear(17, host.canConfigureTabSettings() ? Theme.TEXT : Theme.DISABLED_TEXT));
        gearButton.setToolTipText(host.canConfigureTabSettings()
                ? "Repeater settings for this tab" : host.unavailableReason());
        gearButton.setFocusable(false);
        gearButton.setMargin(new Insets(0, 0, 0, 0));
        gearButton.setBorder(Ui.pad(0, 0, 0, 0));
        gearButton.setPreferredSize(new Dimension(Ui.tall(23), Ui.tall(23)));
        gearButton.setEnabled(host.canConfigureTabSettings());
        gearButton.addActionListener(e -> onGearAction());

        sendButton.setBorder(Ui.pad(0, 0, 0, 0));
        cancelButton.setBorder(Ui.pad(0, 0, 0, 0));
        sendButton.setPreferredSize(new Dimension(Ui.column(61, sendButton.getFont(), "Send"), Ui.tall(23)));
        sendArrowButton.setIcon(new SendArrowMark());
        sendArrowButton.setFocusable(false);
        sendArrowButton.setBorder(Ui.pad(0, 0, 0, 0));
        sendArrowButton.setPreferredSize(new Dimension(Ui.roomy(29), Ui.tall(23)));
        sendArrowButton.putClientProperty(opensuite.ui.theme.FlatButtonUI.JOINED, "left");
        sendArrowButton.addActionListener(e -> onSendArrowAction());
        sendArrowButton.setVisible(false);
        cancelButton.setPreferredSize(new Dimension(Ui.column(79, cancelButton.getFont(), "Cancel"), Ui.tall(23)));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        left.setOpaque(false);
        left.add(sendButton);
        left.add(sendArrowButton);
        left.add(Box.createHorizontalStrut(5));
        left.add(gearButton);
        left.add(Box.createHorizontalStrut(5));
        left.add(cancelButton);
        left.add(Box.createHorizontalStrut(5));
        left.add(prevButton);
        left.add(Box.createHorizontalStrut(5));
        left.add(nextButton);
        if (boundedMode) {
            left.add(Box.createHorizontalStrut(10));
            methodCombo.setPreferredSize(new Dimension(Ui.column(68, methodCombo.getFont(), "HEAD"), Ui.tall(23)));
            pathCombo.setPreferredSize(new Dimension(Ui.column(132, pathCombo.getFont(), "/oversize"), Ui.tall(23)));
            left.add(methodCombo);
            left.add(Box.createHorizontalStrut(5));
            left.add(pathCombo);
            left.add(Box.createHorizontalStrut(8));
            histLabel.setPreferredSize(new Dimension(42, Ui.tall(23)));
        } else {
            left.add(Box.createHorizontalStrut(10));
            histLabel.setPreferredSize(new Dimension(60, Ui.tall(23)));
        }
        left.add(histLabel);

        pencilButton = Glyphs.button(
                Glyphs.headerPencil(host.canEditTarget() ? Theme.TEXT : Theme.DISABLED_TEXT),
                host.canEditTarget() ? "Configure target details" : host.unavailableReason(),
                this::onConfigureTargetAction);
        pencilButton.setBorder(null);
        pencilButton.setEnabled(host.canEditTarget());

        helpButton = Glyphs.button(Glyphs.headerHelp(Theme.TEXT), "About Repeater", this::showHelpDialog);
        helpButton.setBorder(null);

        versionChip.setFont(Ui.PLAIN);
        versionChip.setForeground(host.canSwitchProtocol() ? Theme.TEXT : Theme.MUTED);
        versionChip.setText(activeProtocol);
        versionChip.setToolTipText(host.canSwitchProtocol()
                ? "HTTP version used by this tab; click to change"
                : "HTTP/1.1 fixed by laboratory policy");
        if (host.canSwitchProtocol()) {
            versionChip.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        }
        versionChip.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { onVersionChipPressed(); }
        });

        refreshTarget();

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        right.setOpaque(false);
        right.add(targetLabel);
        right.add(Box.createHorizontalStrut(10));
        right.add(pencilButton);
        right.add(versionGap);
        right.add(versionBar);
        right.add(versionGap2);
        right.add(versionChip);
        right.add(Box.createHorizontalStrut(10));
        right.add(tailGap);
        right.add(helpButton);
        right.add(Box.createRigidArea(new Dimension(0, Ui.tall(23))));

        JPanel north = new JPanel(new BorderLayout());
        north.add(left, BorderLayout.WEST);
        north.add(right, BorderLayout.EAST);
        add(north, BorderLayout.NORTH);

        // ---- Canonical EditorPair ----
        pair.setBlank(false);
        respEditor.setHideWhenEmpty(true);
        if (seedReq.length() == 0 && rawEditable) reqEditor.selectView("Raw");
        respEditor.setCustomActionsVisible(true);
        add(pair, BorderLayout.CENTER);

        // ---- Canonical bottom status bar ----
        JPanel south = new JPanel(new BorderLayout());
        south.setPreferredSize(new Dimension(10, 27));
        statusLabel.setText("Ready");
        south.add(statusLabel, BorderLayout.CENTER);
        south.add(lengthLabel, BorderLayout.EAST);

        Runnable syncBars = () -> {
            north.setBackground(Theme.BG);
            north.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(10, 10, 9, 10)));
            south.setBackground(Theme.BG);
            south.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Ui.pad(0, 5, 0, 5)));
            gearButton.setIcon(Glyphs.gear(17, host.canConfigureTabSettings() ? Theme.TEXT : Theme.DISABLED_TEXT));
            pencilButton.setIcon(Glyphs.headerPencil(host.canEditTarget() ? Theme.TEXT : Theme.DISABLED_TEXT));
            helpButton.setIcon(Glyphs.headerHelp(Theme.TEXT));
            versionChip.setForeground(host.canSwitchProtocol() ? Theme.TEXT : Theme.MUTED);
            statusLabel.setForeground(Theme.TEXT);
            lengthLabel.setForeground(Theme.TEXT);
            targetLabel.setForeground(Theme.dark ? Theme.TAB_TEXT_ON : Theme.TEXT);
        };
        syncBars.run();
        Theme.bind(north, syncBars);
        add(south, BorderLayout.SOUTH);

        sendButton.addActionListener(e -> onSendAction());
        cancelButton.addActionListener(e -> onCancelAction());
        updateActionStates();
    }

    // ---- Public identity & state accessors ----

    public String tabId() { return tabId; }
    public long revisionId() { return revisionId; }
    public long activeOperationId() { return activeOperationId; }
    public String originatingExchangeId() { return originatingExchangeId; }
    public long boundSessionEpoch() { return boundSessionEpoch; }
    public boolean isClosed() { return closed; }
    public boolean isSending() { return activeOperationId != 0L || !sendButton.isEnabled() && cancelButton.isEnabled(); }
    public String statusText() { return statusLabel.getText(); }
    public String lengthText() { return lengthLabel.getText(); }
    public EditorPair editorPair() { return pair; }
    public HttpEditor requestEditor() { return reqEditor; }
    public HttpEditor responseEditor() { return respEditor; }
    public JButton sendButton() { return sendButton; }
    public JButton sendArrowButton() { return sendArrowButton; }
    public JButton cancelButton() { return cancelButton; }
    public JButton gearButton() { return gearButton; }
    public JButton pencilButton() { return pencilButton; }
    public JLabel statusLabel() { return statusLabel; }
    public JLabel targetLabel() { return targetLabel; }
    public JLabel versionChip() { return versionChip; }
    public JTextField hostField() { return hostField; }
    public JTextField portField() { return portField; }
    public JCheckBox sslBox() { return sslBox; }
    public JComboBox<String> methodCombo() { return methodCombo; }
    public JComboBox<String> pathCombo() { return pathCombo; }
    public List<HistoryEntry> historyEntries() { return List.copyOf(history); }
    public int historyPosition() { return historyPos; }

    /** Restore the navigation cursor independently of the current (possibly edited) draft. */
    protected void restoreHistory(List<HistoryEntry> saved, int position) {
        clearHistory();
        if (saved == null || saved.isEmpty()) return;
        for (HistoryEntry entry : saved) {
            if (entry != null && entry.service() != null && entry.retainedBytes() <= host.maxRetainedBytes())
                pushHistory(entry);
        }
        if (history.isEmpty()) return;
        historyPos = Math.clamp(position, 0, history.size() - 1);
        var current = history.get(historyPos);
        statusLabel.setText(current.statusText());
        lengthLabel.setText(current.sizeText());
        setProtocolLabel(current.protocol());
        updateNav();
    }

    public int retainedHistoryBytes() {
        int total = 0;
        for (HistoryEntry e : history) total += e.retainedBytes();
        return total;
    }

    void setBudgetHooks(IntConsumer onDelta, Runnable onCheck) {
        this.onRetainedBytesChanged = onDelta == null ? d -> {} : onDelta;
        this.onHistoryBudgetCheck = onCheck == null ? () -> {} : onCheck;
    }

    /** Evicts the oldest non-current history snapshot to stay inside aggregate byte budgets. */
    boolean evictOldestHistoryEntry() {
        if (history.isEmpty()) return false;
        int removeIdx = historyPos == 0 && history.size() > 1 ? 1 : 0;
        HistoryEntry removed = history.remove(removeIdx);
        if (removeIdx < historyPos) historyPos--;
        else if (historyPos >= history.size()) historyPos = history.size() - 1;
        onRetainedBytesChanged.accept(-removed.retainedBytes());
        updateNav();
        return true;
    }

    public HttpService service() {
        int port;
        try { port = Integer.parseInt(portField.getText().trim()); }
        catch (NumberFormatException e) { port = sslBox.isSelected() ? 443 : 80; }
        return new HttpService(hostField.getText().trim(), port, sslBox.isSelected());
    }

    public boolean unused() {
        if (methodCombo != null) {
            return originatingExchangeId == null && history.isEmpty()
                    && respEditor.bytes().length == 0 && activeOperationId == 0L
                    && "Ready".equals(statusLabel.getText())
                    && Objects.equals(methodCombo.getSelectedItem(), host.allowedMethods().get(0))
                    && Objects.equals(pathCombo.getSelectedItem(), host.allowedPaths().get(0));
        }
        return hostField.getText().trim().isEmpty() && reqEditor.bytes().length == 0 && history.isEmpty();
    }

    /** Loads a handed-off or composed request without automatically executing any send. */
    public void loadRequest(HttpService svc, HttpMessage req, String originExchangeId) {
        if (closed) return;
        cancelActiveInternal(null);
        revisionId++;
        this.originatingExchangeId = originExchangeId;
        this.boundSessionEpoch = host.sessionEpoch();

        HttpService target = svc != null ? svc
                : (host.fixedTarget() != null ? host.fixedTarget() : new HttpService("", 80, false));
        hostField.setText(target.host());
        portField.setText(String.valueOf(target.port()));
        sslBox.setSelected(target.secure());
        refreshTarget();

        if (methodCombo != null && pathCombo != null && req != null) {
            String m = req.method();
            String p = stripQuery(req.path());
            adjustingBounded = true;
            try {
                if (host.allowedMethods().contains(m)) methodCombo.setSelectedItem(m);
                if (host.allowedPaths().contains(p)) pathCombo.setSelectedItem(p);
            } finally {
                adjustingBounded = false;
            }
        }

        programmaticLoad = true;
        try {
            HttpMessage safeReq = req == null ? new HttpMessage(new byte[0]) : req.copy();
            reqEditor.setMessage(target, safeReq);
            respEditor.setNote(null);
            respEditor.setMessage(target, new HttpMessage(new byte[0]), safeReq);
        } finally {
            programmaticLoad = false;
        }
        statusLabel.setText("Ready");
        lengthLabel.setText("");
        updateActionStates();
    }

    /** Displays an explicit synthetic or restored response paired with the current request revision. */
    public void displayPopulatedResponse(HttpService svc, HttpMessage resp, String status, String size) {
        if (closed || resp == null) return;
        programmaticLoad = true;
        try {
            respEditor.setNote(null);
            respEditor.setMessage(svc != null ? svc : service(), resp.copy(), reqEditor.message());
        } finally {
            programmaticLoad = false;
        }
        if (status != null) statusLabel.setText(status);
        if (size != null) lengthLabel.setText(size);
    }

    /** Loads a bounded method + path composition (laboratory mode), clearing any stale response. */
    public void loadBounded(String method, String path, String originExchangeId) {
        if (closed) return;
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (methodCombo == null || pathCombo == null) {
            throw new SecurityException(host.unavailableReason());
        }
        if (!host.allowedMethods().contains(method) || !host.allowedPaths().contains(path)) {
            throw new SecurityException("Disallowed target for laboratory Repeater: " + method + " " + path);
        }
        byte[] composed = host.composeBoundedRequest(method, path);
        adjustingBounded = true;
        try {
            methodCombo.setSelectedItem(method);
            pathCombo.setSelectedItem(path);
        } finally {
            adjustingBounded = false;
        }
        loadRequest(host.fixedTarget(), new HttpMessage(composed), originExchangeId);
    }

    private void composeFromBoundedControls() {
        if (closed || methodCombo == null || pathCombo == null) return;
        String m = String.valueOf(methodCombo.getSelectedItem());
        String p = String.valueOf(pathCombo.getSelectedItem());
        byte[] composed = host.composeBoundedRequest(m, p);
        loadRequest(host.fixedTarget(), new HttpMessage(composed), null);
    }

    private void onDraftEdited() {
        if (programmaticLoad || closed) return;
        revisionId++;
        if (activeOperationId != 0L) {
            cancelActiveInternal("Draft modified");
        }
    }

    /** Called by parent RepeaterView when session activity or project epoch changes. */
    public void onSessionChanged() {
        if (closed) return;
        long currentEpoch = host.sessionEpoch();
        if (currentEpoch != boundSessionEpoch || host.isTransitionBlocked()) {
            cancelActiveInternal(null);
            revisionId++;
            boundSessionEpoch = currentEpoch;
            clearHistory();
            programmaticLoad = true;
            try {
                respEditor.setNote(null);
                respEditor.setMessage(service(), new HttpMessage(new byte[0]), reqEditor.message());
            } finally {
                programmaticLoad = false;
            }
            statusLabel.setText("Ready");
            lengthLabel.setText("");
        } else if (!host.sessionActive() && activeOperationId != 0L) {
            cancelActiveInternal("Session ended");
        }
        updateActionStates();
    }

    /** Permanently closes this tab, cancels any in-flight work, and drops all retained bytes. */
    public void disposeTab() {
        if (closed) return;
        closed = true;
        cancelActiveInternal(null);
        clearHistory();
        pair.clear();
    }

    private void clearHistory() {
        int bytes = retainedHistoryBytes();
        history.clear();
        historyPos = -1;
        if (bytes > 0) onRetainedBytesChanged.accept(-bytes);
        updateNav();
    }

    public void updateActionStates() {
        boolean sending = activeOperationId != 0L;
        boolean canSendNow = !closed && host.canSend() && !sending;
        sendButton.setEnabled(canSendNow);
        cancelButton.setEnabled(!closed && sending);
        if (methodCombo != null) methodCombo.setEnabled(!closed && host.capabilities().has(Capability.MANUAL_REPEATER) && !sending);
        if (pathCombo != null) pathCombo.setEnabled(!closed && host.capabilities().has(Capability.MANUAL_REPEATER) && !sending);
    }

    // ---- Overridable action hooks for desktop RepeaterTool ----

    protected void onSendAction() {
        executeCanonicalSend();
    }

    protected void onCancelAction() {
        executeCanonicalCancel();
    }

    protected void onGearAction() {
        if (!host.canConfigureTabSettings()) throw new SecurityException(host.unavailableReason());
        JPopupMenu m = host.buildTabSettingsMenu(tabId);
        if (m != null) Ui.showPopup(m, gearButton, 0, gearButton.getHeight());
    }

    protected void onConfigureTargetAction() {
        if (!host.canEditTarget()) throw new SecurityException(host.unavailableReason());
        host.configureTarget(this, service(), reqEditor.bytes(), this::applyTarget);
    }

    protected void onVersionChipPressed() {
        if (!host.canSwitchProtocol()) return;
        JPopupMenu m = new JPopupMenu();
        ButtonGroup bg = new ButtonGroup();
        for (String proto : host.availableProtocols()) {
            JRadioButtonMenuItem r = new JRadioButtonMenuItem(proto, proto.equals(activeProtocol));
            r.setFont(Ui.PLAIN);
            r.addActionListener(e -> setProtocolLabel(proto));
            bg.add(r);
            m.add(r);
        }
        Ui.showPopup(m, versionChip, 0, versionChip.getHeight());
    }

    protected void onSendArrowAction() {
        if (!host.canGroupSend()) throw new SecurityException(host.unavailableReason());
    }

    /** Executes one manual send through {@link RepeaterHost} with strict token correlation. */
    public RepeaterHost.SendToken executeCanonicalSend() {
        if (closed || activeOperationId != 0L) return null;
        host.capabilities().require(Capability.MANUAL_REPEATER);
        if (!host.sessionActive() || host.isTransitionBlocked()) {
            statusLabel.setText("Unavailable");
            updateActionStates();
            return null;
        }
        HttpService svc = service();
        if (svc.host().isEmpty()) {
            if (host.canEditTarget()) {
                onConfigureTargetAction();
                svc = service();
            }
            if (svc.host().isEmpty()) {
                statusLabel.setText("No target");
                return null;
            }
        }
        final HttpService sentSvc = svc;
        final byte[] sentBytes = reqEditor.bytes();
        String m = methodCombo != null ? String.valueOf(methodCombo.getSelectedItem()) : new HttpMessage(sentBytes).method();
        String p = pathCombo != null ? String.valueOf(pathCombo.getSelectedItem()) : stripQuery(new HttpMessage(sentBytes).path());

        long opId = OP_SEQ.incrementAndGet();
        RepeaterHost.SendToken token = new RepeaterHost.SendToken(
                tabId, revisionId, opId, host.sessionEpoch(), originatingExchangeId);
        RepeaterHost.SendRequest req = new RepeaterHost.SendRequest(token, sentSvc, m, p, sentBytes, activeProtocol);

        activeOperationId = opId;
        boundSessionEpoch = token.sessionEpoch();
        programmaticLoad = true;
        try {
            respEditor.setNote(null);
            respEditor.setMessage(sentSvc, new HttpMessage(new byte[0]), new HttpMessage(sentBytes));
        } finally {
            programmaticLoad = false;
        }
        statusLabel.setText("Waiting");
        lengthLabel.setText("");
        updateActionStates();

        RepeaterHost.CancelHandle handle;
        try {
            handle = host.send(req, outcome -> SwingUtilities.invokeLater(() -> handleOutcome(sentSvc, sentBytes, outcome)));
        } catch (RuntimeException ex) {
            activeOperationId = 0L;
            activeCancel = null;
            statusLabel.setText("Failed: " + (ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage()));
            updateActionStates();
            throw ex;
        }
        if (handle == null) {
            activeOperationId = 0L;
            activeCancel = null;
            statusLabel.setText("Unavailable");
            updateActionStates();
            return null;
        }
        activeCancel = handle;
        return token;
    }

    public void executeCanonicalCancel() {
        cancelActiveInternal("Cancelled");
    }

    protected void cancelActiveInternal(String reason) {
        RepeaterHost.CancelHandle c = activeCancel;
        activeCancel = null;
        boolean wasActive = activeOperationId != 0L;
        activeOperationId = 0L;
        if (c != null) c.cancel();
        if (wasActive && reason != null) {
            statusLabel.setText(reason);
        }
        updateActionStates();
    }

    /** Correlates an asynchronous send completion strictly against tab, revision, op, and session epoch. */
    private void handleOutcome(HttpService sentSvc, byte[] sentReqBytes, RepeaterHost.SendOutcome outcome) {
        if (closed || outcome == null || outcome.token() == null) return;
        RepeaterHost.SendToken tok = outcome.token();
        if (!tabId.equals(tok.tabId())) return;
        if (activeOperationId == 0L || activeOperationId != tok.operationId()) return;
        if (revisionId != tok.revisionId()) return;
        if (host.sessionEpoch() != tok.sessionEpoch() || host.isTransitionBlocked()) return;
        if (!host.sessionActive() && !outcome.cancelled()) return;

        activeOperationId = 0L;
        activeCancel = null;
        updateActionStates();

        if (outcome.cancelled()) {
            statusLabel.setText("Cancelled");
            return;
        }
        if (!outcome.ok()) {
            statusLabel.setText(outcome.statusText().isEmpty() ? "Refused" : outcome.statusText());
            return;
        }

        HttpMessage respMsg = outcome.response();
        HttpExchange ex = outcome.exchange();
        if (respMsg == null && ex != null && ex.complete() && !ex.responseWire().isEmpty()) {
            respMsg = new HttpMessage(Bytes.bytes(ex.responseWire()));
        }
        if (respMsg == null) {
            statusLabel.setText(outcome.statusText().isEmpty() ? "Incomplete response" : outcome.statusText());
            return;
        }

        programmaticLoad = true;
        try {
            respEditor.setNote(null);
            respEditor.setMessage(sentSvc, respMsg.copy(), new HttpMessage(sentReqBytes));
        } finally {
            programmaticLoad = false;
        }

        if (!outcome.protocolUsed().isEmpty()) {
            setProtocolLabel(outcome.protocolUsed());
        } else if (respMsg.startLine().startsWith("HTTP/2")) {
            setProtocolLabel("HTTP/2");
        }

        String statusText = outcome.statusText();
        if (statusText.isEmpty()) {
            int redirs = outcome.redirectsFollowed();
            statusText = "Done" + (redirs > 0 ? " (followed " + redirs + " redirect" + (redirs == 1 ? "" : "s") + ")" : "");
        }
        if (!outcome.note().isEmpty()) statusText += ". " + outcome.note();
        String sizeText = outcome.elapsedMillis() >= 0
                ? String.format("%,d bytes | %,d millis", respMsg.length(), outcome.elapsedMillis())
                : String.format("%,d bytes", respMsg.length());
        statusLabel.setText(statusText);
        lengthLabel.setText(sizeText);
        pushHistory(new HistoryEntry(tok.revisionId(), tok.originatingExchangeId(), sentSvc,
                sentReqBytes, respMsg.copy(), statusText, sizeText, activeProtocol));
    }

    protected void pushHistory(HistoryEntry entry) {
        while (history.size() > historyPos + 1) {
            HistoryEntry dropped = history.remove(history.size() - 1);
            onRetainedBytesChanged.accept(-dropped.retainedBytes());
        }
        history.add(entry);
        historyPos = history.size() - 1;
        onRetainedBytesChanged.accept(entry.retainedBytes());
        int cap = Math.max(1, host.maxHistoryPerTab());
        while (history.size() > cap) {
            HistoryEntry dropped = history.remove(0);
            historyPos--;
            onRetainedBytesChanged.accept(-dropped.retainedBytes());
        }
        onHistoryBudgetCheck.run();
        updateNav();
    }

    public void navigate(int delta) {
        int target = historyPos + delta;
        if (target < 0 || target >= history.size()) return;
        cancelActiveInternal(null);
        historyPos = target;
        revisionId++;
        HistoryEntry s = history.get(historyPos);
        originatingExchangeId = s.originatingExchangeId();
        hostField.setText(s.service().host());
        portField.setText(String.valueOf(s.service().port()));
        sslBox.setSelected(s.service().secure());
        refreshTarget();
        HttpMessage reqCopy = new HttpMessage(s.requestBytes());
        if (methodCombo != null && pathCombo != null) {
            adjustingBounded = true;
            try {
                if (host.allowedMethods().contains(reqCopy.method())) methodCombo.setSelectedItem(reqCopy.method());
                String p = stripQuery(reqCopy.path());
                if (host.allowedPaths().contains(p)) pathCombo.setSelectedItem(p);
            } finally {
                adjustingBounded = false;
            }
        }
        programmaticLoad = true;
        try {
            reqEditor.setMessage(s.service(), reqCopy);
            if (s.response() != null) {
                respEditor.setMessage(s.service(), s.response().copy(), new HttpMessage(s.requestBytes()));
                lengthLabel.setText(s.sizeText());
            } else {
                respEditor.setMessage(s.service(), new HttpMessage(new byte[0]));
                lengthLabel.setText("");
            }
        } finally {
            programmaticLoad = false;
        }
        statusLabel.setText(s.statusText());
        setProtocolLabel(s.protocol());
        updateNav();
    }

    private void showHistoryMenu(Component anchor, int dir) {
        JPopupMenu m = new JPopupMenu();
        int from = dir < 0 ? historyPos - 1 : historyPos + 1;
        for (int i = from; i >= 0 && i < history.size(); i += dir) {
            final int idx = i;
            HistoryEntry sn = history.get(i);
            String first = new String(sn.requestBytes(), StandardCharsets.ISO_8859_1).split("\\r?\\n", 2)[0];
            JMenuItem mi = new JMenuItem((i + 1) + ". " + Ui.truncate(first, 60));
            mi.setFont(Ui.PLAIN);
            mi.addActionListener(e -> navigate(idx - historyPos));
            m.add(mi);
        }
        if (m.getComponentCount() == 0) {
            JMenuItem none = new JMenuItem("No " + (dir < 0 ? "earlier" : "later") + " requests");
            none.setEnabled(false);
            m.add(none);
        }
        Ui.showPopup(m, anchor, 0, anchor.getHeight());
    }

    protected void updateNav() {
        prevButton.setEnabled(historyPos > 0);
        nextButton.setEnabled(historyPos >= 0 && historyPos < history.size() - 1);
        histLabel.setText(history.isEmpty() ? "" : (historyPos + 1) + "/" + history.size());
    }

    public void setProtocolLabel(String label) {
        if (label != null && !label.isBlank()) {
            activeProtocol = label;
            versionChip.setText(label);
        }
    }

    protected void applyTarget(HttpService target) {
        if (target == null) return;
        hostField.setText(target.host());
        portField.setText(String.valueOf(target.port()));
        sslBox.setSelected(target.secure());
        refreshTarget();
    }

    protected void refreshTarget() {
        String h = hostField.getText().trim();
        String p = portField.getText().trim();
        boolean tls = sslBox.isSelected();
        boolean defPort = (tls && "443".equals(p)) || (!tls && "80".equals(p));
        boolean known = !h.isEmpty();
        String fullTarget = known ? "Target: " + (tls ? "https://" : "http://") + h + (defPort ? "" : ":" + p)
                : "Target: Not specified";
        targetLabel.setText(Ui.truncate(fullTarget, 48));
        targetLabel.setToolTipText(fullTarget);
        versionChip.setVisible(known);
        versionBar.setVisible(known);
        versionGap.setVisible(known);
        versionGap2.setVisible(known);
        tailGap.setVisible(!known);
    }

    protected void saveEntireHistory() {
        if (!host.canSaveHistory()) throw new SecurityException(host.unavailableReason());
        if (history.isEmpty()) {
            JOptionPane.showMessageDialog(this, "This tab has not sent anything yet.",
                    "Save entire history", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        List<byte[][]> rows = history.stream()
                .map(h -> new byte[][]{ h.requestBytes(), h.response() == null ? null : h.response().raw() })
                .toList();
        host.saveHistory(this, rows);
    }

    private void showHelpDialog() {
        String msg = host.canEditRawRequest()
                ? "Edit the request in the left pane and click Send. The response is shown in the right pane.\n"
                  + "Use the arrows to navigate this tab's history and the pencil to edit the target."
                : "Select an authorized method and path, then click Send to issue one manual request.\n"
                  + "Responses appear in the right pane. Use the arrows to review this tab's retained history.";
        JOptionPane.showMessageDialog(this, msg, "Repeater", JOptionPane.INFORMATION_MESSAGE);
    }

    static String stripQuery(String p) {
        if (p == null || p.isEmpty()) return "/";
        int q = p.indexOf('?');
        return q < 0 ? p : p.substring(0, q);
    }
}
