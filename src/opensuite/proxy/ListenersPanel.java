package opensuite.proxy;

import opensuite.core.SuiteContext;
import opensuite.ui.Ui;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;

/**
 * Add, edit, start and stop proxy listeners, laid out as
 * an Add / Edit / Remove column at the left of the table, the listeners
 * themselves across it, and the CA certificate actions beneath.
 */
public class ListenersPanel extends JPanel {

    private final SuiteContext ctx;
    private final ProxyServer server;
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JLabel caStatus = opensuite.ui.Sections.caption("");

    public ListenersPanel(SuiteContext ctx, ProxyServer server) {
        super();
        this.ctx = ctx;
        this.server = server;
        setLayout(new BorderLayout());
        setOpaque(false);

        Ui.styleTable(table);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        // running, interface, invisible, redirect, certificate, TLS, HTTP/2: fixed widths
        Ui.exactWidths(table, 64, 96, 64, 110, 112, 158, 116);
        FontMetrics hfm = table.getTableHeader().getFontMetrics(table.getTableHeader().getFont());
        int http2Min = hfm.stringWidth("Support HTTP/2") + 18;
        javax.swing.table.TableColumn http2Col = table.getColumnModel().getColumn(6);
        http2Col.setMinWidth(Math.max(http2Col.getMinWidth(), http2Min));
        http2Col.setPreferredWidth(Math.max(http2Col.getPreferredWidth(), http2Min));
        table.getColumnModel().getColumn(2).setCellRenderer(new Ui.TickRenderer());

        JButton add = Ui.button("Add", "Add a proxy listener");
        JButton edit = Ui.button("Edit", "Edit the selected listener");
        JButton remove = Ui.button("Remove", "Remove the selected listener");
        JButton startAll = Ui.button("Start all", "Start all configured proxy listeners");
        JButton stopAll = Ui.button("Stop all", "Stop all running proxy listeners");
        add.addActionListener(e -> addListener());
        edit.addActionListener(e -> editSelected());
        remove.addActionListener(e -> removeSelected());
        startAll.addActionListener(e -> startAllListeners());
        stopAll.addActionListener(e -> stopAllListeners());
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(java.awt.event.MouseEvent e) {
                // A double click anywhere but the Running box opens the editor.
                if (e.getClickCount() == 2 && table.columnAtPoint(e.getPoint()) != 0) editSelected();
            }
        });
        JButton[] listenerBtns = { add, edit, remove, startAll, stopAll };
        int maxListenerBtnW = 0;
        for (JButton b : listenerBtns) {
            maxListenerBtnW = Math.max(maxListenerBtnW, b.getPreferredSize().width);
        }
        Ui.sizedAlike(87, listenerBtns);
        int minListenerBtnW = maxListenerBtnW + 4;
        for (JButton b : listenerBtns) {
            Dimension d = b.getPreferredSize();
            if (d.width < minListenerBtnW) {
                b.setPreferredSize(new Dimension(minListenerBtnW, d.height));
            }
        }

        JButton exportDer = Ui.button("Export CA (DER)", "Export the public CA certificate in DER format");
        JButton exportPem = Ui.button("Export CA (PEM)", "Export the public CA certificate in PEM format");
        JButton importExport = Ui.button("Import / export CA...",
                "Export this installation's CA certificate or keystore, or import a CA store");
        JButton rotate = Ui.button("Rotate CA certificate",
                "Generate and activate a fresh CA certificate immediately; clients must trust the new certificate");
        exportDer.addActionListener(e -> CertificateActions.exportPublicDer(this, ctx, server));
        exportPem.addActionListener(e -> CertificateActions.exportPublicPem(this, ctx, server));
        importExport.addActionListener(e -> CertificateActions.importExport(this, ctx, server));
        rotate.addActionListener(e -> CertificateActions.regenerate(this, ctx, server));
        sizedAtLeastNatural(exportDer, 134);
        sizedAtLeastNatural(exportPem, 134);
        sizedAtLeastNatural(importExport, 178);
        sizedAtLeastNatural(rotate, 172);
        JPanel caRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        caRow.setOpaque(false);
        caRow.add(exportDer);
        caRow.add(Box.createHorizontalStrut(5));
        caRow.add(exportPem);
        caRow.add(Box.createHorizontalStrut(5));
        caRow.add(importExport);
        caRow.add(Box.createHorizontalStrut(5));
        caRow.add(rotate);

        refreshCaStatus();

        add(opensuite.ui.Sections.column(0,
                opensuite.ui.Sections.besideTable(Ui.buttonColumn(add, edit, remove, startAll, stopAll),
                        opensuite.ui.Sections.withArrow(Ui.scroll(table), 720, 150)),
                opensuite.ui.Sections.gap(15),
                opensuite.ui.Sections.text("Every installation creates a CA certificate protected by Secret Service custody when available. Download it at http://axiom/cert/der or http://axiom/cert/pem (http://opensuite/cert alias supported), or export/rotate it below."),
                opensuite.ui.Sections.gap(6),
                caStatus,
                opensuite.ui.Sections.gap(10),
                caRow), BorderLayout.CENTER);

        server.onListenersChanged(() -> model.fireTableDataChanged());
        server.onCaChanged(this::refreshCaStatus);

    }

    private static void sizedAtLeastNatural(JButton button, int widthAt11) {
        int naturalW = button.getPreferredSize().width;
        Ui.sized(button, widthAt11);
        Dimension d = button.getPreferredSize();
        if (d.width < naturalW + 4) {
            button.setPreferredSize(new Dimension(naturalW + 4, d.height));
        }
    }

    private void refreshCaStatus() {
        CertificateAuthority ca = server.ca();
        if (ca == null) {
            caStatus.setText("CA custody: unavailable");
            return;
        }
        String spki = "";
        try {
            String full = ca.spkiFingerprint();
            spki = " · SPKI " + (full.length() > 16 ? full.substring(0, 16) + "..." : full);
        } catch (Exception ignored) {}
        caStatus.setText("CA custody: " + ca.custodySummary() + spki);
        caStatus.setToolTipText(ca.custodyDetail());
    }

    private void startAllListeners() {
        for (ProxyListener l : new java.util.ArrayList<>(server.listeners())) {
            startOrSay(l);
        }
        for (ProxyListener l : server.listeners()) {
            if (l.running) { ctx.setProxyPort(l.port); break; }
        }
        ctx.touch();
        model.fireTableDataChanged();
    }

    private void stopAllListeners() {
        server.stopAll();
        ctx.touch();
        model.fireTableDataChanged();
    }

    private void addListener() {
        ProxyListener l = ListenerDialog.show(this, null, "Add proxy listener");
        if (l == null) return;
        for (ProxyListener existing : server.listeners()) {
            if (existing.port == l.port) {
                JOptionPane.showMessageDialog(this, "A listener already exists on port " + l.port + ".",
                        "Proxy listeners", JOptionPane.INFORMATION_MESSAGE);
                return;
            }
        }
        server.listeners().add(l);
        startOrSay(l);
        ctx.touch();
        model.fireTableDataChanged();
        table.setRowSelectionInterval(model.getRowCount() - 1, model.getRowCount() - 1);
    }

    private void editSelected() {
        int i = table.getSelectedRow();
        if (i < 0 || i >= server.listeners().size()) return;
        ProxyListener current = server.listeners().get(i);
        ProxyListener edited = ListenerDialog.show(this, current, "Edit proxy listener");
        if (edited == null) return;
        // Rebind: the port or the address may have changed under it.
        // A listener that could not start is tried again once its port or
        // address is changed: that change is how the user puts it right.
        boolean wasRunning = current.running;
        boolean moved = current.port != edited.port || !current.bindHost().equals(edited.bindHost())
                || current.bind != edited.bind;
        server.stop(current);
        server.listeners().set(i, edited);
        if (wasRunning || moved) startOrSay(edited);
        ctx.touch();
        model.fireTableDataChanged();
        table.setRowSelectionInterval(i, i);
    }

    /** Starts the listener and, when it cannot start, says why instead of leaving the box silently empty. */
    private void startOrSay(ProxyListener l) {
        if (server.start(l)) return;
        JOptionPane.showMessageDialog(this, "Failed to start proxy service on " + l.interfaceLabel()
                + ". Check whether another service is already using this port.",
                "Proxy listeners", JOptionPane.ERROR_MESSAGE);
    }

    private void removeSelected() {
        int i = table.getSelectedRow();
        if (i < 0 || i >= server.listeners().size()) return;
        server.stop(server.listeners().get(i));
        server.listeners().remove(i);
        ctx.touch();
        model.fireTableDataChanged();
        int n = model.getRowCount();
        if (n > 0) table.setRowSelectionInterval(Math.min(i, n - 1), Math.min(i, n - 1));
    }

    private class Model extends AbstractTableModel {
        private final String[] cols = {"Running", "Interface", "Invisible", "Redirect",
                                       "Certificate", "TLS Protocols", "Support HTTP/2"};
        @Override public int getRowCount() { return server.listeners().size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) {
            return (c == 0 || c == 2 || c == 6) ? Boolean.class : String.class;
        }
        @Override public boolean isCellEditable(int r, int c) { return c == 0 || c == 6; }

        @Override public Object getValueAt(int r, int c) {
            ProxyListener l = server.listeners().get(r);
            return switch (c) {
                case 0 -> l.running;
                case 1 -> l.interfaceLabel();
                case 2 -> l.invisible;
                case 3 -> l.redirectLabel();
                case 4 -> l.certLabel();
                case 5 -> l.tlsLabel();
                default -> l.http2;
            };
        }

        @Override public void setValueAt(Object v, int r, int c) {
            ProxyListener l = server.listeners().get(r);
            if (c == 0) {
                if (Boolean.TRUE.equals(v)) startOrSay(l); else server.stop(l);
                ctx.touch();
            } else if (c == 6) {
                l.http2 = Boolean.TRUE.equals(v);
                ctx.touch();
            }
            fireTableRowsUpdated(r, r);
        }
    }
}
