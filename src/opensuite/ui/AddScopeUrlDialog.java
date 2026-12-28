package opensuite.ui;

import opensuite.core.Scope;

import javax.swing.*;
import java.awt.*;

/**
 * "Add to include scope" / "Add to exclude scope" (and "Edit ..."): an advanced
 * scope rule as protocol, host or IP range, port and file, each a regular
 * expression or blank to match anything. Paste URL fills the fields from a
 * URL on the clipboard. Returns the rule, or null when cancelled.
 */
public final class AddScopeUrlDialog {

    private AddScopeUrlDialog() {}

    public static Scope.Rule show(Component parent, boolean include, Scope.Rule editing) {
        String title = (editing == null ? "Add to " : "Edit ") + (include ? "include" : "exclude") + " scope";
        Window owner = parent == null ? null : SwingUtilities.getWindowAncestor(parent);
        final JDialog d = new JDialog(owner, title, Dialog.ModalityType.APPLICATION_MODAL);
        final Scope.Rule[] out = {null};

        String seedProtocol = "any";
        String seedHost = "";
        String seedPort = "";
        String seedFile = "";
        if (editing != null) {
            if (editing.isPrefix()) {
                String[] derived = opensuite.core.ScopeJson.prefixToAdvancedFields(editing);
                seedProtocol = derived[0];
                seedHost = derived[1];
                seedPort = derived[2];
                seedFile = derived[3];
            } else {
                seedProtocol = editing.protocol == null ? "any" : editing.protocol;
                seedHost = editing.host == null ? "" : editing.host;
                seedPort = editing.port == null ? "" : editing.port;
                seedFile = editing.file == null ? "" : editing.file;
            }
        }

        JComboBox<String> protocol = Ui.combo(new String[]{"Any", "HTTP", "HTTPS"});
        JTextField host = Ui.field(seedHost);
        JTextField port = Ui.field(seedPort);
        JTextField file = Ui.field(seedFile);
        host.putClientProperty("JTextField.placeholderText", "Enter regex, IP range or leave blank");
        port.putClientProperty("JTextField.placeholderText", "Enter regex or leave blank");
        file.putClientProperty("JTextField.placeholderText", "Enter regex or leave blank");
        protocol.setSelectedItem(switch (seedProtocol.toLowerCase(java.util.Locale.ROOT)) {
            case "http" -> "HTTP";
            case "https" -> "HTTPS";
            default -> "Any";
        });

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setBorder(Ui.pad(14, 18, 8, 18));
        JPanel lead = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        lead.setOpaque(false);
        lead.add(new JLabel(Glyphs.help(16, Theme.MUTED)));
        JTextArea note = Ui.note("Give a regular expression for each part of the URL, or leave a box empty to match anything. In place of a hostname you may give an IP range.");
        Ui.sizeNote(note, 480);
        lead.add(note);
        lead.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(lead);
        body.add(Box.createVerticalStrut(10));
        JPanel form = Ui.form("Protocol:", protocol, "Host or IP range:", host, "Port:", port, "File:", file);
        form.setAlignmentX(Component.LEFT_ALIGNMENT);
        body.add(form);

        JButton paste = Ui.button("Paste URL", "fill the fields from a URL on the clipboard");
        paste.addActionListener(e -> {
            try {
                Object t = Toolkit.getDefaultToolkit().getSystemClipboard().getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                if (t == null) return;
                java.net.URI u = java.net.URI.create(String.valueOf(t).trim());
                if (u.getScheme() != null) protocol.setSelectedItem("https".equalsIgnoreCase(u.getScheme()) ? "HTTPS" : "HTTP");
                if (u.getHost() != null) host.setText("^" + java.util.regex.Pattern.quote(u.getHost()).replace("\\Q", "").replace("\\E", "").replace(".", "\\.") + "$");
                if (u.getPort() > 0) port.setText("^" + u.getPort() + "$");
                if (u.getRawPath() != null && !u.getRawPath().isEmpty()) file.setText("^" + u.getRawPath().replace(".", "\\.") + ".*");
            } catch (Exception ignore) {
                // not a URL on the clipboard: leave the fields alone
            }
        });
        JButton ok = Ui.primaryButton("OK", "add the rule");
        JButton cancel = Ui.button("Cancel");
        ok.addActionListener(e -> {
            Scope.Rule candidate = new Scope.Rule();
            candidate.protocol = String.valueOf(protocol.getSelectedItem()).toLowerCase();
            candidate.host = host.getText().strip();
            candidate.port = port.getText().strip();
            candidate.file = file.getText().strip();
            candidate.prefix = null;
            candidate.enabled = editing == null || editing.enabled;
            java.util.List<String> errors = candidate.validate(include);
            if (!errors.isEmpty()) {
                JOptionPane.showMessageDialog(d, String.join("\n", errors), title, JOptionPane.WARNING_MESSAGE);
                return;
            }
            Scope.Rule r = editing == null ? candidate : editing;
            if (editing != null) {
                r.protocol = candidate.protocol;
                r.host = candidate.host;
                r.port = candidate.port;
                r.file = candidate.file;
                r.prefix = null;
                r.subdomains = false;
            }
            out[0] = r;
            d.dispose();
        });
        cancel.addActionListener(e -> d.dispose());
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBorder(Ui.pad(4, 18, 10, 18));
        bar.add(paste, BorderLayout.WEST);
        JPanel okc = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        okc.add(ok); okc.add(cancel);
        bar.add(okc, BorderLayout.EAST);

        JPanel root = new JPanel(new BorderLayout());
        root.add(body, BorderLayout.CENTER);
        root.add(bar, BorderLayout.SOUTH);
        d.setContentPane(root);
        d.getRootPane().setDefaultButton(ok);
        d.getRootPane().registerKeyboardAction(e -> d.dispose(),
                KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        d.pack();
        d.setMinimumSize(new Dimension(560, d.getHeight()));
        d.setLocationRelativeTo(owner != null ? owner : parent);
        d.setVisible(true);
        return out[0];
    }
}
