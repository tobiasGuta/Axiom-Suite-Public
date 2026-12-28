package opensuite.proxy;

import opensuite.core.SuiteContext;
import opensuite.ui.Ui;

import javax.swing.*;
import java.awt.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Opens the browser through the proxy and, when there is no browser on the
 * machine at all, fetches Open Suite's own first: one question, a progress bar,
 * then the browser opens. Nothing is left for the user to install by hand.
 */
public final class BrowserSetup {

    private BrowserSetup() {}

    public static void open(Component parent, SuiteContext ctx, ProxyServer server) {
        open(parent, ctx, server, BrowserFlags.activeProfile(ctx.settings()));
    }

    /** Launches the browser using either an ephemeral session ({@code profileSlug == null}/blank) or a named profile. */
    public static void open(Component parent, SuiteContext ctx, ProxyServer server, String profileSlug) {
        String slug = (profileSlug == null || profileSlug.isBlank()) ? null : profileSlug.trim();
        boolean relax = BrowserFlags.relaxesSecurity(ctx.settings());
        String err = EmbeddedBrowser.launch(server, "http://axiom/", relax, slug);
        if (err == null) {
            String target = slug == null ? "launched browser through the proxy, "
                    : "launched browser (profile '" + slug + "') through the proxy, ";
            ctx.alert("proxy", target + BrowserFlags.describe(relax));
        } else if (EmbeddedBrowser.NO_BROWSER.equals(err) && BrowserInstaller.supported()) {
            fetchThenOpen(parent, ctx, server, slug);
        } else {
            JOptionPane.showMessageDialog(parent, EmbeddedBrowser.NO_BROWSER.equals(err)
                    ? "No Chromium-based browser was found, and the bundled browser supports " + BrowserInstaller.PLATFORMS + " only." : err,
                    "Open browser", JOptionPane.WARNING_MESSAGE);
        }
    }

    private static void fetchThenOpen(Component parent, SuiteContext ctx, ProxyServer server, String profileSlug) {
        Window owner = parent instanceof Window w ? w : SwingUtilities.getWindowAncestor(parent);
        fetchThen(owner, ctx, "Open browser",
                "Axiom Suite's browser is not installed.\nDownload it now? The download is about 250 MB and is required only once.", () -> {
            String err = EmbeddedBrowser.launch(server, "http://axiom/", BrowserFlags.relaxesSecurity(ctx.settings()), profileSlug);
            if (err != null) JOptionPane.showMessageDialog(owner, err, "Open browser", JOptionPane.WARNING_MESSAGE);
        });
    }

    /** Ask, fetch the browser with its progress shown, then carry on with {@code then}. */
    private static void fetchThen(Window owner, SuiteContext ctx, String title, String question, Runnable then) {
        int go = JOptionPane.showOptionDialog(owner, question,
                title, JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null,
                new Object[]{ "Download", "Cancel" }, "Download");
        if (go != 0) return;

        JDialog d = new JDialog(owner, "Downloading browser", Dialog.ModalityType.MODELESS);
        d.setIconImages(opensuite.ui.AppIcon.images());   // its own, set before it is shown
        JLabel step = Ui.label("Starting");
        JProgressBar bar = new JProgressBar(0, 1000);
        bar.setPreferredSize(new Dimension(360, 8));
        JButton cancel = Ui.button("Cancel");
        AtomicBoolean cancelled = new AtomicBoolean();
        cancel.addActionListener(e -> { cancelled.set(true); cancel.setEnabled(false); step.setText("Cancelling"); });
        JPanel p = new JPanel(new BorderLayout(0, 10));
        p.setBorder(Ui.pad(15, 15, 15, 15));
        p.add(step, BorderLayout.NORTH);
        p.add(bar, BorderLayout.CENTER);
        JPanel south = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        south.add(cancel);
        p.add(south, BorderLayout.SOUTH);
        d.setContentPane(p);
        d.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        d.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override public void windowClosing(java.awt.event.WindowEvent e) { cancel.doClick(); }
        });
        d.pack();
        d.setLocationRelativeTo(owner);
        d.setVisible(true);

        long[] shown = { 0 };
        Thread t = new Thread(() -> {
            String failure = null;
            try {
                BrowserInstaller.install(EmbeddedBrowser.installDir(), (what, done, total) -> {
                    long now = System.currentTimeMillis();
                    if (now - shown[0] < 100 && done != total) return;   // ten updates a second is plenty
                    shown[0] = now;
                    SwingUtilities.invokeLater(() -> {
                        if (cancelled.get()) return;
                        bar.setIndeterminate(total <= 0);
                        if (total > 0) bar.setValue((int) (done * 1000 / total));
                        step.setText(total > 0 ? what + ": " + done / 1_000_000 + " of " + total / 1_000_000 + " MB" : what);
                    });
                }, cancelled::get);
            } catch (Exception ex) {
                failure = String.valueOf(ex.getMessage());
            }
            String result = failure;
            SwingUtilities.invokeLater(() -> {
                d.dispose();
                if (cancelled.get()) return;
                if (result != null) {
                    JOptionPane.showMessageDialog(owner, "The browser could not be downloaded: " + result,
                            title, JOptionPane.WARNING_MESSAGE);
                    return;
                }
                ctx.setBrowserBinary(EmbeddedBrowser.findBinary());
                ctx.alert("proxy", "downloaded Axiom Suite's browser");
                then.run();
            });
        }, "browser-download");
        t.setDaemon(true);
        t.start();
    }

    /** Creates a themed highlight-color picker matching Axiom's HTTP history highlight palette. */
    public static JComboBox<String> highlightCombo(String selectedColor) {
        JComboBox<String> combo = Ui.combo(BrowserProfiles.HIGHLIGHT_COLORS);
        String norm = BrowserProfiles.safeNormalizeHighlight(selectedColor);
        combo.setSelectedItem(norm);
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(
                    JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                String code = value == null ? "" : String.valueOf(value);
                String label = code.isEmpty() ? "None" : Character.toUpperCase(code.charAt(0)) + code.substring(1);
                super.getListCellRendererComponent(list, label, index, isSelected, cellHasFocus);
                setIcon(BrowserProfiles.swatchIcon(code, 10));
                setIconTextGap(8);
                return this;
            }
        });
        return combo;
    }

    /**
     * Prompts the user to create a new named persistent browser profile and optionally choose an
     * auto-highlight color for Proxy HTTP history entries.
     */
    public static BrowserProfiles.ProfileInfo showNewProfileDialog(
            Component parent, boolean offerLaunch, boolean[] launchSelectedOut) {
        JTextField nameField = Ui.field("", 20);
        nameField.setToolTipText("Lowercase letters, digits, '-' or '_' (e.g. admin, user-a)");
        JComboBox<String> colorCombo = highlightCombo("");
        JCheckBox launchBox = offerLaunch ? Ui.check("Launch profile immediately", true) : null;

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints gc = new GridBagConstraints();
        gc.anchor = GridBagConstraints.WEST;
        gc.insets = new Insets(4, 0, 4, 10);
        gc.gridx = 0; gc.gridy = 0;
        form.add(Ui.label("Profile name:"), gc);
        gc.gridx = 1; gc.fill = GridBagConstraints.HORIZONTAL; gc.weightx = 1.0;
        gc.insets = new Insets(4, 0, 4, 0);
        form.add(nameField, gc);

        gc.gridx = 0; gc.gridy = 1; gc.fill = GridBagConstraints.NONE; gc.weightx = 0;
        gc.insets = new Insets(4, 0, 4, 10);
        form.add(Ui.label("History highlight:"), gc);
        gc.gridx = 1; gc.fill = GridBagConstraints.HORIZONTAL; gc.weightx = 1.0;
        gc.insets = new Insets(4, 0, 4, 0);
        form.add(colorCombo, gc);

        if (launchBox != null) {
            gc.gridx = 0; gc.gridy = 2; gc.gridwidth = 2; gc.insets = new Insets(8, 0, 0, 0);
            form.add(launchBox, gc);
        }

        while (true) {
            int res = JOptionPane.showConfirmDialog(parent, form, "New browser profile",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (res != JOptionPane.OK_OPTION) return null;
            String slug = nameField.getText() == null ? "" : nameField.getText().trim();
            String color = colorCombo.getSelectedItem() == null ? "" : String.valueOf(colorCombo.getSelectedItem());
            try {
                BrowserProfiles.ProfileInfo created = BrowserProfiles.createProfile(slug, color);
                if (launchSelectedOut != null && launchSelectedOut.length > 0 && launchBox != null) {
                    launchSelectedOut[0] = launchBox.isSelected();
                }
                return created;
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(parent, ex.getMessage(),
                        "New browser profile", JOptionPane.WARNING_MESSAGE);
            }
        }
    }
}
