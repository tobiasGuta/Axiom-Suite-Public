package opensuite.ui;

import javax.swing.*;
import java.awt.*;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Service-free presentation strip above Site map and Proxy history indicating
 * that out-of-scope Proxy traffic is no longer recorded, with a Re-enable button
 * and transient dismiss toggle.
 */
public final class OutOfScopeBanner extends JPanel {

    private final BooleanSupplier shouldShow;
    private boolean dismissed;

    public OutOfScopeBanner(BooleanSupplier shouldShow, Runnable onReenable, Consumer<Runnable> bindUpdates) {
        super(new BorderLayout());
        this.shouldShow = shouldShow == null ? () -> false : shouldShow;
        setOpaque(false);
        setBorder(Ui.pad(5, 10, 0, 10));
        JPanel band = new JPanel(new BorderLayout()) {
            @Override protected void paintComponent(Graphics g) {
                g.setColor(Theme.CONTROL_TINT);
                g.fillRect(0, 0, getWidth(), getHeight());
            }
        };
        band.setOpaque(false);
        band.setBorder(Ui.pad(1, 10, 1, 8));
        super.add(band, BorderLayout.CENTER);

        JLabel text = Ui.label("Logging of out-of-scope Proxy traffic is disabled");
        text.setIcon(ToolIcons.info());
        text.setIconTextGap(8);
        JButton reenable = Ui.button("Re-enable", "Resume logging of out-of-scope traffic");
        reenable.addActionListener(e -> {
            dismissed = false;
            if (onReenable != null) onReenable.run();
        });
        JPanel middle = new JPanel(new FlowLayout(FlowLayout.CENTER, 12, 0));
        middle.setOpaque(false);
        middle.add(text);
        middle.add(reenable);
        band.add(middle, BorderLayout.CENTER);

        JButton close = new JButton(Glyphs.cross(14, Theme.TEXT));
        close.setMargin(new Insets(2, 4, 2, 4));
        close.setBorderPainted(false);
        close.setContentAreaFilled(false);
        close.setFocusable(false);
        close.setToolTipText("hide this message");
        close.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        close.addActionListener(e -> { dismissed = true; refresh(); });
        band.add(close, BorderLayout.EAST);

        if (bindUpdates != null) {
            bindUpdates.accept(() -> {
                if (!this.shouldShow.getAsBoolean()) dismissed = false;
                if (SwingUtilities.isEventDispatchThread()) refresh();
                else SwingUtilities.invokeLater(this::refresh);
            });
        }
        refresh();
    }

    public void refresh() {
        setVisible(!dismissed && shouldShow.getAsBoolean());
        revalidate();
        repaint();
    }
}
