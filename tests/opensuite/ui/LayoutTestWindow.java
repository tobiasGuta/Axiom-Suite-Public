package opensuite.ui;

import java.awt.Component;
import javax.swing.JFrame;
import opensuite.testkit.Expect;

/** Give the Swing content an exact viewport even when the desktop clamps native window sizes. */
final class LayoutTestWindow extends JFrame {
    private final Component view;

    LayoutTestWindow(Component view, int width, int height) {
        super("Layout test");
        this.view = view;
        setLayout(null);
        add(view);
        sizeView(width, height);
    }

    void sizeView(int width, int height) {
        setSize(width, height);
        view.setBounds(0, 0, width, height);
        if (!isVisible()) setVisible(true);
        validate();
        Expect.equal(view.getWidth(), width, "layout viewport width");
        Expect.equal(view.getHeight(), height, "layout viewport height");
    }
}
