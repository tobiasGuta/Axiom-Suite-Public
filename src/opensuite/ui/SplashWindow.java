package opensuite.ui;

import javax.imageio.ImageIO;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JWindow;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.AlphaComposite;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GraphicsDevice;
import java.awt.GraphicsEnvironment;
import java.awt.HeadlessException;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Window;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Frameless, alpha-transparent startup splash window for desktop GUI launches.
 *
 * <p>Displays the bundled prism artwork in a rounded card scaled to
 * {@value #LOGICAL_WIDTH}px logical width with the current Axiom Suite version label
 * and startup status underneath {@code Axiom Suite}, falling back to a solid dark
 * background if per-pixel translucency is unsupported by the windowing environment.
 */
public final class SplashWindow extends JWindow {

    public static final String RESOURCE_PATH = "/opensuite/ui/icons/axiom-splash.png";
    public static final int LOGICAL_WIDTH = 680;
    public static final long MIN_DISPLAY_MS = 400L;

    static final Color FALLBACK_BG = new Color(0x19, 0x1A, 0x21);
    static final Color VERSION_FG = new Color(0xB8, 0xB9, 0xC7);
    static final Color STATUS_FG = new Color(0xBE, 0xCE, 0xEA);

    private final BufferedImage artwork;
    private final String versionLabel;
    private final boolean translucent;
    private volatile String statusText = "";
    private long shownAtNanos;
    private boolean dismissed;
    private Runnable onDismiss;
    private Timer minTimer;

    private SplashWindow(BufferedImage artwork, String version) {
        super((Window) null);
        this.artwork = artwork;
        this.versionLabel = (version == null || version.isBlank()) ? "" : "Version " + version.trim();

        boolean support = false;
        try {
            GraphicsDevice gd = GraphicsEnvironment.getLocalGraphicsEnvironment().getDefaultScreenDevice();
            support = gd != null && gd.isWindowTranslucencySupported(
                    GraphicsDevice.WindowTranslucency.PERPIXEL_TRANSLUCENT);
        } catch (Throwable ignored) {
            support = false;
        }
        if (support) {
            try {
                setBackground(new Color(0, 0, 0, 0));
                getRootPane().setOpaque(false);
            } catch (RuntimeException ex) {
                support = false;
            }
        }
        if (!support) {
            setBackground(FALLBACK_BG);
        }
        this.translucent = support;

        Dimension size = logicalSize(artwork);
        JPanel canvas = new JPanel() {
            @Override protected void paintComponent(Graphics g) {
                paintSplash((Graphics2D) g, getWidth(), getHeight(),
                        SplashWindow.this.artwork, SplashWindow.this.translucent,
                        SplashWindow.this.versionLabel, SplashWindow.this.statusText);
            }
        };
        canvas.setOpaque(!support);
        canvas.setPreferredSize(size);
        setContentPane(canvas);
        if (getContentPane() instanceof JComponent jc) {
            jc.setOpaque(!support);
        }

        MouseAdapter clickToDismiss = new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) {
                dismissNow();
            }
        };
        canvas.addMouseListener(clickToDismiss);
        addMouseListener(clickToDismiss);

        pack();
        centerOnPrimaryScreen();
    }

    private void centerOnPrimaryScreen() {
        try {
            Rectangle bounds = GraphicsEnvironment.getLocalGraphicsEnvironment()
                    .getDefaultScreenDevice().getDefaultConfiguration().getBounds();
            int x = bounds.x + Math.max(0, (bounds.width - getWidth()) / 2);
            int y = bounds.y + Math.max(0, (bounds.height - getHeight()) / 2);
            setLocation(x, y);
        } catch (HeadlessException ignored) {
            setLocationRelativeTo(null);
        }
    }

    /** Load the bundled splash PNG artwork, or {@code null} if unavailable. */
    public static BufferedImage loadArtwork() {
        try (InputStream in = SplashWindow.class.getResourceAsStream(RESOURCE_PATH)) {
            if (in == null) return null;
            BufferedImage image = ImageIO.read(in);
            if (image == null) return null;
            int w = image.getWidth(), h = image.getHeight();
            BufferedImage card = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g = card.createGraphics();
            try {
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int arc = w / 22;
                g.fillRoundRect(0, 0, w, h, arc, arc);
                g.setComposite(AlphaComposite.SrcIn);
                g.drawImage(image, 0, 0, null);
            } finally {
                g.dispose();
            }
            return card;
        } catch (Exception e) {
            return null;
        }
    }

    /** Target logical window size for {@value #LOGICAL_WIDTH}px width preserving image aspect ratio. */
    static Dimension logicalSize(BufferedImage artwork) {
        int h = (artwork != null && artwork.getWidth() > 0 && artwork.getHeight() > 0)
                ? Math.max(200, (int) Math.round((double) artwork.getHeight() * LOGICAL_WIDTH / artwork.getWidth()))
                : 383;
        return new Dimension(LOGICAL_WIDTH, h);
    }

    /** True when the splash should be shown for the current desktop launch. */
    public static boolean shouldShow(String[] args) {
        return shouldShow(args, GraphicsEnvironment.isHeadless());
    }

    static boolean shouldShow(String[] args, boolean headless) {
        if (headless) return false;
        if (Boolean.getBoolean("opensuite.test.inMemorySettings")) return false;
        if (Boolean.getBoolean("opensuite.noSplash")) return false;
        if (args != null) {
            for (String a : args) {
                if ("--no-splash".equals(a) || "--print-scale".equals(a)) return false;
            }
        }
        return true;
    }

    /**
     * Create and display the splash window early on normal desktop GUI launches.
     * Returns {@code null} in headless/test mode or when {@code --no-splash} is passed.
     */
    public static SplashWindow showIfAllowed(String[] args, String version) {
        if (!shouldShow(args)) return null;
        final BufferedImage artwork = loadArtwork();
        if (artwork == null) return null;

        final AtomicReference<SplashWindow> ref = new AtomicReference<>();
        Runnable showTask = () -> {
            try {
                SplashWindow w = new SplashWindow(artwork, version);
                w.shownAtNanos = System.nanoTime();
                w.setVisible(true);
                ref.set(w);
            } catch (Throwable ignored) {
                ref.set(null);
            }
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) {
                showTask.run();
            } else {
                SwingUtilities.invokeAndWait(showTask);
            }
        } catch (Exception ignored) {
            return null;
        }
        return ref.get();
    }

    static void paintSplash(Graphics2D g, int w, int h, BufferedImage artwork,
            boolean translucent, String versionLabel, String statusText) {
        if (g == null || w <= 0 || h <= 0) return;
        Graphics2D g2 = (Graphics2D) g.create();
        try {
            if (translucent) {
                g2.setComposite(AlphaComposite.Clear);
                g2.fillRect(0, 0, w, h);
                g2.setComposite(AlphaComposite.SrcOver);
            } else {
                g2.setColor(FALLBACK_BG);
                g2.fillRect(0, 0, w, h);
            }
            g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
            g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

            if (artwork != null) {
                g2.drawImage(artwork, 0, 0, w, h, null);
            }

            // Keep the type crisp on HiDPI displays and independent of the artwork.
            float scale = w / (float) LOGICAL_WIDTH;
            int textX = Math.round(w * 0.075f);
            g2.setFont(new Font(Font.SANS_SERIF, Font.BOLD, Math.round(38 * scale)));
            g2.setColor(Color.WHITE);
            g2.drawString("Axiom Suite", textX, Math.round(h * 0.46f));
            if (versionLabel != null && !versionLabel.isEmpty()) {
                g2.setFont(new Font(Font.MONOSPACED, Font.PLAIN, Math.round(12 * scale)));
                g2.setColor(VERSION_FG);
                g2.drawString(versionLabel, textX, Math.round(h * 0.55f));
            }
            if (statusText != null && !statusText.isBlank()) {
                int baseline = Math.round(h * 0.86f);
                g2.setColor(new Color(0x77e6fc));
                g2.fillOval(textX, baseline - Math.round(8 * scale), Math.round(7 * scale), Math.round(7 * scale));
                g2.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, Math.round(13 * scale)));
                g2.setColor(STATUS_FG);
                g2.drawString(statusText, textX + Math.round(16 * scale), baseline);
            }
        } finally {
            g2.dispose();
        }
    }

    /** Update the subtle startup status text on the splash card. */
    public void setStatus(String status) {
        this.statusText = status == null ? "" : status;
        if (dismissed) return;
        Runnable repaintTask = () -> {
            if (!dismissed) repaint();
        };
        if (SwingUtilities.isEventDispatchThread()) repaintTask.run();
        else SwingUtilities.invokeLater(repaintTask);
    }

    private long remainingMinimumMs() {
        long elapsedMs = (System.nanoTime() - shownAtNanos) / 1_000_000L;
        return Math.max(0L, MIN_DISPLAY_MS - elapsedMs);
    }

    /** Dismiss and dispose the splash window cleanly on the EDT. */
    public void dismissNow() {
        Runnable task = () -> {
            if (dismissed) return;
            dismissed = true;
            if (minTimer != null) {
                minTimer.stop();
                minTimer = null;
            }
            setVisible(false);
            dispose();
            Runnable cb = onDismiss;
            onDismiss = null;
            if (cb != null) cb.run();
        };
        if (SwingUtilities.isEventDispatchThread()) task.run();
        else SwingUtilities.invokeLater(task);
    }

    /**
     * Ensure the splash stays visible for at least {@value #MIN_DISPLAY_MS} ms (unless clicked
     * early), then dispose it on the EDT and invoke {@code next} to present the main UI.
     */
    public static void finishAndRun(SplashWindow splash, Runnable next) {
        Runnable runNow = next == null ? () -> {} : next;
        Runnable onEdt = () -> {
            if (splash == null || splash.dismissed) {
                runNow.run();
                return;
            }
            long remaining = splash.remainingMinimumMs();
            if (remaining <= 0L) {
                splash.dismissNow();
                runNow.run();
                return;
            }
            splash.onDismiss = runNow;
            Timer timer = new Timer((int) remaining, e -> splash.dismissNow());
            timer.setRepeats(false);
            splash.minTimer = timer;
            timer.start();
        };
        if (SwingUtilities.isEventDispatchThread()) onEdt.run();
        else SwingUtilities.invokeLater(onEdt);
    }
}
