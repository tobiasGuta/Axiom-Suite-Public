package opensuite.ui;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.awt.Dimension;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.util.concurrent.atomic.AtomicBoolean;

/** Verifies the bundled splash artwork, alpha transparency, headless/flag gating, and paint fallback. */
public final class SplashWindowTest {

    public void run() {
        Harness.suite("desktop splash screen");

        Harness.test("bundled splash renders as a non-empty card with transparent corners", () -> {
            BufferedImage img = SplashWindow.loadArtwork();
            Expect.isTrue(img != null, "splash PNG resource loads from " + SplashWindow.RESOURCE_PATH);
            Expect.isTrue(img.getWidth() > 0 && img.getHeight() > 0, "splash dimensions are positive");
            Expect.isTrue(img.getColorModel().hasAlpha(), "splash PNG has an alpha channel");

            int w = img.getWidth();
            int h = img.getHeight();
            int tl = (img.getRGB(0, 0) >>> 24) & 0xFF;
            int tr = (img.getRGB(w - 1, 0) >>> 24) & 0xFF;
            int bl = (img.getRGB(0, h - 1) >>> 24) & 0xFF;
            int br = (img.getRGB(w - 1, h - 1) >>> 24) & 0xFF;
            Expect.equal(tl, 0, "top-left corner is transparent");
            Expect.equal(tr, 0, "top-right corner is transparent");
            Expect.equal(bl, 0, "bottom-left corner is transparent");
            Expect.equal(br, 0, "bottom-right corner is transparent");

            Dimension scaled = SplashWindow.logicalSize(img);
            Expect.equal(scaled.width, SplashWindow.LOGICAL_WIDTH, "logical width is 680px");
            Expect.equal(scaled.height, 383, "logical height preserves 16:9 aspect ratio");
        });

        Harness.test("SplashWindow gates headless mode, test mode, and --no-splash safely", () -> {
            Expect.isFalse(SplashWindow.shouldShow(new String[0], true), "headless suppresses splash");
            Expect.isFalse(SplashWindow.shouldShow(new String[]{"--no-splash"}, false), "--no-splash suppresses splash");
            Expect.isFalse(SplashWindow.shouldShow(new String[]{"--print-scale"}, false), "--print-scale suppresses splash");

            Expect.isNull(SplashWindow.showIfAllowed(new String[]{"--no-splash"}, "dev"),
                    "--no-splash returns null without throwing");
            Expect.isNull(SplashWindow.showIfAllowed(new String[0], "dev"),
                    "test mode suppresses splash safely without throwing");

            AtomicBoolean ran = new AtomicBoolean(false);
            SplashWindow.finishAndRun(null, () -> ran.set(true));
            if (!javax.swing.SwingUtilities.isEventDispatchThread()) {
                try { javax.swing.SwingUtilities.invokeAndWait(() -> {}); }
                catch (Exception e) { throw new RuntimeException(e); }
            }
            Expect.isTrue(ran.get(), "finishAndRun(null, next) runs callback");
        });

        Harness.test("paintSplash renders transparent corners when translucent and #191A21 fallback otherwise", () -> {
            BufferedImage art = SplashWindow.loadArtwork();
            Dimension d = SplashWindow.logicalSize(art);

            BufferedImage transImg = new BufferedImage(d.width, d.height, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g1 = transImg.createGraphics();
            SplashWindow.paintSplash(g1, d.width, d.height, art, true, "Version dev", "Initializing workbench...");
            g1.dispose();
            Expect.equal((transImg.getRGB(0, 0) >>> 24) & 0xFF, 0, "translucent render keeps corner alpha == 0");

            BufferedImage solidImg = new BufferedImage(d.width, d.height, BufferedImage.TYPE_INT_ARGB);
            Graphics2D g2 = solidImg.createGraphics();
            SplashWindow.paintSplash(g2, d.width, d.height, art, false, "Version dev", "Building interface...");
            g2.dispose();
            Expect.equal(solidImg.getRGB(0, 0) & 0x00FFFFFF, SplashWindow.FALLBACK_BG.getRGB() & 0x00FFFFFF,
                    "opaque fallback fills #191A21 behind transparent corners");
        });
    }
}
