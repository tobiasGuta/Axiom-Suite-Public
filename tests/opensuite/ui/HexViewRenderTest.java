package opensuite.ui;

import opensuite.core.Settings;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import javax.swing.JFrame;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ScrollPaneConstants;
import javax.swing.SwingUtilities;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Verifies canonical {@link HexView} byte fidelity, dynamic font-metric column sizing,
 * unsigned high-bit and control/null rendering, narrow viewport horizontal scrolling,
 * and genuine rendered glyph metrics across themes and typography scales.
 */
public final class HexViewRenderTest {

    public void run() {
        Harness.suite("HexView rendering and metrics");

        Harness.test("HexView renders exact hex bytes, offsets, CRLF, nulls, high-bit, and ASCII without clipping", () -> {
            byte[] headerBytes = "GET /ok\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            byte[] binBytes = new byte[256];
            for (int i = 0; i < 256; i++) binBytes[i] = (byte) i;
            byte[] combined = new byte[headerBytes.length + binBytes.length];
            System.arraycopy(headerBytes, 0, combined, 0, headerBytes.length);
            System.arraycopy(binBytes, 0, combined, headerBytes.length, binBytes.length);

            try {
                SwingUtilities.invokeAndWait(() -> {
                    Settings s = new Settings();
                    for (ThemeProfile profile : new ThemeProfile[] {
                            ThemeProfile.light(), ThemeProfile.dark(), ThemeProfile.slateTeal() }) {
                        for (int fontSize : new int[] { 11, 13, 15, 18 }) {
                            ThemeProfile configured = profile
                                    .withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, String.valueOf(fontSize));
                            ThemeManager.apply(configured, s);

                            HexView hv = new HexView(false);
                            hv.setData(combined);
                            // Narrow viewport like 1366x768 half-split + Inspector
                            hv.setSize(new Dimension(380, 260));
                            hv.doLayout();

                            JTable table = hv.table();
                            table.setSize(table.getPreferredSize());
                            table.doLayout();

                            Expect.equal(table.getAutoResizeMode(), JTable.AUTO_RESIZE_OFF,
                                    "HexView keeps AUTO_RESIZE_OFF in narrow viewport");
                            Expect.isTrue(Boolean.TRUE.equals(table.getClientProperty(Ui.KEEP_WIDTHS)),
                                    "HexView sets Ui.KEEP_WIDTHS");
                            JScrollPane sp = (JScrollPane) SwingUtilities.getAncestorOfClass(JScrollPane.class, table);
                            Expect.notNull(sp, "HexView wraps table in JScrollPane");
                            Expect.equal(sp.getHorizontalScrollBarPolicy(),
                                    ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED,
                                    "HexView enables horizontal scrollbar for narrow viewports");

                            FontMetrics fm = table.getFontMetrics(table.getFont());
                            int offsetColW = table.getColumnModel().getColumn(0).getWidth();
                            int hexCol1W = table.getColumnModel().getColumn(1).getWidth();
                            int asciiColW = table.getColumnModel().getColumn(17).getWidth();

                            Expect.isTrue(offsetColW >= fm.stringWidth("00000000") + 12,
                                    "Offset col unclipped at " + fontSize + "px: w=" + offsetColW);
                            Expect.isTrue(hexCol1W >= fm.stringWidth("ff") + 8,
                                    "Hex col unclipped at " + fontSize + "px: w=" + hexCol1W);
                            Expect.isTrue(asciiColW >= fm.stringWidth("0123456789abcdef") + 12,
                                    "ASCII col unclipped at " + fontSize + "px: w=" + asciiColW);

                            // Independently verify model values for headers, CRLF, nulls, and high-bit 0x80..0xff
                            Expect.equal(table.getValueAt(0, 0), "00000000", "row 0 offset");
                            Expect.equal(table.getValueAt(0, 1), "47", "G -> 47");
                            Expect.equal(table.getValueAt(0, 8), "0d", "CR -> 0d");
                            Expect.equal(table.getValueAt(0, 9), "0a", "LF -> 0a");
                            Expect.equal(table.getValueAt(0, 17), "GET /ok..Host: x", "ASCII row 0 with CRLF dots");

                            // Bin byte 0x00 sits at combined index headerBytes.length (20) -> row 1, byte offset 4 (col 5)
                            Expect.equal(table.getValueAt(1, 5), "00", "0x00 byte");
                            // Byte 0x7f sits at combined index 20 + 127 = 147 -> row 9, col 4 (offset 3 + 1)
                            Expect.equal(table.getValueAt(9, 4), "7f", "0x7f DEL byte");
                            // Byte 0x80 sits at combined index 148 -> row 9, col 5
                            Expect.equal(table.getValueAt(9, 5), "80", "0x80 high-bit byte");
                            // Byte 0xff sits at combined index 275 -> row 17, col 4
                            Expect.equal(table.getValueAt(17, 4), "ff", "0xff byte");

                            // Paint actual pixels offscreen and verify multi-digit ink span in cell (0,1)="47" and (0,0)="00000000"
                            BufferedImage img = new BufferedImage(850, 260, BufferedImage.TYPE_INT_ARGB);
                            Graphics2D g = img.createGraphics();
                            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                            hv.setSize(new Dimension(850, 260));
                            hv.validate();
                            hv.paintAll(g);
                            g.dispose();

                            int col1Span = horizontalInkSpan(img, table, sp, 0, 1);
                            int expectedTwoCharMin = Math.max(8, fm.stringWidth("47") - 5);
                            Expect.isTrue(col1Span >= expectedTwoCharMin,
                                    "Rendered hex cell (0,1) '47' at " + fontSize + "px (" + profile.id()
                                            + ") inkSpan=" + col1Span + " >= " + expectedTwoCharMin);

                            int col0Span = horizontalInkSpan(img, table, sp, 0, 0);
                            Expect.isTrue(col0Span >= fm.stringWidth("00000000") - 8,
                                    "Rendered offset cell '00000000' inkSpan=" + col0Span);
                        }
                    }

                    // Immutability check + live font upgrade preservation
                    byte[] sample = "AB\r\n\0\u00ff".getBytes(StandardCharsets.ISO_8859_1);
                    byte[] copy = sample.clone();
                    HexView live = new HexView(false);
                    live.setData(copy);
                    copy[0] = 'Z';
                    Expect.isTrue(Arrays.equals(live.getData(), sample), "setData clones input array");
                    byte[] out = live.getData();
                    out[0] = 'Q';
                    Expect.isTrue(Arrays.equals(live.getData(), sample), "getData returns defensive clone");

                    // Live typography switch must preserve scroll position and dynamically widen byte columns.
                    byte[] longPayload = new byte[512];
                    for (int i = 0; i < longPayload.length; i++) longPayload[i] = (byte) i;
                    ThemeManager.apply(ThemeProfile.light().withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "11"), s);
                    HexView dynamic = new HexView(false);
                    dynamic.setData(longPayload);
                    dynamic.setSize(new Dimension(380, 220));
                    dynamic.validate();
                    JTable dt = dynamic.table();
                    JScrollPane dsp = (JScrollPane) SwingUtilities.getAncestorOfClass(JScrollPane.class, dt);
                    dsp.getViewport().setViewPosition(new Point(40, 32));
                    int beforeW = dt.getColumnModel().getColumn(1).getWidth();
                    ThemeManager.apply(ThemeProfile.slateTeal().withStyleProperty(ThemeProfile.S_EDITOR_FONT_SIZE, "18"), s);
                    dynamic.doLayout();
                    FontMetrics fm18 = dt.getFontMetrics(dt.getFont());
                    int afterW = dt.getColumnModel().getColumn(1).getWidth();
                    Expect.isTrue(afterW >= fm18.stringWidth("ff") + 8 && afterW > beforeW,
                            "Live font scale widens HexView columns: before=" + beforeW + " after=" + afterW);
                    Expect.isTrue(dsp.getViewport().getViewPosition().x >= 40,
                            "Live font scale preserves horizontal scroll offset: " + dsp.getViewport().getViewPosition());
                });
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    private static int horizontalInkSpan(BufferedImage img, JTable table, Component root, int row, int col) {
        Rectangle r = table.getCellRect(row, col, true);
        Point off = SwingUtilities.convertPoint(table, r.x, r.y, root);
        int x0 = Math.max(0, off.x);
        int y0 = Math.max(0, off.y);
        int x1 = Math.min(img.getWidth(), off.x + r.width);
        int y1 = Math.min(img.getHeight(), off.y + r.height);
        Color bg = Theme.CONTENT;
        int minX = Integer.MAX_VALUE;
        int maxX = Integer.MIN_VALUE;
        for (int y = y0; y < y1; y++) {
            for (int x = x0; x < x1; x++) {
                Color px = new Color(img.getRGB(x, y));
                int diff = Math.abs(px.getRed() - bg.getRed())
                        + Math.abs(px.getGreen() - bg.getGreen())
                        + Math.abs(px.getBlue() - bg.getBlue());
                if (diff > 35) {
                    minX = Math.min(minX, x);
                    maxX = Math.max(maxX, x);
                }
            }
        }
        return maxX >= minX ? (maxX - minX + 1) : 0;
    }

    public static void main(String[] args) {
        Theme.install();
        new HexViewRenderTest().run();
        System.exit(Harness.report());
    }
}
