package opensuite.ui;

import javax.swing.*;
import javax.swing.text.Element;
import javax.swing.text.JTextComponent;
import java.awt.*;

/**
 * A line-number gutter for a text component, used as a scroll pane's row
 * header. Numbers follow the document's paragraph elements, so wrapped lines
 * keep one number and the gutter stays right when text is edited.
 */
public final class LineGutter extends JComponent {

    private static Color gutterText() {
        return Theme.MUTED;
    }

    private static Color ruleColor() {
        return Theme.BORDER;
    }

    /** Refreshes gutter font, background and repaints after a live theme change. */
    public void refreshTheme() {
        setFont(Theme.EDITOR_FONT);
        setBackground(Theme.CONTENT);
        revalidate();
        repaint();
    }

    private final JTextComponent text;
    private int maxNumber = -1;
    private int cachedHeight = -1;
    private int cachedLines = -1;
    private final javax.swing.event.DocumentListener docListener = new javax.swing.event.DocumentListener() {
        private void onLineChange() {
            int n = lines();
            if (n != cachedLines) {
                cachedLines = n;
                revalidate();
            }
            repaint();
        }
        public void insertUpdate(javax.swing.event.DocumentEvent e) { onLineChange(); }
        public void removeUpdate(javax.swing.event.DocumentEvent e) { onLineChange(); }
        public void changedUpdate(javax.swing.event.DocumentEvent e) { repaint(); }
    };

    public LineGutter(JTextComponent text) {
        this.text = text;
        setFont(Ui.MONO);
        setOpaque(true);
        setBackground(Theme.CONTENT);
        this.cachedLines = lines();
        text.getDocument().addDocumentListener(docListener);
        text.addPropertyChangeListener("font", e -> { setFont(text.getFont()); revalidate(); repaint(); });
        text.addPropertyChangeListener("document", e -> {
            if (e.getOldValue() instanceof javax.swing.text.Document oldDoc) {
                oldDoc.removeDocumentListener(docListener);
            }
            if (e.getNewValue() instanceof javax.swing.text.Document newDoc) {
                newDoc.addDocumentListener(docListener);
            }
            cachedLines = -1;
            revalidate();
            repaint();
        });
        text.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentResized(java.awt.event.ComponentEvent e) {
                int h = text.getHeight();
                if (h != cachedHeight) {
                    cachedHeight = h;
                    revalidate();
                    repaint();
                }
            }
        });
    }

    private int lines() {
        return text.getDocument().getDefaultRootElement().getElementCount();
    }

    /** The number each line carries, 0 for none; null to count every line. */
    private int[] numbers;

    /**
     * Number the lines by a source they were laid out from: entry {@code i} is
     * the number line {@code i} shows, or 0 for a line that continues the one
     * above. Null, or a list that no longer fits the text, counts every line.
     */
    public void setNumbers(int[] numbers) {
        this.numbers = numbers;
        if (numbers == null) {
            this.maxNumber = -1;
        } else {
            int top = 1;
            for (int v : numbers) {
                if (v > top) top = v;
            }
            this.maxNumber = top;
        }
        revalidate();
        repaint();
    }

    private int highest() {
        int n = lines();
        if (numbers == null || numbers.length != n) return n;
        return maxNumber;
    }

    @Override public Dimension getPreferredSize() {
        FontMetrics fm = getFontMetrics(getFont());
        int digits = Math.max(2, String.valueOf(highest()).length());
        int vpH = (getParent() instanceof JViewport vp) ? vp.getExtentSize().height : 0;
        int h = text.getHeight();
        if (h <= 0) {
            h = cachedHeight > 0 ? cachedHeight : Math.max(fm.getHeight(), lines() * fm.getHeight());
        }
        // Two digits of room at least, then 7px that end in the rule.
        return new Dimension(fm.charWidth('0') * digits + 7, Math.max(h, vpH));
    }

    @Override protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setColor(getBackground());
        g2.fillRect(0, 0, getWidth(), getHeight());
        // An empty message that cannot be typed into shows nothing at all: no
        // rule, no line "1". One that can shows its first line, ready for text.
        if (text.getDocument().getLength() == 0 && !text.isEditable()) { g2.dispose(); return; }
        g2.setColor(ruleColor());
        g2.fillRect(getWidth() - 1, 0, 1, getHeight());
        opensuite.ui.Theme.textSmoothing(g2);
        g2.setFont(getFont());
        g2.setColor(gutterText());
        FontMetrics fm = g2.getFontMetrics();
        Element root = text.getDocument().getDefaultRootElement();
        Rectangle clip = g2.getClipBounds();
        if (clip == null) clip = new Rectangle(0, 0, getWidth(), getHeight());
        int n = root.getElementCount();
        int[] shown = numbers != null && numbers.length == n ? numbers : null;
        int start = 0;
        if (n > 1 && clip.y > 0) {
            int docLen = text.getDocument().getLength();
            int off = text.viewToModel2D(new Point(0, clip.y));
            if (off >= 0) {
                int idx = root.getElementIndex(Math.min(off, docLen));
                start = Math.max(0, idx - 1);
                while (start > 0) {
                    try {
                        java.awt.geom.Rectangle2D prev = text.modelToView2D(root.getElement(start).getStartOffset());
                        if (prev == null || prev.getY() <= clip.y) break;
                    } catch (javax.swing.text.BadLocationException ignore) {
                        break;
                    }
                    start--;
                }
            }
        }
        for (int i = start; i < n; i++) {
            if (shown != null && shown[i] == 0) continue;
            try {
                java.awt.geom.Rectangle2D r = text.modelToView2D(root.getElement(i).getStartOffset());
                if (r == null) continue;
                int y = (int) r.getY(), h = (int) r.getHeight();
                if (y + h < clip.y) continue;
                if (y > clip.y + clip.height) break;
                String s = String.valueOf(shown != null ? shown[i] : i + 1);
                g2.drawString(s, getWidth() - 5 - fm.stringWidth(s), y + fm.getAscent());
            } catch (javax.swing.text.BadLocationException ignore) { }
        }
        g2.dispose();
    }
}
