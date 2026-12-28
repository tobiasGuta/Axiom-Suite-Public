package opensuite.ui;

import opensuite.core.Bytes;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;

/** A 16-column hex editor with an offset gutter and an ASCII column. */
public class HexView extends JPanel {

    private byte[] data = new byte[0];
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JScrollPane scroll;
    private boolean editable;
    private int markStart = -1, markEnd = -1;

    public HexView(boolean editable) {
        super(new BorderLayout());
        this.editable = editable;
        table.putClientProperty(Ui.KEEP_WIDTHS, Boolean.TRUE);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setFillsViewportHeight(true);
        table.getTableHeader().setReorderingAllowed(false);
        table.getTableHeader().setResizingAllowed(true);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setCellSelectionEnabled(true);

        javax.swing.table.TableCellRenderer headerRenderer = new javax.swing.table.DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(
                    JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, foc, r, c);
                Font hf = Theme.EDITOR_FONT != null ? Theme.EDITOR_FONT : Ui.MONO;
                setFont(hf);
                setBackground(Theme.HEADER);
                setForeground(Theme.TEXT);
                setOpaque(true);
                setHorizontalAlignment(c == 0 ? RIGHT : c == 17 ? LEFT : CENTER);
                setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                        BorderFactory.createEmptyBorder(3, c == 0 ? 6 : c == 17 ? 8 : 2, 3, c == 0 ? 6 : c == 17 ? 6 : 2)));
                return comp;
            }
        };
        table.getTableHeader().setDefaultRenderer(headerRenderer);

        DefaultTableCellRenderer cells = new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(
                    JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, foc, r, c);
                Font f = Theme.EDITOR_FONT != null ? Theme.EDITOR_FONT : Ui.MONO;
                setFont(f);
                setOpaque(true);
                int offset = 16 * r + c - 1;
                boolean marked = c > 0 && c <= 16 && offset >= markStart && offset < markEnd;
                setBackground(sel || marked ? Theme.ACCENT_LIGHT : Theme.CONTENT);
                if (c == 0) {
                    setForeground(sel ? Theme.TEXT : Theme.HEX_OFFSET);
                    setHorizontalAlignment(RIGHT);
                    setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
                } else if (c == 17) {
                    setForeground(sel ? Theme.TEXT : Theme.HEX_ASCII);
                    setHorizontalAlignment(LEFT);
                    setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 6));
                } else {
                    setForeground(Theme.TEXT);
                    setHorizontalAlignment(CENTER);
                    setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 2));
                }
                return comp;
            }
        };
        for (int i = 0; i < 18; i++) table.getColumnModel().getColumn(i).setCellRenderer(cells);

        scroll = Ui.scroll(table);
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        add(scroll, BorderLayout.CENTER);
        refreshTheme();
        Theme.bind(this, this::refreshTheme);
    }

    private void sizeColumns() {
        Font cellFont = Theme.EDITOR_FONT != null ? Theme.EDITOR_FONT : Ui.MONO;
        Font headerFont = table.getTableHeader() != null && table.getTableHeader().getFont() != null
                ? table.getTableHeader().getFont() : cellFont;
        FontMetrics fm = table.getFontMetrics(cellFont);
        FontMetrics hfm = table.getTableHeader() != null ? table.getTableHeader().getFontMetrics(headerFont) : fm;

        int offsetW = Math.max(fm.stringWidth("00000000") + 16, hfm.stringWidth("Offset") + 16);
        int hexSample = Math.max(Math.max(fm.stringWidth("ff"), fm.stringWidth("FF")),
                Math.max(fm.stringWidth("88"), fm.stringWidth("00")));
        int hdrSample = Math.max(hfm.stringWidth("0f"), hfm.stringWidth("ff"));
        int byteW = Math.max(30, Math.max(hexSample + 10, hdrSample + 10));
        int asciiSample = Math.max(fm.stringWidth("WWWWWWWWWWWWWWWW"), fm.stringWidth("0123456789abcdef"));
        int asciiW = Math.max(asciiSample + 18, hfm.stringWidth("ASCII") + 16);

        javax.swing.table.TableColumnModel cm = table.getColumnModel();
        setColumnWidth(cm.getColumn(0), offsetW);
        for (int i = 1; i <= 16; i++) setColumnWidth(cm.getColumn(i), byteW);
        setColumnWidth(cm.getColumn(17), asciiW);
        table.revalidate();
        if (table.getTableHeader() != null) {
            table.getTableHeader().revalidate();
            table.getTableHeader().resizeAndRepaint();
        }
    }

    private static void setColumnWidth(javax.swing.table.TableColumn col, int width) {
        col.setMinWidth(width);
        col.setPreferredWidth(width);
        col.setWidth(width);
    }

    public JTable table() { return table; }

    public JScrollPane scrollPane() { return scroll; }

    void markBytes(int start, int end) {
        markStart = start;
        markEnd = end;
        if (start >= 0 && start < data.length && end <= data.length) {
            table.scrollRectToVisible(table.getCellRect(start / 16, start % 16 + 1, true));
        }
        table.repaint();
    }

    public void setData(byte[] b) {
        markStart = markEnd = -1;
        this.data = b == null ? new byte[0] : b.clone();
        model.fireTableDataChanged();
    }

    public byte[] getData() { return data.clone(); }

    public void setEditable(boolean b) { this.editable = b; }

    /** Updates table fonts, row heights, column metrics, and cell colors after a live theme switch. */
    public void refreshTheme() {
        Point viewPos = scroll != null ? scroll.getViewport().getViewPosition() : null;

        Font font = Theme.EDITOR_FONT != null ? Theme.EDITOR_FONT : Ui.MONO;
        table.putClientProperty(Ui.KEEP_WIDTHS, Boolean.TRUE);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setFont(font);
        FontMetrics fm = table.getFontMetrics(font);
        table.setRowHeight(Math.max(Theme.TABLE_ROW_HEIGHT, Math.max(fm.getHeight() + 6, font.getSize() + 8)));
        table.setShowGrid(Theme.TABLE_SHOW_GRID);
        table.setBackground(Theme.CONTENT);
        table.setForeground(Theme.TEXT);
        table.setSelectionBackground(Theme.ACCENT_LIGHT);
        table.setSelectionForeground(Theme.TEXT);
        table.setGridColor(Theme.BORDER);
        if (scroll != null) {
            scroll.getViewport().setBackground(Theme.CONTENT);
            scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        }
        if (table.getTableHeader() != null) {
            table.getTableHeader().setFont(font);
            table.getTableHeader().setBackground(Theme.HEADER);
            table.getTableHeader().setForeground(Theme.TEXT);
        }
        sizeColumns();

        if (viewPos != null && scroll != null) {
            scroll.getViewport().validate();
            scroll.getViewport().setViewPosition(viewPos);
        }
        revalidate();
        repaint();
    }

    private class Model extends AbstractTableModel {
        @Override public int getRowCount() { return (data.length + 15) / 16; }
        @Override public int getColumnCount() { return 18; }

        @Override public String getColumnName(int c) {
            if (c == 0 || c == 17) return " ";
            return Integer.toHexString(c - 1);
        }

        @Override public Object getValueAt(int row, int col) {
            int base = row * 16;
            if (col == 0) return String.format("%08x", base);
            if (col == 17) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 16; i++) {
                    int idx = base + i;
                    if (idx >= data.length) break;
                    int v = data[idx] & 0xff;
                    sb.append(v >= 32 && v <= 126 ? (char) v : '.');
                }
                return sb.toString();
            }
            int idx = base + col - 1;
            if (idx >= data.length) return "";
            return String.format("%02x", data[idx] & 0xff);
        }

        @Override public boolean isCellEditable(int row, int col) {
            if (!editable || col == 0 || col == 17) return false;
            return row * 16 + col - 1 < data.length;
        }

        @Override public void setValueAt(Object v, int row, int col) {
            int idx = row * 16 + col - 1;
            if (idx < 0 || idx >= data.length) return;
            try {
                int b = Integer.parseInt(String.valueOf(v).trim(), 16);
                data[idx] = (byte) b;
                fireTableRowsUpdated(row, row);
            } catch (Exception ignored) {}
        }
    }
}
