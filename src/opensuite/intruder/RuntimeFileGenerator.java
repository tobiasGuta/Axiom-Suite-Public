package opensuite.intruder;

import opensuite.ui.Ui;

import javax.swing.*;
import java.awt.*;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.LineNumberReader;
import java.util.List;

/** Streams payloads from a file, one per line. */
class RuntimeFileGenerator extends AbstractGenerator {

    private final JTextField pathField = Ui.field("");
    private final JLabel countLabel = Ui.label("no file selected");
    private final JPanel panel;
    private int lines = -1;

    RuntimeFileGenerator() {
        pathField.setEditable(false);
        JButton choose = Ui.button("select file ...");
        choose.addActionListener(e -> choose());
        panel = Ui.vbox(Ui.form("File:", Ui.row(pathField, choose)), countLabel);
    }

    private void choose() {
        JFileChooser fc = new opensuite.ui.FileChooser();
        if (fc.showOpenDialog(panel) != JFileChooser.APPROVE_OPTION) return;
        pathField.setText(fc.getSelectedFile().getAbsolutePath());
        countLines();
        fire();
    }

    private FileReader open() throws java.io.IOException {
        java.io.File file = new java.io.File(pathField.getText());
        if (!file.isFile()) throw new java.io.IOException("Expected a regular file");
        // Bound even a file with no line breaks before readLine allocates it.
        if (file.length() > RunMemory.PREPARATION / 4) throw new RunMemory.Limit();
        return new FileReader(file);
    }

    private void countLines() {
        lines = 0;
        try (LineNumberReader r = new LineNumberReader(open())) {
            while (r.readLine() != null) lines++;
            countLabel.setText(lines + " lines");
        } catch (RunMemory.Limit e) {
            lines = -1;
            countLabel.setText("File exceeds the Intruder memory budget");
        } catch (Exception e) {
            lines = -1;
            countLabel.setText("Could not read file");
        }
    }

    @Override public String label() { return " runtime file"; }
    @Override public JComponent config() { return panel; }

    @Override public List<String> generate() {
        List<String> out = RunMemory.strings();
        if (pathField.getText().isEmpty()) return out;
        try (BufferedReader r = new BufferedReader(open())) {
            String line;
            while (out.size() < CAP && (line = r.readLine()) != null) out.add(line);
        } catch (java.io.IOException ignored) { return List.of(); }
        return out;
    }

    @Override public int count() { return lines; }
}
