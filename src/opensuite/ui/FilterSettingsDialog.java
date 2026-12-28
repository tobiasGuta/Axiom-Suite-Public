package opensuite.ui;

import opensuite.ui.api.HistoryFilterSpec;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.util.List;
import java.util.Map;

/**
 * Service-free canonical filter dialog for Proxy HTTP history and Target site map.
 * Supports structural/full-text filters across all modes, and optional script-mode
 * integration via {@link ScriptSupport} when permitted by host capability policy.
 */
public final class FilterSettingsDialog extends JDialog {

    /** Optional script filter support (desktop mode only). */
    public interface ScriptSupport {
        String signature();
        boolean available();
        List<String> apply(String source);
        Map<String, String> libraryScripts();
        String convertToScript(HistoryFilterSpec spec);
    }

    private final HistoryFilterSpec f;
    private final HistoryFilterSpec opened;
    private final Runnable onApply;
    private final boolean siteMap;
    private final ScriptSupport scriptSupport;

    private final JCheckBox inScope, hasResp, notFound, params;
    private final JCheckBox html, script, xml, json, css, images, otherText, otherBinary;
    private final JCheckBox s2, s3, s4, s5;
    private final JCheckBox extOnlyOn, extHideOn;
    private final JTextField extOnly, extHide;
    private final JCheckBox notes, highlighted, emptyFolders;
    private final JTextField term;
    private final JCheckBox regex, caseSensitive, negative;

    private final JTextArea scriptArea = new JTextArea(14, 72);
    private final JLabel scriptProblem = new JLabel(" ");
    private final CardLayout modeCards = new CardLayout();
    private final JPanel modes = new JPanel(modeCards);
    private JPanel modeSwitch;
    private JButton convert;
    private JButton hideAll;
    private boolean scriptMode;

    private final Map<String, Map<String, Boolean>> groups;
    private final Map<String, Map<String, Boolean>> groupsOpened = new java.util.LinkedHashMap<>();
    private final Map<String, Map<String, JCheckBox>> groupBoxes = new java.util.LinkedHashMap<>();

    public FilterSettingsDialog(Window owner, String title, HistoryFilterSpec filter, boolean siteMap,
                                Map<String, Map<String, Boolean>> groups, ScriptSupport scriptSupport,
                                Runnable onApply) {
        super(owner, title, ModalityType.APPLICATION_MODAL);
        this.groups = groups == null ? new java.util.LinkedHashMap<>() : groups;
        for (var g : this.groups.entrySet()) {
            groupsOpened.put(g.getKey(), new java.util.LinkedHashMap<>(g.getValue()));
            Map<String, JCheckBox> boxes = new java.util.LinkedHashMap<>();
            for (var b : g.getValue().entrySet()) boxes.put(b.getKey(), Ui.check(b.getKey(), b.getValue()));
            groupBoxes.put(g.getKey(), boxes);
        }
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        this.f = filter;
        this.opened = filter.copy();
        this.onApply = onApply;
        this.siteMap = siteMap;
        this.scriptSupport = scriptSupport;

        inScope = Ui.check("Show only in-scope items", f.inScopeOnly);
        hasResp = Ui.check(siteMap ? "Show only requested items" : "Hide items without responses", f.hideWithoutResponses);
        notFound = Ui.check("Hide not-found items", f.hideNotFound);
        params = Ui.check("Show only parameterised requests", f.parameterisedOnly);

        html = Ui.check("HTML", f.showHtml);
        script = Ui.check("Script", f.showScript);
        xml = Ui.check("XML", f.showXml);
        json = Ui.check("JSON", f.showJson);
        css = Ui.check("CSS", f.showCss);
        images = Ui.check("Images", f.showImages);
        otherText = Ui.check("Other text", f.showOtherText);
        otherBinary = Ui.check("Other binary", f.showOtherBinary);

        s2 = Ui.check("2xx  [success]", f.show2xx);
        s3 = Ui.check("3xx  [redirection]", f.show3xx);
        s4 = Ui.check("4xx  [request error]", f.show4xx);
        s5 = Ui.check("5xx  [server error]", f.show5xx);

        extOnlyOn = Ui.check("Show only:", f.extShowOnlyOn);
        extHideOn = Ui.check("Hide:", f.extHideOn);
        extOnly = Ui.field(f.extShowOnly);
        extHide = Ui.field(f.extHide);

        notes = Ui.check("Show only items with notes", f.notesOnly);
        highlighted = Ui.check("Show only highlighted items", f.highlightedOnly);
        emptyFolders = Ui.check("Hide empty folders", f.hideEmptyFolders);

        term = Ui.field(f.searchTerm);
        regex = Ui.check("Regex", f.searchRegex);
        caseSensitive = Ui.check("Case sensitive", f.searchCaseSensitive);
        negative = Ui.check("Negative search", f.searchNegative);

        scriptMode = scriptSupport != null && f.scriptMode;
        scriptArea.setText(f.script);
        scriptArea.setFont(Ui.MONO);
        scriptArea.setTabSize(4);
        setContentPane(build());
        pack();
        setLocationRelativeTo(owner);
    }

    private JComponent build() {
        JPanel grid = new JPanel(new GridBagLayout());
        grid.setBorder(Ui.pad(12, 12, 6, 12));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(0, 0, 0, 12);
        c.anchor = GridBagConstraints.NORTHWEST;
        c.fill = GridBagConstraints.BOTH;
        c.gridy = 0;

        c.gridx = 0;
        grid.add(section("Filter by request type",
                siteMap ? stack(inScope, hasResp, params, notFound) : stack(inScope, hasResp, params)), c);
        c.gridx = 1;
        grid.add(section("Filter by MIME type",
                two(html, otherText, script, images, xml, json, css, otherBinary)), c);
        c.gridx = 2;
        grid.add(section("Filter by status code", stack(s2, s3, s4, s5)), c);
        if (siteMap) {
            c.gridx = 3;
            grid.add(section("Folders", stack(emptyFolders)), c);
        }
        List<String> extra = new java.util.ArrayList<>(groupBoxes.keySet());
        if (!extra.isEmpty()) {
            c.gridx = 3;
            grid.add(section(extra.get(0), two(groupBoxes.get(extra.get(0)).values().toArray(new JComponent[0]))), c);
        }

        c.gridy = 1;
        c.insets = new Insets(10, 0, 0, 12);
        c.gridx = 0;
        grid.add(section("Filter by search term", stack(term, row(regex), row(caseSensitive, negative))), c);
        c.gridx = 1;
        grid.add(section("Filter by file extension", Ui.form(extOnlyOn, extOnly, extHideOn, extHide)), c);
        c.gridx = 2;
        c.gridwidth = siteMap ? 2 : 1;
        grid.add(section("Filter by annotation", stack(notes, highlighted)), c);
        c.gridwidth = 1;
        if (extra.size() > 1) {
            c.gridx = 3;
            grid.add(section(extra.get(1), two(groupBoxes.get(extra.get(1)).values().toArray(new JComponent[0]))), c);
        }

        modes.add(grid, "settings");
        modes.add(scriptPanel(), "script");

        JButton showAll = Ui.button("Show all", "Show all items and clear all filters");
        JButton hideAll = Ui.button("Hide all", "Hide all content types");
        JButton revert = Ui.button("Revert changes", "Restore the settings in effect when the dialog opened");
        JButton apply = Ui.button("Apply");
        JButton applyClose = Ui.primaryButton("Apply & close", "Apply the filter and close");
        JButton cancel = Ui.button("Cancel");
        convert = Ui.button("Convert to script", "Write these settings as a filter script and switch to Script mode");
        convert.setIcon(Glyphs.exchange(14, Theme.TEXT));
        convert.setIconTextGap(6);
        if (scriptSupport == null) {
            convert.setEnabled(false);
            convert.setToolTipText("Unavailable in laboratory mode");
        }
        convert.addActionListener(e -> {
            if (scriptSupport == null) throw new SecurityException("Script conversion unavailable");
            HistoryFilterSpec now = f.copy();
            commitSettingsInto(now);
            scriptArea.setText(scriptSupport.convertToScript(now));
            scriptArea.setCaretPosition(0);
            setMode(true);
        });
        showAll.addActionListener(e -> {
            if (scriptMode) { scriptArea.setText("return true;"); scriptProblem.setText(" "); }
            else { load(cleared()); setGroups(null, true); }
        });
        hideAll.addActionListener(e -> setAllMime(false));
        revert.addActionListener(e -> {
            load(opened);
            setGroups(groupsOpened, false);
            scriptArea.setText(opened.script);
            scriptProblem.setText(" ");
            setMode(scriptSupport != null && opened.scriptMode);
        });
        apply.addActionListener(e -> commit());
        applyClose.addActionListener(e -> { if (commit()) dispose(); });
        cancel.addActionListener(e -> dispose());

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 6));
        buttons.add(showAll); buttons.add(hideAll); buttons.add(revert);
        JSeparator rule = new JSeparator(SwingConstants.VERTICAL);
        rule.setPreferredSize(new Dimension(1, 22));
        buttons.add(Box.createHorizontalStrut(6)); buttons.add(rule); buttons.add(Box.createHorizontalStrut(6));
        buttons.add(convert);
        buttons.add(cancel); buttons.add(apply); buttons.add(applyClose);
        this.hideAll = hideAll;

        modeSwitch = Ui.segmented(i -> {
            if (i == 1 && scriptSupport == null) {
                setMode(false);
                throw new SecurityException("Script mode unavailable");
            }
            setMode(i == 1);
        }, "Settings mode", "Script mode");
        if (scriptSupport == null && modeSwitch.getComponentCount() > 1 && modeSwitch.getComponent(1) instanceof JToggleButton tb) {
            tb.setEnabled(false);
            tb.setToolTipText("Unavailable in laboratory mode");
        }
        String sig = scriptSupport == null ? "Script mode unavailable" : scriptSupport.signature();
        JButton help = Glyphs.button(Glyphs.help(20, Theme.TEXT), "About the filter", () -> JOptionPane.showMessageDialog(this,
                "Settings mode filters by the boxes ticked. Script mode filters by a script: Java that is the body of\n"
                        + sig + "\nand returns true for each item to show.", getTitle(), JOptionPane.INFORMATION_MESSAGE));
        JButton gear = Glyphs.button(Glyphs.gear(20, Theme.TEXT), "Filter scripts in the library", null);
        if (scriptSupport == null) {
            gear.setEnabled(false);
            gear.setToolTipText("Unavailable in laboratory mode");
        }
        gear.addActionListener(e -> libraryMenu().show(gear, 0, gear.getHeight()));
        JPanel tools = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        tools.setOpaque(false);
        tools.add(help); tools.add(gear);
        JPanel top = new JPanel(new BorderLayout());
        top.setBorder(Ui.pad(12, 12, 0, 12));
        top.add(modeSwitch, BorderLayout.WEST);
        top.add(tools, BorderLayout.EAST);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(modes, BorderLayout.CENTER);
        root.add(buttons, BorderLayout.SOUTH);
        setMode(scriptMode);
        getRootPane().setDefaultButton(applyClose);
        return root;
    }

    private JComponent scriptPanel() {
        String sigText = scriptSupport == null ? "boolean matches(...) {" : scriptSupport.signature() + " {";
        JLabel sig = new JLabel(sigText);
        sig.setFont(Ui.MONO);
        sig.setForeground(Theme.MUTED);
        JLabel end = new JLabel("}");
        end.setFont(Ui.MONO);
        end.setForeground(Theme.MUTED);
        scriptProblem.setForeground(Theme.ACCENT);
        JPanel south = new JPanel(new BorderLayout());
        south.add(end, BorderLayout.NORTH);
        south.add(scriptProblem, BorderLayout.SOUTH);
        JPanel p = new JPanel(new BorderLayout(0, 4));
        p.setBorder(Ui.pad(12, 12, 6, 12));
        p.add(sig, BorderLayout.NORTH);
        p.add(new JScrollPane(scriptArea), BorderLayout.CENTER);
        p.add(south, BorderLayout.SOUTH);
        return p;
    }

    private void setMode(boolean script) {
        if (script && scriptSupport == null) script = false;
        scriptMode = script;
        modeCards.show(modes, script ? "script" : "settings");
        int i = 0;
        for (Component c : modeSwitch.getComponents()) {
            if (c instanceof JToggleButton t) { t.setSelected((i == 1) == script); t.repaint(); i++; }
        }
        if (convert != null) convert.setVisible(!script);
        if (hideAll != null) hideAll.setVisible(!script);
    }

    private JPopupMenu libraryMenu() {
        JPopupMenu m = new JPopupMenu();
        Map<String, String> saved = scriptSupport == null ? Map.of() : scriptSupport.libraryScripts();
        if (saved.isEmpty()) {
            JMenuItem none = new JMenuItem("No filter scripts in the library");
            none.setEnabled(false);
            m.add(none);
        }
        for (var e : saved.entrySet()) {
            JMenuItem item = new JMenuItem("Load \"" + e.getKey() + "\"");
            item.setFont(Ui.PLAIN);
            item.addActionListener(x -> { scriptArea.setText(e.getValue()); scriptArea.setCaretPosition(0); setMode(true); });
            m.add(item);
        }
        return m;
    }

    private HistoryFilterSpec cleared() {
        HistoryFilterSpec c = f.copy();
        c.showAll();
        return c;
    }

    private void setGroups(Map<String, Map<String, Boolean>> from, boolean all) {
        for (var g : groupBoxes.entrySet())
            for (var b : g.getValue().entrySet())
                b.getValue().setSelected(from == null ? all : from.get(g.getKey()).getOrDefault(b.getKey(), true));
    }

    private void setAllMime(boolean on) {
        for (JCheckBox b : new JCheckBox[]{html, script, xml, json, css, images, otherText, otherBinary})
            b.setSelected(on);
    }

    private void load(HistoryFilterSpec o) {
        inScope.setSelected(o.inScopeOnly); hasResp.setSelected(o.hideWithoutResponses);
        notFound.setSelected(o.hideNotFound); params.setSelected(o.parameterisedOnly);
        html.setSelected(o.showHtml); script.setSelected(o.showScript);
        xml.setSelected(o.showXml); json.setSelected(o.showJson);
        css.setSelected(o.showCss); images.setSelected(o.showImages);
        otherText.setSelected(o.showOtherText); otherBinary.setSelected(o.showOtherBinary);
        s2.setSelected(o.show2xx); s3.setSelected(o.show3xx); s4.setSelected(o.show4xx); s5.setSelected(o.show5xx);
        extOnlyOn.setSelected(o.extShowOnlyOn); extHideOn.setSelected(o.extHideOn);
        extOnly.setText(o.extShowOnly); extHide.setText(o.extHide);
        notes.setSelected(o.notesOnly); highlighted.setSelected(o.highlightedOnly);
        emptyFolders.setSelected(o.hideEmptyFolders);
        term.setText(o.searchTerm); regex.setSelected(o.searchRegex);
        caseSensitive.setSelected(o.searchCaseSensitive); negative.setSelected(o.searchNegative);
    }

    private boolean commit() {
        if (scriptMode) {
            if (scriptSupport == null) {
                scriptProblem.setText("Script filters are unavailable in laboratory mode.");
                return false;
            }
            if (!scriptSupport.available()) {
                scriptProblem.setText("Scripts need a Java compiler, and this runtime has none.");
                return false;
            }
            List<String> errs = scriptSupport.apply(scriptArea.getText());
            if (errs != null && !errs.isEmpty()) {
                scriptProblem.setText("<html>" + escape(String.join("<br>", errs)) + "</html>");
                return false;
            }
            scriptProblem.setText(" ");
            f.script = scriptArea.getText();
        }
        f.scriptMode = scriptMode;
        commitSettingsInto(f);
        for (var g : groupBoxes.entrySet())
            for (var b : g.getValue().entrySet()) groups.get(g.getKey()).put(b.getKey(), b.getValue().isSelected());
        if (onApply != null) onApply.run();
        return true;
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("&lt;br&gt;", "<br>");
    }

    private void commitSettingsInto(HistoryFilterSpec f) {
        f.inScopeOnly = inScope.isSelected();
        f.hideWithoutResponses = hasResp.isSelected();
        f.hideNotFound = notFound.isSelected();
        f.parameterisedOnly = params.isSelected();
        f.showHtml = html.isSelected(); f.showScript = script.isSelected();
        f.showXml = xml.isSelected(); f.showJson = json.isSelected();
        f.showCss = css.isSelected(); f.showImages = images.isSelected();
        f.showOtherText = otherText.isSelected(); f.showOtherBinary = otherBinary.isSelected();
        f.show2xx = s2.isSelected(); f.show3xx = s3.isSelected();
        f.show4xx = s4.isSelected(); f.show5xx = s5.isSelected();
        f.extShowOnlyOn = extOnlyOn.isSelected();
        f.extHideOn = extHideOn.isSelected();
        f.extShowOnly = extOnly.getText().trim();
        f.extHide = extHide.getText().trim();
        f.notesOnly = notes.isSelected();
        f.highlightedOnly = highlighted.isSelected();
        f.hideEmptyFolders = emptyFolders.isSelected();
        f.searchTerm = term.getText();
        f.searchRegex = regex.isSelected();
        f.searchCaseSensitive = caseSensitive.isSelected();
        f.searchNegative = negative.isSelected();
    }

    private static JComponent section(String title, JComponent body) {
        JPanel p = new JPanel(new BorderLayout());
        TitledBorder tb = new TitledBorder(title);
        tb.setTitleFont(Ui.PLAIN);
        p.setBorder(tb);
        body.setBorder(Ui.pad(4, 6, 6, 6));
        p.add(body, BorderLayout.CENTER);
        return p;
    }

    private static JComponent stack(JComponent... parts) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        for (JComponent c : parts) { c.setAlignmentX(Component.LEFT_ALIGNMENT); p.add(c); }
        return p;
    }

    private static JComponent two(JComponent... parts) {
        JPanel p = new JPanel(new GridLayout(0, 2, 10, 0));
        for (JComponent c : parts) p.add(c);
        return p;
    }

    private static JComponent row(JComponent... parts) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        for (JComponent c : parts) p.add(c);
        return p;
    }
}
