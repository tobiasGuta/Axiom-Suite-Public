package opensuite.dashboard;

import opensuite.core.ScanTask;
import opensuite.core.SuiteContext;
import opensuite.ui.CustomScopePanel;
import opensuite.ui.Glyphs;
import opensuite.ui.ResourcePoolPanel;
import opensuite.ui.Theme;
import opensuite.ui.Ui;

import javax.swing.*;
import java.awt.*;

/**
 * "New live task" and "Edit live audit task": a three-step dialog (Scan
 * details, Scan configuration, Resource pool) with a left icon rail. A live
 * task watches traffic from the chosen tools and either audits it (live
 * audit) or adds what it sees to the site map (live passive crawl), within
 * Everything, the suite scope or a custom scope.
 */
public final class LiveTaskDialog extends JDialog {

    /** What the dialog collected. */
    public record Result(boolean passiveCrawl, boolean proxy, boolean repeater, boolean intruder,
                         String scopeMode, opensuite.core.Scope customScope, boolean dedupe,
                         String passiveSummary,
                         opensuite.core.ResourcePool pool) {
        public String title() {
            String tools = (proxy ? "Proxy" : "") + (repeater ? (proxy ? ", " : "") + "Repeater" : "")
                    + (intruder ? ((proxy || repeater) ? ", " : "") + "Intruder" : "");
            if (tools.isEmpty()) tools = "no tools";
            String where = switch (scopeMode) { case "suite" -> "in-scope traffic"; case "custom" -> "custom scope"; default -> "all traffic"; };
            return (passiveCrawl ? "Live passive crawl from " : "Live audit from ") + tools + " (" + where + ")";
        }
        public String configuration() {
            return passiveCrawl ? "Live passive crawl" : "Audit checks (passive)";
        }
    }

    private static final String[] STEPS = {"Scan details", "Scan configuration", "Resource pool"};
    private static final String[] ICONS = {"details", "config", "pool"};

    private final CardLayout cards = new CardLayout();
    private final JPanel content = new JPanel(cards);
    private final JToggleButton[] rail = new JToggleButton[STEPS.length];
    private int step;
    private boolean saved;

    private final JRadioButton typeAudit = Ui.radio("Live audit", true);
    private final JRadioButton typeCrawl = Ui.radio("Live passive crawl", false);
    private final JComboBox<String> predefined = Ui.combo(new String[]{"Choose predefined task...",
            "Live audit from Proxy (all traffic)", "Live audit from Proxy (in-scope)", "Live passive crawl from Proxy (all traffic)",
            "Live passive crawl from Proxy (in-scope)"});
    private final JCheckBox toolProxy = Ui.check("Proxy", false);
    private final JCheckBox toolRepeater = Ui.check("Repeater", false);
    private final JCheckBox toolIntruder = Ui.check("Intruder", false);
    private final JRadioButton scopeEverything = Ui.radio("Everything", true);
    private final JRadioButton scopeSuite = Ui.radio("Suite scope", false);
    private final JRadioButton scopeCustom = Ui.radio("Custom scope", false);
    private final CustomScopePanel customScope = new CustomScopePanel("");
    private final JCheckBox dedupe = Ui.check("Ignore duplicate items based on URL and parameter names", false);
    private final PassiveCrawlPanel crawlConfig = new PassiveCrawlPanel();
    private final CardLayout configCards = new CardLayout();
    private final JPanel configBody = new JPanel(configCards);
    private final ResourcePoolPanel pool = new ResourcePoolPanel();
    private JButton prevButton, nextButton;

    /** @param editing an existing task to edit, or null for a new one */
    public LiveTaskDialog(SuiteContext ctx, Frame owner, ScanTask editing) {
        super(owner, editing == null ? "New live task" : (editing.type() == ScanTask.Type.LIVE_PASSIVE ? "Edit live audit task" : "Edit live task"), true);

        content.add(buildDetails(editing), STEPS[0]);
        content.add(buildConfig(ctx), STEPS[1]);
        content.add(stepPanel("Resource pool", "Specify the resources the task may use.", pool), STEPS[2]);

        setLayout(new BorderLayout());
        add(buildRail(), BorderLayout.WEST);
        add(content, BorderLayout.CENTER);
        add(buildButtons(editing), BorderLayout.SOUTH);
        selectStep(0);
        setSize(980, 700);
        setLocationRelativeTo(owner);

        if (editing != null) {
            // An existing task's type cannot change; its tool scope reads from its title.
            typeAudit.setEnabled(false); typeCrawl.setEnabled(false);
            toolProxy.setSelected(editing.title().contains("Proxy"));
            toolRepeater.setSelected(editing.title().contains("Repeater"));
            toolIntruder.setSelected(editing.title().contains("Intruder"));
            if (editing.title().contains("in-scope")) scopeSuite.setSelected(true);
            dedupe.setSelected(true);
        }
    }

    public boolean saved() { return saved; }

    public Result result() {
        return new Result(typeCrawl.isSelected(), toolProxy.isSelected(), toolRepeater.isSelected(), toolIntruder.isSelected(),
                scopeEverything.isSelected() ? "everything" : scopeSuite.isSelected() ? "suite" : "custom",
                scopeCustom.isSelected() ? customScope.scope() : null, dedupe.isSelected(),
                crawlConfig.passiveCrawlSummary(), pool.selected());
    }

    private JComponent buildDetails(ScanTask editing) {
        ButtonGroup types = new ButtonGroup();
        types.add(typeAudit); types.add(typeCrawl);
        ButtonGroup scopes = new ButtonGroup();
        scopes.add(scopeEverything); scopes.add(scopeSuite); scopes.add(scopeCustom);

        predefined.addActionListener(e -> {
            String p = String.valueOf(predefined.getSelectedItem());
            if (p.startsWith("Choose")) return;
            typeCrawl.setSelected(p.startsWith("Live passive crawl"));
            typeAudit.setSelected(!typeCrawl.isSelected());
            toolProxy.setSelected(true);
            (p.contains("in-scope") ? scopeSuite : scopeEverything).setSelected(true);
            syncType();
        });
        typeAudit.addItemListener(e -> syncType());

        JPanel typeRow = new JPanel(new BorderLayout());
        typeRow.setOpaque(false);
        typeRow.add(Ui.row(typeAudit, Box.createHorizontalStrut(18), typeCrawl), BorderLayout.WEST);
        typeRow.add(predefined, BorderLayout.EAST);

        customScope.setVisible(false);
        scopeCustom.addItemListener(e -> { customScope.setVisible(scopeCustom.isSelected()); content.revalidate(); });

        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        body.setOpaque(false);
        left(body, Ui.bold("Task type"));
        left(body, typeRow);
        body.add(Box.createVerticalStrut(14));
        left(body, Ui.bold("Tools scope"));
        left(body, Ui.note("Monitor traffic from these tools."));
        left(body, Ui.row(toolProxy, toolRepeater, toolIntruder));
        body.add(Box.createVerticalStrut(14));
        left(body, Ui.bold("URL scope"));
        left(body, Ui.row(scopeEverything, scopeSuite, scopeCustom));
        left(body, customScope);
        body.add(Box.createVerticalStrut(14));
        left(body, Ui.bold("Deduplication"));
        left(body, dedupe);
        return stepPanel("Scan details", "Select the tools and URL scope the live task monitors.", Ui.scroll(body));
    }

    private void syncType() {
        configCards.show(configBody, typeCrawl.isSelected() ? "crawl" : "audit");
    }

    static String profileSummary(SuiteContext ctx) {
        var engine = ctx == null ? null : ctx.passiveEngine();
        if (engine == null) return "Native passive analysis is unavailable.";
        var rules = engine.registry();
        return opensuite.analysis.PassiveProfile.label(rules.profile()) + " ("
                + rules.enabledCount() + " of " + rules.rules().size() + " rules enabled)";
    }

    private JComponent buildConfig(SuiteContext ctx) {
        configBody.setOpaque(false);
        var audit = new opensuite.ui.OptionsPage();
        audit.section("Native passive analysis", Ui.label(profileSummary(ctx)),
                Ui.note("The project profile applies to captured traffic. Manage rules in Settings > Tools > Scanner > Native passive."));
        configBody.add(audit, "audit");
        configBody.add(crawlConfig, "crawl");
        return stepPanel("Scan configuration", "Review the settings for this live task.", configBody);
    }

    private static void left(JPanel body, JComponent c) {
        c.setAlignmentX(Component.LEFT_ALIGNMENT);
        if (c instanceof JTextArea ta) Ui.sizeNote(ta, 600);
        body.add(c);
    }

    private JComponent stepPanel(String title, String subtitle, JComponent body) {
        JPanel p = new JPanel(new BorderLayout(0, 10));
        p.setBackground(Theme.BG);
        p.setBorder(Ui.pad(16, 20, 16, 20));
        JPanel titles = new JPanel(new BorderLayout());
        titles.setOpaque(false);
        titles.add(Ui.heading(title), BorderLayout.NORTH);
        titles.add(Ui.note(subtitle), BorderLayout.CENTER);
        p.add(titles, BorderLayout.NORTH);
        p.add(body, BorderLayout.CENTER);
        return p;
    }

    private JComponent buildRail() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(Theme.SURFACE);
        p.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, Ui.GRID));
        ButtonGroup g = new ButtonGroup();
        for (int i = 0; i < STEPS.length; i++) {
            final int idx = i;
            JToggleButton b = new JToggleButton("<html><div style='text-align:center'>" + STEPS[i].replace(" ", "<br>") + "</div></html>");
            b.setFont(Ui.PLAIN); b.setFocusable(false); b.setContentAreaFilled(false); b.setOpaque(true);
            b.setBackground(Theme.SURFACE);
            b.setHorizontalTextPosition(SwingConstants.CENTER); b.setVerticalTextPosition(SwingConstants.BOTTOM);
            b.setBorder(Ui.pad(12, 14, 12, 14));
            b.setAlignmentX(Component.CENTER_ALIGNMENT);
            b.setMaximumSize(new Dimension(150, 80));
            b.addActionListener(e -> selectStep(idx));
            g.add(b);
            rail[i] = b;
            p.add(b);
        }
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.add(p, BorderLayout.NORTH);
        wrap.setBackground(Theme.SURFACE);
        wrap.setPreferredSize(new Dimension(152, 10));
        return wrap;
    }

    private void selectStep(int i) {
        step = Math.max(0, Math.min(STEPS.length - 1, i));
        for (int k = 0; k < rail.length; k++) {
            boolean on = k == step;
            rail[k].setSelected(on);
            rail[k].setBackground(on ? Ui.ACCENT : Theme.SURFACE);
            rail[k].setForeground(on ? Theme.ON_ACCENT : Theme.TEXT);
            rail[k].setIcon(railIcon(ICONS[k], on ? Theme.ON_ACCENT : Theme.MUTED));
        }
        cards.show(content, STEPS[step]);
        prevButton.setEnabled(step > 0);
        nextButton.setEnabled(step < STEPS.length - 1);
    }

    private JComponent buildButtons(ScanTask editing) {
        JButton help = Glyphs.button(Glyphs.help(), "About live tasks", () -> JOptionPane.showMessageDialog(this,
                "A live task monitors traffic from the selected tools in real time.\nA live audit runs checks on that traffic; "
              + "a live passive crawl adds discovered items to the site map.", "Live task", JOptionPane.INFORMATION_MESSAGE));
        JButton cancel = Ui.button("Cancel");
        prevButton = Ui.button("← Previous");
        nextButton = Ui.button("Next →");
        JButton save = Ui.primaryButton("Save", editing == null ? "Create the live task" : "Save the changes");
        cancel.addActionListener(e -> { saved = false; dispose(); });
        prevButton.addActionListener(e -> selectStep(step - 1));
        nextButton.addActionListener(e -> selectStep(step + 1));
        save.addActionListener(e -> {
            if (!toolProxy.isSelected() && !toolRepeater.isSelected() && !toolIntruder.isSelected()) {
                selectStep(0);
                JOptionPane.showMessageDialog(this, "Select at least one tool to monitor.", getTitle(), JOptionPane.WARNING_MESSAGE);
                return;
            }
            if (scopeCustom.isSelected()) {
                if (customScope.isEmpty()) {
                    selectStep(0);
                    JOptionPane.showMessageDialog(this, "Add at least one URL prefix to the custom scope.", getTitle(), JOptionPane.WARNING_MESSAGE);
                    return;
                }
                java.util.List<String> scopeErrors = customScope.validateInput();
                if (!scopeErrors.isEmpty()) {
                    selectStep(0);
                    JOptionPane.showMessageDialog(this, String.join("\n", scopeErrors), getTitle(), JOptionPane.WARNING_MESSAGE);
                    return;
                }
            }
            saved = true;
            dispose();
        });
        JPanel bar = new JPanel(new BorderLayout());
        bar.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Ui.GRID));
        JPanel l = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6)); l.add(help);
        JPanel r = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 6)); r.add(cancel); r.add(prevButton); r.add(nextButton); r.add(save);
        bar.add(l, BorderLayout.WEST); bar.add(r, BorderLayout.EAST);
        return bar;
    }
    /** A step's icon for the rail, drawn as it is painted so it stays sharp at any size. */
    static void drawScanMark(Graphics2D g) {
        java.awt.geom.Path2D.Double sweep = new java.awt.geom.Path2D.Double();
        sweep.moveTo(1.3, 8.0);
        sweep.lineTo(12.0, 1.7);
        sweep.quadTo(16.4, 8.0, 12.0, 14.3);
        sweep.closePath();
        g.draw(sweep);
        java.awt.geom.Path2D.Double trace = new java.awt.geom.Path2D.Double();
        trace.moveTo(6.1, 8.9); trace.lineTo(7.9, 7.3); trace.lineTo(8.9, 9.0); trace.lineTo(10.9, 7.4);
        g.draw(trace);
    }

    static Icon railIcon(String kind, Color col) {
        final double f = (20 + Ui.fontGrowth() / 2.0) / 22.0;
        final int size = (int) Math.round(22 * f);
        return new Icon() {
            @Override public int getIconWidth() { return size; }
            @Override public int getIconHeight() { return size; }
            @Override public void paintIcon(java.awt.Component c, java.awt.Graphics gr, int x, int y) {
                Graphics2D g = (Graphics2D) gr.create();
                g.translate(x, y);
                g.scale(f, f);
                paintRail(g, kind, col);
                g.dispose();
            }
        };
    }

    private static void paintRail(Graphics2D g, String kind, Color col) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g.setColor(opensuite.ui.Theme.resolve(col));
        g.setStroke(new BasicStroke(1.45f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        switch (kind) {
            case "type" -> {
                // The scan mark's sweep without its trace, and a second curve
                // beyond it: the kinds of scan that can be sent out.
                g.translate(1.6, 2.6);
                g.scale(1.05, 1.05);
                java.awt.geom.Path2D.Double sweep = new java.awt.geom.Path2D.Double();
                sweep.moveTo(1.3, 8.0);
                sweep.lineTo(11.0, 1.9);
                sweep.quadTo(15.0, 8.0, 11.0, 14.1);
                sweep.closePath();
                g.draw(sweep);
                java.awt.geom.Path2D.Double outer = new java.awt.geom.Path2D.Double();
                outer.moveTo(14.0, 1.5);
                outer.quadTo(18.6, 8.0, 14.0, 14.5);
                g.draw(outer);
            }
            case "details" -> {
                g.translate(2.6, 2.6);
                g.scale(1.05, 1.05);
                drawScanMark(g);
            }
            case "config" -> {
                java.awt.geom.Path2D.Float gear = new java.awt.geom.Path2D.Float();
                double cx = 11, cy = 11, ro = 8.2, ri = 6.2;
                for (int i = 0; i < 16; i++) {
                    double a = Math.PI * i / 8 - Math.PI / 16;
                    double r = (i % 2 == 0) ? ro : ri;
                    double x = cx + r * Math.cos(a), y = cy + r * Math.sin(a);
                    if (i == 0) gear.moveTo(x, y); else gear.lineTo(x, y);
                }
                gear.closePath();
                g.draw(gear);
                g.drawOval(8, 8, 6, 6);
            }
            case "login" -> {
                g.drawLine(3, 11, 13, 11);
                g.drawLine(9, 7, 13, 11);
                g.drawLine(9, 15, 13, 11);
                g.drawLine(13, 3, 18, 3); g.drawLine(18, 3, 18, 19); g.drawLine(18, 19, 13, 19);
            }
            case "pool" -> {
                g.draw(new java.awt.geom.Arc2D.Float(3f, 4f, 15f, 15f, 90, 270, java.awt.geom.Arc2D.PIE));
                g.draw(new java.awt.geom.Arc2D.Float(6f, 1f, 15f, 15f, 0, 90, java.awt.geom.Arc2D.PIE));
            }
            case "api" -> {
                // Curly braces: a definition document.
                g.drawArc(3, 3, 6, 8, 90, 180);
                g.drawArc(3, 11, 6, 8, 90, 180);
                g.drawArc(13, 3, 6, 8, -90, 180);
                g.drawArc(13, 11, 6, 8, -90, 180);
                g.drawLine(9, 11, 13, 11);
            }
        }
    }
}
