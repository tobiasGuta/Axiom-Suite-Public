package opensuite.ui;

import opensuite.ui.api.SettingsDialogHost;
import opensuite.ui.api.SettingsDialogHost.PageSpec;
import opensuite.ui.api.SettingsDialogHost.ScopeKind;
import opensuite.ui.settings.AppearancePage;
import opensuite.ui.settings.SettingsPage;

import javax.swing.*;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreeSelectionModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical shared Settings window operating strictly over {@link SettingsDialogHost}.
 *
 * <p>Instantiated by both desktop/offline preview (via {@code SettingsDialog}) and
 * the restricted disposable laboratory (via {@code LabWindow}). Excluded backend
 * sections remain visibly disabled in the tree and never construct prohibited
 * operational services.
 */
public final class SettingsWindow extends JFrame {

    private static final int LEFT_WIDTH = 342 + Math.round(5.5f * Ui.fontGrowth());
    private static final int TREE_LEFT = 25 - Math.round(1.5f * Ui.fontGrowth());
    private static final int TREE_INDENT_L = 1;
    private static final int TREE_INDENT_R = 11 + Math.round(1.5f * Ui.fontGrowth());

    private static SettingsWindow openWindow;
    private static java.util.function.Consumer<String> openGoto;
    private static Map<String, JComponent> lastBuilt = new LinkedHashMap<>();

    private SettingsWindow(String title) {
        super(title);
    }

    @Override
    public void dispose() {
        AppearancePage ap = findAppearancePageIn(this);
        if (ap != null && ap.isDirty()) {
            ap.cancelDraft();
        }
        super.dispose();
    }

    public static SettingsWindow activeWindow() {
        return openWindow != null && openWindow.isDisplayable() ? openWindow : null;
    }

    public static void closeActiveWindow() {
        if (openWindow != null && openWindow.isDisplayable()) {
            openWindow.dispose();
        }
    }

    public static void selectPage(String categoryOrPath) {
        if (openWindow != null && openWindow.isDisplayable() && openGoto != null && categoryOrPath != null) {
            openGoto.accept(categoryOrPath);
        }
    }

    public static Map<String, JComponent> lastBuiltPages() {
        return lastBuilt;
    }

    /** Finds the active {@link AppearancePage} inside the open Settings window, if any. */
    public static AppearancePage findAppearancePage() {
        JFrame w = activeWindow();
        if (w == null) return null;
        return findAppearancePageIn(w);
    }

    private static AppearancePage findAppearancePageIn(Component root) {
        if (root instanceof AppearancePage ap) return ap;
        if (root instanceof Container c) {
            for (Component ch : c.getComponents()) {
                AppearancePage found = findAppearancePageIn(ch);
                if (found != null) return found;
            }
        }
        return null;
    }

    public static void open(Window owner, SettingsDialogHost host, String categoryOrPath) {
        Objects.requireNonNull(host, "host");
        if (openWindow != null && openWindow.isDisplayable()) {
            if (categoryOrPath != null && openGoto != null) {
                openGoto.accept(categoryOrPath);
            }
            openWindow.setExtendedState(openWindow.getExtendedState() & ~Frame.ICONIFIED);
            openWindow.toFront();
            return;
        }

        final SettingsWindow d = new SettingsWindow(host.dialogTitle());
        d.setName("canonicalSettingsWindow");
        d.setIconImages(AppIcon.images());
        if (host.mergeTitleBar()) TitleBar.install(d);

        List<PageSpec> pages = host.pages();
        CardLayout cards = new CardLayout();
        final JPanel right = new JPanel(cards);
        right.setBackground(Theme.BG);
        Map<String, JComponent> built = new LinkedHashMap<>();
        lastBuilt = built;
        Map<String, PageSpec> byPath = new LinkedHashMap<>();
        for (PageSpec p : pages) byPath.put(p.path(), p);
        List<Runnable> undo = new ArrayList<>();

        final JPanel crumb = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        crumb.setOpaque(false);
        JLabel manageLabel = new JLabel("Manage global settings");
        manageLabel.setFont(Ui.PLAIN);
        manageLabel.setForeground(host.canManageGlobalSettings() ? Theme.TEXT : Theme.DISABLED_TEXT);
        JButton kebab = Glyphs.button(
                Glyphs.kebab(Glyphs.SIZE, host.canManageGlobalSettings() ? Theme.TEXT : Theme.DISABLED_TEXT),
                host.canManageGlobalSettings() ? "Manage global settings" : host.unavailableReason(),
                null);
        kebab.setIcon(kebabIcon(host.canManageGlobalSettings()));
        kebab.setBorder(null);
        kebab.setEnabled(host.canManageGlobalSettings());
        kebab.addActionListener(e -> {
            JPopupMenu m = host.buildManageGlobalMenu(d, built);
            if (m != null) Ui.showPopup(m, kebab, 0, kebab.getHeight());
        });
        Ui.sized(kebab, 11);

        JPanel manage = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        manage.setOpaque(false);
        manage.add(manageLabel);
        manage.add(Box.createHorizontalStrut(13));
        manage.add(kebab);

        JPanel head = new JPanel(new BorderLayout());
        head.setBackground(Theme.CONTENT);
        head.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(10, 20, 10, 18)));
        head.setPreferredSize(new Dimension(10, Ui.tall(43)));
        head.add(crumb, BorderLayout.WEST);
        head.add(manage, BorderLayout.EAST);

        JPanel rightWrap = new JPanel(new BorderLayout());
        rightWrap.setBackground(Theme.BG);
        rightWrap.add(head, BorderLayout.NORTH);
        rightWrap.add(right, BorderLayout.CENTER);

        java.util.function.Consumer<String> show = path -> {
            JComponent pane = built.get(path);
            if (pane == null) {
                if ("Configuration library".equals(path)) {
                    pane = host.canOpenConfigLibrary()
                            ? host.buildConfigLibrary()
                            : unavailablePane("Configuration library unavailable", host.unavailableReason());
                } else {
                    PageSpec p = byPath.get(path);
                    if (p == null || !p.enabled() || p.factory() == null) {
                        String reason = (p != null && !p.unavailableReason().isEmpty())
                                ? p.unavailableReason() : host.unavailableReason();
                        pane = unavailablePane((p == null ? path : p.name()) + " unavailable", reason);
                    } else {
                        pane = p.factory().get();
                    }
                }
                List<OptionsPage> inside = new ArrayList<>();
                collectPages(pane, inside);
                for (OptionsPage op : inside) {
                    op.setPageInsets(10, 10, 10);
                    undo.add(() -> op.setPageInsets(0, 0, 0));
                    boolean userPage = path.startsWith("User interface") || path.startsWith("Suite") || path.startsWith("Extensions");
                    for (JPanel sec : op.sections()) {
                        if (!Sections.hasTrailing(sec)) {
                            Sections.setTrailing(sec, Sections.badges(userPage ? "User setting" : "Project setting"));
                            undo.add(() -> Sections.setTrailing(sec, null));
                        }
                        if (!Sections.hasSecond(sec) && host.canManageGlobalSettings()) {
                            Sections.setSecond(sec, sectionGear(d, host, built, path, userPage));
                            undo.add(() -> Sections.setSecond(sec, null));
                        }
                    }
                }
                if (inside.isEmpty()) {
                    JPanel wrap = new JPanel(new BorderLayout());
                    Theme.bind(wrap, () -> wrap.setBackground(Theme.BG));
                    wrap.setBorder(Ui.pad(18, 20, 8, 10));
                    wrap.add(pane, BorderLayout.CENTER);
                    pane = wrap;
                }
                built.put(path, pane);
                right.add(pane, path);
            } else {
                Theme.syncSubtree(pane);
            }

            crumb.removeAll();
            String[] parts = path.split(" > ");
            for (int k = 0; k < parts.length; k++) {
                if (k > 0) {
                    JLabel sep = new JLabel(crumbChevron());
                    sep.setBorder(Ui.pad(1, 14, 0, 14));
                    crumb.add(sep);
                }
                JLabel part = new JLabel(parts[k]);
                part.setFont(Ui.PLAIN);
                part.setForeground(Theme.TEXT);
                part.setBorder(Ui.pad(2, 0, 2, 6));
                crumb.add(part);
            }
            crumb.revalidate();
            crumb.repaint();
            cards.show(right, path);
        };

        // ---- Left navigation tree ----
        JTextField search = Ui.searchField(12);
        search.setColumns(0);
        search.setPreferredSize(new Dimension(LEFT_WIDTH - 40, Ui.tall(22)));
        JToggleButton all = pill("All", true, 72);
        JToggleButton user = pill("User", false, 72);
        JToggleButton project = pill("Project", false, 82);
        ButtonGroup pills = new ButtonGroup();
        pills.add(all);
        pills.add(user);
        pills.add(project);

        DefaultMutableTreeNode root = new DefaultMutableTreeNode("settings");
        RowTree tree = new RowTree(new DefaultTreeModel(root));
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setRowHeight(Ui.tall(26));
        tree.setOpaque(false);
        tree.setBackground(Theme.CONTENT);
        tree.setBorder(Ui.pad(11, TREE_LEFT, 11, 0));
        tree.setIndents(TREE_INDENT_L, TREE_INDENT_R);
        tree.setBand(11, 10);
        tree.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);

        Runnable rebuild = () -> {
            root.removeAllChildren();
            String q = search.getText().strip().toLowerCase(java.util.Locale.ROOT);
            ScopeKind want = user.isSelected() ? ScopeKind.USER : project.isSelected() ? ScopeKind.PROJECT : null;
            Map<String, DefaultMutableTreeNode> sections = new LinkedHashMap<>();
            for (PageSpec p : pages) {
                if (!q.isEmpty() && !p.name().toLowerCase(java.util.Locale.ROOT).contains(q)
                        && !(p.section() != null && p.section().toLowerCase(java.util.Locale.ROOT).contains(q))) {
                    continue;
                }
                if (want != null && !matchesScope(p, want, built)) continue;
                DefaultMutableTreeNode leaf = new DefaultMutableTreeNode(p);
                if (p.section() == null) root.add(leaf);
                else sections.computeIfAbsent(p.section(), k -> {
                    DefaultMutableTreeNode n = new DefaultMutableTreeNode(k);
                    root.add(n);
                    return n;
                }).add(leaf);
            }
            ((DefaultTreeModel) tree.getModel()).reload();
            for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i);
        };

        javax.swing.tree.DefaultTreeCellRenderer cell = new javax.swing.tree.DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel,
                    boolean exp, boolean leaf, int row, boolean focus) {
                super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, false);
                Object o = ((DefaultMutableTreeNode) v).getUserObject();
                boolean enabled = true;
                if (o instanceof PageSpec p) {
                    setText(p.name());
                    enabled = p.enabled();
                } else {
                    setText(String.valueOf(o));
                }
                setIcon(null);
                setFont(Ui.PLAIN);
                Color fg = !enabled ? Theme.DISABLED_TEXT : (sel ? Ui.contrastTextOn(Theme.ACCENT_LIGHT) : Theme.TEXT);
                setForeground(fg);
                setOpaque(false);
                return this;
            }
        };
        tree.setCellRenderer(cell);
        tree.addTreeSelectionListener(e -> {
            Object o = tree.getLastSelectedPathComponent();
            if (o instanceof DefaultMutableTreeNode n && n.getUserObject() instanceof PageSpec p) {
                show.accept(p.path());
            }
        });
        for (AbstractButton b : new AbstractButton[]{ all, user, project }) b.addActionListener(e -> rebuild.run());
        search.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { rebuild.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { rebuild.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { rebuild.run(); }
        });

        JPanel searchRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        searchRow.setOpaque(false);
        searchRow.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(10, 20, 10, 0)));
        searchRow.setPreferredSize(new Dimension(10, Ui.tall(43)));
        searchRow.add(search);

        JButton expand = Glyphs.button(foldIcon(true), "Expand all", () -> {
            for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i);
        });
        JButton collapse = Glyphs.button(foldIcon(false), "Collapse all", () -> {
            for (int i = tree.getRowCount() - 1; i >= 0; i--) tree.collapseRow(i);
        });
        expand.setBorder(null);
        collapse.setBorder(null);

        JPanel pillRow = new JPanel(null);
        pillRow.setOpaque(false);
        pillRow.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));
        pillRow.setPreferredSize(new Dimension(10, Ui.tall(43)));
        all.setBounds(20, 10, 72, Ui.tall(22));
        user.setBounds(98, 10, 72, Ui.tall(22));
        project.setBounds(176, 10, 82, Ui.tall(22));
        expand.setBounds(280, 14, 13, 15);
        collapse.setBounds(307, 14, 13, 15);
        for (JComponent c : new JComponent[]{ all, user, project, expand, collapse }) pillRow.add(c);
        rebuild.run();

        JPanel left = new JPanel(new BorderLayout());
        left.setBackground(Theme.CONTENT);
        JPanel leftTop = new JPanel(new BorderLayout());
        leftTop.setOpaque(false);
        leftTop.add(searchRow, BorderLayout.NORTH);
        leftTop.add(pillRow, BorderLayout.SOUTH);
        left.add(leftTop, BorderLayout.NORTH);

        boolean[] libraryOn = { false };
        JComponent libraryRow = new JComponent() {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Theme.textSmoothing(g2);
                int top = 12, h = Ui.tall(26);
                g2.setColor(Theme.BORDER);
                g2.fillRect(21, 0, getWidth() - 41, 1);
                if (libraryOn[0]) {
                    g2.setColor(Theme.ACCENT_LIGHT);
                    g2.fillRoundRect(11, top, getWidth() - 21, h, 8, 8);
                }
                Color fg = !host.canOpenConfigLibrary()
                        ? Theme.DISABLED_TEXT
                        : (libraryOn[0] ? Ui.contrastTextOn(Theme.ACCENT_LIGHT) : Theme.TEXT);
                Icon book = Glyphs.book(14, fg);
                book.paintIcon(this, g2, 18, top + (h - book.getIconHeight()) / 2);
                g2.setFont(Ui.PLAIN);
                FontMetrics fm = g2.getFontMetrics();
                g2.setColor(fg);
                g2.drawString("Configuration library", 37, top + (h - fm.getHeight()) / 2 + fm.getAscent());
                g2.dispose();
            }
        };
        libraryRow.setPreferredSize(new Dimension(10, 12 + Ui.tall(26) + 12));
        if (!host.canOpenConfigLibrary()) {
            libraryRow.setToolTipText(host.unavailableReason());
        }
        libraryRow.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) {
                if (e.getY() < 12) return;
                if (!host.canOpenConfigLibrary()) return;
                tree.clearSelection();
                libraryOn[0] = true;
                libraryRow.repaint();
                show.accept("Configuration library");
            }
        });
        tree.addTreeSelectionListener(e -> {
            if (tree.getSelectionCount() > 0 && libraryOn[0]) {
                libraryOn[0] = false;
                libraryRow.repaint();
            }
        });

        JPanel treeColumn = new JPanel(new BorderLayout());
        treeColumn.setBackground(Theme.CONTENT);
        treeColumn.add(tree, BorderLayout.NORTH);
        JPanel foot = new JPanel(new BorderLayout());
        foot.setOpaque(false);
        foot.add(libraryRow, BorderLayout.NORTH);
        treeColumn.add(foot, BorderLayout.CENTER);
        JScrollPane ts = new JScrollPane(treeColumn);
        ts.setBorder(BorderFactory.createEmptyBorder());
        ts.setOpaque(false);
        ts.getViewport().setBackground(Theme.CONTENT);
        ts.setVerticalScrollBarPolicy(ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED);
        ts.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        ts.getVerticalScrollBar().setUnitIncrement(16);
        left.add(ts, BorderLayout.CENTER);
        left.setMinimumSize(new Dimension(LEFT_WIDTH, 100));

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, rightWrap);
        split.setDividerSize(1);
        split.setBorder(null);
        split.setDividerLocation(LEFT_WIDTH);

        java.util.function.Consumer<String> go = cat -> {
            String path = host.resolvePath(cat);
            if ("Configuration library".equals(path)) {
                tree.clearSelection();
                libraryOn[0] = host.canOpenConfigLibrary();
                libraryRow.repaint();
                show.accept(path);
            } else if (byPath.containsKey(path)) {
                selectPath(tree, path);
                show.accept(path);
            } else if (byPath.containsKey(host.defaultPagePath())) {
                selectPath(tree, host.defaultPagePath());
                show.accept(host.defaultPagePath());
            }
        };
        go.accept(categoryOrPath);
        openGoto = go;

        d.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        d.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override public void windowClosed(java.awt.event.WindowEvent e) {
                AppearancePage ap = findAppearancePageIn(d);
                if (ap != null && ap.isDirty()) {
                    ap.cancelDraft();
                }
                Theme.unbindSubtree(d);
                for (Runnable r : undo) r.run();
                undo.clear();
                right.removeAll();
                built.clear();
                if (lastBuilt == built) {
                    lastBuilt = new LinkedHashMap<>();
                }
                if (openWindow == d) {
                    openWindow = null;
                    openGoto = null;
                }
            }
        });
        d.getRootPane().registerKeyboardAction(e -> d.dispose(),
                KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ESCAPE, 0),
                JComponent.WHEN_IN_FOCUSED_WINDOW);
        d.getContentPane().add(split, BorderLayout.CENTER);

        Theme.bind(rightWrap, () -> {
            right.setBackground(Theme.BG);
            rightWrap.setBackground(Theme.BG);
            manageLabel.setForeground(host.canManageGlobalSettings() ? Theme.TEXT : Theme.DISABLED_TEXT);
            kebab.setIcon(kebabIcon(host.canManageGlobalSettings()));
            head.setBackground(Theme.CONTENT);
            head.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(10, 20, 10, 18)));
            for (Component ch : crumb.getComponents()) {
                if (ch instanceof JLabel lbl) lbl.setForeground(Theme.TEXT);
            }
            searchRow.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(10, 20, 10, 0)));
            pillRow.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));
            left.setBackground(Theme.CONTENT);
            tree.setBackground(Theme.CONTENT);
            treeColumn.setBackground(Theme.CONTENT);
            ts.getViewport().setBackground(Theme.CONTENT);
        });

        Rectangle screen = GraphicsEnvironment.getLocalGraphicsEnvironment().getMaximumWindowBounds();
        int prefW = 1231 + 97 * Ui.fontGrowth();
        int prefH = 800 + 50 * Ui.fontGrowth();
        if (owner != null && owner.getWidth() > 200 && owner.getHeight() > 200) {
            prefW = Math.min(prefW, Math.max(900, owner.getWidth() - 48));
            prefH = Math.min(prefH, Math.max(600, owner.getHeight() - 36));
        }
        d.setSize(Math.min(screen.width, prefW), Math.min(screen.height, prefH));
        d.setMinimumSize(new Dimension(900, 600));

        javax.swing.tree.TreePath chosen = tree.getSelectionPath();
        for (int i = tree.getRowCount() - 1; i >= 0; i--) {
            javax.swing.tree.TreePath row = tree.getPathForRow(i);
            if (row != null && row.getPathCount() == 2 && (chosen == null || !row.isDescendant(chosen))) {
                tree.collapseRow(i);
            }
        }
        if (chosen != null) tree.setSelectionPath(chosen);
        d.setLocationRelativeTo(owner);
        openWindow = d;
        d.setVisible(true);
    }

    private static JPanel unavailablePane(String title, String reason) {
        return EmptyState.of(Glyphs.gear(36, Theme.MUTED), 18, title, reason, 340, Theme.BG);
    }

    private static void collectPages(Component c, List<OptionsPage> out) {
        if (c instanceof OptionsPage op) { out.add(op); return; }
        if (c instanceof Container k) for (Component child : k.getComponents()) collectPages(child, out);
    }

    private static JButton sectionGear(Window d, SettingsDialogHost host, Map<String, JComponent> built, String path, boolean userPage) {
        JButton b = Glyphs.button(Glyphs.gear(21, Theme.TEXT), "Settings for this section", null);
        Theme.bind(b, () -> b.setIcon(Glyphs.gear(21, Theme.TEXT)));
        b.setBorder(null);
        b.addActionListener(e -> {
            JPopupMenu m = host.buildSectionGearMenu(d, built, path, userPage);
            if (m != null) Ui.showPopup(m, b, 0, b.getHeight());
        });
        return b;
    }

    private static Icon kebabIcon(boolean enabled) {
        return new Icon() {
            @Override public int getIconWidth() { return 3; }
            @Override public int getIconHeight() { return 13; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(enabled ? Theme.TEXT : Theme.DISABLED_TEXT);
                for (int k = 0; k < 3; k++) g2.fill(new java.awt.geom.Ellipse2D.Double(x, y + k * 5, 3, 3));
                g2.dispose();
            }
        };
    }

    private static Icon crumbChevron() {
        return new Icon() {
            @Override public int getIconWidth() { return 6; }
            @Override public int getIconHeight() { return 10; }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
                g2.setColor(Theme.TEXT);
                g2.setStroke(new BasicStroke(1.3f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
                p.moveTo(x + 0.8, y + 0.8); p.lineTo(x + 5.2, y + 5); p.lineTo(x + 0.8, y + 9.2);
                g2.draw(p);
                g2.dispose();
            }
        };
    }

    private static Icon foldIcon(boolean expand) {
        return new Icon() {
            @Override public int getIconWidth() { return 13; }
            @Override public int getIconHeight() { return 15; }
            private void head(Graphics2D g2, double cx, double tip, double base) {
                java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
                p.moveTo(cx, tip); p.lineTo(cx - 3, base); p.lineTo(cx + 3, base); p.closePath();
                g2.fill(p);
            }
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(Theme.TEXT);
                double cx = x + 6.5;
                if (expand) {
                    g2.fill(new java.awt.geom.Rectangle2D.Double(x, y, 13, 1.5));
                    g2.fill(new java.awt.geom.Rectangle2D.Double(x, y + 13.5, 13, 1.5));
                    head(g2, cx, y + 3, y + 6.5);
                    head(g2, cx, y + 12, y + 8.5);
                } else {
                    g2.fill(new java.awt.geom.Rectangle2D.Double(x, y + 6.75, 13, 1.5));
                    head(g2, cx, y + 4, y + 0.5);
                    head(g2, cx, y + 11, y + 14.5);
                }
                g2.dispose();
            }
        };
    }

    private static boolean matchesScope(PageSpec p, ScopeKind want, Map<String, JComponent> built) {
        JComponent c = built.get(p.path());
        if (c instanceof SettingsPage sp && !sp.kinds().isEmpty()) {
            SettingsPage.Kind k = want == ScopeKind.USER ? SettingsPage.Kind.USER : SettingsPage.Kind.PROJECT;
            return sp.kinds().contains(k) || sp.kinds().contains(SettingsPage.Kind.BOTH);
        }
        return p.scopeKind() == ScopeKind.BOTH || p.scopeKind() == want;
    }

    private static void selectPath(JTree tree, String path) {
        for (int i = 0; i < tree.getRowCount(); i++) {
            Object o = tree.getPathForRow(i).getLastPathComponent();
            if (o instanceof DefaultMutableTreeNode n && n.getUserObject() instanceof PageSpec p && p.path().equals(path)) {
                tree.setSelectionRow(i);
                final int row = i;
                SwingUtilities.invokeLater(() -> {
                    Rectangle r = tree.getRowBounds(row);
                    if (r == null) return;
                    int room = tree.getParent() == null ? 0 : tree.getParent().getHeight();
                    if (r.y + r.height <= room) tree.scrollRectToVisible(new Rectangle(0, 0, 1, 1));
                    else tree.scrollRowToVisible(row);
                });
                return;
            }
        }
    }

    private static JToggleButton pill(String text, boolean on, int width) {
        JToggleButton b = new JToggleButton(text, on) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Theme.textSmoothing(g2);
                int w = getWidth(), h = getHeight();
                g2.setColor(isSelected() ? Theme.CONTROL : Theme.BORDER);
                g2.fillRoundRect(0, 0, w, h, h, h);
                if (!isSelected()) {
                    g2.setColor(Theme.SURFACE);
                    g2.fillRoundRect(1, 1, w - 2, h - 2, h - 2, h - 2);
                }
                g2.setColor(isSelected() ? Theme.ON_ACCENT : Theme.TEXT);
                g2.setFont(getFont());
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString(getText(), (w - fm.stringWidth(getText())) / 2f,
                        (h + fm.getAscent() - fm.getDescent()) / 2f);
                g2.dispose();
            }
        };
        b.setFont(Ui.BOLD);
        b.setFocusable(false);
        b.setContentAreaFilled(false);
        b.setBorder(null);
        b.setPreferredSize(new Dimension(width, Ui.tall(22)));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }
}
