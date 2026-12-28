package opensuite.ui.settings;

import opensuite.core.Settings;
import opensuite.ui.Glyphs;
import opensuite.ui.Sections;
import opensuite.ui.Theme;
import opensuite.ui.ThemeManager;
import opensuite.ui.ThemeProfile;
import opensuite.ui.Ui;
import opensuite.ui.WorkspaceLayout;
import opensuite.ui.api.Capability;
import opensuite.ui.api.CapabilitySet;
import opensuite.ui.api.SettingsHost;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Native Settings &gt; User interface &gt; Appearance page.
 *
 * <p>Provides sticky profile selection and Apply/Save/Cancel/Restore actions above
 * four organized tabs: Colors (all 54 tokens across 8 collapsible categories), Typography,
 * Density &amp; Dimensions, and bounded Workspace Layout dividers. Draft changes remain
 * isolated until Apply or Save custom, with full Cancel and window-close rollback.
 */
public final class AppearancePage extends SettingsPage {

    private static final String ALL_CATEGORIES = "All categories (" + ThemeProfile.tokenCatalog().size() + ")";

    private final Settings preferences;
    private final CapabilitySet capabilities;
    private final Path profilesDir;

    private ThemeProfile committedProfile;
    private ThemeProfile draftProfile;
    private boolean livePreviewEnabled = true;
    private boolean syncingUi = false;

    private Map<String, String> committedLayout;
    private final Map<String, String> draftLayout = new LinkedHashMap<>();

    private final List<ThemeProfile> availableProfiles = new ArrayList<>();
    private final JComboBox<ProfileItem> profileCombo = new JComboBox<>();
    private final JButton duplicateBtn = Ui.button("Duplicate...");
    private final JButton deleteBtn = Ui.button("Delete");
    private final JButton lightPresetBtn = Ui.button("Classic Light", "Activate Classic Light as the active profile");
    private final JButton darkPresetBtn = Ui.button("Classic Dark", "Activate Classic Dark as the active profile");
    private final JButton slatePresetBtn = Ui.button("Slate Teal", "Activate Slate Teal as the active profile");
    private final JButton draculaPresetBtn = Ui.button("Dracula Nocturne", "Activate Dracula Nocturne as the active profile");
    private final JCheckBox previewToggle = Ui.check("Preview changes live", true);
    private final JButton applyBtn = Ui.primaryButton("Apply", "Save the profile and workspace changes");
    private final JButton saveBtn = Ui.button("Save custom");
    private final JButton cancelBtn = Ui.button("Cancel");
    private final JButton restoreBtn = Ui.button("Restore defaults");
    private final JLabel statusLabel = new JLabel(" ");

    private final JTabbedPane sectionTabs = new JTabbedPane();

    // Colors tab controls
    private final JTextField searchField = Ui.searchField(18);
    private final JComboBox<String> categoryCombo = new JComboBox<>();
    private final JPanel tokenContainer = new JPanel();
    private final List<CategoryBlock> categoryBlocks = new ArrayList<>();
    private final Map<String, TokenRow> tokenRows = new LinkedHashMap<>();

    // Typography tab controls
    private JComboBox<String> appFontCombo;
    private JSpinner appFontSizeSpinner;
    private JComboBox<ThemeProfile.FontWeight> appFontWeightCombo;
    private JComboBox<String> editorFontCombo;
    private JSpinner editorFontSizeSpinner;
    private JSpinner editorLineSpacingSpinner;
    private JSpinner editorPaddingSpinner;
    private JSpinner inspectorFontSizeSpinner;
    private JSpinner tableHeaderFontSizeSpinner;
    private JCheckBox tableHeaderBoldCheck;

    // Density & Dimensions tab controls
    private JRadioButton compactRadio, defaultRadio, comfortableRadio;
    private JLabel densityStateLabel;
    private JSpinner tableRowHeightSpinner;
    private JSpinner tableHeaderHeightSpinner;
    private JCheckBox tableShowGridCheck;
    private JSpinner tabHeightSpinner;
    private JSpinner tabPaddingSpinner;
    private JSpinner tabIndicatorSpinner;
    private JSpinner buttonHeightSpinner;
    private JSpinner buttonRadiusSpinner;
    private JSpinner buttonBorderSpinner;
    private JSpinner scrollbarWidthSpinner;
    private JSpinner inspectorSpacingSpinner;
    private JSpinner componentPaddingSpinner;

    private final Set<JSpinner> pendingNumbers = new LinkedHashSet<>();

    // Workspace Layout tab controls
    private JSpinner dashSidebarSpinner;
    private JSpinner proxySplitSpinner;
    private JSpinner pairSplitSpinner;
    private JSpinner inspectorWidthSpinner;
    private JSpinner targetTreeSpinner;

    private final JLabel contrastLabel = new JLabel(" ");
    private final JLabel noMatches = Ui.label("No colors match. Try another search or category.");
    private final ButtonGroup densityGroup = new ButtonGroup();
    private final Set<String> savedIds = new LinkedHashSet<>();
    private final SamplePreviewCard sampleCard = new SamplePreviewCard();

    private WindowAdapter rollbackListener;
    private Window watchedWindow;

    public AppearancePage(SettingsHost ctx) {
        this(ctx, ThemeManager.defaultProfilesDir());
    }

    public AppearancePage(SettingsHost ctx, Path profilesDir) {
        this(ctx, profilesDir, ctx == null ? CapabilitySet.none() : ctx.capabilities());
    }

    /** Appearance without a tool registry, project store or operational suite context. */
    public AppearancePage(Path profilesDir, Settings preferences) {
        this(SettingsHost.nullable(preferences, CapabilitySet.laboratory()), profilesDir, CapabilitySet.laboratory());
    }

    /** Capability-gated Appearance bound to a service-independent settings host. */
    public AppearancePage(SettingsHost host, Path profilesDir, CapabilitySet capabilities) {
        this.preferences = host == null ? null : host.settings();
        this.capabilities = capabilities == null ? CapabilitySet.none() : capabilities;
        this.profilesDir = profilesDir;
        this.committedProfile = ThemeManager.activeProfile();
        this.draftProfile = this.committedProfile;
        this.committedLayout = snapshotLayout(preferences);
        this.draftLayout.putAll(this.committedLayout);

        buildLayout();
        reloadProfileList(this.committedProfile.id());
        syncControlsFromDraft();
        attachRollbackOnWindowClose();
    }

    private void buildLayout() {
        registerBlock("Theme profiles", Kind.USER, this::restoreDefaultsAction);
        registerBlock("Appearance customization", Kind.USER, null);
        removeAll();
        profileCombo.setFont(Ui.PLAIN);
        profileCombo.getAccessibleContext().setAccessibleName("Theme profile");
        profileCombo.addActionListener(e -> onProfileSelected());
        duplicateBtn.addActionListener(e -> onDuplicateClicked());
        deleteBtn.addActionListener(e -> onDeleteClicked());
        previewToggle.setName("livePreview");
        previewToggle.addActionListener(e -> {
            livePreviewEnabled = previewToggle.isSelected();
            if (livePreviewEnabled) applyPreviewState();
            else restorePreviewState();
            refreshStatus();
        });
        applyBtn.addActionListener(e -> applyDraft());
        cancelBtn.setToolTipText("Discard all changes since the last apply");
        cancelBtn.addActionListener(e -> cancelDraft());
        saveBtn.addActionListener(e -> saveCustomDraft());
        restoreBtn.setToolTipText("Activate the original preset immediately. Workspace sizes are separate.");
        restoreBtn.addActionListener(e -> restoreDefaultsAction());

        JPanel selector = strip(10);
        JLabel profileLabel = Ui.bold("Theme profile");
        profileLabel.setLabelFor(profileCombo);
        selector.add(profileLabel, BorderLayout.WEST);
        selector.add(profileCombo);
        selector.add(line(duplicateBtn, deleteBtn), BorderLayout.EAST);

        JPanel presets = new JPanel(new GridLayout(0, 4, 8, 8)) {
            @Override public Dimension getPreferredSize() {
                int width = getParent() == null ? 0 : getParent().getWidth();
                int columns = width < 4 * (draculaPresetBtn.getPreferredSize().width + 8) ? 2 : 4;
                ((GridLayout) getLayout()).setColumns(columns);
                return getLayout().preferredLayoutSize(this);
            }
        };
        presets.setOpaque(false);
        addPreset(presets, lightPresetBtn, ThemeProfile.light());
        addPreset(presets, darkPresetBtn, ThemeProfile.dark());
        addPreset(presets, slatePresetBtn, ThemeProfile.slateTeal());
        addPreset(presets, draculaPresetBtn, ThemeProfile.draculaNocturne());
        JPanel heading = new JPanel(new BorderLayout(8, 8)) {
            @Override public Dimension getPreferredSize() {
                // The number of rows depends on width, even if no child was invalidated.
                return getLayout().preferredLayoutSize(this);
            }
        };
        heading.setOpaque(false);
        heading.add(selector, BorderLayout.NORTH);
        heading.add(presets);
        heading.add(sampleCard, BorderLayout.SOUTH);

        sectionTabs.setFont(Ui.PLAIN);
        sectionTabs.addTab("Colors (" + ThemeProfile.tokenCatalog().size() + ")", buildColorsTab());
        sectionTabs.addTab("Typography", buildTypographyTab());
        sectionTabs.addTab("Density & Dimensions", buildDimensionsTab());
        sectionTabs.addTab("Workspace Layout", buildWorkspaceLayoutTab());

        JPanel feedback = strip(12);
        feedback.add(statusLabel, BorderLayout.WEST);
        feedback.add(contrastLabel);
        contrastLabel.setHorizontalAlignment(SwingConstants.RIGHT);
        JPanel actions = strip(8);
        actions.add(previewToggle, BorderLayout.WEST);
        actions.add(line(restoreBtn, cancelBtn, saveBtn, applyBtn), BorderLayout.EAST);
        JPanel footer = strip(9);
        footer.add(feedback, BorderLayout.NORTH);
        footer.add(actions);
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER), Ui.pad(9, 0, 0, 0)));

        // Keep actions visible while a section scrolls. At very large font sizes the
        // outer viewport can also scroll, so Apply and Cancel remain reachable.
        JPanel content = new JPanel(new BorderLayout(0, 12)) {
            @Override public void doLayout() {
                // BorderLayout measures the north panel before assigning its new bounds.
                Insets insets = getInsets();
                heading.setSize(Math.max(0, getWidth() - insets.left - insets.right), heading.getHeight());
                super.doLayout();
            }

            @Override public Dimension getPreferredSize() {
                int minWidth = Math.max(actions.getPreferredSize().width, Ui.em(525));
                int width = minWidth + 36;
                int height = heading.getPreferredSize().height + footer.getPreferredSize().height + Ui.tall(236);
                return new Dimension(width, height);
            }
        };
        content.setOpaque(false);
        content.setBorder(Ui.pad(16, 18, 14, 18));
        content.add(heading, BorderLayout.NORTH);
        content.add(sectionTabs);
        content.add(footer, BorderLayout.SOUTH);
        JScrollPane viewport = new JScrollPane(content);
        viewport.setBorder(null);
        viewport.setOpaque(false);
        viewport.getViewport().setOpaque(false);
        viewport.getVerticalScrollBar().setUnitIncrement(18);
        add(viewport);
        Theme.bind(this, () -> {
            refreshStatus();
            updateContrastBanner();
        });
    }

    private static JPanel strip(int gap) {
        JPanel p = new JPanel(new BorderLayout(gap, gap));
        p.setOpaque(false);
        return p;
    }

    private static JPanel line(JComponent... controls) {
        JPanel p = new JPanel();
        p.setOpaque(false);
        p.setLayout(new BoxLayout(p, BoxLayout.X_AXIS));
        for (JComponent c : controls) {
            if (p.getComponentCount() > 0) p.add(Box.createHorizontalStrut(7));
            p.add(c);
        }
        return p;
    }

    private void addPreset(JPanel row, JButton button, ThemeProfile preset) {
        button.setToolTipText("Apply " + preset.name() + " immediately");
        button.setIconTextGap(8);
        button.setIcon(new Icon() {
            final Color[] palette = { preset.color(ThemeProfile.T_CONTENT), preset.color(ThemeProfile.T_ACCENT),
                    preset.color(ThemeProfile.T_CODE_STRING) };
            public int getIconWidth() { return 32; }
            public int getIconHeight() { return 20; }
            public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D a = (Graphics2D) g.create();
                a.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                for (int i = 0; i < palette.length; i++) {
                    a.setColor(palette[i]);
                    a.fillOval(x + 9 * i, y + 3, 13, 13);
                    a.setColor(Theme.BORDER);
                    a.drawOval(x + 9 * i, y + 3, 13, 13);
                }
                a.dispose();
            }
        });
        button.addActionListener(e -> activateProfile(preset));
        row.add(button);
    }

    private JComponent buildColorsTab() {
        JPanel filterRow = strip(10);
        filterRow.setBorder(Ui.pad(10, 0, 6, 0));
        filterRow.setOpaque(false);
        searchField.setToolTipText("Filter color tokens by name, key, or description");
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { filterTokens(); }
            @Override public void removeUpdate(DocumentEvent e) { filterTokens(); }
            @Override public void changedUpdate(DocumentEvent e) { filterTokens(); }
        });

        categoryCombo.setFont(Ui.PLAIN);
        categoryCombo.addItem(ALL_CATEGORIES);
        for (String cat : ThemeProfile.CATEGORIES) {
            long count = ThemeProfile.tokenCatalog().stream().filter(m -> m.category().equals(cat)).count();
            categoryCombo.addItem(cat + " (" + count + ")");
        }
        categoryCombo.addActionListener(e -> filterTokens());
        categoryCombo.getAccessibleContext().setAccessibleName("Color category");
        JLabel searchLabel = Ui.bold("Find a color");
        searchLabel.setLabelFor(searchField);
        filterRow.add(searchLabel, BorderLayout.WEST);
        filterRow.add(searchField);
        filterRow.add(categoryCombo, BorderLayout.EAST);

        tokenContainer.setLayout(new BoxLayout(tokenContainer, BoxLayout.Y_AXIS));
        tokenContainer.setOpaque(false);
        buildTokenCategories();
        noMatches.setVisible(false);
        noMatches.setBorder(Ui.pad(16, 8, 16, 8));
        tokenContainer.add(noMatches);

        JScrollPane sc = Ui.scrollColumn(tokenContainer);
        sc.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        Theme.bind(sc, () -> sc.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER)));

        JPanel panel = new JPanel(new BorderLayout(0, 4));
        panel.setOpaque(false);
        panel.add(filterRow, BorderLayout.NORTH);
        panel.add(sc, BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildTypographyTab() {
        List<String> families = ThemeProfile.availableFontFamilies();
        String[] famArr = families.toArray(new String[0]);

        appFontCombo = Ui.combo(famArr);
        appFontCombo.setPrototypeDisplayValue("Monospaced Regular");
        appFontCombo.setName(ThemeProfile.S_APP_FONT_FAMILY);
        appFontCombo.addActionListener(e -> {
            if (!syncingUi && appFontCombo.getSelectedItem() != null) {
                setDraftStyleProperty(ThemeProfile.S_APP_FONT_FAMILY, String.valueOf(appFontCombo.getSelectedItem()));
            }
        });

        appFontSizeSpinner = spinnerInt(ThemeProfile.baselineFontSize(), 9, 24, 1);
        bindNumber(appFontSizeSpinner, ThemeProfile.S_APP_FONT_SIZE);

        appFontWeightCombo = new JComboBox<>(ThemeProfile.FontWeight.values());
        appFontWeightCombo.setFont(Ui.PLAIN);

        appFontWeightCombo.setName(ThemeProfile.S_APP_FONT_WEIGHT);
        appFontWeightCombo.addActionListener(e -> {
            if (!syncingUi && appFontWeightCombo.getSelectedItem() != null) {
                setDraftStyleProperty(ThemeProfile.S_APP_FONT_WEIGHT,
                        ((ThemeProfile.FontWeight) appFontWeightCombo.getSelectedItem()).name());
            }
        });

        editorFontCombo = Ui.combo(famArr);
        editorFontCombo.setPrototypeDisplayValue("Monospaced Regular");
        editorFontCombo.setName(ThemeProfile.S_EDITOR_FONT_FAMILY);
        editorFontCombo.addActionListener(e -> {
            if (!syncingUi && editorFontCombo.getSelectedItem() != null) {
                setDraftStyleProperty(ThemeProfile.S_EDITOR_FONT_FAMILY, String.valueOf(editorFontCombo.getSelectedItem()));
            }
        });

        editorFontSizeSpinner = spinnerInt(ThemeProfile.baselineFontSize(), 8, 28, 1);
        bindNumber(editorFontSizeSpinner, ThemeProfile.S_EDITOR_FONT_SIZE);

        editorLineSpacingSpinner = spinnerDouble(1.0, 1.0, 2.0, 0.1);
        bindNumber(editorLineSpacingSpinner, ThemeProfile.S_EDITOR_LINE_SPACING);

        editorPaddingSpinner = spinnerInt(4, 0, 24, 1);
        bindNumber(editorPaddingSpinner, ThemeProfile.S_EDITOR_PADDING);

        inspectorFontSizeSpinner = spinnerInt(ThemeProfile.baselineFontSize(), 9, 22, 1);
        bindNumber(inspectorFontSizeSpinner, ThemeProfile.S_INSPECTOR_FONT_SIZE);

        tableHeaderFontSizeSpinner = spinnerInt(ThemeProfile.baselineFontSize(), 9, 22, 1);
        bindNumber(tableHeaderFontSizeSpinner, ThemeProfile.S_TABLE_HEADER_FONT_SIZE);

        tableHeaderBoldCheck = Ui.check("Bold table column headers", false);
        tableHeaderBoldCheck.setName(ThemeProfile.S_TABLE_HEADER_BOLD);
        tableHeaderBoldCheck.addActionListener(e -> {
            if (!syncingUi) setDraftStyleProperty(ThemeProfile.S_TABLE_HEADER_BOLD, String.valueOf(tableHeaderBoldCheck.isSelected()));
        });

        JTextArea scaleNote = Ui.note(
                "If a font is unavailable, Axiom uses Dialog or Monospaced. Change screen scaling in Display and restart to apply it.");
        Theme.bind(scaleNote, () -> scaleNote.setForeground(Theme.TEXT));
        scaleNote.setForeground(Theme.TEXT);

        JPanel appGroup = subGroup("Application",
                Ui.form(
                        "Font family:", Ui.natural(appFontCombo),
                        "Font size (px):", Ui.natural(appFontSizeSpinner),
                        "Font weight:", Ui.natural(appFontWeightCombo)));

        JPanel editorGroup = subGroup("HTTP editor",
                Ui.form(
                        "Font family:", Ui.natural(editorFontCombo),
                        "Font size (px):", Ui.natural(editorFontSizeSpinner),
                        "Pretty line spacing:", Ui.natural(editorLineSpacingSpinner),
                        "Editor text padding (px):", Ui.natural(editorPaddingSpinner)));

        JPanel auxGroup = subGroup("Inspector and tables",
                Ui.form(
                        "Inspector font size (px):", Ui.natural(inspectorFontSizeSpinner),
                        "Table header font size (px):", Ui.natural(tableHeaderFontSizeSpinner),
                        tableHeaderBoldCheck, null));

        JPanel grid = new JPanel(new GridLayout(1, 2, 10, 0));
        grid.setOpaque(false);
        JPanel leftCol = Sections.column(10, Sections.fill(appGroup), Sections.fill(auxGroup));
        grid.add(leftCol);
        grid.add(editorGroup);

        JPanel col = Sections.column(10,
                Sections.fill(grid),
                Sections.fill(scaleNote));
        col.setBorder(Ui.pad(8, 8, 8, 8));
        return Ui.scrollColumn(col);
    }

    private JComponent buildDimensionsTab() {
        compactRadio = Ui.radio("Compact", false);
        defaultRadio = Ui.radio("Default", true);
        comfortableRadio = Ui.radio("Comfortable", false);
        densityGroup.add(compactRadio);
        densityGroup.add(defaultRadio);
        densityGroup.add(comfortableRadio);

        compactRadio.setName(ThemeProfile.S_DENSITY);
        compactRadio.addActionListener(e -> { if (!syncingUi) selectDensityPreset(ThemeProfile.Density.COMPACT); });
        defaultRadio.addActionListener(e -> { if (!syncingUi) selectDensityPreset(ThemeProfile.Density.DEFAULT); });
        comfortableRadio.addActionListener(e -> { if (!syncingUi) selectDensityPreset(ThemeProfile.Density.COMFORTABLE); });

        densityStateLabel = Ui.label("Active density: Default");
        densityStateLabel.setForeground(Theme.MUTED);

        JPanel presetRow = Ui.row(compactRadio, defaultRadio, comfortableRadio,
                Box.createHorizontalStrut(10), densityStateLabel);

        tableRowHeightSpinner = spinnerInt(18, 14, 48, 1);
        bindNumber(tableRowHeightSpinner, ThemeProfile.S_TABLE_ROW_HEIGHT);

        tableHeaderHeightSpinner = spinnerInt(25, 18, 48, 1);
        bindNumber(tableHeaderHeightSpinner, ThemeProfile.S_TABLE_HEADER_HEIGHT);

        tableShowGridCheck = Ui.check("Show table grid lines", false);
        tableShowGridCheck.setName(ThemeProfile.S_TABLE_SHOW_GRID);
        tableShowGridCheck.addActionListener(e -> {
            if (!syncingUi) setDraftStyleProperty(ThemeProfile.S_TABLE_SHOW_GRID, String.valueOf(tableShowGridCheck.isSelected()));
        });

        tabHeightSpinner = spinnerInt(32, 20, 48, 1);
        bindNumber(tabHeightSpinner, ThemeProfile.S_TAB_HEIGHT);

        tabPaddingSpinner = spinnerInt(15, 4, 32, 1);
        bindNumber(tabPaddingSpinner, ThemeProfile.S_TAB_PADDING);

        tabIndicatorSpinner = spinnerInt(3, 1, 6, 1);
        bindNumber(tabIndicatorSpinner, ThemeProfile.S_TAB_INDICATOR_THICKNESS);

        buttonHeightSpinner = spinnerInt(22, 18, 44, 1);
        bindNumber(buttonHeightSpinner, ThemeProfile.S_BUTTON_HEIGHT);

        buttonRadiusSpinner = spinnerInt(4, 0, 14, 1);
        bindNumber(buttonRadiusSpinner, ThemeProfile.S_BUTTON_CORNER_RADIUS);

        buttonBorderSpinner = spinnerInt(1, 0, 4, 1);
        bindNumber(buttonBorderSpinner, ThemeProfile.S_BUTTON_BORDER_THICKNESS);

        scrollbarWidthSpinner = spinnerInt(10, 6, 20, 1);
        bindNumber(scrollbarWidthSpinner, ThemeProfile.S_SCROLLBAR_WIDTH);

        inspectorSpacingSpinner = spinnerInt(8, 0, 24, 1);
        bindNumber(inspectorSpacingSpinner, ThemeProfile.S_INSPECTOR_SPACING);

        componentPaddingSpinner = spinnerInt(6, 2, 20, 1);
        bindNumber(componentPaddingSpinner, ThemeProfile.S_COMPONENT_PADDING);

        JPanel densityPanel = subGroup("Interface density", presetRow);
        JPanel tableTabsGroup = subGroup("Tables, tabs & scrollbars",
                Ui.form(
                        "Table row height (px):", Ui.natural(tableRowHeightSpinner),
                        "Table header height (px):", Ui.natural(tableHeaderHeightSpinner),
                        tableShowGridCheck, null,
                        "Tab height (px):", Ui.natural(tabHeightSpinner),
                        "Tab padding (px):", Ui.natural(tabPaddingSpinner),
                        "Active tab indicator (px):", Ui.natural(tabIndicatorSpinner),
                        "Scrollbar width (px):", Ui.natural(scrollbarWidthSpinner)));
        JPanel buttonsSpacingGroup = subGroup("Buttons & spacing",
                Ui.form(
                        "Button height (px):", Ui.natural(buttonHeightSpinner),
                        "Button corner radius (px):", Ui.natural(buttonRadiusSpinner),
                        "Button border (px):", Ui.natural(buttonBorderSpinner),
                        "Inspector spacing (px):", Ui.natural(inspectorSpacingSpinner),
                        "Control padding (px):", Ui.natural(componentPaddingSpinner)));

        JPanel dimGrid = new JPanel(new GridLayout(1, 2, 10, 0));
        dimGrid.setOpaque(false);
        dimGrid.add(tableTabsGroup);
        dimGrid.add(buttonsSpacingGroup);

        JPanel col = Sections.column(10,
                Sections.fill(densityPanel),
                Sections.fill(dimGrid));
        col.setBorder(Ui.pad(8, 8, 8, 8));
        return Ui.scrollColumn(col);
    }

    private JComponent buildWorkspaceLayoutTab() {
        dashSidebarSpinner = spinnerInt(WorkspaceLayout.defaultDashboardSidebarWidth(), 240, 700, 10);
        bindNumber(dashSidebarSpinner, WorkspaceLayout.KEY_DASHBOARD_SIDEBAR);

        proxySplitSpinner = spinnerDouble(WorkspaceLayout.defaultProxySplitRatio(), 0.15, 0.80, 0.02);
        bindNumber(proxySplitSpinner, WorkspaceLayout.KEY_PROXY_SPLIT);

        pairSplitSpinner = spinnerDouble(WorkspaceLayout.defaultMessagePairRatio(), 0.20, 0.80, 0.02);
        bindNumber(pairSplitSpinner, WorkspaceLayout.KEY_MESSAGE_PAIR);

        inspectorWidthSpinner = spinnerInt(WorkspaceLayout.defaultInspectorWidth(), 220, 560, 10);
        bindNumber(inspectorWidthSpinner, WorkspaceLayout.KEY_INSPECTOR_WIDTH);

        targetTreeSpinner = spinnerInt(WorkspaceLayout.defaultTargetTreeWidth(), 180, 620, 10);
        bindNumber(targetTreeSpinner, WorkspaceLayout.KEY_TARGET_TREE);

        JButton restoreLayoutBtn = Ui.button("Restore default layout");
        restoreLayoutBtn.addActionListener(e -> restoreDefaultWorkspaceLayout());

        JTextArea note = Ui.note(
                "Sizes apply across profiles and adjust to fit the window. A split of 0.50 gives each pane half the space. "
                + "Use the editor toolbar to change orientation or hide the Inspector.");
        Theme.bind(note, () -> note.setForeground(Theme.TEXT));
        note.setForeground(Theme.TEXT);

        JPanel group = subGroup("Pane sizes",
                Ui.form(
                        "Dashboard task sidebar (px):", Ui.natural(dashSidebarSpinner),
                        "Proxy history vs editor split:", Ui.natural(proxySplitSpinner),
                        "Request vs response split:", Ui.natural(pairSplitSpinner),
                        "Inspector width (px):", Ui.natural(inspectorWidthSpinner),
                        "Target site tree width (px):", Ui.natural(targetTreeSpinner),
                        restoreLayoutBtn, null));

        JPanel col = Sections.column(10,
                Sections.fill(group),
                Sections.fill(note));
        col.setBorder(Ui.pad(8, 8, 8, 8));
        return Ui.scrollColumn(col);
    }

    private JPanel subGroup(String heading, Component content) {
        JPanel card = new JPanel(new BorderLayout(0, 6));
        card.setOpaque(true);
        JLabel title = Ui.bold(heading);
        card.add(title, BorderLayout.NORTH);
        JPanel controls = strip(0);
        controls.add(content, BorderLayout.NORTH);
        card.add(controls, BorderLayout.CENTER);
        Theme.bind(card, () -> {
            card.setBackground(Theme.CONTENT);
            card.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(Theme.BORDER), Ui.pad(8, 10, 8, 10)));
            title.setForeground(Theme.TAB_TEXT_ON);
        });
        card.setBackground(Theme.CONTENT);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER), Ui.pad(8, 10, 8, 10)));
        return card;
    }

    private void bindNumber(JSpinner spinner, String key) {
        spinner.setName(key);
        SpinnerNumberModel model = (SpinnerNumberModel) spinner.getModel();
        String range = "Range " + model.getMinimum() + " to " + model.getMaximum();
        spinner.setToolTipText(range);
        JFormattedTextField field = ((JSpinner.DefaultEditor) spinner.getEditor()).getTextField();
        field.setToolTipText(range);
        field.setFocusLostBehavior(JFormattedTextField.COMMIT);
        // A typed edit must enable Apply before the field loses focus.
        field.getDocument().addDocumentListener(new DocumentListener() {
            private void changed() {
                if (syncingUi) return;
                try {
                    if (field.getFormatter().valueToString(spinner.getValue()).equals(field.getText())) {
                        pendingNumbers.remove(spinner);
                    } else pendingNumbers.add(spinner);
                } catch (java.text.ParseException invalid) {
                    pendingNumbers.add(spinner);
                }
                refreshStatus();
            }
            @Override public void insertUpdate(DocumentEvent e) { changed(); }
            @Override public void removeUpdate(DocumentEvent e) { changed(); }
            @Override public void changedUpdate(DocumentEvent e) { changed(); }
        });
        spinner.addChangeListener(e -> {
            if (syncingUi) return;
            pendingNumbers.remove(spinner);
            String raw = ThemeProfile.S_EDITOR_LINE_SPACING.equals(key)
                    ? String.format(Locale.ROOT, "%.1f", spinner.getValue()) : spinner.getValue().toString();
            if (WorkspaceLayout.ALL_KEYS.contains(key)) setDraftWorkspaceLayout(key, raw);
            else setDraftStyleProperty(key, raw);
        });
    }

    private static JSpinner spinnerInt(int val, int min, int max, int step) {
        JSpinner sp = new JSpinner(new SpinnerNumberModel(Math.max(min, Math.min(max, val)), min, max, step));
        sp.setFont(Ui.PLAIN);
        ((JSpinner.DefaultEditor) sp.getEditor()).getTextField().setColumns(6);
        return sp;
    }

    private static JSpinner spinnerDouble(double val, double min, double max, double step) {
        JSpinner sp = new JSpinner(new SpinnerNumberModel(Math.max(min, Math.min(max, val)), min, max, step));
        sp.setEditor(new JSpinner.NumberEditor(sp, "0.0###"));
        sp.setFont(Ui.PLAIN);
        ((JSpinner.DefaultEditor) sp.getEditor()).getTextField().setColumns(6);
        return sp;
    }

    private void buildTokenCategories() {
        tokenContainer.removeAll();
        categoryBlocks.clear();
        tokenRows.clear();

        for (String category : ThemeProfile.CATEGORIES) {
            List<ThemeProfile.TokenMeta> items = ThemeProfile.tokenCatalog().stream()
                    .filter(m -> m.category().equals(category)).toList();
            CategoryBlock block = new CategoryBlock(category, items);
            categoryBlocks.add(block);
            tokenContainer.add(block);
            tokenContainer.add(Box.createVerticalStrut(8));
        }
    }

    private void attachRollbackOnWindowClose() {
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) != 0) {
                Window w = SwingUtilities.getWindowAncestor(this);
                if (w != null && w != watchedWindow) {
                    if (watchedWindow != null && rollbackListener != null) {
                        watchedWindow.removeWindowListener(rollbackListener);
                    }
                    watchedWindow = w;
                    rollbackListener = new WindowAdapter() {
                        @Override public void windowClosed(WindowEvent ev) {
                            if (isDirty()) {
                                restorePreviewState();
                            }
                        }
                    };
                    w.addWindowListener(rollbackListener);
                }
            }
        });
    }

    private void reloadProfileList(String selectId) {
        syncingUi = true;
        try {
            availableProfiles.clear();
            availableProfiles.addAll(ThemeManager.listProfiles(profilesDir));
            savedIds.clear();
            for (ThemeProfile p : availableProfiles) if (!ThemeProfile.isBuiltinId(p.id())) savedIds.add(p.id());
            if (availableProfiles.stream().noneMatch(p -> p.id().equals(draftProfile.id()))) {
                availableProfiles.add(draftProfile);
            }
            profileCombo.removeAllItems();
            ProfileItem toSelect = null;
            for (ThemeProfile p : availableProfiles) {
                ProfileItem item = new ProfileItem(p);
                profileCombo.addItem(item);
                if (p.id().equals(selectId)) toSelect = item;
            }
            if (toSelect != null) profileCombo.setSelectedItem(toSelect);
        } finally {
            syncingUi = false;
        }
    }

    private void onProfileSelected() {
        if (syncingUi) return;
        Object sel = profileCombo.getSelectedItem();
        if (!(sel instanceof ProfileItem item)) return;
        selectProfile(item.profile);
    }

    /** Selects one of the four Appearance section tabs by index (0=Colors, 1=Typography, 2=Dimensions, 3=Layout). */
    public void selectSectionTab(int index) {
        if (index >= 0 && index < sectionTabs.getTabCount()) {
            sectionTabs.setSelectedIndex(index);
        }
    }

    public int sectionTabCount() { return sectionTabs.getTabCount(); }

    /** Selects a profile into the draft editor and optionally previews it live. */
    public void selectProfile(ThemeProfile p) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        if (p == null) return;
        discardNumberEdits();
        this.draftProfile = p;
        if (!p.id().equals(selectedComboId())) {
            boolean matched = false;
            syncingUi = true;
            try {
                for (int i = 0; i < profileCombo.getItemCount(); i++) {
                    if (profileCombo.getItemAt(i).profile.id().equals(p.id())) {
                        profileCombo.setSelectedIndex(i);
                        matched = true;
                        break;
                    }
                }
            } finally {
                syncingUi = false;
            }
            if (!matched) reloadProfileList(p.id());
        }
        syncControlsFromDraft();
        if (livePreviewEnabled) applyPreviewState();
    }

    /** Selects and commits a profile immediately as the active saved appearance default. */
    public void activateProfile(ThemeProfile p) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        if (p == null) return;
        if (ThemeProfile.isBuiltinId(p.id())) {
            discardNumberEdits();
            draftProfile = p;
            commitAppliedProfile(false);
        } else {
            selectProfile(p);
            applyDraft();
        }
    }

    /** Creates an editable custom duplicate of the current draft profile. */
    public ThemeProfile duplicateDraft(String newName) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        Set<String> ids = new LinkedHashSet<>();
        for (ThemeProfile p : availableProfiles) ids.add(p.id());
        ThemeProfile copy = ThemeManager.duplicateProfile(draftProfile, newName, ids);
        draftProfile = copy;
        reloadProfileList(copy.id());
        syncControlsFromDraft();
        if (livePreviewEnabled) applyPreviewState();
        return copy;
    }

    /** Updates one color token in the current draft (forking built-in presets into a custom draft automatically). */
    public void setDraftToken(String token, String hexValue) {
        String normalized = ThemeProfile.normalizeHex(hexValue);
        ensureMutableCustomDraftIfBuiltin();
        draftProfile = draftProfile.withToken(token, normalized);
        syncDraftSelectionInCombo();
        syncControlsFromDraft();
        if (livePreviewEnabled) applyPreviewState();
    }

    /** Updates one bounded typography or component-dimension style property on the draft profile. */
    public void setDraftStyleProperty(String styleKey, String rawValue) {
        ensureMutableCustomDraftIfBuiltin();
        draftProfile = draftProfile.withStyleProperty(styleKey, rawValue);
        syncDraftSelectionInCombo();
        syncControlsFromDraft();
        if (livePreviewEnabled) applyPreviewState();
    }

    /** Applies a density preset (COMPACT, DEFAULT, COMFORTABLE) to the current draft profile. */
    public void selectDensityPreset(ThemeProfile.Density preset) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        ensureMutableCustomDraftIfBuiltin();
        draftProfile = draftProfile.withDensity(preset);
        syncDraftSelectionInCombo();
        syncControlsFromDraft();
        if (livePreviewEnabled) applyPreviewState();
    }

    /** Updates one bounded workspace layout key in draft state and previews it live across attached splits. */
    public void setDraftWorkspaceLayout(String layoutKey, String rawValue) {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        if (rawValue == null || rawValue.isBlank()) throw new IllegalArgumentException("Missing layout value");
        Settings view = Settings.isolated();
        view.set(layoutKey, rawValue);
        String bounded = switch (layoutKey) {
            case WorkspaceLayout.KEY_DASHBOARD_SIDEBAR -> Integer.toString(WorkspaceLayout.readDashboardWidth(view));
            case WorkspaceLayout.KEY_INSPECTOR_WIDTH -> Integer.toString(WorkspaceLayout.readInspectorWidth(view));
            case WorkspaceLayout.KEY_TARGET_TREE -> Integer.toString(WorkspaceLayout.readTargetTreeWidth(view));
            case WorkspaceLayout.KEY_PROXY_SPLIT -> Double.toString(WorkspaceLayout.readProxySplitRatio(view));
            case WorkspaceLayout.KEY_MESSAGE_PAIR -> Double.toString(WorkspaceLayout.readMessagePairRatio(view));
            default -> throw new IllegalArgumentException("Unknown workspace layout key: " + layoutKey);
        };
        draftLayout.put(layoutKey, bounded);
        syncControlsFromDraft();
        if (livePreviewEnabled) {
            WorkspaceLayout.applyAll(settingsWithDraftLayout());
        }
    }

    /** Restores workspace split-pane divider preferences to defaults on draft + live preview. */
    public void restoreDefaultWorkspaceLayout() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        draftLayout.clear();
        syncControlsFromDraft();
        if (livePreviewEnabled) {
            WorkspaceLayout.applyAll(settingsWithDraftLayout());
        }
    }

    private void ensureMutableCustomDraftIfBuiltin() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        if (ThemeProfile.isBuiltinId(draftProfile.id())) {
            String baseLabel = draftProfile.name() + " Custom";
            draftProfile = ThemeManager.duplicateProfile(draftProfile, baseLabel, collectIds());
        }
    }

    private void syncDraftSelectionInCombo() {
        if (!draftProfile.id().equals(selectedComboId())) {
            reloadProfileList(draftProfile.id());
        }
    }

    /** Resets a single token on the draft back to its base default preset value. */
    public void resetDraftToken(String token) {
        ThemeProfile base = draftProfile.resetBase();
        setDraftToken(token, base.hex(token));
    }

    /** Commits both draft profile (colors, typography, dimensions) and workspace layout to live suite and settings. */
    public void applyDraft() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        if (!commitEdits()) return;
        if (!ThemeProfile.isBuiltinId(draftProfile.id())
                && capabilities.has(Capability.PROFILE_PERSISTENCE)
                && profilesDir != null) {
            try {
                Path saved = ThemeManager.saveCustomProfile(draftProfile, profilesDir);
                draftProfile = ThemeManager.loadCustomProfileFile(saved);
            } catch (IOException ex) {
                JOptionPane.showMessageDialog(this, "Could not save custom theme: " + ex.getMessage(),
                        "Save theme", JOptionPane.ERROR_MESSAGE);
                return;
            }
        }
        commitAppliedProfile(true);
    }

    private void commitAppliedProfile(boolean includeLayout) {
        boolean canRemember = ThemeProfile.isBuiltinId(draftProfile.id())
                || (capabilities.has(Capability.PROFILE_PERSISTENCE) && profilesDir != null);
        if (canRemember && preferences != null && (!includeLayout || !draftProfile.equals(committedProfile))) {
            if (preferences.get("ui.fontSize", null) != null) preferences.remove("ui.fontSize");
            if (preferences.get("editor.font", null) != null) preferences.remove("editor.font");
        }
        ThemeManager.apply(draftProfile, canRemember ? preferences : null);
        if (includeLayout) commitLayoutToSettings();
        else WorkspaceLayout.applyAll(livePreviewEnabled ? settingsWithDraftLayout() : preferences);
        if (preferences != null) preferences.flush();
        committedProfile = ThemeManager.activeProfile();
        draftProfile = committedProfile;
        reloadProfileList(draftProfile.id());
        syncControlsFromDraft();
    }

    private void discardNumberEdits() {
        syncingUi = true;
        try {
            for (JSpinner spinner : pendingNumbers) {
                ((JSpinner.DefaultEditor) spinner.getEditor()).getTextField().setValue(spinner.getValue());
            }
            pendingNumbers.clear();
        } finally {
            syncingUi = false;
        }
    }

    private boolean commitEdits() {
        if (tokenRows.values().stream().anyMatch(row -> row.invalid)) return false;
        for (TokenRow row : tokenRows.values()) {
            String hex = ThemeProfile.normalizeHex(row.hexField.getText());
            if (!hex.equals(draftProfile.hex(row.meta.token()))) setDraftToken(row.meta.token(), hex);
        }
        for (JSpinner sp : List.copyOf(pendingNumbers)) {
            try { sp.commitEdit(); }
            catch (java.text.ParseException invalid) {
                statusLabel.setText("Enter a value within the allowed range");
                ((JSpinner.DefaultEditor) sp.getEditor()).getTextField().requestFocusInWindow();
                return false;
            }
        }
        discardNumberEdits();
        return true;
    }

    /** Rolls back uncommitted draft changes and restores committed appearance and workspace layout. */
    public void cancelDraft() {
        discardNumberEdits();
        draftProfile = committedProfile;
        draftLayout.clear();
        draftLayout.putAll(committedLayout);
        restorePreviewState();
        reloadProfileList(committedProfile.id());
        syncControlsFromDraft();
    }

    private void applyPreviewState() {
        if (!Theme.activeProfile().equals(draftProfile)) Theme.applyLive(draftProfile);
        WorkspaceLayout.applyAll(settingsWithDraftLayout());
    }

    private void restorePreviewState() {
        if (!Theme.activeProfile().equals(committedProfile)) Theme.applyLive(committedProfile);
        WorkspaceLayout.applyAll(preferences);
    }

    /** Validates and saves the current draft as an owner-only custom profile and applies it. */
    public Path saveCustomDraft() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        capabilities.require(Capability.PROFILE_PERSISTENCE);
        if (!commitEdits()) return null;
        ThemeProfile toSave = draftProfile;
        if (ThemeProfile.isBuiltinId(toSave.id())) {
            toSave = ThemeManager.duplicateProfile(toSave, toSave.name() + " Custom", collectIds());
        }
        try {
            Path saved = ThemeManager.saveCustomProfile(toSave, profilesDir);
            draftProfile = ThemeManager.loadCustomProfileFile(saved);
            commitAppliedProfile(true);
            return saved;
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Could not save custom theme: " + ex.getMessage(),
                    "Save theme", JOptionPane.ERROR_MESSAGE);
            return null;
        }
    }

    /** Restores a readable default palette/style even if the user made the current palette unreadable. */
    public void restoreDefaultsAction() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        activateProfile(draftProfile.resetBase());
    }

    public ThemeProfile draftProfile() { return draftProfile; }
    public ThemeProfile committedProfile() { return committedProfile; }
    public Map<String, String> committedLayoutMap() { return committedLayout; }
    public Map<String, String> draftLayoutMap() { return Map.copyOf(draftLayout); }
    public int exposedTokenCount() { return tokenRows.size(); }
    public int visibleTokenCount() {
        int n = 0;
        for (TokenRow r : tokenRows.values()) if (r.isVisible()) n++;
        return n;
    }

    public void filterTokens(String query, String category) {
        searchField.setText(query == null ? "" : query);
        if (category == null || ALL_CATEGORIES.equals(category)) {
            categoryCombo.setSelectedIndex(0);
        } else {
            for (int i = 1; i < categoryCombo.getItemCount(); i++) {
                if (categoryCombo.getItemAt(i).startsWith(category)) {
                    categoryCombo.setSelectedIndex(i);
                    break;
                }
            }
        }
        filterTokens();
    }

    private void filterTokens() {
        String q = searchField.getText().strip().toLowerCase(Locale.ROOT);
        int catIdx = categoryCombo.getSelectedIndex();
        String chosenCat = catIdx <= 0 ? null : ThemeProfile.CATEGORIES.get(catIdx - 1);

        for (CategoryBlock cb : categoryBlocks) {
            boolean catOk = chosenCat == null || chosenCat.equals(cb.category);
            int shown = 0;
            for (TokenRow row : cb.rows) {
                boolean match = catOk && (q.isEmpty()
                        || row.meta.label().toLowerCase(Locale.ROOT).contains(q)
                        || row.meta.token().toLowerCase(Locale.ROOT).contains(q)
                        || row.meta.description().toLowerCase(Locale.ROOT).contains(q));
                row.setVisible(match);
                if (match) shown++;
            }
            cb.setVisible(shown > 0);
            if ((!q.isEmpty() || chosenCat != null) && shown > 0) cb.setExpanded(true);
        }
        noMatches.setVisible(visibleTokenCount() == 0);
        tokenContainer.revalidate();
        tokenContainer.repaint();
    }

    public boolean isDirty() {
        return !pendingNumbers.isEmpty() || !draftProfile.equals(committedProfile) || !draftLayout.equals(committedLayout);
    }

    private void syncControlsFromDraft() {
        syncingUi = true;
        try {
            ThemeProfile.StyleSpec st = draftProfile.style();
            for (TokenRow row : tokenRows.values()) {
                row.refreshValue(draftProfile.hex(row.meta.token()));
            }

            refreshStatus();
            syncTypographyControls(st);
            syncDimensionControls(st);
            syncWorkspaceLayoutControls();
            updateContrastBanner();
            sampleCard.updateFrom(draftProfile);
        } finally {
            syncingUi = false;
        }
    }

    private void syncTypographyControls(ThemeProfile.StyleSpec st) {
        if (appFontCombo != null) {
            appFontCombo.setSelectedItem(ThemeProfile.resolveInstalledFontFamily(st.appFontFamily(), "Dialog"));
            appFontSizeSpinner.setValue(st.appFontSize());
            appFontWeightCombo.setSelectedItem(st.appFontWeight());
            editorFontCombo.setSelectedItem(ThemeProfile.resolveInstalledFontFamily(st.editorFontFamily(), Font.MONOSPACED));
            editorFontSizeSpinner.setValue(st.editorFontSize());
            editorLineSpacingSpinner.setValue(st.editorLineSpacing());
            editorPaddingSpinner.setValue(st.editorPadding());
            inspectorFontSizeSpinner.setValue(st.inspectorFontSize());
            tableHeaderFontSizeSpinner.setValue(st.tableHeaderFontSize());
            tableHeaderBoldCheck.setSelected(st.tableHeaderBold());
        }
    }

    private void syncDimensionControls(ThemeProfile.StyleSpec st) {
        if (tableRowHeightSpinner != null) {
            densityGroup.clearSelection();
            compactRadio.setSelected(st.density() == ThemeProfile.Density.COMPACT);
            defaultRadio.setSelected(st.density() == ThemeProfile.Density.DEFAULT);
            comfortableRadio.setSelected(st.density() == ThemeProfile.Density.COMFORTABLE);
            densityStateLabel.setText(st.density() == ThemeProfile.Density.CUSTOM
                    ? "Custom sizes"
                    : "");
            tableRowHeightSpinner.setValue(st.tableRowHeight());
            tableHeaderHeightSpinner.setValue(st.tableHeaderHeight());
            tableShowGridCheck.setSelected(st.tableShowGrid());
            tabHeightSpinner.setValue(st.tabHeight());
            tabPaddingSpinner.setValue(st.tabPadding());
            tabIndicatorSpinner.setValue(st.tabIndicatorThickness());
            buttonHeightSpinner.setValue(st.buttonHeight());
            buttonRadiusSpinner.setValue(st.buttonCornerRadius());
            buttonBorderSpinner.setValue(st.buttonBorderThickness());
            scrollbarWidthSpinner.setValue(st.scrollbarWidth());
            inspectorSpacingSpinner.setValue(st.inspectorSpacing());
            componentPaddingSpinner.setValue(st.componentPadding());
        }
    }

    private void syncWorkspaceLayoutControls() {
        if (dashSidebarSpinner != null) {
            Settings viewSettings = settingsWithDraftLayout();
            dashSidebarSpinner.setValue(WorkspaceLayout.readDashboardWidth(viewSettings));
            proxySplitSpinner.setValue(WorkspaceLayout.readProxySplitRatio(viewSettings));
            pairSplitSpinner.setValue(WorkspaceLayout.readMessagePairRatio(viewSettings));
            inspectorWidthSpinner.setValue(WorkspaceLayout.readInspectorWidth(viewSettings));
            targetTreeSpinner.setValue(WorkspaceLayout.readTargetTreeWidth(viewSettings));
        }
    }

    private void refreshStatus() {
        boolean dirty = isDirty();
        boolean custom = !ThemeProfile.isBuiltinId(draftProfile.id());
        boolean canEdit = capabilities.has(Capability.APPEARANCE_SETTINGS);
        boolean canSave = canEdit && capabilities.has(Capability.PROFILE_PERSISTENCE) && profilesDir != null;
        TokenRow invalid = tokenRows.values().stream().filter(row -> row.invalid).findFirst().orElse(null);
        statusLabel.setText(invalid != null ? "Use #RRGGBB for " + invalid.meta.label()
                : !dirty ? "Active profile" : livePreviewEnabled ? "Previewing unsaved changes" : "Unsaved changes");
        statusLabel.setForeground(invalid != null ? Theme.ERROR_RED : Theme.TEXT);
        deleteBtn.setEnabled(canSave && savedIds.contains(draftProfile.id()));
        applyBtn.setEnabled(canEdit && invalid == null && dirty);
        cancelBtn.setEnabled(dirty || invalid != null);
        saveBtn.setEnabled(canSave && invalid == null && (custom || dirty));
        saveBtn.setToolTipText(canSave ? "Save and apply this custom profile" : "Profile storage unavailable");
        for (JButton b : List.of(duplicateBtn, restoreBtn, lightPresetBtn, darkPresetBtn, slatePresetBtn, draculaPresetBtn)) {
            b.setEnabled(canEdit);
        }
    }

    private void updateContrastBanner() {
        List<String> warnings = ThemeManager.checkContrastWarnings(draftProfile);
        contrastLabel.setForeground(Theme.TEXT);
        contrastLabel.setIcon(warnings.isEmpty() ? Glyphs.tick(14, Theme.OK) : null);
        contrastLabel.setText(warnings.isEmpty() ? "Contrast checks passed"
                : "Low contrast in " + warnings.size() + (warnings.size() == 1 ? " pair" : " pairs")
                + "  ·  " + warnings.get(0).split(" [(]")[0]);
        contrastLabel.setToolTipText(warnings.isEmpty() ? "Checked text, selections, buttons and HTTP colors"
                : "<html>" + String.join("<br>", warnings) + "</html>");
    }

    private void commitLayoutToSettings() {
        if (preferences != null) {
            // Do not overwrite a divider the user dragged while editing an unrelated color.
            for (String key : WorkspaceLayout.ALL_KEYS) {
                String value = draftLayout.get(key);
                if (java.util.Objects.equals(value, committedLayout.get(key))) continue;
                if (value == null) preferences.remove(key);
                else ThemeManager.writeAppearanceSetting(preferences, key, value);
            }
            committedLayout = snapshotLayout(preferences);
            draftLayout.clear();
            draftLayout.putAll(committedLayout);
            WorkspaceLayout.applyAll(preferences);
        } else {
            committedLayout = Map.copyOf(draftLayout);
        }
    }

    private Settings settingsWithDraftLayout() {
        if (preferences != null && draftLayout.equals(committedLayout)) return preferences;
        Settings tmp = Settings.isolated();
        draftLayout.forEach(tmp::set);
        return tmp;
    }

    private static Map<String, String> snapshotLayout(Settings s) {
        Map<String, String> map = new LinkedHashMap<>();
        if (s != null) {
            for (String k : WorkspaceLayout.ALL_KEYS) {
                String v = s.get(k, null);
                if (v != null && !v.isBlank()) map.put(k, v);
            }
        }
        return Map.copyOf(map);
    }

    private void onDuplicateClicked() {
        String name = JOptionPane.showInputDialog(this, "New custom profile name:", draftProfile.name() + " Copy");
        if (name == null || name.isBlank()) return;
        try {
            duplicateDraft(name);
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, ex.getMessage(), "Duplicate theme", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void onDeleteClicked() {
        capabilities.require(Capability.APPEARANCE_SETTINGS);
        capabilities.require(Capability.PROFILE_PERSISTENCE);
        String id = draftProfile.id();
        if (ThemeProfile.isBuiltinId(id)) return;
        if (JOptionPane.showConfirmDialog(this, "Delete " + draftProfile.name() + " from this computer?",
                "Delete theme", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        try {
            if (ThemeManager.deleteCustomProfile(id, profilesDir)) {
                if (committedProfile.id().equals(id)) {
                    activateProfile(committedProfile.resetBase());
                    return;
                }
                draftProfile = committedProfile;
                if (livePreviewEnabled) applyPreviewState();
                reloadProfileList(committedProfile.id());
                syncControlsFromDraft();
            }
        } catch (IOException ex) {
            JOptionPane.showMessageDialog(this, "Could not delete profile: " + ex.getMessage(),
                    "Delete theme", JOptionPane.ERROR_MESSAGE);
        }
    }

    private Set<String> collectIds() {
        Set<String> ids = new LinkedHashSet<>();
        for (ThemeProfile p : availableProfiles) ids.add(p.id());
        ids.add(draftProfile.id());
        return ids;
    }

    private String selectedComboId() {
        Object sel = profileCombo.getSelectedItem();
        return sel instanceof ProfileItem pi ? pi.profile.id() : "";
    }

    private static final class ProfileItem {
        final ThemeProfile profile;
        ProfileItem(ThemeProfile profile) { this.profile = profile; }
        @Override public String toString() {
            return profile.name();
        }
    }

    private final class CategoryBlock extends JPanel {
        final String category;
        final List<TokenRow> rows = new ArrayList<>();
        private final JPanel body = new JPanel();
        private final JLabel chevron = new JLabel(Glyphs.chevron(14, Theme.TEXT, 2, 1.3f));
        private boolean expanded = true;

        CategoryBlock(String category, List<ThemeProfile.TokenMeta> items) {
            this.category = category;
            setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
            setOpaque(true);
            setAlignmentX(Component.LEFT_ALIGNMENT);

            JPanel head = new JPanel(new BorderLayout());
            head.setOpaque(true);
            head.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            JLabel title = new JLabel(category + " (" + items.size() + ")");
            title.setFont(Ui.BOLD);
            head.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(6, 10, 6, 10)));
            head.add(title, BorderLayout.WEST);
            head.add(chevron, BorderLayout.EAST);
            head.setAlignmentX(Component.LEFT_ALIGNMENT);

            head.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) {
                    setExpanded(!expanded);
                }
            });
            add(head);

            body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
            body.setOpaque(false);
            body.setAlignmentX(Component.LEFT_ALIGNMENT);
            for (ThemeProfile.TokenMeta tm : items) {
                TokenRow row = new TokenRow(tm);
                rows.add(row);
                tokenRows.put(tm.token(), row);
                body.add(row);
            }
            add(body);

            Runnable refresh = () -> {
                setBackground(Theme.CONTENT);
                setBorder(BorderFactory.createLineBorder(Theme.BORDER));
                head.setBackground(Theme.HEADER);
                head.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER), Ui.pad(6, 10, 6, 10)));
                title.setForeground(Theme.TAB_TEXT_ON);
                chevron.setIcon(Glyphs.chevron(14, Theme.TEXT, expanded ? 2 : 1, 1.3f));
            };
            refresh.run();
            Theme.bind(this, refresh);
        }

        void setExpanded(boolean open) {
            this.expanded = open;
            body.setVisible(open);
            chevron.setIcon(Glyphs.chevron(14, Theme.TEXT, expanded ? 2 : 1, 1.3f));
            revalidate();
            repaint();
        }
    }

    private final class TokenRow extends JPanel {
        final ThemeProfile.TokenMeta meta;
        final JLabel nameLbl;
        final JLabel descLbl;
        final JButton swatchBtn = new JButton();
        final JTextField hexField = new JTextField(8);
        final JButton resetTokenBtn = Ui.button("Reset");
        Color currentColor;
        boolean invalid;
        int revision;

        TokenRow(ThemeProfile.TokenMeta meta) {
            super(new BorderLayout(10, 0));
            this.meta = meta;
            this.currentColor = draftProfile.color(meta.token());
            setOpaque(true);
            setAlignmentX(Component.LEFT_ALIGNMENT);
            setBorder(Ui.pad(5, 10, 5, 10));

            JPanel info = new JPanel(new GridLayout(2, 1, 0, 1));
            info.setOpaque(false);
            nameLbl = new JLabel(meta.label());
            nameLbl.setFont(Ui.BOLD);
            descLbl = new JLabel(meta.description());
            nameLbl.setToolTipText(meta.token());
            descLbl.setToolTipText(meta.description());
            descLbl.setFont(Ui.PLAIN.deriveFont(Math.max(10f, Ui.PLAIN.getSize2D() - 1f)));
            info.add(nameLbl);
            info.add(descLbl);

            JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
            right.setOpaque(false);

            swatchBtn.setPreferredSize(new Dimension(42, Ui.tall(24)));
            swatchBtn.setBorder(Ui.pad(2, 2, 2, 2));
            swatchBtn.getAccessibleContext().setAccessibleName("Choose " + meta.label());
            hexField.getAccessibleContext().setAccessibleName(meta.label() + " hex color");
            resetTokenBtn.getAccessibleContext().setAccessibleName("Reset " + meta.label());
            swatchBtn.setToolTipText("Pick color for " + meta.label());
            swatchBtn.setIcon(new Icon() {
                @Override public int getIconWidth() { return 34; }
                @Override public int getIconHeight() { return 16; }
                @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                    g2.setColor(currentColor);
                    g2.fillRoundRect(x, y, 34, 16, 5, 5);
                    g2.setColor(Theme.BORDER);
                    g2.drawRoundRect(x, y, 33, 15, 5, 5);
                    g2.dispose();
                }
            });
            swatchBtn.addActionListener(e -> {
                Color def = draftProfile.resetBase().color(meta.token());
                Color picked = AccentPicker.showTokenPicker(swatchBtn, meta.label(), currentColor, def);
                if (picked != null) {
                    setDraftToken(meta.token(), ThemeProfile.formatHex(picked));
                }
            });

            hexField.setName(meta.token());

            hexField.getDocument().addDocumentListener(new DocumentListener() {
                private void checkHex() {
                    if (syncingUi) return;
                    int edit = ++revision;
                    String raw = hexField.getText();
                    try {
                        String norm = ThemeProfile.normalizeHex(raw);
                        invalid = false;
                        hexField.setForeground(Theme.TEXT);
                        if (!norm.equalsIgnoreCase(draftProfile.hex(meta.token()))) {
                            SwingUtilities.invokeLater(() -> {
                                if (edit == revision) setDraftToken(meta.token(), norm);
                            });
                        }
                    } catch (IllegalArgumentException bad) {
                        invalid = true;
                        hexField.setForeground(Theme.ERROR_RED);
                    }
                    refreshStatus();
                }
                @Override public void insertUpdate(DocumentEvent e) { checkHex(); }
                @Override public void removeUpdate(DocumentEvent e) { checkHex(); }
                @Override public void changedUpdate(DocumentEvent e) { checkHex(); }
            });

            resetTokenBtn.addActionListener(e -> resetDraftToken(meta.token()));

            right.add(swatchBtn);
            right.add(hexField);
            right.add(resetTokenBtn);

            add(info, BorderLayout.CENTER);
            add(right, BorderLayout.EAST);

            Runnable refresh = () -> {
                setBackground(Theme.CONTENT);
                nameLbl.setForeground(Theme.TEXT);
                descLbl.setFont(Ui.PLAIN.deriveFont(Math.max(10f, Ui.PLAIN.getSize2D() - 1f)));
                descLbl.setForeground(ThemeManager.contrastRatio(Theme.MUTED, Theme.CONTENT) >= 4.5
                        ? Theme.MUTED : Theme.TEXT);
                hexField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, Ui.PLAIN.getSize()));
                if (!invalid) {
                    hexField.setForeground(Theme.TEXT);
                }
                hexField.setBackground(Theme.FIELD_BG);
            };
            refresh.run();
            Theme.bind(this, refresh);
        }

        void refreshValue(String hex) {
            revision++;
            invalid = false;
            this.currentColor = ThemeProfile.parseRequiredHex(hex);
            if (!hex.equalsIgnoreCase(hexField.getText().strip())) {
                hexField.setText(hex);
            }
            hexField.setForeground(Theme.TEXT);
            swatchBtn.repaint();
        }
    }

    /** Use the draft's own metrics even when live preview is off. */
    private static final class SamplePreviewCard extends JPanel {
        private ThemeProfile p;
        private Font label, bold, editor;
        private static final String[] LABELS = { "High", "Medium", "Low", "Info" };
        private static final String[] COLORS = { ThemeProfile.T_SEV_HIGH, ThemeProfile.T_SEV_MEDIUM,
                ThemeProfile.T_SEV_LOW, ThemeProfile.T_SEV_INFO };

        SamplePreviewCard() {
            setOpaque(false);
            getAccessibleContext().setAccessibleName("Preview of a button, HTTP syntax, selection and severity colors");
            updateFrom(ThemeManager.activeProfile());
        }

        void updateFrom(ThemeProfile profile) {
            p = profile;
            ThemeProfile.StyleSpec st = p.style();
            String family = ThemeProfile.resolveInstalledFontFamily(st.appFontFamily(), Font.DIALOG);
            label = Theme.deriveWeightedFont(family, st.appFontWeight(), st.appFontSize());
            bold = new Font(family, Font.BOLD, st.appFontSize());
            editor = new Font(ThemeProfile.resolveInstalledFontFamily(st.editorFontFamily(), Font.MONOSPACED),
                    Font.PLAIN, st.editorFontSize());
            revalidate();
            repaint();
        }

        private int groupWidth() {
            int w = getFontMetrics(label).stringWidth("Selected text") + 26;
            for (String name : LABELS) w += getFontMetrics(bold).stringWidth(name) + 26;
            return w;
        }

        private int rowHeight() {
            return Math.max(p.style().buttonHeight(),
                    Math.max(getFontMetrics(bold).getHeight() + 8, getFontMetrics(editor).getHeight()));
        }

        private boolean wrap(int width) {
            return width < 86 + getFontMetrics(bold).stringWidth("Send")
                    + getFontMetrics(editor).stringWidth("GET /api  Host: preview") + groupWidth();
        }

        @Override public Dimension getPreferredSize() {
            int width = getParent() == null ? 0 : getParent().getWidth();
            return new Dimension(0, 22 + rowHeight() + (wrap(width) ? rowHeight() + 6 : 0));
        }

        private static int chip(Graphics2D g, int x, int mid, String text, Color bg, Color fg, int h, int arc) {
            FontMetrics fm = g.getFontMetrics();
            int w = fm.stringWidth(text) + 20;
            g.setColor(bg);
            g.fillRoundRect(x, mid - h / 2, w, h, arc, arc);
            g.setColor(fg);
            g.drawString(text, x + 10, mid + (fm.getAscent() - fm.getDescent()) / 2);
            return x + w + 6;
        }

        @Override protected void paintComponent(Graphics graphics) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Theme.textSmoothing(g);
            int w = getWidth(), h = getHeight();
            g.setColor(p.color(ThemeProfile.T_CONTENT));
            g.fillRoundRect(0, 0, w - 1, h - 1, 10, 10);
            g.setColor(p.color(ThemeProfile.T_BORDER));
            g.drawRoundRect(0, 0, w - 1, h - 1, 10, 10);
            int mid = 11 + rowHeight() / 2;
            g.setFont(bold);
            int x = chip(g, 14, mid, "Send", p.color(ThemeProfile.T_ACCENT), p.color(ThemeProfile.T_ON_ACCENT),
                    Math.max(p.style().buttonHeight(), g.getFontMetrics().getHeight() + 6),
                    p.style().buttonCornerRadius() * 2) + 8;
            g.setFont(editor);
            FontMetrics fm = g.getFontMetrics();
            int y = mid + (fm.getAscent() - fm.getDescent()) / 2;
            g.setColor(p.color(ThemeProfile.T_CODE_START));
            g.drawString("GET /api", x, y);
            x += fm.stringWidth("GET /api  ");
            g.setColor(p.color(ThemeProfile.T_CODE_NAME));
            g.drawString("Host:", x, y);
            g.setColor(p.color(ThemeProfile.T_CODE_STRING));
            g.drawString("preview", x + fm.stringWidth("Host: "), y);
            x = w - groupWidth() - 8;
            if (wrap(w)) {
                x = 14;
                mid += rowHeight() + 6;
            }
            g.setFont(label);
            int height = getFontMetrics(bold).getHeight() + 5;
            x = chip(g, x, mid, "Selected text", p.color(ThemeProfile.T_ACCENT_LIGHT),
                    p.color(ThemeProfile.T_TEXT), height, 5);
            g.setFont(bold);
            for (int i = 0; i < LABELS.length; i++) {
                Color bg = p.color(COLORS[i]);
                x = chip(g, x, mid, LABELS[i], bg, Theme.luminance(bg) > 0.179 ? Color.BLACK : Color.WHITE,
                        height, height);
            }
            g.dispose();
        }
    }
}
