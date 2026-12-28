package opensuite.dashboard;

import opensuite.ui.OptionsPage;
import opensuite.ui.Ui;

import javax.swing.*;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

/** Site map preferences for a live passive crawl. */
final class PassiveCrawlPanel extends OptionsPage {
    private final JCheckBox pcLinks = Ui.check("Links", true);
    private final JCheckBox pcForms = Ui.check("Form submissions", false);
    private final JCheckBox pcEverything = Ui.check("Everything", false);
    private final JCheckBox pcItself = Ui.check("The item itself", true);
    private final JCheckBox pcSameDomain = Ui.check("Items on the same domain", true);
    private final JCheckBox pcInScope = Ui.check("URLs in scope with", true);
    private final JRadioButton pcSuiteScope = Ui.radio("Suite scope", true);
    private final JRadioButton pcCustomScope = Ui.radio("Custom scope", false);

    PassiveCrawlPanel() {
        ButtonGroup scope = new ButtonGroup();
        scope.add(pcSuiteScope);
        scope.add(pcCustomScope);
        JPanel choices = new JPanel(new FlowLayout(FlowLayout.LEFT));
        choices.setOpaque(false);
        choices.add(pcInScope);
        choices.add(pcSuiteScope);
        choices.add(pcCustomScope);
        section("Types of item to add", pcLinks, pcForms);
        section("URLs to add", pcEverything, pcItself, pcSameDomain, choices);
    }

    public String passiveCrawlSummary() {
        List<String> add = new ArrayList<>();
        if (pcLinks.isSelected()) add.add("links");
        if (pcForms.isSelected()) add.add("form submissions");
        List<String> urls = new ArrayList<>();
        if (pcEverything.isSelected()) urls.add("everything");
        if (pcItself.isSelected()) urls.add("the item itself");
        if (pcSameDomain.isSelected()) urls.add("same domain");
        if (pcInScope.isSelected()) urls.add(pcSuiteScope.isSelected() ? "URLs in suite scope" : "URLs in custom scope");
        return "Add " + String.join(", ", add) + ". " + String.join(", ", urls) + ".";
    }
}
