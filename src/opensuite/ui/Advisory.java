package opensuite.ui;

import opensuite.core.Issue;

import java.util.List;

/**
 * Renders an issue as the advisory shown on the target and dashboard tabs.
 *
 * <p>Both tabs used to build this markup themselves and had drifted apart, so
 * the same finding read differently depending on where you clicked. One
 * renderer keeps them identical and means a new issue field has one place to be
 * added.
 *
 * <p>Everything interpolated is escaped, and reference URLs are rendered as
 * plain text rather than anchors. The advisory pane is a Swing HTML view, and a
 * live anchor in a pane that also displays attacker-influenced strings is an
 * invitation; a tester can copy the URL.
 */
public final class Advisory {

    private Advisory() {}

    /** The full advisory, for the target tab's wide panel. */
    public static String render(Issue i) {
        return render(i, true);
    }

    /** A colour as CSS hex, so the advisory follows the light or dark theme. */
    private static String hex(java.awt.Color c) {
        return String.format("#%02X%02X%02X", c.getRed(), c.getGreen(), c.getBlue());
    }

    /** Settings > Display > Issues: how an issue's evidence is laid out, read each time an advisory is drawn. */
    private static volatile java.util.function.BooleanSupplier grouped = () -> true, expanded = () -> false;

    public static void bind(opensuite.core.Settings s) {
        grouped = () -> !"ungrouped".equals(s.get("ui.issueEvidence", "grouped"));
        expanded = () -> s.getBool("ui.expandEvidence", false);
    }

    /** How many locations a group that is not expanded lists before it gives the count of the rest. */
    static final int COLLAPSED = 5;

    /** The advisory, optionally without the location table for a narrow panel. */
    public static String render(Issue i, boolean withLocation) {
        return render(i, withLocation, grouped.getAsBoolean(), expanded.getAsBoolean());
    }

    /**
     * The advisory with the evidence laid out as asked: grouped, the places
     * the issue was seen form one list under the evidence (cut to the first
     * few unless expanded); ungrouped, each place is an item of its own.
     */
    static String render(Issue i, boolean withLocation, boolean grouped, boolean expanded) {
        return render(i, withLocation, grouped, expanded, true);
    }

    /** The compact advisory without its title, for a panel that shows the title in a heading of its own. */
    public static String renderBody(Issue i) {
        return render(i, false, grouped.getAsBoolean(), expanded.getAsBoolean(), false);
    }

    private static String render(Issue i, boolean withLocation, boolean grouped, boolean expanded, boolean withTitle) {
        if (i == null) return "<html><body></body></html>";
        StringBuilder b = new StringBuilder(1024);
        b.append("<html><body style='font-family:sans-serif;font-size:11px;padding:6px;color:")
         .append(hex(Theme.TEXT)).append("'>");
        // The advisory: the title, then plain rows for severity, confidence
        // and the address, a rule, and the sections under their headings.
        if (withTitle) b.append("<div style='font-size:13px;font-weight:bold;margin:2px 0 12px 0'>").append(esc(i.title())).append("</div>");

        b.append("<table width='100%' cellpadding=0 cellspacing=0>");
        row(b, "Severity", i.falsePositive() ? "<span style='color:" + hex(Theme.MUTED) + "'>False positive</span> <i>(reported as "
                + esc(i.severity().label()) + ")</i>"
                : ("SUPPRESSED".equals(i.triageState()) ? "<span style='color:" + hex(Theme.MUTED) + "'>Suppressed</span> <i>(reported as "
                + esc(i.severity().label()) + ")</i>" : esc(i.severity().label())));
        row(b, "Confidence", esc(i.confidence().label()));
        if (!"FINDING".equals(i.kind()) || (i.ruleId() != null && !i.ruleId().isBlank())) {
            String kindLabel = switch (i.kind()) {
                case "LEAD" -> "Lead (Signal)";
                case "INVENTORY" -> "Inventory";
                case "HYGIENE" -> "Hygiene";
                default -> "Finding";
            };
            row(b, "Kind", esc(kindLabel));
        }
        if (!"OPEN".equals(i.triageState())) {
            String ts = switch (i.triageState()) {
                case "CONFIRMED" -> "Confirmed";
                case "FALSE_POSITIVE" -> "False positive";
                case "SUPPRESSED" -> "Suppressed";
                default -> i.triageState();
            };
            row(b, "Triage", esc(ts));
        }
        if (!i.category().isBlank()) row(b, "Category", esc(i.category()));
        if (!withLocation && i.service() != null) row(b, "URL", esc(i.service().url() + (i.path() == null ? "" : i.path())));
        if (withLocation) {
            row(b, "Host", esc(i.service() == null ? "" : i.service().url()));
            if (i.locationCount() > 1) row(b, "Path", esc(i.path()) + "  <i>(+" + (i.locationCount() - 1) + (i.locationsCapped() ? "+" : "") + " more below)</i>");
            else row(b, "Path", esc(i.path()));
        }
        if (i.param() != null && !i.param().isBlank()) row(b, "Parameter", esc(i.param()));
        if (i.ruleId() != null && !i.ruleId().isBlank()) row(b, "Rule ID", esc(i.ruleId()));
        if (i.exchangeId() > 0) row(b, "Originating exchange", esc(i.evidenceLocationSummary()));
        if (i.check() != null) row(b, "Raised by", "custom check " + esc(i.check()));

        // Classification, only the parts the raising module supplied.
        if (i.moduleId() > 0) row(b, "Module", String.valueOf(i.moduleId()));
        b.append("</table>");
        // A hairline rule: the HTML view draws its own rules heavy and dark.
        b.append("<table width='100%' cellpadding=0 cellspacing=0 style='margin:10px 0 0 0'><tr><td height=1 style='font-size:1px;line-height:1px' bgcolor='")
         .append(hex(Ui.GRID)).append("'></td></tr></table>");

        String host = i.service() == null ? "" : i.service().url();
        List<String> places = i.locations();
        // Evidence is wrapped to the panel: the HTML view never wraps preformatted text, so it is
        // set as an ordinary block in the fixed-width face, with its own line breaks kept.
        String shown = i.evidence().isBlank() ? "" : "<div style='font-family:monospace;font-size:11px;background:" + hex(Theme.SURFACE_2)
                + ";padding:6px'>" + esc(trim(i.evidence(), 2000)).replace("\n", "<br>") + "</div>";
        if (withLocation && places.size() > 1 && !grouped) {
            // One item to a place; the evidence text was captured at the first.
            for (int n = 0; n < places.size(); n++) {
                b.append("<h3>Evidence ").append(n + 1).append("</h3><div>").append(esc(host)).append(esc(places.get(n))).append("</div>");
                if (n == 0) b.append(shown);
            }
        } else {
            if (withLocation && places.size() > 1) {
                boolean capped = i.locationsCapped();
                int totalPlaces = places.size();
                int listed = expanded ? totalPlaces : Math.min(COLLAPSED, totalPlaces);
                b.append("<h3>Affected locations (").append(totalPlaces).append(capped ? "+" : "").append(")</h3><ul style='margin:0 0 0 14px;padding:0'>");
                for (int n = 0; n < listed; n++) b.append("<li>").append(esc(host)).append(esc(places.get(n))).append("</li>");
                b.append("</ul>");
                if (listed < totalPlaces) {
                    b.append("<div style='color:").append(hex(Theme.MUTED)).append("'>and ")
                            .append(totalPlaces - listed).append(" more stored");
                    if (capped) {
                        b.append(" (additional locations beyond ").append(Issue.MAX_STORED_LOCATIONS).append(" omitted)");
                    }
                    b.append(". Settings &gt; Display &gt; Issues expands stored locations.</div>");
                } else if (capped) {
                    b.append("<div style='color:").append(hex(Theme.MUTED)).append("'>Additional locations beyond the first ")
                            .append(Issue.MAX_STORED_LOCATIONS).append(" were omitted.</div>");
                }
            }
            if (!shown.isEmpty()) b.append("<h3>Evidence</h3>").append(shown);
        }
        section(b, "Manual testing hint", i.testHint());
        section(b, "Issue detail", i.detail());
        section(b, "Issue description", i.background());
        section(b, "Issue remediation", i.remediation());

        List<String> refs = opensuite.core.Classifications.references(i);
        if (!refs.isEmpty()) {
            b.append("<h3>References</h3><ul style='margin:0 0 0 14px;padding:0'>");
            for (String line : refs) b.append("<li>").append(linked(line, line)).append("</li>");
            b.append("</ul>");
        }
        List<opensuite.core.Classifications.Entry> classes = opensuite.core.Classifications.of(i);
        if (!classes.isEmpty()) {
            b.append("<h3>Vulnerability classifications</h3><ul style='margin:0 0 0 14px;padding:0'>");
            for (opensuite.core.Classifications.Entry c : classes) b.append("<li>").append(linked(c.label(), c.link())).append("</li>");
            b.append("</ul>");
        }
        b.append("</body></html>");
        return b.toString();
    }

    /**
     * The pane an advisory is shown in. It is as wide as its panel and wraps to
     * it, so it scrolls down and never across: a run with no space in it, such
     * as a long address in the evidence, is carried over to the next line.
     */
    public static javax.swing.JEditorPane pane() {
        javax.swing.JEditorPane pane = new javax.swing.JEditorPane() {
            @Override public boolean getScrollableTracksViewportWidth() { return true; }
        };
        pane.setEditorKit(new WrappingKit());
        pane.setBackground(Theme.CONTENT);
        pane.setForeground(Theme.TEXT);
        Theme.bind(pane, () -> {
            String txt = pane.getText();
            pane.setEditorKit(new WrappingKit());
            pane.setBackground(Theme.CONTENT);
            pane.setForeground(Theme.TEXT);
            if (txt != null) pane.setText(txt);
            pane.revalidate();
            pane.repaint();
        });
        return pane;
    }

    static final class FastHtmlParagraphView extends javax.swing.text.html.ParagraphView {
        static final java.util.concurrent.atomic.AtomicInteger fastMinorPathCount =
                new java.util.concurrent.atomic.AtomicInteger();
        static final java.util.concurrent.atomic.AtomicInteger fallbackMinorPathCount =
                new java.util.concurrent.atomic.AtomicInteger();

        FastHtmlParagraphView(javax.swing.text.Element e) { super(e); }

        private boolean canUseFastMinorRequirements(int axis) {
            if (axis != javax.swing.text.View.X_AXIS) return false;
            if (layoutPool == null || firstLineIndent != 0) return false;
            javax.swing.text.AttributeSet attrs = getAttributes();
            if (attrs != null && attrs.getAttribute(javax.swing.text.html.CSS.Attribute.WIDTH) != null) return false;
            javax.swing.text.Document doc = getDocument();
            if (doc != null && Boolean.TRUE.equals(doc.getProperty("i18n"))
                    && doc instanceof javax.swing.text.AbstractDocument ad) {
                javax.swing.text.Element bidiRoot = ad.getBidiRootElement();
                if (bidiRoot != null) {
                    javax.swing.text.Element run = bidiRoot.getElement(bidiRoot.getElementIndex(getStartOffset()));
                    if (run == null || run.getEndOffset() < getEndOffset()
                            || javax.swing.text.StyleConstants.getBidiLevel(run.getAttributes()) != 0) {
                        return false;
                    }
                }
            }
            int count = getLayoutViewCount();
            for (int i = 0; i < count; i++) {
                if (!(getLayoutView(i) instanceof javax.swing.text.html.InlineView)) return false;
            }
            return true;
        }

        @Override protected javax.swing.SizeRequirements calculateMinorAxisRequirements(
                int axis, javax.swing.SizeRequirements r) {
            if (!canUseFastMinorRequirements(axis)) {
                fallbackMinorPathCount.incrementAndGet();
                javax.swing.SizeRequirements out = super.calculateMinorAxisRequirements(axis, r);
                out.minimum = 0;
                return out;
            }
            fastMinorPathCount.incrementAndGet();
            if (r == null) r = new javax.swing.SizeRequirements();
            float maxLine = 0f;
            float curLine = 0f;
            int n = getLayoutViewCount();
            for (int i = 0; i < n; i++) {
                javax.swing.text.View child = getLayoutView(i);
                Object tag = child.getElement() != null
                        ? child.getElement().getAttributes().getAttribute(javax.swing.text.StyleConstants.NameAttribute)
                        : null;
                if (tag == javax.swing.text.html.HTML.Tag.BR) {
                    if (curLine > maxLine) maxLine = curLine;
                    curLine = 0f;
                    continue;
                }
                curLine += child.getPreferredSpan(axis);
            }
            if (curLine > maxLine) maxLine = curLine;
            r.minimum = 0;
            r.preferred = Math.max(0, (int) Math.ceil(maxLine));
            r.maximum = Integer.MAX_VALUE;
            r.alignment = 0.5f;
            return r;
        }
    }

    /**
     * The application's HTML kit, with one change. A paragraph is normally as
     * wide as its longest unbroken run at least, which pushes the whole block
     * past the edge of the panel; here it may be any width, and the run breaks.
     */
    private static final class WrappingKit extends javax.swing.text.html.HTMLEditorKit {
        private final javax.swing.text.ViewFactory factory = new javax.swing.text.ViewFactory() {
            // An advisory quotes what a site sent, so it loads nothing either.
            @Override public javax.swing.text.View create(javax.swing.text.Element e) {
                javax.swing.text.View v = Untrusted.views().create(e);
                if (isNoWrapCell(e)) return v;
                if (v instanceof javax.swing.text.html.InlineView
                        && e.getAttributes().getAttribute(javax.swing.text.StyleConstants.NameAttribute)
                        != javax.swing.text.html.HTML.Tag.BR) {
                    return new javax.swing.text.html.InlineView(e) {
                        @Override public int getBreakWeight(int axis, float pos, float len) {
                            if (axis == javax.swing.text.View.X_AXIS) {
                                if (len <= 0) return BadBreakWeight;
                                int w = super.getBreakWeight(axis, pos, len);
                                return w == BadBreakWeight ? GoodBreakWeight : w;
                            }
                            return super.getBreakWeight(axis, pos, len);
                        }
                        @Override public javax.swing.text.View breakView(int axis, int p0, float pos, float len) {
                            if (axis == javax.swing.text.View.X_AXIS) {
                                checkPainter();
                                int p1 = getGlyphPainter().getBoundedPosition(this, p0, pos, len);
                                if (p1 <= p0 && p0 < getEndOffset()) p1 = p0 + 1;
                                if (p1 < getEndOffset()) return createFragment(p0, p1);
                            }
                            return super.breakView(axis, p0, pos, len);
                        }
                    };
                }
                if (!(v instanceof javax.swing.text.html.ParagraphView)) return v;
                return new FastHtmlParagraphView(e);
            }
            private boolean isNoWrapCell(javax.swing.text.Element e) {
                for (javax.swing.text.Element cur = e; cur != null; cur = cur.getParentElement()) {
                    javax.swing.text.AttributeSet attrs = cur.getAttributes();
                    if (attrs != null && attrs.getAttribute(javax.swing.text.html.HTML.Attribute.NOWRAP) != null) return true;
                }
                return false;
            }
        };
        private javax.swing.text.html.StyleSheet styleSheet;
        WrappingKit() { setStyleSheet(Theme.htmlKit().getStyleSheet()); setAutoFormSubmission(false); }
        @Override public javax.swing.text.html.StyleSheet getStyleSheet() {
            return styleSheet != null ? styleSheet : super.getStyleSheet();
        }
        @Override public void setStyleSheet(javax.swing.text.html.StyleSheet s) { this.styleSheet = s; }
        @Override public javax.swing.text.Document createDefaultDocument() { return Untrusted.document(this); }
        @Override public javax.swing.text.ViewFactory getViewFactory() { return factory; }
    }

    /** Host URL launcher installed by the full desktop shell when external link opening is enabled. */
    public static volatile java.util.function.Consumer<String> URL_OPENER = url -> {};

    /** Make the links in an advisory pane open via the configured host handler. */
    public static void clickable(javax.swing.JEditorPane pane) {
        clickable(pane, url -> {
            java.util.function.Consumer<String> opener = URL_OPENER;
            if (opener != null) opener.accept(url);
        });
    }

    /** Make the links in an advisory pane open through the supplied handler. */
    public static void clickable(javax.swing.JEditorPane pane, java.util.function.Consumer<String> opener) {
        pane.addHyperlinkListener(e -> {
            if (e.getEventType() == javax.swing.event.HyperlinkEvent.EventType.ACTIVATED
                    && e.getURL() != null && opener != null) {
                opener.accept(e.getURL().toString());
            }
        });
    }

    /** Text shown as a link when it leads somewhere on the web, and plainly otherwise. */
    private static String linked(String text, String to) {
        if (to == null || !(to.startsWith("http://") || to.startsWith("https://"))) return esc(text);
        return "<a href='" + esc(to) + "'>" + esc(text) + "</a>";
    }

    /** A compact single-finding advisory for the dashboard's narrower pane. */
    public static String renderCompact(Issue i) {
        return render(i, false);
    }

    private static void row(StringBuilder b, String label, String value) {
        b.append("<tr><td valign='top' nowrap='nowrap' style='padding:1px 12px 1px 0;white-space:nowrap'>").append(label)
         .append(":</td><td valign='top' style='padding:1px 0'>").append(value).append("</td></tr>");
    }

    private static void section(StringBuilder b, String heading, String body) {
        if (body == null || body.isBlank()) return;
        b.append("<div style='font-weight:bold;margin:14px 0 8px 0'>").append(heading).append("</div><div>")
         .append(esc(body).replace("\n", "<br>")).append("</div>");
    }

    private static String trim(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    /** Escape for HTML. Must be applied to every interpolated value. */
    public static String esc(String s) {
        return Ui.escapeHtml(s);
    }
}
