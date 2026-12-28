package opensuite.core;

import java.util.Arrays;
import java.util.List;

/**
 * A single scanner finding.
 *
 * <p>An issue is a self-contained description of one observed or probed
 * weakness: what it is, how serious it is, how certain the scanner is, and the
 * request/response pair that evidences it. All of the prose carried here
 * (detail, background, remediation) is written for Open Suite and is deliberately
 * independent of any other vendor's wording.
 *
 * <p>Instances are immutable. Build one with {@link #builder(String)}; the long
 * constructor is retained for the original checks that predate the builder.
 */
public final class Issue implements java.io.Serializable {

    private static final long serialVersionUID = 1L;

    /** Private project annotations. Never copied into reduced exports or report fields. */
    private volatile Review review;
    private String manualId;
    /** Assign before insertion so independent manual records never merge by title. */
    public void initializeManual(Review data, boolean requestSide, int start, int end) {
        if (manualId != null || ruleId != null) throw new IllegalStateException("Already initialized");
        manualId = java.util.UUID.randomUUID().toString();
        setSource("Manual");
        review = data;
        HttpMessage message = requestSide ? request : response;
        if (message == null || start < 0 || end <= start || end > message.length()) return;
        int body = message.bodyOffset();
        if (start < body && end > body) return;
        int base = start >= body ? body : 0;
        evidenceSection = (requestSide ? "Request " : "Response ") + (start >= body ? "body" : "header");
        evidenceStartOffset = start - base;
        evidenceEndOffset = end - base;
        evidenceStartLine = evidenceEndLine = -1;
        hasEvidenceSpan = true;
    }
    public boolean isExchangeBookmark() { return manualId != null && isInventory(); }
    public Review review() { return review == null ? Review.EMPTY : review; }
    void setReview(Review next) { review = next; }

    public record Attachment(long time, String description, HttpService service, HttpMessage request,
                             HttpMessage response, boolean requestSide, int start, int end,
                             byte[] png) implements java.io.Serializable {
        public static final int MAX_BYTES = 8 * 1024 * 1024;
        public Attachment {
            description = description == null ? "" : description.strip();
            if (description.length() > 2048) throw new IllegalArgumentException("Use a shorter evidence description.");
            if (png != null ? (png.length == 0 || request != null || response != null)
                    : (service == null || (request == null && response == null)))
                throw new IllegalArgumentException("Missing or inconsistent evidence.");
            if (size(request, response, png) > MAX_BYTES)
                throw new IllegalArgumentException("Evidence exceeds the 8 MiB item limit.");
            var selected = requestSide ? request : response;
            if ((start != -1 || end != -1) && (start < 0 || start >= end || selected == null || end > selected.length()))
                throw new IllegalArgumentException("Invalid evidence selection.");
            if (png != null) png = png.clone();
            if (request != null && !request.isReadOnly()) request = request.copy().freeze();
            if (response != null && !response.isReadOnly()) response = response.copy().freeze();
        }
        private static long size(HttpMessage req, HttpMessage resp, byte[] png) {
            return (req == null ? 0L : req.length()) + (resp == null ? 0L : resp.length()) + (png == null ? 0L : png.length);
        }
        public long bytes() { return size(request, response, png); }
        public boolean screenshot() { return png != null; }
        @Override public byte[] png() { return png == null ? null : png.clone(); }
        public Attachment describe(String text) {
            return new Attachment(time, text, service, request, response, requestSide, start, end, png);
        }
    }

    public record Review(String notes, String labels, boolean bookmarked, boolean queued,
                         List<Attachment> items, List<String> activity) implements java.io.Serializable {
        public static final Review EMPTY = new Review("", "", false, false, List.of(), List.of());
        public Review {
            items = List.copyOf(items);
            activity = List.copyOf(activity);
            if (notes.length() > 32768 || labels.length() > 1024)
                throw new IllegalArgumentException("Notes or tags exceed their size limit.");
            if (items.size() > 100 || items.stream().mapToLong(Attachment::bytes).sum() > 32L * 1024 * 1024)
                throw new IllegalArgumentException("Each review can hold up to 100 items or 32 MiB.");
            if (activity.size() > 100) throw new IllegalArgumentException("Too many activity entries.");
        }

        public Review change(String text, String tags, boolean pinned, boolean pending, List<Attachment> attachments, String action) {
            var log = new java.util.ArrayList<>(activity);
            if (log.size() == 100) log.remove(0);
            log.add(java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS) + "  " + action);
            return new Review(text, tags, pinned, pending, attachments, log);
        }

        public Review attach(Attachment item) {
            var list = new java.util.ArrayList<>(items);
            list.add(item);
            return change(notes, labels, bookmarked, queued, list, item.screenshot() ? "Added screenshot" : "Attached exchange");
        }
    }

    /** Severity bands, most serious first. */
    public enum Severity {
        HIGH("High"), MEDIUM("Medium"), LOW("Low"), INFORMATION("Information");
        private final String label;
        Severity(String label) { this.label = label; }
        public String label() { return label; }
    }

    /** How sure the scanner is that the finding is real. */
    public enum Confidence {
        CERTAIN("Certain"), FIRM("Firm"), TENTATIVE("Tentative");
        private final String label;
        Confidence(String label) { this.label = label; }
        public String label() { return label; }
    }

    /**
     * How widely a finding should be collapsed when the same weakness is seen
     * again.
     *
     * <p>This matters more than it sounds. A cookie set without HttpOnly is one
     * finding about one cookie, not one finding per URL that happens to set it,
     * so a single misconfiguration does not bury the rest of the report under
     * two hundred identical entries.
     */
    public enum Dedupe {
        /** One finding per host. Use for site-wide configuration. */
        SITE,
        /** One finding per host and path. The usual choice. */
        PATH,
        /** One finding per host, path and parameter. Use for injection points. */
        PARAM
    }

    private final String title;
    private Severity severity;
    private Confidence confidence;
    private final HttpService service;
    private String path;
    private final String param;        // optional insertion-point name, may be null
    private String detail;
    private final String background;
    private final String remediation;
    private HttpMessage request;
    private HttpMessage response;

    // Module metadata, absent for the original hand-written checks.
    private final int moduleId;
    private final int cwe;
    private final int wasc;
    private final List<String> tags;
    private final String references;
    private String evidence;
    private final Dedupe dedupe;

    // Dashboard metadata, set after construction.
    private long time = System.currentTimeMillis();
    private String source = "";    // which task found it (e.g. "Live audit", "Scan 3")
    private String comment = "";   // user-editable note
    // The payload the scanner sent to raise this finding; empty for a passive one. Added later: null in older projects.
    private String attack;
    // The custom scan check that raised this finding; null for a built-in one, and in projects saved before it was added.
    private String check;
    // Set by the user: the finding was looked at and is not real.
    private boolean falsePositive;
    // Optional classification & triage metadata (JDK types only for v1 closed-world hygiene; nullable in older projects).
    private String kind;        // "FINDING" (default), "LEAD", "INVENTORY", or "HYGIENE"
    private String triageState; // "OPEN" (default), "CONFIRMED", "FALSE_POSITIVE", or "SUPPRESSED"
    private String category;    // rule/signal category, e.g. "CORS", "Cookies"
    private String testHint;    // concise manual verification guidance

    // Optional native passive provenance metadata (JDK types only for v1 closed-world hygiene).
    private String ruleId;
    private long exchangeId;
    private String evidenceSection;
    private boolean hasEvidenceSpan;
    private int evidenceStartOffset;
    private int evidenceEndOffset;
    private int evidenceStartLine;
    private int evidenceEndLine;
    private String passiveDedupeKey;

    // Every location this finding was seen at, as "path [param]" labels. A
    // site-wide finding (one SITE-deduped issue) accumulates the paths it was
    // observed on here instead of being stored once per URL, so the report is not
    // buried under hundreds of identical entries yet no affected path is lost.
    /** Maximum number of distinct locations stored inside one {@link Issue}. */
    public static final int MAX_STORED_LOCATIONS = 100;

    // Lazily built so a project saved before this field existed still loads.
    private java.util.List<String> locations;
    private int totalLocationCount;
    private boolean locationsCapped;
    private transient java.util.Set<String> locationSet;

    // Every scan that found this issue, as task source labels ("Live audit",
    // "Scan 3"). The global issue set is de-duplicated, so a finding re-raised by
    // a later scan would otherwise be dropped and that scan's view would show
    // nothing of its own; instead each finding records every scan that raised it,
    // and a task's view shows the issues it found. Lazily built so a project
    // saved before this field existed still loads.
    private java.util.Set<String> foundBy;

    public Issue(String title, Severity severity, Confidence confidence,
                 HttpService service, String path, String param,
                 String detail, String background, String remediation,
                 HttpMessage request, HttpMessage response) {
        this(title, severity, confidence, service, path, param, detail, background,
             remediation, request, response, -1, -1, -1, List.of(), "", "", Dedupe.PARAM);
    }

    private Issue(String title, Severity severity, Confidence confidence,
                  HttpService service, String path, String param,
                  String detail, String background, String remediation,
                  HttpMessage request, HttpMessage response,
                  int moduleId, int cwe, int wasc, List<String> tags,
                  String references, String evidence, Dedupe dedupe) {
        this.title = title;
        this.severity = severity;
        this.confidence = confidence;
        this.service = service;
        this.path = path == null ? "/" : path;
        this.param = param;
        this.detail = detail == null ? "" : detail;
        this.background = background == null ? "" : background;
        this.remediation = remediation == null ? "" : remediation;
        this.request = request;
        this.response = response;
        this.moduleId = moduleId;
        this.cwe = cwe;
        this.wasc = wasc;
        this.tags = tags == null ? List.of() : List.copyOf(tags);
        this.references = references == null ? "" : references;
        this.evidence = evidence == null ? "" : evidence;
        this.dedupe = dedupe == null ? Dedupe.PARAM : dedupe;
    }

    public String title()            { return title; }
    public Severity severity()       { return severity; }
    public Confidence confidence()   { return confidence; }
    public HttpService service()     { return service; }
    public String path()             { return path; }
    public String param()            { return param; }
    public String detail()           { return detail; }
    public String background()       { return background; }
    public String remediation()      { return remediation; }
    public HttpMessage request()     { return request; }
    public HttpMessage response()    { return response; }

    /** The id of the module that raised this, or -1 for the built-in checks. */
    public int moduleId()            { return moduleId; }
    /** CWE identifier, or -1 when none applies. */
    public int cwe()                 { return cwe; }
    /** WASC identifier, or -1 when none applies. */
    public int wasc()                { return wasc; }
    /** Classification tags such as an OWASP Top 10 category. */
    public List<String> tags()       { return tags; }
    /** Newline-separated reference URLs. */
    public String references()       { return references; }
    /** The exact text in the message that triggered the finding. */
    public String evidence()         { return evidence; }
    public Dedupe dedupeScope()      { return dedupe; }
    public long time()               { return time; }
    public String source()           { return source; }
    public void setSource(String s)  {
        this.source = s == null ? "" : s;
        if (!this.source.isEmpty()) addFoundBy(this.source);
    }
    /** The name of the custom scan check that raised this finding, or null. */
    public String check()            { return check; }
    /** The payload that was sent to raise the finding, or "" when nothing was. */
    public String attack()           { return attack == null ? "" : attack; }
    public void setAttack(String a)  { this.attack = a; }
    /** Whether the user has marked the finding as not real. */
    public boolean falsePositive()   { return falsePositive; }
    public void setFalsePositive(boolean f) {
        this.falsePositive = f;
        if (f) {
            this.triageState = "FALSE_POSITIVE";
        } else if ("FALSE_POSITIVE".equals(this.triageState)) {
            this.triageState = "OPEN";
        }
    }
    /** Whether this issue explicitly carries a persisted classification kind. */
    public boolean hasExplicitKind() { return kind != null && !kind.isBlank(); }
    /** Classification kind: {@code "FINDING"}, {@code "LEAD"}, {@code "INVENTORY"}, or {@code "HYGIENE"}. */
    public String kind()             { return (kind == null || kind.isBlank()) ? "FINDING" : kind; }
    public void setKind(String k)    { this.kind = (k == null || k.isBlank()) ? "FINDING" : k.trim().toUpperCase(java.util.Locale.ROOT); }
    public boolean isLead()          { return "LEAD".equals(kind()); }
    public boolean isInventory()     { return "INVENTORY".equals(kind()); }
    public String displayTitle() {
        return (isInventory() ? "[Inventory] " : isLead() ? "[Lead] " : isHygiene() ? "[Hygiene] " : "") + title();
    }
    public boolean isHygiene()       { return "HYGIENE".equals(kind()); }
    /** Triage status: {@code "OPEN"}, {@code "CONFIRMED"}, {@code "FALSE_POSITIVE"}, or {@code "SUPPRESSED"}. */
    public String triageState() {
        if (triageState != null && !triageState.isBlank()) return triageState;
        return falsePositive ? "FALSE_POSITIVE" : "OPEN";
    }
    public void setTriageState(String state) {
        String norm = (state == null || state.isBlank()) ? "OPEN" : state.trim().toUpperCase(java.util.Locale.ROOT);
        this.triageState = norm;
        this.falsePositive = "FALSE_POSITIVE".equals(norm);
    }
    public boolean isDismissed()     { return falsePositive || "SUPPRESSED".equals(triageState()); }
    public String category()         { return category == null ? "" : category; }
    public void setCategory(String c){ this.category = c == null ? "" : c; }
    public String testHint()         { return testHint == null ? "" : testHint; }
    public void setTestHint(String h){ this.testHint = h == null ? "" : h; }
    /** The severity as it is shown: "False positive" or "Suppressed" once dismissed. */
    public String severityLabel() {
        if (falsePositive) return "False positive";
        if ("SUPPRESSED".equals(triageState())) return "Suppressed";
        return severity.label();
    }
    public String comment()          { return comment; }
    public void setComment(String c) { this.comment = c == null ? "" : c; }

    public String host() { return service == null ? "" : service.host(); }

    /** Attach immutable native passive provenance metadata (no cross-package dependency on analysis.api). */
    public void setPassiveProvenance(
            String ruleId,
            long exchangeId,
            String evidenceSection,
            boolean hasEvidenceSpan,
            int startOffset,
            int endOffset,
            int startLine,
            int endLine,
            String passiveDedupeKey) {
        this.ruleId = ruleId;
        this.exchangeId = Math.max(0L, exchangeId);
        this.evidenceSection = evidenceSection;
        this.hasEvidenceSpan = hasEvidenceSpan;
        this.evidenceStartOffset = startOffset;
        this.evidenceEndOffset = endOffset;
        this.evidenceStartLine = startLine;
        this.evidenceEndLine = endLine;
        this.passiveDedupeKey = passiveDedupeKey;
    }

    // Live, version-checked lookup only. Never serialize a store handle or copy it into a reduced project.
    private transient volatile java.util.function.Supplier<HttpMessage> evidenceSource;
    void bindEvidenceSource(java.util.function.Supplier<HttpMessage> source) { evidenceSource = source; }
    public java.util.function.Supplier<HttpMessage> evidenceSource() { return evidenceSource; }

    public boolean requestEvidence() {
        return evidenceSection != null && evidenceSection.startsWith("Request ");
    }

    /** Half-open range in the actual analyzed message. Invalid and cropped spans fail closed. */
    public int[] evidenceRange(HttpMessage message, boolean requestSide) {
        if (message == null || evidenceSection == null || !hasEvidenceSpan || requestSide != requestEvidence()
                || evidenceStartOffset < 0 || evidenceEndOffset <= evidenceStartOffset) return null;
        String side = requestSide ? "Request " : "Response ";
        boolean body = evidenceSection.equals(side + "body");
        if (!body && !evidenceSection.equals(side + "header")) return null;
        int base = body ? message.bodyOffset() : 0;
        int limit = body ? message.length() - base : message.bodyOffset();
        if (evidenceEndOffset > limit) return null;
        return new int[]{base + evidenceStartOffset, base + evidenceEndOffset};
    }

    // Prefer an equally ranked occurrence that fits the frozen copy. Never resolve live
    // history or perform disk I/O while SuiteContext holds its findings lock.
    synchronized boolean prefersStoredEvidence(HttpMessage req, HttpMessage resp, String section, int start, int end) {
        if (ruleId == null || ruleId.isBlank() || section == null || start < 0 || end <= start
                || evidenceRange(requestEvidence() ? request : response, requestEvidence()) != null) return false;
        HttpMessage msg = section.startsWith("Request ") ? req : resp;
        return msg != null && switch (section) {
            case "Request body", "Response body" -> end <= msg.length() - msg.bodyOffset();
            case "Request header", "Response header" -> end <= msg.bodyOffset();
            default -> false;
        };
    }

    public String ruleId() { return ruleId; }
    public long exchangeId() { return exchangeId; }
    public String evidenceSection() { return evidenceSection; }
    public boolean hasEvidenceSpan() { return hasEvidenceSpan; }
    public int evidenceStartOffset() { return evidenceStartOffset; }
    public int evidenceEndOffset() { return evidenceEndOffset; }
    public int evidenceStartLine() { return evidenceStartLine; }
    public int evidenceEndLine() { return evidenceEndLine; }
    public String passiveDedupeKey() { return passiveDedupeKey; }

    /** Human-readable pointer to the originating HTTP exchange and span, or {@code ""} when absent. */
    public String evidenceLocationSummary() {
        if (exchangeId <= 0 && (manualId == null || !hasEvidenceSpan)) return "";
        StringBuilder sb = new StringBuilder();
        if (exchangeId > 0) sb.append("Exchange #").append(exchangeId);
        else sb.append("Manual selection");
        if (evidenceSection != null && !evidenceSection.isBlank()) {
            sb.append(" · ").append(evidenceSection);
        }
        if (hasEvidenceSpan && (evidenceStartLine >= 0 || evidenceStartOffset >= 0)) {
            sb.append(" (");
            boolean comma = false;
            if (evidenceStartLine >= 0 && evidenceEndLine >= evidenceStartLine) {
                sb.append("lines ").append(evidenceStartLine).append('-').append(evidenceEndLine);
                comma = true;
            }
            if (evidenceStartOffset >= 0 && evidenceEndOffset >= evidenceStartOffset) {
                if (comma) sb.append(", ");
                sb.append("bytes ").append(evidenceStartOffset).append('-').append(evidenceEndOffset);
            }
            sb.append(')');
        }
        return sb.toString();
    }

    private static String locLabel(String p, String prm) {
        String path = p == null || p.isEmpty() ? "/" : p;
        return (prm == null || prm.isEmpty()) ? path : path + " [" + prm + "]";
    }

    private void ensureLocations() {
        if (locations == null) {
            locations = new java.util.ArrayList<>();
            locations.add(locLabel(path, param));
        }
        if (locations.size() > MAX_STORED_LOCATIONS) {
            locations = new java.util.ArrayList<>(locations.subList(0, MAX_STORED_LOCATIONS));
            locationsCapped = true;
        }
        if (totalLocationCount > MAX_STORED_LOCATIONS) {
            locationsCapped = true;
        }
        totalLocationCount = locations.size();
        if (locationSet == null) {
            locationSet = new java.util.HashSet<>(locations);
        }
    }

    /** Every affected location ("path [param]"), capped at {@link #MAX_STORED_LOCATIONS} entries. */
    public synchronized java.util.List<String> locations() {
        ensureLocations();
        return new java.util.ArrayList<>(locations);
    }

    /** Number of distinct stored locations observed for this finding (exact up to {@link #MAX_STORED_LOCATIONS}). */
    public synchronized int locationCount() {
        ensureLocations();
        return locations.size();
    }

    /** True when additional distinct locations beyond {@link #MAX_STORED_LOCATIONS} were omitted. */
    public synchronized boolean locationsCapped() {
        ensureLocations();
        return locationsCapped;
    }

    /** Record another affected location; returns true when newly stored or when cap overflow is first marked. */
    public synchronized boolean addLocation(String p, String prm) {
        ensureLocations();
        String label = locLabel(p, prm);
        if (locationSet.contains(label)) return false;
        if (locations.size() < MAX_STORED_LOCATIONS) {
            locationSet.add(label);
            locations.add(label);
            totalLocationCount = locations.size();
            return true;
        }
        if (!locationsCapped) {
            locationsCapped = true;
            return true;
        }
        return false;
    }

    private static int severityOrder(Severity s) {
        if (s == null) return 4;
        return switch (s) {
            case HIGH -> 0;
            case MEDIUM -> 1;
            case LOW -> 2;
            case INFORMATION -> 3;
        };
    }

    private static int confidenceOrder(Confidence c) {
        if (c == null) return 3;
        return switch (c) {
            case CERTAIN -> 0;
            case FIRM -> 1;
            case TENTATIVE -> 2;
        };
    }

    /**
     * Upgrade this issue's severity/confidence (and optionally detail/evidence) when a merged
     * observation is strictly more severe, or equal severity with higher confidence.
     */
    public synchronized boolean upgradeIfMoreSevere(
            Severity newSev, Confidence newConf, String newDetail, String newEvidence) {
        return upgradeIfMoreSevere(newSev, newConf, newDetail, newEvidence,
                this.path, this.request, this.response,
                this.exchangeId, this.evidenceSection, this.hasEvidenceSpan,
                this.evidenceStartOffset, this.evidenceEndOffset,
                this.evidenceStartLine, this.evidenceEndLine);
    }

    /**
     * Atomically upgrade this issue's severity, confidence, detail, evidence, and complete
     * originating provenance record (path, messages, exchange ID, and span coordinates).
     */
    public synchronized boolean upgradeIfMoreSevere(
            Severity newSev, Confidence newConf, String newDetail, String newEvidence,
            String newPath, HttpMessage newRequest, HttpMessage newResponse,
            long newExchangeId, String newEvidenceSection, boolean newHasSpan,
            int newStartOffset, int newEndOffset, int newStartLine, int newEndLine) {
        int curS = severityOrder(this.severity);
        int nextS = severityOrder(newSev);
        int curC = confidenceOrder(this.confidence);
        int nextC = confidenceOrder(newConf);
        boolean durable = nextS == curS && nextC == curC
                && prefersStoredEvidence(newRequest, newResponse, newEvidenceSection, newStartOffset, newEndOffset);
        if (nextS > curS || (nextS == curS && nextC >= curC && !durable)) {
            return false;
        }
        // Preserve the original location before replacing the primary path.
        ensureLocations();
        if (newSev != null) this.severity = newSev;
        if (newConf != null) this.confidence = newConf;
        if (newDetail != null && !newDetail.isBlank()) this.detail = newDetail;
        if (newEvidence != null && (durable || !newEvidence.isBlank())) this.evidence = newEvidence;
        if (newPath != null && !newPath.isBlank()) this.path = newPath;
        this.request = newRequest;
        this.response = newResponse;
        this.exchangeId = Math.max(0L, newExchangeId);
        this.evidenceSection = newEvidenceSection;
        this.hasEvidenceSpan = newHasSpan;
        this.evidenceStartOffset = newStartOffset;
        this.evidenceEndOffset = newEndOffset;
        this.evidenceStartLine = newStartLine;
        this.evidenceEndLine = newEndLine;
        addLocation(this.path, this.param);
        return true;
    }

    /**
     * Create a detached copy of all mutable metadata fields for atomic persistence snapshots,
     * sharing immutable message references without cloning raw byte arrays.
     */
    public synchronized Issue snapshotCopy() {
        return snapshotCopy(null);
    }

    /**
     * Create a detached copy for atomic persistence snapshots, optionally reusing frozen copies
     * of mutable shared messages via {@code messageCache} (e.g., for legacy restored projects).
     */
    public synchronized Issue snapshotCopy(java.util.Map<HttpMessage, HttpMessage> messageCache) {
        ensureLocations();
        HttpMessage reqSnap = snapshotMessage(this.request, messageCache);
        HttpMessage respSnap = snapshotMessage(this.response, messageCache);
        Issue copy = new Issue(
                this.title, this.severity, this.confidence,
                this.service, this.path, this.param,
                this.detail, this.background, this.remediation,
                reqSnap, respSnap,
                this.moduleId, this.cwe, this.wasc, this.tags,
                this.references, this.evidence, this.dedupe);
        copyMetadataTo(copy);
        copy.review = review;
        copy.locations = new java.util.ArrayList<>(this.locations);
        copy.locationSet = new java.util.HashSet<>(copy.locations);
        copy.totalLocationCount = copy.locations.size();
        copy.locationsCapped = this.locationsCapped;
        return copy;
    }

    private static HttpMessage snapshotMessage(
            HttpMessage msg, java.util.Map<HttpMessage, HttpMessage> cache) {
        if (msg == null || msg.isReadOnly()) return msg;
        if (cache != null) {
            HttpMessage cached = cache.get(msg);
            if (cached != null) return cached;
        }
        HttpMessage frozen = msg.copy().freeze();
        if (cache != null) {
            cache.put(msg, frozen);
        }
        return frozen;
    }

    private void copyMetadataTo(Issue copy) {
        copy.manualId = this.manualId;
        copy.time = this.time;
        copy.source = this.source;
        copy.comment = this.comment;
        copy.attack = this.attack;
        copy.check = this.check;
        copy.falsePositive = this.falsePositive;
        copy.kind = this.kind;
        copy.triageState = this.triageState;
        copy.category = this.category;
        copy.testHint = this.testHint;
        copy.ruleId = this.ruleId;
        copy.exchangeId = this.exchangeId;
        copy.evidenceSection = this.evidenceSection;
        copy.hasEvidenceSpan = this.hasEvidenceSpan;
        copy.evidenceStartOffset = this.evidenceStartOffset;
        copy.evidenceEndOffset = this.evidenceEndOffset;
        copy.evidenceStartLine = this.evidenceStartLine;
        copy.evidenceEndLine = this.evidenceEndLine;
        copy.passiveDedupeKey = this.passiveDedupeKey;
        if (this.foundBy != null) {
            copy.foundBy = new java.util.LinkedHashSet<>(this.foundBy);
        }
    }

    /**
     * Create a filtered, body-capped copy suitable for scoped/reduced project exports.
     * Folded locations outside {@code pathAllowed} are removed, and attached message bodies
     * are truncated to {@code bodyCapBytes} when positive.
     */
    public synchronized Issue copyForExport(
            java.util.function.BiPredicate<HttpService, String> pathAllowed, int bodyCapBytes) {
        return copyForExport(pathAllowed, bodyCapBytes, null);
    }

    /**
     * Create a filtered, body-capped copy suitable for scoped/reduced project exports,
     * optionally reusing transformed immutable messages via {@code messageCache} so shared
     * messages are never duplicated per issue during serialization.
     */
    public synchronized Issue copyForExport(
            java.util.function.BiPredicate<HttpService, String> pathAllowed,
            int bodyCapBytes,
            java.util.Map<HttpMessage, HttpMessage> messageCache) {
        ensureLocations();
        HttpMessage reqCopy = capMessageBody(this.request, bodyCapBytes, messageCache);
        HttpMessage respCopy = capMessageBody(this.response, bodyCapBytes, messageCache);
        Issue copy = new Issue(
                this.title, this.severity, this.confidence,
                this.service, this.path, this.param,
                this.detail, this.background, this.remediation,
                reqCopy, respCopy,
                this.moduleId, this.cwe, this.wasc, this.tags,
                this.references, this.evidence, this.dedupe);
        copyMetadataTo(copy);
        java.util.ArrayList<String> filteredLocs = new java.util.ArrayList<>(this.locations.size());
        for (String loc : this.locations) {
            if (pathAllowed != null && this.service != null) {
                int sp = loc.indexOf(" [");
                String locPath = sp > 0 ? loc.substring(0, sp) : loc;
                if (!pathAllowed.test(this.service, locPath)) {
                    continue;
                }
            }
            filteredLocs.add(loc);
        }
        if (filteredLocs.isEmpty() && (pathAllowed == null || this.service == null || pathAllowed.test(this.service, this.path))) {
            filteredLocs.add(locLabel(this.path, this.param));
        }
        copy.locations = filteredLocs;
        copy.locationSet = new java.util.HashSet<>(filteredLocs);
        copy.totalLocationCount = filteredLocs.size();
        copy.locationsCapped = (pathAllowed == null) && this.locationsCapped;
        return copy;
    }

    private static HttpMessage capMessageBody(
            HttpMessage msg, int bodyCapBytes, java.util.Map<HttpMessage, HttpMessage> cache) {
        if (msg == null) return null;
        if (cache != null) {
            HttpMessage cached = cache.get(msg);
            if (cached != null) return cached;
        }
        HttpMessage out;
        if (bodyCapBytes <= 0 && msg.isReadOnly()) {
            out = msg;
        } else {
            int msgLen = msg.length();
            if (msgLen == 0) {
                out = new HttpMessage(new byte[0]).freeze();
            } else if (bodyCapBytes <= 0) {
                out = msg.isReadOnly() ? msg : new HttpMessage(msg.raw()).freeze();
            } else {
                int headEnd = msg.bodyOffset();
                int maxLen = headEnd + bodyCapBytes;
                if (maxLen < 0 || msgLen <= maxLen) {
                    out = msg.isReadOnly() ? msg : new HttpMessage(msg.raw()).freeze();
                } else {
                    out = new HttpMessage(msg.rawSlice(maxLen)).freeze();
                }
            }
        }
        if (cache != null) {
            cache.put(msg, out);
        }
        return out;
    }

    private void ensureFoundBy() {
        if (foundBy == null) {
            foundBy = new java.util.LinkedHashSet<>();
            if (source != null && !source.isEmpty()) foundBy.add(source);
        }
    }

    /** The scans that found this issue ("Live audit", "Scan 3"), in the order seen. */
    public synchronized java.util.Set<String> foundBy() {
        ensureFoundBy();
        return new java.util.LinkedHashSet<>(foundBy);
    }

    /** Record another scan as a finder of this issue; returns true when newly recorded. */
    public synchronized boolean addFoundBy(String s) {
        if (s == null || s.isEmpty()) return false;
        ensureFoundBy();
        return foundBy.add(s);
    }

    /** True when the named scan found this issue. */
    public synchronized boolean foundBy(String s) {
        ensureFoundBy();
        return foundBy.contains(s);
    }

    /**
     * Combined severity + confidence ordering, lower being more serious. This
     * reproduces the twelve-entry rank table: it is deliberately not the naive
     * severity-then-confidence sort, because a Medium/Certain finding is more
     * actionable than a High/Tentative one.
     */
    public int rank() {
        if (isDismissed()) return 13;   // looked at and dismissed: after everything that is real
        return switch (severity) {
            case HIGH -> switch (confidence) {
                case CERTAIN   -> 1;
                case FIRM      -> 2;
                case TENTATIVE -> 4;
            };
            case MEDIUM -> switch (confidence) {
                case CERTAIN   -> 3;
                case FIRM      -> 5;
                case TENTATIVE -> 7;
            };
            case LOW -> switch (confidence) {
                case CERTAIN   -> 6;
                case FIRM      -> 8;
                case TENTATIVE -> 9;
            };
            case INFORMATION -> switch (confidence) {
                case CERTAIN   -> 10;
                case FIRM      -> 11;
                case TENTATIVE -> 12;
            };
        };
    }

    /**
     * De-duplication key, at the granularity the raising module asked for.
     * Protocol and port are always included, so the same weakness on http and
     * https, or on two ports of one host, stays two findings.
     */
    public String dedupeKey() {
        if (manualId != null) return "manual:" + manualId;
        if (passiveDedupeKey != null && !passiveDedupeKey.isBlank()) {
            return "passive:" + passiveDedupeKey;
        }
        String origin = service == null ? "" : service.protocol() + "://" + host() + ":" + service.port();
        // A check's findings are its own: they never merge with a built-in alert or another check's of the same title.
        String own = check == null ? "" : " #" + check;
        return switch (dedupe) {
            case SITE  -> title + " " + origin + own;
            case PATH  -> title + " " + origin + " " + path + own;
            case PARAM -> title + " " + origin + " " + path + " " + (param == null ? "" : param) + own;
        };
    }

    /** Short location label used as a tree leaf caption, with a count when it spans many. */
    @Override public String toString() {
        String loc = (service == null ? "" : service.url()) + path;
        String base = param == null ? loc : loc + "  [" + param + "]";
        int n = locationCount();
        String plus = locationsCapped() ? "+" : "";
        return n > 1 ? base + "  (+" + (n - 1) + plus + " more)" : base;
    }

    // ---- builder -----------------------------------------------------------

    public static Builder builder(String title) { return new Builder(title); }

    /**
     * Fluent construction, so a module can state only what it cares about.
     * Severity defaults to Information and confidence to Firm.
     */
    public static final class Builder {
        private final String title;
        private Severity severity = Severity.INFORMATION;
        private Confidence confidence = Confidence.FIRM;
        private HttpService service;
        private String path;
        private String param;
        private String detail = "";
        private String background = "";
        private String remediation = "";
        private HttpMessage request;
        private HttpMessage response;
        private int moduleId = -1;
        private int cwe = -1;
        private int wasc = -1;
        private List<String> tags = List.of();
        private String references = "";
        private String evidence = "";
        private Dedupe dedupe = Dedupe.PATH;
        private String check;

        private Builder(String title) { this.title = title; }

        public Builder severity(Severity s)      { this.severity = s; return this; }
        public Builder confidence(Confidence c)  { this.confidence = c; return this; }
        public Builder service(HttpService s)    { this.service = s; return this; }
        public Builder path(String p)            { this.path = p; return this; }
        public Builder param(String p)           { this.param = p; return this; }
        public Builder detail(String s)          { this.detail = s; return this; }
        public Builder background(String s)      { this.background = s; return this; }
        public Builder remediation(String s)     { this.remediation = s; return this; }
        public Builder request(HttpMessage m)    { this.request = m; return this; }
        public Builder response(HttpMessage m)   { this.response = m; return this; }
        public Builder moduleId(int id)          { this.moduleId = id; return this; }
        public Builder cwe(int id)               { this.cwe = id; return this; }
        public Builder wasc(int id)              { this.wasc = id; return this; }
        public Builder tags(String... t)         { this.tags = t == null ? List.of() : Arrays.asList(t); return this; }
        public Builder tags(List<String> t)      { this.tags = t; return this; }
        public Builder references(String s)      { this.references = s; return this; }
        public Builder evidence(String s)        { this.evidence = s; return this; }
        /** The custom scan check that raises the finding. It is part of what makes the finding the same as another, so it is set here and not after the issue is in the set. */
        public Builder check(String name)        { this.check = name; return this; }
        public Builder dedupe(Dedupe d)          { this.dedupe = d; return this; }

        /** High severity with certain confidence, the usual pair for a proven finding. */
        public Builder high()    { return severity(Severity.HIGH); }
        public Builder medium()  { return severity(Severity.MEDIUM); }
        public Builder low()     { return severity(Severity.LOW); }
        public Builder info()    { return severity(Severity.INFORMATION); }
        public Builder certain()   { return confidence(Confidence.CERTAIN); }
        public Builder firm()      { return confidence(Confidence.FIRM); }
        public Builder tentative() { return confidence(Confidence.TENTATIVE); }

        public Issue build() {
            Issue i = new Issue(title, severity, confidence, service, path, param,
                             detail, background, remediation, request, response,
                             moduleId, cwe, wasc, tags, references, evidence, dedupe);
            i.check = check;
            return i;
        }
    }
}
