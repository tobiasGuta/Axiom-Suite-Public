package opensuite.v1;

import opensuite.proxy.ProxyListener;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Explicit startup, project-consent, and listener-authorization state machine
 * addressing SC-01, AX-16, and RV-02.
 *
 * <p>Separates inert UI construction ({@link State#APP_OPEN_INERT}) from
 * project consent ({@link State#PROJECT_CONSENTED}) and listener/network
 * activation ({@link State#LISTENER_AUTHORIZED}). Tokens are unforgeable
 * (private constructor), bound to the issuing {@link V1ConsentGate} instance,
 * gate-assigned session identity, epoch, state, and exact validated listener
 * configuration fingerprint. Cleanup hooks are idempotent on success and
 * surface explicit failures via {@link CleanupException}.
 */
public final class V1ConsentGate {

    public enum State {
        UNINITIALIZED,
        APP_OPEN_INERT,
        PROJECT_CONSENTED,
        LISTENER_AUTHORIZED,
        CLOSED
    }

    public enum ProjectMode {
        TEMPORARY_MEMORY,
        DATA_ONLY_IMPORT,
        /** Legacy project-derived operational policy auto-activation is unconditionally refused in V1. */
        AUTO_ACTIVATE_POLICY
    }

    public record CleanupReport(int attempted, int succeeded, List<String> failures) {
        public CleanupReport {
            failures = failures == null ? List.of() : List.copyOf(failures);
        }

        public boolean allSucceeded() {
            return failures.isEmpty();
        }
    }

    public static final class CleanupException extends SecurityException {
        private final CleanupReport report;

        public CleanupException(CleanupReport report, String message) {
            super(message);
            this.report = Objects.requireNonNull(report, "report");
        }

        public CleanupReport report() {
            return report;
        }
    }

    /** Unforgeable consent token minted exclusively by its owning {@link V1ConsentGate}. */
    public static final class ConsentToken {
        private final V1ConsentGate owner;
        private final String gateId;
        private final String tokenNonce;
        private final long epoch;
        private final State state;
        private final String sessionId;
        private final ProjectMode projectMode;
        private final String listenerConfigFingerprint;
        private final String configFingerprint;
        private final String scopeLabel;

        private ConsentToken(
                V1ConsentGate owner,
                String gateId,
                long epoch,
                State state,
                String sessionId,
                ProjectMode projectMode,
                String listenerConfigFingerprint,
                String configFingerprint,
                String scopeLabel) {
            this.owner = Objects.requireNonNull(owner, "owner");
            this.gateId = Objects.requireNonNull(gateId, "gateId");
            this.tokenNonce = UUID.randomUUID().toString();
            this.epoch = epoch;
            this.state = Objects.requireNonNull(state, "state");
            this.sessionId = sessionId == null ? "" : sessionId;
            this.projectMode = projectMode;
            this.listenerConfigFingerprint = listenerConfigFingerprint == null ? "" : listenerConfigFingerprint;
            this.configFingerprint = configFingerprint == null ? "" : configFingerprint;
            this.scopeLabel = scopeLabel == null ? "" : scopeLabel;
        }

        public String gateId() { return gateId; }
        public String tokenNonce() { return tokenNonce; }
        public long epoch() { return epoch; }
        public State state() { return state; }
        public String sessionId() { return sessionId; }
        public ProjectMode projectMode() { return projectMode; }
        public String listenerConfigFingerprint() { return listenerConfigFingerprint; }
        public String configFingerprint() { return configFingerprint; }
        /** Display-only label; never authoritative for authorization decisions. */
        public String scopeLabel() { return scopeLabel; }
    }

    public record SessionSnapshot(
            String gateId,
            String sessionId,
            long epoch,
            State state,
            ProjectMode projectMode,
            String authorizedListenerFingerprint,
            String authorizedConfigFingerprint,
            boolean cleanupQuarantined,
            boolean listenerFailed) {}

    private static final class HookEntry {
        final Runnable hook;
        final boolean listenerScoped;
        boolean released;
        boolean inFlight;

        HookEntry(Runnable hook, boolean listenerScoped) {
            this.hook = hook;
            this.listenerScoped = listenerScoped;
        }
    }

    private final String gateId = UUID.randomUUID().toString();
    private State state = State.UNINITIALIZED;
    private long epoch = 0L;
    private String sessionId = "";
    private ProjectMode projectMode;
    private boolean listenerAuthorized;
    private String authorizedListenerFingerprint = "";
    private String authorizedConfigFingerprint = "";
    private boolean cleanupQuarantined;
    private boolean listenerFailed;
    private ConsentToken currentToken;
    private CleanupReport lastCleanupReport = new CleanupReport(0, 0, List.of());
    private final List<HookEntry> cleanupHooks = new ArrayList<>();
    private final List<Runnable> stateListeners = new java.util.concurrent.CopyOnWriteArrayList<>();

    public synchronized String gateId() { return gateId; }
    public synchronized State state() { return state; }
    public synchronized long epoch() { return epoch; }
    public synchronized String sessionId() { return sessionId; }
    public synchronized String authorizedListenerFingerprint() { return authorizedListenerFingerprint; }
    public synchronized boolean isCleanupQuarantined() { return cleanupQuarantined; }
    public synchronized CleanupReport lastCleanupReport() { return lastCleanupReport; }

    public synchronized SessionSnapshot snapshot() {
        return new SessionSnapshot(
                gateId,
                sessionId,
                epoch,
                state,
                projectMode,
                authorizedListenerFingerprint,
                authorizedConfigFingerprint,
                cleanupQuarantined,
                listenerFailed);
    }

    public void addStateListener(Runnable listener) {
        if (listener != null) stateListeners.add(listener);
    }

    private void notifyStateListeners() {
        for (Runnable r : stateListeners) {
            try { r.run(); } catch (RuntimeException ignored) {}
        }
    }

    public synchronized boolean isListenerAuthorized() {
        return state == State.LISTENER_AUTHORIZED && listenerAuthorized && currentToken != null && !cleanupQuarantined;
    }

    public synchronized void registerCleanup(Runnable hook) {
        if (hook == null) return;
        if (state == State.CLOSED) {
            throw new SecurityException("Cannot register cleanup hook on closed V1 consent gate.");
        }
        cleanupHooks.add(new HookEntry(hook, false));
    }

    public synchronized void registerListenerCleanup(Runnable hook) {
        if (hook == null) return;
        if (state == State.CLOSED) {
            throw new SecurityException("Cannot register listener cleanup hook on closed V1 consent gate.");
        }
        cleanupHooks.add(new HookEntry(hook, true));
    }

    /** Opens the application in inert presentation-only mode (no listeners, no engines, no CA writes). */
    public ConsentToken openApplicationInert() {
        ConsentToken tok;
        synchronized (this) {
            if (state == State.CLOSED) {
                throw new SecurityException("Cannot reopen closed V1 consent gate.");
            }
            if (state != State.UNINITIALIZED) {
                throw new SecurityException("Application inert startup already completed in state " + state);
            }
            state = State.APP_OPEN_INERT;
            epoch++;
            currentToken = new ConsentToken(this, gateId, epoch, state, "", null, "", "", "inert-ui");
            tok = currentToken;
        }
        notifyStateListeners();
        return tok;
    }

    /** Grants explicit project consent without activating any proxy listener or network transport. */
    public ConsentToken grantProjectConsent(ProjectMode mode, boolean policyValidated) {
        ConsentToken tok;
        synchronized (this) {
            if (state != State.APP_OPEN_INERT) {
                throw new SecurityException("Project consent requires APP_OPEN_INERT state, found: " + state);
            }
            Objects.requireNonNull(mode, "mode");
            if (mode == ProjectMode.AUTO_ACTIVATE_POLICY) {
                throw new SecurityException("Project-derived operational policy auto-activation is prohibited in V1.");
            }
            if (!policyValidated) {
                throw new SecurityException("Project policy validation failed; refusing consent.");
            }
            this.projectMode = mode;
            this.sessionId = UUID.randomUUID().toString();
            this.listenerAuthorized = false;
            this.authorizedListenerFingerprint = "";
            this.authorizedConfigFingerprint = "";
            this.state = State.PROJECT_CONSENTED;
            this.epoch++;
            this.currentToken = new ConsentToken(this, gateId, epoch, state, sessionId, mode, "", "", mode.name());
            tok = this.currentToken;
        }
        notifyStateListeners();
        return tok;
    }

    /** Explicitly authorizes a validated loopback listener bound to exact configuration and session identity. */
    public ConsentToken authorizeListener(ProxyListener listener, boolean explicitUserConsent) {
        return authorizeListener(listener, "", explicitUserConsent);
    }

    /** Explicitly authorizes a validated loopback listener AND full transport configuration fingerprint. */
    public ConsentToken authorizeListener(ProxyListener listener, String configFingerprint, boolean explicitUserConsent) {
        ConsentToken tok;
        synchronized (this) {
            if (cleanupQuarantined) {
                throw new SecurityException("Listener reactivation refused: prior cleanup failed and gate is quarantined until pending cleanup succeeds.");
            }
            if (state != State.PROJECT_CONSENTED) {
                throw new SecurityException("Listener authorization requires PROJECT_CONSENTED state, found: " + state);
            }
            if (!explicitUserConsent) {
                throw new SecurityException("Explicit user consent is required to authorize a listener.");
            }
            if (sessionId.isEmpty() || projectMode == null) {
                throw new SecurityException("Project session identity is missing; refusing listener authorization.");
            }
            V1ListenerPolicy.validateForV1(listener);
            String fp = V1ListenerPolicy.fingerprint(listener);
            String cfgFp = configFingerprint == null ? "" : configFingerprint;
            this.listenerAuthorized = true;
            this.authorizedListenerFingerprint = fp;
            this.authorizedConfigFingerprint = cfgFp;
            this.state = State.LISTENER_AUTHORIZED;
            this.epoch++;
            this.currentToken = new ConsentToken(
                    this, gateId, epoch, state, sessionId, projectMode, fp, cfgFp, listener.interfaceLabel());
            tok = this.currentToken;
        }
        notifyStateListeners();
        return tok;
    }

    /** Revokes listener authorization, advances epoch, and executes listener-scoped cleanup hooks outside the gate monitor. */
    public CleanupReport revokeListener() {
        List<HookEntry> toRun;
        synchronized (this) {
            if (state == State.LISTENER_AUTHORIZED) {
                listenerAuthorized = false;
                authorizedListenerFingerprint = "";
                authorizedConfigFingerprint = "";
                state = State.PROJECT_CONSENTED;
                epoch++;
                currentToken = new ConsentToken(
                        this, gateId, epoch, state, sessionId, projectMode, "", "",
                        projectMode == null ? "" : projectMode.name());
            }
            toRun = collectUnreleasedHooksLocked(true);
        }
        notifyStateListeners();
        CleanupReport report = executeCleanupHooksUnlocked(toRun);
        if (!report.allSucceeded()) {
            throw new CleanupException(report, "Listener revocation cleanup failed: " + String.join("; ", report.failures()));
        }
        return report;
    }

    /** Retries any unreleased cleanup hooks and clears quarantine only if all pending hooks succeed. */
    public CleanupReport retryPendingCleanup() {
        List<HookEntry> toRun;
        synchronized (this) {
            boolean listenerOnly = state != State.CLOSED;
            toRun = collectUnreleasedHooksLocked(listenerOnly);
        }
        CleanupReport report = executeCleanupHooksUnlocked(toRun);
        if (!report.allSucceeded()) {
            throw new CleanupException(report, "Pending cleanup retry failed: " + String.join("; ", report.failures()));
        }
        return report;
    }

    private void invalidateSessionLocked() {
        listenerAuthorized = false;
        authorizedListenerFingerprint = "";
        authorizedConfigFingerprint = "";
        projectMode = null;
        sessionId = "";
        state = State.CLOSED;
        epoch++;
        currentToken = null;
    }

    /**
     * Fail only the generation that owned the accept loop. Never run cleanup hooks
     * on the acceptor (closing the driver joins that thread). The session owner
     * observes the terminal state and runs cancelOrClose, even during startup.
     */
    void listenerTerminatedUnexpectedly(ConsentToken owner) {
        synchronized (this) {
            if (state != State.LISTENER_AUTHORIZED || currentToken != owner) return;
            listenerFailed = true;
            invalidateSessionLocked();
        }
        notifyStateListeners();
    }

    synchronized boolean listenerFailed() { return listenerFailed; }

    /** Cancels or closes gate unconditionally, advancing epoch and executing all remaining cleanup hooks outside the gate monitor. */
    public CleanupReport cancelOrClose(String reason) {
        List<HookEntry> toRun;
        synchronized (this) {
            invalidateSessionLocked();
            toRun = collectUnreleasedHooksLocked(false);
        }
        notifyStateListeners();
        CleanupReport report = executeCleanupHooksUnlocked(toRun);
        if (!report.allSucceeded()) {
            throw new CleanupException(report, "Gate close cleanup failed: " + String.join("; ", report.failures()));
        }
        return report;
    }

    /** Validates that {@code token} was issued by this gate, is current, and satisfies {@code minimumState}. */
    public synchronized void requireToken(ConsentToken token, State minimumState) {
        Objects.requireNonNull(minimumState, "minimumState");
        if (token == null) throw new SecurityException("Missing V1 consent token.");
        if (state == State.CLOSED || state == State.UNINITIALIZED) {
            throw new SecurityException("V1 consent gate is not active: " + state);
        }
        if (token.owner != this || !gateId.equals(token.gateId)) {
            throw new SecurityException("V1 consent token does not belong to this lifecycle gate.");
        }
        if (token != currentToken || token.epoch != epoch || token.state != state) {
            throw new SecurityException("Stale or mismatched V1 consent token (tokenEpoch="
                    + token.epoch + ", currentEpoch=" + epoch + ").");
        }
        if (stateRank(state) < stateRank(minimumState)) {
            throw new SecurityException("Insufficient V1 consent state: " + state + " < " + minimumState);
        }
        if (minimumState == State.PROJECT_CONSENTED || minimumState == State.LISTENER_AUTHORIZED) {
            if (sessionId.isEmpty() || !sessionId.equals(token.sessionId) || projectMode == null || token.projectMode != projectMode) {
                throw new SecurityException("V1 consent token session or project binding mismatch.");
            }
        }
        if (minimumState == State.LISTENER_AUTHORIZED) {
            if (!listenerAuthorized || authorizedListenerFingerprint.isEmpty()
                    || !authorizedListenerFingerprint.equals(token.listenerConfigFingerprint)) {
                throw new SecurityException("Listener authorization or configuration binding is not active.");
            }
        }
    }

    /** Validates {@code token} AND verifies {@code listener} still matches the exact authorized configuration. */
    public synchronized void requireListenerToken(ConsentToken token, ProxyListener listener) {
        requireToken(token, State.LISTENER_AUTHORIZED);
        V1ListenerPolicy.validateForV1(listener);
        String actualFp = V1ListenerPolicy.fingerprint(listener);
        if (!authorizedListenerFingerprint.equals(actualFp)
                || !token.listenerConfigFingerprint.equals(actualFp)) {
            throw new SecurityException("Listener configuration changed after authorization; explicit reauthorization required.");
        }
    }

    /** Validates {@code token} against both listener configuration and full {@link V1TransportConfig} fingerprint. */
    public synchronized void requireTransportToken(ConsentToken token, V1TransportConfig config) {
        Objects.requireNonNull(config, "config");
        requireListenerToken(token, config.listenerCopy());
        if (!authorizedConfigFingerprint.isEmpty()
                && (!authorizedConfigFingerprint.equals(config.configFingerprint())
                || !token.configFingerprint.equals(config.configFingerprint()))) {
            throw new SecurityException("Transport configuration changed after authorization; explicit reauthorization required.");
        }
    }

    private static int stateRank(State s) {
        return switch (s) {
            case UNINITIALIZED, CLOSED -> 0;
            case APP_OPEN_INERT -> 1;
            case PROJECT_CONSENTED -> 2;
            case LISTENER_AUTHORIZED -> 3;
        };
    }

    private List<HookEntry> collectUnreleasedHooksLocked(boolean listenerOnly) {
        List<HookEntry> toRun = new ArrayList<>();
        for (int i = cleanupHooks.size() - 1; i >= 0; i--) {
            HookEntry entry = cleanupHooks.get(i);
            if (entry.released || entry.inFlight) continue;
            if (listenerOnly && !entry.listenerScoped) continue;
            entry.inFlight = true;
            toRun.add(entry);
        }
        return toRun;
    }

    /** Executes cleanup hooks strictly outside {@code synchronized (this)} to prevent AB-BA lock inversion. */
    private CleanupReport executeCleanupHooksUnlocked(List<HookEntry> toRun) {
        int attempted = toRun.size();
        int succeeded = 0;
        List<HookEntry> succeededEntries = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        for (HookEntry entry : toRun) {
            try {
                entry.hook.run();
                succeededEntries.add(entry);
                succeeded++;
            } catch (RuntimeException ex) {
                String msg = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
                failures.add(ex.getClass().getSimpleName() + ": " + msg);
            }
        }
        CleanupReport report;
        boolean quarantineChanged;
        synchronized (this) {
            boolean wasQuarantined = cleanupQuarantined;
            for (HookEntry entry : toRun) {
                entry.inFlight = false;
            }
            for (HookEntry entry : succeededEntries) {
                entry.released = true;
            }
            if (!failures.isEmpty()) {
                cleanupQuarantined = true;
            } else {
                boolean anyPending = false;
                for (HookEntry entry : cleanupHooks) {
                    if (!entry.released && (state == State.CLOSED || entry.listenerScoped)) {
                        anyPending = true;
                        break;
                    }
                }
                if (!anyPending) {
                    cleanupQuarantined = false;
                }
            }
            quarantineChanged = wasQuarantined != cleanupQuarantined;
            report = new CleanupReport(attempted, succeeded, failures);
            lastCleanupReport = report;
        }
        if (quarantineChanged) notifyStateListeners();
        return report;
    }
}
