package opensuite.core;

/**
 * An optional hook the {@link HttpClient} consults around each send, so session
 * handling can run for any tool without the client knowing what a session is.
 *
 * <p>Defined in core and implemented in the session package: core owns the contract,
 * the feature owns the logic.
 */
public interface SessionHook {

    /** Mutate the outgoing request before it goes on the wire (e.g. add cookies). */
    void beforeSend(String tool, HttpService svc, HttpMessage req);

    /**
     * Learn from the response (e.g. store Set-Cookie), and decide whether the
     * request should be sent again once. Returning true asks the client to
     * re-run {@link #beforeSend} and resend, which is how a rule re-authenticates
     * after detecting an expired session.
     */
    boolean afterResponse(String tool, HttpService svc, HttpMessage req, HttpMessage resp);

    /** Monotonic session generation epoch; used to reject stale post-transition updates. */
    default long sessionEpoch() { return 0L; }

    /**
     * Generation-checked response callback; defaults to delegating to
     * {@link #afterResponse(String, HttpService, HttpMessage, HttpMessage)} when
     * {@code expectedEpoch == 0} or matches {@link #sessionEpoch()}.
     */
    default boolean afterResponse(String tool, HttpService svc, HttpMessage req, HttpMessage resp, long expectedEpoch) {
        if (expectedEpoch != 0L && expectedEpoch != sessionEpoch()) return false;
        return afterResponse(tool, svc, req, resp);
    }
}
