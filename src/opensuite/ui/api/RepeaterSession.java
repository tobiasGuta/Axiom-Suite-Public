package opensuite.ui.api;

import java.util.function.Consumer;

/**
 * Capability-gated manual request execution contract for a single target session.
 */
public interface RepeaterSession {

    record SendResult(boolean accepted, String status, HttpExchange exchange) {}

    CapabilitySet capabilities();

    boolean active();

    boolean send(String method, String path, Consumer<SendResult> completion);
}
