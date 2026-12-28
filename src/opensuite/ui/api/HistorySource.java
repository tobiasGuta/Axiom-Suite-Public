package opensuite.ui.api;

import java.util.List;

/**
 * Read-only source of retained HTTP exchanges and change notifications.
 */
public interface HistorySource {

    CapabilitySet capabilities();

    List<HttpExchange> exchanges();

    void onChanged(Runnable listener);
}
