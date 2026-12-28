package opensuite.core;

/** Closed-world V1 inert stub: extension traffic hooks are excluded in V1. */
public final class ExtensionHooks {
    private ExtensionHooks() {}

    public interface TrafficHandler {
        HttpMessage request(String tool, HttpService svc, HttpMessage request);
        HttpMessage response(String tool, HttpService svc, HttpMessage request, HttpMessage response);
    }
}
