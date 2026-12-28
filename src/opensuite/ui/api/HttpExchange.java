package opensuite.ui.api;

import java.util.Objects;

/**
 * Immutable snapshot of a retained HTTP exchange preserving exact wire representation,
 * parsed response metadata and completeness status without service coupling.
 */
public record HttpExchange(
        int ordinal,
        String source,
        int listenerPort,
        String origin,
        String method,
        String path,
        String requestWire,
        String responseWire,
        int statusCode,
        String reasonPhrase,
        String mimeType,
        int bodyLength,
        int wireLength,
        boolean complete) {

    public HttpExchange {
        if (ordinal < 0) throw new IllegalArgumentException("Negative ordinal");
        if (listenerPort < 0) throw new IllegalArgumentException("Negative listenerPort");
        if (statusCode < 0) throw new IllegalArgumentException("Negative statusCode");
        if (bodyLength < 0) throw new IllegalArgumentException("Negative bodyLength");
        source = Objects.requireNonNull(source, "source");
        origin = Objects.requireNonNull(origin, "origin");
        method = Objects.requireNonNull(method, "method");
        path = Objects.requireNonNull(path, "path");
        requestWire = Objects.requireNonNull(requestWire, "requestWire");
        responseWire = Objects.requireNonNull(responseWire, "responseWire");
        reasonPhrase = Objects.requireNonNull(reasonPhrase, "reasonPhrase");
        mimeType = Objects.requireNonNull(mimeType, "mimeType");
        if (wireLength != responseWire.length()) {
            throw new IllegalArgumentException("wireLength must equal responseWire length");
        }
    }
}
