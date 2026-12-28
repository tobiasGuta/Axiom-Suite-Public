package opensuite.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;

/** Close a plain HTTP/1 connection after flushing an early error response. */
public final class HttpRejection {
    private HttpRejection() {}

    // A rejected request has no trustworthy length. Never wait for the declared body.
    private static final int MAX_DISCARD_BYTES = 8192;

    public static void finish(Socket socket) {
        try {
            // Closing with unread input can reset TCP and discard the response on macOS.
            // Send the FIN first, then discard only bytes already queued for this reader.
            socket.shutdownOutput();
            InputStream in = socket.getInputStream();
            int queued = Math.min(in.available(), MAX_DISCARD_BYTES);
            if (queued > 0) in.read(new byte[queued]);
        } catch (IOException ignored) {
            // The peer may have already closed. The caller always closes its socket.
        }
    }
}
