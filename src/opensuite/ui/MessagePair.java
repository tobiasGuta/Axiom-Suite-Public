package opensuite.ui;

import opensuite.core.HttpMessage;
import opensuite.core.LogEntry;

/**
 * Full-desktop adapter around {@link EditorPair} for {@link MessageEditor} and
 * {@link LogEntry} history records. Excluded from restricted laboratory closures.
 */
public final class MessagePair extends EditorPair {
    private final MessageEditor req, resp;

    public MessagePair(MessageEditor req, MessageEditor resp) {
        super(req == null ? null : req.context(), req, resp);
        this.req = req;
        this.resp = resp;
    }

    @Override public MessageEditor request() { return req; }
    @Override public MessageEditor response() { return resp; }

    /** Show a history entry's request and response, or go blank when there is none. */
    public void show(LogEntry e) {
        if (req != null && req.context() != null) updateSettingsHost(req.context());
        if (e == null) {
            setBlank(true);
            return;
        }
        HttpMessage reqCopy = e.request() == null ? new HttpMessage(new byte[0]) : e.request().copy();
        HttpMessage respCopy = e.response() == null ? new HttpMessage(new byte[0]) : e.response().copy();
        req.setNote(null);
        req.setMessage(e.service(), reqCopy);
        resp.setMessage(e.service(), respCopy, e.request());
        resp.setNote(e.bodyNote());
        setBlank(false);
    }
}
