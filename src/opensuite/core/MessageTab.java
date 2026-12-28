package opensuite.core;

/** Optional view of a message. The preview supplies none. */
public interface MessageTab {
    boolean enabledFor(HttpService service, HttpMessage message);
    void setMessage(HttpService service, HttpMessage message);
    HttpMessage edited();
}
