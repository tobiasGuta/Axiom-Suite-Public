package opensuite.ui;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.prefs.AbstractPreferences;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;
import java.util.prefs.PreferencesFactory;

/** Process-local in-memory {@link PreferencesFactory} for restricted preview isolation. */
public final class PreviewPreferences implements PreferencesFactory {

    private static final Node USER_ROOT = new Node(null, "");
    private static final Node SYSTEM_ROOT = new Node(null, "");

    @Override public Preferences userRoot() { return USER_ROOT; }
    @Override public Preferences systemRoot() { return SYSTEM_ROOT; }

    private static final class Node extends AbstractPreferences {
        private final Map<String, String> values = new ConcurrentHashMap<>();
        private final Map<String, Node> children = new ConcurrentHashMap<>();

        Node(AbstractPreferences parent, String name) { super(parent, name); }
        @Override protected void putSpi(String key, String value) { values.put(key, value); }
        @Override protected String getSpi(String key) { return values.get(key); }
        @Override protected void removeSpi(String key) { values.remove(key); }
        @Override protected void removeNodeSpi() throws BackingStoreException {}
        @Override protected String[] keysSpi() throws BackingStoreException { return values.keySet().toArray(new String[0]); }
        @Override protected String[] childrenNamesSpi() throws BackingStoreException { return children.keySet().toArray(new String[0]); }
        @Override protected AbstractPreferences childSpi(String name) { return children.computeIfAbsent(name, n -> new Node(this, n)); }
        @Override protected void syncSpi() throws BackingStoreException {}
        @Override protected void flushSpi() throws BackingStoreException {}
    }
}
