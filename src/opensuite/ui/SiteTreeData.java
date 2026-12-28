package opensuite.ui;

import opensuite.core.HttpService;
import opensuite.ui.api.HttpRecord;

import javax.swing.tree.DefaultMutableTreeNode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Service-independent deduplicated hierarchical model of observed site-map
 * traffic shared by canonical desktop and laboratory Target presentation.
 */
public final class SiteTreeData {

    /** Most folder levels before folding deep paths into one segment (matches SiteMap). */
    public static final int MAX_DEPTH = 64;

    public static final class Node {
        public final String label;
        public final boolean isHost;
        public HttpService service;
        public String path = "";
        public HttpRecord entry;
        public final Map<String, Node> children = new LinkedHashMap<>();
        private final Map<String, HttpRecord> entryMap = new LinkedHashMap<>();

        Node(String label, boolean isHost) {
            this.label = label;
            this.isHost = isHost;
        }

        HttpRecord put(HttpRecord r) {
            return put(key(r), r);
        }

        HttpRecord put(String k, HttpRecord r) {
            return entryMap.put(k, r);
        }

        public List<HttpRecord> entries() {
            return new ArrayList<>(entryMap.values());
        }

        @Override public String toString() { return label; }
    }

    public static String key(HttpRecord r) {
        return (r.method() == null ? "" : r.method()) + " " + (r.pathAndQuery() == null ? "/" : r.pathAndQuery());
    }

    private final Node root = new Node("", false);
    private final Set<HttpRecord> linked = Collections.newSetFromMap(new IdentityHashMap<>());

    public Node root() { return root; }

    public synchronized boolean isLinked(HttpRecord r) {
        return r != null && (r.linkedOnly() || linked.contains(r));
    }

    public synchronized void rebuild(List<HttpRecord> records) {
        root.children.clear();
        linked.clear();
        if (records == null) return;
        for (HttpRecord r : records) {
            add(r);
        }
    }

    public synchronized void add(HttpRecord r) {
        addAndTrack(r);
    }

    /**
     * Add {@code r} to the tree, computing method, path, query, and deduplication
     * key once, and return the chain of touched nodes from host down to leaf/query.
     */
    public synchronized List<Node> addAndTrack(HttpRecord r) {
        if (r == null || r.service() == null || !r.hasRequest()) return List.of();
        HttpService svc = r.service();
        String hostKey = r.origin();
        String method = r.method() == null ? "" : r.method();
        String pathAndQuery = r.pathAndQuery() == null ? "/" : r.pathAndQuery();
        String dedupeKey = method + " " + pathAndQuery;
        boolean linkedOnly = r.linkedOnly();
        if (linkedOnly) {
            Node existingHost = root.children.get(hostKey);
            if (existingHost != null && existingHost.entryMap.containsKey(dedupeKey)) return List.of();
            linked.add(r);
        }
        Node host = root.children.computeIfAbsent(hostKey, k -> {
            Node n = new Node(hostKey, true);
            n.service = svc;
            return n;
        });
        HttpRecord before = host.put(dedupeKey, r);
        if (before != null && !linkedOnly) linked.remove(before);

        List<Node> touched = new ArrayList<>(8);
        touched.add(host);

        String path = r.path() == null ? "/" : r.path();
        String[] parts = path.split("/");
        Node cur = host;
        StringBuilder acc = new StringBuilder();
        int depth = 0;
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (p.isEmpty()) continue;
            if (++depth == MAX_DEPTH) {
                StringBuilder rest = new StringBuilder(p);
                for (int j = i + 1; j < parts.length; j++) {
                    if (parts[j].isEmpty()) continue;
                    rest.append('/').append(parts[j]);
                }
                p = rest.toString();
                i = parts.length;
            }
            acc.append('/').append(p);
            final String seg = p;
            Node child = cur.children.computeIfAbsent(seg, k -> {
                Node n = new Node(seg, false);
                n.service = svc;
                n.path = acc.toString();
                return n;
            });
            child.put(dedupeKey, r);
            touched.add(child);
            cur = child;
        }
        cur.entry = r;

        String query = r.query();
        if (query != null && !query.isEmpty()) {
            final Node leaf = cur;
            String ckey = "?" + method + " " + query;
            Node pchild = cur.children.computeIfAbsent(ckey, k -> {
                Node n = new Node("?" + query, false);
                n.service = svc;
                n.path = leaf.path;
                return n;
            });
            pchild.put(dedupeKey, r);
            pchild.entry = r;
            touched.add(pchild);
        }
        return touched;
    }

    public synchronized DefaultMutableTreeNode toTreeNode() {
        DefaultMutableTreeNode r = new DefaultMutableTreeNode(root);
        for (Node host : root.children.values()) addChildren(r, host);
        return r;
    }

    private void addChildren(DefaultMutableTreeNode parent, Node node) {
        DefaultMutableTreeNode tn = new DefaultMutableTreeNode(node);
        parent.add(tn);
        for (Node c : node.children.values()) addChildren(tn, c);
    }

    public synchronized void clear() {
        root.children.clear();
        linked.clear();
    }
}
