package opensuite.ui.api;

import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Immutable capability set governing UI presentation and runtime enforcement.
 * Unavailable capabilities always fail closed.
 */
public final class CapabilitySet {

    private static final CapabilitySet NONE = new CapabilitySet(EnumSet.noneOf(Capability.class));
    private static final CapabilitySet OFFLINE_PREVIEW = of(Capability.APPEARANCE_SETTINGS);
    private static final CapabilitySet LABORATORY = of(
            Capability.PROXY_HISTORY,
            Capability.TARGET_SITE_MAP,
            Capability.MANUAL_REPEATER,
            Capability.APPEARANCE_SETTINGS);
    private static final CapabilitySet ALL = new CapabilitySet(EnumSet.allOf(Capability.class));

    private final EnumSet<Capability> granted;

    private CapabilitySet(EnumSet<Capability> granted) {
        this.granted = granted.clone();
    }

    public static CapabilitySet none() { return NONE; }

    public static CapabilitySet offlinePreview() { return OFFLINE_PREVIEW; }

    public static CapabilitySet laboratory() { return LABORATORY; }

    public static CapabilitySet all() { return ALL; }

    public static CapabilitySet of(Capability... capabilities) {
        EnumSet<Capability> set = EnumSet.noneOf(Capability.class);
        if (capabilities != null) {
            for (Capability c : capabilities) {
                if (c != null) set.add(c);
            }
        }
        return set.isEmpty() ? NONE : new CapabilitySet(set);
    }

    public static CapabilitySet of(Collection<Capability> capabilities) {
        EnumSet<Capability> set = EnumSet.noneOf(Capability.class);
        if (capabilities != null) {
            for (Capability c : capabilities) {
                if (c != null) set.add(c);
            }
        }
        return set.isEmpty() ? NONE : new CapabilitySet(set);
    }

    public boolean has(Capability capability) {
        return capability != null && granted.contains(capability);
    }

    public void require(Capability capability) {
        if (!has(capability)) {
            throw new SecurityException("Capability unavailable: " + capability);
        }
    }

    public Set<Capability> granted() {
        return Collections.unmodifiableSet(granted);
    }

    @Override
    public boolean equals(Object obj) {
        return this == obj || (obj instanceof CapabilitySet other && granted.equals(other.granted));
    }

    @Override
    public int hashCode() {
        return granted.hashCode();
    }

    @Override
    public String toString() {
        return "CapabilitySet" + granted;
    }
}
