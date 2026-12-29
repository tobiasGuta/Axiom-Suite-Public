package opensuite.proxy;

import opensuite.engine.SecretBackend;

/** The restricted runtime uses explicit custody and excludes desktop native bindings. */
final class NativeCaSecrets {
    static SecretBackend current() { return SecretBackend.UNCONFIGURED; }
}
