package opensuite.core;

import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

final class SettingsListeners {
    static Consumer<String> admit(List<Consumer<String>> owner, Consumer<String> l) {
        return Objects.requireNonNull(l);
    }

    static void withdraw(List<Consumer<String>> owner, Consumer<String> l) {
        owner.remove(l);
    }
}
