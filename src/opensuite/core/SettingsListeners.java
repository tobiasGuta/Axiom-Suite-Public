package opensuite.core;
import java.util.List;
import java.util.function.Consumer;
final class SettingsListeners {
    static Consumer<String> admit(List<Consumer<String>> owner,Consumer<String> l) { return ExtensionCaller.admit(owner, Consumer.class, l); }
    static void withdraw(List<Consumer<String>> owner,Consumer<String> l) { ExtensionCaller.withdraw(owner, l); }
}
