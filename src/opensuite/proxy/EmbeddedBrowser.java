package opensuite.proxy;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Launches a Chromium-based browser preconfigured for the proxy.
 *
 * The browser runs in its own isolated profile, routes all traffic through the
 * proxy, and trusts the Open Suite CA through the SPKI-list flag, so there is no
 * certificate to install and no manual proxy setup. Only certificates under the
 * Open Suite CA are trusted, so this is safe.
 */
public final class EmbeddedBrowser {
    private EmbeddedBrowser() {}

    /** Candidate browser binaries, in order of preference. */
    private static final String[] CANDIDATES = {
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/brave-browser",
        "/snap/bin/chromium",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
    };

    /** Where a Chromium-family browser is installed on this system, most preferred first. */
    private static java.util.List<String> systemBrowsers() {
        if (!opensuite.core.Os.WINDOWS) return java.util.List.of(CANDIDATES);
        java.util.List<String> out = new ArrayList<>();
        for (String var : new String[]{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"}) {
            String base = System.getenv(var);
            if (base == null || base.isBlank()) continue;
            out.add(base + "\\Chromium\\Application\\chrome.exe");
            out.add(base + "\\Google\\Chrome\\Application\\chrome.exe");
            out.add(base + "\\BraveSoftware\\Brave-Browser\\Application\\brave.exe");
        }
        return out;
    }

    private record TrackedBrowser(
            Process process,
            Path throwawayDir,
            Path profileDir,
            String profileSlug,
            ProxyServer.ProfileProxyEndpoint endpoint) {}

    private static final List<TrackedBrowser> tracked = new CopyOnWriteArrayList<>();

    /**
     * Whether a program file is there to be run. Windows has no execute bit, and
     * what Java asks instead is refused on some network and shared folders though
     * the program starts from them, so there the file being present is the test.
     */
    static boolean runnable(File f) {
        return opensuite.core.Os.WINDOWS ? f.isFile() : f.canExecute();
    }

    /** The Chromium bundled in the product's browser/ folder, or null. */
    private static File bundledBrowser() {
        for (File root : productDirs()) {
            File[] cands = {
                new File(root, "browser/chrome-linux/chrome"),      // plain Chromium snapshot
                new File(root, "browser/chrome-linux64/chrome"),    // Chrome for Testing layout
                new File(root, "browser/chrome-mac/Chromium.app/Contents/MacOS/Chromium"),   // macOS snapshot
                new File(root, "browser/chrome-win/chrome.exe"),     // Windows snapshot
                new File(root, "browser/chrome"),
            };
            for (File f : cands) if (runnable(f)) return f;
        }
        return null;
    }

    /** Likely locations of the product directory (where dist/ and browser/ live). */
    private static java.util.List<File> productDirs() {
        java.util.List<File> dirs = new ArrayList<>();
        // Next to the running jar: <product>/dist/opensuite.jar -> <product>.
        try {
            // Through Path, not new File(URI): started from a network or shared folder
            // the location names a server (file://server/share/...), which File refuses
            // outright, and the browser beside the jar was then not found.
            File jar = java.nio.file.Path.of(EmbeddedBrowser.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI()).toFile();
            if (jar.isFile()) {
                File d = jar.getParentFile();                 // dist/ or build/
                if (d != null) dirs.add(d.getParentFile());   // product root
                dirs.add(d);
            } else if (jar.isDirectory()) {
                dirs.add(jar);                                 // running from build/
                if (jar.getParentFile() != null) dirs.add(jar.getParentFile());
            }
        } catch (Exception ignored) {}
        File home = new File(System.getProperty("user.home"));
        tidyOldInstall(home);
        dirs.add(fetchedRoot(home));
        dirs.add(new File(home, OLD_ROOT));   // a copy fetched by an earlier version that could not be moved
        dirs.add(new File(System.getProperty("user.dir")));
        return dirs;
    }

    /** Where earlier versions fetched the browser to: a folder in plain sight in the home folder. */
    static final String OLD_ROOT = "opensuite";

    /** The folder a fetched browser's {@code browser/} lives in: inside the application's own hidden folder. */
    static File fetchedRoot(File home) {
        return new File(new File(home, ".opensuite"), "bundled");
    }

    private static boolean tidied;

    /**
     * Earlier versions fetched the browser to {@code ~/opensuite/browser}, a
     * folder left loose in the home folder. It is moved once into the
     * application's own folder, and the old folder removed if nothing else is
     * in it. Anything that cannot be moved is left where it is, and still found.
     */
    static synchronized void tidyOldInstall(File home) {
        if (tidied && home.equals(new File(System.getProperty("user.home")))) return;
        tidied = true;
        try {
            File old = new File(home, OLD_ROOT), from = new File(old, "browser"), to = new File(fetchedRoot(home), "browser");
            if (!from.isDirectory() || to.exists()) return;
            // Only a folder that is the fetched browser and nothing else: a chrome or a driver in it.
            if (!new File(from, "chromedriver").exists() && !new File(from, "chrome-linux").isDirectory()
                    && !new File(from, "chrome-linux64").isDirectory() && !new File(from, "chrome-mac").isDirectory()) return;
            java.nio.file.Files.createDirectories(to.getParentFile().toPath());
            java.nio.file.Files.move(from.toPath(), to.toPath());
            String[] left = old.list();
            if (left != null && left.length == 0) old.delete();
        } catch (Exception ignored) { /* left in place: it is still looked for there */ }
    }

    /**
     * The chromedriver matching the bundled or system Chromium, for an AJAX
     * spider. Prefers the one shipped in {@code browser/}, then the system path.
     * Returns null if none is found (the AJAX crawl is then skipped).
     */
    public static String findDriver() {
        for (File root : productDirs()) {
            File[] cands = {
                new File(root, "browser/chromedriver"),
                new File(root, "browser/chromedriver.exe"),
                new File(root, "browser/chrome-linux/chromedriver"),
                new File(root, "browser/chrome-linux64/chromedriver"),
            };
            for (File f : cands) if (runnable(f)) return f.getAbsolutePath();
        }
        for (String c : new String[]{
                "/usr/bin/chromedriver", "/usr/local/bin/chromedriver", "/opt/homebrew/bin/chromedriver",
                "/snap/bin/chromium.chromedriver"}) {
            if (new File(c).canExecute()) return c;
        }
        try {
            Process p = new ProcessBuilder("which", "chromedriver").start();
            if (p.waitFor() == 0) {
                String out = new String(p.getInputStream().readAllBytes()).trim();
                if (!out.isEmpty() && new File(out).canExecute()) return out;
            }
        } catch (Exception ignored) {}
        return null;
    }

    /** Said by {@link #launch} when there is no browser at all; the caller then offers to fetch one. */
    public static final String NO_BROWSER = "No browser is installed yet.";

    /**
     * Where the browser is fetched to: {@code browser/} in the product folder
     * when that can be written, else {@code ~/.opensuite/bundled/browser} (a
     * packaged copy is read-only). Both are places {@link #findBinary} looks.
     */
    public static File installDir() {
        File home = new File(System.getProperty("user.home"));
        File old = new File(home, OLD_ROOT);
        for (File root : productDirs()) {
            if (root == null || !root.isDirectory() || root.equals(old)) continue;
            if (!new File(root, "dist").isDirectory() && !new File(root, "browser").isDirectory()) continue;
            // Never into a macOS app bundle: anything added there breaks its signature.
            if (root.canWrite() && !root.getPath().contains(".app/")) return new File(root, "browser");
        }
        return new File(fetchedRoot(home), "browser");
    }

    /** True if a Chromium-family browser can be found. */
    public static boolean available() { return findBinary() != null; }

    private static volatile Boolean sandboxWorks;

    /**
     * Whether the browser can start with its sandbox on this system, found by
     * starting it once without a window. Some Linux systems refuse the feature
     * the sandbox relies on, and the browser then ends as it starts.
     */
    public static boolean sandboxWorks() {
        Boolean known = sandboxWorks;
        if (known != null) return known;
        // Only Linux systems are known to refuse it; elsewhere the question is not asked.
        if (opensuite.core.Os.WINDOWS || opensuite.core.Os.MAC) return sandboxWorks = true;
        boolean works = true;
        String binary = findBinary();
        if (binary != null) {
            try {
                Process pr = new ProcessBuilder(binary, "--headless=new", "--disable-gpu",
                        "--dump-dom", "about:blank").redirectErrorStream(true).start();
                pr.getOutputStream().close();
                StringBuilder said = new StringBuilder();
                Thread reader = new Thread(() -> {
                    try (java.io.InputStream in = pr.getInputStream()) {
                        byte[] buf = new byte[4096];
                        for (int n; (n = in.read(buf)) > 0 && said.length() < 20000; ) {
                            synchronized (said) { said.append(new String(buf, 0, n, java.nio.charset.StandardCharsets.ISO_8859_1)); }
                        }
                    } catch (java.io.IOException ignore) { }
                }, "browser-sandbox-probe");
                reader.setDaemon(true);
                reader.start();
                if (!pr.waitFor(15, java.util.concurrent.TimeUnit.SECONDS)) pr.destroyForcibly();
                reader.join(2000);
                String text;
                synchronized (said) { text = said.toString(); }
                works = !refusesSandbox(text);
            } catch (Exception e) {
                works = true;   // could not tell; let the real start speak for itself
            }
        }
        sandboxWorks = works;
        return works;
    }

    /** Whether what a browser wrote as it ended says its sandbox was refused. */
    static boolean refusesSandbox(String said) {
        return said != null && (said.contains("No usable sandbox") || said.contains("setuid sandbox")
                || said.contains("namespace sandbox"));
    }

    public static String findBinary() {
        // Prefer the Chromium bundled with the product, so it works even when the
        // machine has no browser installed.
        File bundled = bundledBrowser();
        if (bundled != null) return bundled.getAbsolutePath();
        for (String c : systemBrowsers()) {
            if (runnable(new File(c))) return c;
        }
        if (opensuite.core.Os.WINDOWS) return null;   // no "which" there, and the places above are where it would be
        // Last resort: rely on PATH.
        for (String name : new String[]{"chromium", "chromium-browser", "google-chrome"}) {
            try {
                Process p = new ProcessBuilder("which", name).start();
                if (p.waitFor() == 0) {
                    String out = new String(p.getInputStream().readAllBytes()).trim();
                    if (!out.isEmpty() && new File(out).canExecute()) return out;
                }
            } catch (Exception ignored) {}
        }
        return null;
    }

    /**
     * Launch (or focus) the browser pointed at the proxy.
     *
     * @return null on success, or a human-readable error.
     */
    public static synchronized String launch(ProxyServer server, String startUrl) {
        return launch(server, startUrl, BrowserFlags.relaxesSecurity(server.settings()));
    }

    /**
     * Launch the browser, optionally with its own security enforcement relaxed
     * so that requests it would otherwise refuse to send still reach the proxy.
     * See {@link BrowserFlags} for exactly what that changes.
     */
    public static synchronized String launch(ProxyServer server, String startUrl,
                                             boolean relaxSecurity) {
        return launch(server, startUrl, relaxSecurity, null);
    }

    /**
     * Launch a concurrent browser instance targeting either an ephemeral throwaway profile
     * ({@code profileSlug == null} or blank, or legacy {@code browser.dataFolder} when
     * {@code browser.storeData=true}) or a named persistent profile under
     * {@code ~/.opensuite/browser-profiles/<slug>}.
     */
    public static synchronized String launch(ProxyServer server, String startUrl,
                                             boolean relaxSecurity, String profileSlug) {
        String binary = findBinary();
        if (binary == null) {
            return NO_BROWSER;
        }

        int port = runningPort(server);
        if (port < 0) {
            return "No proxy listener is running. Enable one on the proxy options tab first.";
        }

        String spki;
        try {
            spki = server.ca().spkiFingerprint();
        } catch (Exception e) {
            return "Could not read the CA fingerprint: " + e.getMessage();
        }

        opensuite.core.Settings settings = server.settings();
        final String slug = (profileSlug == null || profileSlug.isBlank()) ? null : profileSlug.trim();
        final boolean keep;
        final Path profile;
        try {
            if (slug != null) {
                keep = true;
                profile = BrowserProfiles.ensureProfileDir(slug);
                String busy = checkProfileAvailable(profile, slug);
                if (busy != null) return busy;
            } else {
                keep = BrowserFlags.storesData(settings);
                if (keep) {
                    profile = BrowserFlags.dataFolder(settings);
                    opensuite.core.PrivateFiles.ensureDirectory(profile);
                    String busy = checkProfileAvailable(profile, null);
                    if (busy != null) return busy;
                } else {
                    profile = opensuite.core.PrivateFiles.createTempDirectory("opensuite-browser");
                }
            }
        } catch (IllegalArgumentException | IOException e) {
            return "Could not prepare browser profile: " + e.getMessage();
        }
        clearCache(profile);
        final Path used = profile;

        ProxyServer.ProfileProxyEndpoint profileEndpoint = null;
        int launchPort = port;
        if (slug != null) {
            String highlight = BrowserProfiles.highlightOf(slug);
            try {
                BrowserProfileTheme.seedChromeAppearance(profile, slug, highlight);
            } catch (IOException e) {
                return "Could not prepare browser profile: " + e.getMessage();
            }
            try {
                profileEndpoint = server.openProfileEndpoint(slug, highlight);
                launchPort = profileEndpoint.port();
            } catch (Exception e) {
                return "Could not open proxy profile endpoint: " + e.getMessage();
            }
        }
        final ProxyServer.ProfileProxyEndpoint ownedEndpoint = profileEndpoint;

        List<String> cmd = buildCommand(binary, profile, launchPort, spki, settings, relaxSecurity, startUrl);
        if (!opensuite.core.Os.MAC && !opensuite.core.Os.WINDOWS) {
            BrowserDesktopEntry.install();
        }

        try {
            // What the browser says as it starts is kept, so that one which
            // gives up at once can be explained rather than vanish unremarked.
            final java.io.File said = opensuite.core.PrivateFiles.createTempFile("opensuite-browser", ".log").toFile();
            said.deleteOnExit();
            final long began = System.currentTimeMillis();
            final Process started = new ProcessBuilder(cmd)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(said)
                    .start();
            final TrackedBrowser entry = trackProfile(started, keep ? null : used, used, slug, ownedEndpoint);
            if (!opensuite.core.Os.MAC && !opensuite.core.Os.WINDOWS
                    && !"wayland".equalsIgnoreCase(System.getenv("XDG_SESSION_TYPE"))) {
                BrowserWindowIcon.watchWhile(EmbeddedBrowser::isRunning);
            }
            started.onExit().thenRun(() -> {
                tracked.remove(entry);
                if (ownedEndpoint != null) {
                    try { ownedEndpoint.close(); } catch (Exception ignored) {}
                }
                String why = null;
                if (System.currentTimeMillis() - began < EARLY_EXIT_MS) {
                    String text = "";
                    try { text = new String(Files.readAllBytes(said.toPath()), java.nio.charset.StandardCharsets.UTF_8); }
                    catch (IOException ignored) { }
                    why = startFailure(started.exitValue(), text);
                }
                said.delete();
                // A profile that is not stored goes when the browser does.
                if (!keep) deleteTree(used.toFile());
                if (why != null) onStartFailure.accept(why);
            });
            return null;
        } catch (Exception e) {
            if (ownedEndpoint != null) {
                try { ownedEndpoint.close(); } catch (Exception ignored) {}
            }
            if (!keep) deleteTree(used.toFile());
            return "Failed to launch the browser: " + e.getMessage();
        }
    }

    /** Builds the Chromium command line for the interactive proxy browser without automation/CDP flags. */
    static List<String> buildCommand(String binary, Path profile, int port, String spki,
                                     opensuite.core.Settings settings, boolean relaxSecurity, String startUrl) {
        List<String> cmd = new ArrayList<>();
        cmd.add(binary);
        cmd.add("--user-data-dir=" + profile);
        cmd.add("--proxy-server=http://127.0.0.1:" + port);
        // Do not send local addresses direct; everything goes through the proxy
        // except the loopback literal the browser needs for internal pages.
        cmd.add("--proxy-bypass-list=<-loopback>");
        cmd.add("--ignore-certificate-errors-spki-list=" + spki);
        cmd.add("--no-first-run");
        cmd.add("--no-default-browser-check");
        cmd.add("--disable-background-networking");
        cmd.add("--disable-sync");
        cmd.add("--disable-component-update");
        // Force all traffic over TCP through the proxy. Without this, Chromium
        // switches to QUIC/HTTP3 (UDP) for sites advertising Alt-Svc h3 and
        // bypasses the proxy entirely, so nothing is captured or intercepted.
        cmd.add("--disable-quic");
        cmd.addAll(BrowserFlags.forTesting(relaxSecurity));
        cmd.addAll(BrowserFlags.fromSettings(settings));
        if (opensuite.core.Os.MAC) {
            // Its own profile asks for no Keychain access, so no password prompt appears on first start.
            cmd.add("--use-mock-keychain");
        } else if (!opensuite.core.Os.WINDOWS) {
            // Its own window class, which the desktop maps to Axiom Suite's own icon
            // through BrowserDesktopEntry, so the testing browser is never
            // mistaken for the user's everyday one in the taskbar.
            cmd.add("--class=" + BrowserDesktopEntry.WM_CLASS);
            // Allow native Wayland GPU/WebGL compositing when running under Wayland,
            // falling back to X11 automatically on X11 sessions.
            cmd.add("--ozone-platform-hint=auto");
        }
        cmd.add("--new-window");
        cmd.add(startUrl == null || startUrl.isBlank() ? "http://axiom/" : startUrl);
        return cmd;
    }

    /** A browser that ends this soon after starting never came up. */
    private static final long EARLY_EXIT_MS = 8000;

    /** Told why the browser gave up as it started; by default, the user is shown it. */
    static volatile java.util.function.Consumer<String> onStartFailure = why ->
            javax.swing.SwingUtilities.invokeLater(() -> javax.swing.JOptionPane.showMessageDialog(
                    java.awt.KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow(),
                    why, "Open browser", javax.swing.JOptionPane.WARNING_MESSAGE));

    /**
     * Why a browser that ended straight after starting did so, from its exit
     * code and what it wrote; null when it ended without complaint (as it does
     * on handing the page to a window that is already open).
     */
    static String startFailure(int exitCode, String said) {
        if (exitCode == 0) return null;
        String text = said == null ? "" : said;
        if (refusesSandbox(text)) {
            return "Axiom Suite's browser could not start because the system does not permit its sandbox.\n"
                    + "Some Linux systems restrict the feature that the sandbox requires.\n\n"
                    + "To run the browser, enable \"Allow Axiom Suite's browser to run without a sandbox\"\n"
                    + "under Settings > Tools > Browser, or allow unprivileged user namespaces for it on this system.\n\n"
                    + "Without the sandbox, browsing hostile websites exposes the local host to greater risk.";
        }
        String first = "";
        for (String line : text.split("\n")) {
            String t = line.strip();
            if (!t.isEmpty() && !t.startsWith("#")) { first = t.length() > 300 ? t.substring(0, 300) : t; break; }
        }
        return "Axiom Suite's browser exited during startup (exit code " + exitCode + ")."
                + (first.isEmpty() ? "" : "\n\n" + first);
    }

    /** Remove cached responses so every navigation reaches the proxy. */
    static void clearCache(Path profile) {
        String[] dirs = {
            "Default/Cache", "Default/Code Cache", "Default/GPUCache",
            "Default/Service Worker/CacheStorage", "Cache", "GPUCache",
        };
        for (String d : dirs) deleteTree(profile.resolve(d).toFile());
    }

    static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        File[] kids = f.listFiles();
        if (kids != null && !Files.isSymbolicLink(f.toPath())) {
            for (File k : kids) deleteTree(k);
        }
        f.delete();
    }

    /** The port of the first running listener, or -1. */
    private static int runningPort(ProxyServer server) {
        for (ProxyListener l : server.listeners()) {
            if (l.running) return l.port;
        }
        return -1;
    }

    public static boolean isRunning() {
        for (TrackedBrowser t : tracked) {
            if (t.process() != null && t.process().isAlive()) return true;
        }
        return false;
    }

    /** Returns true if a tracked instance for {@code profileSlug} is currently running. */
    public static boolean isProfileRunning(String profileSlug) {
        if (profileSlug == null || profileSlug.isBlank()) return false;
        for (TrackedBrowser t : tracked) {
            if (profileSlug.equals(t.profileSlug()) && t.process() != null && t.process().isAlive()) {
                return true;
            }
        }
        return false;
    }

    /** Returns the set of named profile slugs with currently alive browser processes. */
    public static Set<String> runningProfileSlugs() {
        Set<String> out = new LinkedHashSet<>();
        for (TrackedBrowser t : tracked) {
            if (t.profileSlug() != null && !t.profileSlug().isBlank()
                    && t.process() != null && t.process().isAlive()) {
                out.add(t.profileSlug());
            }
        }
        return out;
    }

    /**
     * Checks whether {@code profileDir} is safe to launch or clean right now.
     * Returns an error message when an active tracked process or live Chromium
     * singleton lock holds the profile, or {@code null} when available.
     */
    static String checkProfileAvailable(Path profileDir, String profileSlug) {
        if (profileDir == null) return null;
        Path norm = profileDir.toAbsolutePath().normalize();
        boolean active = false;
        for (TrackedBrowser t : tracked) {
            if (t.process() != null && t.process().isAlive()
                    && t.profileDir() != null
                    && t.profileDir().toAbsolutePath().normalize().equals(norm)) {
                active = true;
                break;
            }
        }
        if (!active && hasLiveProfileLock(norm)) {
            active = true;
        }
        if (!active) return null;
        return "Browser profile"
                + (profileSlug != null && !profileSlug.isBlank() ? " '" + profileSlug + "'" : "")
                + " is already open. Close its window before relaunching, or choose a different profile.";
    }

    /** Checks Chromium's POSIX {@code SingletonLock} symlink or Windows {@code lockfile}. */
    static boolean hasLiveProfileLock(Path profileDir) {
        if (profileDir == null || !Files.isDirectory(profileDir, LinkOption.NOFOLLOW_LINKS)) return false;
        if (!opensuite.core.Os.WINDOWS) {
            Path lock = profileDir.resolve("SingletonLock");
            if (!Files.isSymbolicLink(lock)) return false;
            try {
                String target = Files.readSymbolicLink(lock).toString();
                int dash = target.lastIndexOf('-');
                if (dash < 0 || dash + 1 >= target.length()) return false;
                long pid = Long.parseLong(target.substring(dash + 1).trim());
                if (pid <= 0) return false;
                return ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false);
            } catch (Exception e) {
                return false;
            }
        }
        Path winLock = profileDir.resolve("lockfile");
        if (!Files.isRegularFile(winLock, LinkOption.NOFOLLOW_LINKS)) return false;
        try (FileChannel ch = FileChannel.open(winLock, StandardOpenOption.WRITE);
             FileLock fl = ch.tryLock()) {
            return fl == null;
        } catch (OverlappingFileLockException e) {
            return true;
        } catch (IOException e) {
            return true;
        }
    }

    /** Note a running browser and its throwaway profile to remove when closed (null when kept). */
    static void track(Process browser, Path profile) {
        if (browser == null && profile == null) {
            tracked.clear();
            return;
        }
        if (browser != null) {
            tracked.add(new TrackedBrowser(browser, profile, profile, null, null));
        }
    }

    static TrackedBrowser trackProfile(Process browser, Path throwawayDir, Path profileDir,
                                       String profileSlug, ProxyServer.ProfileProxyEndpoint endpoint) {
        TrackedBrowser entry = new TrackedBrowser(browser, throwawayDir, profileDir, profileSlug, endpoint);
        tracked.add(entry);
        return entry;
    }

    /**
     * Close all running testing browsers as the suite exits. Left running they would point
     * at a proxy that is gone, endpoints would stay bound, and throwaway profiles would be
     * left on disk since exit callbacks do not run once the JVM has ended.
     */
    public static void shutdown() {
        List<TrackedBrowser> snapshot = new ArrayList<>(tracked);
        tracked.clear();
        for (TrackedBrowser t : snapshot) {
            Process p = t.process();
            if (p != null && p.isAlive()) {
                p.descendants().forEach(ProcessHandle::destroy);
                p.destroy();
                try {
                    if (!p.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly();
                } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
            if (t.endpoint() != null) {
                try { t.endpoint().close(); } catch (Exception ignored) {}
            }
            Path dir = t.throwawayDir();
            if (dir != null) deleteTree(dir.toFile());
        }
    }
}
