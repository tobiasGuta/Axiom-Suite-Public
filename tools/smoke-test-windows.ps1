# End-to-end check of a built Axiom Suite on Windows, as the Windows app workflow
# runs it: the app starts with a new project, the proxy carries HTTP and HTTPS,
# history is available and automatic scan jobs are unavailable.
#
# It turns on the REST API (loopback, no key) in this user's settings, so it is
# meant for a throwaway machine such as a CI runner. Usage:
#   powershell -ExecutionPolicy Bypass -File tools\smoke-test-windows.ps1 [path\to\package.zip | path\to\AxiomSuite]
param([string]$App = (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\windows\AxiomSuite'))
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$App = (Resolve-Path $App).Path
$Work = Join-Path ([IO.Path]::GetTempPath()) ("opensuite-smoke-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $Work | Out-Null
if ($App.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
    $installed = Join-Path $Work 'Installed Apps'
    Expand-Archive -LiteralPath $App -DestinationPath $installed
    $App = Join-Path $installed 'AxiomSuite'
}
$Java = Join-Path $App 'runtime\bin\java.exe'
$target = $null

function Ok($what) { Write-Host "ok   $what" }
# Everything running from the app's folder, apart from this test's own target (it borrows the app's Java).
function Ours { Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($App, [StringComparison]::OrdinalIgnoreCase) -and (-not $target -or $_.ProcessId -ne $target.Id) } }
function Cleanup {
    Ours | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    if ($target -and -not $target.HasExited) { Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 1
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
}
function Fail($what) {
    Write-Host "FAIL: $what"
    if (Test-Path "$Work\app.log") { Write-Host "--- the app's own output"; Get-Content "$Work\app.log" -ErrorAction SilentlyContinue }
    if (Test-Path "$Work\target.log") { Write-Host "--- requests the target received"; Get-Content "$Work\target.log" -ErrorAction SilentlyContinue | Sort-Object -Unique | Select-Object -First 40 }
    Write-Host "--- listening ports"; netstat -ano | Select-String LISTENING | Out-Host
    Cleanup
    exit 1
}
function Code([string[]]$a) { $c = & curl.exe -s -o NUL -w '%{http_code}' @a 2>$null; if ($c) { $c } else { '000' } }

if (-not (Test-Path "$App\AxiomSuite.exe")) { Write-Host "FAIL: no app at $App"; exit 1 }
if (-not (Test-Path "$App\app\browser\chrome-win\chrome.exe")) { Fail 'the bundled browser is missing' }
if (-not ((& "$App\app\browser\chromedriver.exe" --version) -match 'ChromeDriver')) { Fail 'the bundled driver does not run' }
Ok 'bundled browser and driver are there'

# A target with a reflected parameter and a link only JavaScript creates.
Set-Content -Encoding ascii "$Work\Target.java" @'
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
public class Target { public static void main(String[] a) throws Exception {
    Path log = Path.of(a[0]);
    HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 8765), 0);
    s.createContext("/", x -> {
        String path = x.getRequestURI().getPath(), q = "";
        String raw = x.getRequestURI().getQuery();
        if (raw != null) for (String p : raw.split("&")) if (p.startsWith("q=")) q = p.substring(2);
        String agent = x.getRequestHeaders().getFirst("User-Agent");
        Files.writeString(log, path + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        // The crawl browser's own visits, in order and timed, so a failed crawl shows how far it got.
        if (agent != null && agent.contains("Chrome")) Files.writeString(log.resolveSibling("browser.log"),
                java.time.LocalTime.now() + " " + path + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        String body; int code = 200;
        if (path.equals("/")) body = "<html><body><a href=\"/search?q=hello\">search</a><div id=\"x\"></div>"
                + "<script>var a=document.createElement(\"a\");a.href=\"/js-only-page\";a.textContent=\"js\";"
                + "document.getElementById(\"x\").appendChild(a);</script></body></html>";
        else if (path.equals("/search")) body = "<html><body>Results for: " + q + "</body></html>";
        else if (path.equals("/js-only-page")) body = "<html><body>reached by script</body></html>";
        else { body = ""; code = 404; }
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", "text/html");
        x.sendResponseHeaders(code, b.length == 0 ? -1 : b.length);
        if (b.length > 0) x.getResponseBody().write(b);
        x.close();
    });
    s.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
    s.start();
} }
'@
$target = Start-Process -PassThru -WindowStyle Hidden $Java -ArgumentList "`"$Work\Target.java`"", "`"$Work\target.log`""
$up = $false
foreach ($i in 1..60) { if ((Code @('http://127.0.0.1:8765/')) -eq '200') { $up = $true; break }; Start-Sleep -Seconds 1 }
if (-not $up) { Fail 'the test target did not start' }

Set-Content -Encoding ascii "$Work\Prefs.java" @'
public class Prefs { public static void main(String[] a) throws Exception {
    var p = java.util.prefs.Preferences.userRoot().node("opensuite.v1");
    p.put("rest.running", "true"); p.put("rest.noKey", "true"); p.flush(); } }
'@
& $Java "$Work\Prefs.java"

# A project on the command line skips the startup dialog.
Start-Process "$App\AxiomSuite.exe" -ArgumentList "`"$Work\smoke.osuite`"" -RedirectStandardOutput "$Work\app.log" -RedirectStandardError "$Work\app.err"
$Rest = 'http://127.0.0.1:1337/v0.1'
$up = $false
foreach ($i in 1..90) { if ((Code @("$Rest/")) -eq '200') { $up = $true; break }; Start-Sleep -Seconds 2 }
if (-not $up) { Fail 'the app did not start its REST API' }
Ok 'app started'

# The REST API answers before the window is built, and the proxy listener
# starts with the window, so wait for it rather than assume it is there.
$via = '000'
foreach ($i in 1..60) { $via = Code @('-x', 'http://127.0.0.1:8080', 'http://127.0.0.1:8765/'); if ($via -eq '200') { break }; Start-Sleep -Seconds 1 }
if ($via -ne '200') { Fail "HTTP through the proxy (last answer: $via)" }
Ok 'HTTP through the proxy'

& curl.exe -fs -x http://127.0.0.1:8080 http://opensuite/cert/der -o "$Work\ca.der"
& certutil.exe -encode "$Work\ca.der" "$Work\ca.pem" | Out-Null
# Windows' own curl looks up revocation for every certificate; the proxy's are local, with nowhere to ask.
if ((Code @('--ssl-no-revoke', '--cacert', "$Work\ca.pem", '-x', 'http://127.0.0.1:8080', 'https://example.com/')) -ne '200') { Fail 'HTTPS through the proxy, trusting its CA' }
Ok 'HTTPS through the proxy, trusting its CA'
# Allow time for the REST history to show the exchange. Never resend the HTTPS request.
$recorded = $false
foreach ($attempt in 1..20) {
    $history = & curl.exe -fs --max-time 2 "$Rest/history?limit=50"
    if ($LASTEXITCODE -eq 0 -and $history -match 'https://example\.com/') {
        $recorded = $true
        Write-Host "HTTPS history visible on attempt $attempt"
        break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $recorded) { Fail 'history holds the HTTPS request' }
Ok 'history holds the requests'

Set-Content -Encoding ascii "$Work\scan.json" '{"urls":["http://127.0.0.1:8765/"]}'
if ((Code @('-X', 'POST', "$Rest/scan", '-d', "@$Work\scan.json")) -ne '503') { Fail 'unexpected automated scan response' }
Ok 'automatic scans unavailable'
Get-Process AxiomSuite -ErrorAction SilentlyContinue | Stop-Process -Force
$left = $null
foreach ($i in 1..30) { $left = Ours; if (-not $left) { break }; Start-Sleep -Seconds 1 }
if ($left) { $left | Select-Object ProcessId, Name, CommandLine | Format-List | Out-Host; Fail 'processes outlived the app' }
Ok 'browsers ended with the app'
Cleanup
Write-Host 'smoke test passed'
