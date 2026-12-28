package opensuite.analysis;

import opensuite.analysis.api.Finding;
import opensuite.analysis.api.PassiveContext;
import opensuite.analysis.api.PassiveRuleRegistry;
import opensuite.analysis.api.ProvenanceSource;
import opensuite.analysis.rules.recon.CachePoisoningRadarRule;
import opensuite.analysis.rules.recon.CoreReconRulePack;
import opensuite.analysis.rules.recon.JsAttackSurfaceRule;
import opensuite.analysis.rules.recon.JwtWeaknessLeadRule;
import opensuite.analysis.rules.recon.OAuthFlowLeadRule;
import opensuite.analysis.rules.recon.PassiveReflectionLeadRule;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Unit and integration tests for Phase 3A core passive recon analyzers.
 */
public final class CoreReconAnalyzersTest {

    public void run() {
        Harness.suite("core passive recon analyzers (Phase 3A)");

        Harness.test("CoreReconRulePack registers 5 rules enabled by default in Pentest profile", () -> {
            var rules = CoreReconRulePack.rules();
            Expect.equal(rules.size(), 5, "5 core recon rules");
            for (var r : rules) {
                boolean inventory = r instanceof JsAttackSurfaceRule || r instanceof PassiveReflectionLeadRule;
                Expect.equal(r.kind(), inventory ? "INVENTORY" : "LEAD", r.id() + " default kind");
                Expect.isTrue(r.enabledByDefault(), r.id() + " enabled by default");
            }
        });

        Harness.test("JwtWeaknessLeadRule detects jku/kid/missing-exp/authz-claims and redacts payload/values", () -> {
            JwtWeaknessLeadRule rule = new JwtWeaknessLeadRule();
            String hdr = b64("{\"alg\":\"RS256\",\"jku\":\"https://evil.invalid/jwks\",\"kid\":\"key-1\"}");
            String pay = b64("{\"sub\":\"u1\",\"role\":\"supersecretrolevalue\",\"isAdmin\":true}");
            String jwt = hdr + "." + pay + ".RawSignatureShouldNeverLeak";

            PassiveContext ctx = pctx(1L, "api.example", 443, true,
                    "GET /me HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: auth=" + jwt
                            + "; Path=/\r\n\r\n{\"token\":\"" + jwt + "\"}");
            List<Finding> findings = rule.analyze(ctx);
            Expect.equal(findings.size(), 1, "one summary per token");
            for (Finding f : findings) {
                for (String fact : List.of("jku", "kid", "exp", "authorization-related claims"))
                    Expect.isTrue(f.detail().contains(fact), "includes " + fact);
                Expect.isFalse(f.evidence().snippet().contains(pay), "snippet redacts payload");
                Expect.isFalse(f.evidence().snippet().contains("RawSignatureShouldNeverLeak"), "snippet redacts signature");
                Expect.isFalse(f.detail().contains("supersecretrolevalue"), "detail redacts claim values");
            }

            // Clean JWT with exp and no risky header or role claims produces 0 findings
            String cleanHdr = b64("{\"alg\":\"RS256\",\"typ\":\"JWT\"}");
            String cleanPay = b64("{\"sub\":\"u1\",\"exp\":1900000000}");
            String cleanJwt = cleanHdr + "." + cleanPay + ".sig";
            PassiveContext cleanCtx = pctx(2L, "api.example", 443, true,
                    "GET /me HTTP/1.1\r\nHost: api.example\r\nAuthorization: Bearer " + cleanJwt + "\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            Expect.equal(rule.analyze(cleanCtx).size(), 0, "clean JWT emits 0 leads");
        });

        Harness.test("JsAttackSurfaceRule detects source maps, unsafe postMessage, DOM sinks, and cloud URLs", () -> {
            JsAttackSurfaceRule rule = new JsAttackSurfaceRule();
            String js = "window.addEventListener('message', function(e) { console.log(e.data); });\n"
                    + "const x = location.hash; document.body.innerHTML = x;\n"
                    + "const bucket = 'https://my-prod-data.s3.amazonaws.com/backups';\n"
                    + "//# sourceMappingURL=bundle.js.map\n";
            PassiveContext ctx = pctx(10L, "app.example", 443, true,
                    "GET /app.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + js);
            List<Finding> findings = rule.analyze(ctx);
            Set<String> titles = findings.stream().map(Finding::title).collect(Collectors.toSet());
            Expect.equal(titles.size(), 4, "all 4 JS signals detected: " + titles);

            // Safe postMessage listener with event.origin check is ignored
            String safeJs = "window.addEventListener('message', function(e) { if (e.origin !== 'https://ok.example') return; doWork(e.data); });\n";
            PassiveContext safeCtx = pctx(11L, "app.example", 443, true,
                    "GET /safe.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + safeJs);
            Expect.equal(rule.analyze(safeCtx).size(), 0, "safe postMessage ignored");

            // WebSocket / socket message listeners must not trigger postMessage false positives
            String wsJs = "this.ws.onmessage = a => this.onData(a.data);\n"
                    + "socket.addEventListener('message', function(ev) { handle(ev.data); });\n";
            PassiveContext wsCtx = pctx(115L, "app.example", 443, true,
                    "GET /ws.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + wsJs);
            Expect.equal(rule.analyze(wsCtx).size(), 0, "WebSocket/socket message handlers ignored");

            // window.onmessage and bare addEventListener('message') still trigger
            String winOnMsgJs = "window.onmessage = function(e) { eval(e.data); };\n";
            PassiveContext winOnMsgCtx = pctx(116L, "app.example", 443, true,
                    "GET /win.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + winOnMsgJs);
            Expect.isTrue(rule.analyze(winOnMsgCtx).stream()
                    .anyMatch(f -> f.title().contains("postMessage")), "window.onmessage still flagged");

            String bareListenerJs = "addEventListener('message', function(e) { console.log(e.data); });\n";
            PassiveContext bareCtx = pctx(117L, "app.example", 443, true,
                    "GET /bare.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" + bareListenerJs);
            Expect.isTrue(rule.analyze(bareCtx).stream()
                    .anyMatch(f -> f.title().contains("postMessage")), "bare addEventListener('message') still flagged");

            // SourceMap response header detected even with empty body
            PassiveContext hdrCtx = pctx(12L, "app.example", 443, true,
                    "GET /main.js HTTP/1.1\r\nHost: app.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nSourceMap: /main.js.map\r\n\r\n");
            Expect.equal(rule.analyze(hdrCtx).size(), 1, "SourceMap header detected");
        });

        Harness.test("PassiveReflectionLeadRule detects HTML/header reflections, populates param, skips JSON echoes", () -> {
            PassiveReflectionLeadRule rule = new PassiveReflectionLeadRule();
            // HTML body reflection
            PassiveContext htmlCtx = pctx(20L, "web.example", 443, true,
                    "GET /search?query=AxiomProbeValue&flag=true&id=12345 HTTP/1.1\r\nHost: web.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>Results for AxiomProbeValue (12345, true)</p>");
            List<Finding> htmlF = rule.analyze(htmlCtx);
            Expect.equal(htmlF.size(), 1, "only non-trivial query param flagged");

            // JSON API echo ignored
            PassiveContext jsonCtx = pctx(21L, "api.example", 443, true,
                    "GET /api/search?query=AxiomProbeValue HTTP/1.1\r\nHost: api.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"q\":\"AxiomProbeValue\"}");
            Expect.equal(rule.analyze(jsonCtx).size(), 0, "JSON API echo ignored");

            // Header reflection in Location
            PassiveContext hdrCtx = pctx(22L, "web.example", 443, true,
                    "GET /r?dest=https://target.invalid/ok HTTP/1.1\r\nHost: web.example\r\n\r\n",
                    "HTTP/1.1 302 Found\r\nLocation: https://target.invalid/ok\r\n\r\n");
            Expect.equal(rule.analyze(hdrCtx).size(), 1, "Location reflection detected");
        });

        Harness.test("OAuthFlowLeadRule detects implicit, missing state, missing PKCE and skips URL tokens", () -> {
            OAuthFlowLeadRule rule = new OAuthFlowLeadRule();
            PassiveContext badCtx = pctx(30L, "sso.example", 443, true,
                    "GET /oauth/authorize?client_id=web&redirect_uri=https://app.example/cb&response_type=code+token&access_token=abc12345 HTTP/1.1\r\nHost: sso.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> badF = rule.analyze(badCtx);
            Set<String> titles = badF.stream().map(Finding::title).collect(Collectors.toSet());
            Expect.equal(titles.size(), 3, "implicit + missing state + missing PKCE: " + titles);

            // Clean OAuth flow with state and PKCE emits only inventory
            PassiveContext cleanCtx = pctx(31L, "sso.example", 443, true,
                    "GET /oauth/authorize?client_id=web&redirect_uri=https://app.example/cb&response_type=code&state=xyz&code_challenge=abc HTTP/1.1\r\nHost: sso.example\r\n\r\n",
                    "HTTP/1.1 200 OK\r\n\r\n");
            List<Finding> cleanF = rule.analyze(cleanCtx);
            Expect.equal(cleanF.size(), 1, "clean flow emits only redirect_uri inventory");
            Expect.equal(cleanF.get(0).effectiveKind(rule.kind()), "INVENTORY", "ordinary redirect");
        });

        Harness.test("CachePoisoningRadarRule detects cache deception and unkeyed headers while honoring Vary and private", () -> {
            CachePoisoningRadarRule rule = new CachePoisoningRadarRule();

            // Cache deception + unkeyed X-Forwarded-Host
            PassiveContext hitCtx = pctx(40L, "app.example", 443, true,
                    "GET /account HTTP/1.1\r\nHost: app.example\r\nCookie: sessionid=secret\r\nX-Forwarded-Host: evil.invalid\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Cache: HIT\r\n\r\n<a href='https://evil.invalid/home'>home</a>");
            List<Finding> hitF = rule.analyze(hitCtx);
            Expect.equal(hitF.size(), 2, "deception + unkeyed poisoning leads");

            // Private cache + Vary: X-Forwarded-Host suppresses both
            PassiveContext safeCtx = pctx(41L, "app.example", 443, true,
                    "GET /account HTTP/1.1\r\nHost: app.example\r\nCookie: sessionid=secret\r\nX-Forwarded-Host: evil.invalid\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Cache: HIT\r\nCache-Control: private, no-store\r\nVary: X-Forwarded-Host\r\n\r\n<a href='https://evil.invalid/home'>home</a>");
            Expect.equal(rule.analyze(safeCtx).size(), 0, "private + Vary suppresses leads");
        });

        Harness.test("PassiveEngine runs Phase 3A rules under Pentest profile and populates Insertion point", () -> {
            SuiteContext ctx = new SuiteContext();
            try {
                PassiveRuleRegistry reg = DefaultPassiveRules.createDefaultRegistry();
                reg.bindSettings(ctx.settings());
                try (PassiveEngine engine = new PassiveEngine(ctx, reg)) {
                    LogEntry e = new LogEntry("proxy", new HttpService("web.example", 443, true),
                            new HttpMessage(Bytes.bytes("GET /search?query=PentestSignal99 HTTP/1.1\r\nHost: web.example\r\n\r\n")));
                    e.setResponse(new HttpMessage(Bytes.bytes(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<div>PentestSignal99</div>")));
                    ctx.store().add(e);
                    Expect.isTrue(engine.awaitIdle(5000), "engine idle");
                    Issue refl = ctx.issues().stream()
                            .filter(i -> PassiveReflectionLeadRule.RULE_ID.equals(i.ruleId()))
                            .findFirst().orElse(null);
                    Expect.notNull(refl, "reflection lead emitted in Pentest profile");
                    Expect.equal(refl.kind(), "INVENTORY", "reflection is inventory");
                    Expect.equal(refl.param(), "query", "Insertion point populated with parameter name");
                } catch (InterruptedException ex) {
                    throw new AssertionError(ex);
                }
            } finally {
                ctx.settings().remove(PassiveProfile.SETTING_PROFILE);
                ctx.settings().remove(PassiveProfile.SETTING_DISABLED_RULES);
                ctx.settings().remove(PassiveProfile.SETTING_ENABLED_RULES);
            }
        });
    }

    private static PassiveContext pctx(long id, String host, int port, boolean secure, String req, String resp) {
        return PassiveContext.of(id, ProvenanceSource.PROXY, host, port, secure, true,
                Bytes.bytes(req), resp == null ? new byte[0] : Bytes.bytes(resp));
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}
