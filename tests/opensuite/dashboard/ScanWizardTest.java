package opensuite.dashboard;

import opensuite.core.SuiteContext;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

/** Live task controls, API import and saved legacy configuration compatibility. */
public final class ScanWizardTest {
    public void run() {
        Harness.suite("live task settings");

        Harness.test("an OpenAPI file with a client credentials scheme is read for it, and the entry makes a token scan", () -> {
            ApiDefinitionPanel p = new ApiDefinitionPanel();
            p.parse("{\"openapi\":\"3.0.0\",\"paths\":{\"/a\":{\"get\":{}}},\"components\":{\"securitySchemes\":{\"o\":{\"type\":\"oauth2\","
                    + "\"flows\":{\"clientCredentials\":{\"tokenUrl\":\"https://auth.test/token\",\"scopes\":{\"read\":\"r\"}}}}}}}", "api.json");
            Expect.isNull(p.scanAuth(), "the definition only seeds the entry: no secret, no token auth");
            p.setOAuth2(new OAuth2Dialog.Entry("https://auth.test/token", "id", "secret", "read"));
            opensuite.engine.ScanAuth a = p.scanAuth();
            Expect.notNull(a, "token auth");
            Expect.equal(a.mode, opensuite.engine.ScanAuth.Mode.TOKEN, "mode");
            Expect.isFalse(a.describe().contains("secret"), "secret not shown");
            p.setOAuth2(new OAuth2Dialog.Entry("https://auth.test/token", "id", "", ""));
            Expect.isNull(p.scanAuth(), "an entry without a secret makes no token scan");
        });

        Harness.test("only an http address is warned about", () -> {
            Expect.isTrue(OAuth2Dialog.plainHttp(" HTTP://auth.test/token"), "http");
            Expect.isFalse(OAuth2Dialog.plainHttp("https://auth.test/token"), "https");
            Expect.isFalse(OAuth2Dialog.plainHttp(""), "empty");
        });

        Harness.test("scopes are split on spaces and commas", () -> {
            Expect.equal(new OAuth2Dialog.Entry("u", "i", "s", " read, write  admin ").scopeList(), java.util.List.of("read", "write", "admin"), "scopes");
            Expect.equal(new OAuth2Dialog.Entry("u", "i", "s", "").scopeList(), java.util.List.of(), "none");
        });

        Harness.test("a scan puts its own site in scope and not the host's other ports", () -> {
            opensuite.core.Scope s = new opensuite.core.Scope();
            s.includeSite(opensuite.core.HttpService.parse("http://127.0.0.1:3000/"));
            Expect.equal(s.include().size(), 1, "one rule");
            Expect.equal(s.include().get(0).prefix, "http://127.0.0.1:3000", "the site as scanned");
            Expect.isTrue(s.isInScope(opensuite.core.HttpService.parse("http://127.0.0.1:3000/"), "/rest/x"), "the site");
            Expect.isFalse(s.isInScope(opensuite.core.HttpService.parse("http://127.0.0.1:4200/"), "/"), "another port of the host");
            Expect.isFalse(s.isInScope(opensuite.core.HttpService.parse("http://127.0.0.1/"), "/"), "the host's usual port");
            s.includeSite(opensuite.core.HttpService.parse("http://127.0.0.1:3000/"));
            Expect.equal(s.include().size(), 1, "not added twice");

            opensuite.core.Scope usual = new opensuite.core.Scope();
            usual.includeSite(opensuite.core.HttpService.parse("http://shop.test/"));
            Expect.isTrue(usual.isInScope(opensuite.core.HttpService.parse("https://shop.test/"), "/"), "http redirecting to https stays in scope");
            Expect.isTrue(usual.isInScope(opensuite.core.HttpService.parse("http://shop.test/"), "/"), "as does http");
            Expect.isFalse(usual.isInScope(opensuite.core.HttpService.parse("https://shop.test:8443/"), "/"), "but no other port");
            Expect.isFalse(usual.isInScope(opensuite.core.HttpService.parse("https://api.shop.test/"), "/"), "and no other host");
        });


        Harness.test("live audit shows the registered native profile and handles unavailable engines", () -> {
            SuiteContext ctx = new SuiteContext();
            Expect.isTrue(LiveTaskDialog.profileSummary(ctx).contains("unavailable"), "no external fallback");
            try (var engine = new opensuite.analysis.PassiveEngine(ctx, new opensuite.analysis.api.PassiveRuleRegistry())) {
                ctx.setPassiveEngine(engine);
                engine.registry().register(new opensuite.analysis.OriginFixture());
                engine.registry().setEnabled(opensuite.analysis.OriginFixture.RULE_ID, true);
                Expect.isTrue(LiveTaskDialog.profileSummary(ctx).contains("1 of 1"), "registry count");
                engine.registry().setEnabled(opensuite.analysis.OriginFixture.RULE_ID, false);
                Expect.isTrue(LiveTaskDialog.profileSummary(ctx).contains("0 of 1"), "updated count");
            }
        });
        Harness.test("live crawl keeps site map preferences", () -> {
            Expect.isTrue(new PassiveCrawlPanel().passiveCrawlSummary().contains("links"), "default summary");
        });
        Harness.test("legacy skip definitions retain their original interpretation", () -> {
            opensuite.engine.ScanConfig.Skip is = new opensuite.engine.ScanConfig.Skip("Cookie", "Is", "asp.net_sessionid", false);
            Expect.equal(is.typeId(), 4, "a cookie");
            Expect.isTrue(java.util.regex.Pattern.matches(is.regex(), "ASP.NET_SessionId"), "a plain name matches whatever its case");
            Expect.isTrue(!java.util.regex.Pattern.matches(is.regex(), "aspXnet_sessionid"), "and its dot is a dot");
            opensuite.engine.ScanConfig.Skip re = new opensuite.engine.ScanConfig.Skip("XML attribute", "Matches regex", "xmlns.*", true);
            Expect.equal(re.typeId(), -1, "an XML attribute is matched anywhere");
            Expect.isTrue(java.util.regex.Pattern.matches(re.regex(), "xmlns:soap"), "an expression matches");

        });
    }

}
