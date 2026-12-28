package opensuite.analysis.rules.headers;

import opensuite.analysis.api.PassiveRule;

import java.util.List;

/**
 * Rule pack providing HTTP security header and cookie passive analysis rules (Milestone 3b).
 */
public final class HeaderAndCookieRulePack {

    private HeaderAndCookieRulePack() {}

    /** Return all passive rules belonging to the Header &amp; Cookie pack. */
    public static List<PassiveRule> rules() {
        return List.of(
                new ContentSecurityPolicyRule(),
                new CookieSecurityAttributesRule()
        );
    }
}
