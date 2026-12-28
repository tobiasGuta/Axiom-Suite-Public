package opensuite.analysis.api;

import java.util.List;
import java.util.Locale;

/** Interpret directive names across fields, ignoring commas and words in quoted arguments. */
public record CacheDirectives(boolean restricted, boolean shared) {
    public static CacheDirectives parse(List<String> fields) {
        boolean restricted = false, shared = false;
        for (String field : fields) {
            boolean quoted = false;
            int start = 0;
            for (int i = 0; i <= field.length(); i++) {
                char c = i == field.length() ? ',' : field.charAt(i);
                if (quoted && c == '\\') { i++; continue; }
                if (c == '"') quoted = !quoted;
                if (quoted || c != ',') continue;
                int eq = field.indexOf('=', start, i);
                String key = field.substring(start, eq < 0 ? i : eq).trim().toLowerCase(Locale.ROOT);
                switch (key) {
                    case "private", "no-store" -> restricted = true;
                    case "public", "s-maxage", "must-revalidate" -> shared = true;
                }
                start = i + 1;
            }
        }
        return new CacheDirectives(restricted, shared);
    }
}
