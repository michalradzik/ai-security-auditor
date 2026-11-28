package com.aisecaudit.security;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks hardcoded secret values in scanned code before it is stored or sent to the AI model.
 * <p>
 * The finding still shows that a secret is hardcoded (and where), but the value itself never
 * reaches the database, the API response or a third-party LLM. Only characters on a line are
 * replaced, never line breaks, so line numbers in the report stay correct.
 */
public final class SecretMasker {

    static final String MASK = "****";

    /** {@code password = "value"}, {@code apiKey: 'value'}, {@code DB_PASSWORD="value"} ... */
    private static final Pattern QUOTED_ASSIGNMENT = Pattern.compile(
            "(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"
                    + "[\\w.-]*[\"']?\\s*[:=]\\s*[\"'])(?!\\$\\{)([^\"'\\s]{4,})([\"'])");

    /**
     * {@code password=value} in .properties / .env, {@code secret: value} in YAML.
     * A method call ({@code apiKey = loadKey();}) is code, not a secret, so it is left alone.
     */
    private static final Pattern UNQUOTED_ASSIGNMENT = Pattern.compile(
            "(?im)^(\\s*[\\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\\w.-]*\\s*[:=]\\s*)"
                    + "(?![\"'$])([^\\s\"'#;()]{4,})(;?)\\s*$");

    /** Well-known key formats that are secret wherever they appear. */
    private static final List<Pattern> KNOWN_KEYS = List.of(
            Pattern.compile("\\b((?:AKIA|ASIA))[0-9A-Z]{16}\\b"),          // AWS access key id
            Pattern.compile("\\b(gh[pousr]_)[A-Za-z0-9]{36,}\\b"),         // GitHub token
            Pattern.compile("\\b(sk-ant-)[A-Za-z0-9_-]{20,}"),             // Anthropic key
            Pattern.compile("\\b(sk-)(?!ant-)[A-Za-z0-9_-]{20,}"),         // OpenAI-style key
            Pattern.compile("\\b((?:sk|rk)_live_)[0-9a-zA-Z]{20,}"),       // Stripe live key
            Pattern.compile("\\b(xox[abposr]-)[A-Za-z0-9-]{10,}"),         // Slack token
            Pattern.compile("\\b(AIza)[0-9A-Za-z_-]{35}"),                  // Google API key
            Pattern.compile("\\b(eyJ)[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}")); // JWT

    /** {@code jdbc:postgresql://app:secret@db:5432}, {@code mongodb://user:pass@host}: only the password goes. */
    private static final Pattern URL_PASSWORD = Pattern.compile(
            "([a-z][a-z0-9+.-]*://[^:/@\\s\"']+:)([^@\\s/\"']{3,})(@)");

    private static final Pattern PRIVATE_KEY_BLOCK = Pattern.compile(
            "(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----)", Pattern.DOTALL);

    private SecretMasker() {
    }

    public static String mask(String code) {
        if (code == null || code.isEmpty()) {
            return code;
        }
        String result = maskValues(QUOTED_ASSIGNMENT, code);
        result = maskValues(UNQUOTED_ASSIGNMENT, result);
        result = URL_PASSWORD.matcher(result).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK + m.group(3)));
        for (Pattern key : KNOWN_KEYS) {
            result = key.matcher(result).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + MASK));
        }
        return PRIVATE_KEY_BLOCK.matcher(result).replaceAll(m -> Matcher.quoteReplacement(
                m.group(1) + m.group(2).replaceAll("[^\\r\\n]+", MASK) + m.group(3)));
    }

    /** Keeps the first two characters so the reader still sees a literal was there. */
    private static String maskValues(Pattern pattern, String code) {
        return pattern.matcher(code).replaceAll(m -> {
            String value = m.group(2);
            String masked = m.group(1) + value.substring(0, 2) + MASK + m.group(3);
            return Matcher.quoteReplacement(masked);
        });
    }
}
