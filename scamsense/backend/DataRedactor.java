import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Redacts sensitive personal data and secrets before database persistence or logging.
 * Helps satisfy privacy and secure logging requirements without losing scam indicators.
 */
public class DataRedactor {
    private static final Set<String> REGISTERED_SECRETS = new CopyOnWriteArraySet<>();

    // Card-like sequences (13 to 19 digits, optionally separated by space/hyphen)
    private static final Pattern CARD_PATTERN = Pattern.compile(
        "(?<!\\d)(?:\\d[ -]?){13,18}\\d(?!\\d)"
    );
    // Aadhaar-like 12-digit numbers (4-4-4 or contiguous)
    private static final Pattern AADHAAR_PATTERN = Pattern.compile(
        "(?<!\\d)[2-9]\\d{3}[ -]?\\d{4}[ -]?\\d{4}(?!\\d)"
    );
    // Indian PAN format: 5 letters, 4 digits, 1 letter
    private static final Pattern PAN_PATTERN = Pattern.compile(
        "\\b[A-Z]{5}\\d{4}[A-Z]\\b"
    );
    // Contextual OTP / PIN / CVV numbers
    private static final Pattern OTP_VALUE_PATTERN = Pattern.compile(
        "(?i)\\b(otp|cvv|pin|passcode|verification code|one[- ]time password)\\s*(?:is|:|=|-)?\\s*(\\d{3,8})\\b"
    );
    // Query parameter keys that often carry tokens/credentials
    private static final Set<String> SENSITIVE_QUERY_KEYS = Set.of(
        "key", "api_key", "apikey", "token", "access_token", "auth", "auth_token",
        "password", "passwd", "pwd", "secret", "sig", "signature", "session",
        "sessionid", "sid", "jwt", "code", "otp", "pin", "cvv", "email", "ssn"
    );

    private DataRedactor() {
    }

    public static void registerSecret(String secret) {
        if (secret != null && secret.length() >= 8) {
            REGISTERED_SECRETS.add(secret);
        }
    }

    /**
     * Strips any configured API keys or secrets from log lines / error strings.
     */
    public static String redactSecrets(String input) {
        if (input == null || input.isEmpty()) return "";
        String out = input;
        for (String secret : REGISTERED_SECRETS) {
            if (out.contains(secret)) {
                out = out.replace(secret, "[REDACTED_KEY]");
            }
        }
        // Also strip ?key=... or &apikey=... patterns in URLs appearing inside error strings
        out = out.replaceAll("(?i)([?&](?:key|api_key|apikey|token|auth_key)=)[^&\\s\"']+", "$1[REDACTED]");
        // Strip x-apikey / auth-key header values if ever present
        out = out.replaceAll("(?i)(x-apikey|auth-key)\\s*[:=]\\s*[^\\s\"',;]+", "$1:[REDACTED]");
        return out;
    }

    /**
     * Masks obvious PII / payment / identity numbers in user-submitted messages
     * before storing them in the analysis history database.
     */
    public static String redactMessageForStorage(String message) {
        if (message == null || message.isEmpty()) return "";
        String out = redactSecrets(message);

        // Redact contextual OTP/CVV/PIN digits first
        Matcher otpMatcher = OTP_VALUE_PATTERN.matcher(out);
        StringBuffer otpBuf = new StringBuffer();
        while (otpMatcher.find()) {
            otpMatcher.appendReplacement(otpBuf, Matcher.quoteReplacement(otpMatcher.group(1) + " [REDACTED]"));
        }
        otpMatcher.appendTail(otpBuf);
        out = otpBuf.toString();

        // Redact PAN numbers
        out = PAN_PATTERN.matcher(out).replaceAll("[REDACTED_PAN]");

        // Redact card-like numbers (passes Luhn check to avoid mangling random IDs/timestamps)
        Matcher cardMatcher = CARD_PATTERN.matcher(out);
        StringBuffer cardBuf = new StringBuffer();
        while (cardMatcher.find()) {
            String digits = cardMatcher.group().replaceAll("\\D", "");
            if (digits.length() >= 13 && digits.length() <= 19 && passesLuhn(digits)) {
                cardMatcher.appendReplacement(cardBuf, "[REDACTED_CARD]");
            } else {
                cardMatcher.appendReplacement(cardBuf, Matcher.quoteReplacement(cardMatcher.group()));
            }
        }
        cardMatcher.appendTail(cardBuf);
        out = cardBuf.toString();

        // Redact 12-digit Aadhaar-like sequences
        out = AADHAAR_PATTERN.matcher(out).replaceAll("[REDACTED_ID]");

        return out;
    }

    /**
     * Masks sensitive query parameters (tokens, API keys, OTPs, emails) in a URL before storage.
     */
    public static String redactUrlForStorage(String url) {
        if (url == null || url.isEmpty()) return "";
        String out = redactSecrets(url);
        int qIdx = out.indexOf('?');
        if (qIdx < 0) return out;

        int fragIdx = out.indexOf('#', qIdx);
        String base = out.substring(0, qIdx);
        String query = fragIdx >= 0 ? out.substring(qIdx + 1, fragIdx) : out.substring(qIdx + 1);
        String fragment = fragIdx >= 0 ? out.substring(fragIdx) : "";

        List<String> sanitizedPairs = new ArrayList<>();
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                sanitizedPairs.add(pair);
                continue;
            }
            String key = pair.substring(0, eq);
            String lowerKey = key.toLowerCase(Locale.ROOT);
            if (SENSITIVE_QUERY_KEYS.contains(lowerKey)
                || lowerKey.contains("token")
                || lowerKey.contains("secret")
                || lowerKey.contains("password")
                || lowerKey.contains("apikey")) {
                sanitizedPairs.add(key + "=[REDACTED]");
            } else {
                sanitizedPairs.add(pair);
            }
        }
        return base + "?" + String.join("&", sanitizedPairs) + fragment;
    }

    /**
     * Truncates a string safely for display/storage while indicating truncation.
     */
    public static String truncate(String text, int maxLen) {
        if (text == null) return "";
        if (text.length() <= maxLen) return text;
        return text.substring(0, maxLen) + "…[truncated]";
    }

    private static boolean passesLuhn(String digits) {
        int sum = 0;
        boolean alt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (alt) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alt = !alt;
        }
        return sum % 10 == 0;
    }
}
