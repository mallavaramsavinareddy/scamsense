import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Handles text normalization, tokenization, generic-word filtering, and
 * meaningful consecutive phrase (n-gram) extraction for full-message analysis.
 *
 * Reuses normalize() and tokenize() from SearchSmartJava.java and adds:
 * - Sentence/clause splitting so unrelated words across sentences are not combined.
 * - Bounded n-gram extraction (MIN_NGRAM_WORDS to MAX_NGRAM_WORDS).
 * - Generic-word checks so everyday words like "account", "update", or "click"
 *   alone do not produce false scam warnings.
 */
public class MessageProcessor {
    // Sensible n-gram window:
    // - Lower bound 2: captures short phrases like "win lottery" or "share otp".
    // - Upper bound 8: covers typical scam sentences without generating an
    //   excessive number of long candidate phrases from large messages.
    public static final int MIN_NGRAM_WORDS = 2;
    public static final int MAX_NGRAM_WORDS = 8;

    // Upper cap on tokens processed from a single message clause to keep
    // phrase generation bounded even if someone pastes a very large email.
    public static final int MAX_CLAUSE_TOKENS = 120;

    // Common words that should NOT trigger a scam match on their own.
    // Multi-word phrases containing these words (e.g., "update your KYC immediately")
    // are still searchable and matched normally.
    public static final Set<String> GENERIC_WORDS = Collections.unmodifiableSet(
        new HashSet<>(Arrays.asList(
            "a", "an", "and", "are", "as", "at", "be", "been", "by", "can",
            "dear", "do", "for", "from", "get", "has", "have", "here", "in",
            "is", "it", "me", "my", "no", "not", "now", "of", "on", "or",
            "our", "please", "send", "sir", "maam", "madam", "that", "the",
            "this", "to", "us", "via", "we", "will", "with", "you", "your",
            // Everyday words explicitly flagged as too generic alone:
            "account", "update", "click", "link", "bank", "call", "message",
            "number", "money", "offer", "free", "verify", "check", "confirm",
            "urgent", "immediately", "today", "online", "service", "details",
            "information", "customer", "user", "team", "official", "help",
            "security", "alert", "notice", "request", "payment", "amount",
            "access", "login", "password", "profile", "app", "website"
        ))
    );

    private MessageProcessor() {
        // Utility class
    }

    /**
     * Reused from SearchSmartJava.normalize().
     * Compacts text for Trie full-phrase lookup:
     * "Update your KYC immediately" -> "updateyourkycimmediately"
     */
    public static String normalize(String text) {
        if (text == null) return "";
        return text.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "");
    }

    /**
     * Normalizes text while preserving single spaces between words.
     * "Update your KYC, immediately!" -> "update your kyc immediately"
     */
    public static String normalizeSpaced(String text) {
        List<String> tokens = tokenize(text);
        return String.join(" ", tokens);
    }

    /**
     * Reused from SearchSmartJava.tokenize().
     * "Update your KYC immediately!" -> ["update", "your", "kyc", "immediately"]
     */
    public static List<String> tokenize(String text) {
        if (text == null) return Collections.emptyList();

        String[] pieces = text.toLowerCase(Locale.ROOT).split("[^a-z0-9]+");
        List<String> tokens = new ArrayList<>();

        for (String piece : pieces) {
            if (!piece.isEmpty()) {
                tokens.add(piece);
            }
        }
        return tokens;
    }

    /**
     * Checks whether a single word is too generic to trigger a standalone warning.
     */
    public static boolean isGenericWord(String token) {
        if (token == null || token.isEmpty()) return true;
        return GENERIC_WORDS.contains(token.toLowerCase(Locale.ROOT));
    }

    /**
     * Returns true if every token in the given phrase is generic/common.
     */
    public static boolean isAllGeneric(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) return true;
        for (String token : tokens) {
            if (!isGenericWord(token)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Counts how many tokens in a phrase are meaningful (non-generic).
     */
    public static int countMeaningfulTokens(List<String> tokens) {
        int count = 0;
        for (String token : tokens) {
            if (!isGenericWord(token)) {
                count++;
            }
        }
        return count;
    }

    /**
     * Splits a full message into sentence/clause chunks so n-grams do not bridge
     * across unrelated sentences (e.g., around '.', '!', '?', ';', or newlines).
     */
    public static List<String> splitIntoClauses(String message) {
        if (message == null || message.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String[] rawClauses = message.split("[.!?;\\r\\n]+");
        List<String> clauses = new ArrayList<>();
        for (String clause : rawClauses) {
            String trimmed = clause.trim();
            if (!trimmed.isEmpty()) {
                clauses.add(trimmed);
            }
        }
        return clauses;
    }

    /**
     * Extracts unique consecutive word sequences (n-grams) of length 2..8 words
     * from each sentence/clause of the message.
     *
     * Example:
     * Input: "Dear customer, your bank account will be blocked. Update your KYC immediately."
     * Produces phrases such as:
     *   "dear customer", "your bank account will be blocked",
     *   "update your kyc", "update your kyc immediately", ...
     *
     * Phrases longer than MAX_NGRAM_WORDS are skipped to keep search fast and bounded.
     */
    public static List<String> extractNGrams(String message) {
        return extractNGrams(message, MIN_NGRAM_WORDS, MAX_NGRAM_WORDS);
    }

    public static List<String> extractNGrams(String message, int minWords, int maxWords) {
        Set<String> phrases = new LinkedHashSet<>();
        List<String> clauses = splitIntoClauses(message);

        for (String clause : clauses) {
            List<String> tokens = tokenize(clause);
            if (tokens.size() > MAX_CLAUSE_TOKENS) {
                tokens = tokens.subList(0, MAX_CLAUSE_TOKENS);
            }

            // Generate longer n-grams first so exact full-clause matches are checked early.
            int effectiveMax = Math.min(maxWords, tokens.size());
            for (int n = effectiveMax; n >= minWords; n--) {
                for (int start = 0; start <= tokens.size() - n; start++) {
                    List<String> sub = tokens.subList(start, start + n);
                    phrases.add(String.join(" ", sub));
                }
            }
        }

        return new ArrayList<>(phrases);
    }
}
