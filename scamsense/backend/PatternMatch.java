import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Represents one deduplicated scam pattern match with ranking metadata.
 */
public class PatternMatch {
    public static final String EXACT_PHRASE = "exact_phrase";
    public static final String PARTIAL_PHRASE = "partial_phrase";
    public static final String TOKEN_MATCH = "token_match";
    public static final String TYPO_MATCH = "typo_match";

    private final ScamPattern pattern;
    private String matchType;
    private String matchedPhrase;
    private int matchedWordCount;
    private double coverage;
    private final Set<String> allMatchedPhrases = new LinkedHashSet<>();

    public PatternMatch(
        ScamPattern pattern,
        String matchType,
        String matchedPhrase,
        int matchedWordCount,
        double coverage
    ) {
        this.pattern = pattern;
        this.matchType = matchType;
        this.matchedPhrase = matchedPhrase;
        this.matchedWordCount = matchedWordCount;
        this.coverage = coverage;
        if (matchedPhrase != null && !matchedPhrase.isEmpty()) {
            this.allMatchedPhrases.add(matchedPhrase);
        }
    }

    /**
     * Merges a new match hit for the same pattern so duplicates are removed
     * while preserving the strongest match type and longest matched phrase.
     */
    public void merge(String newType, String newPhrase, int newWordCount, double newCoverage) {
        if (newPhrase != null && !newPhrase.isEmpty()) {
            this.allMatchedPhrases.add(newPhrase);
        }

        int currentRank = matchTypePriority(this.matchType);
        int newRank = matchTypePriority(newType);

        if (newRank > currentRank
            || (newRank == currentRank && newWordCount > this.matchedWordCount)
            || (newRank == currentRank && newWordCount == this.matchedWordCount && newCoverage > this.coverage)) {
            this.matchType = newType;
            this.matchedPhrase = newPhrase;
            this.matchedWordCount = newWordCount;
            this.coverage = newCoverage;
        }
    }

    /**
     * Higher number = higher ranking priority.
     * 1. Exact complete phrase matches
     * 2. Partial phrase matches
     * 3. Token-based matches
     * 4. Typo-tolerant matches
     */
    public static int matchTypePriority(String matchType) {
        if (EXACT_PHRASE.equals(matchType)) return 4;
        if (PARTIAL_PHRASE.equals(matchType)) return 3;
        if (TOKEN_MATCH.equals(matchType)) return 2;
        if (TYPO_MATCH.equals(matchType)) return 1;
        return 0;
    }

    public ScamPattern getPattern() {
        return pattern;
    }

    public String getMatchType() {
        return matchType;
    }

    public String getMatchedPhrase() {
        return matchedPhrase;
    }

    public int getMatchedWordCount() {
        return matchedWordCount;
    }

    public int getMatchedPhraseCount() {
        return allMatchedPhrases.size();
    }

    public double getCoverage() {
        return coverage;
    }

    public Set<String> getAllMatchedPhrases() {
        return Collections.unmodifiableSet(allMatchedPhrases);
    }

    @Override
    public String toString() {
        return String.format(
            "[%s | words=%d | hits=%d | cov=%.0f%%] %s (matched: \"%s\")",
            matchType,
            matchedWordCount,
            getMatchedPhraseCount(),
            coverage * 100.0,
            pattern,
            matchedPhrase
        );
    }
}
