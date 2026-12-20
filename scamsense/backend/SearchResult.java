import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Search output wrapper adapted from SearchSmartJava.SearchResult.
 * Carries ranked PatternMatch objects plus metadata for API responses and benchmarks.
 */
public class SearchResult {
    private final String originalQuery;
    private final String normalizedQuery;
    private final String matchType;
    private final String algorithm;
    private final List<PatternMatch> matches;
    private final int totalMatches;
    private final long executionTimeNanos;
    private final List<String> extractedPhrases;

    public SearchResult(
        String originalQuery,
        String normalizedQuery,
        String matchType,
        String algorithm,
        List<PatternMatch> matches,
        int totalMatches,
        long executionTimeNanos,
        List<String> extractedPhrases
    ) {
        this.originalQuery = originalQuery == null ? "" : originalQuery;
        this.normalizedQuery = normalizedQuery == null ? "" : normalizedQuery;
        this.matchType = matchType == null ? "none" : matchType;
        this.algorithm = algorithm == null ? "unknown" : algorithm;
        this.matches = matches == null ? new ArrayList<>() : matches;
        this.totalMatches = totalMatches;
        this.executionTimeNanos = executionTimeNanos;
        this.extractedPhrases = extractedPhrases == null ? new ArrayList<>() : extractedPhrases;
    }

    public String getOriginalQuery() {
        return originalQuery;
    }

    public String getNormalizedQuery() {
        return normalizedQuery;
    }

    public String getMatchType() {
        return matchType;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public List<PatternMatch> getMatches() {
        return Collections.unmodifiableList(matches);
    }

    public int getTotalMatches() {
        return totalMatches;
    }

    public long getExecutionTimeNanos() {
        return executionTimeNanos;
    }

    public double getExecutionTimeMillis() {
        return executionTimeNanos / 1_000_000.0;
    }

    public List<String> getExtractedPhrases() {
        return Collections.unmodifiableList(extractedPhrases);
    }

    public void print() {
        System.out.println("Algorithm: " + algorithm);
        System.out.println("Input: \"" + originalQuery + "\"");
        System.out.println("Normalized: " + normalizedQuery);
        System.out.println("Overall match type: " + matchType);
        System.out.println("Total matches: " + totalMatches);
        System.out.printf("Execution time: %.4f ms (%d ns)%n", getExecutionTimeMillis(), executionTimeNanos);
        if (matches.isEmpty()) {
            System.out.println("  No matching scam patterns found in current dataset. This does not guarantee the message is safe.");
        } else {
            for (PatternMatch match : matches) {
                System.out.println("  " + match);
            }
        }
    }
}
