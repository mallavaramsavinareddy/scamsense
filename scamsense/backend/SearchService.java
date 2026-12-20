import java.io.IOException;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Coordinates the ScamPattern dataset, the indexed Trie, and the LinearSearch baseline.
 * Keeps index construction strictly at startup so per-query timings measure search only.
 */
public class SearchService {
    private static final int DEFAULT_RESULT_LIMIT = 20;

    private final List<ScamPattern> patterns;
    private final Trie trie;
    private final long trieBuildTimeNanos;

    public SearchService(Path datasetPath) throws IOException {
        this.patterns = JsonLoader.loadPatterns(datasetPath);
        this.trie = new Trie();

        long start = System.nanoTime();
        this.trie.build(this.patterns);
        this.trieBuildTimeNanos = System.nanoTime() - start;
    }

    public List<ScamPattern> getPatterns() {
        return Collections.unmodifiableList(patterns);
    }

    public long getTrieBuildTimeNanos() {
        return trieBuildTimeNanos;
    }

    public double getTrieBuildTimeMs() {
        return trieBuildTimeNanos / 1_000_000.0;
    }

    public SearchResult analyze(String message, String algorithm) {
        return analyze(message, algorithm, DEFAULT_RESULT_LIMIT);
    }

    public SearchResult analyze(String message, String algorithm, int limit) {
        String safeAlgorithm = algorithm == null ? "trie" : algorithm.trim().toLowerCase(Locale.ROOT);
        if (safeAlgorithm.equals("linear") || safeAlgorithm.equals("linear search")) {
            return LinearSearch.analyzeMessage(patterns, message, limit);
        }
        return trie.analyzeMessage(message, limit);
    }

    /**
     * Runs both Trie Search and Linear Search against the exact same dataset and message.
     * Returns a structured JSON string with real System.nanoTime() measurements.
     */
    public String benchmarkJson(String message, int limit) {
        SearchResult trieResult = trie.analyzeMessage(message, limit);
        SearchResult linearResult = LinearSearch.analyzeMessage(patterns, message, limit);

        long trieNanos = trieResult.getExecutionTimeNanos();
        long linearNanos = linearResult.getExecutionTimeNanos();
        double speedup = trieNanos > 0 ? (double) linearNanos / trieNanos : 0.0;

        Set<Integer> trieIds = extractIds(trieResult);
        Set<Integer> linearIds = extractIds(linearResult);
        boolean equivalent = trieIds.equals(linearIds);

        String fasterAlgorithm = trieNanos < linearNanos
            ? "Trie Search"
            : (linearNanos < trieNanos ? "Linear Search" : "Tie");

        String note = patterns.size() < 500
            ? "On a small dataset (" + patterns.size() + " patterns), single-query timings are very sensitive to JVM warmup and OS scheduling. Linear Search can perform competitively here; see the 10,000+ pattern benchmark report for larger-scale behavior."
            : "Measurements reflect per-query search time only; Trie construction (" + String.format(Locale.ROOT, "%.4f", getTrieBuildTimeMs()) + " ms) is a one-time startup cost.";

        return "{"
            + "\"message\":" + JsonLoader.quote(message) + ","
            + "\"datasetSize\":" + patterns.size() + ","
            + "\"trieBuildTimeMs\":" + String.format(Locale.ROOT, "%.4f", getTrieBuildTimeMs()) + ","
            + "\"trieExecutionTimeNanos\":" + trieNanos + ","
            + "\"trieExecutionTimeMs\":" + String.format(Locale.ROOT, "%.4f", trieResult.getExecutionTimeMillis()) + ","
            + "\"trieMatchCount\":" + trieResult.getTotalMatches() + ","
            + "\"linearExecutionTimeNanos\":" + linearNanos + ","
            + "\"linearExecutionTimeMs\":" + String.format(Locale.ROOT, "%.4f", linearResult.getExecutionTimeMillis()) + ","
            + "\"linearMatchCount\":" + linearResult.getTotalMatches() + ","
            + "\"speedup\":" + String.format(Locale.ROOT, "%.4f", speedup) + ","
            + "\"fasterAlgorithm\":" + JsonLoader.quote(fasterAlgorithm) + ","
            + "\"equivalentResults\":" + equivalent + ","
            + "\"note\":" + JsonLoader.quote(note) + ","
            + "\"trieResult\":" + JsonLoader.searchResultToJson(trieResult) + ","
            + "\"linearResult\":" + JsonLoader.searchResultToJson(linearResult)
            + "}";
    }

    private Set<Integer> extractIds(SearchResult result) {
        Set<Integer> ids = new HashSet<>();
        for (PatternMatch match : result.getMatches()) {
            ids.add(match.getPattern().getId());
        }
        return ids;
    }
}
