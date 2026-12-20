import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Independent benchmarking suite for ScamSense (Trie Search vs. Linear Search).
 *
 * Uses the real demonstration records from data/scam_patterns.json and expands
 * them synthetically into datasets of 100, 1,000, 5,000, and 10,000+ patterns so
 * per-query scaling can be measured accurately without including Trie build time
 * in search latency.
 *
 * Writes a readable report to benchmarks/benchmark-results.txt.
 */
public class Benchmark {
    private static final int WARMUP_ITERATIONS = 2;
    private static final int MEASURE_ITERATIONS = 5;

    private static final String[] REGION_TAGS = {
        "north", "south", "east", "west", "central", "metro", "coastal", "urban", "rural", "express"
    };
    private static final String[] CHANNEL_TAGS = {
        "sms", "whatsapp", "email", "portal", "mobile", "helpline", "desk", "alert", "notice", "gateway"
    };
    private static final String[] REF_WORDS = {
        "alpha", "beta", "gamma", "delta", "omega", "prime", "swift", "rapid", "secure", "direct",
        "silver", "gold", "platinum", "bronze", "vertex", "beacon", "signal", "bridge", "harbor", "summit"
    };

    public static void main(String[] args) throws IOException {
        Path projectRoot = resolveProjectRoot();
        Path datasetPath = projectRoot.resolve("data").resolve("scam_patterns.json");
        Path reportPath = projectRoot.resolve("benchmarks").resolve("benchmark-results.txt");

        List<ScamPattern> basePatterns = JsonLoader.loadPatterns(datasetPath);

        int[] datasetSizes = basePatterns.size() >= 10000
            ? new int[] { 55, 1000, 5000, basePatterns.size() }
            : new int[] { basePatterns.size(), 1000, 5000, 10000 };

        Map<String, String> queries = new LinkedHashMap<>();
        queries.put("Short prefix (2-3 words)", "update your kyc");
        queries.put("Long prefix (5+ words)", "your bank account will be blocked");
        queries.put("Exact phrase query", "Update your KYC immediately");
        queries.put("No-match query", "meeting moved to conference room tomorrow");
        queries.put("Multi-pattern message", "Dear customer, your bank account will be blocked. Update your KYC immediately using this link.");

        StringBuilder report = new StringBuilder();
        report.append("================================================================================\n");
        report.append("ScamSense Benchmark Report: Trie Search vs. Linear Search\n");
        report.append("================================================================================\n");
        report.append("Java Version:         ").append(System.getProperty("java.version")).append("\n");
        report.append("Dataset File Size:    ").append(basePatterns.size()).append(" records (data/scam_patterns.json)\n");
        report.append("Warmup Iterations:    ").append(WARMUP_ITERATIONS).append(" per query\n");
        report.append("Measured Iterations:  ").append(MEASURE_ITERATIONS).append(" per query (averaged)\n");
        report.append("Timing Method:        System.nanoTime() (excludes dataset loading & Trie build)\n");
        report.append("Note: Benchmarks run on subsets of data/scam_patterns.json up to the full dataset.\n");
        report.append("================================================================================\n\n");

        for (int size : datasetSizes) {
            List<ScamPattern> dataset = size <= basePatterns.size()
                ? new ArrayList<>(basePatterns.subList(0, size))
                : generateExpandedDataset(basePatterns, size);

            // Measure one-time Trie construction cost separately.
            Trie trie = new Trie();
            long buildStart = System.nanoTime();
            trie.build(dataset);
            long buildNanos = System.nanoTime() - buildStart;
            double buildMs = buildNanos / 1_000_000.0;

            report.append("--------------------------------------------------------------------------------\n");
            report.append(String.format(Locale.ROOT,
                "DATASET SIZE: %d patterns | One-time Trie Build Time: %.3f ms%n",
                dataset.size(), buildMs));
            report.append("--------------------------------------------------------------------------------\n");
            report.append(String.format(Locale.ROOT,
                "%-28s | %10s | %10s | %9s | %7s | %5s%n",
                "Query Type", "Trie (ms)", "Linear(ms)", "Speedup", "Matches", "Eq?"));
            report.append("-----------------------------+------------+------------+-----------+---------+------\n");

            for (Map.Entry<String, String> entry : queries.entrySet()) {
                String label = entry.getKey();
                String query = entry.getValue();

                // Warmup JVM so JIT compilation does not skew measured numbers.
                for (int w = 0; w < WARMUP_ITERATIONS; w++) {
                    trie.analyzeMessage(query, 20);
                    LinearSearch.analyzeMessage(dataset, query, 20);
                }

                long trieTotalNanos = 0;
                long linearTotalNanos = 0;
                SearchResult lastTrie = null;
                SearchResult lastLinear = null;

                for (int it = 0; it < MEASURE_ITERATIONS; it++) {
                    long t0 = System.nanoTime();
                    lastTrie = trie.analyzeMessage(query, 20);
                    trieTotalNanos += (System.nanoTime() - t0);

                    long l0 = System.nanoTime();
                    lastLinear = LinearSearch.analyzeMessage(dataset, query, 20);
                    linearTotalNanos += (System.nanoTime() - l0);
                }

                double trieAvgMs = (trieTotalNanos / (double) MEASURE_ITERATIONS) / 1_000_000.0;
                double linearAvgMs = (linearTotalNanos / (double) MEASURE_ITERATIONS) / 1_000_000.0;
                double speedup = trieAvgMs > 0 ? linearAvgMs / trieAvgMs : 0.0;

                Set<Integer> trieIds = extractIds(lastTrie);
                Set<Integer> linearIds = extractIds(lastLinear);
                boolean eq = trieIds.equals(linearIds);

                report.append(String.format(Locale.ROOT,
                    "%-28s | %10.4f | %10.4f | %8.2fx | %7d | %5s%n",
                    label, trieAvgMs, linearAvgMs, speedup,
                    lastTrie != null ? lastTrie.getTotalMatches() : 0,
                    eq ? "YES" : "NO"));
            }
            report.append("\n");
        }

        report.append("================================================================================\n");
        report.append("INTERPRETATION NOTES\n");
        report.append("================================================================================\n");
        report.append("1. Trie build time is a ONE-TIME indexing cost paid when the server starts.\n");
        report.append("2. On very small datasets (e.g. 55 patterns), Linear Search can be competitive because scanning a tiny\n");
        report.append("   array in CPU cache has very little overhead.\n");
        report.append("3. As the dataset grows to 1,000 - 10,000 patterns, exact/prefix/multi-phrase\n");
        report.append("   lookups remain fast in the Trie while Linear Search time grows linearly\n");
        report.append("   with the number of stored patterns.\n");
        report.append("4. On no-match queries where Levenshtein typo fallback triggers, both\n");
        report.append("   algorithms perform extra edit-distance work (Trie prunes non-matching\n");
        report.append("   branches, while Linear Search scans every pattern).\n");
        report.append("================================================================================\n");

        Files.createDirectories(reportPath.getParent());
        Files.writeString(reportPath, report.toString(), StandardCharsets.UTF_8);

        System.out.println(report);
        System.out.println("Saved benchmark report to: " + reportPath);
    }

    /**
     * Generates deterministic synthetic variants from the base dataset up to targetSize
     * so Trie and Linear Search are benchmarked against identical large datasets.
     */
    private static List<ScamPattern> generateExpandedDataset(List<ScamPattern> base, int targetSize) {
        List<ScamPattern> expanded = new ArrayList<>(targetSize);
        expanded.addAll(base);

        int nextId = 10000;
        int variantIndex = 0;
        while (expanded.size() < targetSize) {
            ScamPattern template = base.get(variantIndex % base.size());
            String region = REGION_TAGS[variantIndex % REGION_TAGS.length];
            String channel = CHANNEL_TAGS[(variantIndex / REGION_TAGS.length) % CHANNEL_TAGS.length];
            String ref = REF_WORDS[(variantIndex / (REGION_TAGS.length * CHANNEL_TAGS.length)) % REF_WORDS.length];
            int group = variantIndex / (REGION_TAGS.length * CHANNEL_TAGS.length * REF_WORDS.length) + 1;

            String syntheticPhrase = template.getPhrase() + " " + region + " " + channel + " " + ref + group;
            expanded.add(new ScamPattern(
                nextId++,
                syntheticPhrase,
                template.getCategory(),
                template.getDescription(),
                template.getWarningSigns(),
                template.getSafetyAdvice(),
                template.getFrequency()
            ));
            variantIndex++;
        }

        return expanded;
    }

    private static Set<Integer> extractIds(SearchResult result) {
        Set<Integer> ids = new HashSet<>();
        if (result == null) return ids;
        for (PatternMatch m : result.getMatches()) {
            ids.add(m.getPattern().getId());
        }
        return ids;
    }

    private static Path resolveProjectRoot() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.exists(cwd.resolve("data").resolve("scam_patterns.json"))) {
            return cwd;
        }
        Path parent = cwd.getParent();
        if (parent != null && Files.exists(parent.resolve("data").resolve("scam_patterns.json"))) {
            return parent;
        }
        return cwd;
    }
}
