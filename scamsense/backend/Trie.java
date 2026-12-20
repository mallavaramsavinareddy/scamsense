import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Trie-based search engine adapted from SearchSmartJava.Trie for ScamSense.
 *
 * Preserved core logic from SearchSmartJava.java:
 * - TrieNode root + HashMap<Integer, ScamPattern> lookup table.
 * - build(): indexes compact normalized full phrases AND individual tokens.
 * - insertPath(), walk(), idsForPrefix(), tokenMatches().
 * - typoSearch() and typoDfs() using Levenshtein distance (default maxDistance = 1).
 * - Frequency-based tie-breaking and updateFrequency().
 *
 * ScamSense additions:
 * - Tracks fullPhraseIds at end-of-phrase nodes to distinguish exact complete
 *   matches from partial prefix matches.
 * - analyzeMessage() extracts bounded n-grams via MessageProcessor so scam
 *   patterns inside complete SMS/WhatsApp/email messages are detected.
 * - Filters generic single words ("account", "update", "click", etc.) so they
 *   do not trigger misleading scam warnings on their own.
 * - Deduplicates repeated pattern hits and ranks matches using PatternMatch.
 */
public class Trie {
    // Shared ranking comparator used by both Trie and LinearSearch for consistent results.
    public static final Comparator<PatternMatch> PATTERN_MATCH_COMPARATOR =
        Comparator.comparingInt((PatternMatch m) -> PatternMatch.matchTypePriority(m.getMatchType())).reversed()
            .thenComparing(Comparator.comparingInt(PatternMatch::getMatchedWordCount).reversed())
            .thenComparing(Comparator.comparingInt(PatternMatch::getMatchedPhraseCount).reversed())
            .thenComparing(Comparator.comparingDouble(PatternMatch::getCoverage).reversed())
            .thenComparing(Comparator.comparingDouble((PatternMatch m) -> m.getPattern().getFrequency()).reversed())
            .thenComparing(m -> m.getPattern().getPhrase().toLowerCase(Locale.ROOT))
            .thenComparingInt(m -> m.getPattern().getId());

    private static final int DEFAULT_TYPO_DISTANCE = 1;
    private static final int MIN_TYPO_QUERY_LENGTH = 4;
    private static final int MIN_PHRASE_TYPO_LENGTH = 10;

    private final TrieNode root = new TrieNode();

    // ID -> complete ScamPattern object (replaces SearchSmartJava.productsById).
    private final Map<Integer, ScamPattern> patternsById = new HashMap<>();

    // Cached token counts per pattern ID for coverage calculation during ranking.
    private final Map<Integer, Integer> patternWordCounts = new HashMap<>();

    // ------------------------- INDEX CONSTRUCTION -------------------------

    /**
     * Builds the Trie index from the given list of scam patterns.
     * This is a one-time startup cost; per-query lookups do not rebuild the Trie.
     */
    public void build(List<ScamPattern> patterns) {
        for (ScamPattern pattern : patterns) {
            if (pattern == null || pattern.getPhrase() == null || pattern.getPhrase().trim().isEmpty()) {
                continue;
            }

            int id = pattern.getId();
            patternsById.put(id, pattern);

            String normalizedPhrase = MessageProcessor.normalize(pattern.getPhrase());
            List<String> tokens = MessageProcessor.tokenize(pattern.getPhrase());
            patternWordCounts.put(id, Math.max(1, tokens.size()));

            // Index the full compact phrase and mark its terminal node.
            if (!normalizedPhrase.isEmpty()) {
                insertPath(normalizedPhrase, id, true);
            }

            // Also index each individual word (preserved from SearchSmartJava.build)
            // so token/keyword search can locate patterns containing that word.
            for (String token : tokens) {
                insertPath(token, id, false);
            }
        }
    }

    /**
     * Reused from SearchSmartJava.insertPath().
     * Inserts one string path into the Trie and records scamPatternId along every prefix.
     */
    private void insertPath(String text, int scamPatternId, boolean isFullPhrase) {
        TrieNode current = root;

        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            current.children.putIfAbsent(ch, new TrieNode());
            current = current.children.get(ch);
            current.scamPatternIds.add(scamPatternId);
        }

        if (isFullPhrase) {
            current.fullPhraseIds.add(scamPatternId);
        }
    }

    // ------------------------- CORE TRIE OPERATIONS -------------------------

    /**
     * Reused directly from SearchSmartJava.walk().
     * Walks the Trie along prefix characters; returns null if the path does not exist.
     */
    private TrieNode walk(String prefix) {
        TrieNode current = root;

        for (int i = 0; i < prefix.length(); i++) {
            char ch = prefix.charAt(i);
            current = current.children.get(ch);
            if (current == null) return null;
        }
        return current;
    }

    /**
     * Reused directly from SearchSmartJava.idsForPrefix().
     * Returns all scam pattern IDs whose indexed path starts with prefix.
     */
    private Set<Integer> idsForPrefix(String prefix) {
        TrieNode node = walk(prefix);
        if (node == null) return new HashSet<>();
        return new HashSet<>(node.scamPatternIds);
    }

    /**
     * Returns scam pattern IDs whose COMPLETE normalized phrase equals normalizedPhrase.
     */
    private Set<Integer> exactPhraseIds(String normalizedPhrase) {
        TrieNode node = walk(normalizedPhrase);
        if (node == null || node.fullPhraseIds.isEmpty()) {
            return new HashSet<>();
        }
        return new HashSet<>(node.fullPhraseIds);
    }

    /**
     * Reused directly from SearchSmartJava.tokenMatches().
     * Intersects prefix matches so every query token must match a pattern token.
     */
    private Set<Integer> tokenMatches(List<String> queryTokens) {
        Set<Integer> answer = null;

        for (String token : queryTokens) {
            Set<Integer> ids = idsForPrefix(token);
            if (answer == null) {
                answer = ids;
            } else {
                answer.retainAll(ids);
            }
            if (answer.isEmpty()) return answer;
        }

        return answer == null ? new HashSet<>() : answer;
    }

    // ------------------------- SINGLE-QUERY SEARCH -------------------------

    /**
     * Direct single-query search preserved from SearchSmartJava.search(),
     * adapted for ScamPattern matching (exact full phrase, partial prefix,
     * token intersection, and one-edit typo fallback).
     */
    public SearchResult search(String rawQuery, int limit) {
        long startNanos = System.nanoTime();

        String normalizedQuery = MessageProcessor.normalize(rawQuery);
        List<String> queryTokens = MessageProcessor.tokenize(rawQuery);
        String spacedQuery = String.join(" ", queryTokens);

        if (normalizedQuery.isEmpty()) {
            return new SearchResult(
                rawQuery, "", "none", "Trie Search",
                new ArrayList<>(), 0, System.nanoTime() - startNanos, new ArrayList<>()
            );
        }

        // Do not trigger scam warnings from a lone generic word like "account", "update", or "click".
        if (queryTokens.size() == 1 && MessageProcessor.isGenericWord(queryTokens.get(0))) {
            return new SearchResult(
                rawQuery, normalizedQuery, "none", "Trie Search",
                new ArrayList<>(), 0, System.nanoTime() - startNanos, new ArrayList<>()
            );
        }

        Map<Integer, PatternMatch> matchMap = new LinkedHashMap<>();

        // 1. Exact complete phrase match (highest priority).
        Set<Integer> exactIds = exactPhraseIds(normalizedQuery);
        recordMatches(matchMap, exactIds, PatternMatch.EXACT_PHRASE, spacedQuery, queryTokens.size());

        // 2. Partial phrase prefix match (e.g., "Update your KYC" -> "Update your KYC immediately").
        if (!MessageProcessor.isAllGeneric(queryTokens) || queryTokens.size() >= 3) {
            Set<Integer> prefixIds = idsForPrefix(normalizedQuery);
            prefixIds.removeAll(exactIds);
            recordMatches(matchMap, prefixIds, PatternMatch.PARTIAL_PHRASE, spacedQuery, queryTokens.size());
        }

        // 3. Token-based matching for multiword queries when exact/prefix found nothing
        //    (e.g., "kyc blocked" or "account blocked").
        if (queryTokens.size() >= 2 && matchMap.isEmpty() && !MessageProcessor.isAllGeneric(queryTokens)) {
            Set<Integer> tokIds = tokenMatches(queryTokens);
            recordMatches(matchMap, tokIds, PatternMatch.TOKEN_MATCH, spacedQuery, queryTokens.size());
        }

        // 4. Typo-tolerant fallback (Levenshtein distance <= 1), reused from SearchSmartJava.
        if (matchMap.isEmpty() && normalizedQuery.length() >= MIN_TYPO_QUERY_LENGTH) {
            Set<Integer> typoIds = typoSearch(normalizedQuery, DEFAULT_TYPO_DISTANCE);
            recordMatches(matchMap, typoIds, PatternMatch.TYPO_MATCH, spacedQuery, queryTokens.size());
        }

        List<PatternMatch> ranked = sortAndLimit(matchMap, limit);
        String overallMatchType = determineOverallMatchType(ranked);
        long elapsedNanos = System.nanoTime() - startNanos;

        List<String> searchedPhrases = new ArrayList<>();
        if (!spacedQuery.isEmpty()) searchedPhrases.add(spacedQuery);

        return new SearchResult(
            rawQuery, normalizedQuery, overallMatchType, "Trie Search",
            ranked, matchMap.size(), elapsedNanos, searchedPhrases
        );
    }

    // ------------------------- FULL-MESSAGE ANALYSIS -------------------------

    /**
     * Full-message scam pattern detection using sentence splitting + bounded n-gram
     * extraction searched through the Trie.
     *
     * Handles:
     * - Short exact/partial queries ("Update your KYC").
     * - Long SMS/WhatsApp/email messages containing patterns in the middle.
     * - Multi-word token fallback and typo tolerance inside messages.
     * - Deduplication so each ScamPattern appears only once.
     * - Ranking prioritizing exact, longer, multiple-hit, partial, then typo matches.
     */
    public SearchResult analyzeMessage(String rawMessage, int limit) {
        long startNanos = System.nanoTime();

        String normalizedFull = MessageProcessor.normalize(rawMessage);
        List<String> fullTokens = MessageProcessor.tokenize(rawMessage);

        if (normalizedFull.isEmpty()) {
            return new SearchResult(
                rawMessage, "", "none", "Trie Search",
                new ArrayList<>(), 0, System.nanoTime() - startNanos, new ArrayList<>()
            );
        }

        // For single-word inputs, delegate directly to single-query search
        // (handles generic-word filtering and single-word typo tolerance).
        if (fullTokens.size() == 1) {
            return search(rawMessage, limit);
        }

        Map<Integer, PatternMatch> matchMap = new LinkedHashMap<>();
        List<String> extractedPhrases = new ArrayList<>();
        List<String> clauses = MessageProcessor.splitIntoClauses(rawMessage);

        for (String clause : clauses) {
            List<String> clauseTokens = MessageProcessor.tokenize(clause);
            if (clauseTokens.isEmpty()) continue;

            if (clauseTokens.size() > MessageProcessor.MAX_CLAUSE_TOKENS) {
                clauseTokens = clauseTokens.subList(0, MessageProcessor.MAX_CLAUSE_TOKENS);
            }

            List<String> clauseNGrams = new ArrayList<>();
            int effectiveMax = Math.min(MessageProcessor.MAX_NGRAM_WORDS, clauseTokens.size());
            for (int n = effectiveMax; n >= MessageProcessor.MIN_NGRAM_WORDS; n--) {
                for (int start = 0; start <= clauseTokens.size() - n; start++) {
                    String phrase = String.join(" ", clauseTokens.subList(start, start + n));
                    clauseNGrams.add(phrase);
                    extractedPhrases.add(phrase);
                }
            }

            // Pass 1: exact complete phrase matches and meaningful prefix matches.
            int matchesBeforeClause = matchMap.size();
            boolean clauseMatched = false;

            for (String phrase : clauseNGrams) {
                String compact = MessageProcessor.normalize(phrase);
                List<String> phraseTokens = MessageProcessor.tokenize(phrase);
                int wordCount = phraseTokens.size();

                // A. Exact full phrase match.
                Set<Integer> exactIds = exactPhraseIds(compact);
                if (!exactIds.isEmpty()) {
                    recordMatches(matchMap, exactIds, PatternMatch.EXACT_PHRASE, phrase, wordCount);
                    clauseMatched = true;
                    continue;
                }

                // B. Partial phrase prefix match.
                // Guard against noisy 2-word generic prefixes like "update your" or "your bank".
                boolean meaningfulPartial =
                    wordCount >= 3 && !MessageProcessor.isAllGeneric(phraseTokens)
                    || (wordCount == 2 && MessageProcessor.countMeaningfulTokens(phraseTokens) >= 1 && clauses.size() == 1 && clauseTokens.size() <= 4)
                    || (wordCount >= 4);

                if (meaningfulPartial) {
                    Set<Integer> prefixIds = idsForPrefix(compact);
                    if (!prefixIds.isEmpty()) {
                        // Inside a longer message, require reasonable prefix coverage (>= 50%)
                        // unless the entire message itself is a short partial query (<= 4 words).
                        boolean isShortDirectQuery = clauses.size() == 1 && clauseTokens.size() <= 4;
                        for (int id : prefixIds) {
                            int patternWords = patternWordCounts.getOrDefault(id, 1);
                            double coverage = (double) wordCount / patternWords;
                            if (isShortDirectQuery || coverage >= 0.5 || wordCount >= 3) {
                                // Only allow prefix matches that actually start a phrase path
                                // (avoid single-token collisions, which are already excluded for wordCount >= 2).
                                recordSingleMatch(matchMap, id, PatternMatch.PARTIAL_PHRASE, phrase, wordCount);
                                clauseMatched = true;
                            }
                        }
                    }
                }
            }

            // Pass 2: if this clause had no exact/partial matches, try token matching (for short queries)
            // and Levenshtein typo-tolerant matching on meaningful multi-word phrases.
            if (!clauseMatched && matchMap.size() == matchesBeforeClause) {
                // Short multi-word query token fallback (e.g., "kyc blocked").
                if (clauses.size() == 1 && clauseTokens.size() <= 5 && !MessageProcessor.isAllGeneric(clauseTokens)) {
                    Set<Integer> tokIds = tokenMatches(clauseTokens);
                    recordMatches(matchMap, tokIds, PatternMatch.TOKEN_MATCH, String.join(" ", clauseTokens), clauseTokens.size());
                }

                // Typo-tolerant fallback on multi-word n-grams (e.g., "update your kycc immediately").
                if (matchMap.size() == matchesBeforeClause) {
                    for (String phrase : clauseNGrams) {
                        List<String> phraseTokens = MessageProcessor.tokenize(phrase);
                        String compact = MessageProcessor.normalize(phrase);

                        if (phraseTokens.size() < 2 || compact.length() < MIN_PHRASE_TYPO_LENGTH) {
                            continue;
                        }
                        if (MessageProcessor.isAllGeneric(phraseTokens)) {
                            continue;
                        }

                        Set<Integer> typoIds = typoSearch(compact, DEFAULT_TYPO_DISTANCE);
                        if (!typoIds.isEmpty()) {
                            recordMatches(matchMap, typoIds, PatternMatch.TYPO_MATCH, phrase, phraseTokens.size());
                            break; // Stop after strongest (longest) typo-matched phrase in this clause.
                        }
                    }
                }
            }
        }

        List<PatternMatch> ranked = sortAndLimit(matchMap, limit);
        String overallMatchType = determineOverallMatchType(ranked);
        long elapsedNanos = System.nanoTime() - startNanos;

        return new SearchResult(
            rawMessage, normalizedFull, overallMatchType, "Trie Search",
            ranked, matchMap.size(), elapsedNanos, extractedPhrases
        );
    }

    // ------------------------- TYPO SEARCH (LEVENSHTEIN) -------------------------

    /**
     * Reused directly from SearchSmartJava.typoSearch().
     * DFS through the Trie while tracking Levenshtein distance from query.
     */
    private Set<Integer> typoSearch(String query, int maxDistance) {
        Set<Integer> matches = new HashSet<>();

        int[] initialRow = new int[query.length() + 1];
        for (int j = 0; j <= query.length(); j++) {
            initialRow[j] = j;
        }

        typoDfs(root, query, initialRow, maxDistance, matches);
        return matches;
    }

    /**
     * Reused directly from SearchSmartJava.typoDfs().
     */
    private void typoDfs(
        TrieNode node,
        String query,
        int[] previousRow,
        int maxDistance,
        Set<Integer> matches
    ) {
        for (Map.Entry<Character, TrieNode> entry : node.children.entrySet()) {
            char ch = entry.getKey();
            TrieNode child = entry.getValue();

            int[] currentRow = new int[query.length() + 1];
            currentRow[0] = previousRow[0] + 1;
            int minimum = currentRow[0];

            for (int column = 1; column <= query.length(); column++) {
                int insertCost = currentRow[column - 1] + 1;
                int deleteCost = previousRow[column] + 1;
                int replaceCost = previousRow[column - 1]
                    + (query.charAt(column - 1) == ch ? 0 : 1);

                currentRow[column] = Math.min(insertCost, Math.min(deleteCost, replaceCost));
                minimum = Math.min(minimum, currentRow[column]);
            }

            // If the complete query is within maxDistance edits of this prefix,
            // every pattern beneath this node is a candidate match.
            if (currentRow[query.length()] <= maxDistance) {
                matches.addAll(child.scamPatternIds);
            } else if (minimum <= maxDistance) {
                // Prune branches that cannot possibly stay within maxDistance.
                typoDfs(child, query, currentRow, maxDistance, matches);
            }
        }
    }

    // ------------------------- HELPERS -------------------------

    private void recordMatches(
        Map<Integer, PatternMatch> matchMap,
        Set<Integer> patternIds,
        String matchType,
        String matchedPhrase,
        int wordCount
    ) {
        for (int id : patternIds) {
            recordSingleMatch(matchMap, id, matchType, matchedPhrase, wordCount);
        }
    }

    private void recordSingleMatch(
        Map<Integer, PatternMatch> matchMap,
        int patternId,
        String matchType,
        String matchedPhrase,
        int wordCount
    ) {
        ScamPattern pattern = patternsById.get(patternId);
        if (pattern == null) return;

        int patternWords = patternWordCounts.getOrDefault(patternId, 1);
        double coverage = Math.min(1.0, (double) wordCount / patternWords);

        PatternMatch existing = matchMap.get(patternId);
        if (existing == null) {
            matchMap.put(patternId, new PatternMatch(pattern, matchType, matchedPhrase, wordCount, coverage));
        } else {
            existing.merge(matchType, matchedPhrase, wordCount, coverage);
        }
    }

    private List<PatternMatch> sortAndLimit(Map<Integer, PatternMatch> matchMap, int limit) {
        List<PatternMatch> results = new ArrayList<>(matchMap.values());
        results.sort(PATTERN_MATCH_COMPARATOR);

        if (limit > 0 && results.size() > limit) {
            return new ArrayList<>(results.subList(0, limit));
        }
        return results;
    }

    private String determineOverallMatchType(List<PatternMatch> ranked) {
        if (ranked == null || ranked.isEmpty()) return "none";
        return ranked.get(0).getMatchType();
    }

    /**
     * Reused from SearchSmartJava.updateFrequency().
     */
    public void updateFrequency(int scamPatternId) {
        ScamPattern pattern = patternsById.get(scamPatternId);
        if (pattern != null) {
            pattern.incrementFrequency();
        }
    }

    public int getPatternCount() {
        return patternsById.size();
    }

    public List<ScamPattern> getAllPatterns() {
        return new ArrayList<>(patternsById.values());
    }
}
