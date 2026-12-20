import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Naive Linear Search baseline adapted from SearchSmartJava.LinearSearch.
 *
 * Scans every ScamPattern sequentially without any Trie index.
 * Used strictly as a performance and correctness baseline against Trie.
 */
public class LinearSearch {
    private static final int DEFAULT_TYPO_DISTANCE = 1;
    private static final int MIN_TYPO_QUERY_LENGTH = 4;
    private static final int MIN_PHRASE_TYPO_LENGTH = 10;

    private LinearSearch() {
        // Utility class
    }

    /**
     * Simple single-query linear search mirroring SearchSmartJava.LinearSearch.search().
     * Scans every pattern checking exact match, prefix match, and token-prefix match.
     */
    public static List<ScamPattern> search(List<ScamPattern> patterns, String rawQuery) {
        String normalizedQuery = MessageProcessor.normalize(rawQuery);
        List<String> queryTokens = MessageProcessor.tokenize(rawQuery);

        if (normalizedQuery.isEmpty()) {
            return new ArrayList<>();
        }
        if (queryTokens.size() == 1 && MessageProcessor.isGenericWord(queryTokens.get(0))) {
            return new ArrayList<>();
        }

        List<ScamPattern> matches = new ArrayList<>();

        for (ScamPattern pattern : patterns) {
            String fullPhrase = MessageProcessor.normalize(pattern.getPhrase());

            boolean fullPhraseMatch = fullPhrase.startsWith(normalizedQuery);
            boolean allTokensMatch = !queryTokens.isEmpty() && !MessageProcessor.isAllGeneric(queryTokens);

            if (allTokensMatch) {
                List<String> patternTokens = MessageProcessor.tokenize(pattern.getPhrase());
                for (String queryToken : queryTokens) {
                    boolean tokenFound = false;
                    for (String patternToken : patternTokens) {
                        if (patternToken.startsWith(queryToken)) {
                            tokenFound = true;
                            break;
                        }
                    }
                    if (!tokenFound) {
                        allTokensMatch = false;
                        break;
                    }
                }
            }

            if (fullPhraseMatch || allTokensMatch) {
                matches.add(pattern);
            }
        }

        matches.sort(
            Comparator.comparingDouble(ScamPattern::getFrequency).reversed()
                .thenComparing(p -> p.getPhrase().toLowerCase(Locale.ROOT))
        );

        return matches;
    }

    /**
     * Full-message linear search equivalent to Trie.analyzeMessage() so benchmarking
     * and result-equivalence comparisons are completely fair.
     *
     * Note: No Trie or pre-built index is used here; every extracted phrase is
     * checked linearly against every ScamPattern in the list.
     */
    public static SearchResult analyzeMessage(List<ScamPattern> patterns, String rawMessage, int limit) {
        long startNanos = System.nanoTime();

        String normalizedFull = MessageProcessor.normalize(rawMessage);
        List<String> fullTokens = MessageProcessor.tokenize(rawMessage);

        if (normalizedFull.isEmpty()) {
            return new SearchResult(
                rawMessage, "", "none", "Linear Search",
                new ArrayList<>(), 0, System.nanoTime() - startNanos, new ArrayList<>()
            );
        }

        if (fullTokens.size() == 1 && MessageProcessor.isGenericWord(fullTokens.get(0))) {
            return new SearchResult(
                rawMessage, normalizedFull, "none", "Linear Search",
                new ArrayList<>(), 0, System.nanoTime() - startNanos, new ArrayList<>()
            );
        }

        Map<Integer, PatternMatch> matchMap = new LinkedHashMap<>();
        List<String> extractedPhrases = new ArrayList<>();

        // Handle single-word query directly.
        if (fullTokens.size() == 1) {
            String queryWord = fullTokens.get(0);
            extractedPhrases.add(queryWord);

            for (ScamPattern pattern : patterns) {
                String compactPattern = MessageProcessor.normalize(pattern.getPhrase());
                List<String> patternTokens = MessageProcessor.tokenize(pattern.getPhrase());
                int patternWordCount = Math.max(1, patternTokens.size());

                if (compactPattern.equals(queryWord)) {
                    recordMatch(matchMap, pattern, PatternMatch.EXACT_PHRASE, queryWord, 1, patternWordCount);
                } else if (compactPattern.startsWith(queryWord) || anyTokenStartsWith(patternTokens, queryWord)) {
                    recordMatch(matchMap, pattern, PatternMatch.PARTIAL_PHRASE, queryWord, 1, patternWordCount);
                }
            }

            if (matchMap.isEmpty() && queryWord.length() >= MIN_TYPO_QUERY_LENGTH) {
                for (ScamPattern pattern : patterns) {
                    String compactPattern = MessageProcessor.normalize(pattern.getPhrase());
                    List<String> patternTokens = MessageProcessor.tokenize(pattern.getPhrase());
                    int patternWordCount = Math.max(1, patternTokens.size());
                    if (isWithinPrefixEditDistance(queryWord, compactPattern, DEFAULT_TYPO_DISTANCE)
                        || anyTokenWithinPrefixEditDistance(queryWord, patternTokens, DEFAULT_TYPO_DISTANCE)) {
                        recordMatch(matchMap, pattern, PatternMatch.TYPO_MATCH, queryWord, 1, patternWordCount);
                    }
                }
            }

            List<PatternMatch> ranked = sortAndLimit(matchMap, limit);
            return new SearchResult(
                rawMessage, normalizedFull,
                ranked.isEmpty() ? "none" : ranked.get(0).getMatchType(),
                "Linear Search", ranked, matchMap.size(),
                System.nanoTime() - startNanos, extractedPhrases
            );
        }

        // Multi-word or full-message scan using the exact same clause/n-gram extraction.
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

            boolean clauseMatched = false;
            for (String phrase : clauseNGrams) {
                String compact = MessageProcessor.normalize(phrase);
                List<String> phraseTokens = MessageProcessor.tokenize(phrase);
                int wordCount = phraseTokens.size();

                boolean meaningfulPartial =
                    wordCount >= 3 && !MessageProcessor.isAllGeneric(phraseTokens)
                    || (wordCount == 2 && MessageProcessor.countMeaningfulTokens(phraseTokens) >= 1 && clauses.size() == 1 && clauseTokens.size() <= 4)
                    || (wordCount >= 4);

                boolean isShortDirectQuery = clauses.size() == 1 && clauseTokens.size() <= 4;

                for (ScamPattern pattern : patterns) {
                    String compactPattern = MessageProcessor.normalize(pattern.getPhrase());
                    int patternWordCount = Math.max(1, MessageProcessor.tokenize(pattern.getPhrase()).size());

                    if (compactPattern.equals(compact)) {
                        recordMatch(matchMap, pattern, PatternMatch.EXACT_PHRASE, phrase, wordCount, patternWordCount);
                        clauseMatched = true;
                    } else if (meaningfulPartial && compactPattern.startsWith(compact)) {
                        double coverage = (double) wordCount / patternWordCount;
                        if (isShortDirectQuery || coverage >= 0.5 || wordCount >= 3) {
                            recordMatch(matchMap, pattern, PatternMatch.PARTIAL_PHRASE, phrase, wordCount, patternWordCount);
                            clauseMatched = true;
                        }
                    }
                }
            }

            if (!clauseMatched) {
                // Short multi-word token fallback.
                if (clauses.size() == 1 && clauseTokens.size() <= 5 && !MessageProcessor.isAllGeneric(clauseTokens)) {
                    for (ScamPattern pattern : patterns) {
                        List<String> patternTokens = MessageProcessor.tokenize(pattern.getPhrase());
                        if (allTokensPrefixMatch(clauseTokens, patternTokens)) {
                            recordMatch(
                                matchMap, pattern, PatternMatch.TOKEN_MATCH,
                                String.join(" ", clauseTokens), clauseTokens.size(), Math.max(1, patternTokens.size())
                            );
                            clauseMatched = true;
                        }
                    }
                }

                // Typo-tolerant fallback.
                if (!clauseMatched) {
                    for (String phrase : clauseNGrams) {
                        List<String> phraseTokens = MessageProcessor.tokenize(phrase);
                        String compact = MessageProcessor.normalize(phrase);
                        if (phraseTokens.size() < 2 || compact.length() < MIN_PHRASE_TYPO_LENGTH) continue;
                        if (MessageProcessor.isAllGeneric(phraseTokens)) continue;

                        boolean foundTypo = false;
                        for (ScamPattern pattern : patterns) {
                            String compactPattern = MessageProcessor.normalize(pattern.getPhrase());
                            int patternWordCount = Math.max(1, MessageProcessor.tokenize(pattern.getPhrase()).size());
                            if (isWithinPrefixEditDistance(compact, compactPattern, DEFAULT_TYPO_DISTANCE)) {
                                recordMatch(matchMap, pattern, PatternMatch.TYPO_MATCH, phrase, phraseTokens.size(), patternWordCount);
                                foundTypo = true;
                            }
                        }
                        if (foundTypo) break;
                    }
                }
            }
        }

        List<PatternMatch> ranked = sortAndLimit(matchMap, limit);
        String overallMatchType = ranked.isEmpty() ? "none" : ranked.get(0).getMatchType();
        long elapsedNanos = System.nanoTime() - startNanos;

        return new SearchResult(
            rawMessage, normalizedFull, overallMatchType, "Linear Search",
            ranked, matchMap.size(), elapsedNanos, extractedPhrases
        );
    }

    // ------------------------- HELPERS -------------------------

    private static boolean anyTokenStartsWith(List<String> patternTokens, String prefix) {
        for (String token : patternTokens) {
            if (token.startsWith(prefix)) return true;
        }
        return false;
    }

    private static boolean allTokensPrefixMatch(List<String> queryTokens, List<String> patternTokens) {
        for (String queryToken : queryTokens) {
            if (!anyTokenStartsWith(patternTokens, queryToken)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks whether query is within maxDistance edits of any prefix of target,
     * mirroring Trie.typoDfs() semantics for fair Linear Search comparison.
     */
    private static boolean isWithinPrefixEditDistance(String query, String target, int maxDistance) {
        int qLen = query.length();
        int tLen = target.length();

        int[] prev = new int[qLen + 1];
        for (int j = 0; j <= qLen; j++) prev[j] = j;

        for (int i = 1; i <= tLen; i++) {
            int[] curr = new int[qLen + 1];
            curr[0] = i;
            int minInRow = curr[0];
            char ch = target.charAt(i - 1);

            for (int j = 1; j <= qLen; j++) {
                int insertCost = curr[j - 1] + 1;
                int deleteCost = prev[j] + 1;
                int replaceCost = prev[j - 1] + (query.charAt(j - 1) == ch ? 0 : 1);
                curr[j] = Math.min(insertCost, Math.min(deleteCost, replaceCost));
                if (curr[j] < minInRow) minInRow = curr[j];
            }

            if (curr[qLen] <= maxDistance) {
                return true;
            }
            if (minInRow > maxDistance && i >= qLen - maxDistance) {
                return false;
            }
            prev = curr;
        }
        return false;
    }

    private static boolean anyTokenWithinPrefixEditDistance(String query, List<String> tokens, int maxDistance) {
        for (String token : tokens) {
            if (isWithinPrefixEditDistance(query, token, maxDistance)) {
                return true;
            }
        }
        return false;
    }

    private static void recordMatch(
        Map<Integer, PatternMatch> matchMap,
        ScamPattern pattern,
        String matchType,
        String matchedPhrase,
        int wordCount,
        int patternWordCount
    ) {
        double coverage = Math.min(1.0, (double) wordCount / patternWordCount);
        PatternMatch existing = matchMap.get(pattern.getId());
        if (existing == null) {
            matchMap.put(pattern.getId(), new PatternMatch(pattern, matchType, matchedPhrase, wordCount, coverage));
        } else {
            existing.merge(matchType, matchedPhrase, wordCount, coverage);
        }
    }

    private static List<PatternMatch> sortAndLimit(Map<Integer, PatternMatch> matchMap, int limit) {
        List<PatternMatch> results = new ArrayList<>(matchMap.values());
        results.sort(Trie.PATTERN_MATCH_COMPARATOR);
        if (limit > 0 && results.size() > limit) {
            return new ArrayList<>(results.subList(0, limit));
        }
        return results;
    }
}
