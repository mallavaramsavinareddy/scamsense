import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Stage 1 terminal test harness verifying the core ScamSense algorithm:
 * - Exact phrase match
 * - Partial phrase prefix match
 * - Full-message n-gram detection across multiple categories
 * - Token-based matching
 * - Generic-word filtering ("account", "update", "click")
 * - Typo tolerance (Levenshtein distance <= 1)
 * - Duplicate removal
 * - Ranking priority
 * - Empty input and no-match handling
 * - Equivalence between Trie and Linear Search
 */
public class Stage1Test {

    public static void main(String[] args) {
        List<ScamPattern> patterns = Arrays.asList(
            new ScamPattern(
                101,
                "Update your KYC immediately",
                "KYC Fraud",
                "Pressures recipients to submit identity verification documents urgently.",
                Arrays.asList("Creates urgency", "Requests account verification"),
                Arrays.asList("Verify directly through your official bank app"),
                10
            ),
            new ScamPattern(
                102,
                "Your bank account will be blocked",
                "Banking Fraud",
                "Threatens account suspension to trigger panic.",
                Arrays.asList("Uses fear of account lock", "Vague sender identity"),
                Arrays.asList("Contact your bank using the official helpline"),
                12
            ),
            new ScamPattern(
                103,
                "Verify your account through this link",
                "Phishing",
                "Directs users to a potentially malicious verification URL.",
                Arrays.asList("Contains an unexpected link", "Requests account login"),
                Arrays.asList("Do not click unknown links", "Type official URLs manually"),
                9
            ),
            new ScamPattern(
                104,
                "Share your OTP to confirm cancellation",
                "OTP Fraud",
                "Tricks victims into revealing a one-time password.",
                Arrays.asList("Asks for confidential OTP", "Mentions urgent cancellation"),
                Arrays.asList("Never share OTPs with anyone"),
                11
            ),
            new ScamPattern(
                105,
                "Congratulations you have won a lottery prize",
                "Lottery and Prize Scams",
                "Claims an unexpected lottery win to collect fees or details.",
                Arrays.asList("Too-good-to-be-true prize", "Unexpected win"),
                Arrays.asList("Ignore unsolicited prize messages"),
                8
            ),
            new ScamPattern(
                106,
                "Receive refund via UPI collect request",
                "UPI Fraud",
                "Disguises a debit request as a refund.",
                Arrays.asList("Confuses receiving money with approving a collect request"),
                Arrays.asList("Never enter your UPI PIN to receive money"),
                7
            )
        );

        Trie trie = new Trie();
        long buildStart = System.nanoTime();
        trie.build(patterns);
        long buildNanos = System.nanoTime() - buildStart;
        System.out.printf("Built Trie with %d patterns in %.4f ms.%n%n",
            trie.getPatternCount(), buildNanos / 1_000_000.0);

        String[] testCases = new String[] {
            "Update your KYC immediately",
            "Update your KYC",
            "Dear customer, your bank account will be blocked. Update your KYC immediately using this link.",
            "kyc update",
            "kyc blocked",
            "Update your KYCC immediately",
            "Dear customer, please update your KYCC immediately.",
            "lottry",
            "lottrey",
            "account",
            "update",
            "click",
            "Dear customer, please update your contact details.",
            "Hello, are we still meeting at 5 PM for the project review?",
            "   "
        };

        String[] labels = new String[] {
            "1. Exact complete phrase",
            "2. Partial phrase prefix",
            "3. Full message with multiple patterns",
            "4a. Multi-word token match (both in pattern 101)",
            "4b. Multi-word token intersection (not in same pattern)",
            "5. Typo tolerance (exact phrase with typo)",
            "6. Typo tolerance inside full message",
            "7a. Single-word typo tolerance (1 edit: 'lottry')",
            "7b. Single-word typo beyond 1 edit ('lottrey' = 2 edits)",
            "8. Generic word filter: 'account'",
            "9. Generic word filter: 'update'",
            "10. Generic word filter: 'click'",
            "11. Benign sentence containing 'update your'",
            "12. No-match benign message",
            "13. Empty / whitespace input"
        };

        int equivalentCount = 0;

        for (int i = 0; i < testCases.length; i++) {
            System.out.println("============================================================");
            System.out.println("TEST " + labels[i]);
            System.out.println("------------------------------------------------------------");

            SearchResult trieResult = trie.analyzeMessage(testCases[i], 10);
            SearchResult linearResult = LinearSearch.analyzeMessage(patterns, testCases[i], 10);

            trieResult.print();

            Set<Integer> trieIds = extractIds(trieResult);
            Set<Integer> linearIds = extractIds(linearResult);
            boolean equivalent = trieIds.equals(linearIds);
            if (equivalent) equivalentCount++;

            System.out.printf("Linear Search match count: %d (%.4f ms) | Equivalent IDs: %s%n%n",
                linearResult.getTotalMatches(), linearResult.getExecutionTimeMillis(), equivalent ? "YES" : "NO " + linearIds + " vs " + trieIds);
        }

        // Test duplicate removal explicitly:
        // Message contains BOTH "update your kyc" AND "update your kyc immediately".
        System.out.println("============================================================");
        System.out.println("TEST 14. Duplicate removal verification");
        System.out.println("------------------------------------------------------------");
        SearchResult dupResult = trie.analyzeMessage("Update your KYC immediately. Please update your KYC.", 10);
        dupResult.print();
        Set<Integer> uniqueIds = extractIds(dupResult);
        System.out.println("Total returned rows: " + dupResult.getMatches().size()
            + " | Unique pattern IDs: " + uniqueIds.size()
            + " | No duplicates: " + (dupResult.getMatches().size() == uniqueIds.size()));

        System.out.println("\n============================================================");
        System.out.println("SUMMARY: Trie/Linear equivalence passed " + equivalentCount + "/" + testCases.length + " test cases.");
    }

    private static Set<Integer> extractIds(SearchResult result) {
        Set<Integer> ids = new HashSet<>();
        for (PatternMatch match : result.getMatches()) {
            ids.add(match.getPattern().getId());
        }
        return ids;
    }
}
