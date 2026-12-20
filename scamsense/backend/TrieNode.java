import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Single node in the ScamSense Trie.
 *
 * Reused directly from SearchSmartJava.TrieNode with minimal adaptation:
 * - productIds -> scamPatternIds
 * - Added fullPhraseIds so the Trie can distinguish an exact complete scam
 *   phrase match from a partial prefix match in O(1) after walking the path.
 */
public class TrieNode {
    // Next character -> child node.
    Map<Character, TrieNode> children = new HashMap<>();

    // Pattern IDs whose indexed full-phrase or token path passes through this node.
    // A Set prevents the same scam pattern ID from being stored twice at one node.
    Set<Integer> scamPatternIds = new HashSet<>();

    // Pattern IDs whose COMPLETE normalized phrase ends exactly at this node.
    Set<Integer> fullPhraseIds = new HashSet<>();
}
