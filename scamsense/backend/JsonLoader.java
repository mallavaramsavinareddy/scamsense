import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Lightweight, zero-dependency JSON parser and serializer tailored for ScamSense.
 *
 * Avoids pulling in Spring Boot, Jackson, or Gson so the backend runs using only
 * the standard JDK.
 */
public class JsonLoader {

    private JsonLoader() {
        // Utility class
    }

    /**
     * Loads ScamPattern objects from a JSON array file (e.g. data/scam_patterns.json).
     */
    public static List<ScamPattern> loadPatterns(Path jsonFile) throws IOException {
        String raw = Files.readString(jsonFile, StandardCharsets.UTF_8);
        Object parsed = new SimpleJsonParser(raw).parseValue();

        if (!(parsed instanceof List<?> list)) {
            throw new IOException("Expected a JSON array in " + jsonFile);
        }

        List<ScamPattern> patterns = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof java.util.Map<?, ?> obj)) {
                continue;
            }
            int id = toInt(obj.get("id"), patterns.size() + 1);
            String phrase = toStringValue(obj.get("phrase"));
            String category = toStringValue(obj.get("category"));
            String description = toStringValue(obj.get("description"));
            List<String> warningSigns = toStringList(obj.get("warningSigns"));
            List<String> safetyAdvice = toStringList(obj.get("safetyAdvice"));
            double frequency = toDouble(obj.get("frequency"), 1.0);

            patterns.add(new ScamPattern(id, phrase, category, description, warningSigns, safetyAdvice, frequency));
        }

        return patterns;
    }

    /**
     * Parses any valid JSON value (object, array, string, number, boolean, or null).
     */
    public static Object parse(String json) {
        return new SimpleJsonParser(json).parseValue();
    }

    /**
     * Parses a JSON object string into a String->Object map (used for HTTP request bodies).
     */
    @SuppressWarnings("unchecked")
    public static java.util.Map<String, Object> parseObject(String json) {
        Object parsed = new SimpleJsonParser(json).parseValue();
        if (parsed instanceof java.util.Map<?, ?> map) {
            return (java.util.Map<String, Object>) map;
        }
        throw new IllegalArgumentException("Expected a JSON object");
    }

    /**
     * Escapes a Java string for safe embedding in a JSON string literal.
     */
    public static String escape(String value) {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static String quote(String value) {
        return "\"" + escape(value) + "\"";
    }

    public static String toJsonStringArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        if (items != null) {
            for (int i = 0; i < items.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(quote(items.get(i)));
            }
        }
        sb.append("]");
        return sb.toString();
    }

    public static String patternToJson(ScamPattern p) {
        return "{"
            + "\"id\":" + p.getId() + ","
            + "\"phrase\":" + quote(p.getPhrase()) + ","
            + "\"category\":" + quote(p.getCategory()) + ","
            + "\"description\":" + quote(p.getDescription()) + ","
            + "\"warningSigns\":" + toJsonStringArray(p.getWarningSigns()) + ","
            + "\"safetyAdvice\":" + toJsonStringArray(p.getSafetyAdvice()) + ","
            + "\"frequency\":" + p.getFrequency()
            + "}";
    }

    public static String patternsToJson(List<ScamPattern> patterns) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < patterns.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(patternToJson(patterns.get(i)));
        }
        sb.append("]");
        return sb.toString();
    }

    public static String matchToJson(PatternMatch m) {
        ScamPattern p = m.getPattern();
        List<String> allPhrases = new ArrayList<>(m.getAllMatchedPhrases());
        return "{"
            + "\"id\":" + p.getId() + ","
            + "\"phrase\":" + quote(p.getPhrase()) + ","
            + "\"category\":" + quote(p.getCategory()) + ","
            + "\"description\":" + quote(p.getDescription()) + ","
            + "\"warningSigns\":" + toJsonStringArray(p.getWarningSigns()) + ","
            + "\"safetyAdvice\":" + toJsonStringArray(p.getSafetyAdvice()) + ","
            + "\"frequency\":" + p.getFrequency() + ","
            + "\"matchType\":" + quote(m.getMatchType()) + ","
            + "\"matchedPhrase\":" + quote(m.getMatchedPhrase()) + ","
            + "\"matchedWordCount\":" + m.getMatchedWordCount() + ","
            + "\"matchedPhraseCount\":" + m.getMatchedPhraseCount() + ","
            + "\"coverage\":" + String.format(java.util.Locale.ROOT, "%.4f", m.getCoverage()) + ","
            + "\"allMatchedPhrases\":" + toJsonStringArray(allPhrases)
            + "}";
    }

    public static String searchResultToJson(SearchResult result) {
        StringBuilder matchesJson = new StringBuilder("[");
        List<PatternMatch> matches = result.getMatches();
        for (int i = 0; i < matches.size(); i++) {
            if (i > 0) matchesJson.append(",");
            matchesJson.append(matchToJson(matches.get(i)));
        }
        matchesJson.append("]");

        java.util.Set<String> categories = new java.util.LinkedHashSet<>();
        for (PatternMatch m : matches) {
            categories.add(m.getPattern().getCategory());
        }

        String statusMessage = matches.isEmpty()
            ? "No matching scam patterns found in our current database. This does not guarantee that the message is safe."
            : "Potential scam-related patterns matched in our demonstration database. A phrase match alone does not prove fraud—always verify independently.";

        return "{"
            + "\"algorithm\":" + quote(result.getAlgorithm()) + ","
            + "\"originalQuery\":" + quote(result.getOriginalQuery()) + ","
            + "\"normalizedQuery\":" + quote(result.getNormalizedQuery()) + ","
            + "\"matchType\":" + quote(result.getMatchType()) + ","
            + "\"totalMatches\":" + result.getTotalMatches() + ","
            + "\"executionTimeNanos\":" + result.getExecutionTimeNanos() + ","
            + "\"executionTimeMs\":" + String.format(java.util.Locale.ROOT, "%.4f", result.getExecutionTimeMillis()) + ","
            + "\"categories\":" + toJsonStringArray(new ArrayList<>(categories)) + ","
            + "\"extractedPhraseCount\":" + result.getExtractedPhrases().size() + ","
            + "\"statusMessage\":" + quote(statusMessage) + ","
            + "\"matches\":" + matchesJson
            + "}";
    }

    private static String toStringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static int toInt(Object value, int fallback) {
        if (value instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static double toDouble(Object value, double fallback) {
        if (value instanceof Number n) return n.doubleValue();
        try {
            return Double.parseDouble(String.valueOf(value));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static List<String> toStringList(Object value) {
        List<String> out = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item != null) out.add(String.valueOf(item));
            }
        }
        return out;
    }

    /**
     * Minimal recursive-descent JSON parser supporting objects, arrays,
     * strings (with standard escapes), numbers, booleans, and null.
     */
    private static class SimpleJsonParser {
        private final String input;
        private int pos = 0;

        SimpleJsonParser(String input) {
            this.input = input == null ? "" : input;
        }

        Object parseValue() {
            skipWhitespace();
            if (pos >= input.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON input");
            }
            char c = input.charAt(pos);
            return switch (c) {
                case '{' -> parseObject();
                case '[' -> parseArray();
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> parseNumber();
            };
        }

        private java.util.Map<String, Object> parseObject() {
            java.util.Map<String, Object> map = new java.util.LinkedHashMap<>();
            pos++; // skip '{'
            skipWhitespace();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (pos < input.length()) {
                skipWhitespace();
                String key = parseString();
                skipWhitespace();
                expect(':');
                Object val = parseValue();
                map.put(key, val);
                skipWhitespace();
                char next = peek();
                if (next == '}') {
                    pos++;
                    return map;
                }
                expect(',');
            }
            throw new IllegalArgumentException("Unterminated JSON object");
        }

        private List<Object> parseArray() {
            List<Object> list = new ArrayList<>();
            pos++; // skip '['
            skipWhitespace();
            if (peek() == ']') {
                pos++;
                return list;
            }
            while (pos < input.length()) {
                list.add(parseValue());
                skipWhitespace();
                char next = peek();
                if (next == ']') {
                    pos++;
                    return list;
                }
                expect(',');
            }
            throw new IllegalArgumentException("Unterminated JSON array");
        }

        private String parseString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (pos < input.length()) {
                char c = input.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= input.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence");
                    }
                    char esc = input.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > input.length()) {
                                throw new IllegalArgumentException("Invalid unicode escape");
                            }
                            String hex = input.substring(pos, pos + 4);
                            sb.append((char) Integer.parseInt(hex, 16));
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid escape char: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object parseLiteral(String literal, Object value) {
            if (input.startsWith(literal, pos)) {
                pos += literal.length();
                return value;
            }
            throw new IllegalArgumentException("Invalid literal at position " + pos);
        }

        private Number parseNumber() {
            int start = pos;
            if (peek() == '-') pos++;
            while (pos < input.length() && Character.isDigit(input.charAt(pos))) pos++;
            boolean isDecimal = false;
            if (pos < input.length() && input.charAt(pos) == '.') {
                isDecimal = true;
                pos++;
                while (pos < input.length() && Character.isDigit(input.charAt(pos))) pos++;
            }
            if (pos < input.length() && (input.charAt(pos) == 'e' || input.charAt(pos) == 'E')) {
                isDecimal = true;
                pos++;
                if (pos < input.length() && (input.charAt(pos) == '+' || input.charAt(pos) == '-')) pos++;
                while (pos < input.length() && Character.isDigit(input.charAt(pos))) pos++;
            }
            String num = input.substring(start, pos);
            if (num.isEmpty() || num.equals("-")) {
                throw new IllegalArgumentException("Invalid number at position " + start);
            }
            if (isDecimal) {
                return Double.parseDouble(num);
            }
            try {
                return Long.parseLong(num);
            } catch (NumberFormatException ex) {
                return Double.parseDouble(num);
            }
        }

        private void skipWhitespace() {
            while (pos < input.length() && Character.isWhitespace(input.charAt(pos))) {
                pos++;
            }
        }

        private char peek() {
            if (pos >= input.length()) return '\0';
            return input.charAt(pos);
        }

        private void expect(char expected) {
            if (pos >= input.length() || input.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at position " + pos);
            }
            pos++;
        }
    }
}
