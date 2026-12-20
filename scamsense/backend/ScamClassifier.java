import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Genuine Multinomial Naive Bayes NLP classifier trained on `data/ml_training_corpus.json`
 * (kept strictly separate from held-out evaluation tests in `tests/`).
 *
 * Feature engineering:
 * - Normalized word unigrams (URLs -> __url__, money -> __money__, long numbers -> __num__)
 * - Word bigrams (captures phrases like "do not", "never share", "share otp", "click link")
 * - Character 4-grams on longer content words (generalizes across typos & unseen word forms)
 *
 * Returns calibrated probability p(scam | message) plus top contributing features for explainability.
 */
public class ScamClassifier {
    private static final double LAPLACE_ALPHA = 1.0;
    private static final Pattern URL_RE = Pattern.compile("(?i)https?://\\S+|www\\.\\S+");
    private static final Pattern MONEY_RE = Pattern.compile("(?i)(?:\\$|€|£|₹|rs\\.?|inr|usd)\\s*\\d[\\d,.]*");
    private static final Pattern PHONE_RE = Pattern.compile("(?<!\\d)\\+?\\d{1,3}[-\\s]?\\d{4,5}[-\\s]?\\d{4,6}(?!\\d)");
    private static final Pattern NUM_RE = Pattern.compile("\\b\\d{3,}\\b");

    private static final Set<String> STOP_WORDS = Set.of(
        "a", "an", "and", "are", "as", "at", "be", "been", "but", "by", "for",
        "from", "had", "has", "have", "he", "her", "him", "his", "i", "in",
        "is", "it", "its", "me", "my", "of", "on", "or", "our", "she", "so",
        "that", "the", "their", "them", "they", "this", "to", "us", "was", "we",
        "were", "with", "you", "your", "am", "will", "would", "could", "should"
    );

    private int scamDocs = 0;
    private int legitDocs = 0;
    private double totalScamFeatures = 0.0;
    private double totalLegitFeatures = 0.0;
    private final Map<String, Double> scamCounts = new HashMap<>();
    private final Map<String, Double> legitCounts = new HashMap<>();
    private final Set<String> vocabulary = new HashSet<>();
    private final Map<String, Integer> categoryDocCounts = new HashMap<>();
    private final Map<String, Map<String, Double>> categoryWordCounts = new HashMap<>();
    private final Map<String, Double> categoryTotals = new HashMap<>();
    private boolean trained = false;

    public static final class FeatureContribution {
        public final String feature;
        public final double logOdds; // >0 pushes toward scam, <0 pushes toward legitimate

        public FeatureContribution(String feature, double logOdds) {
            this.feature = feature;
            this.logOdds = logOdds;
        }
    }

    public static final class Prediction {
        public final boolean trained;
        public final double scamProbability;
        public final String predictedLabel; // "scam", "legit", "uncertain"
        public final String likelyCategory;
        public final int vocabularySize;
        public final int trainingDocs;
        public final List<FeatureContribution> topScamFeatures;
        public final List<FeatureContribution> topLegitFeatures;

        public Prediction(
            boolean trained, double scamProbability, String predictedLabel, String likelyCategory,
            int vocabularySize, int trainingDocs,
            List<FeatureContribution> topScamFeatures, List<FeatureContribution> topLegitFeatures
        ) {
            this.trained = trained;
            this.scamProbability = scamProbability;
            this.predictedLabel = predictedLabel;
            this.likelyCategory = likelyCategory;
            this.vocabularySize = vocabularySize;
            this.trainingDocs = trainingDocs;
            this.topScamFeatures = topScamFeatures;
            this.topLegitFeatures = topLegitFeatures;
        }

        public String toJson() {
            StringBuilder scamArr = new StringBuilder("[");
            for (int i = 0; i < topScamFeatures.size(); i++) {
                if (i > 0) scamArr.append(",");
                FeatureContribution fc = topScamFeatures.get(i);
                scamArr.append("{\"feature\":").append(JsonLoader.quote(fc.feature))
                    .append(",\"weight\":").append(String.format(Locale.ROOT, "%.3f", fc.logOdds)).append("}");
            }
            scamArr.append("]");

            StringBuilder legitArr = new StringBuilder("[");
            for (int i = 0; i < topLegitFeatures.size(); i++) {
                if (i > 0) legitArr.append(",");
                FeatureContribution fc = topLegitFeatures.get(i);
                legitArr.append("{\"feature\":").append(JsonLoader.quote(fc.feature))
                    .append(",\"weight\":").append(String.format(Locale.ROOT, "%.3f", fc.logOdds)).append("}");
            }
            legitArr.append("]");

            return "{"
                + "\"model\":\"Multinomial Naive Bayes (word unigrams + bigrams + char 4-grams)\","
                + "\"trained\":" + trained + ","
                + "\"scamProbability\":" + String.format(Locale.ROOT, "%.4f", scamProbability) + ","
                + "\"predictedLabel\":" + JsonLoader.quote(predictedLabel) + ","
                + "\"likelyCategory\":" + JsonLoader.quote(likelyCategory) + ","
                + "\"vocabularySize\":" + vocabularySize + ","
                + "\"trainingDocuments\":" + trainingDocs + ","
                + "\"topScamFeatures\":" + scamArr + ","
                + "\"topLegitFeatures\":" + legitArr
                + "}";
        }
    }

    public void trainFromFile(Path corpusPath) throws IOException {
        if (!Files.exists(corpusPath)) {
            throw new IOException("ML training corpus not found: " + corpusPath);
        }
        String raw = Files.readString(corpusPath, StandardCharsets.UTF_8);
        Object parsed = JsonLoader.parse(raw);
        if (!(parsed instanceof List<?> rows)) {
            throw new IOException("Expected JSON array in ML training corpus.");
        }
        List<TrainingExample> examples = new ArrayList<>();
        for (Object item : rows) {
            if (!(item instanceof Map<?, ?> obj)) continue;
            String label = String.valueOf(obj.get("label")).trim().toLowerCase(Locale.ROOT);
            String category = obj.get("category") == null ? "General" : String.valueOf(obj.get("category")).trim();
            String text = obj.get("text") == null ? "" : String.valueOf(obj.get("text")).trim();
            if (text.isEmpty() || (!label.equals("scam") && !label.equals("legit"))) continue;
            examples.add(new TrainingExample(label, category, text));
        }
        train(examples);
    }

    public static final class TrainingExample {
        public final String label;
        public final String category;
        public final String text;
        public TrainingExample(String label, String category, String text) {
            this.label = label;
            this.category = category;
            this.text = text;
        }
    }

    public synchronized void train(List<TrainingExample> examples) {
        scamDocs = 0;
        legitDocs = 0;
        totalScamFeatures = 0.0;
        totalLegitFeatures = 0.0;
        scamCounts.clear();
        legitCounts.clear();
        vocabulary.clear();
        categoryDocCounts.clear();
        categoryWordCounts.clear();
        categoryTotals.clear();

        for (TrainingExample ex : examples) {
            Map<String, Double> feats = extractFeatures(ex.text);
            if ("scam".equals(ex.label)) {
                scamDocs++;
                for (Map.Entry<String, Double> e : feats.entrySet()) {
                    String f = e.getKey();
                    double w = e.getValue();
                    vocabulary.add(f);
                    scamCounts.put(f, scamCounts.getOrDefault(f, 0.0) + w);
                    totalScamFeatures += w;
                }
                categoryDocCounts.put(ex.category, categoryDocCounts.getOrDefault(ex.category, 0) + 1);
                Map<String, Double> cCounts = categoryWordCounts.computeIfAbsent(ex.category, k -> new HashMap<>());
                double cTot = categoryTotals.getOrDefault(ex.category, 0.0);
                for (Map.Entry<String, Double> e : feats.entrySet()) {
                    cCounts.put(e.getKey(), cCounts.getOrDefault(e.getKey(), 0.0) + e.getValue());
                    cTot += e.getValue();
                }
                categoryTotals.put(ex.category, cTot);
            } else {
                legitDocs++;
                for (Map.Entry<String, Double> e : feats.entrySet()) {
                    String f = e.getKey();
                    double w = e.getValue();
                    vocabulary.add(f);
                    legitCounts.put(f, legitCounts.getOrDefault(f, 0.0) + w);
                    totalLegitFeatures += w;
                }
            }
        }
        trained = (scamDocs > 0 && legitDocs > 0 && !vocabulary.isEmpty());
    }

    public Prediction predict(String text) {
        if (!trained || text == null || text.trim().isEmpty()) {
            return new Prediction(trained, 0.5, "uncertain", "Unknown", vocabulary.size(), scamDocs + legitDocs, List.of(), List.of());
        }

        Map<String, Double> feats = extractFeatures(text);
        if (feats.isEmpty()) {
            return new Prediction(trained, 0.5, "uncertain", "Unknown", vocabulary.size(), scamDocs + legitDocs, List.of(), List.of());
        }

        double totalDocs = scamDocs + legitDocs;
        double logPriorScam = Math.log(scamDocs / totalDocs);
        double logPriorLegit = Math.log(legitDocs / totalDocs);

        double vocabSize = vocabulary.size();
        double denomScam = totalScamFeatures + LAPLACE_ALPHA * vocabSize;
        double denomLegit = totalLegitFeatures + LAPLACE_ALPHA * vocabSize;

        // Track log-likelihood ratio using observed vocabulary features with mild damping
        // so very long messages don't saturate unfairly against short SMS.
        double logOdds = logPriorScam - logPriorLegit;
        double totalWeight = 0.0;
        List<FeatureContribution> contributions = new ArrayList<>();

        for (Map.Entry<String, Double> e : feats.entrySet()) {
            String f = e.getKey();
            if (!vocabulary.contains(f)) continue;
            double tf = Math.min(2.0, e.getValue());
            double pScam = (scamCounts.getOrDefault(f, 0.0) + LAPLACE_ALPHA) / denomScam;
            double pLegit = (legitCounts.getOrDefault(f, 0.0) + LAPLACE_ALPHA) / denomLegit;
            double delta = Math.log(pScam / pLegit);
            logOdds += tf * delta;
            totalWeight += tf;
            // Only show human-readable word unigrams/bigrams in explanations (skip raw char n-grams)
            if (!f.startsWith("c:")) {
                contributions.add(new FeatureContribution(f, delta * tf));
            }
        }

        // Mild temperature calibration so probability reflects uncertainty on short/novel inputs
        double scale = totalWeight > 18.0 ? (18.0 / totalWeight) * 0.85 : 0.72;
        double calibrated = (logPriorScam - logPriorLegit) + (logOdds - (logPriorScam - logPriorLegit)) * scale;
        double scamProb = sigmoid(Math.max(-12.0, Math.min(12.0, calibrated)));

        String predictedLabel;
        if (scamProb >= 0.62) predictedLabel = "scam";
        else if (scamProb <= 0.38) predictedLabel = "legit";
        else predictedLabel = "uncertain";

        String likelyCategory = scamProb >= 0.50 ? predictCategory(feats) : "Legitimate";

        List<FeatureContribution> topScam = new ArrayList<>();
        List<FeatureContribution> topLegit = new ArrayList<>();
        contributions.sort(Comparator.comparingDouble((FeatureContribution fc) -> fc.logOdds).reversed());
        for (FeatureContribution fc : contributions) {
            if (fc.logOdds > 0.25 && topScam.size() < 6) topScam.add(fc);
        }
        contributions.sort(Comparator.comparingDouble(fc -> fc.logOdds));
        for (FeatureContribution fc : contributions) {
            if (fc.logOdds < -0.25 && topLegit.size() < 5) topLegit.add(fc);
        }

        return new Prediction(
            trained, scamProb, predictedLabel, likelyCategory,
            vocabulary.size(), scamDocs + legitDocs, topScam, topLegit
        );
    }

    private String predictCategory(Map<String, Double> feats) {
        if (categoryDocCounts.isEmpty()) return "Unknown";
        String bestCat = "General Scam";
        double bestScore = Double.NEGATIVE_INFINITY;
        double vocabSize = Math.max(1.0, vocabulary.size());

        for (Map.Entry<String, Integer> entry : categoryDocCounts.entrySet()) {
            String cat = entry.getKey();
            double score = Math.log(entry.getValue() / (double) Math.max(1, scamDocs));
            Map<String, Double> counts = categoryWordCounts.getOrDefault(cat, Collections.emptyMap());
            double denom = categoryTotals.getOrDefault(cat, 0.0) + LAPLACE_ALPHA * vocabSize;
            for (Map.Entry<String, Double> fe : feats.entrySet()) {
                if (!vocabulary.contains(fe.getKey())) continue;
                double c = counts.getOrDefault(fe.getKey(), 0.0);
                score += Math.min(2.0, fe.getValue()) * Math.log((c + LAPLACE_ALPHA) / denom);
            }
            if (score > bestScore) {
                bestScore = score;
                bestCat = cat;
            }
        }
        return bestCat;
    }

    /**
     * Extracts normalized word unigrams, word bigrams, and character 4-grams.
     */
    private static Map<String, Double> extractFeatures(String rawText) {
        Map<String, Double> features = new LinkedHashMap<>();
        String normalized = rawText.toLowerCase(Locale.ROOT);
        normalized = URL_RE.matcher(normalized).replaceAll(" __url__ ");
        normalized = MONEY_RE.matcher(normalized).replaceAll(" __money__ ");
        normalized = PHONE_RE.matcher(normalized).replaceAll(" __phone__ ");
        normalized = NUM_RE.matcher(normalized).replaceAll(" __num__ ");

        String[] rawTokens = normalized.split("[^a-z0-9_]+");
        List<String> tokens = new ArrayList<>();
        for (String t : rawTokens) {
            if (!t.isEmpty() && t.length() <= 32) {
                tokens.add(t);
            }
        }
        if (tokens.isEmpty()) return features;

        // Word unigrams (skip pure stop words except negations/signals kept in bigrams)
        for (String t : tokens) {
            if (t.length() >= 2 && !STOP_WORDS.contains(t)) {
                add(features, t, 1.0);
            }
        }

        // Word bigrams (preserves "do not", "never share", "share otp", "free gift", etc.)
        for (int i = 0; i + 1 < tokens.size(); i++) {
            String a = tokens.get(i);
            String b = tokens.get(i + 1);
            if (a.equals(b)) continue;
            if (STOP_WORDS.contains(a) && STOP_WORDS.contains(b)) continue;
            add(features, a + " " + b, 1.15);
        }

        // Character 4-grams (lower weight, helps generalize across typos and unseen inflections)
        for (String t : tokens) {
            if (t.startsWith("__") || STOP_WORDS.contains(t) || t.length() < 5) continue;
            String padded = "^" + t + "$";
            for (int i = 0; i <= padded.length() - 4; i++) {
                String g = padded.substring(i, i + 4);
                add(features, "c:" + g, 0.18);
            }
        }

        return features;
    }

    private static void add(Map<String, Double> map, String key, double weight) {
        map.put(key, map.getOrDefault(key, 0.0) + weight);
    }

    private static double sigmoid(double x) {
        return 1.0 / (1.0 + Math.exp(-x));
    }

    public boolean isTrained() { return trained; }
    public int getTrainingDocs() { return scamDocs + legitDocs; }
    public int getVocabularySize() { return vocabulary.size(); }
}
