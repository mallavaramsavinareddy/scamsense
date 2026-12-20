import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Explainable Risk Assessment Engine.
 *
 * Produces a 0-100 risk score and classifies items strictly into:
 *   - Malicious
 *   - Suspicious
 *   - Safe
 *   - Inconclusive  (never labels unknown inputs as Safe just because no threat was found)
 */
public class RiskAssessmentEngine {
    public static final String CLASS_SAFE = "Safe";
    public static final String CLASS_SUSPICIOUS = "Suspicious";
    public static final String CLASS_MALICIOUS = "Malicious";
    public static final String CLASS_INCONCLUSIVE = "Inconclusive";

    public static final class Assessment {
        public final String targetType; // "url" or "message"
        public final int riskScore;
        public final String classification;
        public final String confidence; // "High", "Medium", "Low"
        public final String timestamp;
        public final List<String> reasons;
        public final List<RiskIndicator> indicators;
        public final List<String> sourcesConsulted;
        public final String limitations;

        public Assessment(
            String targetType, int riskScore, String classification, String confidence,
            String timestamp, List<String> reasons, List<RiskIndicator> indicators,
            List<String> sourcesConsulted, String limitations
        ) {
            this.targetType = targetType;
            this.riskScore = riskScore;
            this.classification = classification;
            this.confidence = confidence;
            this.timestamp = timestamp;
            this.reasons = reasons;
            this.indicators = indicators;
            this.sourcesConsulted = sourcesConsulted;
            this.limitations = limitations;
        }

        public String toJson() {
            StringBuilder indArr = new StringBuilder("[");
            for (int i = 0; i < indicators.size(); i++) {
                if (i > 0) indArr.append(",");
                indArr.append(indicators.get(i).toJson());
            }
            indArr.append("]");

            return "{"
                + "\"targetType\":" + JsonLoader.quote(targetType) + ","
                + "\"riskScore\":" + riskScore + ","
                + "\"classification\":" + JsonLoader.quote(classification) + ","
                + "\"confidence\":" + JsonLoader.quote(confidence) + ","
                + "\"timestamp\":" + JsonLoader.quote(timestamp) + ","
                + "\"reasons\":" + JsonLoader.toJsonStringArray(reasons) + ","
                + "\"indicators\":" + indArr + ","
                + "\"sourcesConsulted\":" + JsonLoader.toJsonStringArray(sourcesConsulted) + ","
                + "\"limitations\":" + JsonLoader.quote(limitations)
                + "}";
        }
    }

    private RiskAssessmentEngine() {
    }

    /**
     * Evaluates a URL scan from lexical analysis, passive domain/DNS/RDAP/TLS inspection,
     * and external threat intelligence sources.
     */
    public static Assessment assessUrl(
        UrlAnalyzer.LexicalReport lexical,
        DomainIntelService.DomainIntelReport domain,
        ThreatIntelService.ThreatIntelReport intel
    ) {
        List<RiskIndicator> all = new ArrayList<>();
        all.addAll(intel.indicators);
        all.addAll(lexical.indicators);
        all.addAll(domain.indicators);
        all = deduplicateIndicators(all);

        int positiveScore = 0;
        int negativeOffset = 0;
        boolean hasCritical = false;
        boolean hasHigh = false;
        boolean hasMedium = false;
        for (RiskIndicator ind : all) {
            if (ind.getWeight() >= 0) positiveScore += ind.getWeight();
            else negativeOffset += ind.getWeight();
            if (RiskIndicator.SEV_CRITICAL.equals(ind.getSeverity())) hasCritical = true;
            if (RiskIndicator.SEV_HIGH.equals(ind.getSeverity())) hasHigh = true;
            if (RiskIndicator.SEV_MEDIUM.equals(ind.getSeverity())) hasMedium = true;
        }

        boolean tiMalicious = intel.sources.stream().anyMatch(s -> "FLAGGED".equals(s.status) && "MALICIOUS".equals(s.verdict));
        boolean tiSuspicious = intel.sources.stream().anyMatch(s -> "FLAGGED".equals(s.status) && "SUSPICIOUS".equals(s.verdict));

        // Benign age/TLS signals never mask real medium, high, or critical risk indicators.
        int rawScore = (hasCritical || hasHigh || hasMedium || tiMalicious || tiSuspicious)
            ? positiveScore
            : positiveScore + negativeOffset;

        // Clamp 0..100
        int score = Math.max(0, Math.min(100, rawScore));
        if (tiMalicious) score = Math.max(score, 85);
        else if (tiSuspicious) score = Math.max(score, 55);

        String classification;
        String confidence;
        if (tiMalicious || score >= 65) {
            classification = CLASS_MALICIOUS;
            confidence = tiMalicious ? "High" : "Medium";
        } else if (tiSuspicious || score >= 30 || (hasCritical || hasHigh)) {
            classification = CLASS_SUSPICIOUS;
            confidence = (tiSuspicious || hasCritical) ? "High" : "Medium";
        } else {
            // Strict rule: NEVER label an unknown URL Safe just because no threat was found!
            // Only genuine NO_MATCH (cleanSources) counts — NOT_FOUND, QUEUED, ERROR, RATE_LIMITED do NOT.
            boolean enoughTi = intel.cleanSources >= 2 && intel.flaggedSources == 0;
            boolean validDns = "OK".equals(domain.dns.status);
            boolean establishedDomain = "OK".equals(domain.rdap.status) && domain.rdap.domainAgeDays != null && domain.rdap.domainAgeDays >= 180;
            boolean validTls = "OK".equals(domain.tls.status);
            if (score < 20 && enoughTi && validDns && establishedDomain && validTls && !hasMedium && !hasHigh && !hasCritical) {
                classification = CLASS_SAFE;
                confidence = intel.cleanSources >= 3 ? "High" : "Medium";
            } else {
                classification = CLASS_INCONCLUSIVE;
                confidence = intel.cleanSources == 0 ? "Low" : "Medium";
            }
        }

        sortIndicators(all);
        List<String> sources = new ArrayList<>();
        sources.add("URL Lexical Analysis");
        if (!"SKIPPED".equals(domain.dns.status)) sources.add(domain.dns.source + " (" + domain.dns.status + ")");
        if (!"SKIPPED".equals(domain.rdap.status)) sources.add(domain.rdap.source + " (" + domain.rdap.status + ")");
        if (!"SKIPPED".equals(domain.tls.status)) sources.add("TLS Certificate Inspection (" + domain.tls.status + ")");
        for (ThreatIntelService.SourceResult sr : intel.sources) {
            sources.add(sr.source + " (" + sr.status + ")");
        }

        List<String> reasons = buildUrlReasons(classification, all, intel, domain);
        String limitations = buildUrlLimitations(intel, domain);

        return new Assessment(
            "url", score, classification, confidence,
            Instant.now().toString(), reasons, all, sources, limitations
        );
    }

    /**
     * Evaluates a user-submitted message combining:
     * - Trie pattern matches (existing ScamSense core)
     * - NLP/ML Naive Bayes classifier probability
     * - Generalizable social-engineering / sensitive-data / financial signal analysis
     * - Embedded URL risk assessments (when URLs are present in the message)
     */
    public static Assessment assessMessage(
        String rawMessage,
        SearchResult trieResult,
        ScamClassifier.Prediction mlPrediction,
        MessageSignalAnalyzer.SignalReport signals,
        List<Assessment> embeddedUrlAssessments
    ) {
        List<RiskIndicator> all = new ArrayList<>(signals.indicators);

        // 1. Add ML / NLP classifier contribution
        if (mlPrediction != null && mlPrediction.trained) {
            double p = mlPrediction.scamProbability;
            if (p >= 0.78) {
                int weight = (int) Math.round(18 + (p - 0.78) * 65); // 18..32 (high ML alone surfaces as Suspicious for review, never Malicious)
                all.add(new RiskIndicator(
                    "ml_high_scam_prob", "nlp_ml", RiskIndicator.SEV_HIGH,
                    "NLP classifier indicates high scam likelihood (" + Math.round(p * 100) + "%)",
                    "Predicted category: " + mlPrediction.likelyCategory + ". Top signals: " + formatTopFeatures(mlPrediction.topScamFeatures) + ".",
                    weight, "Naive Bayes NLP Model"
                ));
            } else if (p >= 0.58) {
                all.add(new RiskIndicator(
                    "ml_elevated_scam_prob", "nlp_ml", RiskIndicator.SEV_MEDIUM,
                    "NLP classifier indicates elevated scam likelihood (" + Math.round(p * 100) + "%)",
                    "Predicted category: " + mlPrediction.likelyCategory + ". Top signals: " + formatTopFeatures(mlPrediction.topScamFeatures) + ".",
                    14, "Naive Bayes NLP Model"
                ));
            } else if (p <= 0.22 && !signals.defensiveWarningDetected) {
                all.add(new RiskIndicator(
                    "ml_low_scam_prob", "nlp_ml", RiskIndicator.SEV_INFO,
                    "NLP classifier found low scam likelihood (" + Math.round(p * 100) + "%)",
                    "Language closely resembles routine/legitimate messages in the training corpus.",
                    0, "Naive Bayes NLP Model"
                ));
            }
        }

        // 2. Add Trie pattern-matching contribution (preserves existing core engine!)
        if (trieResult != null && trieResult.getTotalMatches() > 0) {
            String topType = trieResult.getMatchType();
            int weight;
            String sev;
            if (PatternMatch.EXACT_PHRASE.equals(topType)) {
                weight = 26;
                sev = RiskIndicator.SEV_HIGH;
            } else if (PatternMatch.PARTIAL_PHRASE.equals(topType)) {
                weight = 14;
                sev = RiskIndicator.SEV_MEDIUM;
            } else if (PatternMatch.TOKEN_MATCH.equals(topType)) {
                weight = 9;
                sev = RiskIndicator.SEV_LOW;
            } else {
                weight = 10;
                sev = RiskIndicator.SEV_LOW;
            }
            // Mild mitigation if the message is clearly a defensive warning ("Banks never ask to share OTP...")
            if (signals.defensiveWarningDetected) {
                weight = Math.min(weight, 6);
                sev = RiskIndicator.SEV_INFO;
            }
            Set<String> cats = new LinkedHashSet<>();
            for (PatternMatch m : trieResult.getMatches()) {
                cats.add(m.getPattern().getCategory());
            }
            all.add(new RiskIndicator(
                "trie_pattern_match", "pattern_match", sev,
                "Matched " + trieResult.getTotalMatches() + " known scam pattern(s) (" + topType.replace('_', ' ') + ")",
                "Categories: " + String.join(", ", cats) + ". Phrase match is supporting evidence, not standalone proof.",
                weight, "Trie Pattern Index"
            ));
        }

        // 3. Fold in highest-risk embedded URL assessment
        boolean anyUrlMalicious = false;
        boolean anyUrlSuspicious = false;
        boolean anyUrlInconclusive = false;
        int worstUrlScore = 0;
        if (embeddedUrlAssessments != null) {
            for (Assessment urlA : embeddedUrlAssessments) {
                worstUrlScore = Math.max(worstUrlScore, urlA.riskScore);
                if (CLASS_MALICIOUS.equals(urlA.classification)) {
                    anyUrlMalicious = true;
                    all.add(new RiskIndicator(
                        "embedded_url_malicious", "url", RiskIndicator.SEV_CRITICAL,
                        "Embedded link classified as Malicious (score " + urlA.riskScore + "/100)",
                        String.join(" ", urlA.reasons.subList(0, Math.min(2, urlA.reasons.size()))),
                        40, "Embedded URL Analysis"
                    ));
                } else if (CLASS_SUSPICIOUS.equals(urlA.classification)) {
                    anyUrlSuspicious = true;
                    all.add(new RiskIndicator(
                        "embedded_url_suspicious", "url", RiskIndicator.SEV_HIGH,
                        "Embedded link classified as Suspicious (score " + urlA.riskScore + "/100)",
                        String.join(" ", urlA.reasons.subList(0, Math.min(2, urlA.reasons.size()))),
                        24, "Embedded URL Analysis"
                    ));
                } else if (CLASS_INCONCLUSIVE.equals(urlA.classification)) {
                    anyUrlInconclusive = true;
                    all.add(new RiskIndicator(
                        "embedded_url_inconclusive", "url", RiskIndicator.SEV_INFO,
                        "Embedded link could not be verified as Safe (Inconclusive)",
                        "External reputation evidence for the link is insufficient or unavailable.",
                        6, "Embedded URL Analysis"
                    ));
                }
            }
        }

        all = deduplicateIndicators(all);

        int rawScore = 0;
        int highCategoryCount = 0;
        Set<String> highCats = new LinkedHashSet<>();
        boolean hasCritical = false;
        for (RiskIndicator ind : all) {
            rawScore += ind.getWeight();
            if (RiskIndicator.SEV_CRITICAL.equals(ind.getSeverity())) hasCritical = true;
            if (RiskIndicator.SEV_HIGH.equals(ind.getSeverity()) || RiskIndicator.SEV_CRITICAL.equals(ind.getSeverity())) {
                highCats.add(ind.getCategory());
            }
        }
        highCategoryCount = highCats.size();

        int score = Math.max(0, Math.min(100, rawScore));
        if (anyUrlMalicious) score = Math.max(score, Math.max(78, worstUrlScore));
        if (hasCritical && highCategoryCount >= 2) score = Math.max(score, 68);

        int wordCount = rawMessage == null ? 0 : MessageProcessor.tokenize(rawMessage).size();
        double mlProb = (mlPrediction != null && mlPrediction.trained) ? mlPrediction.scamProbability : 0.5;

        String classification;
        String confidence;
        if (score >= 70 || anyUrlMalicious) {
            classification = CLASS_MALICIOUS;
            confidence = (anyUrlMalicious || highCategoryCount >= 3) ? "High" : "Medium";
        } else if (score >= 30 || anyUrlSuspicious || hasCritical) {
            classification = CLASS_SUSPICIOUS;
            confidence = (hasCritical || highCategoryCount >= 2) ? "Medium" : "Low";
        } else if (wordCount < 4 || anyUrlInconclusive || (mlProb > 0.35 && mlProb < 0.65 && score < 30)) {
            classification = CLASS_INCONCLUSIVE;
            confidence = "Low";
        } else if (score < 18 && mlProb <= 0.35) {
            classification = CLASS_SAFE;
            confidence = mlProb <= 0.22 ? "Medium" : "Low";
        } else {
            classification = CLASS_INCONCLUSIVE;
            confidence = "Low";
        }

        sortIndicators(all);
        List<String> sources = new ArrayList<>();
        sources.add("Trie Pattern Index (" + (trieResult == null ? 0 : trieResult.getTotalMatches()) + " match(es))");
        if (mlPrediction != null && mlPrediction.trained) {
            sources.add("Naive Bayes NLP Model (" + mlPrediction.trainingDocs + " training docs)");
        }
        sources.add("Message Signal Analyzer");
        if (embeddedUrlAssessments != null && !embeddedUrlAssessments.isEmpty()) {
            sources.add("Embedded URL Scanner (" + embeddedUrlAssessments.size() + " URL(s))");
        }

        List<String> reasons = buildMessageReasons(classification, all, signals, mlPrediction, wordCount);
        String limitations = "Automated text and heuristic analysis cannot guarantee intent. "
            + "Messages without known indicators can still be targeted social engineering, and legitimate urgent alerts can occasionally score higher. "
            + (anyUrlInconclusive ? "One or more embedded links returned Inconclusive because external reputation evidence was insufficient." : "");

        return new Assessment(
            "message", score, classification, confidence,
            Instant.now().toString(), reasons, all, sources, limitations.trim()
        );
    }

    private static List<String> buildUrlReasons(
        String classification, List<RiskIndicator> indicators,
        ThreatIntelService.ThreatIntelReport intel, DomainIntelService.DomainIntelReport domain
    ) {
        List<String> reasons = new ArrayList<>();
        for (RiskIndicator ind : indicators) {
            if (ind.getWeight() > 0 && reasons.size() < 6) {
                reasons.add(ind.getTitle() + " (" + ind.getSource() + ").");
            }
        }
        if (CLASS_INCONCLUSIVE.equals(classification)) {
            if (intel.configuredSources == 0) {
                reasons.add("No external threat intelligence API keys are configured; absence of local heuristics does not prove this URL is safe.");
            } else {
                List<String> cleanNames = new ArrayList<>();
                List<String> pendingNames = new ArrayList<>();
                List<String> unavailNames = new ArrayList<>();
                for (ThreatIntelService.SourceResult sr : intel.sources) {
                    if ("NO_MATCH".equals(sr.status)) cleanNames.add(sr.source);
                    else if ("NOT_FOUND".equals(sr.status) || "QUEUED".equals(sr.status)) pendingNames.add(sr.source + " (" + sr.status + ")");
                    else if ("RATE_LIMITED".equals(sr.status) || "ERROR".equals(sr.status)) unavailNames.add(sr.source + " (" + sr.status + ")");
                }
                if (!cleanNames.isEmpty() && cleanNames.size() < 2) {
                    reasons.add("Only " + cleanNames.size() + " clean scan returned (" + String.join(", ", cleanNames) + "); at least 2 corroborating clean sources are required for a Safe verdict.");
                } else if (cleanNames.isEmpty()) {
                    reasons.add("No threat intelligence provider returned a definitive clean scan for this URL.");
                }
                if (!pendingNames.isEmpty()) {
                    reasons.add("URL is unscanned or still queued on: " + String.join(", ", pendingNames) + ".");
                }
                if (!unavailNames.isEmpty()) {
                    reasons.add("Scan unavailable from: " + String.join(", ", unavailNames) + ".");
                }
            }
            if (!"OK".equals(domain.rdap.status) || domain.rdap.domainAgeDays == null) {
                reasons.add("Domain registration age could not be confirmed via RDAP.");
            }
            if (!"OK".equals(domain.tls.status)) {
                reasons.add("TLS certificate validity could not be confirmed.");
            }
        } else if (CLASS_SAFE.equals(classification) && reasons.isEmpty()) {
            reasons.add(intel.cleanSources + " threat intelligence source(s) returned clean scans (0 detections).");
            reasons.add("DNS resolves normally, domain is established (" + domain.rdap.domainAgeDays + " days old), TLS certificate is valid and trusted, and URL structure is clean.");
        }
        if (reasons.isEmpty()) {
            reasons.add("No high-risk signals detected, though verification remains limited.");
        }
        return reasons;
    }

    private static List<String> buildMessageReasons(
        String classification, List<RiskIndicator> indicators,
        MessageSignalAnalyzer.SignalReport signals, ScamClassifier.Prediction mlPrediction,
        int wordCount
    ) {
        List<String> reasons = new ArrayList<>();
        for (RiskIndicator ind : indicators) {
            if (ind.getWeight() > 0 && reasons.size() < 6) {
                reasons.add(ind.getTitle() + " (" + ind.getSource() + ").");
            }
        }
        if (CLASS_INCONCLUSIVE.equals(classification)) {
            if (wordCount < 4) {
                reasons.add("Input is very short (" + wordCount + " word(s)), providing insufficient context for a reliable classification.");
            }
            if (mlPrediction != null && mlPrediction.trained && mlPrediction.scamProbability > 0.35 && mlPrediction.scamProbability < 0.65) {
                reasons.add("NLP model confidence is borderline (" + Math.round(mlPrediction.scamProbability * 100) + "%).");
            }
        } else if (CLASS_SAFE.equals(classification) && reasons.isEmpty()) {
            reasons.add("No sensitive-data requests, financial lures, urgency pressure, or suspicious links were detected.");
            if (signals.defensiveWarningDetected) {
                reasons.add("Message contains security-awareness wording advising users not to share sensitive information.");
            }
        }
        if (reasons.isEmpty()) {
            reasons.add("No strong scam indicators detected in the submitted text.");
        }
        return reasons;
    }

    private static String buildUrlLimitations(ThreatIntelService.ThreatIntelReport intel, DomainIntelService.DomainIntelReport domain) {
        List<String> notes = new ArrayList<>();
        if (intel.configuredSources == 0) {
            notes.add("External threat intelligence APIs (Google Safe Browsing, VirusTotal, URLhaus, PhishTank) are not configured.");
        } else {
            List<String> rateLimited = new ArrayList<>();
            List<String> errored = new ArrayList<>();
            List<String> unscanned = new ArrayList<>();
            for (ThreatIntelService.SourceResult sr : intel.sources) {
                if ("RATE_LIMITED".equals(sr.status)) rateLimited.add(sr.source);
                else if ("ERROR".equals(sr.status)) errored.add(sr.source);
                else if ("NOT_FOUND".equals(sr.status) || "QUEUED".equals(sr.status)) unscanned.add(sr.source + " (" + sr.status + ")");
            }
            if (!rateLimited.isEmpty()) {
                notes.add("Rate-limited provider(s): " + String.join(", ", rateLimited) + ".");
            }
            if (!errored.isEmpty()) {
                notes.add("Unavailable provider(s) due to error/auth: " + String.join(", ", errored) + ".");
            }
            if (!unscanned.isEmpty()) {
                notes.add("Unscanned/pending provider(s): " + String.join(", ", unscanned) + ".");
            }
        }
        if (!"OK".equals(domain.rdap.status)) {
            notes.add("RDAP domain age unavailable (" + domain.rdap.status + ").");
        }
        notes.add("Google Safe Browsing API is for non-commercial use; VirusTotal public free tier is limited to 4 req/min and 500 req/day.");
        notes.add("ScamSense never visits suspicious webpages or executes page scripts; analysis is passive only.");
        return String.join(" ", notes);
    }

    /**
     * Deduplicates indicators by ID (keeping the entry with higher absolute weight)
     * so identical findings are never double-counted.
     */
    private static List<RiskIndicator> deduplicateIndicators(List<RiskIndicator> input) {
        java.util.Map<String, RiskIndicator> byId = new java.util.LinkedHashMap<>();
        for (RiskIndicator ind : input) {
            if (ind == null) continue;
            String key = ind.getId().isEmpty()
                ? (ind.getSource() + "|" + ind.getTitle()).toLowerCase(Locale.ROOT)
                : ind.getId().toLowerCase(Locale.ROOT);
            RiskIndicator prev = byId.get(key);
            if (prev == null || Math.abs(ind.getWeight()) > Math.abs(prev.getWeight())) {
                byId.put(key, ind);
            }
        }
        return new ArrayList<>(byId.values());
    }

    private static void sortIndicators(List<RiskIndicator> list) {
        list.sort(Comparator.comparingInt(RiskIndicator::getWeight).reversed()
            .thenComparing(i -> i.getSeverity().toLowerCase(Locale.ROOT)));
    }

    private static String formatTopFeatures(List<ScamClassifier.FeatureContribution> list) {
        if (list == null || list.isEmpty()) return "general language pattern";
        List<String> names = new ArrayList<>();
        for (int i = 0; i < Math.min(4, list.size()); i++) {
            names.add("'" + list.get(i).feature + "'");
        }
        return String.join(", ", names);
    }
}
