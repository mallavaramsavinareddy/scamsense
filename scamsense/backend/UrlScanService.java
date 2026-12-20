/**
 * Orchestrates the complete SSRF-safe URL analysis pipeline:
 * 1. SsrfGuard syntactic & IP-range validation
 * 2. UrlAnalyzer lexical & brand-impersonation inspection
 * 3. DomainIntelService passive DNS, RDAP age, and SNI-pinned TLS cert inspection
 * 4. ThreatIntelService external reputation checks (GSB, VT, URLhaus, PhishTank)
 * 5. RiskAssessmentEngine explainable scoring
 */
public class UrlScanService {
    private final DomainIntelService domainIntelService;
    private final ThreatIntelService threatIntelService;

    public UrlScanService(AppConfig config) {
        this.domainIntelService = new DomainIntelService(config);
        this.threatIntelService = new ThreatIntelService(config);
    }

    public static final class UrlScanResult {
        public final UrlAnalyzer.LexicalReport lexical;
        public final DomainIntelService.DomainIntelReport domainIntel;
        public final ThreatIntelService.ThreatIntelReport threatIntel;
        public final RiskAssessmentEngine.Assessment assessment;

        public UrlScanResult(
            UrlAnalyzer.LexicalReport lexical,
            DomainIntelService.DomainIntelReport domainIntel,
            ThreatIntelService.ThreatIntelReport threatIntel,
            RiskAssessmentEngine.Assessment assessment
        ) {
            this.lexical = lexical;
            this.domainIntel = domainIntel;
            this.threatIntel = threatIntel;
            this.assessment = assessment;
        }

        public String threatIntelSummary() {
            if (threatIntel.flaggedSources > 0) {
                return threatIntel.flaggedSources + " flagged of " + threatIntel.succeededSources + " definitive TI source(s)";
            }
            if (threatIntel.configuredSources == 0) {
                return "No external TI API keys configured";
            }
            if (threatIntel.cleanSources > 0) {
                return "0 flagged (" + threatIntel.cleanSources + " clean / " + threatIntel.configuredSources + " configured TI source(s))";
            }
            return "No definitive TI result (" + threatIntel.configuredSources + " configured, " + threatIntel.unavailableSources + " unavailable)";
        }

        public String toJson() {
            return "{"
                + "\"url\":" + JsonLoader.quote(DataRedactor.redactUrlForStorage(lexical.normalizedUrl)) + ","
                + "\"assessment\":" + assessment.toJson() + ","
                + "\"lexical\":" + lexical.toJson() + ","
                + "\"domainIntel\":" + domainIntel.toJson() + ","
                + "\"threatIntel\":" + threatIntel.toJson() + ","
                + "\"safeInspectionNote\":" + JsonLoader.quote("Target webpage was NOT visited and no scripts were executed.")
                + "}";
        }
    }

    public UrlScanResult scan(String rawUrl) throws SsrfGuard.SsrfBlockedException {
        SsrfGuard.ValidatedUrl validated = SsrfGuard.validateSyntax(rawUrl);
        UrlAnalyzer.LexicalReport lexical = UrlAnalyzer.analyze(rawUrl, validated);
        DomainIntelService.DomainIntelReport domain = domainIntelService.analyze(validated, lexical);
        ThreatIntelService.ThreatIntelReport intel = threatIntelService.checkUrl(validated.getNormalizedUrl());
        RiskAssessmentEngine.Assessment assessment = RiskAssessmentEngine.assessUrl(lexical, domain, intel);
        return new UrlScanResult(lexical, domain, intel, assessment);
    }

    public String getIntegrationHealthJson(boolean forceRefresh) {
        return threatIntelService.integrationHealthJson(forceRefresh);
    }

    public String getGsbDiagnosticJson(boolean forceRefresh) {
        return threatIntelService.gsbDiagnosticJson(forceRefresh);
    }

    public void shutdown() {
        threatIntelService.shutdown();
    }
}
