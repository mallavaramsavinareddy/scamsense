import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Integrates genuine external Threat Intelligence services:
 * - Google Safe Browsing API v5 (GET /v5/urls:search) — with optional v4 fallback if GSB_API_VERSION=v4
 * - VirusTotal API v3 (GET /api/v3/urls/{id}, POST /api/v3/urls, GET /api/v3/analyses/{id})
 * - URLhaus (abuse.ch) API
 * - PhishTank API (optional; respects closed registrations & User-Agent requirement)
 *
 * Honesty, quota, & resilience guarantees:
 * - Missing keys always report OFF / NOT_CONFIGURED (never simulated as ON or Clean).
 * - ON status requires a genuine successful HTTP connectivity/authentication check.
 * - HTTP 429 / 509 responses report RATE_LIMITED gracefully.
 * - Auth errors, 5xx errors, timeouts, and network failures report ERROR without leaking API keys.
 * - Per-provider TTL caching (respecting GSB cacheDuration) avoids wasting free-tier API quotas.
 * - Tracks submitted VirusTotal analysis IDs so unknown URLs are never repeatedly re-submitted.
 */
public class ThreatIntelService {
    public static final String STATE_ON = "ON";
    public static final String STATE_OFF = "OFF";
    public static final String STATE_ERROR = "ERROR";
    public static final String STATE_RATE_LIMITED = "RATE_LIMITED";

    private static final String DEFAULT_GSB_BASE_URL = "https://safebrowsing.googleapis.com";
    private static final String DEFAULT_VT_BASE_URL = "https://www.virustotal.com";
    private static final String DEFAULT_URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/";
    private static final String DEFAULT_PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/";
    private static final String PROBE_URL = "https://example.com/";
    private static final int MAX_DETECTION_DETAILS = 10;
    private static final int MAX_CACHE_ENTRIES = 512;
    private static final long ERROR_PROBE_TTL_MS = 120_000L; // 2 min cooldown on error/rate-limit probe
    private static final long VT_SUBMIT_CACHE_TTL_MS = 15L * 60L * 1000L; // 15 min dedup for submitted URLs

    private final AppConfig config;
    private final HttpClient httpClient;
    private final ExecutorService executor;
    private final String gsbBaseUrl;
    private final String vtBaseUrl;
    private final String urlhausUrl;
    private final String phishTankUrl;

    // Per-provider URL result cache: key = "<provider>|<normalizedUrl>"
    private final Map<String, CachedSource> sourceCache = new ConcurrentHashMap<>();
    // Deduplicates VirusTotal POST /urls submissions: key = normalizedUrl
    private final Map<String, SubmittedAnalysis> vtSubmissions = new ConcurrentHashMap<>();
    // Real connectivity/auth status per provider
    private final Map<String, ProviderHealth> providerHealth = new ConcurrentHashMap<>();
    private final Object gsbProbeLock = new Object();
    private final Object vtProbeLock = new Object();

    private static final class CachedSource {
        final SourceResult result;
        final long expiresAt;
        CachedSource(SourceResult result, long expiresAt) {
            this.result = result;
            this.expiresAt = expiresAt;
        }
    }

    private static final class SubmittedAnalysis {
        final String analysisId;
        final long expiresAt;
        SubmittedAnalysis(String analysisId, long expiresAt) {
            this.analysisId = analysisId;
            this.expiresAt = expiresAt;
        }
    }

    public static final class ProviderHealth {
        public final String providerKey;
        public final String name;
        public final String apiVersion;
        public final String state; // ON, OFF, ERROR, RATE_LIMITED
        public final String checkedAt;
        public final int lastHttpStatus;
        public final String message;
        public final long expiresAt;

        public ProviderHealth(
            String providerKey, String name, String apiVersion, String state,
            String checkedAt, int lastHttpStatus, String message, long expiresAt
        ) {
            this.providerKey = providerKey;
            this.name = name;
            this.apiVersion = apiVersion;
            this.state = state;
            this.checkedAt = checkedAt == null ? "" : checkedAt;
            this.lastHttpStatus = lastHttpStatus;
            this.message = DataRedactor.redactSecrets(message == null ? "" : message);
            this.expiresAt = expiresAt;
        }

        public String toJson() {
            return "{"
                + "\"key\":" + JsonLoader.quote(providerKey) + ","
                + "\"name\":" + JsonLoader.quote(name) + ","
                + "\"apiVersion\":" + JsonLoader.quote(apiVersion) + ","
                + "\"state\":" + JsonLoader.quote(state) + ","
                + "\"checkedAt\":" + JsonLoader.quote(checkedAt) + ","
                + "\"lastHttpStatus\":" + lastHttpStatus + ","
                + "\"message\":" + JsonLoader.quote(message)
                + "}";
        }
    }

    public static final class SourceResult {
        public final String source;
        public final String apiVersion;
        public final String status; // FLAGGED, NO_MATCH, NOT_FOUND, QUEUED, NOT_CONFIGURED, RATE_LIMITED, ERROR
        public final String verdict; // MALICIOUS, SUSPICIOUS, NONE, UNKNOWN
        public final int maliciousCount;
        public final int suspiciousCount;
        public final int harmlessCount;
        public final int undetectedCount;
        public final int totalEngines;
        public final String analysisStatus;
        public final String analysisId;
        public final String checkedAt;
        public final String lastAnalysisDate;
        public final List<String> threatTypes;
        public final List<String> detectionDetails;
        public final String detail;
        public final long latencyMs;
        public final boolean cached;

        public SourceResult(
            String source, String apiVersion, String status, String verdict,
            int maliciousCount, int suspiciousCount, int harmlessCount, int undetectedCount,
            int totalEngines, String analysisStatus, String analysisId,
            String checkedAt, String lastAnalysisDate,
            List<String> threatTypes, List<String> detectionDetails,
            String detail, long latencyMs, boolean cached
        ) {
            this.source = source;
            this.apiVersion = apiVersion == null ? "" : apiVersion;
            this.status = status;
            this.verdict = verdict;
            this.maliciousCount = maliciousCount;
            this.suspiciousCount = suspiciousCount;
            this.harmlessCount = harmlessCount;
            this.undetectedCount = undetectedCount;
            this.totalEngines = totalEngines;
            this.analysisStatus = analysisStatus == null ? "" : analysisStatus;
            this.analysisId = analysisId == null ? "" : analysisId;
            this.checkedAt = (checkedAt == null || checkedAt.isEmpty()) ? Instant.now().toString() : checkedAt;
            this.lastAnalysisDate = lastAnalysisDate == null ? "" : lastAnalysisDate;
            this.threatTypes = threatTypes == null ? new ArrayList<>() : threatTypes;
            this.detectionDetails = detectionDetails == null ? new ArrayList<>() : detectionDetails;
            this.detail = DataRedactor.redactSecrets(detail == null ? "" : detail);
            this.latencyMs = latencyMs;
            this.cached = cached;
        }

        // Backward-compatible constructor used by existing unit tests
        public SourceResult(
            String source, String status, String verdict,
            int maliciousCount, int suspiciousCount, int totalEngines,
            List<String> threatTypes, String detail, long latencyMs
        ) {
            this(source, "", status, verdict,
                maliciousCount, suspiciousCount, 0, 0, totalEngines,
                status.toLowerCase(Locale.ROOT), "", Instant.now().toString(), "",
                threatTypes, List.of(), detail, latencyMs, false);
        }

        public SourceResult asCached() {
            return new SourceResult(
                source, apiVersion, status, verdict,
                maliciousCount, suspiciousCount, harmlessCount, undetectedCount,
                totalEngines, analysisStatus, analysisId, checkedAt, lastAnalysisDate,
                threatTypes, detectionDetails, detail, latencyMs, true
            );
        }

        public String toJson() {
            return "{"
                + "\"source\":" + JsonLoader.quote(source) + ","
                + "\"apiVersion\":" + JsonLoader.quote(apiVersion) + ","
                + "\"status\":" + JsonLoader.quote(status) + ","
                + "\"verdict\":" + JsonLoader.quote(verdict) + ","
                + "\"maliciousCount\":" + maliciousCount + ","
                + "\"suspiciousCount\":" + suspiciousCount + ","
                + "\"harmlessCount\":" + harmlessCount + ","
                + "\"undetectedCount\":" + undetectedCount + ","
                + "\"totalEngines\":" + totalEngines + ","
                + "\"analysisStatus\":" + JsonLoader.quote(analysisStatus) + ","
                + "\"analysisId\":" + JsonLoader.quote(analysisId) + ","
                + "\"checkedAt\":" + JsonLoader.quote(checkedAt) + ","
                + "\"lastAnalysisDate\":" + JsonLoader.quote(lastAnalysisDate) + ","
                + "\"threatTypes\":" + JsonLoader.toJsonStringArray(threatTypes) + ","
                + "\"detectionDetails\":" + JsonLoader.toJsonStringArray(detectionDetails) + ","
                + "\"detail\":" + JsonLoader.quote(detail) + ","
                + "\"latencyMs\":" + latencyMs + ","
                + "\"cached\":" + cached
                + "}";
        }
    }

    public static final class ThreatIntelReport {
        public final List<SourceResult> sources;
        public final List<RiskIndicator> indicators;
        public final int configuredSources;
        public final int respondedSources;
        public final int cleanSources;
        public final int succeededSources; // definitive responses: FLAGGED or NO_MATCH
        public final int flaggedSources;
        public final int unavailableSources;
        public final boolean cached;

        public ThreatIntelReport(
            List<SourceResult> sources, List<RiskIndicator> indicators,
            int configuredSources, int respondedSources, int cleanSources,
            int succeededSources, int flaggedSources, int unavailableSources, boolean cached
        ) {
            this.sources = sources;
            this.indicators = indicators;
            this.configuredSources = configuredSources;
            this.respondedSources = respondedSources;
            this.cleanSources = cleanSources;
            this.succeededSources = succeededSources;
            this.flaggedSources = flaggedSources;
            this.unavailableSources = unavailableSources;
            this.cached = cached;
        }

        // Backward-compatible constructor used by existing unit tests
        public ThreatIntelReport(
            List<SourceResult> sources, List<RiskIndicator> indicators,
            int configuredSources, int succeededSources, int flaggedSources, boolean cached
        ) {
            int clean = 0;
            int responded = 0;
            int unavail = 0;
            for (SourceResult s : sources) {
                if ("NO_MATCH".equals(s.status)) clean++;
                if ("FLAGGED".equals(s.status) || "NO_MATCH".equals(s.status)
                    || "NOT_FOUND".equals(s.status) || "QUEUED".equals(s.status)) {
                    responded++;
                }
                if ("ERROR".equals(s.status) || "RATE_LIMITED".equals(s.status) || "NOT_CONFIGURED".equals(s.status)) {
                    unavail++;
                }
            }
            this.sources = sources;
            this.indicators = indicators;
            this.configuredSources = configuredSources;
            this.respondedSources = responded;
            this.cleanSources = clean;
            this.succeededSources = succeededSources;
            this.flaggedSources = flaggedSources;
            this.unavailableSources = unavail;
            this.cached = cached;
        }

        public String toJson() {
            StringBuilder arr = new StringBuilder("[");
            for (int i = 0; i < sources.size(); i++) {
                if (i > 0) arr.append(",");
                arr.append(sources.get(i).toJson());
            }
            arr.append("]");
            return "{"
                + "\"configuredSources\":" + configuredSources + ","
                + "\"respondedSources\":" + respondedSources + ","
                + "\"cleanSources\":" + cleanSources + ","
                + "\"succeededSources\":" + succeededSources + ","
                + "\"flaggedSources\":" + flaggedSources + ","
                + "\"unavailableSources\":" + unavailableSources + ","
                + "\"cached\":" + cached + ","
                + "\"sources\":" + arr
                + "}";
        }
    }

    public ThreatIntelService(AppConfig config) {
        this(
            config,
            HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build(),
            DEFAULT_GSB_BASE_URL,
            DEFAULT_VT_BASE_URL,
            DEFAULT_URLHAUS_URL,
            DEFAULT_PHISHTANK_URL
        );
    }

    /**
     * Injectable constructor for deterministic automated testing (mock HTTP server).
     */
    ThreatIntelService(
        AppConfig config, HttpClient httpClient,
        String gsbBaseUrl, String vtBaseUrl, String urlhausUrl, String phishTankUrl
    ) {
        this.config = config;
        this.httpClient = httpClient;
        this.gsbBaseUrl = stripTrailingSlash(gsbBaseUrl);
        this.vtBaseUrl = stripTrailingSlash(vtBaseUrl);
        this.urlhausUrl = urlhausUrl;
        this.phishTankUrl = phishTankUrl;
        this.executor = Executors.newFixedThreadPool(4);
    }

    // ------------------------- LIVE URL CHECK -------------------------

    public ThreatIntelReport checkUrl(String normalizedUrl) {
        if (!isValidExternalHttpUrl(normalizedUrl)) {
            List<SourceResult> err = List.of(
                new SourceResult("Threat Intelligence", "", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "invalid_url", "", Instant.now().toString(), "", List.of(), List.of(),
                    "URL failed validation before external threat intelligence lookup.", 0, false)
            );
            return buildReport(err, false);
        }

        List<CompletableFuture<SourceResult>> futures = List.of(
            CompletableFuture.supplyAsync(() -> checkGoogleSafeBrowsing(normalizedUrl), executor),
            CompletableFuture.supplyAsync(() -> checkVirusTotal(normalizedUrl), executor),
            CompletableFuture.supplyAsync(() -> checkUrlhaus(normalizedUrl), executor),
            CompletableFuture.supplyAsync(() -> checkPhishTank(normalizedUrl), executor)
        );

        List<SourceResult> sources = new ArrayList<>();
        boolean allCached = true;
        for (CompletableFuture<SourceResult> f : futures) {
            try {
                SourceResult sr = f.join();
                sources.add(sr);
                if (!sr.cached && !"NOT_CONFIGURED".equals(sr.status)) {
                    allCached = false;
                }
            } catch (Exception ex) {
                allCached = false;
                AppLogger.error("Threat intel task failed", ex);
            }
        }
        return buildReport(sources, allCached && sources.stream().anyMatch(s -> s.cached));
    }

    private ThreatIntelReport buildReport(List<SourceResult> sources, boolean allCached) {
        List<RiskIndicator> indicators = new ArrayList<>();
        int configured = 0;
        int responded = 0;
        int clean = 0;
        int succeeded = 0;
        int flagged = 0;
        int unavailable = 0;

        for (SourceResult sr : sources) {
            if (!"NOT_CONFIGURED".equals(sr.status)) configured++;
            if ("FLAGGED".equals(sr.status) || "NO_MATCH".equals(sr.status)
                || "NOT_FOUND".equals(sr.status) || "QUEUED".equals(sr.status)) {
                responded++;
            }
            if ("NO_MATCH".equals(sr.status)) {
                clean++;
                succeeded++;
            } else if ("FLAGGED".equals(sr.status)) {
                flagged++;
                succeeded++;
                boolean critical = "MALICIOUS".equals(sr.verdict);
                int weight = critical ? 65 : 35;
                if (sr.source.startsWith("VirusTotal")) {
                    if (sr.maliciousCount >= 3) weight = 75;
                    else if (sr.maliciousCount >= 1) weight = 52;
                    else weight = 28;
                }
                String title = sr.source + " flagged this URL as " + sr.verdict.toLowerCase(Locale.ROOT);
                String indDetail = sr.detail;
                if (!sr.threatTypes.isEmpty() && !sr.source.startsWith("VirusTotal")) {
                    indDetail = "Threat category: " + String.join(", ", sr.threatTypes) + ". " + sr.detail;
                }
                indicators.add(new RiskIndicator(
                    "ti_" + sr.source.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "_"),
                    "threat_intel",
                    critical ? RiskIndicator.SEV_CRITICAL : RiskIndicator.SEV_HIGH,
                    title,
                    indDetail.trim(),
                    weight,
                    sr.source + (sr.apiVersion.isEmpty() ? "" : " " + sr.apiVersion)
                ));
            } else if ("ERROR".equals(sr.status) || "RATE_LIMITED".equals(sr.status) || "NOT_CONFIGURED".equals(sr.status)) {
                unavailable++;
            }
        }
        return new ThreatIntelReport(sources, indicators, configured, responded, clean, succeeded, flagged, unavailable, allCached);
    }

    // ------------------------- INTEGRATION HEALTH PROBES -------------------------

    /**
     * Returns genuine connectivity/authentication status for each external TI provider.
     * - OFF when credentials are missing / integration disabled.
     * - ON ONLY after a real HTTP request succeeded and passed authentication.
     * - ERROR when authentication failed or provider returned an error / timed out.
     * - RATE_LIMITED when provider rejected with HTTP 429 / 509.
     */
    public Map<String, ProviderHealth> getIntegrationHealth(boolean forceRefresh) {
        Map<String, ProviderHealth> result = new LinkedHashMap<>();

        CompletableFuture<ProviderHealth> gsbF = CompletableFuture.supplyAsync(() -> probeGoogleSafeBrowsing(forceRefresh), executor);
        CompletableFuture<ProviderHealth> vtF = CompletableFuture.supplyAsync(() -> probeVirusTotal(forceRefresh), executor);

        ProviderHealth gsbHealth = gsbF.join();
        ProviderHealth vtHealth = vtF.join();
        result.put("googleSafeBrowsing", gsbHealth);
        result.put("virusTotal", vtHealth);
        result.put("urlhaus", getConfiguredOrLastHealth("urlhaus", "URLhaus (abuse.ch)", "v1", config.hasUrlhausKey(),
            "Configured; not yet verified by a live URL scan."));
        result.put("phishTank", getConfiguredOrLastHealth("phishTank", "PhishTank", "v1",
            config.hasPhishTankKey() || config.isPhishTankEnableUnauthenticated(),
            "Configured; not yet verified by a live URL scan."));

        return result;
    }

    public String integrationHealthJson(boolean forceRefresh) {
        Map<String, ProviderHealth> health = getIntegrationHealth(forceRefresh);
        StringBuilder sb = new StringBuilder("{");
        int i = 0;
        for (Map.Entry<String, ProviderHealth> entry : health.entrySet()) {
            if (i++ > 0) sb.append(",");
            sb.append(JsonLoader.quote(entry.getKey())).append(":").append(entry.getValue().toJson());
        }
        sb.append("}");
        return sb.toString();
    }

    /**
     * Safe diagnostic reporting only non-secret configuration and Google API outcome.
     */
    public String gsbDiagnosticJson(boolean forceRefresh) {
        ProviderHealth ph = probeGoogleSafeBrowsing(forceRefresh);
        boolean succeeded = STATE_ON.equals(ph.state);
        String sanitizedError = succeeded ? "" : DataRedactor.redactSecrets(ph.message);
        return "{"
            + "\"dotEnvFound\":" + config.isDotEnvFound() + ","
            + "\"gsbApiKeyConfigured\":" + config.hasGoogleSafeBrowsingKey() + ","
            + "\"requestSucceeded\":" + succeeded + ","
            + "\"httpStatusCode\":" + ph.lastHttpStatus + ","
            + "\"errorMessage\":" + JsonLoader.quote(sanitizedError)
            + "}";
    }

    private ProviderHealth probeGoogleSafeBrowsing(boolean forceRefresh) {
        String key = "googleSafeBrowsing";
        String ver = config.getGoogleSafeBrowsingApiVersion();
        if (!config.hasGoogleSafeBrowsingKey()) {
            ProviderHealth off = new ProviderHealth(key, "Google Safe Browsing", ver, STATE_OFF,
                Instant.now().toString(), 0,
                "Missing GSB_API_KEY in backend .env (free for non-commercial use).", Long.MAX_VALUE);
            providerHealth.put(key, off);
            return off;
        }
        synchronized (gsbProbeLock) {
            long now = System.currentTimeMillis();
            ProviderHealth existing = providerHealth.get(key);
            if (!forceRefresh && existing != null && existing.expiresAt > now) {
                return existing;
            }
            // Perform a real lightweight lookup against a benign fixture URL (never visits example.com).
            SourceResult sr = executeGoogleSafeBrowsingLookup(PROBE_URL);
            // executeGoogleSafeBrowsingLookup records the exact live health outcome!
            ProviderHealth updated = providerHealth.get(key);
            if (updated != null) return updated;
            String state = mapSourceStatusToHealthState(sr.status);
            long ttl = STATE_ON.equals(state) ? config.getTiProbeCacheSeconds() * 1000L : ERROR_PROBE_TTL_MS;
            ProviderHealth ph = new ProviderHealth(key, "Google Safe Browsing", ver, state,
                sr.checkedAt, 0, sr.detail, now + ttl);
            providerHealth.put(key, ph);
            return ph;
        }
    }

    private ProviderHealth probeVirusTotal(boolean forceRefresh) {
        String key = "virusTotal";
        if (!config.hasVirusTotalKey()) {
            ProviderHealth off = new ProviderHealth(key, "VirusTotal", "v3", STATE_OFF,
                Instant.now().toString(), 0,
                "Missing VT_API_KEY in backend .env (free tier: 4 req/min, 500 req/day).", Long.MAX_VALUE);
            providerHealth.put(key, off);
            return off;
        }
        synchronized (vtProbeLock) {
            long now = System.currentTimeMillis();
            ProviderHealth existing = providerHealth.get(key);
            if (!forceRefresh && existing != null && existing.expiresAt > now) {
                return existing;
            }
            // Real authenticated GET /api/v3/urls/{base64url(example.com)} — does NOT submit any new scan!
            executeVirusTotalGetReport(PROBE_URL, true);
            ProviderHealth updated = providerHealth.get(key);
            if (updated != null) return updated;
            return new ProviderHealth(key, "VirusTotal", "v3", STATE_ERROR,
                Instant.now().toString(), 0, "Connectivity probe returned no status.", now + ERROR_PROBE_TTL_MS);
        }
    }

    private ProviderHealth getConfiguredOrLastHealth(
        String key, String name, String version, boolean configured, String defaultMsg
    ) {
        if (!configured) {
            ProviderHealth off = new ProviderHealth(key, name, version, STATE_OFF,
                Instant.now().toString(), 0, "API key not configured in backend .env.", Long.MAX_VALUE);
            providerHealth.put(key, off);
            return off;
        }
        ProviderHealth existing = providerHealth.get(key);
        if (existing != null && !STATE_OFF.equals(existing.state)) {
            return existing;
        }
        return new ProviderHealth(key, name, version, "CONFIGURED", "", 0, defaultMsg, 0L);
    }

    private void recordHealth(String key, String name, String version, String state, int httpStatus, String message) {
        long now = System.currentTimeMillis();
        long ttl = STATE_ON.equals(state) ? config.getTiProbeCacheSeconds() * 1000L : ERROR_PROBE_TTL_MS;
        providerHealth.put(key, new ProviderHealth(
            key, name, version, state, Instant.now().toString(), httpStatus, message, now + ttl
        ));
    }

    private static String mapSourceStatusToHealthState(String status) {
        if ("FLAGGED".equals(status) || "NO_MATCH".equals(status)
            || "NOT_FOUND".equals(status) || "QUEUED".equals(status)) return STATE_ON;
        if ("RATE_LIMITED".equals(status)) return STATE_RATE_LIMITED;
        if ("NOT_CONFIGURED".equals(status)) return STATE_OFF;
        return STATE_ERROR;
    }

    // ------------------------- 1. GOOGLE SAFE BROWSING (v5 / v4) -------------------------

    private SourceResult checkGoogleSafeBrowsing(String url) {
        String source = "Google Safe Browsing";
        String ver = config.getGoogleSafeBrowsingApiVersion();
        if (!config.hasGoogleSafeBrowsingKey()) {
            recordHealth("googleSafeBrowsing", source, ver, STATE_OFF, 0,
                "Set GSB_API_KEY in backend .env (free for non-commercial use).");
            return new SourceResult(source, ver, "NOT_CONFIGURED", "UNKNOWN", 0, 0, 0, 0, 0,
                "not_configured", "", Instant.now().toString(), "", List.of(), List.of(),
                "Set GSB_API_KEY (or GOOGLE_SAFE_BROWSING_API_KEY) in .env to enable Google Safe Browsing " + ver + " lookups (non-commercial use only).",
                0, false);
        }

        SourceResult cached = getCached("gsb", url);
        if (cached != null) return cached;

        SourceResult result = executeGoogleSafeBrowsingLookup(url);
        return result;
    }

    private SourceResult executeGoogleSafeBrowsingLookup(String url) {
        if ("v4".equals(config.getGoogleSafeBrowsingApiVersion())) {
            return executeGoogleSafeBrowsingV4(url);
        }
        return executeGoogleSafeBrowsingV5(url);
    }

    private SourceResult executeGoogleSafeBrowsingV5(String url) {
        String source = "Google Safe Browsing";
        String ver = "v5";
        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        String stage = "uri_construction";
        try {
            String encodedUrl = encodeQueryValue(url);
            String encodedKey = encodeQueryValue(config.getGoogleSafeBrowsingApiKey());
            String endpoint = gsbBaseUrl + "/v5/urls:search?urls=" + encodedUrl + "&alt=json&key=" + encodedKey;
            URI uri = URI.create(endpoint);

            stage = "request_building";
            HttpRequest req = HttpRequest.newBuilder(uri)
                .header("Accept", "application/json")
                .header("User-Agent", "ScamSense/2.0 (non-commercial security scanner)")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .GET()
                .build();

            stage = "http_send";
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = System.currentTimeMillis() - start;
            int code = resp.statusCode();

            if (code == 429) {
                String msg = "Google Safe Browsing v5 rate limit or quota exceeded (HTTP 429).";
                recordHealth("googleSafeBrowsing", source, ver, STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, ver, "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 400 || code == 401 || code == 403) {
                String apiErr = extractGoogleErrorMessage(resp.body());
                String msg = "Google Safe Browsing v5 rejected the request (HTTP " + code + ")"
                    + (apiErr.isEmpty() ? ". Verify GSB_API_KEY and that Safe Browsing API is enabled." : ": " + apiErr);
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code != 200) {
                String apiErr = extractGoogleErrorMessage(resp.body());
                String msg = "Google Safe Browsing v5 returned HTTP " + code
                    + (apiErr.isEmpty() ? "." : ": " + apiErr);
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            stage = "response_parsing";
            String contentType = resp.headers().firstValue("Content-Type").orElse("").toLowerCase(Locale.ROOT);
            if (!contentType.isEmpty() && !contentType.contains("json")) {
                String msg = "Google Safe Browsing v5 returned non-JSON Content-Type '" + contentType
                    + "' (HTTP " + code + "). Expected JSON via alt=json.";
                AppLogger.warn(msg);
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            String body = resp.body() == null ? "" : resp.body().trim();
            if (body.isEmpty() || "{}".equals(body)) {
                recordHealth("googleSafeBrowsing", source, ver, STATE_ON, code,
                    "Authenticated connectivity check succeeded (HTTP 200).");
                SourceResult clean = new SourceResult(source, ver, "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                    "no_match", "", nowIso, "", List.of(), List.of(),
                    "No threat match found in Google Safe Browsing v5. (Absence of a listing does not guarantee safety.)",
                    elapsed, false);
                putCached("gsb", url, clean, defaultCacheTtlMs());
                return clean;
            }

            Object parsed = JsonLoader.parse(body);
            if (!(parsed instanceof Map<?, ?> map)) {
                String msg = "Unexpected response format from Google Safe Browsing v5.";
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            long cacheTtlMs = parseGoogleDurationMs(map.get("cacheDuration"), defaultCacheTtlMs());
            List<String> threats = new ArrayList<>();
            List<String> matchedDetails = new ArrayList<>();

            // Standard v5 schema: { "threats": [ { "url": "...", "threatTypes": ["MALWARE", ...] } ], "cacheDuration": "300s" }
            Object threatsObj = map.get("threats");
            if (threatsObj instanceof List<?> threatList) {
                for (Object item : threatList) {
                    collectGsbV5Threat(item, threats, matchedDetails);
                }
            }
            // Defensive support if singular "threat" object is returned
            if (map.get("threat") instanceof Map<?, ?> singleThreat) {
                collectGsbV5Threat(singleThreat, threats, matchedDetails);
            }

            recordHealth("googleSafeBrowsing", source, ver, STATE_ON, code,
                "Authenticated connectivity check succeeded (HTTP 200).");

            if (!threats.isEmpty()) {
                SourceResult flagged = new SourceResult(source, ver, "FLAGGED", "MALICIOUS",
                    threats.size(), 0, 0, 0, 1,
                    "matched", "", nowIso, "", threats, matchedDetails,
                    "Matched Safe Browsing threat list(s): " + String.join(", ", threats) + ".",
                    elapsed, false);
                putCached("gsb", url, flagged, cacheTtlMs);
                return flagged;
            }

            SourceResult noMatch = new SourceResult(source, ver, "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                "no_match", "", nowIso, "", List.of(), List.of(),
                "No threat match found in Google Safe Browsing v5. (Absence of a listing does not guarantee safety.)",
                elapsed, false);
            putCached("gsb", url, noMatch, cacheTtlMs);
            return noMatch;
        } catch (HttpTimeoutException ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "Google Safe Browsing v5 request timed out at stage=" + stage + ".";
            AppLogger.warn(msg);
            recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, 0, msg);
            return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "timeout", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - start;
            String safeDetail = sanitizeExceptionMessage(ex.getMessage());
            String msg = "Google Safe Browsing v5 lookup failed at stage=" + stage
                + " (" + ex.getClass().getSimpleName()
                + (safeDetail.isEmpty() ? "" : ": " + safeDetail) + ").";
            AppLogger.warn(msg);
            recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, 0, msg);
            return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    private static String encodeQueryValue(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /**
     * Strips registered secrets, query credentials, and embedded URLs from exception messages
     * so debugging logs never expose API keys or sensitive user-submitted URLs.
     */
    private static String sanitizeExceptionMessage(String raw) {
        if (raw == null || raw.isBlank()) return "";
        String cleaned = DataRedactor.redactSecrets(raw);
        cleaned = cleaned.replaceAll("(?i)https?://[^\\s\"'<>]+", "[REDACTED_URL]");
        cleaned = cleaned.replaceAll("[\\r\\n\\t]+", " ").trim();
        return DataRedactor.truncate(cleaned, 160);
    }

    private static void collectGsbV5Threat(Object obj, List<String> threats, List<String> details) {
        if (!(obj instanceof Map<?, ?> threatMap)) return;
        String matchedUrl = threatMap.get("url") == null ? "" : String.valueOf(threatMap.get("url"));
        Object ttObj = threatMap.get("threatTypes");
        if (ttObj instanceof List<?> ttList) {
            for (Object t : ttList) {
                if (t == null) continue;
                String name = String.valueOf(t);
                if (!threats.contains(name)) threats.add(name);
                if (details.size() < MAX_DETECTION_DETAILS) {
                    details.add(matchedUrl.isEmpty() ? name : name + " (" + DataRedactor.redactUrlForStorage(matchedUrl) + ")");
                }
            }
        }
    }

    private SourceResult executeGoogleSafeBrowsingV4(String url) {
        String source = "Google Safe Browsing";
        String ver = "v4";
        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            String apiKey = URLEncoder.encode(config.getGoogleSafeBrowsingApiKey(), StandardCharsets.UTF_8);
            String endpoint = gsbBaseUrl + "/v4/threatMatches:find?key=" + apiKey;
            String body = "{"
                + "\"client\":{\"clientId\":\"scamsense\",\"clientVersion\":\"2.0.0\"},"
                + "\"threatInfo\":{"
                + "\"threatTypes\":[\"MALWARE\",\"SOCIAL_ENGINEERING\",\"UNWANTED_SOFTWARE\",\"POTENTIALLY_HARMFUL_APPLICATION\"],"
                + "\"platformTypes\":[\"ANY_PLATFORM\"],"
                + "\"threatEntryTypes\":[\"URL\"],"
                + "\"threatEntries\":[{\"url\":" + JsonLoader.quote(url) + "}]"
                + "}}";

            HttpRequest req = HttpRequest.newBuilder(URI.create(endpoint))
                .header("Content-Type", "application/json")
                .header("User-Agent", "ScamSense/2.0 (non-commercial security scanner)")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = System.currentTimeMillis() - start;
            int code = resp.statusCode();

            if (code == 429) {
                String msg = "Google Safe Browsing v4 rate limit or quota exceeded (HTTP 429).";
                recordHealth("googleSafeBrowsing", source, ver, STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, ver, "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 400 || code == 401 || code == 403) {
                String apiErr = extractGoogleErrorMessage(resp.body());
                String msg = "Google Safe Browsing v4 rejected the request (HTTP " + code + ")"
                    + (apiErr.isEmpty() ? ". Verify GSB_API_KEY and enabled API." : ": " + apiErr);
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code != 200) {
                String apiErr = extractGoogleErrorMessage(resp.body());
                String msg = "Google Safe Browsing v4 returned HTTP " + code
                    + (apiErr.isEmpty() ? "." : ": " + apiErr);
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> map)) {
                String msg = "Unexpected response format from Google Safe Browsing v4.";
                recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, code, msg);
                return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            recordHealth("googleSafeBrowsing", source, ver, STATE_ON, code,
                "Authenticated connectivity check succeeded (HTTP 200).");

            Object matchesObj = map.get("matches");
            if (matchesObj instanceof List<?> matches && !matches.isEmpty()) {
                List<String> threats = new ArrayList<>();
                List<String> details = new ArrayList<>();
                for (Object m : matches) {
                    if (m instanceof Map<?, ?> matchMap && matchMap.get("threatType") != null) {
                        String t = String.valueOf(matchMap.get("threatType"));
                        if (!threats.contains(t)) threats.add(t);
                        String platform = matchMap.get("platformType") == null ? "" : String.valueOf(matchMap.get("platformType"));
                        if (details.size() < MAX_DETECTION_DETAILS) {
                            details.add(platform.isEmpty() ? t : t + " (" + platform + ")");
                        }
                    }
                }
                SourceResult flagged = new SourceResult(source, ver, "FLAGGED", "MALICIOUS",
                    threats.size(), 0, 0, 0, 1,
                    "matched", "", nowIso, "", threats, details,
                    "Matched threat list(s): " + String.join(", ", threats) + ".",
                    elapsed, false);
                putCached("gsb", url, flagged, defaultCacheTtlMs());
                return flagged;
            }
            SourceResult noMatch = new SourceResult(source, ver, "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                "no_match", "", nowIso, "", List.of(), List.of(),
                "No threat match found in Google Safe Browsing v4. (Absence of a listing does not guarantee safety.)",
                elapsed, false);
            putCached("gsb", url, noMatch, defaultCacheTtlMs());
            return noMatch;
        } catch (HttpTimeoutException ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "Google Safe Browsing v4 request timed out.";
            AppLogger.warn(msg);
            recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, 0, msg);
            return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "timeout", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "Google Safe Browsing v4 lookup failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("googleSafeBrowsing", source, ver, STATE_ERROR, 0, msg);
            return new SourceResult(source, ver, "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    private static String extractGoogleErrorMessage(String body) {
        if (body == null || body.isBlank()) return "";
        try {
            Object parsed = JsonLoader.parse(body);
            if (parsed instanceof Map<?, ?> root && root.get("error") instanceof Map<?, ?> err) {
                String msg = err.get("message") == null ? "" : String.valueOf(err.get("message"));
                return DataRedactor.redactSecrets(DataRedactor.truncate(msg, 180));
            }
        } catch (Exception ignored) {
            // Non-JSON error body
        }
        return "";
    }

    private static long parseGoogleDurationMs(Object raw, long fallbackMs) {
        if (raw == null) return fallbackMs;
        String s = String.valueOf(raw).trim();
        if (s.endsWith("s")) {
            try {
                double seconds = Double.parseDouble(s.substring(0, s.length() - 1));
                if (seconds > 0) {
                    // Bound cache between 30s and 24h
                    long ms = Math.round(seconds * 1000.0);
                    return Math.max(30_000L, Math.min(24L * 3600_000L, ms));
                }
            } catch (NumberFormatException ignored) {
                return fallbackMs;
            }
        }
        return fallbackMs;
    }

    // ------------------------- 2. VIRUSTOTAL API v3 -------------------------

    private SourceResult checkVirusTotal(String url) {
        String source = "VirusTotal";
        if (!config.hasVirusTotalKey()) {
            recordHealth("virusTotal", source, "v3", STATE_OFF, 0,
                "Set VT_API_KEY in backend .env (free tier: 4 req/min, 500 req/day).");
            return new SourceResult(source, "v3", "NOT_CONFIGURED", "UNKNOWN", 0, 0, 0, 0, 0,
                "not_configured", "", Instant.now().toString(), "", List.of(), List.of(),
                "Set VT_API_KEY (or VIRUSTOTAL_API_KEY) in .env to enable multi-engine VirusTotal v3 URL reputation lookups (free tier: 4 req/min, 500 req/day).",
                0, false);
        }

        SourceResult cached = getCached("vt", url);
        if (cached != null) return cached;

        // If we already submitted this URL recently, poll that analysis instead of re-submitting!
        SubmittedAnalysis existing = getActiveSubmission(url);
        if (existing != null) {
            SourceResult polled = executeVirusTotalGetAnalysis(existing.analysisId, url, 0L);
            if ("FLAGGED".equals(polled.status) || "NO_MATCH".equals(polled.status)) {
                vtSubmissions.remove(url);
                putCached("vt", url, polled, defaultCacheTtlMs());
            }
            return polled;
        }

        // Step 1: Lookup existing URL report first (avoids unnecessary POST /urls submissions)
        SourceResult getResult = executeVirusTotalGetReport(url, false);
        if (!"NOT_FOUND".equals(getResult.status)) {
            if ("FLAGGED".equals(getResult.status) || "NO_MATCH".equals(getResult.status)) {
                putCached("vt", url, getResult, defaultCacheTtlMs());
            }
            return getResult;
        }

        // Step 2: URL has never been analyzed on VirusTotal
        if (!config.isVtSubmitUnknownUrls()) {
            return getResult;
        }
        return submitAndCheckVirusTotalUrl(url, getResult.latencyMs);
    }

    private SourceResult executeVirusTotalGetReport(String url, boolean isProbe) {
        String source = "VirusTotal";
        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            String urlId = encodeVirusTotalUrlId(url);
            String endpoint = vtBaseUrl + "/api/v3/urls/" + urlId;

            HttpRequest req = HttpRequest.newBuilder(URI.create(endpoint))
                .header("x-apikey", config.getVirusTotalApiKey())
                .header("Accept", "application/json")
                .header("User-Agent", "ScamSense/2.0")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .GET()
                .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = System.currentTimeMillis() - start;
            int code = resp.statusCode();

            if (code == 404) {
                // Auth succeeded — URL simply has no prior analysis report in VirusTotal.
                recordHealth("virusTotal", source, "v3", STATE_ON, code,
                    "Authenticated with VirusTotal v3 (URL has no prior report).");
                return new SourceResult(source, "v3", "NOT_FOUND", "UNKNOWN", 0, 0, 0, 0, 0,
                    "not_found", "", nowIso, "", List.of(), List.of(),
                    "URL has never been analyzed by VirusTotal (HTTP 404).", elapsed, false);
            }
            if (code == 429) {
                String msg = "VirusTotal API rate limit or quota exceeded (HTTP 429; free tier: 4 req/min, 500 req/day).";
                recordHealth("virusTotal", source, "v3", STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, "v3", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 401 || code == 403) {
                String msg = "VirusTotal authentication failed (HTTP " + code + "). Verify VT_API_KEY.";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code != 200) {
                String msg = "VirusTotal returned HTTP " + code + ".";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> root)
                || !(root.get("data") instanceof Map<?, ?> data)
                || !(data.get("attributes") instanceof Map<?, ?> attrs)
                || !(attrs.get("last_analysis_stats") instanceof Map<?, ?> stats)) {
                String msg = "Unexpected VirusTotal URL report format.";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            recordHealth("virusTotal", source, "v3", STATE_ON, code,
                "Authenticated connectivity check succeeded (HTTP 200).");

            if (isProbe) {
                return buildVtResultFromStats(stats, attrs.get("last_analysis_results"),
                    attrs.get("last_analysis_date"), "completed", urlId, nowIso, elapsed);
            }
            return buildVtResultFromStats(stats, attrs.get("last_analysis_results"),
                attrs.get("last_analysis_date"), "completed", urlId, nowIso, elapsed);
        } catch (HttpTimeoutException ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "VirusTotal request timed out.";
            AppLogger.warn(msg);
            recordHealth("virusTotal", source, "v3", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "timeout", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "VirusTotal lookup failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("virusTotal", source, "v3", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    private SourceResult submitAndCheckVirusTotalUrl(String url, long priorLatencyMs) {
        String source = "VirusTotal";
        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            String form = "url=" + URLEncoder.encode(url, StandardCharsets.UTF_8);
            HttpRequest submitReq = HttpRequest.newBuilder(URI.create(vtBaseUrl + "/api/v3/urls"))
                .header("x-apikey", config.getVirusTotalApiKey())
                .header("Accept", "application/json")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", "ScamSense/2.0")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                .build();

            HttpResponse<String> resp = httpClient.send(submitReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = priorLatencyMs + (System.currentTimeMillis() - start);
            int code = resp.statusCode();

            if (code == 429) {
                String msg = "VirusTotal submission rate-limited (HTTP 429; free tier: 4 req/min, 500 req/day).";
                recordHealth("virusTotal", source, "v3", STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, "v3", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 401 || code == 403) {
                String msg = "VirusTotal authentication failed on submission (HTTP " + code + ").";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code < 200 || code >= 300) {
                String msg = "VirusTotal URL submission returned HTTP " + code + ".";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> root)
                || !(root.get("data") instanceof Map<?, ?> data)
                || data.get("id") == null) {
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(),
                    "VirusTotal submission did not return an analysis ID.", elapsed, false);
            }

            String analysisId = String.valueOf(data.get("id"));
            recordHealth("virusTotal", source, "v3", STATE_ON, code,
                "Submitted URL for VirusTotal v3 analysis.");
            if (vtSubmissions.size() > MAX_CACHE_ENTRIES) vtSubmissions.clear();
            vtSubmissions.put(url, new SubmittedAnalysis(analysisId, System.currentTimeMillis() + VT_SUBMIT_CACHE_TTL_MS));

            // Perform a single GET /api/v3/analyses/{id} check without spamming the 4 req/min quota.
            SourceResult analysisResult = executeVirusTotalGetAnalysis(analysisId, url, elapsed);
            if ("FLAGGED".equals(analysisResult.status) || "NO_MATCH".equals(analysisResult.status)) {
                vtSubmissions.remove(url);
                putCached("vt", url, analysisResult, defaultCacheTtlMs());
            }
            return analysisResult;
        } catch (HttpTimeoutException ex) {
            long elapsed = priorLatencyMs + (System.currentTimeMillis() - start);
            String msg = "VirusTotal URL submission timed out.";
            AppLogger.warn(msg);
            recordHealth("virusTotal", source, "v3", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "timeout", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        } catch (Exception ex) {
            long elapsed = priorLatencyMs + (System.currentTimeMillis() - start);
            String msg = "VirusTotal URL submission failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("virusTotal", source, "v3", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    private SourceResult executeVirusTotalGetAnalysis(String analysisId, String url, long priorLatencyMs) {
        String source = "VirusTotal";
        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            String encodedId = URLEncoder.encode(analysisId, StandardCharsets.UTF_8);
            HttpRequest req = HttpRequest.newBuilder(URI.create(vtBaseUrl + "/api/v3/analyses/" + encodedId))
                .header("x-apikey", config.getVirusTotalApiKey())
                .header("Accept", "application/json")
                .header("User-Agent", "ScamSense/2.0")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .GET()
                .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = priorLatencyMs + (System.currentTimeMillis() - start);
            int code = resp.statusCode();

            if (code == 429) {
                String msg = "VirusTotal analysis check rate-limited (HTTP 429; free tier: 4 req/min, 500 req/day).";
                recordHealth("virusTotal", source, "v3", STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, "v3", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", analysisId, nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 401 || code == 403) {
                String msg = "VirusTotal authentication failed checking analysis (HTTP " + code + ").";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", analysisId, nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 404) {
                vtSubmissions.remove(url);
                return new SourceResult(source, "v3", "NOT_FOUND", "UNKNOWN", 0, 0, 0, 0, 0,
                    "not_found", analysisId, nowIso, "", List.of(), List.of(),
                    "VirusTotal analysis record not found (HTTP 404).", elapsed, false);
            }
            if (code != 200) {
                String msg = "VirusTotal analysis check returned HTTP " + code + ".";
                recordHealth("virusTotal", source, "v3", STATE_ERROR, code, msg);
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", analysisId, nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> root)
                || !(root.get("data") instanceof Map<?, ?> data)
                || !(data.get("attributes") instanceof Map<?, ?> attrs)) {
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", analysisId, nowIso, "", List.of(), List.of(),
                    "Unexpected VirusTotal analysis response format.", elapsed, false);
            }

            recordHealth("virusTotal", source, "v3", STATE_ON, code,
                "Authenticated connectivity check succeeded (HTTP 200).");

            String analysisStatus = attrs.get("status") == null ? "unknown" : String.valueOf(attrs.get("status")).toLowerCase(Locale.ROOT);
            if (!"completed".equals(analysisStatus)) {
                return new SourceResult(source, "v3", "QUEUED", "UNKNOWN", 0, 0, 0, 0, 0,
                    analysisStatus, analysisId, nowIso, epochToIso(attrs.get("date")),
                    List.of(), List.of(),
                    "URL was submitted to VirusTotal and analysis is currently '" + analysisStatus + "'. Re-scan in a moment (will not re-submit).",
                    elapsed, false);
            }
            Object statsObj = attrs.get("stats");
            if (!(statsObj instanceof Map<?, ?> stats)) {
                return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    analysisStatus, analysisId, nowIso, epochToIso(attrs.get("date")),
                    List.of(), List.of(), "VirusTotal completed analysis missing stats.", elapsed, false);
            }
            return buildVtResultFromStats(stats, attrs.get("results"), attrs.get("date"),
                analysisStatus, analysisId, nowIso, elapsed);
        } catch (Exception ex) {
            long elapsed = priorLatencyMs + (System.currentTimeMillis() - start);
            String msg = "VirusTotal analysis check failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("virusTotal", source, "v3", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v3", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", analysisId, nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    private SourceResult buildVtResultFromStats(
        Map<?, ?> stats, Object resultsObj, Object epochDateObj,
        String analysisStatus, String analysisId, String checkedAt, long elapsed
    ) {
        String source = "VirusTotal";
        int malicious = toInt(stats.get("malicious"));
        int suspicious = toInt(stats.get("suspicious"));
        int harmless = toInt(stats.get("harmless"));
        int undetected = toInt(stats.get("undetected"));
        int total = malicious + suspicious + harmless + undetected;
        String lastAnalysisDate = epochToIso(epochDateObj);
        List<String> detectionDetails = extractVtDetectionDetails(resultsObj);

        if (total == 0) {
            return new SourceResult(source, "v3", "NOT_FOUND", "UNKNOWN",
                0, 0, 0, 0, 0, analysisStatus, analysisId, checkedAt, lastAnalysisDate,
                List.of(), detectionDetails,
                "VirusTotal returned 0 engine results for this URL (analysis status: " + analysisStatus + ").",
                elapsed, false);
        }
        if (malicious >= 2) {
            return new SourceResult(source, "v3", "FLAGGED", "MALICIOUS",
                malicious, suspicious, harmless, undetected, total,
                analysisStatus, analysisId, checkedAt, lastAnalysisDate,
                List.of("malicious_detections"), detectionDetails,
                malicious + " malicious, " + suspicious + " suspicious, " + harmless + " harmless, "
                    + undetected + " undetected (out of " + total + " engines).",
                elapsed, false);
        }
        if (malicious == 1 || suspicious >= 1) {
            return new SourceResult(source, "v3", "FLAGGED", "SUSPICIOUS",
                malicious, suspicious, harmless, undetected, total,
                analysisStatus, analysisId, checkedAt, lastAnalysisDate,
                List.of("vendor_warning"), detectionDetails,
                malicious + " malicious, " + suspicious + " suspicious, " + harmless + " harmless, "
                    + undetected + " undetected (out of " + total + " engines).",
                elapsed, false);
        }
        return new SourceResult(source, "v3", "NO_MATCH", "NONE",
            0, 0, harmless, undetected, total,
            analysisStatus, analysisId, checkedAt, lastAnalysisDate,
            List.of(), List.of(),
            "0 malicious and 0 suspicious out of " + total + " engines (" + harmless + " harmless, " + undetected + " undetected). (Still verify context before trusting unknown links.)",
            elapsed, false);
    }

    private static List<String> extractVtDetectionDetails(Object resultsObj) {
        if (!(resultsObj instanceof Map<?, ?> engines)) return List.of();
        List<String> details = new ArrayList<>();
        for (Map.Entry<?, ?> entry : engines.entrySet()) {
            if (details.size() >= MAX_DETECTION_DETAILS) break;
            if (!(entry.getValue() instanceof Map<?, ?> info)) continue;
            String category = info.get("category") == null ? "" : String.valueOf(info.get("category")).toLowerCase(Locale.ROOT);
            if ("malicious".equals(category) || "suspicious".equals(category)) {
                String engine = entry.getKey() == null ? "engine" : String.valueOf(entry.getKey());
                String res = info.get("result") == null ? "" : String.valueOf(info.get("result"));
                details.add(res.isEmpty() ? engine + ": " + category : engine + ": " + category + " (" + res + ")");
            }
        }
        return details;
    }

    public static String encodeVirusTotalUrlId(String url) {
        return Base64.getUrlEncoder().withoutPadding()
            .encodeToString(url.getBytes(StandardCharsets.UTF_8));
    }

    // ------------------------- 3. URLHAUS (abuse.ch) -------------------------

    private SourceResult checkUrlhaus(String url) {
        String source = "URLhaus (abuse.ch)";
        if (!config.hasUrlhausKey()) {
            return new SourceResult(source, "v1", "NOT_CONFIGURED", "UNKNOWN", 0, 0, 0, 0, 0,
                "not_configured", "", Instant.now().toString(), "", List.of(), List.of(),
                "Set URLHAUS_AUTH_KEY in .env (free community Auth-Key from https://auth.abuse.ch/) to query URLhaus malware feeds.",
                0, false);
        }

        SourceResult cached = getCached("urlhaus", url);
        if (cached != null) return cached;

        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            String form = "url=" + URLEncoder.encode(url, StandardCharsets.UTF_8);
            HttpRequest req = HttpRequest.newBuilder(URI.create(urlhausUrl))
                .header("Auth-Key", config.getUrlhausAuthKey())
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", "ScamSense/2.0")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = System.currentTimeMillis() - start;
            int code = resp.statusCode();

            if (code == 429) {
                String msg = "URLhaus API rate limit reached (HTTP 429).";
                recordHealth("urlhaus", source, "v1", STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, "v1", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code == 401 || code == 403) {
                String msg = "URLhaus rejected Auth-Key (HTTP " + code + ").";
                recordHealth("urlhaus", source, "v1", STATE_ERROR, code, msg);
                return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code != 200) {
                String msg = "URLhaus returned HTTP " + code + ".";
                recordHealth("urlhaus", source, "v1", STATE_ERROR, code, msg);
                return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> map)) {
                String msg = "Unexpected URLhaus response format.";
                recordHealth("urlhaus", source, "v1", STATE_ERROR, code, msg);
                return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            String queryStatus = String.valueOf(map.get("query_status"));
            if ("ok".equalsIgnoreCase(queryStatus)) {
                String threat = map.get("threat") == null ? "malware_download" : String.valueOf(map.get("threat"));
                String urlStatus = map.get("url_status") == null ? "unknown" : String.valueOf(map.get("url_status"));
                recordHealth("urlhaus", source, "v1", STATE_ON, code, "Authenticated lookup succeeded.");
                SourceResult flagged = new SourceResult(source, "v1", "FLAGGED", "MALICIOUS", 1, 0, 0, 0, 1,
                    "matched", "", nowIso, "", List.of(threat), List.of(threat + " (" + urlStatus + ")"),
                    "Listed in URLhaus as '" + threat + "' (status: " + urlStatus + ").", elapsed, false);
                putCached("urlhaus", url, flagged, defaultCacheTtlMs());
                return flagged;
            }
            if ("no_results".equalsIgnoreCase(queryStatus)) {
                recordHealth("urlhaus", source, "v1", STATE_ON, code, "Authenticated lookup succeeded.");
                SourceResult clean = new SourceResult(source, "v1", "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                    "no_match", "", nowIso, "", List.of(), List.of(),
                    "Not listed in URLhaus malware distribution database.", elapsed, false);
                putCached("urlhaus", url, clean, defaultCacheTtlMs());
                return clean;
            }
            String msg = "URLhaus query_status: " + queryStatus + ".";
            recordHealth("urlhaus", source, "v1", STATE_ERROR, code, msg);
            return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "URLhaus lookup failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("urlhaus", source, "v1", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    // ------------------------- 4. PHISHTANK (OPTIONAL) -------------------------

    private SourceResult checkPhishTank(String url) {
        String source = "PhishTank";
        if (!config.hasPhishTankKey() && !config.isPhishTankEnableUnauthenticated()) {
            return new SourceResult(source, "v1", "NOT_CONFIGURED", "UNKNOWN", 0, 0, 0, 0, 0,
                "not_configured", "", Instant.now().toString(), "", List.of(), List.of(),
                "PhishTank disabled (new public registrations are suspended; set PHISHTANK_API_KEY if you hold a legacy key, or PHISHTANK_ENABLE_UNAUTHENTICATED=true).",
                0, false);
        }

        SourceResult cached = getCached("phishtank", url);
        if (cached != null) return cached;

        long start = System.currentTimeMillis();
        String nowIso = Instant.now().toString();
        try {
            StringBuilder form = new StringBuilder();
            form.append("url=").append(URLEncoder.encode(url, StandardCharsets.UTF_8));
            form.append("&format=json");
            if (config.hasPhishTankKey()) {
                form.append("&app_key=").append(URLEncoder.encode(config.getPhishTankApiKey(), StandardCharsets.UTF_8));
            }

            HttpRequest req = HttpRequest.newBuilder(URI.create(phishTankUrl))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", config.getPhishTankUserAgent())
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long elapsed = System.currentTimeMillis() - start;
            int code = resp.statusCode();

            if (code == 429 || code == 509) {
                String msg = "PhishTank rate limit exceeded (HTTP " + code + ").";
                recordHealth("phishTank", source, "v1", STATE_RATE_LIMITED, code, msg);
                return new SourceResult(source, "v1", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, 0, 0,
                    "rate_limited", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }
            if (code != 200) {
                String msg = "PhishTank returned HTTP " + code + ".";
                recordHealth("phishTank", source, "v1", STATE_ERROR, code, msg);
                return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> root) || !(root.get("results") instanceof Map<?, ?> results)) {
                String msg = "Unexpected PhishTank response format.";
                recordHealth("phishTank", source, "v1", STATE_ERROR, code, msg);
                return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                    "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
            }

            recordHealth("phishTank", source, "v1", STATE_ON, code, "Lookup succeeded.");
            boolean inDatabase = Boolean.TRUE.equals(results.get("in_database"));
            boolean validPhish = Boolean.TRUE.equals(results.get("valid"));
            boolean verified = Boolean.TRUE.equals(results.get("verified"));
            if (inDatabase && validPhish) {
                String tag = verified ? "verified_phishing" : "community_phishing";
                SourceResult flagged = new SourceResult(source, "v1", "FLAGGED", "MALICIOUS", 1, 0, 0, 0, 1,
                    "matched", "", nowIso, "", List.of(tag), List.of(tag),
                    "Listed in PhishTank database as an active phishing URL (verified=" + verified + ").", elapsed, false);
                putCached("phishtank", url, flagged, defaultCacheTtlMs());
                return flagged;
            }
            if (inDatabase) {
                SourceResult clean = new SourceResult(source, "v1", "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                    "no_match", "", nowIso, "", List.of(), List.of(),
                    "Found in PhishTank history but currently marked as not a valid phish.", elapsed, false);
                putCached("phishtank", url, clean, defaultCacheTtlMs());
                return clean;
            }
            SourceResult clean = new SourceResult(source, "v1", "NO_MATCH", "NONE", 0, 0, 0, 0, 1,
                "no_match", "", nowIso, "", List.of(), List.of(),
                "Not currently listed in PhishTank.", elapsed, false);
            putCached("phishtank", url, clean, defaultCacheTtlMs());
            return clean;
        } catch (Exception ex) {
            long elapsed = System.currentTimeMillis() - start;
            String msg = "PhishTank lookup failed (" + ex.getClass().getSimpleName() + ").";
            AppLogger.warn(msg);
            recordHealth("phishTank", source, "v1", STATE_ERROR, 0, msg);
            return new SourceResult(source, "v1", "ERROR", "UNKNOWN", 0, 0, 0, 0, 0,
                "error", "", nowIso, "", List.of(), List.of(), msg, elapsed, false);
        }
    }

    // ------------------------- CACHE & HELPERS -------------------------

    private SourceResult getCached(String provider, String url) {
        CachedSource entry = sourceCache.get(provider + "|" + url);
        if (entry != null && entry.expiresAt > System.currentTimeMillis()) {
            return entry.result.asCached();
        }
        return null;
    }

    private void putCached(String provider, String url, SourceResult result, long ttlMs) {
        if (sourceCache.size() > MAX_CACHE_ENTRIES) sourceCache.clear();
        sourceCache.put(provider + "|" + url, new CachedSource(result, System.currentTimeMillis() + ttlMs));
    }

    private SubmittedAnalysis getActiveSubmission(String url) {
        SubmittedAnalysis entry = vtSubmissions.get(url);
        if (entry == null) return null;
        if (entry.expiresAt <= System.currentTimeMillis()) {
            vtSubmissions.remove(url);
            return null;
        }
        return entry;
    }

    private long defaultCacheTtlMs() {
        return config.getTiCacheTtlMinutes() * 60L * 1000L;
    }

    private static boolean isValidExternalHttpUrl(String url) {
        if (url == null || url.isBlank() || url.length() > 2048) return false;
        try {
            SsrfGuard.validateSyntax(url);
            return true;
        } catch (SsrfGuard.SsrfBlockedException ex) {
            return false;
        }
    }

    private static String epochToIso(Object val) {
        if (val == null) return "";
        try {
            long sec = val instanceof Number n ? n.longValue() : Long.parseLong(String.valueOf(val));
            return sec > 0 ? Instant.ofEpochSecond(sec).toString() : "";
        } catch (NumberFormatException ex) {
            return "";
        }
    }

    private static String stripTrailingSlash(String url) {
        if (url == null) return "";
        String out = url.trim();
        while (out.endsWith("/")) out = out.substring(0, out.length() - 1);
        return out;
    }

    private static int toInt(Object val) {
        if (val instanceof Number n) return n.intValue();
        try {
            return val == null ? 0 : Integer.parseInt(String.valueOf(val));
        } catch (NumberFormatException ex) {
            return 0;
        }
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
