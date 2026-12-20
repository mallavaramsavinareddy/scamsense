import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Loads application configuration from real OS environment variables first,
 * with fallback to a local `.env` file in the project root.
 *
 * API keys are kept strictly server-side and never returned in API responses.
 */
public class AppConfig {
    private static final String DEFAULT_DEV_ALLOWED_ORIGINS =
        "http://localhost:8080,http://127.0.0.1:8080,"
        + "http://localhost:3000,http://127.0.0.1:3000,"
        + "http://localhost:5500,http://127.0.0.1:5500";

    private final Map<String, String> dotenv;
    private final boolean dotEnvFound;
    private final Path projectRoot;

    private final int port;
    private final List<String> allowedOrigins;
    private final Set<String> allowedOriginsSet;
    private final boolean trustProxyHeaders;

    private final int rateLimitGeneralPerMin;
    private final int rateLimitAnalyzePerMin;
    private final int rateLimitUrlScanPerMin;

    private final Path dbPath;
    private final Path historyFallbackPath;
    private final int historyMaxRecords;
    private final boolean redactSensitiveData;

    private final String googleSafeBrowsingApiKey;
    private final String googleSafeBrowsingApiVersion;
    private final String virusTotalApiKey;
    private final boolean vtSubmitUnknownUrls;
    private final String urlhausAuthKey;
    private final String phishTankApiKey;
    private final String phishTankUserAgent;
    private final boolean phishTankEnableUnauthenticated;

    private final int tiTimeoutSeconds;
    private final int tiCacheTtlMinutes;
    private final int tiProbeCacheSeconds;
    private final boolean enableDnsLookup;
    private final boolean enableRdapLookup;
    private final boolean enableTlsInspection;

    public AppConfig(Path projectRoot) {
        this.projectRoot = projectRoot.toAbsolutePath().normalize();
        Path dotEnvPath = this.projectRoot.resolve(".env");
        this.dotEnvFound = Files.exists(dotEnvPath) && Files.isRegularFile(dotEnvPath);
        this.dotenv = loadDotEnv(dotEnvPath);

        this.port = getInt("PORT", 8080, 1, 65535);
        this.allowedOriginsSet = parseAllowedOrigins(get("ALLOWED_ORIGINS", DEFAULT_DEV_ALLOWED_ORIGINS));
        this.allowedOrigins = Collections.unmodifiableList(new ArrayList<>(this.allowedOriginsSet));
        this.trustProxyHeaders = getBoolean("TRUST_PROXY_HEADERS", false);

        this.rateLimitGeneralPerMin = getInt("RATE_LIMIT_GENERAL_PER_MIN", 120, 5, 5000);
        this.rateLimitAnalyzePerMin = getInt("RATE_LIMIT_ANALYZE_PER_MIN", 30, 2, 1000);
        this.rateLimitUrlScanPerMin = getInt("RATE_LIMIT_URL_SCAN_PER_MIN", 15, 1, 500);

        this.dbPath = resolvePath(get("DB_PATH", "data/scamsense.db"));
        this.historyFallbackPath = resolvePath(get("HISTORY_FALLBACK_PATH", "data/analysis_history.jsonl"));
        this.historyMaxRecords = getInt("HISTORY_MAX_RECORDS", 1000, 50, 50000);
        this.redactSensitiveData = getBoolean("REDACT_SENSITIVE_DATA", true);

        this.googleSafeBrowsingApiKey = getFirstNonEmpty("GSB_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY");
        String gsbVer = get("GSB_API_VERSION", "v5").toLowerCase(Locale.ROOT);
        this.googleSafeBrowsingApiVersion = "v4".equals(gsbVer) ? "v4" : "v5";
        this.virusTotalApiKey = getFirstNonEmpty("VT_API_KEY", "VIRUSTOTAL_API_KEY");
        this.vtSubmitUnknownUrls = getBoolean("VT_SUBMIT_UNKNOWN_URLS", true);
        this.urlhausAuthKey = getTrimmed("URLHAUS_AUTH_KEY");
        this.phishTankApiKey = getTrimmed("PHISHTANK_API_KEY");
        String ua = getTrimmed("PHISHTANK_USER_AGENT");
        this.phishTankUserAgent = ua.isEmpty() ? "phishtank/scamsense-security-tool" : ua;
        this.phishTankEnableUnauthenticated = getBoolean("PHISHTANK_ENABLE_UNAUTHENTICATED", false);

        this.tiTimeoutSeconds = getInt("TI_TIMEOUT_SECONDS", 8, 2, 30);
        this.tiCacheTtlMinutes = getInt("TI_CACHE_TTL_MINUTES", 15, 1, 1440);
        this.tiProbeCacheSeconds = getInt("TI_PROBE_CACHE_SECONDS", 600, 30, 3600);
        this.enableDnsLookup = getBoolean("ENABLE_DNS_LOOKUP", true);
        this.enableRdapLookup = getBoolean("ENABLE_RDAP_LOOKUP", true);
        this.enableTlsInspection = getBoolean("ENABLE_TLS_INSPECTION", true);

        registerSecretsForRedaction();
    }

    private void registerSecretsForRedaction() {
        DataRedactor.registerSecret(googleSafeBrowsingApiKey);
        DataRedactor.registerSecret(virusTotalApiKey);
        DataRedactor.registerSecret(urlhausAuthKey);
        DataRedactor.registerSecret(phishTankApiKey);
    }

    private static Map<String, String> loadDotEnv(Path envFile) {
        Map<String, String> values = new LinkedHashMap<>();
        if (!Files.exists(envFile) || !Files.isRegularFile(envFile)) {
            return values;
        }
        try {
            List<String> lines = Files.readAllLines(envFile, StandardCharsets.UTF_8);
            for (String raw : lines) {
                String line = raw.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String key = line.substring(0, eq).trim();
                if (key.startsWith("export ")) {
                    key = key.substring(7).trim();
                }
                String val = line.substring(eq + 1).trim();
                if (val.length() >= 2
                    && ((val.startsWith("\"") && val.endsWith("\""))
                        || (val.startsWith("'") && val.endsWith("'")))) {
                    val = val.substring(1, val.length() - 1);
                }
                values.put(key, val);
            }
        } catch (IOException ex) {
            AppLogger.warn("Could not read .env file: " + ex.getClass().getSimpleName());
        }
        return values;
    }

    private String get(String key, String fallback) {
        String env = System.getenv(key);
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        String fileVal = dotenv.get(key);
        if (fileVal != null && !fileVal.trim().isEmpty()) {
            return fileVal.trim();
        }
        return fallback;
    }

    private String getTrimmed(String key) {
        String val = get(key, "");
        return val == null ? "" : val.trim();
    }

    private String getFirstNonEmpty(String primary, String alias) {
        String pEnv = System.getenv(primary);
        if (pEnv != null && !pEnv.trim().isEmpty()) return pEnv.trim();
        String aEnv = System.getenv(alias);
        if (aEnv != null && !aEnv.trim().isEmpty()) return aEnv.trim();
        String pFile = dotenv.get(primary);
        if (pFile != null && !pFile.trim().isEmpty()) return pFile.trim();
        String aFile = dotenv.get(alias);
        if (aFile != null && !aFile.trim().isEmpty()) return aFile.trim();
        return "";
    }

    private int getInt(String key, int fallback, int min, int max) {
        String raw = get(key, "");
        if (raw.isEmpty()) return fallback;
        try {
            int parsed = Integer.parseInt(raw);
            return Math.max(min, Math.min(max, parsed));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private boolean getBoolean(String key, boolean fallback) {
        String raw = get(key, "").toLowerCase(Locale.ROOT);
        if (raw.equals("true") || raw.equals("1") || raw.equals("yes")) return true;
        if (raw.equals("false") || raw.equals("0") || raw.equals("no")) return false;
        return fallback;
    }

    private Path resolvePath(String raw) {
        Path p = Path.of(raw);
        return p.isAbsolute() ? p.normalize() : projectRoot.resolve(p).normalize();
    }

    /**
     * Parses, normalizes, and strictly validates configured CORS origins.
     * Wildcards ("*") and opaque origins ("null", e.g. file://) are intentionally rejected.
     */
    private static Set<String> parseAllowedOrigins(String raw) {
        Set<String> validated = new LinkedHashSet<>();
        if (raw == null || raw.isEmpty()) return validated;
        for (String item : raw.split(",")) {
            String trimmed = item.trim();
            if (trimmed.isEmpty()) continue;
            if ("*".equals(trimmed)) {
                AppLogger.warn("Ignoring wildcard '*' in ALLOWED_ORIGINS; specify explicit origins instead.");
                continue;
            }
            if ("null".equalsIgnoreCase(trimmed)) {
                AppLogger.warn("Ignoring 'null' (file://) origin in ALLOWED_ORIGINS; serve frontend over HTTP.");
                continue;
            }
            String normalized = normalizeOrigin(trimmed);
            if (normalized != null) {
                validated.add(normalized);
            } else {
                AppLogger.warn("Ignoring invalid origin entry in ALLOWED_ORIGINS: " + trimmed);
            }
        }
        return Collections.unmodifiableSet(validated);
    }

    /**
     * Normalizes an HTTP/HTTPS origin header to lowercase scheme://host[:port].
     * Returns null if invalid, wildcard, "null", non-http(s), or contains path/query/userinfo.
     */
    public static String normalizeOrigin(String rawOrigin) {
        if (rawOrigin == null) return null;
        String trimmed = rawOrigin.trim();
        if (trimmed.isEmpty() || "*".equals(trimmed) || "null".equalsIgnoreCase(trimmed)) {
            return null;
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        try {
            URI uri = new URI(trimmed);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null) return null;
            scheme = scheme.toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) return null;
            if (uri.getRawUserInfo() != null) return null;
            if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) return null;
            if (uri.getRawQuery() != null || uri.getRawFragment() != null) return null;

            int port = uri.getPort();
            boolean defaultPort = (port == -1)
                || ("http".equals(scheme) && port == 80)
                || ("https".equals(scheme) && port == 443);
            String normalizedHost = host.toLowerCase(Locale.ROOT);
            return defaultPort
                ? scheme + "://" + normalizedHost
                : scheme + "://" + normalizedHost + ":" + port;
        } catch (URISyntaxException ex) {
            return null;
        }
    }

    /**
     * Returns the normalized origin if it matches the explicit allowlist, or null otherwise.
     */
    public String matchAllowedOrigin(String rawOrigin) {
        String normalized = normalizeOrigin(rawOrigin);
        if (normalized == null) return null;
        return allowedOriginsSet.contains(normalized) ? normalized : null;
    }

    public boolean isOriginAllowed(String rawOrigin) {
        return matchAllowedOrigin(rawOrigin) != null;
    }

    public Path getProjectRoot() { return projectRoot; }
    public boolean isDotEnvFound() { return dotEnvFound; }
    public int getPort() { return port; }
    public List<String> getAllowedOrigins() { return allowedOrigins; }
    public boolean isTrustProxyHeaders() { return trustProxyHeaders; }

    public int getRateLimitGeneralPerMin() { return rateLimitGeneralPerMin; }
    public int getRateLimitAnalyzePerMin() { return rateLimitAnalyzePerMin; }
    public int getRateLimitUrlScanPerMin() { return rateLimitUrlScanPerMin; }

    public Path getDbPath() { return dbPath; }
    public Path getHistoryFallbackPath() { return historyFallbackPath; }
    public int getHistoryMaxRecords() { return historyMaxRecords; }
    public boolean isRedactSensitiveData() { return redactSensitiveData; }

    public String getGoogleSafeBrowsingApiKey() { return googleSafeBrowsingApiKey; }
    public String getGoogleSafeBrowsingApiVersion() { return googleSafeBrowsingApiVersion; }
    public String getVirusTotalApiKey() { return virusTotalApiKey; }
    public boolean isVtSubmitUnknownUrls() { return vtSubmitUnknownUrls; }
    public String getUrlhausAuthKey() { return urlhausAuthKey; }
    public String getPhishTankApiKey() { return phishTankApiKey; }
    public String getPhishTankUserAgent() { return phishTankUserAgent; }
    public boolean isPhishTankEnableUnauthenticated() { return phishTankEnableUnauthenticated; }

    public boolean hasGoogleSafeBrowsingKey() { return !googleSafeBrowsingApiKey.isEmpty(); }
    public boolean hasVirusTotalKey() { return !virusTotalApiKey.isEmpty(); }
    public boolean hasUrlhausKey() { return !urlhausAuthKey.isEmpty(); }
    public boolean hasPhishTankKey() { return !phishTankApiKey.isEmpty(); }

    public int getTiTimeoutSeconds() { return tiTimeoutSeconds; }
    public int getTiCacheTtlMinutes() { return tiCacheTtlMinutes; }
    public int getTiProbeCacheSeconds() { return tiProbeCacheSeconds; }
    public boolean isEnableDnsLookup() { return enableDnsLookup; }
    public boolean isEnableRdapLookup() { return enableRdapLookup; }
    public boolean isEnableTlsInspection() { return enableTlsInspection; }

    public String safeStatusJson() {
        return "{"
            + "\"googleSafeBrowsing\":" + hasGoogleSafeBrowsingKey() + ","
            + "\"googleSafeBrowsingVersion\":" + JsonLoader.quote(googleSafeBrowsingApiVersion) + ","
            + "\"virusTotal\":" + hasVirusTotalKey() + ","
            + "\"virusTotalSubmitUnknown\":" + vtSubmitUnknownUrls + ","
            + "\"urlhaus\":" + hasUrlhausKey() + ","
            + "\"phishTank\":" + (hasPhishTankKey() || phishTankEnableUnauthenticated) + ","
            + "\"phishTankAuthenticated\":" + hasPhishTankKey() + ","
            + "\"dnsLookup\":" + enableDnsLookup + ","
            + "\"rdapLookup\":" + enableRdapLookup + ","
            + "\"tlsInspection\":" + enableTlsInspection
            + "}";
    }
}
