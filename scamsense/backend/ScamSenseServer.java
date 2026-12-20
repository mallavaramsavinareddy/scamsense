import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Executors;

/**
 * Hardened ScamSense REST API and static frontend server.
 *
 * Preserved Endpoints:
 *   GET    /api/health            - Server health, dataset size, Trie build time, TI status (no keys!)
 *   GET    /api/scam/patterns     - Paginated/filterable demonstration patterns dataset
 *   POST   /api/scam/analyze      - Full message analysis (Trie + NLP/ML + Signals + Embedded URLs + Risk Score)
 *   POST   /api/scam/benchmark    - Live Trie vs. Linear Search comparison using System.nanoTime()
 *
 * New Real-World Endpoints:
 *   POST   /api/url/analyze       - SSRF-safe URL reputation, lexical, DNS, RDAP & TLS inspection
 *   GET    /api/history           - Paginated analysis history (redacted sensitive data)
 *   GET    /api/history/{id}      - Single analysis record detail
 *   DELETE /api/history/{id}      - Delete a single history entry
 *   DELETE /api/history           - Clear all history entries
 *   GET    /api/config/status     - Safe boolean status of configured integrations (never exposes keys)
 *   GET    /*                     - Static files served from frontend/
 */
public class ScamSenseServer {
    private static final int MAX_REQUEST_BYTES = 128 * 1024; // 128 KB safeguard
    private static final int MAX_MESSAGE_CHARS = 10_000;
    private static final int MAX_EMBEDDED_URLS = 2;

    private final AppConfig config;
    private final SearchService searchService;
    private final ScamClassifier classifier;
    private final UrlScanService urlScanService;
    private final AnalysisStore analysisStore;
    private final Path frontendDir;

    private final RateLimiter generalLimiter;
    private final RateLimiter analyzeLimiter;
    private final RateLimiter urlScanLimiter;

    public ScamSenseServer(
        AppConfig config,
        SearchService searchService,
        ScamClassifier classifier,
        UrlScanService urlScanService,
        AnalysisStore analysisStore,
        Path frontendDir
    ) {
        this.config = config;
        this.searchService = searchService;
        this.classifier = classifier;
        this.urlScanService = urlScanService;
        this.analysisStore = analysisStore;
        this.frontendDir = frontendDir.toAbsolutePath().normalize();

        this.generalLimiter = new RateLimiter(config.getRateLimitGeneralPerMin(), 60_000L);
        this.analyzeLimiter = new RateLimiter(config.getRateLimitAnalyzePerMin(), 60_000L);
        this.urlScanLimiter = new RateLimiter(config.getRateLimitUrlScanPerMin(), 60_000L);
    }

    public static void main(String[] args) throws IOException {
        Path projectRoot = resolveProjectRoot();
        AppConfig config = new AppConfig(projectRoot);
        Path datasetPath = projectRoot.resolve("data").resolve("scam_patterns.json");
        Path mlCorpusPath = projectRoot.resolve("data").resolve("ml_training_corpus.json");
        Path frontendDir = projectRoot.resolve("frontend");

        if (!Files.exists(datasetPath)) {
            throw new IOException("Dataset not found at: " + datasetPath);
        }

        SearchService service = new SearchService(datasetPath);

        ScamClassifier classifier = new ScamClassifier();
        if (Files.exists(mlCorpusPath)) {
            try {
                classifier.trainFromFile(mlCorpusPath);
                AppLogger.info("Trained ScamClassifier on " + classifier.getTrainingDocs()
                    + " documents (vocab=" + classifier.getVocabularySize() + ")");
            } catch (IOException ex) {
                AppLogger.warn("Could not train ScamClassifier: " + ex.getClass().getSimpleName());
            }
        } else {
            AppLogger.warn("ML training corpus not found at " + mlCorpusPath);
        }

        UrlScanService urlScanService = new UrlScanService(config);
        AnalysisStore analysisStore = new AnalysisStore(config);
        ScamSenseServer app = new ScamSenseServer(config, service, classifier, urlScanService, analysisStore, frontendDir);

        HttpServer server = HttpServer.create(new InetSocketAddress(config.getPort()), 0);
        server.createContext("/api/scam/analyze", app::handleAnalyze);
        server.createContext("/api/scam/patterns", app::handlePatterns);
        server.createContext("/api/scam/benchmark", app::handleBenchmark);
        server.createContext("/api/url/analyze", app::handleUrlAnalyze);
        server.createContext("/api/history", app::handleHistory);
        server.createContext("/api/config/status", app::handleConfigStatus);
        server.createContext("/api/health", app::handleHealth);
        server.createContext("/", app::handleStatic);
        server.setExecutor(Executors.newFixedThreadPool(12));
        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            urlScanService.shutdown();
            server.stop(1);
        }));

        System.out.println("============================================================");
        System.out.println("ScamSense Server started successfully");
        System.out.println("URL:            http://localhost:" + config.getPort());
        System.out.println("Dataset:        " + service.getPatterns().size() + " patterns");
        System.out.printf("Trie build:     %.4f ms%n", service.getTrieBuildTimeMs());
        System.out.println("NLP Classifier: " + (classifier.isTrained() ? classifier.getTrainingDocs() + " training docs" : "NOT TRAINED"));
        System.out.println("History Store:  " + analysisStore.getBackendName());
        System.out.println("CORS Origins:   " + (config.getAllowedOrigins().isEmpty() ? "(same-origin only)" : String.join(", ", config.getAllowedOrigins())));
        System.out.println("Env (.env):     found=" + config.isDotEnvFound()
            + " | GSB_API_KEY configured=" + config.hasGoogleSafeBrowsingKey());
        System.out.println("TI Configured:  GSB(" + config.getGoogleSafeBrowsingApiVersion() + ")=" + config.hasGoogleSafeBrowsingKey()
            + " VT(v3)=" + config.hasVirusTotalKey()
            + " URLhaus=" + config.hasUrlhausKey()
            + " PhishTank=" + (config.hasPhishTankKey() || config.isPhishTankEnableUnauthenticated()));
        System.out.println("============================================================");
    }

    // ------------------------- API HANDLERS -------------------------

    private void handleHealth(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, generalLimiter)) return;

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use GET.\"}");
            return;
        }

        try {
            Map<String, String> params = parseQueryParams(exchange.getRequestURI().getRawQuery());
            boolean forceRefresh = "true".equalsIgnoreCase(params.getOrDefault("refresh", "false"));
            String json = "{"
                + "\"status\":\"ok\","
                + "\"datasetSize\":" + searchService.getPatterns().size() + ","
                + "\"trieBuildTimeMs\":" + String.format(Locale.ROOT, "%.4f", searchService.getTrieBuildTimeMs()) + ","
                + "\"mlTrained\":" + classifier.isTrained() + ","
                + "\"mlTrainingDocs\":" + classifier.getTrainingDocs() + ","
                + "\"storageEngine\":" + JsonLoader.quote(analysisStore.getBackendName()) + ","
                + "\"integrations\":" + config.safeStatusJson() + ","
                + "\"integrationHealth\":" + urlScanService.getIntegrationHealthJson(forceRefresh)
                + "}";
            sendJson(exchange, 200, json);
        } catch (Exception ex) {
            AppLogger.error("Health endpoint error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error checking server health.\"}");
        }
    }

    private void handleConfigStatus(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, generalLimiter)) return;

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use GET.\"}");
            return;
        }

        try {
            Map<String, String> params = parseQueryParams(exchange.getRequestURI().getRawQuery());
            boolean forceRefresh = "true".equalsIgnoreCase(params.getOrDefault("refresh", "false"));
            String json = "{"
                + "\"integrations\":" + config.safeStatusJson() + ","
                + "\"integrationHealth\":" + urlScanService.getIntegrationHealthJson(forceRefresh) + ","
                + "\"gsbDiagnostic\":" + urlScanService.getGsbDiagnosticJson(false) + ","
                + "\"storageEngine\":" + JsonLoader.quote(analysisStore.getBackendName()) + ","
                + "\"redactionEnabled\":" + config.isRedactSensitiveData() + ","
                + "\"allowedOriginsCount\":" + config.getAllowedOrigins().size() + ","
                + "\"mlTrained\":" + classifier.isTrained() + ","
                + "\"mlTrainingDocs\":" + classifier.getTrainingDocs() + ","
                + "\"history\":" + analysisStore.statsJson()
                + "}";
            sendJson(exchange, 200, json);
        } catch (Exception ex) {
            AppLogger.error("Config status error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error reading configuration status.\"}");
        }
    }

    private void handlePatterns(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, generalLimiter)) return;

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use GET.\"}");
            return;
        }

        try {
            List<ScamPattern> all = searchService.getPatterns();
            Set<String> categoriesSet = new TreeSet<>();
            for (ScamPattern p : all) {
                categoriesSet.add(p.getCategory());
            }

            Map<String, String> params = parseQueryParams(exchange.getRequestURI().getRawQuery());
            String categoryFilter = params.getOrDefault("category", "").trim();
            String queryFilter = params.getOrDefault("q", "").trim().toLowerCase(Locale.ROOT);
            int offset = parseIntParam(params.get("offset"), 0, 0, all.size());
            int limit = parseIntParam(params.get("limit"), 48, 0, 500);

            List<ScamPattern> filtered;
            if (categoryFilter.isEmpty() && queryFilter.isEmpty()) {
                filtered = all;
            } else {
                filtered = new ArrayList<>();
                for (ScamPattern p : all) {
                    if (!categoryFilter.isEmpty() && !p.getCategory().equalsIgnoreCase(categoryFilter)) continue;
                    if (!queryFilter.isEmpty()
                        && !p.getPhrase().toLowerCase(Locale.ROOT).contains(queryFilter)
                        && !p.getCategory().toLowerCase(Locale.ROOT).contains(queryFilter)
                        && !p.getDescription().toLowerCase(Locale.ROOT).contains(queryFilter)) {
                        continue;
                    }
                    filtered.add(p);
                }
            }

            int totalFiltered = filtered.size();
            int from = Math.min(offset, totalFiltered);
            int to = Math.min(from + limit, totalFiltered);
            List<ScamPattern> page = filtered.subList(from, to);

            String json = "{"
                + "\"count\":" + totalFiltered + ","
                + "\"totalDatasetSize\":" + all.size() + ","
                + "\"returned\":" + page.size() + ","
                + "\"offset\":" + offset + ","
                + "\"categories\":" + JsonLoader.toJsonStringArray(new ArrayList<>(categoriesSet)) + ","
                + "\"patterns\":" + JsonLoader.patternsToJson(page)
                + "}";
            sendJson(exchange, 200, json);
        } catch (IllegalArgumentException ex) {
            sendJson(exchange, 400, "{\"error\":\"Invalid query parameters.\"}");
        } catch (Exception ex) {
            AppLogger.error("Patterns endpoint error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error loading patterns.\"}");
        }
    }

    private void handleAnalyze(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, analyzeLimiter)) return;

        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use POST.\"}");
            return;
        }

        try {
            String body = readRequestBody(exchange);
            Map<String, Object> payload = JsonLoader.parseObject(body);

            Object msgObj = payload.get("message");
            String message = msgObj == null ? "" : String.valueOf(msgObj).trim();
            if (message.isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"Message cannot be empty.\"}");
                return;
            }
            if (message.length() > MAX_MESSAGE_CHARS) {
                sendJson(exchange, 400, "{\"error\":\"Message exceeds maximum length of " + MAX_MESSAGE_CHARS + " characters.\"}");
                return;
            }

            Object algoObj = payload.get("algorithm");
            String algorithm = algoObj == null ? "trie" : String.valueOf(algoObj);
            boolean scanLinks = !Boolean.FALSE.equals(payload.get("scanUrls"));
            boolean saveHistory = !Boolean.FALSE.equals(payload.get("saveHistory"));

            // 1. Existing Trie / Linear pattern engine
            SearchResult result = searchService.analyze(message, algorithm);

            // 2. Real NLP / ML classification
            ScamClassifier.Prediction mlPrediction = classifier.predict(message);

            // 3. Generalizable social-engineering / sensitive-data / financial signal analysis
            MessageSignalAnalyzer.SignalReport signals = MessageSignalAnalyzer.analyze(message);

            // 4. Passive SSRF-safe analysis of any embedded URLs (up to MAX_EMBEDDED_URLS)
            List<UrlScanService.UrlScanResult> urlResults = new ArrayList<>();
            List<RiskAssessmentEngine.Assessment> embeddedAssessments = new ArrayList<>();
            List<String> blockedUrls = new ArrayList<>();
            if (scanLinks && !signals.extractedUrls.isEmpty()) {
                for (int i = 0; i < Math.min(MAX_EMBEDDED_URLS, signals.extractedUrls.size()); i++) {
                    String extracted = signals.extractedUrls.get(i);
                    try {
                        UrlScanService.UrlScanResult ur = urlScanService.scan(extracted);
                        urlResults.add(ur);
                        embeddedAssessments.add(ur.assessment);
                    } catch (SsrfGuard.SsrfBlockedException ex) {
                        blockedUrls.add(DataRedactor.redactUrlForStorage(extracted) + " (blocked: " + ex.getMessage() + ")");
                    }
                }
            }

            // 5. Explainable risk assessment engine
            RiskAssessmentEngine.Assessment assessment = RiskAssessmentEngine.assessMessage(
                message, result, mlPrediction, signals, embeddedAssessments
            );

            // Build embedded URL JSON
            StringBuilder urlArr = new StringBuilder("[");
            for (int i = 0; i < urlResults.size(); i++) {
                if (i > 0) urlArr.append(",");
                urlArr.append(urlResults.get(i).toJson());
            }
            urlArr.append("]");

            String tiSummary = urlResults.isEmpty()
                ? "No embedded URLs scanned"
                : urlResults.size() + " embedded URL(s) analyzed";

            // Persist redacted result
            String historyId = "";
            if (saveHistory) {
                String details = "{"
                    + "\"assessment\":" + assessment.toJson() + ","
                    + "\"mlPrediction\":" + mlPrediction.toJson() + ","
                    + "\"signals\":" + signals.toJson() + ","
                    + "\"embeddedUrls\":" + urlArr + ","
                    + "\"blockedUrls\":" + JsonLoader.toJsonStringArray(blockedUrls)
                    + "}";
                AnalysisStore.AnalysisRecord rec = analysisStore.save("message", message, assessment, tiSummary, details);
                historyId = rec.id;
            }

            // Extend original JSON response non-destructively (all existing fields preserved!)
            String baseJson = JsonLoader.searchResultToJson(result);
            String extendedJson = baseJson.substring(0, baseJson.length() - 1)
                + ",\"historyId\":" + JsonLoader.quote(historyId)
                + ",\"assessment\":" + assessment.toJson()
                + ",\"mlPrediction\":" + mlPrediction.toJson()
                + ",\"signals\":" + signals.toJson()
                + ",\"embeddedUrls\":" + urlArr
                + ",\"blockedUrls\":" + JsonLoader.toJsonStringArray(blockedUrls)
                + "}";

            sendJson(exchange, 200, extendedJson);
        } catch (IllegalArgumentException ex) {
            sendJson(exchange, 400, "{\"error\":\"Invalid request payload.\"}");
        } catch (Exception ex) {
            AppLogger.error("Message analysis error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error while analyzing message.\"}");
        }
    }

    private void handleUrlAnalyze(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, urlScanLimiter)) return;

        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use POST.\"}");
            return;
        }

        try {
            String body = readRequestBody(exchange);
            Map<String, Object> payload = JsonLoader.parseObject(body);
            Object urlObj = payload.get("url");
            String rawUrl = urlObj == null ? "" : String.valueOf(urlObj).trim();
            boolean saveHistory = !Boolean.FALSE.equals(payload.get("saveHistory"));

            if (rawUrl.isEmpty()) {
                sendJson(exchange, 400, "{\"error\":\"Please enter a URL to analyze.\"}");
                return;
            }

            UrlScanService.UrlScanResult scanResult = urlScanService.scan(rawUrl);
            String fullJson = scanResult.toJson();

            String historyId = "";
            if (saveHistory) {
                AnalysisStore.AnalysisRecord rec = analysisStore.save(
                    "url", scanResult.lexical.normalizedUrl,
                    scanResult.assessment, scanResult.threatIntelSummary(), fullJson
                );
                historyId = rec.id;
            }

            String responseJson = fullJson.substring(0, fullJson.length() - 1)
                + ",\"historyId\":" + JsonLoader.quote(historyId)
                + "}";
            sendJson(exchange, 200, responseJson);
        } catch (SsrfGuard.SsrfBlockedException ex) {
            sendJson(exchange, 400, "{\"error\":" + JsonLoader.quote(ex.getMessage()) + ",\"blocked\":true}");
        } catch (IllegalArgumentException ex) {
            sendJson(exchange, 400, "{\"error\":\"Invalid JSON request payload.\"}");
        } catch (Exception ex) {
            AppLogger.error("URL analysis error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error while analyzing URL.\"}");
        }
    }

    private void handleHistory(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, generalLimiter)) return;

        try {
            String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
            String path = exchange.getRequestURI().getPath();
            String subPath = path.length() > "/api/history".length() ? path.substring("/api/history".length()) : "";
            if (subPath.startsWith("/")) subPath = subPath.substring(1);

            if ("GET".equals(method) && subPath.isEmpty()) {
                Map<String, String> params = parseQueryParams(exchange.getRequestURI().getRawQuery());
                int offset = parseIntParam(params.get("offset"), 0, 0, 50_000);
                int limit = parseIntParam(params.get("limit"), 25, 1, 100);
                String type = params.getOrDefault("type", "");
                String cls = params.getOrDefault("classification", "");

                List<AnalysisStore.AnalysisRecord> records = analysisStore.list(offset, limit, type, cls);
                int total = analysisStore.count(type, cls);

                StringBuilder arr = new StringBuilder("[");
                for (int i = 0; i < records.size(); i++) {
                    if (i > 0) arr.append(",");
                    arr.append(records.get(i).toJson(false));
                }
                arr.append("]");

                String json = "{"
                    + "\"total\":" + total + ","
                    + "\"offset\":" + offset + ","
                    + "\"returned\":" + records.size() + ","
                    + "\"stats\":" + analysisStore.statsJson() + ","
                    + "\"items\":" + arr
                    + "}";
                sendJson(exchange, 200, json);
                return;
            }

            if ("GET".equals(method) && !subPath.isEmpty()) {
                AnalysisStore.AnalysisRecord rec = analysisStore.getById(subPath);
                if (rec == null) {
                    sendJson(exchange, 404, "{\"error\":\"Analysis record not found.\"}");
                    return;
                }
                sendJson(exchange, 200, rec.toJson(true));
                return;
            }

            if ("DELETE".equals(method) && !subPath.isEmpty()) {
                boolean deleted = analysisStore.deleteById(subPath);
                if (!deleted) {
                    sendJson(exchange, 404, "{\"error\":\"Analysis record not found.\"}");
                    return;
                }
                sendJson(exchange, 200, "{\"deleted\":true,\"id\":" + JsonLoader.quote(subPath) + "}");
                return;
            }

            if ("DELETE".equals(method) && subPath.isEmpty()) {
                int deleted = analysisStore.clearAll();
                sendJson(exchange, 200, "{\"cleared\":true,\"deletedCount\":" + deleted + "}");
                return;
            }

            sendJson(exchange, 405, "{\"error\":\"Method not allowed.\"}");
        } catch (IllegalArgumentException ex) {
            sendJson(exchange, 400, "{\"error\":\"Invalid request parameters.\"}");
        } catch (Exception ex) {
            AppLogger.error("History endpoint error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error accessing analysis history.\"}");
        }
    }

    private void handleBenchmark(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        applyCorsHeaders(exchange);
        if (handlePreflight(exchange)) return;
        if (!checkRateLimit(exchange, analyzeLimiter)) return;

        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed. Use POST.\"}");
            return;
        }

        try {
            String body = readRequestBody(exchange);
            Map<String, Object> payload = JsonLoader.parseObject(body);
            Object msgObj = payload.get("message");
            String message = msgObj == null ? "" : String.valueOf(msgObj);
            if (message.length() > MAX_MESSAGE_CHARS) {
                sendJson(exchange, 400, "{\"error\":\"Message exceeds maximum length.\"}");
                return;
            }

            String json = searchService.benchmarkJson(message, 20);
            sendJson(exchange, 200, json);
        } catch (IllegalArgumentException ex) {
            sendJson(exchange, 400, "{\"error\":\"Invalid JSON request payload.\"}");
        } catch (Exception ex) {
            AppLogger.error("Benchmark error", ex);
            sendJson(exchange, 500, "{\"error\":\"Internal error running benchmark.\"}");
        }
    }

    // ------------------------- STATIC FILE HANDLER -------------------------

    private void handleStatic(HttpExchange exchange) throws IOException {
        applySecurityHeaders(exchange);
        String requestPath = exchange.getRequestURI().getPath();
        if (requestPath != null && requestPath.startsWith("/api/")) {
            applyCorsHeaders(exchange);
            if (handlePreflight(exchange)) return;
            sendJson(exchange, 404, "{\"error\":\"API endpoint not found.\"}");
            return;
        }

        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())
            && !"HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed.\"}");
            return;
        }

        if (requestPath == null || requestPath.equals("/") || requestPath.isEmpty()) {
            requestPath = "/index.html";
        }

        // Prevent directory traversal (e.g., /../../.env).
        String relative = requestPath.startsWith("/") ? requestPath.substring(1) : requestPath;
        Path target = frontendDir.resolve(relative).normalize();

        // Support clean extension-less page routes (e.g. /url-scanner -> url-scanner.html)
        if (!Files.isRegularFile(target) && !relative.contains(".") && !relative.contains("/")) {
            Path htmlCandidate = frontendDir.resolve(relative + ".html").normalize();
            if (htmlCandidate.startsWith(frontendDir) && Files.isRegularFile(htmlCandidate)) {
                target = htmlCandidate;
            }
        }

        if (!target.startsWith(frontendDir) || !Files.isRegularFile(target)) {
            sendJson(exchange, 404, "{\"error\":\"Not found.\"}");
            return;
        }

        byte[] content = Files.readAllBytes(target);
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", contentTypeFor(target.getFileName().toString()));
        headers.set("Cache-Control", "no-store");

        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
            return;
        }

        exchange.sendResponseHeaders(200, content.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(content);
        }
    }

    // ------------------------- SECURITY & HELPERS -------------------------

    private boolean checkRateLimit(HttpExchange exchange, RateLimiter limiter) throws IOException {
        String ip = resolveClientIp(exchange);
        RateLimiter.Decision decision = limiter.tryAcquire(ip);
        exchange.getResponseHeaders().set("X-RateLimit-Limit", String.valueOf(limiter.getMaxRequests()));
        exchange.getResponseHeaders().set("X-RateLimit-Remaining", String.valueOf(decision.remaining));
        if (!decision.allowed) {
            exchange.getResponseHeaders().set("Retry-After", String.valueOf(decision.retryAfterSeconds));
            sendJson(exchange, 429,
                "{\"error\":\"Rate limit exceeded. Please wait " + decision.retryAfterSeconds + " seconds and try again.\"}");
            return false;
        }
        return true;
    }

    private String resolveClientIp(HttpExchange exchange) {
        if (config.isTrustProxyHeaders()) {
            String xff = exchange.getRequestHeaders().getFirst("X-Forwarded-For");
            if (xff != null && !xff.trim().isEmpty()) {
                return xff.split(",")[0].trim();
            }
        }
        InetSocketAddress remote = exchange.getRemoteAddress();
        return remote == null || remote.getAddress() == null ? "unknown" : remote.getAddress().getHostAddress();
    }

    private void applySecurityHeaders(HttpExchange exchange) {
        Headers h = exchange.getResponseHeaders();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        h.set("Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://localhost:* http://127.0.0.1:*; frame-ancestors 'none'");
    }

    private void applyCorsHeaders(HttpExchange exchange) {
        Headers h = exchange.getResponseHeaders();
        // Always vary on Origin so caches never serve one origin's CORS decision to another.
        h.set("Vary", "Origin");

        String rawOrigin = exchange.getRequestHeaders().getFirst("Origin");
        String allowedOrigin = config.matchAllowedOrigin(rawOrigin);
        if (allowedOrigin != null) {
            h.set("Access-Control-Allow-Origin", allowedOrigin);
            h.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
            h.set("Access-Control-Allow-Headers", "Content-Type");
            h.set("Access-Control-Max-Age", "600");
        }
    }

    private boolean handlePreflight(HttpExchange exchange) throws IOException {
        if (!"OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            return false;
        }
        String rawOrigin = exchange.getRequestHeaders().getFirst("Origin");
        if (rawOrigin != null && !rawOrigin.trim().isEmpty()) {
            if (config.matchAllowedOrigin(rawOrigin) == null) {
                sendJson(exchange, 403, "{\"error\":\"CORS origin is not allowed.\"}");
                return true;
            }
        } else {
            exchange.getResponseHeaders().set("Allow", "GET, POST, DELETE, OPTIONS");
        }
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
        return true;
    }

    private static Map<String, String> parseQueryParams(String rawQuery) {
        Map<String, String> result = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return result;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            try {
                String key = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String val = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                result.put(key, val);
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Malformed query encoding");
            }
        }
        return result;
    }

    private static int parseIntParam(String value, int fallback, int min, int max) {
        if (value == null || value.isEmpty()) return fallback;
        try {
            int parsed = Integer.parseInt(value.trim());
            return Math.max(min, Math.min(max, parsed));
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static String readRequestBody(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            byte[] bytes = is.readNBytes(MAX_REQUEST_BYTES + 1);
            if (bytes.length > MAX_REQUEST_BYTES) {
                throw new IllegalArgumentException("Request payload exceeds 128 KB limit");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String contentTypeFor(String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".html")) return "text/html; charset=UTF-8";
        if (lower.endsWith(".css")) return "text/css; charset=UTF-8";
        if (lower.endsWith(".js")) return "application/javascript; charset=UTF-8";
        if (lower.endsWith(".json")) return "application/json; charset=UTF-8";
        if (lower.endsWith(".svg")) return "image/svg+xml";
        if (lower.endsWith(".png")) return "image/png";
        if (lower.endsWith(".ico")) return "image/x-icon";
        return "application/octet-stream";
    }

    private static Path resolveProjectRoot() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.exists(cwd.resolve("data").resolve("scam_patterns.json"))) {
            return cwd;
        }
        Path parent = cwd.getParent();
        if (parent != null && Files.exists(parent.resolve("data").resolve("scam_patterns.json"))) {
            return parent;
        }
        return cwd;
    }
}
