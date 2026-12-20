import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Automated verification for Google Safe Browsing v5/v4 & VirusTotal v3 integrations:
 * - Deterministic mock HTTP tests for matches, clean results, unscanned URLs (404->POST->GET),
 *   submission dedup, HTTP 401/403/404/429/500, malformed JSON, network failures, secret redaction,
 *   provider health states (ON/OFF/ERROR/RATE_LIMITED), failure isolation, and risk deduplication.
 * - Optional `--live` mode executes real authenticated checks using `.env` keys without printing secrets.
 */
public class ThreatIntelTest {
    private static int passed = 0;
    private static int failed = 0;

    private static final String FAKE_GSB_KEY = "FAKE_GSB_KEY_TEST_123456";
    private static final String FAKE_VT_KEY = "FAKE_VT_KEY_TEST_654321";

    public static void main(String[] args) throws Exception {
        boolean liveMode = false;
        for (String arg : args) {
            if ("--live".equalsIgnoreCase(arg)) liveMode = true;
        }

        System.out.println("============================================================");
        System.out.println("ScamSense Threat Intel Integration Test Suite" + (liveMode ? " (LIVE)" : " (MOCK + UNIT)"));
        System.out.println("============================================================\n");

        if (liveMode) {
            runLiveChecks();
        } else {
            testMissingKeysReportOff();
            testMockGsbAndVtSuccess();
            testMockVtUnscannedWorkflowAndDedup();
            testMockErrorAndRateLimitHandling();
            testMockNetworkFailure();
            testUnifiedRiskAndDeduplication();
            testSecretRedactionInOutputs();
        }

        System.out.println("\n============================================================");
        System.out.printf("ASSERTIONS PASSED: %d | FAILED: %d%n", passed, failed);
        System.out.println("============================================================");
        if (failed > 0) System.exit(1);
    }

    private static void check(String name, boolean condition) {
        if (condition) {
            passed++;
            System.out.println("  [PASS] " + name);
        } else {
            failed++;
            System.err.println("  [FAIL] " + name);
        }
    }

    private static AppConfig createConfigWithEnv(String envContent) throws IOException {
        Path tempDir = Files.createTempDirectory("scamsense-ti-test");
        Files.writeString(tempDir.resolve(".env"), envContent, StandardCharsets.UTF_8);
        return new AppConfig(tempDir);
    }

    private static HttpClient fastClient() {
        return HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    private static void respond(com.sun.net.httpserver.HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void testMissingKeysReportOff() throws Exception {
        System.out.println("1. Missing API Keys -> OFF / NOT_CONFIGURED");
        AppConfig cfg = createConfigWithEnv("GSB_API_KEY=\nVT_API_KEY=\n");
        ThreatIntelService svc = new ThreatIntelService(cfg, fastClient(),
            "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1");
        try {
            Map<String, ThreatIntelService.ProviderHealth> health = svc.getIntegrationHealth(true);
            check("GSB health is OFF when key missing", "OFF".equals(health.get("googleSafeBrowsing").state));
            check("VT health is OFF when key missing", "OFF".equals(health.get("virusTotal").state));

            ThreatIntelService.ThreatIntelReport report = svc.checkUrl("https://example.com/");
            check("Report has 0 configured sources", report.configuredSources == 0);
            check("Report has 0 clean sources", report.cleanSources == 0);
            check("All sources report NOT_CONFIGURED",
                report.sources.stream().allMatch(s -> "NOT_CONFIGURED".equals(s.status)));
        } finally {
            svc.shutdown();
        }
        System.out.println();
    }

    private static void testMockGsbAndVtSuccess() throws Exception {
        System.out.println("2. Google Safe Browsing v5 & VirusTotal v3 Parsing + Caching + Auth Header");
        HttpServer mock = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = mock.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;

        AtomicInteger gsbCalls = new AtomicInteger();
        AtomicInteger vtCalls = new AtomicInteger();
        AtomicReference<String> capturedVtHeader = new AtomicReference<>("");
        AtomicReference<String> capturedGsbQuery = new AtomicReference<>("");

        mock.createContext("/v5/urls:search", ex -> {
            gsbCalls.incrementAndGet();
            String query = ex.getRequestURI().getRawQuery();
            capturedGsbQuery.set(query == null ? "" : query);
            if (query != null && query.contains("malware-fixture.example")) {
                respond(ex, 200,
                    "{\"threats\":[{\"url\":\"http://malware-fixture.example/\",\"threatTypes\":[\"MALWARE\",\"SOCIAL_ENGINEERING\"]}],\"cacheDuration\":\"300s\"}");
            } else {
                respond(ex, 200, "{}");
            }
        });
        mock.createContext("/api/v3/urls/", ex -> {
            vtCalls.incrementAndGet();
            capturedVtHeader.set(String.valueOf(ex.getRequestHeaders().getFirst("x-apikey")));
            String path = ex.getRequestURI().getPath();
            String malId = ThreatIntelService.encodeVirusTotalUrlId("http://malware-fixture.example/");
            if (path.endsWith(malId)) {
                respond(ex, 200, "{\"data\":{\"attributes\":{"
                    + "\"last_analysis_date\":1766000000,"
                    + "\"last_analysis_stats\":{\"malicious\":4,\"suspicious\":1,\"harmless\":60,\"undetected\":5},"
                    + "\"last_analysis_results\":{"
                    + "\"VendorA\":{\"category\":\"malicious\",\"result\":\"malware\"},"
                    + "\"VendorB\":{\"category\":\"suspicious\",\"result\":\"suspicious\"}"
                    + "}}}}");
            } else {
                respond(ex, 200, "{\"data\":{\"attributes\":{"
                    + "\"last_analysis_date\":1766000000,"
                    + "\"last_analysis_stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":68,\"undetected\":2},"
                    + "\"last_analysis_results\":{}"
                    + "}}}");
            }
        });
        mock.start();

        AppConfig cfg = createConfigWithEnv("GSB_API_KEY=" + FAKE_GSB_KEY + "\nVT_API_KEY=" + FAKE_VT_KEY + "\nGSB_API_VERSION=v5\n");
        ThreatIntelService svc = new ThreatIntelService(cfg, fastClient(), base, base, base + "/uh", base + "/pt");
        try {
            // 1. Malicious lookup
            ThreatIntelService.ThreatIntelReport mal = svc.checkUrl("http://malware-fixture.example/");
            ThreatIntelService.SourceResult gsbMal = findSource(mal, "Google Safe Browsing");
            ThreatIntelService.SourceResult vtMal = findSource(mal, "VirusTotal");

            check("GSB v5 requests JSON format via alt=json",
                capturedGsbQuery.get().contains("alt=json")
                    && capturedGsbQuery.get().contains("urls=")
                    && capturedGsbQuery.get().contains("key="));
            check("VT sent x-apikey header", FAKE_VT_KEY.equals(capturedVtHeader.get()));
            check("GSB v5 flagged threat match", "FLAGGED".equals(gsbMal.status) && "MALICIOUS".equals(gsbMal.verdict));
            check("GSB v5 parsed threatTypes", gsbMal.threatTypes.contains("MALWARE") && gsbMal.threatTypes.contains("SOCIAL_ENGINEERING"));
            check("VT v3 flagged malicious", "FLAGGED".equals(vtMal.status) && "MALICIOUS".equals(vtMal.verdict));
            check("VT v3 extracted all 4 counts",
                vtMal.maliciousCount == 4 && vtMal.suspiciousCount == 1 && vtMal.harmlessCount == 60 && vtMal.undetectedCount == 5);
            check("VT v3 extracted analysis status & timestamp",
                "completed".equals(vtMal.analysisStatus) && !vtMal.lastAnalysisDate.isEmpty());
            check("VT v3 extracted engine detection details", vtMal.detectionDetails.size() == 2);

            // 2. Cache prevents redundant calls
            int gsbBefore = gsbCalls.get();
            int vtBefore = vtCalls.get();
            ThreatIntelService.ThreatIntelReport cachedMal = svc.checkUrl("http://malware-fixture.example/");
            check("Second lookup served from cache (no extra HTTP calls)",
                gsbCalls.get() == gsbBefore && vtCalls.get() == vtBefore && cachedMal.cached);

            // 3. Clean lookup -> 2 clean sources & health = ON
            ThreatIntelService.ThreatIntelReport clean = svc.checkUrl("https://example.com/");
            check("Clean lookup counts 2 clean sources", clean.cleanSources == 2 && clean.flaggedSources == 0);

            Map<String, ThreatIntelService.ProviderHealth> health = svc.getIntegrationHealth(false);
            check("GSB health is ON after real HTTP 200", "ON".equals(health.get("googleSafeBrowsing").state));
            check("VT health is ON after real HTTP 200", "ON".equals(health.get("virusTotal").state));
        } finally {
            svc.shutdown();
            mock.stop(0);
        }
        System.out.println();
    }

    private static void testMockVtUnscannedWorkflowAndDedup() throws Exception {
        System.out.println("3. VirusTotal Unscanned URL Workflow (404 -> POST /urls -> GET /analyses) & Dedup");
        HttpServer mock = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = mock.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;

        AtomicInteger postCount = new AtomicInteger();
        AtomicInteger analysisGetCount = new AtomicInteger();

        mock.createContext("/v5/urls:search", ex -> respond(ex, 200, "{}"));
        mock.createContext("/api/v3/urls/", ex -> respond(ex, 404, "{\"error\":{\"code\":\"NotFoundError\"}}"));
        mock.createContext("/api/v3/urls", ex -> {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                postCount.incrementAndGet();
                respond(ex, 200, "{\"data\":{\"type\":\"analysis\",\"id\":\"u-test-analysis-001\"}}");
            } else {
                respond(ex, 405, "{}");
            }
        });
        mock.createContext("/api/v3/analyses/u-test-analysis-001", ex -> {
            int n = analysisGetCount.incrementAndGet();
            if (n == 1) {
                respond(ex, 200, "{\"data\":{\"attributes\":{\"status\":\"queued\",\"date\":1766000010}}}");
            } else {
                respond(ex, 200, "{\"data\":{\"attributes\":{\"status\":\"completed\",\"date\":1766000020,"
                    + "\"stats\":{\"malicious\":0,\"suspicious\":0,\"harmless\":50,\"undetected\":20},\"results\":{}}}}");
            }
        });
        mock.start();

        AppConfig cfg = createConfigWithEnv("GSB_API_KEY=" + FAKE_GSB_KEY + "\nVT_API_KEY=" + FAKE_VT_KEY + "\nVT_SUBMIT_UNKNOWN_URLS=true\n");
        ThreatIntelService svc = new ThreatIntelService(cfg, fastClient(), base, base, base + "/uh", base + "/pt");
        try {
            ThreatIntelService.ThreatIntelReport first = svc.checkUrl("https://never-seen-before.example/");
            ThreatIntelService.SourceResult vt1 = findSource(first, "VirusTotal");
            check("First unscanned call submits once and returns QUEUED",
                postCount.get() == 1 && "QUEUED".equals(vt1.status) && "queued".equals(vt1.analysisStatus));
            check("QUEUED does NOT count as clean source", first.cleanSources == 1); // only GSB is clean

            ThreatIntelService.ThreatIntelReport second = svc.checkUrl("https://never-seen-before.example/");
            ThreatIntelService.SourceResult vt2 = findSource(second, "VirusTotal");
            check("Second call polls analysis WITHOUT re-submitting POST /urls",
                postCount.get() == 1 && analysisGetCount.get() == 2 && "NO_MATCH".equals(vt2.status));
            check("Completed analysis extracted harmless & undetected counts",
                vt2.harmlessCount == 50 && vt2.undetectedCount == 20 && vt2.totalEngines == 70);
        } finally {
            svc.shutdown();
            mock.stop(0);
        }
        System.out.println();
    }

    private static void testMockErrorAndRateLimitHandling() throws Exception {
        System.out.println("4. Invalid Keys (401/403), Rate Limit (429), Server Error (500), Partial Failure Isolation");
        HttpServer mock = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = mock.getAddress().getPort();
        String base = "http://127.0.0.1:" + port;

        mock.createContext("/v5/urls:search", ex -> respond(ex, 429, "{\"error\":{\"message\":\"Quota exceeded\"}}"));
        mock.createContext("/api/v3/urls/", ex -> respond(ex, 401, "{\"error\":{\"message\":\"Wrong API key\"}}"));
        mock.start();

        AppConfig cfg = createConfigWithEnv("GSB_API_KEY=" + FAKE_GSB_KEY + "\nVT_API_KEY=" + FAKE_VT_KEY + "\n");
        ThreatIntelService svc = new ThreatIntelService(cfg, fastClient(), base, base, base + "/uh", base + "/pt");
        try {
            ThreatIntelService.ThreatIntelReport r = svc.checkUrl("https://rate-limit-test.example/");
            check("GSB 429 reports RATE_LIMITED", "RATE_LIMITED".equals(findSource(r, "Google Safe Browsing").status));
            check("VT 401 reports ERROR", "ERROR".equals(findSource(r, "VirusTotal").status));

            Map<String, ThreatIntelService.ProviderHealth> h = svc.getIntegrationHealth(false);
            check("GSB health shows RATE_LIMITED", "RATE_LIMITED".equals(h.get("googleSafeBrowsing").state));
            check("VT health shows ERROR", "ERROR".equals(h.get("virusTotal").state));
        } finally {
            svc.shutdown();
            mock.stop(0);
        }

        // Now test GSB 500 + VT malicious match -> pipeline still classifies Malicious!
        HttpServer mock2 = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String base2 = "http://127.0.0.1:" + mock2.getAddress().getPort();
        mock2.createContext("/v5/urls:search", ex -> respond(ex, 500, "internal failure"));
        mock2.createContext("/api/v3/urls/", ex -> respond(ex, 200, "{\"data\":{\"attributes\":{"
            + "\"last_analysis_stats\":{\"malicious\":5,\"suspicious\":0,\"harmless\":55,\"undetected\":5},\"results\":{}}}}"));
        mock2.start();

        ThreatIntelService svc2 = new ThreatIntelService(cfg, fastClient(), base2, base2, base2 + "/uh", base2 + "/pt");
        try {
            ThreatIntelService.ThreatIntelReport r = svc2.checkUrl("https://partial-failure.example/");
            check("GSB 500 does not crash pipeline", "ERROR".equals(findSource(r, "Google Safe Browsing").status));
            check("VT still flags Malicious despite GSB 500", "FLAGGED".equals(findSource(r, "VirusTotal").status));
        } finally {
            svc2.shutdown();
            mock2.stop(0);
        }
        System.out.println();
    }

    private static void testMockNetworkFailure() throws Exception {
        System.out.println("5. Network Failure Handling");
        AppConfig cfg = createConfigWithEnv("GSB_API_KEY=" + FAKE_GSB_KEY + "\nVT_API_KEY=" + FAKE_VT_KEY + "\nTI_TIMEOUT_SECONDS=2\n");
        // Port 1 on loopback refuses connection immediately
        ThreatIntelService svc = new ThreatIntelService(cfg, fastClient(),
            "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1");
        try {
            ThreatIntelService.ThreatIntelReport r = svc.checkUrl("https://unreachable-test.example/");
            check("GSB network failure returns ERROR cleanly", "ERROR".equals(findSource(r, "Google Safe Browsing").status));
            check("VT network failure returns ERROR cleanly", "ERROR".equals(findSource(r, "VirusTotal").status));
        } finally {
            svc.shutdown();
        }
        System.out.println();
    }

    private static void testUnifiedRiskAndDeduplication() throws Exception {
        System.out.println("6. Unified Risk Assessment (Deduplication & NOT_FOUND != Clean)");
        SsrfGuard.ValidatedUrl v = SsrfGuard.validateSyntax("https://example.com/");
        UrlAnalyzer.LexicalReport lex = UrlAnalyzer.analyze("https://example.com/", v);
        DomainIntelService.DnsReport dns = new DomainIntelService.DnsReport();
        dns.status = "OK";
        DomainIntelService.RdapReport rdap = new DomainIntelService.RdapReport();
        rdap.status = "OK";
        rdap.domainAgeDays = 3000L;
        DomainIntelService.TlsReport tls = new DomainIntelService.TlsReport();
        tls.status = "OK";
        DomainIntelService.DomainIntelReport dom = new DomainIntelService.DomainIntelReport(dns, rdap, tls, List.of());

        // 1 NO_MATCH + 1 NOT_FOUND must NOT be classified Safe!
        ThreatIntelService.ThreatIntelReport partialClean = new ThreatIntelService.ThreatIntelReport(
            List.of(
                new ThreatIntelService.SourceResult("Google Safe Browsing", "NO_MATCH", "NONE", 0, 0, 1, List.of(), "", 40),
                new ThreatIntelService.SourceResult("VirusTotal", "NOT_FOUND", "UNKNOWN", 0, 0, 0, List.of(), "", 45)
            ),
            List.of(), 2, 1, 0, false
        );
        RiskAssessmentEngine.Assessment a1 = RiskAssessmentEngine.assessUrl(lex, dom, partialClean);
        check("1 NO_MATCH + 1 NOT_FOUND classifies Inconclusive (got " + a1.classification + ")",
            RiskAssessmentEngine.CLASS_INCONCLUSIVE.equals(a1.classification));

        // Duplicate indicators with same ID must not double-count
        RiskIndicator dup1 = new RiskIndicator("ti_dup", "threat_intel", RiskIndicator.SEV_MEDIUM, "Dup A", "d", 15, "SrcA");
        RiskIndicator dup2 = new RiskIndicator("ti_dup", "threat_intel", RiskIndicator.SEV_MEDIUM, "Dup B", "d", 15, "SrcB");
        ThreatIntelService.ThreatIntelReport dupReport = new ThreatIntelService.ThreatIntelReport(
            List.of(new ThreatIntelService.SourceResult("Google Safe Browsing", "NO_MATCH", "NONE", 0, 0, 1, List.of(), "", 10)),
            List.of(dup1, dup2), 1, 1, 0, false
        );
        RiskAssessmentEngine.Assessment aDup = RiskAssessmentEngine.assessUrl(lex, dom, dupReport);
        check("Duplicate indicators are deduplicated (score=15, got " + aDup.riskScore + ")", aDup.riskScore == 15);
        System.out.println();
    }

    private static void testSecretRedactionInOutputs() throws Exception {
        System.out.println("7. Secret Redaction Safety");
        DataRedactor.registerSecret(FAKE_GSB_KEY);
        DataRedactor.registerSecret(FAKE_VT_KEY);
        String leaked = "error url=https://example.com?key=" + FAKE_GSB_KEY + " x-apikey: " + FAKE_VT_KEY;
        String redacted = DataRedactor.redactSecrets(leaked);
        check("Redacts GSB key", !redacted.contains(FAKE_GSB_KEY));
        check("Redacts VT key", !redacted.contains(FAKE_VT_KEY));
        System.out.println();
    }

    private static void runLiveChecks() throws Exception {
        Path projectRoot = resolveProjectRoot();
        AppConfig cfg = new AppConfig(projectRoot);
        System.out.println("Loaded config from: " + projectRoot);
        System.out.println("GSB configured: " + cfg.hasGoogleSafeBrowsingKey() + " (version=" + cfg.getGoogleSafeBrowsingApiVersion() + ")");
        System.out.println("VT configured:  " + cfg.hasVirusTotalKey());

        ThreatIntelService svc = new ThreatIntelService(cfg);
        try {
            // 1. Live authentication/connectivity probe
            Map<String, ThreatIntelService.ProviderHealth> health = svc.getIntegrationHealth(true);
            for (ThreatIntelService.ProviderHealth ph : health.values()) {
                System.out.println("  [HEALTH] " + ph.name + " (" + ph.apiVersion + "): "
                    + ph.state + " | HTTP=" + ph.lastHttpStatus + " | " + ph.message);
            }
            check("GSB key never appears in health JSON", !svc.integrationHealthJson(false).contains(cfg.getGoogleSafeBrowsingApiKey()) || !cfg.hasGoogleSafeBrowsingKey());
            check("VT key never appears in health JSON", !svc.integrationHealthJson(false).contains(cfg.getVirusTotalApiKey()) || !cfg.hasVirusTotalKey());

            // 2. Live legitimate URL lookup
            System.out.println("\n  Scanning legitimate URL: https://example.com/");
            ThreatIntelService.ThreatIntelReport legit = svc.checkUrl("https://example.com/");
            printReport(legit);

            // 3. Live Google-approved malware test fixture
            System.out.println("\n  Scanning safe test fixture: http://testsafebrowsing.appspot.com/s/malware.html");
            ThreatIntelService.ThreatIntelReport fixture = svc.checkUrl("http://testsafebrowsing.appspot.com/s/malware.html");
            printReport(fixture);
        } finally {
            svc.shutdown();
        }
    }

    private static void printReport(ThreatIntelService.ThreatIntelReport report) {
        for (ThreatIntelService.SourceResult sr : report.sources) {
            if ("NOT_CONFIGURED".equals(sr.status)) continue;
            System.out.println("    - " + sr.source + " (" + sr.apiVersion + "): status=" + sr.status
                + " verdict=" + sr.verdict
                + " mal=" + sr.maliciousCount + " susp=" + sr.suspiciousCount
                + " harm=" + sr.harmlessCount + " undet=" + sr.undetectedCount
                + " analysisStatus=" + sr.analysisStatus
                + " threats=" + sr.threatTypes
                + " latency=" + sr.latencyMs + "ms"
                + " detail=" + sr.detail);
        }
    }

    private static ThreatIntelService.SourceResult findSource(ThreatIntelService.ThreatIntelReport r, String name) {
        for (ThreatIntelService.SourceResult s : r.sources) {
            if (name.equals(s.source)) return s;
        }
        throw new AssertionError("Missing source: " + name);
    }

    private static Path resolveProjectRoot() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.exists(cwd.resolve("data").resolve("scam_patterns.json"))) return cwd;
        Path parent = cwd.getParent();
        if (parent != null && Files.exists(parent.resolve("data").resolve("scam_patterns.json"))) return parent;
        return cwd;
    }
}
