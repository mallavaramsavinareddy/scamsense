import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Comprehensive verification suite for ScamSense v2:
 * - SSRF Guard security tests
 * - Data redaction & privacy tests
 * - Rate limiter tests
 * - URL lexical & brand-impersonation tests
 * - Inconclusive-vs-Safe invariant test
 * - AnalysisStore persistence CRUD + redaction test (isolated temp file)
 * - Held-out message NLP/ML + Signal + Trie evaluation (reports REAL measured metrics!)
 * - Live passive DNS / RDAP / TLS inspection verification on safe legitimate domain (example.com)
 */
public class RealWorldTest {
    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        Path projectRoot = resolveProjectRoot();
        System.out.println("============================================================");
        System.out.println("ScamSense v2 Verification & Evaluation Suite");
        System.out.println("Project root: " + projectRoot);
        System.out.println("============================================================\n");

        testSsrfGuard();
        testDataRedactor();
        testRateLimiter();
        testUrlLexicalAnalyzer();
        testInconclusiveInvariant();
        testBenignAndRegressionCases();
        testAnalysisStore(projectRoot);
        evaluateHeldOutMessages(projectRoot);
        testLiveDomainIntel(projectRoot);

        System.out.println("\n============================================================");
        System.out.printf("ASSERTIONS PASSED: %d | FAILED: %d%n", passed, failed);
        System.out.println("============================================================");
        if (failed > 0) {
            System.exit(1);
        }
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

    private static void testSsrfGuard() {
        System.out.println("1. SSRF Guard Tests");
        String[] blocked = {
            "http://127.0.0.1/admin",
            "http://localhost:8080/api/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://172.16.0.1/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "gopher://127.0.0.1:25/",
            "http://2130706433/",
            "http://metadata.google.internal/",
            "http://printer.local/status",
            "http://intranet/"
        };
        for (String url : blocked) {
            boolean wasBlocked = false;
            try {
                SsrfGuard.validateSyntax(url);
            } catch (SsrfGuard.SsrfBlockedException ex) {
                wasBlocked = true;
            }
            check("Blocks " + url, wasBlocked);
        }

        boolean allowed = false;
        try {
            SsrfGuard.ValidatedUrl v = SsrfGuard.validateSyntax("https://example.com/test");
            allowed = "example.com".equals(v.getAsciiHost()) && "https".equals(v.getScheme());
        } catch (SsrfGuard.SsrfBlockedException ex) {
            allowed = false;
        }
        check("Allows https://example.com/test", allowed);
        System.out.println();
    }

    private static void testDataRedactor() {
        System.out.println("2. Data Redaction & Secret Safety Tests");
        String msg = "My OTP is 482913, PAN ABCDE1234F, Aadhaar 2345 6789 0123, card 4111 1111 1111 1111";
        String redacted = DataRedactor.redactMessageForStorage(msg);
        check("Redacts OTP value", !redacted.contains("482913"));
        check("Redacts PAN", !redacted.contains("ABCDE1234F"));
        check("Redacts Aadhaar", !redacted.contains("2345 6789 0123"));
        check("Redacts Luhn-valid card number", !redacted.contains("4111 1111 1111 1111"));

        String url = "https://example.com/reset?token=supersecret123&page=1&apikey=abcDEF";
        String rUrl = DataRedactor.redactUrlForStorage(url);
        check("Redacts secret query token", !rUrl.contains("supersecret123") && rUrl.contains("page=1"));
        check("Redacts query apikey", !rUrl.contains("abcDEF"));

        DataRedactor.registerSecret("FAKE_TEST_SECRET_KEY_999");
        check("Redacts registered API secret", !DataRedactor.redactSecrets("err key=FAKE_TEST_SECRET_KEY_999").contains("FAKE_TEST_SECRET_KEY_999"));
        System.out.println();
    }

    private static void testRateLimiter() throws InterruptedException {
        System.out.println("3. Rate Limiter Tests");
        RateLimiter rl = new RateLimiter(3, 1200L);
        check("Allows req 1", rl.tryAcquire("clientA").allowed);
        check("Allows req 2", rl.tryAcquire("clientA").allowed);
        check("Allows req 3", rl.tryAcquire("clientA").allowed);
        RateLimiter.Decision blocked = rl.tryAcquire("clientA");
        check("Blocks req 4 with Retry-After >= 1", !blocked.allowed && blocked.retryAfterSeconds >= 1);
        check("Isolates clientB", rl.tryAcquire("clientB").allowed);
        Thread.sleep(1300L);
        check("Recovers after window expires", rl.tryAcquire("clientA").allowed);
        System.out.println();
    }

    private static void testUrlLexicalAnalyzer() throws Exception {
        System.out.println("4. URL Lexical & Brand Impersonation Tests");
        UrlAnalyzer.LexicalReport phish1 = UrlAnalyzer.analyze(
            "http://paypa1-secure-verify.xyz/login/update.apk",
            SsrfGuard.validateSyntax("http://paypa1-secure-verify.xyz/login/update.apk")
        );
        check("Flags paypa1-secure-verify.xyz impersonation", !phish1.impersonatedBrands.isEmpty());
        check("Flags .apk executable download", phish1.indicators.stream().anyMatch(i -> "url_executable".equals(i.getId())));

        UrlAnalyzer.LexicalReport phish2 = UrlAnalyzer.analyze(
            "https://sbi.co.in@malicious-login.top/kyc",
            SsrfGuard.validateSyntax("https://sbi.co.in@malicious-login.top/kyc")
        );
        check("Flags '@' authority obfuscation", phish2.hasUserInfo);
        check("Extracts true host 'malicious-login.top'", "malicious-login.top".equals(phish2.asciiHost));

        UrlAnalyzer.LexicalReport legit1 = UrlAnalyzer.analyze(
            "https://www.paypal.com/signin",
            SsrfGuard.validateSyntax("https://www.paypal.com/signin")
        );
        check("Does NOT flag official paypal.com as impersonation", legit1.impersonatedBrands.isEmpty());

        UrlAnalyzer.LexicalReport legit2 = UrlAnalyzer.analyze(
            "https://sbi.co.in/",
            SsrfGuard.validateSyntax("https://sbi.co.in/")
        );
        check("Does NOT flag official sbi.co.in as impersonation", legit2.impersonatedBrands.isEmpty());

        List<String> extracted = UrlAnalyzer.extractUrls("Check https://example.com/a and bit.ly/abc now!", 5);
        check("Extracts embedded URLs from message", extracted.size() == 2);
        System.out.println();
    }

    private static void testInconclusiveInvariant() throws Exception {
        System.out.println("5. Inconclusive vs Safe Invariant Test");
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
        ThreatIntelService.ThreatIntelReport emptyTi = new ThreatIntelService.ThreatIntelReport(
            List.of(new ThreatIntelService.SourceResult("Google Safe Browsing", "NOT_CONFIGURED", "UNKNOWN", 0, 0, 0, List.of(), "", 0)),
            List.of(), 0, 0, 0, false
        );
        RiskAssessmentEngine.Assessment a = RiskAssessmentEngine.assessUrl(lex, dom, emptyTi);
        check("Does NOT label URL 'Safe' when TI APIs are unconfigured (got " + a.classification + ")",
            RiskAssessmentEngine.CLASS_INCONCLUSIVE.equals(a.classification));

        // Now verify Safe IS allowed when 2+ TI sources confirm NO_MATCH + established domain + valid TLS
        ThreatIntelService.ThreatIntelReport verifiedTi = new ThreatIntelService.ThreatIntelReport(
            List.of(
                new ThreatIntelService.SourceResult("Google Safe Browsing", "NO_MATCH", "NONE", 0, 0, 1, List.of(), "", 50),
                new ThreatIntelService.SourceResult("VirusTotal", "NO_MATCH", "NONE", 0, 0, 70, List.of(), "", 90)
            ),
            List.of(), 2, 2, 0, false
        );
        RiskAssessmentEngine.Assessment safeA = RiskAssessmentEngine.assessUrl(lex, dom, verifiedTi);
        check("Allows 'Safe' when corroborated by 2 TI sources + old domain + valid TLS (got " + safeA.classification + ")",
            RiskAssessmentEngine.CLASS_SAFE.equals(safeA.classification));
        System.out.println();
    }

    private static DomainIntelService.DomainIntelReport healthyDomainReport(long ageDays) {
        DomainIntelService.DnsReport dns = new DomainIntelService.DnsReport();
        dns.status = "OK";
        dns.aRecords.add("93.184.216.34");
        DomainIntelService.RdapReport rdap = new DomainIntelService.RdapReport();
        rdap.status = "OK";
        rdap.domainAgeDays = ageDays;
        DomainIntelService.TlsReport tls = new DomainIntelService.TlsReport();
        tls.status = "OK";
        tls.trustedBySystem = true;
        tls.hostnameMatches = true;
        tls.protocol = "TLSv1.3";
        List<RiskIndicator> indicators = List.of(
            new RiskIndicator("dns_valid", "dns", RiskIndicator.SEV_INFO, "Valid DNS", "", 0, "DNS Inspection"),
            new RiskIndicator("rdap_established", "domain", RiskIndicator.SEV_INFO, "Established domain", "", -6, "RDAP"),
            new RiskIndicator("tls_valid", "tls", RiskIndicator.SEV_INFO, "Valid TLS", "", -2, "TLS Inspection")
        );
        return new DomainIntelService.DomainIntelReport(dns, rdap, tls, indicators);
    }

    private static ThreatIntelService.ThreatIntelReport twoCleanTiSources() {
        return new ThreatIntelService.ThreatIntelReport(
            List.of(
                new ThreatIntelService.SourceResult("Google Safe Browsing", "NO_MATCH", "NONE", 0, 0, 1, List.of(), "", 40),
                new ThreatIntelService.SourceResult("VirusTotal", "NO_MATCH", "NONE", 0, 0, 70, List.of(), "", 90)
            ),
            List.of(), 2, 2, 0, false
        );
    }

    private static void testBenignAndRegressionCases() throws Exception {
        System.out.println("5b. Benign URL & False-Positive Regression Tests");
        DomainIntelService.DomainIntelReport healthyOld = healthyDomainReport(5000L);
        ThreatIntelService.ThreatIntelReport cleanTi = twoCleanTiSources();

        // 1. https://google.com/, https://example.com/, https://github.com/
        for (String benignUrl : new String[] { "https://google.com/", "https://example.com/", "https://github.com/" }) {
            SsrfGuard.ValidatedUrl v = SsrfGuard.validateSyntax(benignUrl);
            UrlAnalyzer.LexicalReport lex = UrlAnalyzer.analyze(benignUrl, v);
            RiskAssessmentEngine.Assessment a = RiskAssessmentEngine.assessUrl(lex, healthyOld, cleanTi);
            check("Benign URL " + benignUrl + " scores 0 and classifies Safe (got "
                + a.riskScore + "/100, " + a.classification + ")",
                a.riskScore == 0 && RiskAssessmentEngine.CLASS_SAFE.equals(a.classification));
        }

        // 2. Suspicious lookalike domain: https://paypa1.com/
        String lookalikeUrl = "https://paypa1.com/";
        UrlAnalyzer.LexicalReport lookLex = UrlAnalyzer.analyze(lookalikeUrl, SsrfGuard.validateSyntax(lookalikeUrl));
        RiskAssessmentEngine.Assessment lookA = RiskAssessmentEngine.assessUrl(lookLex, healthyOld, cleanTi);
        check("Lookalike https://paypa1.com/ is flagged despite clean TI (got "
            + lookA.riskScore + "/100, " + lookA.classification + ")",
            !lookLex.impersonatedBrands.isEmpty() && !RiskAssessmentEngine.CLASS_SAFE.equals(lookA.classification));

        // 3. URL containing credential theft patterns
        String credUrl = "https://secure-login-verify.example/account/password/otp";
        UrlAnalyzer.LexicalReport credLex = UrlAnalyzer.analyze(credUrl, SsrfGuard.validateSyntax(credUrl));
        RiskAssessmentEngine.Assessment credA = RiskAssessmentEngine.assessUrl(credLex, healthyOld, cleanTi);
        check("Credential-theft pattern URL is NOT Safe (got "
            + credA.riskScore + "/100, " + credA.classification + ")",
            credLex.suspiciousKeywords.size() >= 3 && !RiskAssessmentEngine.CLASS_SAFE.equals(credA.classification));

        // 4. URL with suspicious external redirect vs benign same-domain redirect
        String extRedirUrl = "https://google.com/url?redirect=https%3A%2F%2Fevil-phish.xyz%2Flogin";
        UrlAnalyzer.LexicalReport extRedirLex = UrlAnalyzer.analyze(extRedirUrl, SsrfGuard.validateSyntax(extRedirUrl));
        RiskAssessmentEngine.Assessment extRedirA = RiskAssessmentEngine.assessUrl(extRedirLex, healthyOld, cleanTi);
        check("External redirect on google.com is flagged and NOT Safe (got "
            + extRedirA.riskScore + "/100, " + extRedirA.classification + ")",
            extRedirLex.indicators.stream().anyMatch(i -> "url_suspicious_redirect".equals(i.getId()))
                && !RiskAssessmentEngine.CLASS_SAFE.equals(extRedirA.classification));

        String sameRedirUrl = "https://github.com/login?return_to=https%3A%2F%2Fgithub.com%2Fsettings";
        UrlAnalyzer.LexicalReport sameRedirLex = UrlAnalyzer.analyze(sameRedirUrl, SsrfGuard.validateSyntax(sameRedirUrl));
        check("Same-domain redirect on github.com is NOT flagged as suspicious redirect",
            sameRedirLex.indicators.stream().noneMatch(i -> "url_suspicious_redirect".equals(i.getId())));

        // 5. Known legitimate domain with malicious TI hit overrides benign reputation
        ThreatIntelService.ThreatIntelReport malTi = new ThreatIntelService.ThreatIntelReport(
            List.of(new ThreatIntelService.SourceResult("Google Safe Browsing", "FLAGGED", "MALICIOUS", 1, 0, 1, List.of("SOCIAL_ENGINEERING"), "test", 30)),
            List.of(new RiskIndicator("ti_google_safe_browsing", "threat_intel", RiskIndicator.SEV_CRITICAL, "GSB flagged", "test", 65, "Google Safe Browsing")),
            1, 1, 1, false
        );
        UrlAnalyzer.LexicalReport gLex = UrlAnalyzer.analyze("https://google.com/", SsrfGuard.validateSyntax("https://google.com/"));
        RiskAssessmentEngine.Assessment gMal = RiskAssessmentEngine.assessUrl(gLex, healthyOld, malTi);
        check("Malicious TI overrides benign domain reputation (got " + gMal.classification + ")",
            RiskAssessmentEngine.CLASS_MALICIOUS.equals(gMal.classification));

        // 6. Unavailable TI (ERROR / RATE_LIMITED / NOT_CONFIGURED) -> Inconclusive (never Safe)
        ThreatIntelService.ThreatIntelReport unavailTi = new ThreatIntelService.ThreatIntelReport(
            List.of(
                new ThreatIntelService.SourceResult("Google Safe Browsing", "ERROR", "UNKNOWN", 0, 0, 0, List.of(), "err", 20),
                new ThreatIntelService.SourceResult("VirusTotal", "RATE_LIMITED", "UNKNOWN", 0, 0, 0, List.of(), "429", 25)
            ),
            List.of(), 2, 0, 0, false
        );
        RiskAssessmentEngine.Assessment unavailA = RiskAssessmentEngine.assessUrl(gLex, healthyOld, unavailTi);
        check("Unavailable TI classifies Inconclusive, never Safe (got " + unavailA.classification + ")",
            RiskAssessmentEngine.CLASS_INCONCLUSIVE.equals(unavailA.classification));
        System.out.println();
    }

    private static void testAnalysisStore(Path projectRoot) throws Exception {
        System.out.println("6. AnalysisStore Persistence & CRUD Test");
        Path tempDir = Files.createTempDirectory("scamsense-store-test");
        Path tempJsonl = tempDir.resolve("test_history.jsonl");
        try {
            // Override fallback path via constructor using a project copy config
            AppConfig cfg = new AppConfig(tempDir);
            AnalysisStore store = new AnalysisStore(cfg);
            RiskAssessmentEngine.Assessment dummy = new RiskAssessmentEngine.Assessment(
                "message", 72, "Malicious", "High", "2026-12-20T03:00:00Z",
                List.of("OTP request detected"), List.of(), List.of("Message Signal Analyzer"), "test"
            );
            AnalysisStore.AnalysisRecord saved = store.save("message", "Share your OTP 918273 now", dummy, "test", "{\"ok\":true}");
            check("Saved record has UUID", saved.id != null && !saved.id.isEmpty());
            check("Stored input redacts OTP", !saved.submittedInput.contains("918273"));
            check("List returns saved record", store.list(0, 10, "message", "Malicious").size() == 1);
            check("GetById retrieves record", store.getById(saved.id) != null);
            check("DeleteById removes record", store.deleteById(saved.id));
            check("Count is 0 after delete", store.count("", "") == 0);
        } finally {
            Files.deleteIfExists(tempJsonl);
            Files.deleteIfExists(tempDir.resolve("data").resolve("analysis_history.jsonl"));
            Files.deleteIfExists(tempDir.resolve("data").resolve("scamsense.db"));
            Files.deleteIfExists(tempDir.resolve("data"));
            Files.deleteIfExists(tempDir);
        }
        System.out.println();
    }

    @SuppressWarnings("unchecked")
    private static void evaluateHeldOutMessages(Path projectRoot) throws Exception {
        System.out.println("7. Held-Out Message Evaluation (Strictly Separate From Training Corpus)");
        SearchService searchService = new SearchService(projectRoot.resolve("data").resolve("scam_patterns.json"));
        ScamClassifier classifier = new ScamClassifier();
        classifier.trainFromFile(projectRoot.resolve("data").resolve("ml_training_corpus.json"));

        Path evalPath = projectRoot.resolve("tests").resolve("evaluation_dataset.json");
        Map<String, Object> root = JsonLoader.parseObject(Files.readString(evalPath));
        List<Map<String, Object>> messages = (List<Map<String, Object>>) root.get("messages");

        int tp = 0, fn = 0, tn = 0, fp = 0, incScam = 0, incLegit = 0;
        for (Map<String, Object> row : messages) {
            String label = String.valueOf(row.get("label"));
            String cat = String.valueOf(row.get("category"));
            String text = String.valueOf(row.get("text"));

            SearchResult trieRes = searchService.analyze(text, "trie");
            ScamClassifier.Prediction ml = classifier.predict(text);
            MessageSignalAnalyzer.SignalReport sig = MessageSignalAnalyzer.analyze(text);
            // Evaluate text-only detection here (no live network calls to fake phishing domains!)
            RiskAssessmentEngine.Assessment a = RiskAssessmentEngine.assessMessage(text, trieRes, ml, sig, List.of());

            boolean flagged = RiskAssessmentEngine.CLASS_MALICIOUS.equals(a.classification)
                || RiskAssessmentEngine.CLASS_SUSPICIOUS.equals(a.classification);
            boolean inconclusive = RiskAssessmentEngine.CLASS_INCONCLUSIVE.equals(a.classification);

            if ("scam".equals(label)) {
                if (flagged) tp++;
                else if (inconclusive) { incScam++; System.out.println("    [INC-SCAM] (" + cat + ") score=" + a.riskScore + " ml=" + String.format(Locale.ROOT, "%.2f", ml.scamProbability)); }
                else { fn++; System.out.println("    [MISS-SCAM] (" + cat + ") score=" + a.riskScore + " ml=" + String.format(Locale.ROOT, "%.2f", ml.scamProbability)); }
            } else {
                if (flagged) { fp++; System.out.println("    [FALSE-POS] (" + cat + ") score=" + a.riskScore + " cls=" + a.classification + " ml=" + String.format(Locale.ROOT, "%.2f", ml.scamProbability) + " reasons=" + a.reasons); }
                else if (inconclusive) { incLegit++; }
                else tn++;
            }
        }

        int total = messages.size();
        int totalScam = tp + fn + incScam;
        int totalLegit = tn + fp + incLegit;
        double precision = (tp + fp) > 0 ? tp / (double) (tp + fp) : 0.0;
        double recall = totalScam > 0 ? tp / (double) totalScam : 0.0;
        double f1 = (precision + recall) > 0 ? 2 * precision * recall / (precision + recall) : 0.0;
        double fpr = totalLegit > 0 ? fp / (double) totalLegit : 0.0;

        System.out.printf(Locale.ROOT,
            "  Held-out samples: %d (%d scam, %d legit)%n"
            + "  Scam -> Flagged(TP)=%d, Inconclusive=%d, Missed(FN)=%d%n"
            + "  Legit -> Safe(TN)=%d, Inconclusive=%d, Flagged(FP)=%d%n"
            + "  Precision=%.2f%% | Recall(flagged)=%.2f%% | F1=%.2f%% | FalsePosRate=%.2f%%%n",
            total, totalScam, totalLegit, tp, incScam, fn, tn, incLegit, fp,
            precision * 100, recall * 100, f1 * 100, fpr * 100
        );
        check("Held-out scam detection recall >= 80%", recall >= 0.80);
        check("Held-out legitimate false positive rate <= 15%", fpr <= 0.15);
        System.out.println();
    }

    private static void testLiveDomainIntel(Path projectRoot) throws Exception {
        System.out.println("8. Live Passive Domain Intel Check (example.com)");
        AppConfig cfg = new AppConfig(projectRoot);
        DomainIntelService dis = new DomainIntelService(cfg);
        SsrfGuard.ValidatedUrl v = SsrfGuard.validateSyntax("https://example.com/");
        UrlAnalyzer.LexicalReport lex = UrlAnalyzer.analyze("https://example.com/", v);
        DomainIntelService.DomainIntelReport report = dis.analyze(v, lex);

        System.out.println("  DNS status:  " + report.dns.status + " | A=" + report.dns.aRecords + " | source=" + report.dns.source);
        System.out.println("  RDAP status: " + report.rdap.status + " | ageDays=" + report.rdap.domainAgeDays + " | created=" + report.rdap.createdAt + " | source=" + report.rdap.source);
        System.out.println("  TLS status:  " + report.tls.status + " | trusted=" + report.tls.trustedBySystem + " | proto=" + report.tls.protocol + " | daysLeft=" + report.tls.daysRemaining);
        if (!report.tls.error.isEmpty()) System.out.println("  TLS note:    " + report.tls.error);

        check("Live DNS resolved example.com", "OK".equals(report.dns.status) && !report.dns.aRecords.isEmpty());
        check("Live RDAP returned example.com age > 365 days", "OK".equals(report.rdap.status) && report.rdap.domainAgeDays != null && report.rdap.domainAgeDays > 365);
        check("Passive TLS handshake captured certificate metadata for example.com", !report.tls.issuer.isEmpty());

        // Regression: multi-SAN cert (google.com) must NOT trigger false tls_mismatch
        SsrfGuard.ValidatedUrl gv = SsrfGuard.validateSyntax("https://google.com/");
        UrlAnalyzer.LexicalReport glex = UrlAnalyzer.analyze("https://google.com/", gv);
        DomainIntelService.DomainIntelReport greport = dis.analyze(gv, glex);
        System.out.println("  google.com TLS status: " + greport.tls.status
            + " | trusted=" + greport.tls.trustedBySystem
            + " | hostnameMatches=" + greport.tls.hostnameMatches
            + " | sanSampleCount=" + greport.tls.sanNames.size());
        check("Live google.com TLS does not falsely report MISMATCH",
            !"MISMATCH".equals(greport.tls.status) && greport.tls.hostnameMatches);
        System.out.println();
    }

    private static Path resolveProjectRoot() {
        Path cwd = Paths.get("").toAbsolutePath().normalize();
        if (Files.exists(cwd.resolve("data").resolve("scam_patterns.json"))) return cwd;
        Path parent = cwd.getParent();
        if (parent != null && Files.exists(parent.resolve("data").resolve("scam_patterns.json"))) return parent;
        return cwd;
    }
}
