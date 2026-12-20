import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.security.KeyStore;

/**
 * Passive website & domain intelligence analyzer:
 * 1. DNS records (A, AAAA, MX, TXT, NS, CNAME) via Google DNS-over-HTTPS + JDK fallback
 * 2. Domain registration age & registrar via official IANA RDAP bootstrap (RFC 9224)
 * 3. SSL/TLS certificate inspection via SNI-pinned SSLSocket to validated public IP
 *
 * SAFETY GUARANTEE:
 * - Never sends an HTTP request to a suspicious website.
 * - Never executes HTML, JavaScript, redirects, or downloaded content.
 * - Pins TLS handshake to SSRF-validated public InetAddress to prevent DNS rebinding.
 */
public class DomainIntelService {
    private static final String IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
    private static final String GOOGLE_DOH_URL = "https://dns.google/resolve";
    private static final long RDAP_BOOTSTRAP_TTL_MS = 24L * 60L * 60L * 1000L; // 24 hours
    private static final int MAX_RDAP_REDIRECTS = 3;

    private final AppConfig config;
    private final HttpClient httpClient;
    private final Path bootstrapCacheFile;

    private volatile Map<String, String> tldToRdapBase = Collections.emptyMap();
    private volatile long rdapBootstrapLoadedAt = 0L;
    private final Map<String, CachedEntry<DomainIntelReport>> cache = new ConcurrentHashMap<>();

    private static final class CachedEntry<T> {
        final T value;
        final long expiresAt;
        CachedEntry(T value, long expiresAt) {
            this.value = value;
            this.expiresAt = expiresAt;
        }
    }

    public static final class DnsReport {
        public String status = "SKIPPED"; // OK, NO_RECORDS, ERROR, SKIPPED
        public String source = "Google DNS-over-HTTPS";
        public String error = "";
        public List<String> aRecords = new ArrayList<>();
        public List<String> aaaaRecords = new ArrayList<>();
        public List<String> mxRecords = new ArrayList<>();
        public List<String> nsRecords = new ArrayList<>();
        public List<String> cnameRecords = new ArrayList<>();
        public List<String> txtRecords = new ArrayList<>();
        public boolean hasSpf = false;
        public boolean hasDmarc = false;

        public String toJson() {
            return "{"
                + "\"status\":" + JsonLoader.quote(status) + ","
                + "\"source\":" + JsonLoader.quote(source) + ","
                + "\"error\":" + JsonLoader.quote(error) + ","
                + "\"a\":" + JsonLoader.toJsonStringArray(aRecords) + ","
                + "\"aaaa\":" + JsonLoader.toJsonStringArray(aaaaRecords) + ","
                + "\"mx\":" + JsonLoader.toJsonStringArray(mxRecords) + ","
                + "\"ns\":" + JsonLoader.toJsonStringArray(nsRecords) + ","
                + "\"cname\":" + JsonLoader.toJsonStringArray(cnameRecords) + ","
                + "\"hasSpf\":" + hasSpf + ","
                + "\"hasDmarc\":" + hasDmarc
                + "}";
        }
    }

    public static final class RdapReport {
        public String status = "SKIPPED"; // OK, NOT_FOUND, UNSUPPORTED_TLD, RATE_LIMITED, ERROR, SKIPPED
        public String source = "IANA RDAP";
        public String error = "";
        public String registrableDomain = "";
        public String registrar = "";
        public String createdAt = "";
        public String updatedAt = "";
        public String expiresAt = "";
        public Long domainAgeDays = null;
        public List<String> statusFlags = new ArrayList<>();
        public boolean privacyProtected = false;

        public String toJson() {
            return "{"
                + "\"status\":" + JsonLoader.quote(status) + ","
                + "\"source\":" + JsonLoader.quote(source) + ","
                + "\"error\":" + JsonLoader.quote(error) + ","
                + "\"registrableDomain\":" + JsonLoader.quote(registrableDomain) + ","
                + "\"registrar\":" + JsonLoader.quote(registrar) + ","
                + "\"createdAt\":" + JsonLoader.quote(createdAt) + ","
                + "\"updatedAt\":" + JsonLoader.quote(updatedAt) + ","
                + "\"expiresAt\":" + JsonLoader.quote(expiresAt) + ","
                + "\"domainAgeDays\":" + (domainAgeDays == null ? "null" : domainAgeDays) + ","
                + "\"statusFlags\":" + JsonLoader.toJsonStringArray(statusFlags) + ","
                + "\"privacyProtected\":" + privacyProtected
                + "}";
        }
    }

    public static final class TlsReport {
        public String status = "SKIPPED"; // OK, UNTRUSTED, EXPIRED, MISMATCH, UNAVAILABLE, BLOCKED_SSRF, ERROR, SKIPPED
        public String error = "";
        public boolean trustedBySystem = false;
        public boolean hostnameMatches = false;
        public boolean selfSigned = false;
        public boolean expired = false;
        public boolean notYetValid = false;
        public String protocol = "";
        public String cipherSuite = "";
        public String subject = "";
        public String issuer = "";
        public String notBefore = "";
        public String notAfter = "";
        public Long daysRemaining = null;
        public List<String> sanNames = new ArrayList<>();
        public String keyAlgorithm = "";
        public int keySizeBits = 0;

        public String toJson() {
            return "{"
                + "\"status\":" + JsonLoader.quote(status) + ","
                + "\"error\":" + JsonLoader.quote(error) + ","
                + "\"trustedBySystem\":" + trustedBySystem + ","
                + "\"hostnameMatches\":" + hostnameMatches + ","
                + "\"selfSigned\":" + selfSigned + ","
                + "\"expired\":" + expired + ","
                + "\"notYetValid\":" + notYetValid + ","
                + "\"protocol\":" + JsonLoader.quote(protocol) + ","
                + "\"cipherSuite\":" + JsonLoader.quote(cipherSuite) + ","
                + "\"subject\":" + JsonLoader.quote(subject) + ","
                + "\"issuer\":" + JsonLoader.quote(issuer) + ","
                + "\"notBefore\":" + JsonLoader.quote(notBefore) + ","
                + "\"notAfter\":" + JsonLoader.quote(notAfter) + ","
                + "\"daysRemaining\":" + (daysRemaining == null ? "null" : daysRemaining) + ","
                + "\"sanNames\":" + JsonLoader.toJsonStringArray(sanNames) + ","
                + "\"keyAlgorithm\":" + JsonLoader.quote(keyAlgorithm) + ","
                + "\"keySizeBits\":" + keySizeBits
                + "}";
        }
    }

    public static final class DomainIntelReport {
        public final DnsReport dns;
        public final RdapReport rdap;
        public final TlsReport tls;
        public final List<RiskIndicator> indicators;

        public DomainIntelReport(DnsReport dns, RdapReport rdap, TlsReport tls, List<RiskIndicator> indicators) {
            this.dns = dns;
            this.rdap = rdap;
            this.tls = tls;
            this.indicators = indicators;
        }

        public String toJson() {
            return "{"
                + "\"dns\":" + dns.toJson() + ","
                + "\"rdap\":" + rdap.toJson() + ","
                + "\"tls\":" + tls.toJson()
                + "}";
        }
    }

    public DomainIntelService(AppConfig config) {
        this.config = config;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
            .followRedirects(HttpClient.Redirect.NEVER) // Always validate redirects manually for SSRF safety
            .build();
        this.bootstrapCacheFile = config.getProjectRoot().resolve("data").resolve("rdap_bootstrap_cache.json");
    }

    public DomainIntelReport analyze(SsrfGuard.ValidatedUrl validated, UrlAnalyzer.LexicalReport lexical) {
        String cacheKey = lexical.asciiHost + "|" + lexical.registrableDomain + "|" + validated.getPort();
        CachedEntry<DomainIntelReport> cached = cache.get(cacheKey);
        long now = System.currentTimeMillis();
        if (cached != null && cached.expiresAt > now) {
            return cached.value;
        }

        List<RiskIndicator> indicators = new ArrayList<>();
        DnsReport dns = new DnsReport();
        RdapReport rdap = new RdapReport();
        TlsReport tls = new TlsReport();

        if (config.isEnableDnsLookup()) {
            dns = inspectDns(lexical.asciiHost, lexical.registrableDomain, lexical.ipLiteral);
            evaluateDnsIndicators(dns, indicators);
        }

        if (config.isEnableRdapLookup() && !lexical.ipLiteral) {
            rdap = inspectRdap(lexical.registrableDomain, lexical.tld);
            evaluateRdapIndicators(rdap, indicators);
        } else if (lexical.ipLiteral) {
            rdap.status = "SKIPPED";
            rdap.error = "Domain registration lookup does not apply to raw IP literals.";
        }

        if (config.isEnableTlsInspection()) {
            int tlsPort = "https".equals(validated.getScheme()) ? validated.getPort() : 443;
            tls = inspectTls(lexical.asciiHost, tlsPort);
            evaluateTlsIndicators(tls, validated.getScheme(), indicators);
        }

        DomainIntelReport report = new DomainIntelReport(dns, rdap, tls, indicators);
        long ttlMs = config.getTiCacheTtlMinutes() * 60L * 1000L;
        if (cache.size() > 512) cache.clear();
        cache.put(cacheKey, new CachedEntry<>(report, now + ttlMs));
        return report;
    }

    // ------------------------- 1. DNS INSPECTION -------------------------

    private DnsReport inspectDns(String asciiHost, String registrableDomain, boolean ipLiteral) {
        DnsReport report = new DnsReport();
        if (ipLiteral) {
            report.status = "SKIPPED";
            report.error = "Direct IP literal provided; skipping domain DNS record lookup.";
            report.aRecords.add(asciiHost);
            return report;
        }

        try {
            queryDoh(asciiHost, "A", report.aRecords);
            queryDoh(asciiHost, "AAAA", report.aaaaRecords);
            queryDoh(asciiHost, "CNAME", report.cnameRecords);
            queryDoh(registrableDomain, "MX", report.mxRecords);
            queryDoh(registrableDomain, "NS", report.nsRecords);
            queryDoh(registrableDomain, "TXT", report.txtRecords);

            for (String txt : report.txtRecords) {
                if (txt.toLowerCase(Locale.ROOT).contains("v=spf1")) {
                    report.hasSpf = true;
                }
            }
            List<String> dmarcRecords = new ArrayList<>();
            queryDoh("_dmarc." + registrableDomain, "TXT", dmarcRecords);
            for (String txt : dmarcRecords) {
                if (txt.toLowerCase(Locale.ROOT).contains("v=dmarc1")) {
                    report.hasDmarc = true;
                }
            }

            if (report.aRecords.isEmpty() && report.aaaaRecords.isEmpty() && report.cnameRecords.isEmpty()) {
                report.status = "NO_RECORDS";
            } else {
                report.status = "OK";
            }
        } catch (Exception ex) {
            // Fallback to local OS/JDK resolver for A/AAAA only
            report.source = "System DNS Resolver (DoH fallback)";
            report.error = "DoH unavailable (" + ex.getClass().getSimpleName() + "); fell back to basic A/AAAA lookup.";
            try {
                for (InetAddress addr : InetAddress.getAllByName(asciiHost)) {
                    if (addr.getAddress().length == 4) report.aRecords.add(addr.getHostAddress());
                    else report.aaaaRecords.add(addr.getHostAddress());
                }
                report.status = (report.aRecords.isEmpty() && report.aaaaRecords.isEmpty()) ? "NO_RECORDS" : "OK";
            } catch (Exception fallbackEx) {
                report.status = "ERROR";
                report.error = "DNS resolution failed (" + fallbackEx.getClass().getSimpleName() + ").";
            }
        }
        return report;
    }

    @SuppressWarnings("unchecked")
    private void queryDoh(String name, String type, List<String> out) throws IOException, InterruptedException {
        String encodedName = URLEncoder.encode(name, StandardCharsets.UTF_8);
        String url = GOOGLE_DOH_URL + "?name=" + encodedName + "&type=" + type;
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
            .header("Accept", "application/dns-json")
            .header("User-Agent", "ScamSense/2.0")
            .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
            .GET()
            .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != 200) {
            throw new IOException("DoH HTTP " + resp.statusCode());
        }
        Object parsed = JsonLoader.parse(resp.body());
        if (!(parsed instanceof Map<?, ?> map)) return;
        Object answersObj = map.get("Answer");
        if (!(answersObj instanceof List<?> answers)) return;
        for (Object ans : answers) {
            if (!(ans instanceof Map<?, ?> rec)) continue;
            Object data = rec.get("data");
            if (data != null && out.size() < 12) {
                String value = String.valueOf(data).trim();
                if (!value.isEmpty() && !out.contains(value)) {
                    out.add(value);
                }
            }
        }
    }

    private void evaluateDnsIndicators(DnsReport dns, List<RiskIndicator> indicators) {
        if ("NO_RECORDS".equals(dns.status)) {
            indicators.add(new RiskIndicator(
                "dns_no_records", "dns", RiskIndicator.SEV_LOW,
                "Domain does not currently resolve (no A/AAAA records)",
                "The hostname has no active DNS address records. It may be newly created, expired, mistyped, or taken down.",
                6, "DNS Inspection"
            ));
        }
        // Check if resolved IP is private/internal (important defense-in-depth indicator)
        for (String ipStr : dns.aRecords) {
            try {
                InetAddress addr = InetAddress.getByName(ipStr);
                if (SsrfGuard.isBlockedAddress(addr)) {
                    indicators.add(new RiskIndicator(
                        "dns_private_ip", "dns", RiskIndicator.SEV_HIGH,
                        "Domain resolves to non-public IP address",
                        "DNS A record points to " + ipStr + ", which is private/reserved. Active probing is blocked.",
                        20, "DNS Inspection"
                    ));
                    break;
                }
            } catch (Exception ignored) {
            }
        }
        if ("OK".equals(dns.status) && (!dns.aRecords.isEmpty() || !dns.aaaaRecords.isEmpty())) {
            indicators.add(new RiskIndicator(
                "dns_valid", "dns", RiskIndicator.SEV_INFO,
                "Domain resolves via DNS (" + dns.source + ")",
                "Resolved " + dns.aRecords.size() + " IPv4 and " + dns.aaaaRecords.size() + " IPv6 record(s). Valid DNS is supporting infrastructure evidence, not standalone proof of safety.",
                0, "DNS Inspection"
            ));
        }
        if ("OK".equals(dns.status) && dns.aRecords.size() >= 8) {
            indicators.add(new RiskIndicator(
                "dns_many_ips", "dns", RiskIndicator.SEV_INFO,
                "Many A records returned (" + dns.aRecords.size() + ")",
                "Large IP pools are common for CDNs, though fast-flux networks also rotate many IPs.",
                0, "DNS Inspection"
            ));
        }
        if ("OK".equals(dns.status) && !dns.hasSpf && !dns.hasDmarc && dns.mxRecords.isEmpty()) {
            indicators.add(new RiskIndicator(
                "dns_no_mail_auth", "dns", RiskIndicator.SEV_INFO,
                "No MX, SPF, or DMARC records found",
                "Minimal DNS footprint is common for both small informational sites and disposable phishing domains.",
                0, "DNS Inspection"
            ));
        }
    }

    // ------------------------- 2. RDAP REGISTRATION LOOKUP -------------------------

    @SuppressWarnings("unchecked")
    private RdapReport inspectRdap(String registrableDomain, String tld) {
        RdapReport report = new RdapReport();
        report.registrableDomain = registrableDomain;

        try {
            ensureRdapBootstrap();
            String baseUrl = tldToRdapBase.get(tld.toLowerCase(Locale.ROOT));
            if (baseUrl == null || baseUrl.isEmpty()) {
                report.status = "UNSUPPORTED_TLD";
                report.error = "No authoritative RDAP server listed in IANA bootstrap for ." + tld + ".";
                return report;
            }
            if (!baseUrl.endsWith("/")) baseUrl = baseUrl + "/";
            URI target = URI.create(baseUrl + "domain/" + URLEncoder.encode(registrableDomain, StandardCharsets.UTF_8));
            report.source = "RDAP (" + target.getHost() + ")";

            HttpResponse<String> resp = fetchWithSafeRedirects(target);
            if (resp == null) {
                report.status = "ERROR";
                report.error = "RDAP lookup blocked or exceeded redirect limit.";
                return report;
            }
            if (resp.statusCode() == 404) {
                report.status = "NOT_FOUND";
                report.error = "Domain record not found at authoritative RDAP registry.";
                return report;
            }
            if (resp.statusCode() == 429) {
                report.status = "RATE_LIMITED";
                report.error = "Authoritative RDAP server rate-limited this request.";
                return report;
            }
            if (resp.statusCode() != 200) {
                report.status = "ERROR";
                report.error = "RDAP registry returned HTTP " + resp.statusCode() + ".";
                return report;
            }

            Object parsed = JsonLoader.parse(resp.body());
            if (!(parsed instanceof Map<?, ?> map)) {
                report.status = "ERROR";
                report.error = "Unexpected RDAP response format.";
                return report;
            }

            // Events: registration, last changed, expiration
            Object eventsObj = map.get("events");
            if (eventsObj instanceof List<?> events) {
                for (Object ev : events) {
                    if (!(ev instanceof Map<?, ?> eventMap)) continue;
                    String action = str(eventMap.get("eventAction")).toLowerCase(Locale.ROOT);
                    String dateStr = str(eventMap.get("eventDate"));
                    if (dateStr.isEmpty()) continue;
                    if (action.equals("registration")) {
                        report.createdAt = dateStr;
                        try {
                            Instant created = Instant.parse(dateStr);
                            report.domainAgeDays = Math.max(0L, ChronoUnit.DAYS.between(created, Instant.now()));
                        } catch (Exception ignored) {
                        }
                    } else if (action.equals("last changed") || action.equals("last update of rdap database")) {
                        if (report.updatedAt.isEmpty()) report.updatedAt = dateStr;
                    } else if (action.equals("expiration")) {
                        report.expiresAt = dateStr;
                    }
                }
            }

            // Status flags
            Object statusObj = map.get("status");
            if (statusObj instanceof List<?> statuses) {
                for (Object s : statuses) {
                    if (s != null && report.statusFlags.size() < 10) {
                        report.statusFlags.add(String.valueOf(s));
                    }
                }
            }

            // Registrar & privacy redaction hints
            Object entitiesObj = map.get("entities");
            if (entitiesObj instanceof List<?> entities) {
                for (Object ent : entities) {
                    if (!(ent instanceof Map<?, ?> entMap)) continue;
                    Object rolesObj = entMap.get("roles");
                    boolean isRegistrar = false;
                    if (rolesObj instanceof List<?> roles) {
                        for (Object r : roles) {
                            if ("registrar".equalsIgnoreCase(String.valueOf(r))) isRegistrar = true;
                        }
                    }
                    if (isRegistrar && report.registrar.isEmpty()) {
                        report.registrar = extractVcardFn(entMap);
                    }
                    String entStr = String.valueOf(entMap).toLowerCase(Locale.ROOT);
                    if (entStr.contains("redacted for privacy") || entStr.contains("privacy protect")
                        || entStr.contains("whoisguard") || entStr.contains("domains by proxy")) {
                        report.privacyProtected = true;
                    }
                }
            }

            report.status = "OK";
        } catch (SsrfGuard.SsrfBlockedException ex) {
            report.status = "ERROR";
            report.error = "RDAP endpoint failed SSRF safety check.";
        } catch (Exception ex) {
            report.status = "ERROR";
            report.error = "RDAP lookup failed (" + ex.getClass().getSimpleName() + ").";
        }
        return report;
    }

    private HttpResponse<String> fetchWithSafeRedirects(URI start) throws Exception {
        URI current = start;
        for (int hop = 0; hop <= MAX_RDAP_REDIRECTS; hop++) {
            SsrfGuard.verifySafeRedirectTarget(current);
            HttpRequest req = HttpRequest.newBuilder(current)
                .header("Accept", "application/rdap+json, application/json")
                .header("User-Agent", "ScamSense/2.0 (+domain-age-check)")
                .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
                .GET()
                .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = resp.statusCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String loc = resp.headers().firstValue("Location").orElse("");
                if (loc.isEmpty()) return null;
                current = current.resolve(loc);
                continue;
            }
            return resp;
        }
        return null;
    }

    private synchronized void ensureRdapBootstrap() throws IOException, InterruptedException {
        long now = System.currentTimeMillis();
        if (!tldToRdapBase.isEmpty() && (now - rdapBootstrapLoadedAt) < RDAP_BOOTSTRAP_TTL_MS) {
            return;
        }

        // Load disk cache if fresh
        if (Files.exists(bootstrapCacheFile)) {
            long lastMod = Files.getLastModifiedTime(bootstrapCacheFile).toMillis();
            if ((now - lastMod) < RDAP_BOOTSTRAP_TTL_MS) {
                String cached = Files.readString(bootstrapCacheFile, StandardCharsets.UTF_8);
                Map<String, String> parsed = parseRdapBootstrap(cached);
                if (!parsed.isEmpty()) {
                    tldToRdapBase = parsed;
                    rdapBootstrapLoadedAt = lastMod;
                    return;
                }
            }
        }

        HttpRequest req = HttpRequest.newBuilder(URI.create(IANA_RDAP_BOOTSTRAP_URL))
            .header("Accept", "application/json")
            .header("User-Agent", "ScamSense/2.0")
            .timeout(Duration.ofSeconds(config.getTiTimeoutSeconds()))
            .GET()
            .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != 200) {
            throw new IOException("IANA RDAP bootstrap HTTP " + resp.statusCode());
        }
        Map<String, String> parsed = parseRdapBootstrap(resp.body());
        if (!parsed.isEmpty()) {
            tldToRdapBase = parsed;
            rdapBootstrapLoadedAt = now;
            try {
                Files.createDirectories(bootstrapCacheFile.getParent());
                Files.writeString(bootstrapCacheFile, resp.body(), StandardCharsets.UTF_8);
            } catch (IOException ignored) {
            }
        }
    }

    private static Map<String, String> parseRdapBootstrap(String json) {
        Map<String, String> map = new LinkedHashMap<>();
        try {
            Object parsed = JsonLoader.parse(json);
            if (!(parsed instanceof Map<?, ?> root)) return map;
            Object servicesObj = root.get("services");
            if (!(servicesObj instanceof List<?> services)) return map;
            for (Object svc : services) {
                if (!(svc instanceof List<?> pair) || pair.size() < 2) continue;
                if (!(pair.get(0) instanceof List<?> tlds) || !(pair.get(1) instanceof List<?> urls)) continue;
                String httpsUrl = null;
                for (Object u : urls) {
                    String s = String.valueOf(u);
                    if (s.toLowerCase(Locale.ROOT).startsWith("https://")) {
                        httpsUrl = s;
                        break;
                    }
                }
                if (httpsUrl == null) continue;
                for (Object tld : tlds) {
                    String t = String.valueOf(tld).trim().toLowerCase(Locale.ROOT);
                    if (!t.isEmpty()) map.put(t, httpsUrl);
                }
            }
        } catch (Exception ex) {
            AppLogger.warn("Failed parsing RDAP bootstrap JSON: " + ex.getClass().getSimpleName());
        }
        return map;
    }

    private static String extractVcardFn(Map<?, ?> entity) {
        Object vcard = entity.get("vcardArray");
        if (!(vcard instanceof List<?> arr) || arr.size() < 2) return "";
        if (!(arr.get(1) instanceof List<?> fields)) return "";
        for (Object f : fields) {
            if (!(f instanceof List<?> prop) || prop.size() < 4) continue;
            if ("fn".equalsIgnoreCase(String.valueOf(prop.get(0)))) {
                return String.valueOf(prop.get(3)).trim();
            }
        }
        return "";
    }

    private void evaluateRdapIndicators(RdapReport rdap, List<RiskIndicator> indicators) {
        if ("OK".equals(rdap.status) && rdap.domainAgeDays != null) {
            long age = rdap.domainAgeDays;
            if (age < 30) {
                indicators.add(new RiskIndicator(
                    "rdap_very_new", "domain", RiskIndicator.SEV_HIGH,
                    "Very newly registered domain (" + age + " days old)",
                    "Registered on " + rdap.createdAt + ". Newly registered domains carry significantly elevated phishing risk.",
                    26, rdap.source
                ));
            } else if (age < 90) {
                indicators.add(new RiskIndicator(
                    "rdap_new", "domain", RiskIndicator.SEV_MEDIUM,
                    "Recently registered domain (" + age + " days old)",
                    "Registered on " + rdap.createdAt + ". Exercise extra caution when entering credentials or payment info.",
                    16, rdap.source
                ));
            } else if (age < 180) {
                indicators.add(new RiskIndicator(
                    "rdap_young", "domain", RiskIndicator.SEV_LOW,
                    "Relatively young domain (" + age + " days old)",
                    "Registered on " + rdap.createdAt + ". Less than 6 months of history.",
                    8, rdap.source
                ));
            } else if (age >= 365) {
                indicators.add(new RiskIndicator(
                    "rdap_established", "domain", RiskIndicator.SEV_INFO,
                    "Established domain (" + (age / 365) + "+ years old)",
                    "Registered on " + rdap.createdAt + (rdap.registrar.isEmpty() ? "" : " via " + rdap.registrar) + ". Age lowers risk slightly but does not prove safety (compromised sites exist).",
                    -6, rdap.source
                ));
            }
        }
        for (String flag : rdap.statusFlags) {
            String low = flag.toLowerCase(Locale.ROOT);
            if (low.contains("serverhold") || low.contains("clienthold")) {
                indicators.add(new RiskIndicator(
                    "rdap_hold", "domain", RiskIndicator.SEV_MEDIUM,
                    "Domain placed on registry hold (" + flag + ")",
                    "A hold status can indicate billing expiration, disputes, or abuse suspension.",
                    15, rdap.source
                ));
                break;
            }
        }
    }

    // ------------------------- 3. PASSIVE TLS CERT INSPECTION -------------------------

    private TlsReport inspectTls(String asciiHost, int port) {
        TlsReport report = new TlsReport();
        List<InetAddress> publicIps;
        try {
            publicIps = SsrfGuard.resolveAndVerifyPublicIps(asciiHost);
        } catch (SsrfGuard.SsrfBlockedException ex) {
            report.status = "BLOCKED_SSRF";
            report.error = ex.getMessage();
            return report;
        } catch (Exception ex) {
            report.status = "UNAVAILABLE";
            report.error = "Could not resolve hostname for TLS inspection.";
            return report;
        }

        InetAddress targetIp = publicIps.get(0);
        int timeoutMs = config.getTiTimeoutSeconds() * 1000;

        // Pass 1: strict system truststore handshake (NO HTTP request sent).
        try {
            X509Certificate[] chain = performTlsHandshake(targetIp, port, asciiHost, timeoutMs, true, report);
            report.trustedBySystem = true;
            populateCertMetadata(chain, asciiHost, true, report);
            report.status = determineTlsStatus(report);
            return report;
        } catch (Exception strictEx) {
            // Pass 2: inspection-only handshake to capture certificate details (expired/self-signed/untrusted).
            try {
                X509Certificate[] chain = performTlsHandshake(targetIp, port, asciiHost, timeoutMs, false, report);
                report.trustedBySystem = false;
                populateCertMetadata(chain, asciiHost, false, report);
                if (report.expired) {
                    report.status = "EXPIRED";
                } else if (!report.hostnameMatches) {
                    report.status = "MISMATCH";
                } else {
                    report.status = "UNTRUSTED";
                }
                report.error = "System truststore verification failed (" + strictEx.getClass().getSimpleName() + ").";
            } catch (Exception inspectEx) {
                report.status = "UNAVAILABLE";
                report.error = "TLS handshake could not complete on port " + port + " (" + inspectEx.getClass().getSimpleName() + ").";
            }
        }
        return report;
    }

    private X509Certificate[] performTlsHandshake(
        InetAddress targetIp, int port, String asciiHost, int timeoutMs, boolean strictTrust, TlsReport report
    ) throws Exception {
        SSLContext ctx = strictTrust ? SSLContext.getDefault() : createInspectionOnlyContext();
        SSLSocketFactory factory = ctx.getSocketFactory();

        try (Socket rawSocket = new Socket()) {
            rawSocket.connect(new InetSocketAddress(targetIp, port), timeoutMs);
            rawSocket.setSoTimeout(timeoutMs);

            try (SSLSocket sslSocket = (SSLSocket) factory.createSocket(rawSocket, asciiHost, port, true)) {
                SSLParameters params = sslSocket.getSSLParameters();
                if (!SsrfGuard.isIpLiteral(asciiHost)) {
                    params.setServerNames(Collections.singletonList(new SNIHostName(asciiHost)));
                }
                if (strictTrust) {
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                }
                sslSocket.setSSLParameters(params);
                // Perform ONLY the TLS handshake — send zero application bytes!
                sslSocket.startHandshake();

                SSLSession session = sslSocket.getSession();
                report.protocol = session.getProtocol();
                report.cipherSuite = session.getCipherSuite();

                Certificate[] certs = session.getPeerCertificates();
                List<X509Certificate> x509s = new ArrayList<>();
                for (Certificate c : certs) {
                    if (c instanceof X509Certificate x) x509s.add(x);
                }
                return x509s.toArray(new X509Certificate[0]);
            }
        }
    }

    private static SSLContext createInspectionOnlyContext() throws Exception {
        TrustManager[] trustAll = new TrustManager[] {
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                public void checkServerTrusted(X509Certificate[] certs, String authType) {}
            }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, null);
        return ctx;
    }

    private void populateCertMetadata(X509Certificate[] chain, String asciiHost, boolean strictJsseVerified, TlsReport report) {
        if (chain == null || chain.length == 0) return;
        X509Certificate leaf = chain[0];
        Principal subj = leaf.getSubjectX500Principal();
        Principal iss = leaf.getIssuerX500Principal();
        report.subject = subj == null ? "" : subj.getName();
        report.issuer = iss == null ? "" : iss.getName();
        report.selfSigned = report.subject.equalsIgnoreCase(report.issuer);

        Instant nb = leaf.getNotBefore().toInstant();
        Instant na = leaf.getNotAfter().toInstant();
        report.notBefore = nb.toString();
        report.notAfter = na.toString();
        report.daysRemaining = ChronoUnit.DAYS.between(Instant.now(), na);

        try {
            leaf.checkValidity();
        } catch (CertificateExpiredException ex) {
            report.expired = true;
        } catch (CertificateNotYetValidException ex) {
            report.notYetValid = true;
        }

        report.keyAlgorithm = leaf.getPublicKey().getAlgorithm();
        if (leaf.getPublicKey() instanceof java.security.interfaces.RSAKey rsa) {
            report.keySizeBits = rsa.getModulus().bitLength();
        } else if (leaf.getPublicKey() instanceof java.security.interfaces.ECKey ec) {
            report.keySizeBits = ec.getParams().getOrder().bitLength();
        }

        // Check hostname against ALL SAN entries (not a truncated display subset).
        // Multi-domain certificates (e.g., Google, GitHub, CDNs) often carry 50-100+ SANs.
        List<String> allSans = new ArrayList<>();
        List<String> displaySans = new ArrayList<>();
        try {
            Collection<List<?>> altNames = leaf.getSubjectAlternativeNames();
            if (altNames != null) {
                for (List<?> entry : altNames) {
                    if (entry.size() >= 2 && (Integer.valueOf(2).equals(entry.get(0)) || Integer.valueOf(7).equals(entry.get(0)))) {
                        String name = String.valueOf(entry.get(1));
                        if (allSans.size() < 512) allSans.add(name);
                        if (displaySans.size() < 16) displaySans.add(name);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        report.sanNames = displaySans;
        report.hostnameMatches = checkHostnameMatch(asciiHost, allSans, report.subject) || strictJsseVerified;
    }

    private static boolean checkHostnameMatch(String host, List<String> sans, String subjectDn) {
        String lowHost = host.toLowerCase(Locale.ROOT);
        if (!sans.isEmpty()) {
            for (String san : sans) {
                if (matchesDnsPattern(lowHost, san.toLowerCase(Locale.ROOT))) return true;
            }
            return false;
        }
        // Fallback to CN when SAN extension is absent (legacy certs)
        for (String part : subjectDn.split(",")) {
            String trimmed = part.trim();
            if (trimmed.toUpperCase(Locale.ROOT).startsWith("CN=")) {
                return matchesDnsPattern(lowHost, trimmed.substring(3).trim().toLowerCase(Locale.ROOT));
            }
        }
        return false;
    }

    private static boolean matchesDnsPattern(String host, String pattern) {
        if (host.equals(pattern)) return true;
        if (pattern.startsWith("*.")) {
            String suffix = pattern.substring(1); // ".example.com"
            if (host.endsWith(suffix)) {
                String label = host.substring(0, host.length() - suffix.length());
                return !label.isEmpty() && !label.contains(".");
            }
        }
        return false;
    }

    private static String determineTlsStatus(TlsReport report) {
        if (report.expired) return "EXPIRED";
        if (report.notYetValid) return "EXPIRED";
        if (!report.hostnameMatches) return "MISMATCH";
        if (!report.trustedBySystem) return "UNTRUSTED";
        return "OK";
    }

    private void evaluateTlsIndicators(TlsReport tls, String scheme, List<RiskIndicator> indicators) {
        if ("OK".equals(tls.status)) {
            indicators.add(new RiskIndicator(
                "tls_valid", "tls", RiskIndicator.SEV_INFO,
                "Valid TLS certificate (" + tls.protocol + ")",
                "Trusted certificate issued by " + tls.issuer + ", valid for " + tls.daysRemaining + " more days. Note: HTTPS encrypts traffic but does NOT prove a site is legitimate (many phishing sites use free TLS).",
                -2, "TLS Inspection"
            ));
            if (tls.protocol != null && (tls.protocol.equals("TLSv1") || tls.protocol.equals("TLSv1.1"))) {
                indicators.add(new RiskIndicator(
                    "tls_deprecated", "tls", RiskIndicator.SEV_LOW,
                    "Deprecated TLS protocol (" + tls.protocol + ")",
                    "Older TLS versions are vulnerable to downgrade and cryptographic attacks.",
                    8, "TLS Inspection"
                ));
            }
        } else if ("EXPIRED".equals(tls.status)) {
            indicators.add(new RiskIndicator(
                "tls_expired", "tls", RiskIndicator.SEV_HIGH,
                "SSL/TLS certificate is expired or not yet valid",
                "Validity window: " + tls.notBefore + " to " + tls.notAfter + ".",
                20, "TLS Inspection"
            ));
        } else if ("MISMATCH".equals(tls.status)) {
            indicators.add(new RiskIndicator(
                "tls_mismatch", "tls", RiskIndicator.SEV_HIGH,
                "SSL/TLS certificate hostname mismatch",
                "Certificate does not match the target hostname, which can indicate misconfiguration or interception.",
                24, "TLS Inspection"
            ));
        } else if ("UNTRUSTED".equals(tls.status)) {
            indicators.add(new RiskIndicator(
                "tls_untrusted", "tls", RiskIndicator.SEV_HIGH,
                tls.selfSigned ? "Self-signed SSL/TLS certificate" : "Untrusted SSL/TLS certificate",
                "Certificate is not trusted by the JVM root store (" + tls.issuer + ").",
                tls.selfSigned ? 24 : 18, "TLS Inspection"
            ));
        } else if ("UNAVAILABLE".equals(tls.status) && "https".equals(scheme)) {
            indicators.add(new RiskIndicator(
                "tls_unavailable", "tls", RiskIndicator.SEV_LOW,
                "Could not verify HTTPS certificate",
                tls.error,
                6, "TLS Inspection"
            ));
        }
    }

    private static String str(Object obj) {
        return obj == null ? "" : String.valueOf(obj).trim();
    }
}
