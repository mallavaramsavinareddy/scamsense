import java.net.IDN;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Performs structural and lexical phishing/malware analysis on URLs without
 * making any network request or visiting the target site.
 */
public class UrlAnalyzer {
    // Extracts http(s) URLs, www. URLs, and plausible bare domains with paths from free-form messages.
    private static final Pattern URL_EXTRACTOR = Pattern.compile(
        "(?i)\\b(?:https?://|www\\.)[^\\s<>\"'()\\[\\]{}]+|"
        + "\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:com|org|net|in|co\\.in|gov\\.in|org\\.in|co\\.uk|io|xyz|top|tk|ml|ga|cf|gq|click|info|biz|me|ly|co|link|shop|online|site|support|club|vip|live|pro|icu|cfd|sbs|zip|mov|app|dev|edu|gov|bank)(?:/[^\\s<>\"'()\\[\\]{}]*)?"
    );

    private static final Set<String> SHORTENERS = Set.of(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "tiny.cc", "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "bl.ink",
        "s.id", "v.gd", "t.ly", "short.io", "lnkd.in", "soo.gd", "clck.ru",
        "bitly.com", "adf.ly", "bc.vc", "q.gs", "qr.ae"
    );

    // TLDs frequently associated with disposable/bulk abuse campaigns (heuristic signal only, never conclusive alone).
    private static final Set<String> SUSPICIOUS_TLDS = Set.of(
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "buzz",
        "work", "icu", "rest", "cyou", "cfd", "sbs", "zip", "mov", "quest",
        "country", "kim", "men", "party", "racing", "review", "science",
        "stream", "trade", "win", "bid", "download", "gdn", "mom", "xin", "fit"
    );

    private static final Set<String> MULTI_PART_PUBLIC_SUFFIXES = Set.of(
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.br", "org.br", "net.br", "gov.br",
        "co.za", "org.za", "gov.za",
        "co.nz", "net.nz", "org.nz",
        "com.sg", "org.sg", "gov.sg",
        "com.pk", "org.pk", "gov.pk"
    );

    private static final List<String> DANGEROUS_EXTENSIONS = List.of(
        ".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".ps1", ".hta", ".jar", ".dmg", ".iso", ".lnk", ".pif"
    );

    private static final Set<String> PHISHING_KEYWORDS = Set.of(
        "login", "signin", "sign-in", "log-in", "verify", "verification", "kyc",
        "update", "secure", "security", "account", "banking", "netbanking", "otp",
        "refund", "wallet", "confirm", "password", "reset", "unlock", "claim",
        "prize", "lottery", "reward", "suspend", "suspended", "blocked", "billing",
        "invoice", "customs", "parcel", "delivery", "redelivery", "pan", "aadhaar",
        "upi", "pin", "cvv", "webscr", "recover", "auth", "validate", "reactivate"
    );

    private static final Set<String> REDIRECT_QUERY_KEYS = Set.of(
        "redirect", "redirect_uri", "redirect_url", "redir", "next", "url",
        "goto", "target", "return", "return_to", "returnurl", "dest", "destination", "continue"
    );

    // Brand keyword -> official registrable domains (legitimate matches are never flagged).
    private static final Map<String, Set<String>> KNOWN_BRANDS = new LinkedHashMap<>();
    static {
        KNOWN_BRANDS.put("paypal", Set.of("paypal.com", "paypal.me"));
        KNOWN_BRANDS.put("google", Set.of("google.com", "google.co.in", "google.co.uk", "googleapis.com", "goo.gl", "g.co", "youtube.com", "gmail.com"));
        KNOWN_BRANDS.put("microsoft", Set.of("microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "azure.com", "bing.com", "microsoftonline.com"));
        KNOWN_BRANDS.put("apple", Set.of("apple.com", "icloud.com", "apple.co"));
        KNOWN_BRANDS.put("amazon", Set.of("amazon.com", "amazon.in", "amazon.co.uk", "amzn.to", "amazonaws.com"));
        KNOWN_BRANDS.put("netflix", Set.of("netflix.com"));
        KNOWN_BRANDS.put("meta", Set.of("meta.com", "facebook.com", "fb.com", "instagram.com", "whatsapp.com"));
        KNOWN_BRANDS.put("whatsapp", Set.of("whatsapp.com", "whatsapp.net", "wa.me"));
        KNOWN_BRANDS.put("instagram", Set.of("instagram.com"));
        KNOWN_BRANDS.put("facebook", Set.of("facebook.com", "fb.com", "fb.me"));
        KNOWN_BRANDS.put("telegram", Set.of("telegram.org", "t.me"));
        KNOWN_BRANDS.put("chase", Set.of("chase.com", "jpmorganchase.com"));
        KNOWN_BRANDS.put("wellsfargo", Set.of("wellsfargo.com"));
        KNOWN_BRANDS.put("bankofamerica", Set.of("bankofamerica.com"));
        KNOWN_BRANDS.put("citibank", Set.of("citi.com", "citibank.com", "online.citibank.co.in", "citibank.co.in"));
        KNOWN_BRANDS.put("hsbc", Set.of("hsbc.com", "hsbc.co.in", "hsbc.co.uk"));
        KNOWN_BRANDS.put("barclays", Set.of("barclays.co.uk", "barclays.com"));
        KNOWN_BRANDS.put("hdfcbank", Set.of("hdfcbank.com"));
        KNOWN_BRANDS.put("icicibank", Set.of("icicibank.com"));
        KNOWN_BRANDS.put("sbi", Set.of("onlinesbi.sbi", "sbi.co.in", "onlinesbi.com", "sbicard.com"));
        KNOWN_BRANDS.put("axisbank", Set.of("axisbank.com"));
        KNOWN_BRANDS.put("kotak", Set.of("kotak.com", "kotakbank.com"));
        KNOWN_BRANDS.put("paytm", Set.of("paytm.com", "paytm.in"));
        KNOWN_BRANDS.put("phonepe", Set.of("phonepe.com"));
        KNOWN_BRANDS.put("razorpay", Set.of("razorpay.com"));
        KNOWN_BRANDS.put("fedex", Set.of("fedex.com"));
        KNOWN_BRANDS.put("dhl", Set.of("dhl.com", "dhl.co.in"));
        KNOWN_BRANDS.put("ups", Set.of("ups.com"));
        KNOWN_BRANDS.put("usps", Set.of("usps.com"));
        KNOWN_BRANDS.put("indiapost", Set.of("indiapost.gov.in"));
        KNOWN_BRANDS.put("incometax", Set.of("incometax.gov.in", "incometaxindia.gov.in"));
        KNOWN_BRANDS.put("uidai", Set.of("uidai.gov.in"));
        KNOWN_BRANDS.put("coinbase", Set.of("coinbase.com"));
        KNOWN_BRANDS.put("binance", Set.of("binance.com", "binance.us"));
        KNOWN_BRANDS.put("dropbox", Set.of("dropbox.com"));
        KNOWN_BRANDS.put("docusign", Set.of("docusign.com", "docusign.net"));
        KNOWN_BRANDS.put("linkedin", Set.of("linkedin.com", "lnkd.in"));
    }

    public static final class LexicalReport {
        public final String rawInput;
        public final String normalizedUrl;
        public final String scheme;
        public final String host;
        public final String asciiHost;
        public final String registrableDomain;
        public final String tld;
        public final int port;
        public final String path;
        public final int subdomainCount;
        public final boolean ipLiteral;
        public final boolean punycode;
        public final boolean hasUserInfo;
        public final boolean shortener;
        public final double domainEntropy;
        public final List<String> suspiciousKeywords;
        public final List<String> impersonatedBrands;
        public final List<RiskIndicator> indicators;

        public LexicalReport(
            String rawInput, String normalizedUrl, String scheme, String host, String asciiHost,
            String registrableDomain, String tld, int port, String path, int subdomainCount,
            boolean ipLiteral, boolean punycode, boolean hasUserInfo, boolean shortener,
            double domainEntropy, List<String> suspiciousKeywords, List<String> impersonatedBrands,
            List<RiskIndicator> indicators
        ) {
            this.rawInput = rawInput;
            this.normalizedUrl = normalizedUrl;
            this.scheme = scheme;
            this.host = host;
            this.asciiHost = asciiHost;
            this.registrableDomain = registrableDomain;
            this.tld = tld;
            this.port = port;
            this.path = path;
            this.subdomainCount = subdomainCount;
            this.ipLiteral = ipLiteral;
            this.punycode = punycode;
            this.hasUserInfo = hasUserInfo;
            this.shortener = shortener;
            this.domainEntropy = domainEntropy;
            this.suspiciousKeywords = suspiciousKeywords;
            this.impersonatedBrands = impersonatedBrands;
            this.indicators = indicators;
        }

        public String toJson() {
            return "{"
                + "\"normalizedUrl\":" + JsonLoader.quote(DataRedactor.redactUrlForStorage(normalizedUrl)) + ","
                + "\"scheme\":" + JsonLoader.quote(scheme) + ","
                + "\"host\":" + JsonLoader.quote(host) + ","
                + "\"asciiHost\":" + JsonLoader.quote(asciiHost) + ","
                + "\"registrableDomain\":" + JsonLoader.quote(registrableDomain) + ","
                + "\"tld\":" + JsonLoader.quote(tld) + ","
                + "\"port\":" + port + ","
                + "\"subdomainCount\":" + subdomainCount + ","
                + "\"ipLiteral\":" + ipLiteral + ","
                + "\"punycode\":" + punycode + ","
                + "\"hasUserInfo\":" + hasUserInfo + ","
                + "\"isShortener\":" + shortener + ","
                + "\"domainEntropy\":" + String.format(Locale.ROOT, "%.2f", domainEntropy) + ","
                + "\"suspiciousKeywords\":" + JsonLoader.toJsonStringArray(suspiciousKeywords) + ","
                + "\"impersonatedBrands\":" + JsonLoader.toJsonStringArray(impersonatedBrands)
                + "}";
        }
    }

    private UrlAnalyzer() {
    }

    /**
     * Extracts up to `maxUrls` unique URLs from a free-form SMS, email, or WhatsApp message.
     */
    public static List<String> extractUrls(String text, int maxUrls) {
        if (text == null || text.isEmpty() || maxUrls <= 0) {
            return Collections.emptyList();
        }
        Set<String> found = new LinkedHashSet<>();
        Matcher m = URL_EXTRACTOR.matcher(text);
        while (m.find() && found.size() < maxUrls) {
            String candidate = m.group().trim();
            // Strip trailing punctuation often attached in prose
            while (!candidate.isEmpty() && ".,;:!?'\")]}".indexOf(candidate.charAt(candidate.length() - 1)) >= 0) {
                candidate = candidate.substring(0, candidate.length() - 1);
            }
            if (candidate.isEmpty()) continue;
            // Skip email addresses mistakenly matched by domain regex
            int start = m.start();
            if (start > 0 && text.charAt(start - 1) == '@') continue;
            if (!candidate.toLowerCase(Locale.ROOT).startsWith("http://")
                && !candidate.toLowerCase(Locale.ROOT).startsWith("https://")) {
                candidate = "https://" + candidate;
            }
            found.add(candidate);
        }
        return new ArrayList<>(found);
    }

    /**
     * Performs thorough lexical analysis on a validated URL.
     */
    public static LexicalReport analyze(String rawInput, SsrfGuard.ValidatedUrl validated) {
        List<RiskIndicator> indicators = new ArrayList<>();
        String scheme = validated.getScheme();
        String host = validated.getHost();
        String asciiHost = validated.getAsciiHost();
        int port = validated.getPort();
        URI uri = validated.getUri();
        String path = uri.getRawPath() == null ? "/" : uri.getRawPath();
        String query = uri.getRawQuery() == null ? "" : uri.getRawQuery();
        String fullLower = validated.getNormalizedUrl().toLowerCase(Locale.ROOT);

        boolean hasUserInfo = rawInput != null && (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty());
        boolean ipLiteral = validated.isIpLiteral();
        boolean punycode = asciiHost.contains("xn--") || containsNonAscii(host);

        String registrableDomain = extractRegistrableDomain(asciiHost, ipLiteral);
        String tld = ipLiteral ? "" : extractTld(registrableDomain);
        int subdomainCount = ipLiteral ? 0 : countSubdomains(asciiHost, registrableDomain);
        boolean shortener = !ipLiteral && SHORTENERS.contains(registrableDomain);

        String primaryLabel = ipLiteral ? asciiHost : primaryLabelOf(registrableDomain);
        double entropy = ipLiteral ? 0.0 : shannonEntropy(primaryLabel);

        // 1. Userinfo '@' authority obfuscation (e.g., https://sbi.co.in@evil.example/login)
        if (hasUserInfo) {
            indicators.add(new RiskIndicator(
                "url_userinfo", "url", RiskIndicator.SEV_HIGH,
                "Embedded credentials / '@' authority trick",
                "The URL contains '@' before the real hostname. Attackers use this to disguise the true destination as '" + asciiHost + "'.",
                28, "URL Lexical Analysis"
            ));
        }

        // 2. IP literal hostname
        if (ipLiteral) {
            indicators.add(new RiskIndicator(
                "url_ip_literal", "url", RiskIndicator.SEV_HIGH,
                "Direct IP address used instead of domain name",
                "Legitimate consumer websites rarely ask users to sign in via a raw IP address (" + asciiHost + ").",
                22, "URL Lexical Analysis"
            ));
        }

        // 3. Punycode / IDN homograph indicator
        if (punycode) {
            String display = host;
            try {
                display = IDN.toUnicode(asciiHost);
            } catch (IllegalArgumentException ignored) {
            }
            indicators.add(new RiskIndicator(
                "url_punycode", "url", RiskIndicator.SEV_HIGH,
                "Internationalized (Punycode/IDN) domain detected",
                "Domain uses encoded Unicode characters (" + asciiHost + " / " + display + "), which can visually mimic trusted brands.",
                20, "URL Lexical Analysis"
            ));
        }

        // 4. Plain HTTP (unencrypted)
        if ("http".equals(scheme)) {
            indicators.add(new RiskIndicator(
                "url_http", "transport", RiskIndicator.SEV_LOW,
                "Unencrypted HTTP scheme",
                "The URL uses plain HTTP rather than HTTPS; traffic can be intercepted or tampered with.",
                10, "URL Lexical Analysis"
            ));
        }

        // 5. Non-standard port
        if (port != 80 && port != 443) {
            indicators.add(new RiskIndicator(
                "url_port", "url", RiskIndicator.SEV_MEDIUM,
                "Non-standard port (" + port + ")",
                "Standard websites serve over ports 80/443. Unusual ports are sometimes used for temporary phishing or malware hosts.",
                12, "URL Lexical Analysis"
            ));
        }

        // 6. URL shortener
        if (shortener) {
            indicators.add(new RiskIndicator(
                "url_shortener", "url", RiskIndicator.SEV_MEDIUM,
                "URL shortener obscures final destination",
                "'" + registrableDomain + "' hides the true destination domain. ScamSense does not follow redirects to suspicious sites.",
                16, "URL Lexical Analysis"
            ));
        }

        // 7. Commonly abused TLD
        if (!ipLiteral && SUSPICIOUS_TLDS.contains(tld)) {
            indicators.add(new RiskIndicator(
                "url_tld", "domain", RiskIndicator.SEV_LOW,
                "Frequently abused top-level domain (." + tld + ")",
                "Low-cost/free TLDs like ." + tld + " see higher rates of disposable phishing domains, though legitimate sites can use them too.",
                10, "URL Lexical Analysis"
            ));
        }

        // 8. Excessive subdomains
        if (subdomainCount >= 3) {
            indicators.add(new RiskIndicator(
                "url_subdomains", "domain", subdomainCount >= 4 ? RiskIndicator.SEV_HIGH : RiskIndicator.SEV_MEDIUM,
                "Deeply nested subdomains (" + subdomainCount + " levels)",
                "Attackers prepend trusted-looking words as subdomains to make '" + registrableDomain + "' look official.",
                subdomainCount >= 4 ? 18 : 11, "URL Lexical Analysis"
            ));
        }

        // 9. Long URL
        if (validated.getNormalizedUrl().length() > 140) {
            indicators.add(new RiskIndicator(
                "url_length", "url", RiskIndicator.SEV_LOW,
                "Unusually long URL (" + validated.getNormalizedUrl().length() + " characters)",
                "Very long URLs are sometimes used to push the true domain off-screen on mobile devices.",
                8, "URL Lexical Analysis"
            ));
        }

        // 10. Hyphens & digits in hostname
        long hyphenCount = asciiHost.chars().filter(c -> c == '-').count();
        if (!ipLiteral && hyphenCount >= 3) {
            indicators.add(new RiskIndicator(
                "url_hyphens", "domain", RiskIndicator.SEV_MEDIUM,
                "Multiple hyphens in hostname (" + hyphenCount + ")",
                "Legitimate brand domains rarely combine many hyphenated words (common in lookalike domains).",
                12, "URL Lexical Analysis"
            ));
        }
        long digitCount = primaryLabel.chars().filter(Character::isDigit).count();
        if (!ipLiteral && primaryLabel.length() >= 6 && digitCount >= 4) {
            indicators.add(new RiskIndicator(
                "url_digits", "domain", RiskIndicator.SEV_LOW,
                "Heavy use of digits in domain label",
                "Primary domain label '" + primaryLabel + "' contains " + digitCount + " digits, which is common in auto-generated domains.",
                8, "URL Lexical Analysis"
            ));
        }

        // 11. High entropy domain label (possible DGA / random phishing domain)
        if (!ipLiteral && primaryLabel.length() >= 12 && entropy >= 3.65) {
            indicators.add(new RiskIndicator(
                "url_entropy", "domain", RiskIndicator.SEV_MEDIUM,
                "Random-looking domain name (entropy " + String.format(Locale.ROOT, "%.2f", entropy) + ")",
                "The primary label '" + primaryLabel + "' has high character randomness, typical of algorithmically generated or throwaway domains.",
                13, "URL Lexical Analysis"
            ));
        }

        // 12. Dangerous file download extension & double extension
        String pathLower = path.toLowerCase(Locale.ROOT);
        for (String ext : DANGEROUS_EXTENSIONS) {
            if (pathLower.endsWith(ext)) {
                boolean doubleExt = pathLower.matches(".*\\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|zip|mp4)" + Pattern.quote(ext) + "$");
                indicators.add(new RiskIndicator(
                    "url_executable", "payload", doubleExt ? RiskIndicator.SEV_CRITICAL : RiskIndicator.SEV_HIGH,
                    doubleExt ? "Double-extension executable payload (" + ext + ")" : "Direct executable/package download (" + ext + ")",
                    "URL points directly to a potentially dangerous file type (" + ext + "). Avoid sideloading APKs or running unknown executables.",
                    doubleExt ? 35 : 26, "URL Lexical Analysis"
                ));
                break;
            }
        }

        // 13. Phishing / credential keywords in host, path, or query
        Set<String> matchedKeywords = new LinkedHashSet<>();
        String combinedTokens = (asciiHost + "/" + path + "?" + query).toLowerCase(Locale.ROOT);
        for (String token : combinedTokens.split("[^a-z0-9-]+")) {
            if (PHISHING_KEYWORDS.contains(token)) {
                matchedKeywords.add(token);
            }
        }
        if (matchedKeywords.size() >= 2) {
            indicators.add(new RiskIndicator(
                "url_keywords", "lexical", RiskIndicator.SEV_MEDIUM,
                "Multiple sensitive/action keywords in URL",
                "URL contains credential or urgency keywords: " + String.join(", ", matchedKeywords) + ".",
                Math.min(18, 6 + matchedKeywords.size() * 4), "URL Lexical Analysis"
            ));
        } else if (matchedKeywords.size() == 1 && !shortener) {
            indicators.add(new RiskIndicator(
                "url_keyword_single", "lexical", RiskIndicator.SEV_INFO,
                "Contains action keyword '" + matchedKeywords.iterator().next() + "'",
                "Single keywords like 'login' or 'verify' are common on legitimate sites too; verify the exact domain.",
                0, "URL Lexical Analysis"
            ));
        }

        // 14. Brand impersonation & typosquatting check (against non-official domains only)
        List<String> impersonatedBrands = detectBrandImpersonation(asciiHost, registrableDomain, primaryLabel, pathLower, ipLiteral);
        if (!impersonatedBrands.isEmpty()) {
            boolean inHost = impersonatedBrands.stream().anyMatch(b -> b.contains("(domain)") || b.contains("(lookalike)"));
            indicators.add(new RiskIndicator(
                "url_brand_impersonation", "impersonation",
                inHost ? RiskIndicator.SEV_HIGH : RiskIndicator.SEV_MEDIUM,
                "Possible brand impersonation: " + String.join(", ", impersonatedBrands),
                "The URL references or closely resembles a known brand while hosted on '" + registrableDomain + "', which is not listed as its official domain.",
                inHost ? 28 : 16, "URL Lexical Analysis"
            ));
        }

        // 15. Encoded obfuscation (%XX spam or hex IP in path)
        int pctCount = countOccurrences(fullLower, "%");
        if (pctCount >= 6) {
            indicators.add(new RiskIndicator(
                "url_encoding", "url", RiskIndicator.SEV_LOW,
                "Heavy URL percent-encoding (" + pctCount + " sequences)",
                "Excessive URL encoding can be used to obscure redirect parameters or evade basic filters.",
                7, "URL Lexical Analysis"
            ));
        }

        // 16. Suspicious external open-redirect query parameter (ignores same-domain redirects)
        String redirectTarget = findExternalRedirectTarget(query, registrableDomain);
        if (!redirectTarget.isEmpty()) {
            indicators.add(new RiskIndicator(
                "url_suspicious_redirect", "url", RiskIndicator.SEV_MEDIUM,
                "Suspicious external redirect parameter",
                "Query parameter redirects to a different domain ('" + redirectTarget + "'). Verify both the host and destination before clicking.",
                18, "URL Lexical Analysis"
            ));
        }

        return new LexicalReport(
            rawInput, validated.getNormalizedUrl(), scheme, host, asciiHost,
            registrableDomain, tld, port, path, subdomainCount, ipLiteral,
            punycode, hasUserInfo, shortener, entropy,
            new ArrayList<>(matchedKeywords), impersonatedBrands, indicators
        );
    }

    private static List<String> detectBrandImpersonation(
        String asciiHost, String registrableDomain, String primaryLabel, String pathLower, boolean ipLiteral
    ) {
        if (ipLiteral) return Collections.emptyList();
        List<String> hits = new ArrayList<>();
        String normalizedPrimary = normalizeLeetspeak(primaryLabel).replaceAll("[^a-z]", "");
        String subdomainPart = asciiHost.length() > registrableDomain.length()
            ? asciiHost.substring(0, asciiHost.length() - registrableDomain.length() - 1)
            : "";
        String normalizedSub = normalizeLeetspeak(subdomainPart).replaceAll("[^a-z0-9]", "");

        for (Map.Entry<String, Set<String>> entry : KNOWN_BRANDS.entrySet()) {
            String brand = entry.getKey();
            Set<String> officialDomains = entry.getValue();
            if (isOfficialDomain(registrableDomain, officialDomains)) {
                continue;
            }
            if (brand.length() >= 4) {
                if (normalizedPrimary.contains(brand) || normalizedSub.contains(brand)) {
                    hits.add(brand + " (domain)");
                    continue;
                }
                // Single-edit lookalike check for brand names length >= 5 (e.g., paypa1, g00gle, amazn)
                if (brand.length() >= 5 && normalizedPrimary.length() >= brand.length() - 1
                    && normalizedPrimary.length() <= brand.length() + 1) {
                    if (levenshtein(normalizedPrimary, brand) == 1) {
                        hits.add(brand + " (lookalike)");
                        continue;
                    }
                }
                if (pathLower.contains("/" + brand + "/") || pathLower.contains("/" + brand + "-")) {
                    hits.add(brand + " (path)");
                }
            } else {
                // Short brand codes like "sbi", "ups", "dhl" require stricter token boundary match
                String[] hostTokens = asciiHost.split("[.-]");
                for (String tok : hostTokens) {
                    if (tok.equals(brand) && !isOfficialDomain(registrableDomain, officialDomains)) {
                        hits.add(brand + " (domain)");
                        break;
                    }
                }
            }
        }
        return hits;
    }

    public static boolean isOfficialDomain(String registrableDomain, Set<String> officialDomains) {
        return officialDomains.contains(registrableDomain);
    }

    public static String extractRegistrableDomain(String asciiHost, boolean ipLiteral) {
        if (ipLiteral || asciiHost == null || asciiHost.isEmpty()) return asciiHost;
        String[] parts = asciiHost.split("\\.");
        if (parts.length <= 2) return asciiHost;
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (MULTI_PART_PUBLIC_SUFFIXES.contains(lastTwo) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    private static String extractTld(String registrableDomain) {
        int idx = registrableDomain.lastIndexOf('.');
        return idx >= 0 ? registrableDomain.substring(idx + 1) : "";
    }

    private static String primaryLabelOf(String registrableDomain) {
        int idx = registrableDomain.indexOf('.');
        return idx >= 0 ? registrableDomain.substring(0, idx) : registrableDomain;
    }

    private static int countSubdomains(String asciiHost, String registrableDomain) {
        if (asciiHost.equals(registrableDomain)) return 0;
        if (!asciiHost.endsWith("." + registrableDomain)) return 0;
        String prefix = asciiHost.substring(0, asciiHost.length() - registrableDomain.length() - 1);
        if (prefix.isEmpty()) return 0;
        return prefix.split("\\.").length;
    }

    private static boolean containsNonAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 127) return true;
        }
        return false;
    }

    private static String normalizeLeetspeak(String s) {
        return s.toLowerCase(Locale.ROOT)
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('4', 'a')
            .replace('5', 's')
            .replace('7', 't')
            .replace("@", "a")
            .replace("rn", "m");
    }

    private static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            int[] curr = new int[b.length() + 1];
            curr[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            prev = curr;
        }
        return prev[b.length()];
    }

    private static double shannonEntropy(String input) {
        if (input == null || input.isEmpty()) return 0.0;
        Map<Character, Integer> counts = new LinkedHashMap<>();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            counts.put(c, counts.getOrDefault(c, 0) + 1);
        }
        double entropy = 0.0;
        double len = input.length();
        for (int count : counts.values()) {
            double p = count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    private static String findExternalRedirectTarget(String rawQuery, String currentRegistrableDomain) {
        if (rawQuery == null || rawQuery.isEmpty()) return "";
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0 || eq >= pair.length() - 1) continue;
            String key = pair.substring(0, eq).toLowerCase(Locale.ROOT);
            if (!REDIRECT_QUERY_KEYS.contains(key)) continue;
            String val = pair.substring(eq + 1);
            try {
                val = java.net.URLDecoder.decode(val, java.nio.charset.StandardCharsets.UTF_8).trim();
            } catch (IllegalArgumentException ignored) {
                continue;
            }
            String low = val.toLowerCase(Locale.ROOT);
            if (!low.startsWith("http://") && !low.startsWith("https://")) {
                continue; // Ignore relative same-site paths like /settings
            }
            try {
                URI target = URI.create(val);
                String targetHost = target.getHost();
                if (targetHost == null || targetHost.isBlank()) continue;
                String targetReg = extractRegistrableDomain(targetHost.toLowerCase(Locale.ROOT), SsrfGuard.isIpLiteral(targetHost));
                if (!targetReg.equalsIgnoreCase(currentRegistrableDomain)) {
                    return targetReg;
                }
            } catch (IllegalArgumentException ignored) {
                // Malformed redirect value; ignore here
            }
        }
        return "";
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }
}
