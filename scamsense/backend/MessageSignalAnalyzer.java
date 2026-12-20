import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts structured, generalizable social-engineering and fraud indicators
 * from arbitrary SMS, WhatsApp, email, or chat messages — independent of exact
 * dataset phrases.
 *
 * Includes negation awareness so legitimate bank warnings like
 * "Do NOT share your OTP with anyone" are not falsely penalized as OTP theft.
 */
public class MessageSignalAnalyzer {
    private static final Pattern URGENCY_PATTERN = Pattern.compile(
        "(?i)\\b(urgent(?:ly)?|immediately|right now|asap|final notice|final warning|last chance|"
        + "within \\d+\\s*(?:min(?:ute)?s?|hours?|hrs?)|expires? (?:today|tonight|soon|in \\d+)|"
        + "before midnight|today only|act now|immediate action|time[- ]sensitive|do not delay|"
        + "permanently (?:blocked|suspended|deleted|locked|deactivated)|will be (?:blocked|suspended|disconnected|locked|deactivated|arrested)|"
        + "power will be cut|electricity.{0,25}disconnect)\\b"
    );

    private static final Pattern IMPERSONATION_PATTERN = Pattern.compile(
        "(?i)\\b(cyber ?crime|police|narcotics|customs (?:department|officer|alert)|tax (?:department|authority)|"
        + "income tax|irs|rbi|federal|arrest warrant|money laundering|legal action|court notice|"
        + "bank (?:compliance|manager|customer care|fraud desk|security team)|telecom (?:department|compliance)|"
        + "microsoft (?:defender|support)|apple (?:id|support)|it helpdesk|hr (?:recruiter|department)|"
        + "this is your (?:ceo|boss|manager)|lost my phone|broke my phone|new number|texting from a friend)\\b"
    );

    private static final Pattern FINANCIAL_PATTERN = Pattern.compile(
        "(?i)\\b((?:processing|registration|advance|onboarding|joining|training|activation|tax|release|verification|clearance|file)\\s+(?:fee|charge|duty|deposit)|"
        + "redelivery (?:fee|charge)|security deposit|deposit.{0,25}(?:unlock|withdraw|commission|task)|"
        + "pay.{0,20}(?:to release|to claim|to receive|to unlock)|"
        + "gift cards?|apple card|google play card|bitcoin|btc|ethereum|usdt|crypto.{0,15}wallet|"
        + "wire transfer|safe account|double your|guaranteed (?:return|profit|income|weekly|daily)|"
        + "no credit check|zero interest|pre-?approved loan|without (?:interview|experience|paperwork)|"
        + "won (?:a |the )?(?:lottery|prize|jackpot|lucky draw|iphone|car|suv|first|second|third)|"
        + "like.{0,15}videos?|rate\\s+(?:\\d+\\s+)?(?:apps|hotels|products|videos)|prepaid task|upi collect|scan.{0,15}qr.{0,20}receive|"
        + "enter.{0,15}upi pin.{0,20}(?:receive|refund|cashback)|send (?:re\\.?\\s*1|one rupee|\\$1))\\b"
    );

    private static final Pattern SENSITIVE_REQUEST_PATTERN = Pattern.compile(
        "(?i)\\b((?:share|send|read out|dictate|tell(?: me)?|forward|provide|give(?: us)?|enter|confirm|submit|reply with|upload)"
        + ".{0,35}(?:otp|one[- ]time password|verification code|\\d[- ]?digit code|passcode|cvv|card number|"
        + "expiry(?: date)?|atm pin|upi pin|banking pin|password|credentials|aadhaar|aadhar|pan(?: card| number)?|"
        + "ssn|social security|seed phrase|recovery phrase|12[- ]word|maiden name|bank account details))\\b"
    );

    private static final Pattern REMOTE_ACCESS_PATTERN = Pattern.compile(
        "(?i)\\b(anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen ?share|share your screen|remote access|install.{0,20}\\.apk|download.{0,20}apk)\\b"
    );

    private static final Pattern SECRECY_PATTERN = Pattern.compile(
        "(?i)\\b(do not tell anyone|don't tell anyone|keep this confidential|stay on (?:the )?(?:call|video call)|do not hang up|secret|between us)\\b"
    );

    private static final Pattern OFF_PLATFORM_PATTERN = Pattern.compile(
        "(?i)\\b(contact.{0,25}telegram|message us on telegram|join.{0,20}(?:telegram|whatsapp).{0,20}(?:group|channel)|@[a-z0-9_]{4,})\\b"
    );

    private static final Pattern DEFENSIVE_WARNING_PATTERN = Pattern.compile(
        "(?i)\\b(never (?:share|give|ask|disclose)|do not (?:share|give|disclose|click)|don't (?:share|give|click)|"
        + "we never ask|banks? never ask|will never ask|never enter.{0,20}pin to receive|if you did not authorize.{0,40}official)\\b"
    );

    private static final Pattern PHONE_PATTERN = Pattern.compile(
        "(?<!\\d)(?:\\+?\\d{1,3}[-\\s]?)?(?:\\(?\\d{3,5}\\)?[-\\s]?)\\d{3,5}[-\\s]?\\d{3,5}(?!\\d)"
    );

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
        "(?i)\\b[a-z0-9._%+-]+@([a-z0-9-]+\\.[a-z]{2,})\\b"
    );

    private static final Set<String> FREE_EMAIL_DOMAINS = Set.of(
        "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "rediffmail.com", "proton.me", "protonmail.com", "aol.com", "yandex.com", "mail.com"
    );

    public static final class SignalReport {
        public final List<RiskIndicator> indicators;
        public final List<String> extractedUrls;
        public final List<String> phoneNumbers;
        public final List<String> emailAddresses;
        public final boolean defensiveWarningDetected;

        public SignalReport(
            List<RiskIndicator> indicators, List<String> extractedUrls,
            List<String> phoneNumbers, List<String> emailAddresses,
            boolean defensiveWarningDetected
        ) {
            this.indicators = indicators;
            this.extractedUrls = extractedUrls;
            this.phoneNumbers = phoneNumbers;
            this.emailAddresses = emailAddresses;
            this.defensiveWarningDetected = defensiveWarningDetected;
        }

        public String toJson() {
            return "{"
                + "\"extractedUrls\":" + JsonLoader.toJsonStringArray(extractedUrls) + ","
                + "\"phoneNumbers\":" + JsonLoader.toJsonStringArray(phoneNumbers) + ","
                + "\"emailAddresses\":" + JsonLoader.toJsonStringArray(emailAddresses) + ","
                + "\"defensiveWarningDetected\":" + defensiveWarningDetected
                + "}";
        }
    }

    private MessageSignalAnalyzer() {
    }

    public static SignalReport analyze(String message) {
        List<RiskIndicator> indicators = new ArrayList<>();
        if (message == null || message.trim().isEmpty()) {
            return new SignalReport(indicators, List.of(), List.of(), List.of(), false);
        }

        List<String> urls = UrlAnalyzer.extractUrls(message, 5);
        List<String> phones = extractLimited(PHONE_PATTERN, message, 5);
        List<String> emails = extractLimited(EMAIL_PATTERN, message, 5);

        boolean hasDefensiveWarning = DEFENSIVE_WARNING_PATTERN.matcher(message).find();

        // Check each sentence/clause individually for sensitive info requests so
        // "Do not share your OTP" does NOT trigger the OTP-theft signal.
        List<String> sensitiveHits = new ArrayList<>();
        for (String sentence : message.split("[.!?;\\r\\n]+")) {
            String trimmed = sentence.trim();
            if (trimmed.isEmpty()) continue;
            if (DEFENSIVE_WARNING_PATTERN.matcher(trimmed).find()) continue;
            // Skip negations directly preceding the match ("never share OTP", "not asking for password")
            Matcher sm = SENSITIVE_REQUEST_PATTERN.matcher(trimmed);
            while (sm.find()) {
                int start = Math.max(0, sm.start() - 18);
                String prefix = trimmed.substring(start, sm.start()).toLowerCase(Locale.ROOT);
                if (prefix.contains("never ") || prefix.contains("not ") || prefix.contains("don't ") || prefix.contains("dont ")) {
                    continue;
                }
                sensitiveHits.add(trimExcerpt(sm.group()));
            }
        }
        if (!sensitiveHits.isEmpty()) {
            indicators.add(new RiskIndicator(
                "msg_sensitive_request", "sensitive_data", RiskIndicator.SEV_CRITICAL,
                "Requests sensitive credentials or identity data",
                "Detected request phrasing: \"" + String.join("\", \"", dedupeLimit(sensitiveHits, 3)) + "\".",
                36, "Message Signal Analyzer"
            ));
        }

        List<String> remoteHits = collectMatches(REMOTE_ACCESS_PATTERN, message, 3);
        if (!remoteHits.isEmpty() && !hasDefensiveWarning) {
            indicators.add(new RiskIndicator(
                "msg_remote_or_apk", "malware", RiskIndicator.SEV_CRITICAL,
                "Remote-access app or APK sideloading indicator",
                "References risky tools/downloads: " + String.join(", ", remoteHits) + ". Scam callers use these to take over devices or steal SMS OTPs.",
                32, "Message Signal Analyzer"
            ));
        }

        List<String> financialHits = collectMatches(FINANCIAL_PATTERN, message, 4);
        if (!financialHits.isEmpty() && !hasDefensiveWarning) {
            indicators.add(new RiskIndicator(
                "msg_financial_fraud", "financial", RiskIndicator.SEV_HIGH,
                "Financial fraud / payment-pressure tactic",
                "Detected indicator(s): \"" + String.join("\", \"", financialHits) + "\".",
                financialHits.size() >= 2 ? 32 : 24, "Message Signal Analyzer"
            ));
        }

        List<String> impersonationHits = collectMatches(IMPERSONATION_PATTERN, message, 3);
        if (!impersonationHits.isEmpty() && !hasDefensiveWarning) {
            indicators.add(new RiskIndicator(
                "msg_impersonation", "impersonation", RiskIndicator.SEV_HIGH,
                "Authority, brand, or personal impersonation cue",
                "Claims identity/authority such as: \"" + String.join("\", \"", impersonationHits) + "\".",
                20, "Message Signal Analyzer"
            ));
        }

        List<String> urgencyHits = collectMatches(URGENCY_PATTERN, message, 4);
        if (!urgencyHits.isEmpty() && !hasDefensiveWarning) {
            indicators.add(new RiskIndicator(
                "msg_urgency", "urgency", urgencyHits.size() >= 2 ? RiskIndicator.SEV_HIGH : RiskIndicator.SEV_MEDIUM,
                "Urgency, deadline, or suspension pressure",
                "Detected pressure language: \"" + String.join("\", \"", urgencyHits) + "\".",
                urgencyHits.size() >= 2 ? 20 : 12, "Message Signal Analyzer"
            ));
        }

        List<String> secrecyHits = collectMatches(SECRECY_PATTERN, message, 2);
        if (!secrecyHits.isEmpty()) {
            indicators.add(new RiskIndicator(
                "msg_secrecy", "social_engineering", RiskIndicator.SEV_HIGH,
                "Isolation or secrecy manipulation",
                "Found wording urging secrecy or staying on the line: \"" + String.join("\", \"", secrecyHits) + "\".",
                20, "Message Signal Analyzer"
            ));
        }

        List<String> offPlatformHits = collectMatches(OFF_PLATFORM_PATTERN, message, 2);
        if (!offPlatformHits.isEmpty() && (!financialHits.isEmpty() || !urgencyHits.isEmpty() || !impersonationHits.isEmpty())) {
            indicators.add(new RiskIndicator(
                "msg_off_platform", "social_engineering", RiskIndicator.SEV_MEDIUM,
                "Attempts to move conversation off-platform",
                "Directs contact to unverified messaging handles/groups (" + String.join(", ", offPlatformHits) + ").",
                12, "Message Signal Analyzer"
            ));
        }

        // Free email provider combined with corporate/government impersonation claim
        if (!impersonationHits.isEmpty() && !emails.isEmpty()) {
            for (String email : emails) {
                int at = email.lastIndexOf('@');
                if (at > 0) {
                    String domain = email.substring(at + 1).toLowerCase(Locale.ROOT);
                    if (FREE_EMAIL_DOMAINS.contains(domain)) {
                        indicators.add(new RiskIndicator(
                            "msg_free_email_impersonation", "impersonation", RiskIndicator.SEV_HIGH,
                            "Official claim paired with free email domain",
                            "Claims official/authority status while directing replies to '" + domain + "'.",
                            18, "Message Signal Analyzer"
                        ));
                        break;
                    }
                }
            }
        }

        // Excessive ALL-CAPS shouting + exclamation marks (common in spam/urgency lures)
        int letters = 0;
        int upper = 0;
        for (int i = 0; i < message.length(); i++) {
            char c = message.charAt(i);
            if (Character.isLetter(c)) {
                letters++;
                if (Character.isUpperCase(c)) upper++;
            }
        }
        if (letters >= 25 && (upper / (double) letters) > 0.65) {
            indicators.add(new RiskIndicator(
                "msg_excessive_caps", "style", RiskIndicator.SEV_LOW,
                "Excessive uppercase formatting",
                "High proportion of ALL-CAPS text is commonly used to trigger alarm or urgency.",
                6, "Message Signal Analyzer"
            ));
        }

        // Defensive warning note (informational only — reduces false positives on legit bank alerts)
        if (hasDefensiveWarning && sensitiveHits.isEmpty() && financialHits.isEmpty()) {
            indicators.add(new RiskIndicator(
                "msg_defensive_warning", "context", RiskIndicator.SEV_INFO,
                "Contains security-reminder wording",
                "Message includes language warning users NOT to share sensitive data or click unknown links.",
                -10, "Message Signal Analyzer"
            ));
        }

        return new SignalReport(indicators, urls, phones, emails, hasDefensiveWarning);
    }

    private static List<String> collectMatches(Pattern pattern, String input, int limit) {
        Set<String> out = new LinkedHashSet<>();
        Matcher m = pattern.matcher(input);
        while (m.find() && out.size() < limit) {
            out.add(trimExcerpt(m.group()));
        }
        return new ArrayList<>(out);
    }

    private static List<String> extractLimited(Pattern pattern, String input, int limit) {
        Set<String> out = new LinkedHashSet<>();
        Matcher m = pattern.matcher(input);
        while (m.find() && out.size() < limit) {
            String val = m.group().trim();
            if (val.replaceAll("\\D", "").length() >= 7 || val.contains("@")) {
                out.add(val);
            }
        }
        return new ArrayList<>(out);
    }

    private static List<String> dedupeLimit(List<String> items, int limit) {
        Set<String> set = new LinkedHashSet<>();
        for (String item : items) {
            set.add(item);
            if (set.size() >= limit) break;
        }
        return new ArrayList<>(set);
    }

    private static String trimExcerpt(String s) {
        String clean = s == null ? "" : s.trim().replaceAll("\\s+", " ");
        return clean.length() > 64 ? clean.substring(0, 61) + "..." : clean;
    }
}
