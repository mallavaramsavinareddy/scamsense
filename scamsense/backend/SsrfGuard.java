import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Strict SSRF & URL validation guard.
 *
 * Ensures that ScamSense never connects to loopback, private RFC1918, link-local,
 * cloud metadata, carrier-grade NAT, multicast, reserved, or internal hostnames,
 * and pins resolved public InetAddress objects to prevent DNS rebinding during
 * passive TLS certificate inspection.
 */
public class SsrfGuard {
    public static final int MAX_URL_LENGTH = 2048;

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");
    private static final Set<String> BLOCKED_SUFFIXES = Set.of(
        ".local", ".localhost", ".internal", ".home.arpa", ".lan", ".corp", ".localdomain", ".onion"
    );

    private SsrfGuard() {
    }

    public static final class ValidatedUrl {
        private final URI uri;
        private final String normalizedUrl;
        private final String scheme;
        private final String host;
        private final int port;
        private final String asciiHost;
        private final boolean ipLiteral;

        public ValidatedUrl(URI uri, String normalizedUrl, String scheme, String host, String asciiHost, int port, boolean ipLiteral) {
            this.uri = uri;
            this.normalizedUrl = normalizedUrl;
            this.scheme = scheme;
            this.host = host;
            this.asciiHost = asciiHost;
            this.port = port;
            this.ipLiteral = ipLiteral;
        }

        public URI getUri() { return uri; }
        public String getNormalizedUrl() { return normalizedUrl; }
        public String getScheme() { return scheme; }
        public String getHost() { return host; }
        public String getAsciiHost() { return asciiHost; }
        public int getPort() { return port; }
        public boolean isIpLiteral() { return ipLiteral; }
    }

    public static final class SsrfBlockedException extends Exception {
        public SsrfBlockedException(String message) {
            super(message);
        }
    }

    /**
     * Parses, normalizes, and syntactically validates a user-supplied URL.
     * Adds `https://` only when the user enters a bare hostname/path without any scheme.
     * Never silently rewrites dangerous schemes like `javascript:` or `file://`.
     */
    public static ValidatedUrl validateSyntax(String rawInput) throws SsrfBlockedException {
        if (rawInput == null || rawInput.trim().isEmpty()) {
            throw new SsrfBlockedException("URL cannot be empty.");
        }
        String trimmed = rawInput.trim();
        if (trimmed.length() > MAX_URL_LENGTH) {
            throw new SsrfBlockedException("URL exceeds maximum length of " + MAX_URL_LENGTH + " characters.");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7F || c == '\\') {
                throw new SsrfBlockedException("URL contains invalid control characters or backslashes.");
            }
        }
        if (trimmed.matches(".*\\s+.*")) {
            throw new SsrfBlockedException("URL must not contain whitespace.");
        }

        String candidate = trimmed;
        int colonIdx = candidate.indexOf(':');
        boolean hasScheme = colonIdx > 0 && candidate.substring(0, colonIdx).matches("^[a-zA-Z][a-zA-Z0-9+.-]*$");
        // Check if "host:port" rather than "scheme:..."
        if (hasScheme) {
            String prefix = candidate.substring(0, colonIdx).toLowerCase(Locale.ROOT);
            if (!ALLOWED_SCHEMES.contains(prefix)) {
                // Distinguish "example.com:8080/path" from "javascript:alert(1)" or "file:///etc/passwd"
                boolean looksLikeHostPort = prefix.contains(".") && candidate.substring(colonIdx + 1).matches("^\\d{1,5}(/.*)?$");
                if (looksLikeHostPort) {
                    candidate = "https://" + candidate;
                } else {
                    throw new SsrfBlockedException("Unsupported URL scheme '" + prefix + "'. Only http:// and https:// are allowed.");
                }
            }
        } else {
            if (candidate.startsWith("//")) {
                candidate = "https:" + candidate;
            } else {
                candidate = "https://" + candidate;
            }
        }

        URI uri;
        try {
            uri = new URI(candidate);
        } catch (URISyntaxException ex) {
            throw new SsrfBlockedException("Malformed URL syntax.");
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!ALLOWED_SCHEMES.contains(scheme)) {
            throw new SsrfBlockedException("Only http:// and https:// URLs are supported.");
        }

        // Reject authority confusion if raw userInfo is present when checking SSRF safety,
        // wait: phishing URLs often use `https://bank.com@evil.com`, so we want to DETECT that
        // in UrlAnalyzer rather than crashing — we strip userinfo from the normalized network target!
        String host = uri.getHost();
        if (host == null || host.isEmpty()) {
            // Fallback for hosts with underscores or IDNs that URI.getHost() may return null for
            String authority = uri.getRawAuthority();
            if (authority == null || authority.isEmpty()) {
                throw new SsrfBlockedException("URL is missing a valid hostname.");
            }
            int atIdx = authority.lastIndexOf('@');
            String hostPort = atIdx >= 0 ? authority.substring(atIdx + 1) : authority;
            if (hostPort.startsWith("[")) {
                int endBracket = hostPort.indexOf(']');
                host = endBracket > 0 ? hostPort.substring(1, endBracket) : hostPort;
            } else {
                int pColon = hostPort.lastIndexOf(':');
                host = pColon > 0 ? hostPort.substring(0, pColon) : hostPort;
            }
        }

        // Remove IPv6 brackets if present
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        host = host.toLowerCase(Locale.ROOT);
        // Strip trailing DNS root dot
        while (host.endsWith(".") && host.length() > 1) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new SsrfBlockedException("URL hostname is empty.");
        }

        String asciiHost;
        try {
            asciiHost = java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException ex) {
            throw new SsrfBlockedException("Invalid internationalized domain name.");
        }

        int port = uri.getPort();
        if (port < -1 || port == 0 || port > 65535) {
            throw new SsrfBlockedException("Invalid port number in URL.");
        }
        int effectivePort = port > 0 ? port : (scheme.equals("https") ? 443 : 80);

        boolean ipLiteral = isIpLiteral(asciiHost);
        if (!ipLiteral) {
            checkBlockedHostname(asciiHost);
        } else {
            try {
                InetAddress ip = InetAddress.getByName(asciiHost);
                if (isBlockedAddress(ip)) {
                    throw new SsrfBlockedException("Access to private, loopback, link-local, or reserved IP addresses is blocked.");
                }
            } catch (UnknownHostException ex) {
                throw new SsrfBlockedException("Invalid IP address literal.");
            }
        }

        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) path = "/";
        String query = uri.getRawQuery();
        String portSuffix = (port > 0 && !((scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80)))
            ? ":" + port : "";
        String formattedHost = asciiHost.contains(":") ? "[" + asciiHost + "]" : asciiHost;
        String normalizedUrl = scheme + "://" + formattedHost + portSuffix + path + (query != null ? "?" + query : "");

        return new ValidatedUrl(uri, normalizedUrl, scheme, host, asciiHost, effectivePort, ipLiteral);
    }

    /**
     * Resolves DNS for the hostname and ensures EVERY resolved IP is a public routable address.
     * Prevents SSRF via DNS pointing to 127.0.0.1 / 169.254.169.254 / RFC1918 / IPv6 ULA.
     */
    public static List<InetAddress> resolveAndVerifyPublicIps(String asciiHost) throws SsrfBlockedException, UnknownHostException {
        if (!isIpLiteral(asciiHost)) {
            checkBlockedHostname(asciiHost);
        }
        InetAddress[] addresses = InetAddress.getAllByName(asciiHost);
        if (addresses.length == 0) {
            throw new UnknownHostException("No IP addresses resolved for host.");
        }
        List<InetAddress> publicAddresses = new ArrayList<>();
        for (InetAddress addr : addresses) {
            if (isBlockedAddress(addr)) {
                throw new SsrfBlockedException(
                    "Target hostname resolved to a blocked non-public IP address (" + addr.getHostAddress() + ")."
                );
            }
            publicAddresses.add(addr);
        }
        return publicAddresses;
    }

    public static void checkBlockedHostname(String asciiHost) throws SsrfBlockedException {
        if (asciiHost.equals("localhost") || asciiHost.equals("metadata.google.internal") || asciiHost.equals("metadata")) {
            throw new SsrfBlockedException("Local or internal hostnames are blocked for security.");
        }
        for (String suffix : BLOCKED_SUFFIXES) {
            if (asciiHost.endsWith(suffix)) {
                throw new SsrfBlockedException("Internal or non-public domain suffix '" + suffix + "' is blocked.");
            }
        }
        if (!asciiHost.contains(".")) {
            throw new SsrfBlockedException("Single-label hostnames are not allowed.");
        }
        // Block decimal/octal/hex obfuscated IPv4 tricks like http://2130706433 or http://0x7f000001
        if (asciiHost.matches("^\\d+$") || asciiHost.matches("^0x[0-9a-f]+$")) {
            throw new SsrfBlockedException("Obfuscated numeric IP addresses are blocked.");
        }
    }

    public static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        // IPv6 literal
        if (host.contains(":")) return true;
        // Dotted-quad IPv4 literal
        if (host.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) return true;
        // Partial/octal/hex IPv4 forms
        if (host.matches("^(?:0x[0-9a-f]+|0[0-7]*|\\d+)(?:\\.(?:0x[0-9a-f]+|0[0-7]*|\\d+)){1,3}$")) return true;
        return false;
    }

    /**
     * Returns true if the address is non-public (loopback, RFC1918, link-local, metadata,
     * multicast, CGNAT, documentation range, unspecified, IPv6 ULA, or IPv4-mapped private).
     */
    public static boolean isBlockedAddress(InetAddress addr) {
        if (addr == null) return true;
        if (addr.isAnyLocalAddress()
            || addr.isLoopbackAddress()
            || addr.isLinkLocalAddress()
            || addr.isSiteLocalAddress()
            || addr.isMulticastAddress()) {
            return true;
        }

        byte[] raw = addr.getAddress();
        if (addr instanceof Inet4Address && raw.length == 4) {
            return isBlockedIpv4(raw[0] & 0xFF, raw[1] & 0xFF, raw[2] & 0xFF, raw[3] & 0xFF);
        }
        if (addr instanceof Inet6Address && raw.length == 16) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // Unique Local Address fc00::/7
            if ((b0 & 0xFE) == 0xFC) return true;
            // Documentation 2001:db8::/32
            if (b0 == 0x20 && b1 == 0x01 && (raw[2] & 0xFF) == 0x0D && (raw[3] & 0xFF) == 0xB8) return true;
            // Discard-only 0100::/64
            if (b0 == 0x01 && b1 == 0x00) return true;
            // IPv4-mapped ::ffff:a.b.c.d
            boolean isV4Mapped = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) { isV4Mapped = false; break; }
            }
            if (isV4Mapped && (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                return isBlockedIpv4(raw[12] & 0xFF, raw[13] & 0xFF, raw[14] & 0xFF, raw[15] & 0xFF);
            }
            // NAT64 64:ff9b::/96
            if (b0 == 0x00 && b1 == 0x64 && (raw[2] & 0xFF) == 0xFF && (raw[3] & 0xFF) == 0x9B) {
                return isBlockedIpv4(raw[12] & 0xFF, raw[13] & 0xFF, raw[14] & 0xFF, raw[15] & 0xFF);
            }
            // 6to4 2002::/16 embedding an IPv4 address
            if (b0 == 0x20 && b1 == 0x02) {
                return isBlockedIpv4(raw[2] & 0xFF, raw[3] & 0xFF, raw[4] & 0xFF, raw[5] & 0xFF);
            }
            // Teredo 2001:0000::/32
            if (b0 == 0x20 && b1 == 0x01 && raw[2] == 0x00 && raw[3] == 0x00) return true;
        }
        return false;
    }

    private static boolean isBlockedIpv4(int a, int b, int c, int d) {
        if (a == 0) return true;                          // 0.0.0.0/8
        if (a == 10) return true;                         // 10.0.0.0/8
        if (a == 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
        if (a == 127) return true;                        // 127.0.0.0/8 loopback
        if (a == 169 && b == 254) return true;            // 169.254.0.0/16 link-local / cloud metadata
        if (a == 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12
        if (a == 192 && b == 0 && c == 0) return true;    // 192.0.0.0/24 IETF protocol
        if (a == 192 && b == 0 && c == 2) return true;    // 192.0.2.0/24 TEST-NET-1
        if (a == 192 && b == 168) return true;            // 192.168.0.0/16
        if (a == 198 && (b == 18 || b == 19)) return true;// 198.18.0.0/15 benchmarking
        if (a == 198 && b == 51 && c == 100) return true; // 198.51.100.0/24 TEST-NET-2
        if (a == 203 && b == 0 && c == 113) return true;  // 203.0.113.0/24 TEST-NET-3
        if (a >= 224) return true;                        // Multicast & Reserved (224.0.0.0+)
        return false;
    }

    /**
     * Checks whether a redirect URL returned by a trusted registry (e.g., RDAP bootstrap)
     * is HTTPS and resolves exclusively to public IPs before following it.
     */
    public static void verifySafeRedirectTarget(URI target) throws SsrfBlockedException, UnknownHostException {
        if (target == null) {
            throw new SsrfBlockedException("Redirect target is empty.");
        }
        String scheme = target.getScheme() == null ? "" : target.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme)) {
            throw new SsrfBlockedException("Refusing non-HTTPS redirect target.");
        }
        String host = target.getHost();
        if (host == null || host.isEmpty()) {
            throw new SsrfBlockedException("Redirect target missing hostname.");
        }
        resolveAndVerifyPublicIps(host.toLowerCase(Locale.ROOT));
    }
}
