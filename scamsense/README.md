# ScamSense — Real-World Scam & Threat Detection Platform

ScamSense combines **real-world threat intelligence**, **passive website/domain analysis**, **NLP/ML classification**, **social-engineering signal detection**, and the original **indexed Trie pattern engine** (with live Linear Search benchmarking) inside a hardened Java HTTP server and responsive web interface.

> **Safety & Honesty Note:** ScamSense **never visits suspicious websites or executes page scripts**. When external threat intelligence API keys are not configured or evidence is insufficient, unknown URLs are classified as **`Inconclusive`** — never assumed **`Safe`**.

---

## Key Capabilities

### 1. Real-World URL & Domain Analysis (`POST /api/url/analyze`)
- **Threat Intelligence Integrations** (`ThreatIntelService.java`):
  - **Google Safe Browsing Lookup API v4** (`GOOGLE_SAFE_BROWSING_API_KEY`, free for non-commercial use)
  - **VirusTotal API v3** (`VIRUSTOTAL_API_KEY`, free community tier: 4 req/min, 500 req/day)
  - **URLhaus (abuse.ch) API** (`URLHAUS_AUTH_KEY`, free community Auth-Key from https://auth.abuse.ch/)
  - **PhishTank API** (optional — public new-user registrations are closed; enable only with a legacy `PHISHTANK_API_KEY` or explicit `PHISHTANK_ENABLE_UNAUTHENTICATED=true`, uses required `User-Agent`)
  - Graceful handling of missing keys (`NOT_CONFIGURED`), rate limits (`RATE_LIMITED` / HTTP 429 & 509), network failures (`ERROR`), and in-memory TTL caching.
- **Passive Website & Domain Intelligence** (`DomainIntelService.java`):
  - **DNS Records** (`A`, `AAAA`, `MX`, `NS`, `CNAME`, `SPF`, `DMARC`) via Google DNS-over-HTTPS with system resolver fallback.
  - **Domain Registration Age & Registrar** via official **IANA RDAP bootstrap (RFC 9224)** (`https://data.iana.org/rdap/dns.json`, cached locally for 24 h) querying authoritative registries with SSRF-validated HTTPS redirects.
  - **SSL/TLS Certificate Inspection** via SNI-pinned `SSLSocket` connecting directly to SSRF-validated public IPs (prevents DNS rebinding; sends **zero HTTP bytes**). Inspects truststore validity, hostname/SAN match, self-signed status, expiry, days remaining, TLS protocol, and key size.
- **Lexical & Brand-Impersonation Analysis** (`UrlAnalyzer.java`):
  - Flags `@` authority tricks, IP literals, Punycode/IDN homographs, plain HTTP, non-standard ports, URL shorteners, high-abuse TLDs, deeply nested subdomains, high-entropy labels, dangerous downloads (`.apk`, `.exe`, double extensions), phishing keywords, and leetspeak/lookalike impersonation of major global & Indian brands.

### 2. Real-World Message Detection (`POST /api/scam/analyze`)
- **Multinomial Naive Bayes NLP Classifier** (`ScamClassifier.java`): Trained at startup from `data/ml_training_corpus.json` (183 labeled scam & legitimate documents) using word unigrams, word bigrams, and character 4-grams with Laplace smoothing and feature-contribution explanations.
- **Negation-Aware Signal Analyzer** (`MessageSignalAnalyzer.java`): Detects urgency/threats, authority/brand impersonation, financial fraud/advance-fee/UPI/crypto lures, sensitive credential requests (OTP/PIN/CVV/PAN/Aadhaar/seed phrases), remote-access apps/APKs, secrecy tactics, off-platform redirects, free-email impersonation, and embedded URLs — while avoiding false positives on legitimate bank reminders (e.g., *"Do NOT share your OTP with anyone"*).
- **Preserved Trie Pattern Engine & Benchmark** (`Trie.java`, `LinearSearch.java`, `SearchService.java`): Matches against `data/scam_patterns.json` (10,255 demonstration records across 10 categories) with exact/partial/token/1-edit Levenshtein typo search and live `System.nanoTime()` comparison.

### 3. Explainable Risk Assessment Engine (`RiskAssessmentEngine.java`)
Each analysis returns:
- **Risk score** (`0–100`)
- **Classification**: `Malicious`, `Suspicious`, `Safe`, or `Inconclusive`
- **Confidence level** (`High`, `Medium`, `Low`)
- **Reasons**, structured **detected indicators** (with severity, weight, and source), **sources consulted**, **limitations**, and **UTC timestamp**
- Unknown URLs are **never** labeled `Safe` simply because no threat was found; `Safe` requires corroboration from `>= 2` responding threat intelligence sources, an established domain (`>= 180` days), and a valid trusted TLS certificate.

### 4. Persistent Analysis History (`AnalysisStore.java`)
- Uses **SQLite JDBC (`PreparedStatement`)** automatically when `sqlite-jdbc` is on the classpath, otherwise falls back seamlessly to an **atomic, thread-safe local JSONL store** (`data/analysis_history.jsonl`).
- Automatically redacts OTP/PIN/CVV codes, PAN, Aadhaar, Luhn-valid card numbers, and sensitive URL query parameters before persisting (controlled by `REDACT_SENSITIVE_DATA=true`).
- Stores no unnecessary PII (no client IPs, user agents, cookies, or API keys).

### 5. Security Controls
- API keys loaded strictly from OS env vars or local `.env` (never exposed to frontend or logs).
- `SsrfGuard.java`: blocks `localhost`, private RFC 1918, loopback, link-local / cloud metadata (`169.254.169.254`), CGNAT, multicast, IPv6 ULA, IPv4-mapped private, obfuscated numeric IPs, `.local`/`.internal`, and non-`http(s)` schemes.
- Per-client sliding-window `RateLimiter.java` with `Retry-After` headers.
- Security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`), restricted CORS, directory-traversal protection, safe error handling (no stack traces sent to clients), and DOM-safe rendering (`textContent`, no untrusted `innerHTML`).

---

## Project Structure

```text
scamsense/
├── .env.example                # Environment variable template (copy to .env)
├── .gitignore                  # Ignores .env, DB files, runtime caches, build output
├── README.md
├── backend/
│   ├── AppConfig.java          # Env / .env loader (secrets kept server-side)
│   ├── AppLogger.java          # Secret-redacting structured logger
│   ├── DataRedactor.java       # PII, OTP/card/PAN/Aadhaar, query-secret, API-key redaction
│   ├── SsrfGuard.java          # Strict SSRF URL & IP validation + DNS pinning
│   ├── RateLimiter.java        # Thread-safe sliding-window rate limiter
│   ├── RiskIndicator.java      # Shared explainable indicator model
│   ├── UrlAnalyzer.java        # Lexical, TLD, entropy, brand-impersonation & URL extractor
│   ├── DomainIntelService.java # Passive DNS (DoH), IANA RDAP & SNI-pinned TLS inspector
│   ├── ThreatIntelService.java # Google Safe Browsing, VirusTotal, URLhaus, PhishTank
│   ├── UrlScanService.java     # Orchestrates full SSRF-safe URL analysis pipeline
│   ├── ScamClassifier.java     # Multinomial Naive Bayes NLP/ML model
│   ├── MessageSignalAnalyzer.java # Negation-aware social-engineering signal extractor
│   ├── RiskAssessmentEngine.java  # 0-100 explainable scoring & Inconclusive logic
│   ├── AnalysisStore.java      # SQLite JDBC / atomic JSONL persistence with redaction
│   ├── ScamSenseServer.java    # Hardened REST API + static server
│   ├── SearchService.java      # (Preserved) Trie + Linear Search coordinator
│   ├── Trie.java               # (Preserved) Core Trie index + typo tolerance
│   ├── LinearSearch.java       # (Preserved) Unindexed baseline
│   ├── MessageProcessor.java   # (Preserved) Normalization, tokenization, n-grams
│   ├── PatternMatch.java       # (Preserved) Match dedup & ranking metadata
│   ├── ScamPattern.java        # (Preserved) Pattern data model
│   ├── SearchResult.java       # (Preserved) Search timing wrapper
│   ├── TrieNode.java           # (Preserved) Trie node
│   ├── JsonLoader.java         # Zero-dependency JSON parser/serializer (added parse())
│   ├── Stage1Test.java         # (Preserved) 15/15 Trie/Linear equivalence tests
│   └── Benchmark.java          # (Preserved) Scaling benchmark runner
├── data/
│   ├── scam_patterns.json      # 10,255 demonstration records across 10 categories
│   └── ml_training_corpus.json # 183 labeled scam & legit training examples for Naive Bayes
├── frontend/
│   ├── index.html              # Message & URL scanner, Risk view, History, Compare, Dataset
│   ├── style.css               # Preserved dark cybersecurity theme + new components
│   └── script.js               # Live REST integration, safe DOM rendering
├── tests/
│   ├── evaluation_dataset.json # Held-out evaluation set (separate from training corpus)
│   └── RealWorldTest.java      # Security, redaction, lexical, store, ML eval & live intel tests
└── benchmarks/
    └── benchmark-results.txt
```

---

## REST API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Server status, dataset size, ML training status, storage engine, and boolean integration availability (no keys). |
| `GET` | `/api/config/status` | Safe boolean configuration status and history summary counts. |
| `POST` | `/api/url/analyze` | SSRF-safe URL scan: `{"url": "https://example.com"}`. Returns risk assessment, TI sources, lexical, DNS, RDAP, TLS. |
| `POST` | `/api/scam/analyze` | Message scan: `{"message": "...", "algorithm": "trie"\|"linear", "scanUrls": true}`. Returns existing Trie fields + risk assessment, ML prediction, signals, embedded URL reports. |
| `POST` | `/api/scam/benchmark` | Runs Trie vs. Linear Search live using `System.nanoTime()`. |
| `GET` | `/api/scam/patterns` | Paginated/filtered view of `data/scam_patterns.json`. |
| `GET` | `/api/history` | Paginated history (`?offset=0&limit=25&type=url\|message&classification=...`). |
| `GET` | `/api/history/{id}` | Detailed stored record (redacted input + structured evidence). |
| `DELETE` | `/api/history/{id}` | Delete a single history record. |
| `DELETE` | `/api/history` | Clear all history records. |

---

## Setup & Running Locally

Requires **Java 17+** (verified on Java `24.0.2`).

### 1. Configure Environment Variables (Optional API Keys)

```powershell
Copy-Item .env.example .env
# Edit .env to add your real API keys (Google Safe Browsing, VirusTotal, URLhaus, optional PhishTank)
```

> Never commit `.env` or put API keys in `frontend/`.

### 2. Optional: Enable SQLite Database Mode

By default, ScamSense compiles and runs with **zero external JARs** using atomic local JSONL persistence (`data/analysis_history.jsonl`). To use a real SQLite database (`data/scamsense.db`), place the official `sqlite-jdbc` JAR (from Maven Central: `org.xerial:sqlite-jdbc`) into `backend/lib/` and include it on the classpath:

```powershell
java -cp "backend/out;backend/lib/*" ScamSenseServer
```

### 3. Compile & Start Server

```powershell
cd scamsense
javac -d backend/out backend/*.java
java -cp backend/out ScamSenseServer
```

Open **http://localhost:8080**.

---

## Running Tests & Verification

```powershell
# 1. Existing Trie / Linear equivalence & dedup tests
java -cp backend/out Stage1Test

# 2. Compile & run v2 security, redaction, rate limiter, lexical, store, held-out ML eval & live domain intel tests
javac -cp backend/out -d tests/out tests/RealWorldTest.java
java -cp "backend/out;tests/out" RealWorldTest

# 3. Optional frontend JS syntax check (Node.js)
node --check frontend/script.js
```

---

## Measured Verification Results (Java `24.0.2`, 2026-12-20)

- **`Stage1Test`**: **15/15** Trie/Linear equivalence + duplicate-removal tests passed.
- **`RealWorldTest`**: **50/50 assertions passed, 0 failed**:
  - **SSRF Guard**: 16/16 blocked targets rejected; `https://example.com/test` allowed.
  - **Data Redaction**: OTP, PAN, Aadhaar, Luhn-valid card, query secrets, and registered API keys redacted.
  - **Rate Limiter**: Sliding-window limit, `Retry-After`, client isolation, and recovery verified.
  - **URL Lexical Analyzer**: Detected `paypa1` lookalike, `.apk`, `@` authority trick, and extracted embedded URLs; official `paypal.com` and `sbi.co.in` not flagged.
  - **Inconclusive Invariant**: URL with unconfigured TI APIs classified `Inconclusive` (not `Safe`); corroborated mock-free unit test with 2 clean TI sources + old domain + valid TLS classified `Safe`.
  - **AnalysisStore CRUD**: Passed save, redaction, list/filter, get, delete (`jsonl` mode tested; SQLite JDBC code path compiles cleanly against `java.sql`, not runtime-tested without `sqlite-jdbc` JAR on disk).
  - **Held-Out Message Evaluation** (`tests/evaluation_dataset.json`, **30 unseen samples**: 15 scam, 15 legit — strictly separate from the 183-document training corpus):
    - Scam → Flagged (`TP`): **15**, Inconclusive: **0**, Missed (`FN`): **0**
    - Legit → Safe (`TN`): **14**, Inconclusive: **1**, Flagged (`FP`): **0**
    - Measured on this small 30-sample set: Precision `100.00%`, Recall `100.00%`, F1 `100.00%`, False Positive Rate `0.00%`. **Limitation:** 30 samples is a sanity-check evaluation, *not* a statistically representative claim of real-world accuracy.
  - **Live Passive Domain Intel (`example.com`)**:
    - Google DNS-over-HTTPS: `OK` (`104.20.23.154`, `172.66.147.243`)
    - IANA RDAP (`rdap.verisign.com`): `OK` (`created=1995-08-14T04:00:00Z`, `ageDays=11450`)
    - Passive SNI-pinned TLS Handshake: `OK` (`trusted=true`, `TLSv1.3`, `daysLeft=64`)
- **Live HTTP E2E Suite** (isolated temp history on ephemeral port): **14/14 checks passed** including security headers (`CSP`, `nosniff`, `DENY`, `no-referrer`), directory traversal block (`/../../.env` → `404`), SSRF block (`400`), OTP redaction in stored history, invalid JSON safe `400`, existing `/api/scam/patterns` and `/api/scam/benchmark` endpoints.
- **External Threat Intel API Verification Status**:
  - No API keys were present in this environment, so **Google Safe Browsing v4**, **VirusTotal v3**, **URLhaus**, and **PhishTank** HTTP clients were compiled and verified to report `NOT_CONFIGURED` cleanly without fabricating results. Live end-to-end API responses should be verified once real keys are added to `.env`.
- **Frontend JS syntax**: `node --check frontend/script.js` passed.
