// ScamSense shared frontend utilities & safe API client.
// Reused across every page in the multi-page application.
// Uses DOM-safe rendering (textContent) and zero hardcoded/mock results.

(function () {
  function resolveApiBase() {
    if (window.SCAMSENSE_API_BASE) {
      return String(window.SCAMSENSE_API_BASE).replace(/\/+$/, "");
    }
    const { protocol, hostname, port, origin } = window.location;
    if (protocol === "http:" || protocol === "https:") {
      // If served from a separate local dev server (e.g. Live Server :5500 or Vite/React :3000),
      // point API requests to the Java backend on port 8080 using the SAME hostname so CORS matches.
      const isLocalHost = hostname === "localhost" || hostname === "127.0.0.1";
      if (isLocalHost && port && port !== "8080") {
        return `http://${hostname}:8080`;
      }
      return origin;
    }
    // Fallback when opened from file:// (recommend serving over HTTP instead).
    return "http://localhost:8080";
  }

  const API_BASE = resolveApiBase();

  /**
   * Safe fetch wrapper that never throws raw "Unexpected end of JSON input".
   * - Handles 204/205 empty responses gracefully.
   * - Reads body text once and parses JSON safely.
   * - Reports clear human-readable errors for network failures, non-JSON responses,
   *   wrong server port (HTML 404/405), rate limits, SSRF blocks, and CORS failures.
   */
  async function apiFetch(path, options = {}) {
    const url = path.startsWith("http") ? path : `${API_BASE}${path}`;
    const method = (options.method || "GET").toUpperCase();
    const fetchOpts = { ...options, method };

    let res;
    try {
      res = await fetch(url, fetchOpts);
    } catch (networkErr) {
      const hint =
        window.location.protocol === "file:"
          ? " Open ScamSense via http://localhost:8080 instead of file://."
          : ` Make sure the ScamSense Java backend is running on ${API_BASE}.`;
      throw new Error(`Unable to reach backend API (${method} ${path}).${hint}`);
    }

    // Legitimate empty responses (e.g. 204 No Content, 205 Reset Content, HEAD)
    if (res.status === 204 || res.status === 205 || method === "HEAD") {
      if (!res.ok) {
        throw new Error(`Request failed with HTTP ${res.status}.`);
      }
      return null;
    }

    let rawText = "";
    try {
      rawText = await res.text();
    } catch (readErr) {
      throw new Error(`Could not read response from ${path} (HTTP ${res.status}).`);
    }

    const trimmed = rawText.trim();
    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    let data = null;
    let parsedJson = false;

    if (trimmed.length > 0) {
      try {
        data = JSON.parse(trimmed);
        parsedJson = true;
      } catch (parseErr) {
        // Non-JSON payload (e.g. HTML 404/405 from a static server or proxy error page)
        if (!res.ok) {
          throw new Error(
            `Server returned HTTP ${res.status} with a non-JSON response for ${path}. ` +
            `Confirm requests are hitting the Java backend at ${API_BASE}.`
          );
        }
        throw new Error(
          `Expected JSON from ${path} (HTTP ${res.status}, content-type: ${contentType || "unknown"}), ` +
          "but received invalid JSON."
        );
      }
    }

    if (!res.ok) {
      const serverMsg = parsedJson && data && data.error ? String(data.error) : "";
      if (serverMsg) {
        const err = new Error(serverMsg);
        err.status = res.status;
        err.data = data;
        throw err;
      }
      if (res.status === 429) {
        throw new Error("Too many requests. Please wait a moment and try again.");
      }
      if (res.status === 403) {
        throw new Error("Request blocked by server policy (HTTP 403). Check CORS origin configuration.");
      }
      if (res.status === 404) {
        throw new Error(`Endpoint not found (${path}, HTTP 404).`);
      }
      if (res.status === 405) {
        throw new Error(`HTTP method ${method} is not allowed for ${path} (HTTP 405).`);
      }
      throw new Error(`Request to ${path} failed with HTTP ${res.status} (empty response body).`);
    }

    // Successful HTTP 2xx with unexpectedly empty body
    if (!parsedJson && trimmed.length === 0) {
      return {};
    }

    return data;
  }

  async function initCommonLayout() {
    highlightActiveNav();
    initMobileNav();
    return checkHealth();
  }

  function highlightActiveNav() {
    const path = (window.location.pathname || "/").toLowerCase();
    let current = "home";
    if (path.includes("message-analyzer")) current = "message-analyzer";
    else if (path.includes("url-scanner")) current = "url-scanner";
    else if (path.includes("history")) current = "history";
    else if (path.includes("dataset")) current = "dataset";
    else if (path.includes("comparison")) current = "comparison";
    else if (path.includes("about")) current = "about";

    document.querySelectorAll("[data-nav]").forEach((link) => {
      const isActive = link.dataset.nav === current;
      link.classList.toggle("active", isActive);
      if (isActive) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
  }

  function initMobileNav() {
    const toggle = document.getElementById("navToggle");
    const nav = document.getElementById("primaryNav");
    if (!toggle || !nav) return;
    toggle.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }

  async function checkHealth() {
    const pill = document.getElementById("serverStatus");
    const text = document.getElementById("serverStatusText");
    try {
      const data = await apiFetch("/api/health");
      if (pill && text) {
        pill.className = "status-pill status-online";
        const count = Number(data.datasetSize || 0).toLocaleString();
        text.textContent = `Online · ${count} patterns`;
      }
      updateIntegrationStrip(data);
      return data;
    } catch (err) {
      if (pill && text) {
        pill.className = "status-pill status-offline";
        text.textContent = "Backend offline";
        pill.title = err.message;
      }
      return null;
    }
  }

  function updateIntegrationStrip(healthData) {
    if (!healthData) return;
    const intl = healthData.integrations || {};
    const ih = healthData.integrationHealth || {};

    setHealthPill("intBadgeGsb", "Google Safe Browsing", ih.googleSafeBrowsing,
      `Google Safe Browsing ${intl.googleSafeBrowsingVersion || "v5"} (non-commercial use)`);
    setHealthPill("intBadgeVt", "VirusTotal", ih.virusTotal,
      "VirusTotal API v3 (free tier: 4 req/min, 500 req/day)");
    setHealthPill("intBadgeUrlhaus", "URLhaus", ih.urlhaus, "URLhaus (abuse.ch) API");
    setHealthPill("intBadgePt", "PhishTank", ih.phishTank, "PhishTank API");

    setSourcePill("intBadgeDns", "DNS", Boolean(intl.dnsLookup), "DNS-over-HTTPS Lookup");
    setSourcePill("intBadgeRdap", "RDAP", Boolean(intl.rdapLookup), "IANA RDAP Domain Age");
    setSourcePill("intBadgeTls", "TLS", Boolean(intl.tlsInspection), "Passive TLS Certificate Check");
    setSourcePill("intBadgeMl", `NLP/ML (${healthData.mlTrainingDocs || 0})`, Boolean(healthData.mlTrained), "Multinomial Naive Bayes Classifier");
    setSourcePill("intBadgeDb", `DB: ${(healthData.storageEngine || "local").toUpperCase()}`, true, "Persistent Analysis Store");
  }

  function setHealthPill(id, label, stateObj, fallbackTooltip) {
    const el = document.getElementById(id);
    if (!el) return;
    const state = stateObj && stateObj.state ? String(stateObj.state).toUpperCase() : "OFF";
    const ver = stateObj && stateObj.apiVersion ? ` (${stateObj.apiVersion})` : "";
    const msg = stateObj && stateObj.message ? stateObj.message : fallbackTooltip;
    const checked = stateObj && stateObj.checkedAt ? ` · Checked: ${formatShortTime(stateObj.checkedAt)}` : "";

    if (state === "ON") {
      el.textContent = `${label}: ON`;
      el.className = "source-pill active";
    } else if (state === "RATE_LIMITED") {
      el.textContent = `${label}: RATE LIMITED`;
      el.className = "source-pill rate-limited";
    } else if (state === "ERROR") {
      el.textContent = `${label}: ERROR`;
      el.className = "source-pill error";
    } else if (state === "CONFIGURED") {
      el.textContent = `${label}: CONFIGURED`;
      el.className = "source-pill";
    } else {
      el.textContent = `${label}: OFF`;
      el.className = "source-pill unconfigured";
    }
    el.title = `${label}${ver} — ${state}: ${msg}${checked}`;
  }

  function setSourcePill(id, label, enabled, tooltip) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = enabled ? `${label} ✓` : `${label} (off)`;
    el.className = `source-pill ${enabled ? "active" : "unconfigured"}`;
    el.title = `${tooltip}: ${enabled ? "Enabled / Active" : "Disabled"}`;
  }

  function renderRiskAssessment(assessment, targetLabel) {
    const riskSection = document.getElementById("riskSection");
    if (!riskSection || !assessment) return;
    riskSection.classList.remove("hidden");

    const riskTargetBadge = document.getElementById("riskTargetBadge");
    const riskTimestamp = document.getElementById("riskTimestamp");
    const riskGauge = document.getElementById("riskGauge");
    const riskScoreValue = document.getElementById("riskScoreValue");
    const riskClassBadge = document.getElementById("riskClassBadge");
    const riskConfidenceText = document.getElementById("riskConfidenceText");
    const riskHeadline = document.getElementById("riskHeadline");
    const riskReasonsList = document.getElementById("riskReasonsList");
    const riskSourcesRow = document.getElementById("riskSourcesRow");
    const riskLimitations = document.getElementById("riskLimitations");
    const indicatorsContainer = document.getElementById("indicatorsContainer");
    const indicatorsList = document.getElementById("indicatorsList");

    if (riskTargetBadge) riskTargetBadge.textContent = targetLabel;
    if (riskTimestamp) riskTimestamp.textContent = `Analyzed at ${assessment.timestamp || new Date().toISOString()}`;

    const cls = assessment.classification || "Inconclusive";
    const score = Number(assessment.riskScore || 0);
    if (riskScoreValue) riskScoreValue.textContent = String(score);
    if (riskGauge) riskGauge.className = `risk-gauge cls-${cls.toLowerCase()}`;
    if (riskClassBadge) {
      riskClassBadge.className = `badge ${badgeClassForVerdict(cls)}`;
      riskClassBadge.textContent = cls;
    }
    if (riskConfidenceText) riskConfidenceText.textContent = `Confidence: ${assessment.confidence || "Low"}`;

    const headlines = {
      Malicious: "High Risk — Strong malicious or scam indicators detected.",
      Suspicious: "Caution — Suspicious indicators require independent verification.",
      Safe: "Low Observed Risk — Multiple verified signals found no threats.",
      Inconclusive: "Inconclusive — Insufficient evidence to confirm whether this is safe.",
    };
    if (riskHeadline) riskHeadline.textContent = headlines[cls] || cls;

    if (riskReasonsList) {
      riskReasonsList.innerHTML = "";
      (Array.isArray(assessment.reasons) ? assessment.reasons : []).forEach((r) => {
        const li = document.createElement("li");
        li.textContent = r;
        riskReasonsList.appendChild(li);
      });
    }

    if (riskSourcesRow) {
      riskSourcesRow.innerHTML = "";
      (Array.isArray(assessment.sourcesConsulted) ? assessment.sourcesConsulted : []).forEach((s) => {
        riskSourcesRow.appendChild(makeBadge(s, "badge-neutral"));
      });
    }

    if (riskLimitations) riskLimitations.textContent = assessment.limitations || "";

    if (indicatorsContainer && indicatorsList) {
      const indicators = Array.isArray(assessment.indicators) ? assessment.indicators : [];
      if (indicators.length > 0) {
        indicatorsContainer.classList.remove("hidden");
        indicatorsList.innerHTML = "";
        indicators.forEach((ind) => {
          const card = document.createElement("div");
          card.className = `indicator-item sev-${ind.severity || "info"}`;
          const head = document.createElement("div");
          head.className = "indicator-head";
          const title = document.createElement("span");
          title.className = "indicator-title";
          title.textContent = ind.title;
          const meta = document.createElement("div");
          meta.className = "match-badges";
          meta.appendChild(makeBadge((ind.severity || "info").toUpperCase(), badgeClassForSeverity(ind.severity)));
          meta.appendChild(makeBadge(`${ind.weight >= 0 ? "+" : ""}${ind.weight} pts`, "badge-neutral"));
          meta.appendChild(makeBadge(ind.source || "ScamSense", "badge-cyan"));
          head.append(title, meta);
          const detail = document.createElement("p");
          detail.className = "indicator-detail";
          detail.textContent = ind.detail || "";
          card.append(head, detail);
          indicatorsList.appendChild(card);
        });
      } else {
        indicatorsContainer.classList.add("hidden");
      }
    }
  }

  function renderUrlReport(data) {
    const urlResultsSection = document.getElementById("urlResultsSection");
    if (!urlResultsSection || !data) return;
    urlResultsSection.classList.remove("hidden");

    const targetEl = document.getElementById("urlInspectedTarget");
    if (targetEl) targetEl.textContent = data.url || "";

    const tiBody = document.getElementById("tiTableBody");
    if (tiBody) {
      tiBody.innerHTML = "";
      const sources = data.threatIntel && Array.isArray(data.threatIntel.sources) ? data.threatIntel.sources : [];
      sources.forEach((s) => {
        const tr = document.createElement("tr");

        const tdName = document.createElement("td");
        const nameStrong = document.createElement("strong");
        nameStrong.textContent = s.source;
        tdName.appendChild(nameStrong);
        if (s.apiVersion) {
          const verSpan = document.createElement("span");
          verSpan.className = "ti-sub-meta mono";
          verSpan.textContent = `API ${s.apiVersion}${s.cached ? " · cached" : ""}`;
          tdName.appendChild(verSpan);
        }

        const tdStatus = document.createElement("td");
        tdStatus.appendChild(makeBadge(s.status, badgeClassForTiStatus(s.status)));
        if (s.analysisStatus && s.analysisStatus !== s.status.toLowerCase()) {
          const aSpan = document.createElement("span");
          aSpan.className = "ti-sub-meta mono";
          aSpan.textContent = `status: ${s.analysisStatus}`;
          tdStatus.appendChild(aSpan);
        }

        const tdVerdict = document.createElement("td");
        tdVerdict.textContent = s.verdict || "UNKNOWN";

        const tdCount = document.createElement("td");
        tdCount.className = "mono";
        if (String(s.source || "").startsWith("VirusTotal") && s.totalEngines > 0) {
          tdCount.textContent = `${s.maliciousCount}/${s.totalEngines} mal`;
          const breakdown = document.createElement("span");
          breakdown.className = "ti-sub-meta";
          breakdown.textContent = `M:${s.maliciousCount} S:${s.suspiciousCount} H:${s.harmlessCount ?? 0} U:${s.undetectedCount ?? 0}`;
          tdCount.appendChild(breakdown);
        } else if (Array.isArray(s.threatTypes) && s.threatTypes.length > 0) {
          tdCount.textContent = `${s.threatTypes.length} match(es)`;
        } else if (s.totalEngines > 0) {
          tdCount.textContent = `${s.maliciousCount}/${s.totalEngines}`;
        } else {
          tdCount.textContent = "—";
        }

        const tdDetail = document.createElement("td");
        const detailTxt = document.createElement("div");
        detailTxt.textContent = s.detail || "";
        tdDetail.appendChild(detailTxt);
        const tags = [
          ...(Array.isArray(s.threatTypes) ? s.threatTypes : []),
          ...(Array.isArray(s.detectionDetails) ? s.detectionDetails.slice(0, 5) : []),
        ];
        if (tags.length > 0) {
          const chips = document.createElement("div");
          chips.className = "ti-chips";
          tags.forEach((tag) => chips.appendChild(makeBadge(tag, s.status === "FLAGGED" ? "badge-danger" : "badge-neutral")));
          tdDetail.appendChild(chips);
        }

        const tdTime = document.createElement("td");
        tdTime.className = "mono";
        tdTime.textContent = s.checkedAt ? formatShortTime(s.checkedAt) : "—";
        if (s.lastAnalysisDate) {
          const lastSpan = document.createElement("span");
          lastSpan.className = "ti-sub-meta";
          lastSpan.textContent = `VT scan: ${formatShortTime(s.lastAnalysisDate)}`;
          tdTime.appendChild(lastSpan);
        }

        const tdLatency = document.createElement("td");
        tdLatency.className = "mono";
        tdLatency.textContent = s.latencyMs > 0 ? `${s.latencyMs} ms` : "—";

        tr.append(tdName, tdStatus, tdVerdict, tdCount, tdDetail, tdTime, tdLatency);
        tiBody.appendChild(tr);
      });
    }

    const rdap = (data.domainIntel && data.domainIntel.rdap) || {};
    const rdapEl = document.getElementById("rdapDetails");
    if (rdapEl) {
      rdapEl.innerHTML = "";
      addKv(rdapEl, "Status", rdap.status || "—");
      addKv(rdapEl, "Domain", rdap.registrableDomain || "—");
      addKv(rdapEl, "Age", rdap.domainAgeDays != null ? `${rdap.domainAgeDays.toLocaleString()} days` : "Unavailable");
      addKv(rdapEl, "Created", rdap.createdAt || "—");
      addKv(rdapEl, "Expires", rdap.expiresAt || "—");
      addKv(rdapEl, "Registrar", rdap.registrar || "—");
      addKv(rdapEl, "Privacy Redacted", rdap.privacyProtected ? "Yes" : "No / Unknown");
      if (rdap.error) addKv(rdapEl, "Note", rdap.error);
    }

    const tls = (data.domainIntel && data.domainIntel.tls) || {};
    const tlsEl = document.getElementById("tlsDetails");
    if (tlsEl) {
      tlsEl.innerHTML = "";
      addKv(tlsEl, "Status", tls.status || "—");
      addKv(tlsEl, "System Trusted", tls.trustedBySystem ? "Yes" : "No");
      addKv(tlsEl, "Hostname Match", tls.hostnameMatches ? "Yes" : "No");
      addKv(tlsEl, "Self-Signed", tls.selfSigned ? "Yes" : "No");
      addKv(tlsEl, "Protocol", tls.protocol || "—");
      addKv(tlsEl, "Issuer", tls.issuer || "—");
      addKv(tlsEl, "Days Remaining", tls.daysRemaining != null ? `${tls.daysRemaining} days` : "—");
      addKv(tlsEl, "Key", tls.keyAlgorithm ? `${tls.keyAlgorithm} (${tls.keySizeBits} bits)` : "—");
      if (tls.error) addKv(tlsEl, "Note", tls.error);
    }

    const dns = (data.domainIntel && data.domainIntel.dns) || {};
    const dnsEl = document.getElementById("dnsDetails");
    if (dnsEl) {
      dnsEl.innerHTML = "";
      addKv(dnsEl, "Status", dns.status || "—");
      addKv(dnsEl, "Resolver", dns.source || "—");
      addKv(dnsEl, "A Records", (dns.a || []).join(", ") || "None");
      addKv(dnsEl, "AAAA Records", (dns.aaaa || []).join(", ") || "None");
      addKv(dnsEl, "MX Records", (dns.mx || []).join(", ") || "None");
      addKv(dnsEl, "NS Records", (dns.ns || []).slice(0, 4).join(", ") || "None");
      addKv(dnsEl, "SPF / DMARC", `${dns.hasSpf ? "SPF ✓" : "No SPF"} · ${dns.hasDmarc ? "DMARC ✓" : "No DMARC"}`);
      if (dns.error) addKv(dnsEl, "Note", dns.error);
    }

    const lex = data.lexical || {};
    const lexEl = document.getElementById("lexicalDetails");
    if (lexEl) {
      lexEl.innerHTML = "";
      addKv(lexEl, "Scheme / Port", `${lex.scheme || "—"} : ${lex.port || "—"}`);
      addKv(lexEl, "Host", lex.asciiHost || "—");
      addKv(lexEl, "TLD", lex.tld ? `.${lex.tld}` : "—");
      addKv(lexEl, "Subdomains", String(lex.subdomainCount ?? 0));
      addKv(lexEl, "Entropy", String(lex.domainEntropy ?? "—"));
      addKv(lexEl, "Shortener / IP / IDN", `${lex.isShortener ? "Shortener" : "No"} · ${lex.ipLiteral ? "IP Literal" : "Domain"} · ${lex.punycode ? "Punycode" : "ASCII"}`);
      addKv(lexEl, "Brand Impersonation", (lex.impersonatedBrands || []).join(", ") || "None detected");
      addKv(lexEl, "Keywords", (lex.suspiciousKeywords || []).join(", ") || "None");
    }
  }

  function addKv(dl, key, val) {
    const row = document.createElement("div");
    row.className = "kv-row";
    const dt = document.createElement("dt");
    dt.textContent = key;
    const dd = document.createElement("dd");
    dd.textContent = val;
    row.append(dt, dd);
    dl.appendChild(row);
  }

  function makeBadge(text, className) {
    const span = document.createElement("span");
    span.className = `badge ${className}`;
    span.textContent = text;
    return span;
  }

  function badgeClassForVerdict(cls) {
    if (cls === "Malicious") return "badge-danger";
    if (cls === "Suspicious") return "badge-warning";
    if (cls === "Safe") return "badge-emerald";
    return "badge-cyan";
  }

  function badgeClassForSeverity(sev) {
    if (sev === "critical" || sev === "high") return "badge-danger";
    if (sev === "medium") return "badge-warning";
    if (sev === "low") return "badge-cyan";
    return "badge-emerald";
  }

  function badgeClassForTiStatus(status) {
    if (status === "FLAGGED") return "badge-danger";
    if (status === "NO_MATCH") return "badge-emerald";
    if (status === "QUEUED" || status === "NOT_FOUND") return "badge-cyan";
    if (status === "RATE_LIMITED" || status === "ERROR") return "badge-warning";
    return "badge-neutral";
  }

  function formatMs(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) return "—";
    return `${num.toFixed(4)} ms`;
  }

  function formatShortTime(iso) {
    if (!iso) return "—";
    return iso.replace("T", " ").replace(/\.\d+Z$/, "Z");
  }

  function truncate(s, max) {
    if (!s) return "";
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function showError(msg, id = "errorBanner") {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function hideError(id = "errorBanner") {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.add("hidden");
    el.textContent = "";
  }

  function setLoading(isLoading, message = "Analyzing…") {
    const el = document.getElementById("loadingIndicator");
    const txt = document.getElementById("loadingText");
    if (el) el.classList.toggle("hidden", !isLoading);
    if (txt) txt.textContent = message;
  }

  window.ScamSense = {
    API_BASE,
    apiFetch,
    initCommonLayout,
    checkHealth,
    renderRiskAssessment,
    renderUrlReport,
    addKv,
    makeBadge,
    badgeClassForVerdict,
    badgeClassForSeverity,
    badgeClassForTiStatus,
    formatMs,
    formatShortTime,
    truncate,
    showError,
    hideError,
    setLoading,
  };
})();
