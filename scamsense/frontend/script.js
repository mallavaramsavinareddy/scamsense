// ScamSense frontend client v2.
// Connects directly to the Java HttpServer REST API.
// Zero hardcoded results, zero exposed API keys, safe DOM rendering (no untrusted innerHTML).

const API_BASE =
  window.location.protocol === "http:" || window.location.protocol === "https:"
    ? window.location.origin
    : "http://localhost:8080";

const DEFAULT_SAMPLE_MESSAGE =
  "Dear customer, your bank account will be blocked. Update your KYC immediately using this link.";

const MATCH_TYPE_LABELS = {
  exact_phrase: "Exact Phrase",
  partial_phrase: "Partial Phrase",
  token_match: "Token Match",
  typo_match: "Typo Match",
  none: "No Match",
};

// DOM references — header & tabs
const serverStatusEl = document.getElementById("serverStatus");
const serverStatusTextEl = document.getElementById("serverStatusText");
const tabMessage = document.getElementById("tabMessage");
const tabUrl = document.getElementById("tabUrl");
const panelMessage = document.getElementById("panelMessage");
const panelUrl = document.getElementById("panelUrl");

// DOM references — integration strip
const intBadges = {
  gsb: document.getElementById("intBadgeGsb"),
  vt: document.getElementById("intBadgeVt"),
  urlhaus: document.getElementById("intBadgeUrlhaus"),
  pt: document.getElementById("intBadgePt"),
  dns: document.getElementById("intBadgeDns"),
  rdap: document.getElementById("intBadgeRdap"),
  tls: document.getElementById("intBadgeTls"),
  ml: document.getElementById("intBadgeMl"),
  db: document.getElementById("intBadgeDb"),
};

// DOM references — message analyzer
const messageInput = document.getElementById("messageInput");
const inputCounter = document.getElementById("inputCounter");
const algorithmSelect = document.getElementById("algorithmSelect");
const scanEmbeddedUrlsToggle = document.getElementById("scanEmbeddedUrlsToggle");
const analyzeBtn = document.getElementById("analyzeBtn");
const clearBtn = document.getElementById("clearBtn");
const exampleChips = document.getElementById("exampleChips");

// DOM references — URL scanner
const urlInput = document.getElementById("urlInput");
const scanUrlBtn = document.getElementById("scanUrlBtn");
const clearUrlBtn = document.getElementById("clearUrlBtn");
const urlExampleChips = document.getElementById("urlExampleChips");

// Loading & errors
const loadingIndicator = document.getElementById("loadingIndicator");
const loadingText = document.getElementById("loadingText");
const errorBanner = document.getElementById("errorBanner");

// Risk assessment section
const riskSection = document.getElementById("riskSection");
const riskTimestamp = document.getElementById("riskTimestamp");
const riskTargetBadge = document.getElementById("riskTargetBadge");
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

// URL results section
const urlResultsSection = document.getElementById("urlResultsSection");
const urlInspectedTarget = document.getElementById("urlInspectedTarget");
const tiTableBody = document.getElementById("tiTableBody");
const rdapDetails = document.getElementById("rdapDetails");
const tlsDetails = document.getElementById("tlsDetails");
const dnsDetails = document.getElementById("dnsDetails");
const lexicalDetails = document.getElementById("lexicalDetails");

// Message details section
const resultsSection = document.getElementById("resultsSection");
const resultsAlgoTag = document.getElementById("resultsAlgoTag");
const mlSignalsGrid = document.getElementById("mlSignalsGrid");
const mlProbValue = document.getElementById("mlProbValue");
const mlProbBar = document.getElementById("mlProbBar");
const mlDetails = document.getElementById("mlDetails");
const mlFeaturesWrap = document.getElementById("mlFeaturesWrap");
const signalDetails = document.getElementById("signalDetails");
const embeddedUrlsWrap = document.getElementById("embeddedUrlsWrap");
const statusBanner = document.getElementById("statusBanner");
const metricAlgorithm = document.getElementById("metricAlgorithm");
const metricTime = document.getElementById("metricTime");
const metricCount = document.getElementById("metricCount");
const metricMatchType = document.getElementById("metricMatchType");
const metricPhrases = document.getElementById("metricPhrases");
const matchesList = document.getElementById("matchesList");

// History section
const historySummary = document.getElementById("historySummary");
const historyTypeFilter = document.getElementById("historyTypeFilter");
const historyClassFilter = document.getElementById("historyClassFilter");
const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
const historyStatsRow = document.getElementById("historyStatsRow");
const historyEmpty = document.getElementById("historyEmpty");
const historyTableWrap = document.getElementById("historyTableWrap");
const historyTableBody = document.getElementById("historyTableBody");

// Modal
const detailModal = document.getElementById("detailModal");
const detailModalBackdrop = document.getElementById("detailModalBackdrop");
const closeModalBtn = document.getElementById("closeModalBtn");
const detailModalBody = document.getElementById("detailModalBody");

// Comparison section
const compareViewSelect = document.getElementById("compareViewSelect");
const benchmarkBtn = document.getElementById("benchmarkBtn");
const comparisonPlaceholder = document.getElementById("comparisonPlaceholder");
const comparisonResults = document.getElementById("comparisonResults");
const trieStatBox = document.getElementById("trieStatBox");
const linearStatBox = document.getElementById("linearStatBox");
const benchTrieTime = document.getElementById("benchTrieTime");
const benchTrieMeta = document.getElementById("benchTrieMeta");
const benchLinearTime = document.getElementById("benchLinearTime");
const benchLinearMeta = document.getElementById("benchLinearMeta");
const benchSpeedup = document.getElementById("benchSpeedup");
const benchEquivBadge = document.getElementById("benchEquivBadge");
const benchFormulaMeta = document.getElementById("benchFormulaMeta");
const trieBar = document.getElementById("trieBar");
const linearBar = document.getElementById("linearBar");
const trieBarValue = document.getElementById("trieBarValue");
const linearBarValue = document.getElementById("linearBarValue");
const benchNote = document.getElementById("benchNote");

// Dataset section
const categoryFilter = document.getElementById("categoryFilter");
const patternFilterInput = document.getElementById("patternFilterInput");
const datasetSummary = document.getElementById("datasetSummary");
const datasetGrid = document.getElementById("datasetGrid");
const datasetPagination = document.getElementById("datasetPagination");
const loadMoreBtn = document.getElementById("loadMoreBtn");

const PAGE_SIZE = 48;
let datasetOffset = 0;
let datasetTotalFiltered = 0;
let datasetTotalSize = 0;
let categoriesLoaded = false;
let filterTimer = null;
let loadedPatterns = [];

// ------------------------- INITIALIZATION -------------------------

function init() {
  updateCounter();
  checkHealth();
  loadPatterns();
  loadHistory();

  tabMessage.addEventListener("click", () => switchTab("message"));
  tabUrl.addEventListener("click", () => switchTab("url"));

  messageInput.addEventListener("input", updateCounter);
  analyzeBtn.addEventListener("click", handleAnalyzeMessage);
  clearBtn.addEventListener("click", handleClearMessage);

  scanUrlBtn.addEventListener("click", handleScanUrl);
  clearUrlBtn.addEventListener("click", handleClearUrl);
  urlInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      handleScanUrl();
    }
  });

  benchmarkBtn.addEventListener("click", () => runBenchmark(getActiveMessage()));
  compareViewSelect.addEventListener("change", updateComparisonHighlight);
  categoryFilter.addEventListener("change", () => loadPatterns(true));
  patternFilterInput.addEventListener("input", () => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => loadPatterns(true), 200);
  });
  loadMoreBtn.addEventListener("click", () => loadPatterns(false));

  historyTypeFilter.addEventListener("change", loadHistory);
  historyClassFilter.addEventListener("change", loadHistory);
  refreshHistoryBtn.addEventListener("click", loadHistory);
  clearHistoryBtn.addEventListener("click", handleClearHistory);

  closeModalBtn.addEventListener("click", closeModal);
  detailModalBackdrop.addEventListener("click", closeModal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  exampleChips.addEventListener("click", (event) => {
    const chip = event.target.closest(".chip");
    if (!chip) return;
    messageInput.value = chip.dataset.example || "";
    updateCounter();
    handleAnalyzeMessage();
  });

  urlExampleChips.addEventListener("click", (event) => {
    const chip = event.target.closest(".chip");
    if (!chip) return;
    urlInput.value = chip.dataset.url || "";
    handleScanUrl();
  });

  messageInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      handleAnalyzeMessage();
    }
  });

  updateComparisonHighlight();
}

function switchTab(mode) {
  const isMsg = mode === "message";
  tabMessage.classList.toggle("active", isMsg);
  tabMessage.setAttribute("aria-selected", String(isMsg));
  tabUrl.classList.toggle("active", !isMsg);
  tabUrl.setAttribute("aria-selected", String(!isMsg));
  panelMessage.classList.toggle("hidden", !isMsg);
  panelUrl.classList.toggle("hidden", isMsg);
  hideError();
}

function updateCounter() {
  const text = messageInput.value;
  const trimmed = text.trim();
  const words = trimmed ? trimmed.split(/\s+/).length : 0;
  inputCounter.textContent = `${words} words · ${text.length} chars`;
}

function getActiveMessage() {
  const text = messageInput.value.trim();
  return text || DEFAULT_SAMPLE_MESSAGE;
}

// ------------------------- API CALLS -------------------------

async function checkHealth() {
  try {
    const res = await fetch(`${API_BASE}/api/health`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    serverStatusEl.className = "status-pill status-online";
    serverStatusTextEl.textContent = `Online · ${data.datasetSize.toLocaleString()} patterns`;

    const intl = data.integrations || {};
    setSourcePill(intBadges.gsb, "GSB", Boolean(intl.googleSafeBrowsing), "Google Safe Browsing API v4");
    setSourcePill(intBadges.vt, "VirusTotal", Boolean(intl.virusTotal), "VirusTotal API v3");
    setSourcePill(intBadges.urlhaus, "URLhaus", Boolean(intl.urlhaus), "URLhaus (abuse.ch) API");
    setSourcePill(intBadges.pt, "PhishTank", Boolean(intl.phishTank), "PhishTank API");
    setSourcePill(intBadges.dns, "DNS", Boolean(intl.dnsLookup), "DNS-over-HTTPS Lookup");
    setSourcePill(intBadges.rdap, "RDAP", Boolean(intl.rdapLookup), "IANA RDAP Domain Age");
    setSourcePill(intBadges.tls, "TLS", Boolean(intl.tlsInspection), "Passive TLS Certificate Check");
    setSourcePill(intBadges.ml, `NLP/ML (${data.mlTrainingDocs || 0})`, Boolean(data.mlTrained), "Multinomial Naive Bayes Classifier");
    setSourcePill(intBadges.db, `DB: ${(data.storageEngine || "local").toUpperCase()}`, true, "Persistent Analysis Store");
  } catch (err) {
    serverStatusEl.className = "status-pill status-offline";
    serverStatusTextEl.textContent = "Backend offline";
  }
}

function setSourcePill(el, label, enabled, tooltip) {
  if (!el) return;
  el.textContent = enabled ? `${label} ✓` : `${label} (off)`;
  el.className = `source-pill ${enabled ? "active" : "unconfigured"}`;
  el.title = `${tooltip}: ${enabled ? "Configured / Active" : "Not configured (add API key in .env)"}`;
}

async function handleAnalyzeMessage() {
  const message = messageInput.value;
  const algorithm = algorithmSelect.value;
  const scanUrls = scanEmbeddedUrlsToggle.checked;

  hideError();
  if (!message.trim()) {
    showError("Please enter a suspicious message or phrase before analyzing.");
    return;
  }

  setLoading(true, "Running Trie, NLP/ML, signal analysis, and embedded link checks…");
  urlResultsSection.classList.add("hidden");
  try {
    const res = await fetch(`${API_BASE}/api/scam/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, algorithm, scanUrls }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Request failed (HTTP ${res.status})`);
    }
    if (data.assessment) renderRiskAssessment(data.assessment, "Message Scan");
    renderAnalysisResults(data);
    riskSection.scrollIntoView({ behavior: "smooth", block: "start" });

    compareViewSelect.value = algorithm;
    updateComparisonHighlight();
    runBenchmark(message, true);
    loadHistory();
  } catch (err) {
    showError(`Could not analyze message: ${err.message}.`);
  } finally {
    setLoading(false);
  }
}

async function handleScanUrl() {
  const url = urlInput.value.trim();
  hideError();
  if (!url) {
    showError("Please enter a URL or domain name to scan.");
    return;
  }

  setLoading(true, "Performing SSRF-safe lexical, DNS, RDAP, TLS, and threat intel checks…");
  resultsSection.classList.add("hidden");
  try {
    const res = await fetch(`${API_BASE}/api/url/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `URL scan failed (HTTP ${res.status})`);
    }
    if (data.assessment) renderRiskAssessment(data.assessment, "URL / Domain Scan");
    renderUrlReport(data);
    riskSection.scrollIntoView({ behavior: "smooth", block: "start" });
    loadHistory();
  } catch (err) {
    showError(err.message);
  } finally {
    setLoading(false);
  }
}

async function loadHistory() {
  const type = historyTypeFilter.value;
  const cls = historyClassFilter.value;
  const params = new URLSearchParams({ limit: "25", offset: "0" });
  if (type) params.set("type", type);
  if (cls) params.set("classification", cls);

  try {
    const res = await fetch(`${API_BASE}/api/history?${params.toString()}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    renderHistory(data);
  } catch (err) {
    historySummary.textContent = "Unable to load analysis history.";
  }
}

async function openHistoryDetail(id) {
  try {
    const res = await fetch(`${API_BASE}/api/history/${encodeURIComponent(id)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rec = await res.json();
    detailModalBody.innerHTML = "";

    const headerGrid = document.createElement("dl");
    headerGrid.className = "kv-list";
    addKv(headerGrid, "Classification", rec.classification);
    addKv(headerGrid, "Risk Score", `${rec.riskScore} / 100 (${rec.confidence} confidence)`);
    addKv(headerGrid, "Type", rec.targetType);
    addKv(headerGrid, "Timestamp", rec.createdAt);
    addKv(headerGrid, "Submitted (Redacted)", rec.submittedInput);
    addKv(headerGrid, "Threat Intel", rec.threatIntelSummary);
    addKv(headerGrid, "Sources Consulted", (rec.sourcesConsulted || []).join(", "));
    detailModalBody.appendChild(headerGrid);

    if (Array.isArray(rec.reasons) && rec.reasons.length) {
      const h4 = document.createElement("h4");
      h4.className = "mt-12";
      h4.textContent = "Detection Reasons";
      detailModalBody.appendChild(h4);
      const ul = document.createElement("ul");
      ul.className = "reason-list";
      rec.reasons.forEach((r) => {
        const li = document.createElement("li");
        li.textContent = r;
        ul.appendChild(li);
      });
      detailModalBody.appendChild(ul);
    }

    const preLabel = document.createElement("h4");
    preLabel.className = "mt-12";
    preLabel.textContent = "Structured Evidence (JSON)";
    detailModalBody.appendChild(preLabel);
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(rec.details || {}, null, 2);
    detailModalBody.appendChild(pre);

    detailModal.classList.remove("hidden");
  } catch (err) {
    showError(`Could not load record details: ${err.message}`);
  }
}

async function deleteHistoryItem(id) {
  try {
    const res = await fetch(`${API_BASE}/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    loadHistory();
  } catch (err) {
    showError(`Could not delete record: ${err.message}`);
  }
}

async function handleClearHistory() {
  if (!window.confirm("Delete all saved analysis history records?")) return;
  try {
    const res = await fetch(`${API_BASE}/api/history`, { method: "DELETE" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    loadHistory();
  } catch (err) {
    showError(`Could not clear history: ${err.message}`);
  }
}

function closeModal() {
  detailModal.classList.add("hidden");
}

async function loadPatterns(reset = true) {
  if (reset) {
    datasetOffset = 0;
    loadedPatterns = [];
  }

  const category = categoryFilter.value;
  const q = patternFilterInput.value.trim();
  const params = new URLSearchParams({
    offset: String(datasetOffset),
    limit: String(PAGE_SIZE),
  });
  if (category) params.set("category", category);
  if (q) params.set("q", q);

  loadMoreBtn.disabled = true;
  try {
    const res = await fetch(`${API_BASE}/api/scam/patterns?${params.toString()}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();

    const pageItems = Array.isArray(data.patterns) ? data.patterns : [];
    loadedPatterns = reset ? pageItems : loadedPatterns.concat(pageItems);
    datasetOffset = loadedPatterns.length;
    datasetTotalFiltered = Number(data.count || 0);
    datasetTotalSize = Number(data.totalDatasetSize || datasetTotalFiltered);

    if (!categoriesLoaded && Array.isArray(data.categories) && data.categories.length) {
      categoriesLoaded = true;
      categoryFilter.innerHTML = "";
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = `All Categories (${data.categories.length})`;
      categoryFilter.appendChild(allOpt);
      data.categories.forEach((cat) => {
        const opt = document.createElement("option");
        opt.value = cat;
        opt.textContent = cat;
        categoryFilter.appendChild(opt);
      });
    }
    renderDataset();
  } catch (err) {
    datasetSummary.textContent =
      "Unable to load scam patterns. Make sure the Java backend server is running at " + API_BASE + ".";
    datasetPagination.classList.add("hidden");
  } finally {
    loadMoreBtn.disabled = false;
  }
}

async function runBenchmark(message, silentError = false) {
  benchmarkBtn.disabled = true;
  if (!silentError) hideError();
  try {
    const res = await fetch(`${API_BASE}/api/scam/benchmark`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `Benchmark failed (HTTP ${res.status})`);
    renderBenchmark(data);
  } catch (err) {
    if (!silentError) showError(`Benchmark request failed: ${err.message}.`);
  } finally {
    benchmarkBtn.disabled = false;
  }
}

function handleClearMessage() {
  messageInput.value = "";
  updateCounter();
  hideError();
  riskSection.classList.add("hidden");
  resultsSection.classList.add("hidden");
  matchesList.innerHTML = "";
  messageInput.focus();
}

function handleClearUrl() {
  urlInput.value = "";
  hideError();
  riskSection.classList.add("hidden");
  urlResultsSection.classList.add("hidden");
  urlInput.focus();
}

// ------------------------- RENDERING -------------------------

function renderRiskAssessment(assessment, targetLabel) {
  riskSection.classList.remove("hidden");
  riskTargetBadge.textContent = targetLabel;
  riskTimestamp.textContent = `Analyzed at ${assessment.timestamp || new Date().toISOString()}`;

  const cls = assessment.classification || "Inconclusive";
  const clsLower = cls.toLowerCase();
  const score = Number(assessment.riskScore || 0);

  riskScoreValue.textContent = String(score);
  riskGauge.className = `risk-gauge cls-${clsLower}`;
  riskClassBadge.className = `badge ${badgeClassForVerdict(cls)}`;
  riskClassBadge.textContent = cls;
  riskConfidenceText.textContent = `Confidence: ${assessment.confidence || "Low"}`;

  const headlines = {
    Malicious: "High Risk — Strong malicious or scam indicators detected.",
    Suspicious: "Caution — Suspicious indicators require independent verification.",
    Safe: "Low Observed Risk — Multiple verified signals found no threats.",
    Inconclusive: "Inconclusive — Insufficient evidence to confirm whether this is safe.",
  };
  riskHeadline.textContent = headlines[cls] || cls;

  riskReasonsList.innerHTML = "";
  (Array.isArray(assessment.reasons) ? assessment.reasons : []).forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    riskReasonsList.appendChild(li);
  });

  riskSourcesRow.innerHTML = "";
  (Array.isArray(assessment.sourcesConsulted) ? assessment.sourcesConsulted : []).forEach((s) => {
    riskSourcesRow.appendChild(makeBadge(s, "badge-neutral"));
  });

  riskLimitations.textContent = assessment.limitations || "";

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
      head.appendChild(title);
      head.appendChild(meta);
      const detail = document.createElement("p");
      detail.className = "indicator-detail";
      detail.textContent = ind.detail || "";
      card.appendChild(head);
      card.appendChild(detail);
      indicatorsList.appendChild(card);
    });
  } else {
    indicatorsContainer.classList.add("hidden");
  }
}

function renderUrlReport(data) {
  urlResultsSection.classList.remove("hidden");
  urlInspectedTarget.textContent = data.url || "";

  // Threat Intelligence Table
  tiTableBody.innerHTML = "";
  const sources = (data.threatIntel && Array.isArray(data.threatIntel.sources)) ? data.threatIntel.sources : [];
  sources.forEach((s) => {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td");
    tdName.textContent = s.source;
    const tdStatus = document.createElement("td");
    tdStatus.appendChild(makeBadge(s.status, badgeClassForTiStatus(s.status)));
    const tdVerdict = document.createElement("td");
    tdVerdict.textContent = s.verdict || "UNKNOWN";
    const tdCount = document.createElement("td");
    tdCount.className = "mono";
    tdCount.textContent = s.totalEngines > 0 ? `${s.maliciousCount}/${s.totalEngines}` : "—";
    const tdDetail = document.createElement("td");
    tdDetail.textContent = s.detail || "";
    const tdLatency = document.createElement("td");
    tdLatency.className = "mono";
    tdLatency.textContent = s.latencyMs > 0 ? `${s.latencyMs} ms` : "—";
    tr.append(tdName, tdStatus, tdVerdict, tdCount, tdDetail, tdLatency);
    tiTableBody.appendChild(tr);
  });

  // RDAP
  const rdap = (data.domainIntel && data.domainIntel.rdap) || {};
  rdapDetails.innerHTML = "";
  addKv(rdapDetails, "Status", rdap.status || "—");
  addKv(rdapDetails, "Domain", rdap.registrableDomain || "—");
  addKv(rdapDetails, "Age", rdap.domainAgeDays != null ? `${rdap.domainAgeDays.toLocaleString()} days` : "Unavailable");
  addKv(rdapDetails, "Created", rdap.createdAt || "—");
  addKv(rdapDetails, "Expires", rdap.expiresAt || "—");
  addKv(rdapDetails, "Registrar", rdap.registrar || "—");
  addKv(rdapDetails, "Privacy Redacted", rdap.privacyProtected ? "Yes" : "No / Unknown");
  if (rdap.error) addKv(rdapDetails, "Note", rdap.error);

  // TLS
  const tls = (data.domainIntel && data.domainIntel.tls) || {};
  tlsDetails.innerHTML = "";
  addKv(tlsDetails, "Status", tls.status || "—");
  addKv(tlsDetails, "System Trusted", tls.trustedBySystem ? "Yes" : "No");
  addKv(tlsDetails, "Hostname Match", tls.hostnameMatches ? "Yes" : "No");
  addKv(tlsDetails, "Self-Signed", tls.selfSigned ? "Yes" : "No");
  addKv(tlsDetails, "Protocol", tls.protocol || "—");
  addKv(tlsDetails, "Issuer", tls.issuer || "—");
  addKv(tlsDetails, "Days Remaining", tls.daysRemaining != null ? `${tls.daysRemaining} days` : "—");
  addKv(tlsDetails, "Key", tls.keyAlgorithm ? `${tls.keyAlgorithm} (${tls.keySizeBits} bits)` : "—");
  if (tls.error) addKv(tlsDetails, "Note", tls.error);

  // DNS
  const dns = (data.domainIntel && data.domainIntel.dns) || {};
  dnsDetails.innerHTML = "";
  addKv(dnsDetails, "Status", dns.status || "—");
  addKv(dnsDetails, "Resolver", dns.source || "—");
  addKv(dnsDetails, "A Records", (dns.a || []).join(", ") || "None");
  addKv(dnsDetails, "AAAA Records", (dns.aaaa || []).join(", ") || "None");
  addKv(dnsDetails, "MX Records", (dns.mx || []).join(", ") || "None");
  addKv(dnsDetails, "NS Records", (dns.ns || []).slice(0, 4).join(", ") || "None");
  addKv(dnsDetails, "SPF / DMARC", `${dns.hasSpf ? "SPF ✓" : "No SPF"} · ${dns.hasDmarc ? "DMARC ✓" : "No DMARC"}`);
  if (dns.error) addKv(dnsDetails, "Note", dns.error);

  // Lexical
  const lex = data.lexical || {};
  lexicalDetails.innerHTML = "";
  addKv(lexicalDetails, "Scheme / Port", `${lex.scheme || "—"} : ${lex.port || "—"}`);
  addKv(lexicalDetails, "Host", lex.asciiHost || "—");
  addKv(lexicalDetails, "TLD", lex.tld ? `.${lex.tld}` : "—");
  addKv(lexicalDetails, "Subdomains", String(lex.subdomainCount ?? 0));
  addKv(lexicalDetails, "Entropy", String(lex.domainEntropy ?? "—"));
  addKv(lexicalDetails, "Shortener / IP / IDN", `${lex.isShortener ? "Shortener" : "No"} · ${lex.ipLiteral ? "IP Literal" : "Domain"} · ${lex.punycode ? "Punycode" : "ASCII"}`);
  addKv(lexicalDetails, "Brand Impersonation", (lex.impersonatedBrands || []).join(", ") || "None detected");
  addKv(lexicalDetails, "Keywords", (lex.suspiciousKeywords || []).join(", ") || "None");
}

function renderAnalysisResults(data) {
  resultsSection.classList.remove("hidden");

  // NLP / ML and signals card
  if (data.mlPrediction || data.signals) {
    mlSignalsGrid.classList.remove("hidden");
    const ml = data.mlPrediction || {};
    const pct = Math.round(Number(ml.scamProbability || 0) * 100);
    mlProbValue.textContent = ml.trained ? `${pct}%` : "Not trained";
    mlProbBar.style.width = `${Math.max(2, pct)}%`;
    mlProbBar.className = `bar-fill ${pct >= 62 ? "bar-linear" : "bar-trie"}`;

    mlDetails.innerHTML = "";
    addKv(mlDetails, "Model", ml.model || "Naive Bayes");
    addKv(mlDetails, "Predicted Label", ml.predictedLabel || "—");
    addKv(mlDetails, "Likely Category", ml.likelyCategory || "—");
    addKv(mlDetails, "Training Corpus", ml.trainingDocuments ? `${ml.trainingDocuments} docs · ${ml.vocabularySize} features` : "—");

    mlFeaturesWrap.innerHTML = "";
    (ml.topScamFeatures || []).forEach((f) => {
      mlFeaturesWrap.appendChild(makeBadge(`+${f.feature}`, "badge-danger"));
    });
    (ml.topLegitFeatures || []).forEach((f) => {
      mlFeaturesWrap.appendChild(makeBadge(`−${f.feature}`, "badge-emerald"));
    });

    const sig = data.signals || {};
    signalDetails.innerHTML = "";
    addKv(signalDetails, "URLs Found", (sig.extractedUrls || []).length ? `${sig.extractedUrls.length}` : "0");
    addKv(signalDetails, "Phone Numbers", (sig.phoneNumbers || []).join(", ") || "None");
    addKv(signalDetails, "Emails", (sig.emailAddresses || []).join(", ") || "None");
    addKv(signalDetails, "Security-Tip Wording", sig.defensiveWarningDetected ? "Yes (negation-aware)" : "No");

    embeddedUrlsWrap.innerHTML = "";
    (data.embeddedUrls || []).forEach((u) => {
      const box = document.createElement("div");
      box.className = "embedded-url-box";
      const top = document.createElement("div");
      top.className = "row-top";
      const linkLabel = document.createElement("span");
      linkLabel.className = "mono";
      linkLabel.textContent = u.url;
      top.appendChild(linkLabel);
      const cls = u.assessment ? u.assessment.classification : "Inconclusive";
      const score = u.assessment ? u.assessment.riskScore : 0;
      top.appendChild(makeBadge(`${cls} (${score}/100)`, badgeClassForVerdict(cls)));
      box.appendChild(top);
      const meta = document.createElement("div");
      meta.className = "small-meta";
      const rdapAge = u.domainIntel && u.domainIntel.rdap && u.domainIntel.rdap.domainAgeDays != null
        ? `Domain age: ${u.domainIntel.rdap.domainAgeDays}d` : "Age unavailable";
      const tlsStatus = u.domainIntel && u.domainIntel.tls ? `TLS: ${u.domainIntel.tls.status}` : "";
      meta.textContent = `${rdapAge} · ${tlsStatus} · Passive inspection only`;
      box.appendChild(meta);
      embeddedUrlsWrap.appendChild(box);
    });
    (data.blockedUrls || []).forEach((b) => {
      const box = document.createElement("div");
      box.className = "embedded-url-box";
      box.textContent = `Blocked link: ${b}`;
      embeddedUrlsWrap.appendChild(box);
    });
  } else {
    mlSignalsGrid.classList.add("hidden");
  }

  const matchCount = Number(data.totalMatches || 0);
  const matches = Array.isArray(data.matches) ? data.matches : [];
  const topType = data.matchType || "none";

  resultsAlgoTag.textContent = data.algorithm || "Trie Search";
  metricAlgorithm.textContent = data.algorithm || "Trie Search";
  metricTime.textContent = formatMs(data.executionTimeMs);
  metricCount.textContent = String(matchCount);
  metricMatchType.textContent = MATCH_TYPE_LABELS[topType] || topType;
  metricPhrases.textContent = String(data.extractedPhraseCount ?? 0);

  if (matchCount === 0) {
    statusBanner.className = "status-banner alert-none";
    statusBanner.textContent =
      "No known phrases matched in the local Trie pattern dataset. See the Risk Assessment above for NLP/ML and behavioral analysis.";
  } else {
    const categoryText =
      Array.isArray(data.categories) && data.categories.length
        ? ` across ${data.categories.join(", ")}`
        : "";
    statusBanner.className = "status-banner alert-found";
    statusBanner.textContent =
      `${matchCount} known scam ${matchCount === 1 ? "pattern" : "patterns"} matched${categoryText}. ` +
      "Phrase matches are combined with NLP/ML and signal checks in the Risk Assessment above.";
  }

  matchesList.innerHTML = "";
  matches.forEach((match) => matchesList.appendChild(createMatchCard(match)));
}

function renderHistory(data) {
  const stats = data.stats || {};
  historySummary.textContent =
    `Storage: ${(stats.storageEngine || "local").toUpperCase()} · ${stats.total || 0} total scans` +
    (stats.redactionEnabled ? " · Sensitive data redacted before storage" : "");

  historyStatsRow.innerHTML = "";
  historyStatsRow.appendChild(makeBadge(`Malicious: ${stats.malicious || 0}`, "badge-danger"));
  historyStatsRow.appendChild(makeBadge(`Suspicious: ${stats.suspicious || 0}`, "badge-warning"));
  historyStatsRow.appendChild(makeBadge(`Inconclusive: ${stats.inconclusive || 0}`, "badge-cyan"));
  historyStatsRow.appendChild(makeBadge(`Safe: ${stats.safe || 0}`, "badge-emerald"));

  const items = Array.isArray(data.items) ? data.items : [];
  if (items.length === 0) {
    historyEmpty.classList.remove("hidden");
    historyTableWrap.classList.add("hidden");
    historyTableBody.innerHTML = "";
    return;
  }

  historyEmpty.classList.add("hidden");
  historyTableWrap.classList.remove("hidden");
  historyTableBody.innerHTML = "";

  items.forEach((item) => {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = formatShortTime(item.createdAt);

    const tdType = document.createElement("td");
    tdType.appendChild(makeBadge(item.targetType === "url" ? "URL" : "Message", "badge-neutral"));

    const tdInput = document.createElement("td");
    tdInput.className = "input-cell";
    tdInput.textContent = truncate(item.submittedInput, 110);

    const tdScore = document.createElement("td");
    tdScore.className = "mono";
    tdScore.textContent = `${item.riskScore}/100`;

    const tdClass = document.createElement("td");
    tdClass.appendChild(makeBadge(item.classification, badgeClassForVerdict(item.classification)));

    const tdTi = document.createElement("td");
    tdTi.textContent = item.threatIntelSummary || "—";

    const tdActions = document.createElement("td");
    tdActions.className = "actions-cell";
    const viewBtn = document.createElement("button");
    viewBtn.type = "button";
    viewBtn.className = "btn btn-secondary btn-sm";
    viewBtn.textContent = "Details";
    viewBtn.addEventListener("click", () => openHistoryDetail(item.id));
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-secondary btn-sm btn-danger-outline";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => deleteHistoryItem(item.id));
    tdActions.append(viewBtn, delBtn);

    tr.append(tdTime, tdType, tdInput, tdScore, tdClass, tdTi, tdActions);
    historyTableBody.appendChild(tr);
  });
}

function createMatchCard(match) {
  const card = document.createElement("article");
  card.className = `match-card ${getTierClass(match.matchType)}`;

  const top = document.createElement("div");
  top.className = "match-top";
  const badges = document.createElement("div");
  badges.className = "match-badges";
  badges.appendChild(makeBadge(match.category, "badge-warning"));
  badges.appendChild(
    makeBadge(
      MATCH_TYPE_LABELS[match.matchType] || match.matchType,
      match.matchType === "exact_phrase" ? "badge-danger" : "badge-cyan"
    )
  );
  if (Number(match.matchedPhraseCount) > 1) {
    badges.appendChild(makeBadge(`${match.matchedPhraseCount} phrase hits`, "badge-neutral"));
  }
  top.appendChild(badges);
  card.appendChild(top);

  const title = document.createElement("h3");
  title.className = "match-phrase-title";
  title.textContent = match.phrase;
  card.appendChild(title);

  const meta = document.createElement("div");
  meta.className = "matched-meta";
  meta.appendChild(document.createTextNode("Matched input phrase: "));
  const code = document.createElement("code");
  code.textContent = match.matchedPhrase || "";
  meta.appendChild(code);
  card.appendChild(meta);

  const coveragePct = Math.round(Math.min(1, Math.max(0, Number(match.coverage || 0))) * 100);
  const coverageWrap = document.createElement("div");
  coverageWrap.className = "coverage-wrap";
  const coverageLabel = document.createElement("span");
  coverageLabel.textContent = `Phrase coverage: ${coveragePct}% (${match.matchedWordCount} words)`;
  const track = document.createElement("div");
  track.className = "coverage-track";
  const fill = document.createElement("div");
  fill.className = "coverage-fill";
  fill.style.width = `${coveragePct}%`;
  track.appendChild(fill);
  coverageWrap.append(coverageLabel, track);
  card.appendChild(coverageWrap);

  const desc = document.createElement("p");
  desc.className = "match-description";
  desc.textContent = match.description || "";
  card.appendChild(desc);

  const detailsGrid = document.createElement("div");
  detailsGrid.className = "match-details-grid";
  detailsGrid.appendChild(createListBox("Warning Signs", match.warningSigns, "signs"));
  detailsGrid.appendChild(createListBox("Safety Advice", match.safetyAdvice, "advice"));
  card.appendChild(detailsGrid);
  return card;
}

function createListBox(heading, items, extraClass) {
  const box = document.createElement("div");
  box.className = `detail-box ${extraClass}`;
  const h4 = document.createElement("h4");
  h4.textContent = heading;
  box.appendChild(h4);
  const ul = document.createElement("ul");
  (Array.isArray(items) ? items : []).forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    ul.appendChild(li);
  });
  box.appendChild(ul);
  return box;
}

function renderBenchmark(data) {
  comparisonPlaceholder.classList.add("hidden");
  comparisonResults.classList.remove("hidden");

  const trieMs = Number(data.trieExecutionTimeMs || 0);
  const linearMs = Number(data.linearExecutionTimeMs || 0);
  const speedup = Number(data.speedup || 0);

  benchTrieTime.textContent = formatMs(trieMs);
  benchTrieMeta.textContent = `${data.trieMatchCount} matches · ${data.datasetSize} patterns (one-time build: ${formatMs(data.trieBuildTimeMs)})`;
  benchLinearTime.textContent = formatMs(linearMs);
  benchLinearMeta.textContent = `${data.linearMatchCount} matches · ${data.datasetSize} patterns scanned linearly`;
  benchSpeedup.textContent = `${speedup.toFixed(2)}×`;
  benchFormulaMeta.textContent = `Faster: ${data.fasterAlgorithm} (Linear / Trie)`;

  if (data.equivalentResults) {
    benchEquivBadge.className = "badge badge-emerald";
    benchEquivBadge.textContent = "Results match";
  } else {
    benchEquivBadge.className = "badge badge-danger";
    benchEquivBadge.textContent = "Mismatch";
  }

  const maxTime = Math.max(trieMs, linearMs, 0.0001);
  trieBar.style.width = `${Math.max(4, (trieMs / maxTime) * 100)}%`;
  linearBar.style.width = `${Math.max(4, (linearMs / maxTime) * 100)}%`;
  trieBarValue.textContent = formatMs(trieMs);
  linearBarValue.textContent = formatMs(linearMs);
  benchNote.textContent = data.note || "";
  updateComparisonHighlight();
}

function updateComparisonHighlight() {
  const selected = compareViewSelect.value;
  trieStatBox.classList.toggle("highlighted", selected === "trie");
  linearStatBox.classList.toggle("highlighted", selected === "linear");
}

function renderDataset() {
  datasetSummary.textContent =
    `Showing ${loadedPatterns.length.toLocaleString()} of ${datasetTotalFiltered.toLocaleString()} matching patterns ` +
    `(${datasetTotalSize.toLocaleString()} total in dataset).`;
  datasetGrid.innerHTML = "";
  loadedPatterns.forEach((pattern) => {
    const tile = document.createElement("article");
    tile.className = "pattern-tile";
    const phrase = document.createElement("div");
    phrase.className = "pattern-tile-phrase";
    phrase.textContent = pattern.phrase;
    const desc = document.createElement("p");
    desc.className = "pattern-tile-desc";
    desc.textContent = pattern.description;
    const footer = document.createElement("div");
    footer.className = "pattern-tile-footer";
    footer.appendChild(makeBadge(pattern.category, "badge-neutral"));
    const idSpan = document.createElement("span");
    idSpan.className = "mono";
    idSpan.textContent = `#${pattern.id}`;
    footer.appendChild(idSpan);
    tile.append(phrase, desc, footer);
    datasetGrid.appendChild(tile);
  });

  const remaining = datasetTotalFiltered - loadedPatterns.length;
  if (remaining > 0) {
    datasetPagination.classList.remove("hidden");
    loadMoreBtn.textContent = `Load More (${Math.min(PAGE_SIZE, remaining)} of ${remaining.toLocaleString()} remaining)`;
  } else {
    datasetPagination.classList.add("hidden");
  }
}

// ------------------------- HELPERS -------------------------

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
  if (status === "RATE_LIMITED" || status === "ERROR") return "badge-warning";
  return "badge-neutral";
}

function getTierClass(matchType) {
  if (matchType === "exact_phrase") return "tier-exact";
  if (matchType === "partial_phrase") return "tier-partial";
  if (matchType === "token_match") return "tier-token";
  if (matchType === "typo_match") return "tier-typo";
  return "";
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

function setLoading(isLoading, message = "Analyzing…") {
  loadingIndicator.classList.toggle("hidden", !isLoading);
  loadingText.textContent = message;
  analyzeBtn.disabled = isLoading;
  scanUrlBtn.disabled = isLoading;
}

function showError(message) {
  errorBanner.textContent = message;
  errorBanner.classList.remove("hidden");
}

function hideError() {
  errorBanner.classList.add("hidden");
  errorBanner.textContent = "";
}

init();
