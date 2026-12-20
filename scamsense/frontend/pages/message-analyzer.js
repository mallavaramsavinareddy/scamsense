// Message Analyzer page controller (message-analyzer.html)
(function () {
  const {
    apiFetch,
    initCommonLayout,
    renderRiskAssessment,
    makeBadge,
    badgeClassForVerdict,
    addKv,
    formatMs,
    showError,
    hideError,
    setLoading,
  } = window.ScamSense;

  const MATCH_TYPE_LABELS = {
    exact_phrase: "Exact Phrase",
    partial_phrase: "Partial Phrase",
    token_match: "Token Match",
    typo_match: "Typo Match",
    none: "No Match",
  };

  const messageInput = document.getElementById("messageInput");
  const inputCounter = document.getElementById("inputCounter");
  const algorithmSelect = document.getElementById("algorithmSelect");
  const scanEmbeddedUrlsToggle = document.getElementById("scanEmbeddedUrlsToggle");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const clearBtn = document.getElementById("clearBtn");
  const exampleChips = document.getElementById("exampleChips");
  const riskSection = document.getElementById("riskSection");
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

  initCommonLayout();
  updateCounter();

  messageInput.addEventListener("input", updateCounter);
  analyzeBtn.addEventListener("click", handleAnalyze);
  clearBtn.addEventListener("click", handleClear);
  exampleChips.addEventListener("click", (event) => {
    const chip = event.target.closest(".chip");
    if (!chip) return;
    messageInput.value = chip.dataset.example || "";
    updateCounter();
    handleAnalyze();
  });
  messageInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      handleAnalyze();
    }
  });

  function updateCounter() {
    const text = messageInput.value;
    const trimmed = text.trim();
    const words = trimmed ? trimmed.split(/\s+/).length : 0;
    inputCounter.textContent = `${words} words · ${text.length} chars`;
  }

  async function handleAnalyze() {
    const message = messageInput.value;
    const algorithm = algorithmSelect.value;
    const scanUrls = scanEmbeddedUrlsToggle.checked;

    hideError();
    if (!message.trim()) {
      showError("Please enter a suspicious message or phrase before analyzing.");
      return;
    }

    analyzeBtn.disabled = true;
    setLoading(true, "Running Trie, NLP/ML, signal analysis, and embedded link checks…");
    try {
      const data = await apiFetch("/api/scam/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message, algorithm, scanUrls }),
      });
      if (data.assessment) renderRiskAssessment(data.assessment, "Message Scan");
      renderMessageDetails(data);
      riskSection.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      showError(err.message);
    } finally {
      analyzeBtn.disabled = false;
      setLoading(false);
    }
  }

  function handleClear() {
    messageInput.value = "";
    updateCounter();
    hideError();
    riskSection.classList.add("hidden");
    resultsSection.classList.add("hidden");
    matchesList.innerHTML = "";
    messageInput.focus();
  }

  function renderMessageDetails(data) {
    resultsSection.classList.remove("hidden");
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
    (ml.topScamFeatures || []).forEach((f) => mlFeaturesWrap.appendChild(makeBadge(`+${f.feature}`, "badge-danger")));
    (ml.topLegitFeatures || []).forEach((f) => mlFeaturesWrap.appendChild(makeBadge(`−${f.feature}`, "badge-emerald")));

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
      const label = document.createElement("span");
      label.className = "mono";
      label.textContent = u.url;
      top.appendChild(label);
      const cls = u.assessment ? u.assessment.classification : "Inconclusive";
      const score = u.assessment ? u.assessment.riskScore : 0;
      top.appendChild(makeBadge(`${cls} (${score}/100)`, badgeClassForVerdict(cls)));
      box.appendChild(top);
      const meta = document.createElement("div");
      meta.className = "small-meta";
      const age = u.domainIntel && u.domainIntel.rdap && u.domainIntel.rdap.domainAgeDays != null
        ? `Domain age: ${u.domainIntel.rdap.domainAgeDays}d` : "Age unavailable";
      const tls = u.domainIntel && u.domainIntel.tls ? `TLS: ${u.domainIntel.tls.status}` : "";
      const tiSources = u.threatIntel && Array.isArray(u.threatIntel.sources) ? u.threatIntel.sources : [];
      const tiSummary = tiSources
        .filter((s) => s.source === "Google Safe Browsing" || s.source === "VirusTotal")
        .map((s) => {
          const shortName = s.source === "Google Safe Browsing" ? "GSB" : "VT";
          if (s.source === "VirusTotal" && s.totalEngines > 0) {
            return `${shortName}: ${s.status} (${s.maliciousCount}/${s.totalEngines})`;
          }
          return `${shortName}: ${s.status}`;
        })
        .join(" · ");
      meta.textContent = `${tiSummary ? tiSummary + " · " : ""}${age} · ${tls} · Passive inspection only`;
      box.appendChild(meta);
      embeddedUrlsWrap.appendChild(box);
    });
    (data.blockedUrls || []).forEach((b) => {
      const box = document.createElement("div");
      box.className = "embedded-url-box";
      box.textContent = `Blocked link: ${b}`;
      embeddedUrlsWrap.appendChild(box);
    });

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
      statusBanner.textContent = "No known phrases matched in the Trie pattern dataset. Review the Risk Assessment above for NLP/ML and behavioral signals.";
    } else {
      const catText = Array.isArray(data.categories) && data.categories.length ? ` across ${data.categories.join(", ")}` : "";
      statusBanner.className = "status-banner alert-found";
      statusBanner.textContent = `${matchCount} known scam ${matchCount === 1 ? "pattern" : "patterns"} matched${catText}.`;
    }

    matchesList.innerHTML = "";
    matches.forEach((m) => matchesList.appendChild(createMatchCard(m)));
  }

  function createMatchCard(match) {
    const card = document.createElement("article");
    const tierClass = match.matchType === "exact_phrase" ? "tier-exact"
      : match.matchType === "partial_phrase" ? "tier-partial"
      : (match.matchType === "token_match" ? "tier-token" : "tier-typo");
    card.className = `match-card ${tierClass}`;

    const top = document.createElement("div");
    top.className = "match-top";
    const badges = document.createElement("div");
    badges.className = "match-badges";
    badges.appendChild(makeBadge(match.category, "badge-warning"));
    badges.appendChild(makeBadge(MATCH_TYPE_LABELS[match.matchType] || match.matchType,
      match.matchType === "exact_phrase" ? "badge-danger" : "badge-cyan"));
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

    const pct = Math.round(Math.min(1, Math.max(0, Number(match.coverage || 0))) * 100);
    const wrap = document.createElement("div");
    wrap.className = "coverage-wrap";
    const label = document.createElement("span");
    label.textContent = `Phrase coverage: ${pct}% (${match.matchedWordCount} words)`;
    const track = document.createElement("div");
    track.className = "coverage-track";
    const fill = document.createElement("div");
    fill.className = "coverage-fill";
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    wrap.append(label, track);
    card.appendChild(wrap);

    const desc = document.createElement("p");
    desc.className = "match-description";
    desc.textContent = match.description || "";
    card.appendChild(desc);

    const grid = document.createElement("div");
    grid.className = "match-details-grid";
    grid.appendChild(createListBox("Warning Signs", match.warningSigns, "signs"));
    grid.appendChild(createListBox("Safety Advice", match.safetyAdvice, "advice"));
    card.appendChild(grid);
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
})();
