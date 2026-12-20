// Analysis History page controller (history.html)
(function () {
  const {
    apiFetch,
    initCommonLayout,
    addKv,
    makeBadge,
    badgeClassForVerdict,
    formatShortTime,
    truncate,
    showError,
    hideError,
  } = window.ScamSense;

  const historySummary = document.getElementById("historySummary");
  const historyTypeFilter = document.getElementById("historyTypeFilter");
  const historyClassFilter = document.getElementById("historyClassFilter");
  const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const historyStatsRow = document.getElementById("historyStatsRow");
  const historyEmpty = document.getElementById("historyEmpty");
  const historyTableWrap = document.getElementById("historyTableWrap");
  const historyTableBody = document.getElementById("historyTableBody");

  const detailModal = document.getElementById("detailModal");
  const detailModalBackdrop = document.getElementById("detailModalBackdrop");
  const closeModalBtn = document.getElementById("closeModalBtn");
  const detailModalBody = document.getElementById("detailModalBody");

  initCommonLayout();
  loadHistory();

  historyTypeFilter.addEventListener("change", loadHistory);
  historyClassFilter.addEventListener("change", loadHistory);
  refreshHistoryBtn.addEventListener("click", loadHistory);
  clearHistoryBtn.addEventListener("click", handleClearHistory);
  closeModalBtn.addEventListener("click", closeModal);
  detailModalBackdrop.addEventListener("click", closeModal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  async function loadHistory() {
    hideError();
    const params = new URLSearchParams({ limit: "50", offset: "0" });
    if (historyTypeFilter.value) params.set("type", historyTypeFilter.value);
    if (historyClassFilter.value) params.set("classification", historyClassFilter.value);

    try {
      const data = await apiFetch(`/api/history?${params.toString()}`);
      renderHistory(data);
    } catch (err) {
      historySummary.textContent = "Unable to load analysis history.";
      showError(err.message);
    }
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
      viewBtn.addEventListener("click", () => openDetail(item.id));
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-secondary btn-sm btn-danger-outline";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteItem(item.id));
      tdActions.append(viewBtn, delBtn);

      tr.append(tdTime, tdType, tdInput, tdScore, tdClass, tdTi, tdActions);
      historyTableBody.appendChild(tr);
    });
  }

  async function openDetail(id) {
    hideError();
    try {
      const rec = await apiFetch(`/api/history/${encodeURIComponent(id)}`);
      detailModalBody.innerHTML = "";
      const dl = document.createElement("dl");
      dl.className = "kv-list";
      addKv(dl, "Classification", rec.classification);
      addKv(dl, "Risk Score", `${rec.riskScore} / 100 (${rec.confidence} confidence)`);
      addKv(dl, "Type", rec.targetType);
      addKv(dl, "Timestamp", rec.createdAt);
      addKv(dl, "Submitted (Redacted)", rec.submittedInput);
      addKv(dl, "Threat Intel", rec.threatIntelSummary);
      addKv(dl, "Sources Consulted", (rec.sourcesConsulted || []).join(", "));
      detailModalBody.appendChild(dl);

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
      showError(err.message);
    }
  }

  async function deleteItem(id) {
    hideError();
    try {
      await apiFetch(`/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
      loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }

  async function handleClearHistory() {
    if (!window.confirm("Delete all saved analysis history records?")) return;
    hideError();
    try {
      await apiFetch("/api/history", { method: "DELETE" });
      loadHistory();
    } catch (err) {
      showError(err.message);
    }
  }

  function closeModal() {
    detailModal.classList.add("hidden");
  }
})();
