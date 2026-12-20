// URL & Domain Scanner page controller (url-scanner.html)
(function () {
  const {
    apiFetch,
    initCommonLayout,
    renderRiskAssessment,
    renderUrlReport,
    showError,
    hideError,
    setLoading,
  } = window.ScamSense;

  const urlInput = document.getElementById("urlInput");
  const scanUrlBtn = document.getElementById("scanUrlBtn");
  const clearUrlBtn = document.getElementById("clearUrlBtn");
  const urlExampleChips = document.getElementById("urlExampleChips");
  const riskSection = document.getElementById("riskSection");
  const urlResultsSection = document.getElementById("urlResultsSection");

  initCommonLayout();

  scanUrlBtn.addEventListener("click", handleScan);
  clearUrlBtn.addEventListener("click", handleClear);
  urlInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      handleScan();
    }
  });
  urlExampleChips.addEventListener("click", (event) => {
    const chip = event.target.closest(".chip");
    if (!chip) return;
    urlInput.value = chip.dataset.url || "";
    handleScan();
  });

  // Allow direct links like /url-scanner.html?url=https://example.com
  const initialUrl = new URLSearchParams(window.location.search).get("url");
  if (initialUrl) {
    urlInput.value = initialUrl;
    handleScan();
  }

  async function handleScan() {
    const url = urlInput.value.trim();
    hideError();
    if (!url) {
      showError("Please enter a URL or domain name to scan.");
      return;
    }

    scanUrlBtn.disabled = true;
    setLoading(true, "Performing SSRF-safe lexical, DNS, RDAP, TLS, and threat intel checks…");
    try {
      const data = await apiFetch("/api/url/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      if (data.assessment) renderRiskAssessment(data.assessment, "URL / Domain Scan");
      renderUrlReport(data);
      riskSection.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      riskSection.classList.add("hidden");
      urlResultsSection.classList.add("hidden");
      showError(err.message);
    } finally {
      scanUrlBtn.disabled = false;
      setLoading(false);
    }
  }

  function handleClear() {
    urlInput.value = "";
    hideError();
    riskSection.classList.add("hidden");
    urlResultsSection.classList.add("hidden");
    urlInput.focus();
  }
})();
