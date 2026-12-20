// Algorithm Comparison page controller (comparison.html)
(function () {
  const { apiFetch, initCommonLayout, formatMs, showError, hideError, setLoading } = window.ScamSense;

  const queryInput = document.getElementById("benchQueryInput");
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
  const exampleChips = document.getElementById("benchExampleChips");

  const DEFAULT_QUERY = "Dear customer, your bank account will be blocked. Update your KYC immediately using this link.";

  initCommonLayout();
  updateHighlight();

  benchmarkBtn.addEventListener("click", runBenchmark);
  compareViewSelect.addEventListener("change", updateHighlight);
  exampleChips.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    queryInput.value = chip.dataset.query || "";
    runBenchmark();
  });

  async function runBenchmark() {
    const message = queryInput.value.trim() || DEFAULT_QUERY;
    queryInput.value = message;
    hideError();
    benchmarkBtn.disabled = true;
    setLoading(true, "Executing Trie Search and Linear Search on backend…");
    try {
      const data = await apiFetch("/api/scam/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message }),
      });
      renderBenchmark(data);
    } catch (err) {
      showError(err.message);
    } finally {
      benchmarkBtn.disabled = false;
      setLoading(false);
    }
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
    updateHighlight();
  }

  function updateHighlight() {
    const selected = compareViewSelect.value;
    trieStatBox.classList.toggle("highlighted", selected === "trie");
    linearStatBox.classList.toggle("highlighted", selected === "linear");
  }
})();
