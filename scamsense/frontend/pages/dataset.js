// Dataset Explorer page controller (dataset.html)
(function () {
  const { apiFetch, initCommonLayout, makeBadge, showError, hideError } = window.ScamSense;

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

  initCommonLayout();
  loadPatterns(true);

  categoryFilter.addEventListener("change", () => loadPatterns(true));
  patternFilterInput.addEventListener("input", () => {
    clearTimeout(filterTimer);
    filterTimer = setTimeout(() => loadPatterns(true), 200);
  });
  loadMoreBtn.addEventListener("click", () => loadPatterns(false));

  async function loadPatterns(reset = true) {
    hideError();
    if (reset) {
      datasetOffset = 0;
      loadedPatterns = [];
    }

    const params = new URLSearchParams({
      offset: String(datasetOffset),
      limit: String(PAGE_SIZE),
    });
    if (categoryFilter.value) params.set("category", categoryFilter.value);
    const q = patternFilterInput.value.trim();
    if (q) params.set("q", q);

    loadMoreBtn.disabled = true;
    try {
      const data = await apiFetch(`/api/scam/patterns?${params.toString()}`);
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
      datasetSummary.textContent = "Unable to load scam patterns.";
      datasetPagination.classList.add("hidden");
      showError(err.message);
    } finally {
      loadMoreBtn.disabled = false;
    }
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
})();
