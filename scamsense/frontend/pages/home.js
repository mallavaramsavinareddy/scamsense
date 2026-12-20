// Home page controller (index.html)
(async function () {
  const { apiFetch, initCommonLayout } = window.ScamSense;

  const health = await initCommonLayout();
  const statPatterns = document.getElementById("homeStatPatterns");
  const statMl = document.getElementById("homeStatMl");
  const statHistory = document.getElementById("homeStatHistory");
  const statSources = document.getElementById("homeStatSources");

  if (health) {
    if (statPatterns) statPatterns.textContent = Number(health.datasetSize || 0).toLocaleString();
    if (statMl) statMl.textContent = health.mlTrained ? `${health.mlTrainingDocs} docs` : "Not trained";
    if (statSources) {
      const intl = health.integrations || {};
      const ih = health.integrationHealth || {};
      const tiOn = (k) => ih[k] && (ih[k].state === "ON" || ih[k].state === "CONFIGURED");
      const activeCount = [
        tiOn("googleSafeBrowsing"),
        tiOn("virusTotal"),
        tiOn("urlhaus"),
        tiOn("phishTank"),
        Boolean(intl.dnsLookup),
        Boolean(intl.rdapLookup),
        Boolean(intl.tlsInspection),
      ].filter(Boolean).length;
      statSources.textContent = `${activeCount} / 7 active`;
    }
  }

  try {
    const hist = await apiFetch("/api/history?limit=1&offset=0");
    if (statHistory) statHistory.textContent = Number(hist.total || 0).toLocaleString();
  } catch (err) {
    if (statHistory) statHistory.textContent = "—";
  }
})();
