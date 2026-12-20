// About ScamSense page controller (about.html)
(async function () {
  const { apiFetch, initCommonLayout, addKv, makeBadge, formatShortTime, showError, hideError } = window.ScamSense;

  await initCommonLayout();
  const statusEl = document.getElementById("aboutConfigDetails");
  const sourcesBody = document.getElementById("aboutSourcesBody");
  const recheckBtn = document.getElementById("recheckIntegrationsBtn");

  if (recheckBtn) {
    recheckBtn.addEventListener("click", async () => {
      recheckBtn.disabled = true;
      recheckBtn.textContent = "Checking…";
      hideError();
      try {
        await loadStatus(true);
      } finally {
        recheckBtn.disabled = false;
        recheckBtn.textContent = "Re-check Integrations";
      }
    });
  }

  await loadStatus(false);

  async function loadStatus(forceRefresh) {
    try {
      const endpoint = forceRefresh ? "/api/config/status?refresh=true" : "/api/config/status";
      const data = await apiFetch(endpoint);
      const intl = data.integrations || {};
      const ih = data.integrationHealth || {};
      const hist = data.history || {};

      if (statusEl) {
        statusEl.innerHTML = "";
        addKv(statusEl, "Storage Engine", String(data.storageEngine || "local").toUpperCase());
        addKv(statusEl, "Sensitive-Data Redaction", data.redactionEnabled ? "Enabled" : "Disabled");
        addKv(statusEl, "NLP / ML Model", data.mlTrained ? `Trained (${data.mlTrainingDocs} docs)` : "Not trained");
        addKv(statusEl, "Allowed CORS Origins", String(data.allowedOriginsCount ?? "—"));
        addKv(statusEl, "Recorded Analyses", String(hist.total ?? 0));
      }

      if (sourcesBody) {
        const gsbState = ih.googleSafeBrowsing || { state: "OFF", apiVersion: intl.googleSafeBrowsingVersion || "v5" };
        const vtState = ih.virusTotal || { state: "OFF", apiVersion: "v3" };
        const uhState = ih.urlhaus || { state: "OFF", apiVersion: "v1" };
        const ptState = ih.phishTank || { state: "OFF", apiVersion: "v1" };

        const rows = [
          {
            name: `Google Safe Browsing (${gsbState.apiVersion || "v5"})`,
            state: gsbState.state || "OFF",
            note: `GSB_API_KEY (non-commercial use only). ${gsbState.message || ""}`,
            checkedAt: gsbState.checkedAt,
          },
          {
            name: "VirusTotal (v3)",
            state: vtState.state || "OFF",
            note: `VT_API_KEY (free tier: 4 req/min, 500 req/day). ${vtState.message || ""}`,
            checkedAt: vtState.checkedAt,
          },
          {
            name: "URLhaus (abuse.ch)",
            state: uhState.state || "OFF",
            note: `URLHAUS_AUTH_KEY. ${uhState.message || ""}`,
            checkedAt: uhState.checkedAt,
          },
          {
            name: "PhishTank",
            state: ptState.state || "OFF",
            note: `Optional legacy key or opt-in. ${ptState.message || ""}`,
            checkedAt: ptState.checkedAt,
          },
          {
            name: "Google DNS-over-HTTPS",
            state: intl.dnsLookup ? "ON" : "OFF",
            note: "Passive A/AAAA/MX/NS/TXT/SPF/DMARC lookup.",
          },
          {
            name: "IANA RDAP (RFC 9224)",
            state: intl.rdapLookup ? "ON" : "OFF",
            note: "Domain registration date, age, and registrar.",
          },
          {
            name: "Passive TLS Inspection",
            state: intl.tlsInspection ? "ON" : "OFF",
            note: "SNI-pinned TLS handshake only (zero HTTP bytes sent).",
          },
        ];

        sourcesBody.innerHTML = "";
        rows.forEach((row) => {
          const tr = document.createElement("tr");
          const td1 = document.createElement("td");
          td1.textContent = row.name;

          const td2 = document.createElement("td");
          const { text, cls } = formatStateBadge(row.state);
          td2.appendChild(makeBadge(text, cls));

          const td3 = document.createElement("td");
          const p = document.createElement("div");
          p.textContent = row.note.trim();
          td3.appendChild(p);
          if (row.checkedAt) {
            const meta = document.createElement("span");
            meta.className = "ti-sub-meta mono";
            meta.textContent = `Last checked: ${formatShortTime(row.checkedAt)}`;
            td3.appendChild(meta);
          }

          tr.append(td1, td2, td3);
          sourcesBody.appendChild(tr);
        });
      }
    } catch (err) {
      showError(err.message);
    }
  }

  function formatStateBadge(rawState) {
    const s = String(rawState || "OFF").toUpperCase();
    if (s === "ON") return { text: "ON", cls: "badge-emerald" };
    if (s === "RATE_LIMITED") return { text: "RATE LIMITED", cls: "badge-warning" };
    if (s === "ERROR") return { text: "ERROR", cls: "badge-danger" };
    if (s === "CONFIGURED") return { text: "CONFIGURED", cls: "badge-cyan" };
    return { text: "OFF", cls: "badge-neutral" };
  }
})();
