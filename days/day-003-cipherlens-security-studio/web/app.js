/* CipherLens Security Studio Frontend — Strictly DOM-Safe Vanilla JS */
(function () {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="cipherlens-token"]');
  const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";

  const state = {
    report: null,
    selectedFingerprint: null,
    fileFilter: null,
    rules: [],
    defaultWorkspace: "",
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  let toastTimer = null;
  function showToast(msg) {
    const t = el("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      t.classList.add("hidden");
    }, 2600);
  }

  async function apiGet(path) {
    const res = await fetch(path, { method: "GET" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  async function apiPost(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CipherLens-Token": CSRF_TOKEN,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied to clipboard");
    } catch (_err) {
      showToast("Copy blocked by browser permissions");
    }
  }

  function setStatus(label) {
    el("engineStatusText").textContent = label;
  }

  document.querySelectorAll(".nav-pill").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".nav-pill").forEach(function (b) {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      document.querySelectorAll(".tab-panel").forEach(function (p) {
        p.classList.toggle("active", p.id === "tab-" + target);
      });
      if (target === "history") loadHistory();
      if (target === "rules" && state.rules.length === 0) loadRules();
    });
  });

  document.querySelectorAll(".theme-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const theme = btn.getAttribute("data-theme-set");
      document.documentElement.setAttribute("data-theme", theme);
      document.querySelectorAll(".theme-btn").forEach(function (b) {
        b.classList.toggle("active", b === btn);
      });
    });
  });

  function renderReport(report) {
    state.report = report;
    state.fileFilter = null;
    state.selectedFingerprint = null;
    el("btnClearFileFilter").classList.add("hidden");

    const s = report.summary;
    const sev = s.severity_counts;

    const circumference = 2 * Math.PI * 50;
    const offset = circumference * (1 - s.score / 100);
    const ring = el("scoreRingFg");
    ring.style.strokeDashoffset = String(offset);
    ring.style.stroke =
      s.score >= 88 ? "#10b981" :
      s.score >= 65 ? "#eab308" :
      s.score >= 45 ? "#f97316" : "#ef4444";

    el("scoreNumber").textContent = String(s.score);
    el("scoreGrade").textContent = "GRADE " + s.grade;
    el("scanTargetLabel").textContent = report.target;
    el("scanCoverageLabel").textContent =
      s.files_scanned + " files · " + s.lines_scanned.toLocaleString() + " lines · " + s.elapsed_ms + " ms";

    el("countCritical").textContent = String(sev.CRITICAL);
    el("countHigh").textContent = String(sev.HIGH);
    el("countMedium").textContent = String(sev.MEDIUM);
    el("countLow").textContent = String(sev.LOW);
    el("totalFindingsBadge").textContent = s.total_findings + " findings";

    ["btnExpSarif", "btnExpHtml", "btnExpMd", "btnExpJson"].forEach(function (id) {
      el(id).disabled = false;
    });

    const driftBox = el("driftBadges");
    clearNode(driftBox);
    if (report.history && report.history.drift && report.history.drift.has_previous) {
      const d = report.history.drift;
      const sign = d.score_delta >= 0 ? "+" : "";
      driftBox.appendChild(
        make("span", "drift-pill " + (d.score_delta >= 0 ? "drift-good" : "drift-bad"), "Score " + sign + d.score_delta)
      );
      driftBox.appendChild(
        make("span", "drift-pill " + (d.new_findings === 0 ? "drift-good" : "drift-bad"), "+" + d.new_findings + " New")
      );
      driftBox.appendChild(
        make("span", "drift-pill drift-good", "-" + d.resolved_findings + " Resolved")
      );
    }

    const catSelect = el("categoryFilter");
    clearNode(catSelect);
    const allOpt = make("option", "", "All Categories");
    allOpt.value = "ALL";
    catSelect.appendChild(allOpt);
    Object.keys(s.category_counts).sort().forEach(function (cat) {
      const opt = make("option", "", cat + " (" + s.category_counts[cat] + ")");
      opt.value = cat;
      catSelect.appendChild(opt);
    });

    renderHotspots(report.file_hotspots || []);
    renderOwaspChart(s.owasp_counts || {}, s.total_findings);
    renderFindingsList();
  }

  function renderHotspots(hotspots) {
    const box = el("hotspotsList");
    clearNode(box);
    if (!hotspots.length) {
      box.appendChild(make("div", "empty-muted", "Zero risky files detected."));
      return;
    }
    hotspots.forEach(function (h) {
      const item = make("div", "hotspot-item" + (state.fileFilter === h.file ? " active" : ""));
      item.appendChild(make("span", "hotspot-file", h.file));
      item.appendChild(make("span", "mono-pill", h.total + " issues · risk " + h.risk_points));
      item.addEventListener("click", function () {
        state.fileFilter = state.fileFilter === h.file ? null : h.file;
        el("btnClearFileFilter").classList.toggle("hidden", !state.fileFilter);
        renderHotspots(hotspots);
        renderFindingsList();
      });
      box.appendChild(item);
    });
  }

  function renderOwaspChart(owaspCounts, total) {
    const box = el("owaspChart");
    clearNode(box);
    const entries = Object.entries(owaspCounts).sort(function (a, b) { return b[1] - a[1]; });
    if (!entries.length) {
      box.appendChild(make("div", "empty-muted", "Clean scan — zero OWASP categories triggered."));
      return;
    }
    entries.forEach(function (entry) {
      const label = entry[0];
      const count = entry[1];
      const pct = total > 0 ? Math.max(6, Math.round((count / total) * 100)) : 0;

      const row = make("div", "bar-row");
      const head = make("div", "bar-row-head");
      head.appendChild(make("span", "", label));
      head.appendChild(make("strong", "", String(count)));
      const track = make("div", "bar-track");
      const fill = make("div", "bar-fill");
      fill.style.width = pct + "%";
      track.appendChild(fill);
      row.appendChild(head);
      row.appendChild(track);
      box.appendChild(row);
    });
  }

  function getFilteredFindings() {
    if (!state.report) return [];
    const q = el("findingSearch").value.trim().toLowerCase();
    const sev = el("severityFilter").value;
    const cat = el("categoryFilter").value;

    return (state.report.findings || []).filter(function (f) {
      if (sev !== "ALL" && f.severity !== sev) return false;
      if (cat !== "ALL" && f.category !== cat) return false;
      if (state.fileFilter && f.file !== state.fileFilter) return false;
      if (q) {
        const hay = (f.title + " " + f.rule_id + " " + f.file + " " + f.cwe + " " + f.category).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function renderFindingsList() {
    const list = el("findingsList");
    clearNode(list);
    const items = getFilteredFindings();
    if (!items.length) {
      list.appendChild(make("div", "empty-muted", "No findings match the current filter."));
      el("inspectorEmpty").classList.remove("hidden");
      el("inspectorBody").classList.add("hidden");
      return;
    }

    items.forEach(function (f) {
      const row = make("div", "finding-row sev-" + f.severity + (state.selectedFingerprint === f.fingerprint ? " active" : ""));
      const top = make("div", "f-row-top");
      top.appendChild(make("span", "sev-pill " + f.severity, f.severity));
      top.appendChild(make("span", "mono-pill", f.rule_id));
      row.appendChild(top);
      row.appendChild(make("div", "f-row-title", f.title));
      row.appendChild(make("div", "f-row-loc", f.file + ":" + f.line + " · " + f.cwe));
      row.addEventListener("click", function () {
        selectFinding(f);
      });
      list.appendChild(row);
    });

    if (!state.selectedFingerprint || !items.some(function (x) { return x.fingerprint === state.selectedFingerprint; })) {
      selectFinding(items[0]);
    }
  }

  function selectFinding(f) {
    state.selectedFingerprint = f.fingerprint;
    el("inspectorEmpty").classList.add("hidden");
    el("inspectorBody").classList.remove("hidden");

    const sevEl = el("inspSeverity");
    sevEl.textContent = f.severity;
    sevEl.className = "sev-pill " + f.severity;

    el("inspRuleId").textContent = f.rule_id;
    el("inspCwe").textContent = f.cwe;

    const entEl = el("inspEntropy");
    if (typeof f.entropy === "number") {
      entEl.textContent = "H=" + f.entropy.toFixed(2) + " b/c";
      entEl.classList.remove("hidden");
    } else {
      entEl.classList.add("hidden");
    }

    el("inspTitle").textContent = f.title;
    el("inspLocation").textContent = f.file + ":" + f.line + " (col " + f.column + ") · " + f.category;
    el("inspOwasp").textContent = f.owasp;
    el("inspDesc").textContent = f.description;
    el("inspFix").textContent = f.remediation;

    const codeBox = el("inspCode");
    clearNode(codeBox);
    (f.code_snippet || []).forEach(function (ln) {
      const lineDiv = make("div", "code-line" + (ln.highlight ? " hi" : ""));
      lineDiv.appendChild(make("span", "code-ln", String(ln.line)));
      lineDiv.appendChild(make("code", "", ln.text));
      codeBox.appendChild(lineDiv);
    });

    const filtered = getFilteredFindings();
    document.querySelectorAll(".finding-row").forEach(function (node, idx) {
      const current = filtered[idx];
      node.classList.toggle("active", Boolean(current && current.fingerprint === f.fingerprint));
    });
  }

  async function runDemoScan() {
    setStatus("Scanning demo...");
    try {
      const report = await apiPost("/api/scan/demo", { enable_entropy: el("entropyToggle").checked });
      renderReport(report);
      showToast("Demo audit complete: " + report.summary.total_findings + " findings");
    } catch (err) {
      showToast("Scan error: " + err.message);
    } finally {
      setStatus("Local Engine Ready");
    }
  }

  async function runPathScan(pathOverride) {
    const target = pathOverride || el("scanPathInput").value.trim();
    if (!target) {
      showToast("Enter a folder or file path first");
      return;
    }
    el("scanPathInput").value = target;
    setStatus("Auditing path...");
    try {
      const report = await apiPost("/api/scan/path", {
        path: target,
        enable_entropy: el("entropyToggle").checked,
      });
      renderReport(report);
      showToast("Audit complete: Grade " + report.summary.grade + " (" + report.summary.total_findings + " findings)");
    } catch (err) {
      showToast("Error: " + err.message);
    } finally {
      setStatus("Local Engine Ready");
    }
  }

  async function downloadExport(fmt) {
    if (!state.report) return;
    try {
      const res = await fetch("/api/export", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CipherLens-Token": CSRF_TOKEN,
        },
        body: JSON.stringify({ format: fmt, report: state.report }),
      });
      if (!res.ok) throw new Error("Export failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "cipherlens-report." + (fmt === "sarif" ? "sarif" : fmt);
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast("Downloaded " + fmt.toUpperCase() + " report");
    } catch (err) {
      showToast("Export error: " + err.message);
    }
  }

  el("btnScanDemo").addEventListener("click", runDemoScan);
  el("btnScanPath").addEventListener("click", function () { runPathScan(); });
  el("btnScanSelf").addEventListener("click", function () {
    if (state.defaultWorkspace) runPathScan(state.defaultWorkspace);
  });
  el("scanPathInput").addEventListener("keydown", function (e) {
    if (e.key === "Enter") runPathScan();
  });
  el("findingSearch").addEventListener("input", renderFindingsList);
  el("severityFilter").addEventListener("change", renderFindingsList);
  el("categoryFilter").addEventListener("change", renderFindingsList);
  el("btnClearFileFilter").addEventListener("click", function () {
    state.fileFilter = null;
    el("btnClearFileFilter").classList.add("hidden");
    if (state.report) renderHotspots(state.report.file_hotspots || []);
    renderFindingsList();
  });
  el("btnCopyFix").addEventListener("click", function () {
    copyText(el("inspFix").textContent || "");
  });

  document.querySelectorAll(".sev-card").forEach(function (card) {
    card.addEventListener("click", function () {
      const targetSev = card.getAttribute("data-sev-filter");
      const sel = el("severityFilter");
      sel.value = sel.value === targetSev ? "ALL" : targetSev;
      renderFindingsList();
    });
  });

  document.querySelectorAll("[data-export]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      downloadExport(btn.getAttribute("data-export"));
    });
  });

  async function auditSnippet() {
    const code = el("snippetInput").value;
    const filename = el("snippetFilename").value.trim() || "snippet.js";
    if (!code.trim()) {
      showToast("Paste code to audit first");
      return;
    }
    try {
      const report = await apiPost("/api/scan/snippet", { code: code, filename: filename, enable_entropy: true });
      const s = report.summary;
      el("snippetResultSummary").textContent =
        "Score " + s.score + "/100 (Grade " + s.grade + ") · " + s.total_findings + " findings in " + s.elapsed_ms + " ms";
      const box = el("snippetFindings");
      clearNode(box);
      if (!report.findings.length) {
        box.appendChild(make("div", "empty-muted", "Clean snippet — zero issues detected."));
        return;
      }
      report.findings.forEach(function (f) {
        const card = make("div", "finding-row sev-" + f.severity);
        const top = make("div", "f-row-top");
        top.appendChild(make("span", "sev-pill " + f.severity, f.severity));
        top.appendChild(make("span", "mono-pill", f.rule_id + " · Line " + f.line + " · " + f.cwe));
        card.appendChild(top);
        card.appendChild(make("div", "f-row-title", f.title));
        card.appendChild(make("div", "f-row-loc", "Evidence: " + f.match_preview));
        card.appendChild(make("div", "sub-text", "Fix: " + f.remediation));
        box.appendChild(card);
      });
    } catch (err) {
      showToast("Snippet audit failed: " + err.message);
    }
  }

  el("btnAuditSnippet").addEventListener("click", auditSnippet);
  el("snippetInput").addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") auditSnippet();
  });
  el("btnLoadSampleSnippet").addEventListener("click", async function () {
    try {
      const sample = await apiGet("/api/sample-snippet");
      el("snippetFilename").value = sample.filename || "api_routes.js";
      el("snippetInput").value = sample.code || "";
      auditSnippet();
    } catch (err) {
      showToast("Failed to load sample snippet: " + err.message);
    }
  });

  let entDebounce = null;
  async function analyzeEntropyLive() {
    const text = el("entropyInput").value;
    try {
      const res = await apiPost("/api/lab/entropy", { text: text });
      el("entStrength").textContent = res.strength;
      el("entShannon").textContent = res.shannon_entropy.toFixed(3) + " bits/char";
      el("entBits").textContent = res.total_entropy_bits + " bits";
      el("entCharset").textContent = res.charset_label + " (pool " + res.pool_size + ")";
      el("entOffline").textContent = res.crack_time_offline_gpu;
      el("entOnline").textContent = res.crack_time_online_throttled;

      const fill = el("entropyBarFill");
      const pct = Math.min(100, Math.round((res.total_entropy_bits / 128) * 100));
      fill.style.width = pct + "%";
      fill.style.background =
        res.total_entropy_bits >= 80 ? "#10b981" :
        res.total_entropy_bits >= 55 ? "#eab308" : "#ef4444";

      const freqBox = el("entFreqBars");
      clearNode(freqBox);
      (res.top_frequencies || []).forEach(function (item) {
        const row = make("div", "bar-row");
        const head = make("div", "bar-row-head");
        head.appendChild(make("span", "", JSON.stringify(item.char)));
        head.appendChild(make("span", "", item.count + " (" + item.pct + "%)"));
        const track = make("div", "bar-track");
        const bar = make("div", "bar-fill");
        bar.style.width = Math.max(4, item.pct) + "%";
        track.appendChild(bar);
        row.appendChild(head);
        row.appendChild(track);
        freqBox.appendChild(row);
      });
    } catch (_err) {
      // Ignore transient typing errors
    }
  }

  el("entropyInput").addEventListener("input", function () {
    if (entDebounce) clearTimeout(entDebounce);
    entDebounce = setTimeout(analyzeEntropyLive, 120);
  });

  async function generateKeys() {
    const length = Number(el("keygenLength").value) || 32;
    try {
      const data = await apiPost("/api/lab/crypto", { mode: "generate", length: length });
      const box = el("keygenOutput");
      clearNode(box);
      const entries = [
        ["URL-Safe API Key", data.api_key_urlsafe],
        ["256-Bit Hex Secret", data.hex_256bit_secret],
        ["Strong Password", data.strong_password],
        ["UUID v4", data.uuid_v4],
      ];
      entries.forEach(function (pair) {
        const item = make("div", "key-item");
        const head = make("div", "key-head");
        head.appendChild(make("span", "", pair[0]));
        const copyBtn = make("button", "btn-xs", "Copy");
        copyBtn.addEventListener("click", function () { copyText(pair[1]); });
        head.appendChild(copyBtn);
        item.appendChild(head);
        item.appendChild(make("div", "key-val", pair[1]));
        box.appendChild(item);
      });
    } catch (err) {
      showToast("Keygen failed: " + err.message);
    }
  }

  el("btnGenerateKeys").addEventListener("click", generateKeys);

  async function inspectJwtAction() {
    const token = el("jwtInput").value.trim();
    const errEl = el("jwtError");
    errEl.classList.add("hidden");
    if (!token) return;
    try {
      const res = await apiPost("/api/lab/jwt", { token: token });
      el("jwtHeader").textContent = JSON.stringify(res.header, null, 2);
      el("jwtPayload").textContent = JSON.stringify(res.payload, null, 2);
      const warnBox = el("jwtWarnings");
      clearNode(warnBox);
      if (!res.warnings.length) {
        warnBox.appendChild(make("div", "warn-card", "No structural security warnings detected."));
      } else {
        res.warnings.forEach(function (w) {
          const card = make("div", "warn-card " + w.severity);
          card.appendChild(make("strong", "", "[" + w.severity + "] " + w.issue));
          card.appendChild(make("div", "sub-text", w.advice));
          warnBox.appendChild(card);
        });
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    }
  }

  el("btnInspectJwt").addEventListener("click", inspectJwtAction);
  el("btnSampleJwt").addEventListener("click", function () {
    el("jwtInput").value = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyXzQyIiwicm9sZSI6ImFkbWluIiwicGFzc3dvcmQiOiJzdXBlcnNlY3JldCJ9.";
    inspectJwtAction();
  });

  async function computeHashesAction() {
    const text = el("hashInput").value;
    const hmacKey = el("hmacKeyInput").value;
    try {
      const data = await apiPost("/api/lab/crypto", { mode: "hash", text: text, hmac_key: hmacKey });
      const box = el("hashResults");
      clearNode(box);
      Object.entries(data).forEach(function (pair) {
        const item = make("div", "key-item");
        const head = make("div", "key-head");
        head.appendChild(make("span", "", pair[0].toUpperCase()));
        const btn = make("button", "btn-xs", "Copy");
        btn.addEventListener("click", function () { copyText(pair[1]); });
        head.appendChild(btn);
        item.appendChild(head);
        item.appendChild(make("div", "key-val", pair[1]));
        box.appendChild(item);
      });
    } catch (err) {
      showToast("Hash error: " + err.message);
    }
  }

  el("btnComputeHash").addEventListener("click", computeHashesAction);

  async function loadRules() {
    try {
      const data = await apiGet("/api/rules");
      state.rules = data.rules || [];
      renderRules();
    } catch (err) {
      showToast("Failed to load rules: " + err.message);
    }
  }

  function renderRules() {
    const q = el("ruleSearch").value.trim().toLowerCase();
    const grid = el("rulesGrid");
    clearNode(grid);
    state.rules.filter(function (r) {
      if (!q) return true;
      return (r.rule_id + " " + r.title + " " + r.cwe + " " + r.category + " " + r.description).toLowerCase().indexOf(q) !== -1;
    }).forEach(function (r) {
      const card = make("div", "rule-card");
      const top = make("div", "f-row-top");
      top.appendChild(make("span", "sev-pill " + r.severity, r.severity));
      top.appendChild(make("span", "mono-pill", r.rule_id + " · " + r.cwe));
      card.appendChild(top);
      card.appendChild(make("strong", "", r.title));
      card.appendChild(make("div", "sub-text", r.description));
      card.appendChild(make("div", "f-row-loc", r.category + " · " + r.owasp));
      grid.appendChild(card);
    });
  }
  el("ruleSearch").addEventListener("input", renderRules);

  async function loadHistory() {
    try {
      const data = await apiGet("/api/history");
      const tbody = el("historyBody");
      clearNode(tbody);
      const scans = data.scans || [];
      if (!scans.length) {
        const tr = document.createElement("tr");
        const td = make("td", "empty-muted", "No scans recorded yet.");
        td.colSpan = 10;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }
      scans.forEach(function (s) {
        const tr = document.createElement("tr");
        const ts = new Date(s.timestamp * 1000).toLocaleString();
        [
          "#" + s.id, ts, s.target, s.score + " (" + s.grade + ")",
          s.critical_count, s.high_count, s.medium_count, s.low_count,
          s.files_scanned, s.elapsed_ms + " ms",
        ].forEach(function (val) {
          tr.appendChild(make("td", "", String(val)));
        });
        tbody.appendChild(tr);
      });
    } catch (err) {
      showToast("History load error: " + err.message);
    }
  }

  el("btnRefreshHistory").addEventListener("click", loadHistory);
  el("btnClearHistory").addEventListener("click", async function () {
    try {
      await apiPost("/api/history/clear", {});
      loadHistory();
      showToast("History cleared");
    } catch (err) {
      showToast("Clear failed: " + err.message);
    }
  });

  async function bootstrap() {
    try {
      const health = await apiGet("/api/health");
      state.defaultWorkspace = health.default_workspace || "";
      el("scanPathInput").value = health.demo_path || "";
      setStatus("Ready · " + health.rules_loaded + " Rules");
      generateKeys();
    } catch (_err) {
      setStatus("Engine Offline");
    }
  }

  bootstrap();
})();
