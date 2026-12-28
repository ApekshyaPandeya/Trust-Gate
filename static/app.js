(() => {
  // --- Global Shell: Mobile Sidebar Drawer & Password Strength Meter ---
  const sidebar = document.getElementById("workspace-sidebar");
  const menuBtn = document.getElementById("mobile-menu-btn");
  if (sidebar && menuBtn) {
    menuBtn.addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });
    document.addEventListener("click", (e) => {
      if (sidebar.classList.contains("open") && !sidebar.contains(e.target) && e.target !== menuBtn) {
        sidebar.classList.remove("open");
      }
    });
  }

  // Live password strength indicator on any input[data-strength-target]
  document.querySelectorAll("input[data-strength-target]").forEach((pwInput) => {
    const targetId = pwInput.getAttribute("data-strength-target");
    const container = document.getElementById(targetId);
    if (!container) return;
    const segs = container.querySelectorAll(".strength-seg");
    const labelEl = container.querySelector("[data-strength-label]");

    pwInput.addEventListener("input", () => {
      const val = pwInput.value || "";
      let score = 0;
      if (val.length >= 8) score += 1;
      if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 1;
      if (/\d/.test(val)) score += 1;
      if (/[^A-Za-z0-9]/.test(val) || val.length >= 12) score += 1;

      const labels = ["Enter 8+ characters", "Weak", "Fair", "Good", "Strong"];
      segs.forEach((seg, idx) => {
        seg.className = "strength-seg";
        if (val.length > 0 && idx < score) {
          seg.classList.add(`active-${score}`);
        }
      });
      if (labelEl) {
        labelEl.textContent = val.length === 0 ? labels[0] : `Password strength: ${labels[score]}`;
      }
    });
  });

  // Delete account modal on /settings
  const openDeleteBtn = document.getElementById("open-delete-modal");
  const deleteModal = document.getElementById("delete-account-modal");
  const closeDeleteBtn = document.getElementById("close-delete-modal");
  if (openDeleteBtn && deleteModal) {
    openDeleteBtn.addEventListener("click", () => deleteModal.classList.remove("hidden"));
    if (closeDeleteBtn) {
      closeDeleteBtn.addEventListener("click", () => deleteModal.classList.add("hidden"));
    }
  }

  // Threat Intelligence Evaluator (STIX 2.1 / Confidence Score)
  const tiForm = document.getElementById("ti-evaluate-form");
  if (tiForm) {
    tiForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const indicator = document.getElementById("ti-indicator").value;
      const evidenceCount = document.getElementById("ti-evidence").value;
      const severityHint = document.getElementById("ti-severity").value;
      const outputBox = document.getElementById("ti-result-box");
      const stixPre = document.getElementById("ti-stix-json");
      const scoreEl = document.getElementById("ti-score-val");
      const decisionEl = document.getElementById("ti-decision-pill");
      const reasonEl = document.getElementById("ti-reason-text");
      const errEl = document.getElementById("ti-error");

      errEl.classList.add("hidden");
      try {
        const resp = await fetch("/api/threat-intel/evaluate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ indicator, evidence_count: Number(evidenceCount), severity_hint: severityHint }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          errEl.textContent = data.error || "Evaluation failed.";
          errEl.classList.remove("hidden");
          return;
        }
        outputBox.classList.remove("hidden");
        scoreEl.textContent = `${data.evaluation.confidence_score} / 100`;
        decisionEl.textContent = data.evaluation.decision;
        decisionEl.className = `pill ${data.evaluation.decision === "ACCEPTED_SHAREABLE" ? "pill-ok" : data.evaluation.decision === "REJECTED_ALLOWLISTED" ? "pill-high" : "pill-medium"}`;
        reasonEl.textContent = data.evaluation.reason;
        stixPre.textContent = JSON.stringify(data.taxii_bundle, null, 2);
      } catch (err) {
        errEl.textContent = `Network error: ${err.message}`;
        errEl.classList.remove("hidden");
      }
    });
  }

  // History & Reports search filter
  const historySearch = document.getElementById("history-search-input");
  if (historySearch) {
    historySearch.addEventListener("input", () => {
      const q = historySearch.value.trim().toLowerCase();
      document.querySelectorAll("tr[data-scan-row]").forEach((row) => {
        const text = row.textContent.toLowerCase();
        row.classList.toggle("hidden", Boolean(q && !text.includes(q)));
      });
    });
  }

  // --- Assessment Workspace Logic (Domain + Website) ---
  const mainEl = document.querySelector("main.main-grid");
  const form = document.getElementById("scan-form");
  if (!form || !mainEl) return;

  const domainInput = document.getElementById("domain-input");
  const scanBtn = document.getElementById("scan-btn");
  const exportBtn = document.getElementById("export-btn");
  const statusBanner = document.getElementById("status-banner");
  const emptyState = document.getElementById("empty-state");
  const resultsRoot = document.getElementById("results-root");
  const webResultsRoot = document.getElementById("web-results-root");
  const historyList = document.getElementById("history-list");
  const subdomainFilter = document.getElementById("subdomain-filter");

  const modeDomainBtn = document.getElementById("mode-domain-btn");
  const modeWebBtn = document.getElementById("mode-web-btn");
  const domainQuickTargets = document.getElementById("domain-quick-targets");
  const webQuickTargets = document.getElementById("web-quick-targets");

  let activeMode = mainEl.dataset.initialMode === "web" ? "web" : "domain";
  let latestReport = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function pill(text, tone = "neutral") {
    return el("span", `pill pill-${tone}`, text);
  }

  function setMode(mode) {
    activeMode = mode === "web" ? "web" : "domain";
    modeDomainBtn.classList.toggle("active", activeMode === "domain");
    modeWebBtn.classList.toggle("active", activeMode === "web");
    domainQuickTargets.classList.toggle("hidden", activeMode !== "domain");
    webQuickTargets.classList.toggle("hidden", activeMode !== "web");

    if (activeMode === "web") {
      domainInput.placeholder = "Enter a website URL (e.g., http://localhost/dvwa/)";
      scanBtn.textContent = "Run Website Assessment";
    } else {
      domainInput.placeholder = "Enter an authorised domain (e.g., example.com)";
      scanBtn.textContent = "Run Domain Assessment";
    }
  }

  function showBanner(message, type) {
    statusBanner.className = `status-banner ${type}`;
    statusBanner.textContent = message;
  }

  function hideBanner() {
    statusBanner.className = "status-banner hidden";
    statusBanner.textContent = "";
  }

  function toneForExpiry(state) {
    if (state === "Valid") return "ok";
    if (state === "Expiring Soon") return "medium";
    if (state === "Expired") return "high";
    return "neutral";
  }

  function toneForSeverity(severity) {
    if (["ok", "medium", "high", "low", "info", "critical"].includes(severity)) return severity;
    return "neutral";
  }

  function toneForStatus(status) {
    if (status === "found" || status === "ok" || status === "present") return "ok";
    if (status === "no_records" || status === "unavailable" || status === "missing") return "neutral";
    if (status === "timeout" || status === "weak") return "medium";
    if (status === "nxdomain" || status === "error") return "high";
    return "info";
  }

  function renderFindingsList(containerId, findings) {
    const container = document.getElementById(containerId);
    container.replaceChildren();
    if (!findings || findings.length === 0) {
      container.appendChild(el("p", "muted", "No findings generated."));
      return;
    }
    for (const item of findings) {
      const row = el("div", "finding-item");
      row.appendChild(pill(`${item.category} · ${String(item.severity || "info").toUpperCase()}`, toneForSeverity(item.severity)));
      const textWrap = el("div", "finding-text");
      textWrap.appendChild(el("strong", "", item.title));
      textWrap.appendChild(el("span", "", item.detail));
      row.appendChild(textWrap);
      container.appendChild(row);
    }
  }

  function renderWhois(whoisTool) {
    const body = document.getElementById("whois-body");
    body.replaceChildren();
    if (!whoisTool || whoisTool.status !== "ok" || !whoisTool.data) {
      body.appendChild(el("div", "notice-box", (whoisTool && whoisTool.error) || "WHOIS information is unavailable for this domain."));
      return;
    }
    const d = whoisTool.data;
    const grid = el("div", "kv-grid");
    const fields = [
      ["Registered Domain", d.registered_domain],
      ["Registrar", d.registrar],
      ["Organization", d.organization],
      ["Country", d.country],
      ["Created Date", d.creation_date],
      ["Updated Date", d.updated_date],
      ["Expiration Date", d.expiration_date],
      [
        "Expiry Status",
        d.days_until_expiry !== null && d.days_until_expiry !== undefined
          ? `${d.expiry_state} (${d.days_until_expiry} days)`
          : d.expiry_state,
      ],
    ];
    for (const [label, value] of fields) {
      const box = el("div", "kv-box");
      box.appendChild(el("span", "kv-label", label));
      box.appendChild(el("span", "kv-val", value || "Unavailable"));
      grid.appendChild(box);
    }
    body.appendChild(grid);
    if (d.name_servers && d.name_servers.length > 0) {
      const nsWrap = el("div", "tag-list");
      nsWrap.appendChild(el("span", "muted", "Name Servers:"));
      for (const ns of d.name_servers) nsWrap.appendChild(pill(ns, "accent"));
      body.appendChild(nsWrap);
    }
  }

  function renderDns(dnsTool) {
    const body = document.getElementById("dns-body");
    body.replaceChildren();
    if (!dnsTool || !dnsTool.records) return;

    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["Type", "Status", "TTL", "Values"]) headRow.appendChild(el("th", "", col));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const rtype of ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]) {
      const entry = dnsTool.records[rtype];
      if (!entry) continue;
      const tr = el("tr");
      tr.appendChild(el("td", "", rtype));
      const statusTd = el("td");
      statusTd.appendChild(pill(entry.message || entry.status, toneForStatus(entry.status)));
      tr.appendChild(statusTd);
      tr.appendChild(el("td", "", entry.ttl !== null && entry.ttl !== undefined ? `${entry.ttl}s` : "—"));
      const valTd = el("td");
      if (entry.records && entry.records.length > 0) {
        const ul = el("ul", "record-list");
        for (const rec of entry.records) ul.appendChild(el("li", "", rec));
        valTd.appendChild(ul);
      } else {
        valTd.appendChild(el("span", "muted", "—"));
      }
      tr.appendChild(valTd);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderSubdomainTable(subdomains, filterText = "") {
    const body = document.getElementById("subdomain-body");
    const showing = document.getElementById("subdomain-showing");
    body.replaceChildren();

    const needle = filterText.trim().toLowerCase();
    const filtered = needle ? subdomains.filter((s) => s.subdomain.toLowerCase().includes(needle)) : subdomains;
    showing.textContent = `Showing ${filtered.length} of ${subdomains.length}`;

    if (filtered.length === 0) {
      body.appendChild(el("div", "notice-box", subdomains.length === 0 ? "No subdomains discovered." : "No subdomains match your filter."));
      return;
    }

    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["Subdomain", "Discovery Source(s)", "Resolved IPv4"]) headRow.appendChild(el("th", "", col));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const item of filtered) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", item.subdomain));
      const srcTd = el("td");
      const srcWrap = el("div", "tag-list");
      srcWrap.style.marginTop = "0";
      for (const src of item.sources || []) srcWrap.appendChild(pill(src, "accent"));
      srcTd.appendChild(srcWrap);
      tr.appendChild(srcTd);
      const ipTd = el("td", "mono");
      ipTd.textContent = item.ips && item.ips.length > 0 ? item.ips.join(", ") : "Unresolved / Passive only";
      tr.appendChild(ipTd);
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderSubdomains(subTool) {
    const enginesEl = document.getElementById("subdomain-engines");
    enginesEl.replaceChildren();
    if (!subTool) return;
    for (const eng of subTool.engines || []) {
      enginesEl.appendChild(pill(`${eng.engine}: ${eng.detail}`, eng.status === "ok" ? "ok" : "neutral"));
    }
    subdomainFilter.value = "";
    renderSubdomainTable(subTool.subdomains || []);
  }

  function renderIps(ipTool) {
    const body = document.getElementById("ip-body");
    body.replaceChildren();
    const addresses = (ipTool && ipTool.addresses) || [];
    if (addresses.length === 0) {
      body.appendChild(el("div", "notice-box", "No IPv4 or IPv6 addresses could be resolved for this domain."));
      return;
    }

    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["IP Address", "Version", "Scope", "Resolved By", "Reverse DNS (PTR)"]) headRow.appendChild(el("th", "", col));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const row of addresses) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", row.ip));
      tr.appendChild(el("td", "", row.version));
      const scopeTd = el("td");
      scopeTd.appendChild(pill(row.scope, row.scope === "Public" ? "ok" : "medium"));
      tr.appendChild(scopeTd);
      const srcTd = el("td");
      const wrapSrc = el("div", "tag-list");
      wrapSrc.style.marginTop = "0";
      for (const s of row.sources || []) wrapSrc.appendChild(pill(s, "accent"));
      srcTd.appendChild(wrapSrc);
      tr.appendChild(srcTd);
      tr.appendChild(el("td", "mono", row.ptr || "No PTR record"));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderPorts(portTool) {
    const body = document.getElementById("ports-body");
    if (!body) return;
    body.replaceChildren();
    if (!portTool || !portTool.ports || portTool.ports.length === 0) {
      body.appendChild(el("div", "notice-box", "No common open ports detected (or port scan skipped)."));
      return;
    }
    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const hr = el("tr");
    for (const col of ["Port", "Protocol", "State", "Service", "Version / Banner"]) hr.appendChild(el("th", "", col));
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = el("tbody");
    for (const p of portTool.ports) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", String(p.port)));
      tr.appendChild(el("td", "", p.protocol));
      const st = el("td");
      st.appendChild(pill(p.state, "ok"));
      tr.appendChild(st);
      tr.appendChild(el("td", "", p.service));
      tr.appendChild(el("td", "muted", p.version));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderSslTls(sslTool, targetBodyId) {
    const body = document.getElementById(targetBodyId);
    if (!body) return;
    body.replaceChildren();
    if (!sslTool || sslTool.status === "unavailable") {
      body.appendChild(el("div", "notice-box", (sslTool && sslTool.error) || "SSL/TLS inspection unavailable (plain HTTP or closed port 443)."));
      return;
    }
    const grid = el("div", "kv-grid");
    for (const [label, value] of [
      ["Certificate Validity", sslTool.valid ? "Valid" : "Invalid"],
      ["Expiry State", sslTool.days_remaining !== null && sslTool.days_remaining !== undefined ? `${sslTool.expiry_state} (${sslTool.days_remaining}d)` : sslTool.expiry_state],
      ["TLS Version", sslTool.tls_version || "Unknown"],
      ["Cipher Suite", sslTool.cipher || "Unknown"],
      ["Issuer", sslTool.issuer || "Unknown"],
      ["Subject", sslTool.subject || "Unknown"],
    ]) {
      const box = el("div", "kv-box");
      box.appendChild(el("span", "kv-label", label));
      box.appendChild(el("span", "kv-val", value));
      grid.appendChild(box);
    }
    body.appendChild(grid);
  }

  function renderWebHeaders(headersTool) {
    const body = document.getElementById("web-headers-body");
    body.replaceChildren();
    const infoGrid = el("div", "kv-grid");
    infoGrid.style.marginBottom = "12px";
    for (const [label, value] of [
      ["Requested URL", headersTool.target_url],
      ["Final URL", headersTool.final_url],
      ["Redirects Followed", String(headersTool.redirect_count || 0)],
      ["Transport", headersTool.https_active ? "HTTPS Active" : "Plain HTTP (No TLS)"],
    ]) {
      const box = el("div", "kv-box");
      box.appendChild(el("span", "kv-label", label));
      box.appendChild(el("span", "kv-val", value));
      infoGrid.appendChild(box);
    }
    body.appendChild(infoGrid);

    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["Security Header", "Status", "Severity", "Observed Value", "Guidance"]) headRow.appendChild(el("th", "", col));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const h of headersTool.headers || []) {
      const tr = el("tr");
      tr.appendChild(el("td", "", h.header));
      const stTd = el("td");
      stTd.appendChild(pill(h.status, toneForStatus(h.status)));
      tr.appendChild(stTd);
      const sevTd = el("td");
      sevTd.appendChild(pill(String(h.severity).toUpperCase(), toneForSeverity(h.severity)));
      tr.appendChild(sevTd);
      tr.appendChild(el("td", "mono", h.value));
      tr.appendChild(el("td", "muted", h.status === "present" ? h.explanation : h.remediation));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderWebCookies(cookieTool) {
    const body = document.getElementById("web-cookies-body");
    body.replaceChildren();
    const cookies = cookieTool.cookies || [];
    if (cookies.length === 0) {
      body.appendChild(el("div", "notice-box", "No Set-Cookie headers were returned by the target on this request."));
      return;
    }

    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const col of ["Cookie", "HttpOnly", "Secure", "SameSite", "Severity", "Issues"]) headRow.appendChild(el("th", "", col));
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const c of cookies) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", c.name));
      const httpTd = el("td");
      httpTd.appendChild(pill(c.httponly ? "Yes" : "Missing", c.httponly ? "ok" : "high"));
      tr.appendChild(httpTd);
      const secTd = el("td");
      secTd.appendChild(pill(c.secure ? "Yes" : "Missing", c.secure ? "ok" : "medium"));
      tr.appendChild(secTd);
      const ssTd = el("td");
      ssTd.appendChild(pill(c.samesite, c.samesite === "Not Set" ? "medium" : "ok"));
      tr.appendChild(ssTd);
      const sevTd = el("td");
      sevTd.appendChild(pill(String(c.severity).toUpperCase(), toneForSeverity(c.severity)));
      tr.appendChild(sevTd);
      tr.appendChild(el("td", "", c.issues && c.issues.length > 0 ? c.issues.join("; ") : "No issues detected"));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function renderWebExtra(httpsTool, dirTool) {
    const body = document.getElementById("web-extra-body");
    if (!body) return;
    body.replaceChildren();
    const grid = el("div", "kv-grid");

    const httpsBox = el("div", "kv-box");
    httpsBox.appendChild(el("span", "kv-label", "HTTPS Enforcement"));
    httpsBox.appendChild(
      el("span", "kv-val", httpsTool ? (httpsTool.enforced ? "Enforced (HTTP -> HTTPS)" : httpsTool.detail || "Not enforced") : "Not run")
    );
    grid.appendChild(httpsBox);

    const dirBox = el("div", "kv-box");
    dirBox.appendChild(el("span", "kv-label", "Directory Listing Exposure"));
    dirBox.appendChild(el("span", "kv-val", dirTool ? `${dirTool.exposed_count} exposed path(s)` : "Not run"));
    grid.appendChild(dirBox);

    body.appendChild(grid);
  }

  function renderDomainReport(report) {
    setMode("domain");
    emptyState.classList.add("hidden");
    webResultsRoot.classList.add("hidden");
    resultsRoot.classList.remove("hidden");

    document.getElementById("meta-domain").textContent = report.domain;
    document.getElementById("meta-scanned-at").textContent = `Scanned: ${report.scanned_at}`;
    document.getElementById("meta-duration").textContent = `${report.duration_ms} ms`;

    const s = report.summary || {};
    document.getElementById("kpi-expiry").textContent = s.expiry_state || "Unavailable";
    document.getElementById("kpi-expiry-sub").textContent =
      s.days_until_expiry !== null && s.days_until_expiry !== undefined
        ? `${s.days_until_expiry} days until expiry`
        : "Expiry date unavailable";
    document.getElementById("kpi-dns").textContent = String(s.dns_records_count || 0);
    document.getElementById("kpi-subdomains").textContent = String(s.subdomains_count || 0);
    document.getElementById("kpi-subdomains-sub").textContent =
      report.tools?.subdomains ? `${report.tools.subdomains.resolved_count} actively resolved` : "—";
    document.getElementById("kpi-ips").textContent = String(s.ip_addresses_count || 0);
    document.getElementById("kpi-ips-sub").textContent =
      report.tools?.ip_resolution ? `IPv4: ${report.tools.ip_resolution.ipv4_count} · IPv6: ${report.tools.ip_resolution.ipv6_count}` : "—";

    renderFindingsList("findings-list", report.findings);
    renderWhois(report.tools?.domain_info);
    renderDns(report.tools?.dns_records);
    renderSubdomains(report.tools?.subdomains);
    renderIps(report.tools?.ip_resolution);
    renderPorts(report.tools?.port_scan);
    renderSslTls(report.tools?.ssl_tls, "domain-ssl-body");
  }

  function renderWebReport(report) {
    setMode("web");
    emptyState.classList.add("hidden");
    resultsRoot.classList.add("hidden");
    webResultsRoot.classList.remove("hidden");

    document.getElementById("web-meta-url").textContent = report.target_url || report.domain;
    const ips = report.resolved_ips || [];
    document.getElementById("web-meta-ips").textContent = ips.length ? `IP: ${ips.join(", ")}` : "IP unresolved";
    document.getElementById("web-meta-scanned-at").textContent = `Scanned: ${report.scanned_at}`;
    document.getElementById("web-meta-duration").textContent = `${report.duration_ms} ms`;

    const s = report.summary || {};
    document.getElementById("web-kpi-status").textContent = `HTTP ${s.http_status}`;
    document.getElementById("web-kpi-https").textContent = s.https_active ? "HTTPS enforced" : "Plain HTTP";
    document.getElementById("web-kpi-headers").textContent = `${s.headers_present} / ${s.headers_present + s.headers_missing}`;
    document.getElementById("web-kpi-cookies").textContent = String(s.cookies_count);
    document.getElementById("web-kpi-cookies-sub").textContent = `${s.insecure_cookies_count} with missing attributes`;
    document.getElementById("web-kpi-findings").textContent = `${s.findings_high} / ${s.findings_medium} / ${s.findings_low}`;

    renderFindingsList("web-findings-list", report.findings);
    renderWebHeaders(report.tools.security_headers);
    renderWebCookies(report.tools.cookie_security);
    renderSslTls(report.tools.ssl_tls, "web-ssl-body");
    renderWebExtra(report.tools.https_enforcement, report.tools.directory_listing);
  }

  function renderReport(report) {
    latestReport = report;
    exportBtn.disabled = false;
    if (report.assessment_type === "web") renderWebReport(report);
    else renderDomainReport(report);
  }

  async function refreshHistory() {
    if (!historyList) return;
    try {
      const resp = await fetch("/api/history");
      if (!resp.ok) return;
      const data = await resp.json();
      historyList.replaceChildren();
      if (!data.scans || data.scans.length === 0) {
        historyList.appendChild(el("p", "muted", "No scans saved yet."));
        return;
      }
      for (const scan of data.scans.slice(0, 10)) {
        const btn = el("button", "history-item");
        btn.type = "button";
        btn.dataset.scanId = String(scan.id);
        const top = el("div", "history-top");
        top.appendChild(el("strong", "", scan.domain));
        top.appendChild(pill(scan.assessment_type === "web" ? `Web · ${scan.expiry_state || "HTTP"}` : (scan.expiry_state || "Unknown"), scan.assessment_type === "web" ? "accent" : toneForExpiry(scan.expiry_state)));
        btn.appendChild(top);
        const meta = el("div", "history-meta");
        meta.appendChild(el("span", "", scan.scanned_at));
        btn.appendChild(meta);
        historyList.appendChild(btn);
      }
    } catch {
      // Ignore silent refresh error
    }
  }

  async function runAssessment(targetValue) {
    const isWeb = activeMode === "web";
    const endpoint = isWeb ? "/api/assess-web" : "/api/assess";
    const payload = isWeb ? { url: targetValue } : { domain: targetValue };
    showBanner(
      isWeb
        ? `Running SSL/TLS, Security Headers, Cookies, Directory & Disclosure checks on "${targetValue}"...`
        : `Running WHOIS, DNS, Subdomain, IP & Port checks for "${targetValue}"...`,
      "loading"
    );
    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning...";

    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (resp.status === 401) {
        window.location.href = "/login";
        return;
      }
      const data = await resp.json();
      if (!resp.ok) {
        showBanner(data.error || "Assessment failed.", "error");
        return;
      }
      hideBanner();
      renderReport(data);
      refreshHistory();
    } catch (err) {
      showBanner(`Network error contacting TrustGate API: ${err.message}`, "error");
    } finally {
      scanBtn.disabled = false;
      setMode(activeMode);
    }
  }

  modeDomainBtn.addEventListener("click", () => setMode("domain"));
  modeWebBtn.addEventListener("click", () => setMode("web"));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runAssessment(domainInput.value);
  });

  document.querySelectorAll(".chip[data-target]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const target = chip.getAttribute("data-target");
      const mode = chip.getAttribute("data-mode") || "domain";
      setMode(mode);
      domainInput.value = target;
      runAssessment(target);
    });
  });

  if (subdomainFilter) {
    subdomainFilter.addEventListener("input", () => {
      if (!latestReport || latestReport.assessment_type === "web") return;
      renderSubdomainTable(latestReport.tools.subdomains.subdomains || [], subdomainFilter.value);
    });
  }

  if (historyList) {
    historyList.addEventListener("click", async (event) => {
      const item = event.target.closest(".history-item[data-scan-id]");
      if (!item) return;
      const scanId = item.getAttribute("data-scan-id");
      showBanner("Loading saved scan from SQLite...", "loading");
      try {
        const resp = await fetch(`/api/history/${scanId}`);
        if (resp.status === 401) {
          window.location.href = "/login";
          return;
        }
        const data = await resp.json();
        if (!resp.ok) {
          showBanner(data.error || "Could not load saved scan.", "error");
          return;
        }
        domainInput.value = data.domain;
        hideBanner();
        renderReport(data);
      } catch (err) {
        showBanner(`Failed to load saved scan: ${err.message}`, "error");
      }
    });
  }

  exportBtn.addEventListener("click", () => {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `trustgate_${latestReport.domain.replace(/[^A-Za-z0-9._-]+/g, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  setMode(activeMode);

  const initialScript = document.getElementById("initial-report");
  if (initialScript) {
    try {
      const initialData = JSON.parse(initialScript.textContent);
      if (initialData && initialData.domain) {
        domainInput.value = initialData.domain;
        renderReport(initialData);
      }
    } catch {
      // Ignore malformed preload payload
    }
  }
})();
