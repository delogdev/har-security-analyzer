/*
 * HAR Security Auditor
 * --------------------
 * Parses a HAR (HTTP Archive) file entirely in the browser and audits it for
 * security & privacy issues. No network requests are ever made — the file
 * stays on this page.
 *
 * Everything is intentionally dependency-free vanilla JS so it can be hosted
 * as a static site (e.g. GitHub Pages) with no build step.
 */
(function () {
  "use strict";

  // ---------------------------------------------------------------------------
  // Configuration: detectors
  // ---------------------------------------------------------------------------

  // High-confidence secret patterns. `where` limits which parts we scan so we
  // don't, e.g., flag a normal Authorization header as a "leak" (that's
  // expected) but DO flag a token sitting in a URL/query string.
  const SECRET_PATTERNS = [
    { name: "Private key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/, severity: "critical" },
    { name: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/, severity: "critical" },
    { name: "Google API key", re: /\bAIza[0-9A-Za-z_\-]{35}\b/, severity: "critical" },
    { name: "GitHub token", re: /\bgh[pousr]_[0-9A-Za-z]{36,}\b/, severity: "critical" },
    { name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/, severity: "critical" },
    { name: "Stripe live secret key", re: /\b[sr]k_live_[0-9A-Za-z]{20,}\b/, severity: "critical" },
    { name: "JSON Web Token (JWT)", re: /\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b/, severity: "high" },
  ];

  // Query/body parameter NAMES that suggest a credential is being passed in the
  // clear (in the URL/body, where it lands in logs, history, referrers).
  const SENSITIVE_PARAM_NAMES = [
    "password", "passwd", "pwd", "secret", "client_secret",
    "token", "access_token", "id_token", "refresh_token", "auth",
    "api_key", "apikey", "api-key", "apitoken", "sessionid", "session_id",
    "sid", "signature", "sig",
  ];

  // Security response headers we expect on HTML document responses.
  const SECURITY_HEADERS = [
    { name: "content-security-policy", label: "Content-Security-Policy", severity: "medium" },
    { name: "strict-transport-security", label: "Strict-Transport-Security", severity: "medium", httpsOnly: true },
    { name: "x-frame-options", label: "X-Frame-Options", severity: "medium" },
    { name: "x-content-type-options", label: "X-Content-Type-Options", severity: "low" },
    { name: "referrer-policy", label: "Referrer-Policy", severity: "low" },
    { name: "permissions-policy", label: "Permissions-Policy", severity: "low" },
  ];

  // Known third-party analytics / advertising / tracking hosts (substring match).
  const TRACKERS = [
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "googlesyndication.com", "google-analytics", "connect.facebook.net",
    "facebook.com/tr", "graph.facebook.com", "analytics.tiktok.com",
    "static.hotjar.com", "script.hotjar.com", "cdn.segment.com",
    "api.segment.io", "cdn.mxpnl.com", "mixpanel.com", "fullstory.com",
    "clarity.ms", "bat.bing.com", "snap.licdn.com", "ads.linkedin.com",
    "amplitude.com", "sentry.io", "newrelic.com", "nr-data.net",
    "cloudflareinsights.com", "matomo", "piwik", "intercom.io", "heap.io",
  ];

  const PII = [
    { name: "Email address", re: /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/g, severity: "medium" },
  ];

  // Multi-part public suffixes we handle so "a.b.co.uk" → "b.co.uk".
  const MULTI_TLDS = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk", "co.in", "co.jp", "com.au",
    "com.br", "co.nz", "co.za", "com.sg", "com.mx", "com.tr",
  ]);

  const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------
  const state = {
    findings: [],
    activeSeverities: new Set(SEVERITY_ORDER),
    search: "",
    mask: true,
  };

  // ---------------------------------------------------------------------------
  // DOM helpers
  // ---------------------------------------------------------------------------
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  // ---------------------------------------------------------------------------
  // Utility
  // ---------------------------------------------------------------------------
  function getHost(url) {
    try { return new URL(url).hostname.toLowerCase(); }
    catch { return ""; }
  }

  function registrableDomain(host) {
    if (!host) return "";
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const lastTwo = parts.slice(-2).join(".");
    const lastThree = parts.slice(-3).join(".");
    if (MULTI_TLDS.has(lastTwo)) return lastThree;
    return lastTwo;
  }

  function maskValue(v) {
    if (!state.mask || v == null) return String(v);
    const s = String(v);
    if (s.length <= 8) return "•".repeat(Math.max(s.length, 4));
    return s.slice(0, 4) + "•".repeat(Math.min(s.length - 6, 20)) + s.slice(-2);
  }

  function truncate(s, n) {
    s = String(s);
    return s.length > n ? s.slice(0, n) + "…" : s;
  }

  function formatBytes(b) {
    if (b == null || b < 0) return "—";
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / 1024 / 1024).toFixed(2) + " MB";
  }

  function formatMs(ms) {
    if (ms == null || ms < 0) return "—";
    return ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(2) + " s";
  }

  function headerValue(headers, name) {
    if (!Array.isArray(headers)) return undefined;
    const h = headers.find((x) => x && x.name && x.name.toLowerCase() === name);
    return h ? h.value : undefined;
  }

  // ---------------------------------------------------------------------------
  // Audit
  // ---------------------------------------------------------------------------
  function audit(log) {
    const entries = Array.isArray(log.entries) ? log.entries : [];
    const findings = [];
    const add = (f) => findings.push(f);

    // Determine first-party domain from the first HTML document response.
    let firstParty = "";
    for (const e of entries) {
      const mime = (e.response && e.response.content && e.response.content.mimeType) || "";
      if (mime.includes("html")) { firstParty = registrableDomain(getHost(e.request.url)); break; }
    }
    if (!firstParty && entries.length) firstParty = registrableDomain(getHost(entries[0].request.url));

    const domainMap = new Map(); // regDomain -> {count, hosts:Set, insecure:bool, tracker:bool}
    let missingHeaderReported = false;

    for (const e of entries) {
      const req = e.request || {};
      const res = e.response || {};
      const url = req.url || "";
      const host = getHost(url);
      const regDomain = registrableDomain(host);
      const isHttps = url.startsWith("https://");
      const isThirdParty = regDomain && firstParty && regDomain !== firstParty;
      const isTracker = TRACKERS.some((t) => host.includes(t) || url.includes(t));

      // Domain inventory
      if (regDomain) {
        const d = domainMap.get(regDomain) || { count: 0, hosts: new Set(), insecure: false, tracker: false, thirdParty: isThirdParty };
        d.count++;
        d.hosts.add(host);
        if (!isHttps) d.insecure = true;
        if (isTracker) d.tracker = true;
        domainMap.set(regDomain, d);
      }

      // --- Mixed content / plaintext HTTP ---
      if (url.startsWith("http://")) {
        add({
          severity: "high", category: "Transport",
          title: "Request sent over plaintext HTTP",
          detail: "Traffic on this request is unencrypted and can be read or modified on the network. On an HTTPS page this is mixed content.",
          url, method: req.method,
        });
      }

      // --- Secrets in URL / query / body ---
      const query = Array.isArray(req.queryString) ? req.queryString : [];
      const bodyText = (req.postData && req.postData.text) || "";
      const scanTargets = [
        { label: "URL", text: url },
        { label: "request body", text: bodyText },
      ];

      for (const pat of SECRET_PATTERNS) {
        for (const t of scanTargets) {
          const m = t.text && t.text.match(pat.re);
          if (m) {
            add({
              severity: pat.severity, category: "Secret leak",
              title: `${pat.name} found in ${t.label}`,
              detail: `A value matching a ${pat.name} pattern appears in the ${t.label}. Rotate it if it is a real credential and stop passing it where it can be logged or cached.`,
              url, method: req.method,
              evidence: { key: pat.name, value: m[0] },
            });
            break;
          }
        }
      }

      // --- Sensitive parameter names in query string ---
      for (const q of query) {
        const qn = (q.name || "").toLowerCase();
        if (SENSITIVE_PARAM_NAMES.includes(qn)) {
          add({
            severity: "high", category: "Secret leak",
            title: `Sensitive parameter "${q.name}" in query string`,
            detail: "Credentials in the URL end up in browser history, server logs, and the Referer header. Send them in a header or POST body over HTTPS instead.",
            url, method: req.method,
            evidence: { key: q.name, value: q.value },
          });
        }
      }

      // --- Sensitive parameter names in a form-encoded POST body ---
      const bodyParams = (req.postData && Array.isArray(req.postData.params)) ? req.postData.params : [];
      for (const p of bodyParams) {
        const pn = (p.name || "").toLowerCase();
        if (SENSITIVE_PARAM_NAMES.includes(pn)) {
          add({
            severity: "medium", category: "Secret leak",
            title: `Sensitive field "${p.name}" in request body`,
            detail: "A credential-like field is present in the request body. Ensure it is only ever sent over HTTPS and never logged.",
            url, method: req.method,
            evidence: { key: p.name, value: p.value },
          });
        }
      }

      // --- PII leaving to a third party ---
      if (isThirdParty) {
        // Scan the URL plus the DECODED query/body values — in a real HAR the
        // parameter arrays hold decoded values, so an email like "a%40b.com"
        // in the raw URL still gets caught here.
        let decodedUrl = url;
        try { decodedUrl = decodeURIComponent(url); } catch { /* leave as-is */ }
        const hayParts = [decodedUrl, bodyText];
        for (const q of query) hayParts.push(q.value || "");
        for (const p of bodyParams) hayParts.push(p.value || "");
        const hay = hayParts.join(" ");
        for (const p of PII) {
          const matches = hay.match(p.re);
          if (matches && matches.length) {
            add({
              severity: p.severity, category: "Privacy",
              title: `${p.name} sent to third-party domain (${regDomain})`,
              detail: `${p.name} data appears in a request to a domain different from the first-party site (${firstParty}). Confirm this data sharing is intended and disclosed.`,
              url, method: req.method,
              evidence: { key: p.name, value: matches[0] },
            });
          }
        }
      }

      // --- Insecure cookies (Set-Cookie on responses) ---
      // Prefer the structured cookies[] array (HAR parsers populate it from the
      // Set-Cookie header); fall back to the raw header only if it's absent, so
      // the same cookie isn't reported twice.
      const setCookie = headerValue(res.headers, "set-cookie");
      const cookiesArr = Array.isArray(res.cookies) ? res.cookies : [];
      const cookieStrings = [];
      if (cookiesArr.length) {
        for (const c of cookiesArr) {
          // Reconstruct a flag string from the parsed cookie object.
          let s = (c.name || "") + "=" + (c.value || "");
          if (c.secure) s += "; Secure";
          if (c.httpOnly) s += "; HttpOnly";
          if (c.sameSite) s += "; SameSite=" + c.sameSite;
          cookieStrings.push(s);
        }
      } else if (setCookie) {
        cookieStrings.push(setCookie);
      }
      for (const cs of cookieStrings) {
        const lower = cs.toLowerCase();
        const cname = cs.split("=")[0].trim();
        const missing = [];
        if (!lower.includes("secure")) missing.push("Secure");
        if (!lower.includes("httponly")) missing.push("HttpOnly");
        if (!lower.includes("samesite")) missing.push("SameSite");
        if (missing.length) {
          add({
            severity: missing.includes("Secure") || missing.includes("HttpOnly") ? "medium" : "low",
            category: "Cookies",
            title: `Cookie "${cname}" missing ${missing.join(", ")}`,
            detail: "Session cookies without these flags are exposed to script (XSS) and to plaintext channels, and are more prone to CSRF.",
            url, method: req.method,
          });
        }
      }

      // --- Missing security headers on the main HTML document ---
      const mime = (res.content && res.content.mimeType) || "";
      if (!missingHeaderReported && mime.includes("html") && res.status >= 200 && res.status < 400) {
        missingHeaderReported = true; // only audit the primary document once
        for (const sh of SECURITY_HEADERS) {
          if (sh.httpsOnly && !isHttps) continue;
          if (headerValue(res.headers, sh.name) == null) {
            add({
              severity: sh.severity, category: "Headers",
              title: `Missing ${sh.label} header`,
              detail: `The main document response does not set ${sh.label}. Adding it hardens the page against a class of attacks.`,
              url, method: req.method,
            });
          }
        }
      }
    }

    // Build domain list
    const domains = [...domainMap.entries()]
      .map(([domain, d]) => ({ domain, ...d, hosts: [...d.hosts] }))
      .sort((a, b) => b.count - a.count);

    // Performance
    const withTime = entries
      .map((e) => ({
        url: e.request.url,
        method: e.request.method,
        time: typeof e.time === "number" ? e.time : -1,
        size: (e.response.content && e.response.content.size) || e.response.bodySize || 0,
        status: e.response.status,
      }));
    const slowest = [...withTime].filter((x) => x.time >= 0).sort((a, b) => b.time - a.time).slice(0, 5);
    const largest = [...withTime].sort((a, b) => b.size - a.size).slice(0, 5);
    const failed = withTime.filter((x) => x.status >= 400 || x.status === 0);

    return {
      findings,
      domains,
      firstParty,
      stats: {
        entries: entries.length,
        domains: domains.length,
        thirdParty: domains.filter((d) => d.thirdParty).length,
        trackers: domains.filter((d) => d.tracker).length,
      },
      perf: { slowest, largest, failed },
    };
  }

  // ---------------------------------------------------------------------------
  // Rendering
  // ---------------------------------------------------------------------------
  let lastResult = null;

  function severityCounts(findings) {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((f) => { c[f.severity] = (c[f.severity] || 0) + 1; });
    return c;
  }

  function riskGrade(counts) {
    if (counts.critical > 0) return { grade: "Critical", cls: "is-critical", sub: counts.critical + " critical issue" + (counts.critical === 1 ? "" : "s") };
    if (counts.high > 0) return { grade: "High", cls: "is-high", sub: counts.high + " high-severity finding" + (counts.high === 1 ? "" : "s") };
    if (counts.medium > 0) return { grade: "Medium", cls: "is-medium", sub: counts.medium + " medium finding" + (counts.medium === 1 ? "" : "s") };
    if (counts.low > 0) return { grade: "Low", cls: "is-low", sub: "Only low-severity items" };
    return { grade: "Clear", cls: "is-clear", sub: "No security issues flagged" };
  }

  function renderSummary(result) {
    const counts = severityCounts(result.findings);
    const grade = riskGrade(counts);
    const gradeCard = $("#gradeCard");
    const gradeValue = $("#gradeValue");
    const gradeSub = $("#gradeSub");
    const gradeDot = $("#gradeDot");
    if (gradeCard && gradeValue) {
      gradeCard.className = "grade-pill " + grade.cls;
      gradeValue.textContent = grade.grade;
    }
    if (gradeSub) gradeSub.textContent = grade.sub;
    if (gradeDot) gradeDot.className = "scan__dot " + grade.cls;

    const summary = $("#summary");
    summary.innerHTML = "";
    const tiles = [
      { key: "critical", label: "Critical", value: counts.critical || 0 },
      { key: "high", label: "High", value: counts.high || 0 },
      { key: "medium", label: "Medium", value: counts.medium || 0 },
      { key: "low", label: "Low", value: counts.low || 0 },
      { key: "info", label: "Info", value: counts.info || 0 },
      { key: "domains", label: "Domains", value: result.stats.domains },
      { key: "trackers", label: "Trackers", value: result.stats.trackers },
      { key: "reqs", label: "Requests", value: result.stats.entries },
    ];
    for (const t of tiles) {
      const tile = el(SEVERITY_ORDER.includes(t.key) ? "button" : "div", "meter__item sev-" + t.key);
      if (tile.tagName === "BUTTON") tile.type = "button";
      tile.appendChild(el("span", "meter__num", String(t.value)));
      tile.appendChild(el("span", "meter__lbl", t.label));
      if (SEVERITY_ORDER.includes(t.key)) {
        const solo = state.activeSeverities.size === 1 && state.activeSeverities.has(t.key);
        const active = state.activeSeverities.has(t.key);
        tile.setAttribute("aria-pressed", solo ? "true" : "false");
        if (!active) tile.classList.add("is-off");
        tile.addEventListener("click", () => {
          const only = state.activeSeverities.size === 1 && state.activeSeverities.has(t.key);
          state.activeSeverities = only
            ? new Set(SEVERITY_ORDER)
            : new Set([t.key]);
          renderSummary(result);
          renderFindings();
        });
      }
      summary.appendChild(tile);
    }
  }

  function renderSevFilters(result) {
    const counts = severityCounts(result.findings);
    const box = $("#sevFilters");
    box.innerHTML = "";
    for (const sev of SEVERITY_ORDER) {
      const chip = el("button", "sev-chip c-" + sev);
      chip.type = "button";
      const count = el("span", "sev-chip__n", String(counts[sev] || 0));
      const label = el("span", "sev-chip__t", sev[0].toUpperCase() + sev.slice(1));
      chip.appendChild(label);
      chip.appendChild(count);
      chip.setAttribute("aria-pressed", state.activeSeverities.has(sev) ? "true" : "false");
      chip.addEventListener("click", () => {
        if (state.activeSeverities.has(sev)) state.activeSeverities.delete(sev);
        else state.activeSeverities.add(sev);
        if (!state.activeSeverities.size) state.activeSeverities = new Set(SEVERITY_ORDER);
        chip.setAttribute("aria-pressed", state.activeSeverities.has(sev) ? "true" : "false");
        // refresh pressed state on all chips
        $$(".sev-chip").forEach((c) => {
          const key = [...c.classList].find((x) => x.startsWith("c-"));
          const s = key && key.slice(2);
          if (s) c.setAttribute("aria-pressed", state.activeSeverities.has(s) ? "true" : "false");
        });
        renderFindings();
      });
      box.appendChild(chip);
    }
  }

  function renderFindings() {
    const container = $("#findings");
    container.innerHTML = "";
    const q = state.search.trim().toLowerCase();

    const list = state.findings
      .filter((f) => state.activeSeverities.has(f.severity))
      .filter((f) => !q ||
        f.title.toLowerCase().includes(q) ||
        (f.url || "").toLowerCase().includes(q) ||
        (f.category || "").toLowerCase().includes(q))
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));

    const countEl = $("#findingsCount");
    if (countEl) countEl.textContent = String(list.length);

    if (!list.length) {
      const empty = el("div", "empty");
      empty.innerHTML = state.findings.length
        ? "<strong>No matches</strong><span>Try another severity filter or search term.</span>"
        : "<strong>Looking good</strong><span>No security or privacy issues detected in this HAR.</span>";
      container.appendChild(empty);
      return;
    }

    for (const f of list) {
      const row = el("article", "finding " + f.severity);

      const sev = el("div", "f-sev");
      sev.appendChild(el("span", "f-badge " + f.severity, f.severity));

      const body = el("div", "f-body");
      const titleRow = el("div", "f-title-row");
      titleRow.appendChild(el("span", "f-title", f.title));
      titleRow.appendChild(el("span", "f-cat", f.category));
      body.appendChild(titleRow);
      if (f.detail) body.appendChild(el("p", "f-detail", f.detail));
      if (f.url) {
        const u = el("div", "f-url");
        if (f.method) u.appendChild(el("span", "method", f.method));
        u.appendChild(document.createTextNode(truncate(f.url, 220)));
        body.appendChild(u);
      }
      if (f.evidence) {
        const ev = el("div", "f-evidence");
        ev.appendChild(el("span", "k", f.evidence.key));
        ev.appendChild(document.createTextNode(maskValue(f.evidence.value)));
        body.appendChild(ev);
      }

      row.appendChild(sev);
      row.appendChild(body);
      container.appendChild(row);
    }
  }

  function renderDomains(result) {
    $("#domainCount").textContent = String(result.stats.domains);
    const box = $("#domains");
    box.innerHTML = "";
    for (const d of result.domains) {
      const row = el("div", "domain-row");
      const main = el("div", "domain-main");
      main.appendChild(el("span", "domain-host", d.domain));
      const tags = el("div", "domain-tags");
      if (d.domain === result.firstParty) tags.appendChild(el("span", "tag first", "first-party"));
      else if (d.thirdParty) tags.appendChild(el("span", "tag third", "third-party"));
      if (d.tracker) tags.appendChild(el("span", "tag tracker", "tracker"));
      if (d.insecure) tags.appendChild(el("span", "tag insecure", "http"));
      main.appendChild(tags);
      row.appendChild(main);
      row.appendChild(el("span", "domain-count", d.count + (d.count === 1 ? " req" : " reqs")));
      box.appendChild(row);
    }
  }

  function renderPerf(result) {
    const box = $("#perf");
    box.innerHTML = "";
    const cards = [
      { title: "Slowest requests", items: result.perf.slowest.map((x) => ({ u: x.url, v: formatMs(x.time) })) },
      { title: "Largest responses", items: result.perf.largest.map((x) => ({ u: x.url, v: formatBytes(x.size) })) },
      { title: "Failed requests (" + result.perf.failed.length + ")", items: result.perf.failed.slice(0, 8).map((x) => ({ u: x.url, v: x.status || "no response" })) },
    ];
    for (const c of cards) {
      const card = el("div", "perf-card");
      card.appendChild(el("h3", null, c.title));
      if (!c.items.length) {
        card.appendChild(el("div", "perf-item", "—"));
      } else {
        for (const it of c.items) {
          const row = el("div", "perf-item");
          const u = el("span", "u", truncate(it.u.replace(/^https?:\/\//, ""), 48));
          u.title = it.u;
          row.appendChild(u);
          row.appendChild(el("span", "v", String(it.v)));
          card.appendChild(row);
        }
      }
      box.appendChild(card);
    }
  }

  function renderAll(result, fileName) {
    lastResult = result;
    state.findings = result.findings;
    $("#fileName").textContent = fileName || "Pasted HAR";
    $("#fileStats").textContent =
      `${result.stats.entries} requests · ${result.stats.domains} domains · ` +
      `${result.stats.thirdParty} third-party · ${result.findings.length} findings`;

    renderSummary(result);
    // Keep chips in sync for keyboard/assistive use (hidden visually)
    renderSevFilters(result);
    renderFindings();
    renderDomains(result);
    renderPerf(result);

    $("#intake").hidden = true;
    $("#results").hidden = false;
    document.body.classList.add("has-results");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // ---------------------------------------------------------------------------
  // Load / parse
  // ---------------------------------------------------------------------------
  function showError(msg) {
    const e = $("#error");
    e.textContent = msg;
    e.hidden = false;
  }

  function loadHarText(text, fileName) {
    $("#error").hidden = true;
    let data;
    try {
      data = JSON.parse(text);
    } catch (err) {
      showError("This doesn't look like valid JSON. A HAR file is JSON — make sure you exported the whole file.");
      return;
    }
    const log = data && data.log;
    if (!log || !Array.isArray(log.entries)) {
      showError("Parsed JSON but found no HAR log entries (expected a top-level \"log.entries\" array).");
      return;
    }
    try {
      const result = audit(log);
      renderAll(result, fileName);
    } catch (err) {
      showError("Something went wrong while auditing this file: " + err.message);
      // eslint-disable-next-line no-console
      console.error(err);
    }
  }

  function loadFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => loadHarText(String(reader.result), file.name);
    reader.onerror = () => showError("Could not read the file.");
    reader.readAsText(file);
  }

  // ---------------------------------------------------------------------------
  // Wire up UI
  // ---------------------------------------------------------------------------
  function init() {
    const dz = $("#dropzone");
    const fileInput = $("#fileInput");

    $("#browseBtn").addEventListener("click", (e) => { e.stopPropagation(); fileInput.click(); });
    dz.addEventListener("click", () => fileInput.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
    });
    fileInput.addEventListener("change", () => loadFile(fileInput.files[0]));

    ["dragenter", "dragover"].forEach((evt) =>
      dz.addEventListener(evt, (e) => { e.preventDefault(); dz.classList.add("dragover"); }));
    ["dragleave", "drop"].forEach((evt) =>
      dz.addEventListener(evt, (e) => { e.preventDefault(); dz.classList.remove("dragover"); }));
    dz.addEventListener("drop", (e) => {
      const file = e.dataTransfer.files && e.dataTransfer.files[0];
      loadFile(file);
    });

    // Paste mode
    $("#pasteToggle").addEventListener("click", (e) => {
      e.stopPropagation();
      const pa = $("#pasteArea");
      pa.hidden = !pa.hidden;
      if (!pa.hidden) $("#pasteInput").focus();
    });
    $("#analyzePaste").addEventListener("click", () => {
      const text = $("#pasteInput").value.trim();
      if (text) loadHarText(text, "Pasted HAR");
    });

    // How-to modal
    const howModal = $("#howModal");
    const howBtn = $("#howBtn");
    let howPrevFocus = null;
    function openHow() {
      if (!howModal) return;
      howPrevFocus = document.activeElement;
      howModal.hidden = false;
      document.body.style.overflow = "hidden";
      const done = howModal.querySelector(".modal__done");
      if (done) done.focus();
    }
    function closeHow() {
      if (!howModal || howModal.hidden) return;
      howModal.hidden = true;
      document.body.style.overflow = "";
      if (howPrevFocus && typeof howPrevFocus.focus === "function") howPrevFocus.focus();
      else if (howBtn) howBtn.focus();
    }
    if (howBtn) howBtn.addEventListener("click", openHow);
    if (howModal) {
      howModal.querySelectorAll("[data-close-how]").forEach((el) => {
        el.addEventListener("click", closeHow);
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeHow();
    });

    // Controls
    $("#maskToggle").addEventListener("change", (e) => { state.mask = e.target.checked; renderFindings(); });
    $("#search").addEventListener("input", (e) => { state.search = e.target.value; renderFindings(); });
    $("#resetBtn").addEventListener("click", () => {
      $("#results").hidden = true;
      $("#intake").hidden = false;
      document.body.classList.remove("has-results");
      fileInput.value = "";
      $("#pasteInput").value = "";
      $("#error").hidden = true;
    });
  }

  // Wire up the UI only in a browser. When loaded under Node (for tests),
  // expose the pure audit logic instead.
  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", init);
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { audit, registrableDomain, getHost };
  }
})();
