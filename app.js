const HISTORY_KEY = "pyaudit_history_v1";

const I18N = {
  es: {
    brand_sub: "Python Serverless Web Inspector",
    eyebrow: "PYTHON 3 SERVERLESS · /api/audit · VERCEL",
    hero_title: "Audita rendimiento HTTP, cabeceras de seguridad y SEO en segundos.",
    hero_sub:
      "Ingresa cualquier URL pública. El endpoint en Python inspecciona la respuesta real del servidor, analiza etiquetas HTML/OpenGraph, detecta tecnologías (WordPress, Laravel, Vercel) y genera un puntaje técnico exportable.",
    btn_audit: "Analizar URL",
    btn_auditing: "Analizando...",
    presets_label: "Pruebas rápidas:",
    btn_sample_offline: "Cargar reporte de muestra",
    results_heading: "Resultado de auditoría técnica",
    btn_export_md: "Exportar Markdown",
    btn_export_json: "Exportar JSON",
    lbl_overall_score: "Puntaje general",
    m_status: "Código HTTP",
    m_latency: "Latencia",
    m_size: "Peso HTML",
    m_https: "Protocolo",
    stack_title: "Stack y servidor detectado",
    lbl_content_type: "Content-Type:",
    recs_title: "Recomendaciones prioritarias",
    sec_title: "Cabeceras de seguridad HTTP",
    seo_title: "Auditoría SEO y estructura HTML",
    history_title: "Historial reciente (local)",
    btn_clear_history: "Limpiar historial",
    footer_text: "Backend en Python 3 + Vercel Serverless por",
    status_live: "Auditoría completada en tiempo real vía Python (/api/audit).",
    status_sample: "Mostrando reporte de muestra (puedes analizar cualquier URL pública arriba).",
    verdict_good: "Salud óptima",
    verdict_mid: "Mejorable",
    verdict_low: "Requiere atención",
    present: "Activa",
    missing: "Faltante",
    no_recs: "Sin observaciones críticas. Excelente configuración base.",
    empty_history: "Aún no hay auditorías guardadas."
  },
  en: {
    brand_sub: "Python Serverless Web Inspector",
    eyebrow: "PYTHON 3 SERVERLESS · /api/audit · VERCEL",
    hero_title: "Audit HTTP performance, security headers, and SEO in seconds.",
    hero_sub:
      "Enter any public URL. The Python backend inspects the live server response, parses HTML/OpenGraph tags, detects technologies (WordPress, Laravel, Vercel), and builds an exportable report.",
    btn_audit: "Audit URL",
    btn_auditing: "Auditing...",
    presets_label: "Quick tests:",
    btn_sample_offline: "Load sample report",
    results_heading: "Technical Audit Report",
    btn_export_md: "Export Markdown",
    btn_export_json: "Export JSON",
    lbl_overall_score: "Overall Score",
    m_status: "HTTP Status",
    m_latency: "Latency",
    m_size: "HTML Size",
    m_https: "Protocol",
    stack_title: "Detected Stack & Server",
    lbl_content_type: "Content-Type:",
    recs_title: "Priority Recommendations",
    sec_title: "HTTP Security Headers",
    seo_title: "SEO & HTML Structure Audit",
    history_title: "Recent Audits (local)",
    btn_clear_history: "Clear history",
    footer_text: "Python 3 + Vercel Serverless backend by",
    status_live: "Live audit completed via Python serverless endpoint (/api/audit).",
    status_sample: "Showing sample benchmark report (enter any public URL above for live scan).",
    verdict_good: "Healthy",
    verdict_mid: "Needs Tuning",
    verdict_low: "Critical Gaps",
    present: "Present",
    missing: "Missing",
    no_recs: "No critical issues detected. Solid baseline setup.",
    empty_history: "No recent audits recorded yet."
  }
};

const SAMPLE_REPORT = {
  inputUrl: "https://wordpress.org",
  finalUrl: "https://wordpress.org/",
  statusCode: 200,
  https: true,
  latencyMs: 248.4,
  sizeKb: 64.2,
  contentType: "text/html; charset=UTF-8",
  score: 86,
  stack: ["WordPress", "Nginx", "PHP"],
  seo: {
    title: "Blog Tool, Publishing Platform, and CMS — WordPress.org",
    titleLength: 55,
    description: "Open source software which you can use to easily create a beautiful website, blog, or app.",
    descriptionLength: 92,
    canonical: "https://wordpress.org/",
    h1Count: 1,
    ogTitle: "WordPress.org",
    ogImage: "https://wordpress.org/images/wp-og.png",
    imagesTotal: 14,
    imagesMissingAlt: 1,
    linksInternal: 38,
    linksExternal: 9
  },
  security: [
    { header: "HSTS", key: "strict-transport-security", present: true, value: "max-age=31536000", hint: "Forces HTTPS connections." },
    { header: "CSP", key: "content-security-policy", present: false, value: "", hint: "Mitigates XSS injection." },
    { header: "X-Frame-Options", key: "x-frame-options", present: true, value: "SAMEORIGIN", hint: "Protects against clickjacking." },
    { header: "X-Content-Type-Options", key: "x-content-type-options", present: true, value: "nosniff", hint: "Prevents MIME sniffing." },
    { header: "Referrer-Policy", key: "referrer-policy", present: true, value: "strict-origin-when-cross-origin", hint: "Controls referrer headers." },
    { header: "Permissions-Policy", key: "permissions-policy", present: false, value: "", hint: "Restricts browser APIs." }
  ],
  recommendations: [
    "Consider adding security headers: CSP, Permissions-Policy.",
    "Add descriptive alt text to 1 image missing an alt attribute."
  ]
};

let currentLang = localStorage.getItem("pa_lang") || "es";
let lastReport = null;
let lastStatusKey = "status_sample";

function t(key) {
  return I18N[currentLang][key] || key;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function applyLanguage(lang) {
  currentLang = lang;
  localStorage.setItem("pa_lang", lang);
  document.documentElement.lang = lang;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (I18N[lang][key]) el.textContent = I18N[lang][key];
  });

  if (lastStatusKey) {
    document.getElementById("scan-status").textContent = t(lastStatusKey);
  }

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.lang === lang);
  });

  if (lastReport) renderReport(lastReport);
  renderHistory();
}

function renderGauge(score) {
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const color = score >= 80 ? "var(--green)" : score >= 55 ? "var(--amber)" : "var(--red)";

  document.getElementById("score-gauge").innerHTML = `
    <svg viewBox="0 0 96 96" width="96" height="96">
      <circle cx="48" cy="48" r="${radius}" fill="none" stroke="var(--border)" stroke-width="8"></circle>
      <circle cx="48" cy="48" r="${radius}" fill="none" stroke="${color}" stroke-width="8"
        stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"
        stroke-linecap="round" transform="rotate(-90 48 48)"></circle>
      <text x="48" y="53" text-anchor="middle" fill="var(--text)" font-family="var(--font-mono)" font-weight="700" font-size="20">${score}</text>
    </svg>
  `;
}

function renderReport(report) {
  lastReport = report;
  document.getElementById("res-final-url").textContent = report.finalUrl;
  renderGauge(report.score);

  const verdictEl = document.getElementById("score-verdict");
  verdictEl.textContent =
    report.score >= 80 ? t("verdict_good") : report.score >= 55 ? t("verdict_mid") : t("verdict_low");
  document.getElementById("score-note").textContent = `${report.score}/100`;

  document.getElementById("m-status").textContent = report.statusCode;
  document.getElementById("m-latency").textContent = `${report.latencyMs} ms`;
  document.getElementById("m-size").textContent = `${report.sizeKb} KB`;
  document.getElementById("m-https").textContent = report.https ? "HTTPS" : "HTTP";
  document.getElementById("m-ctype").textContent = report.contentType;

  document.getElementById("stack-badges").innerHTML = report.stack
    .map((s) => `<span class="tech-badge">${escapeHtml(s)}</span>`)
    .join("");

  const recsEl = document.getElementById("recs-list");
  recsEl.innerHTML = report.recommendations.length
    ? report.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join("")
    : `<li>${t("no_recs")}</li>`;

  document.getElementById("security-list").innerHTML = report.security
    .map(
      (sec) => `
      <div class="sec-row">
        <div>
          <strong class="mono">${escapeHtml(sec.header)}</strong>
          <small>${escapeHtml(sec.present ? sec.value : sec.hint)}</small>
        </div>
        <span class="pill ${sec.present ? "pill-ok" : "pill-miss"}">${sec.present ? t("present") : t("missing")}</span>
      </div>
    `
    )
    .join("");

  const seo = report.seo;
  const rows = [
    ["<title>", seo.title ? `${seo.title} (${seo.titleLength} chars)` : "—"],
    ["Meta description", seo.description ? `${seo.descriptionLength} chars` : "—"],
    ["Canonical URL", seo.canonical || "—"],
    ["<h1> count", String(seo.h1Count)],
    ["OpenGraph (og:title / og:image)", seo.ogTitle || seo.ogImage ? "Configured" : "Missing"],
    ["Images (missing alt)", `${seo.imagesTotal} total / ${seo.imagesMissingAlt} missing alt`],
    ["Links (internal / external)", `${seo.linksInternal} / ${seo.linksExternal}`]
  ];

  document.getElementById("seo-dl").innerHTML = rows
    .map(
      ([k, v]) => `
      <div class="seo-row">
        <dt class="mono">${escapeHtml(k)}</dt>
        <dd>${escapeHtml(v)}</dd>
      </div>
    `
    )
    .join("");
}

function saveToHistory(report) {
  let list = [];
  try {
    list = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
  } catch {}
  list = list.filter((item) => item.finalUrl !== report.finalUrl);
  list.unshift({
    finalUrl: report.finalUrl,
    score: report.score,
    statusCode: report.statusCode,
    latencyMs: report.latencyMs,
    report
  });
  localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 6)));
  renderHistory();
}

function renderHistory() {
  let list = [];
  try {
    list = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
  } catch {}
  const el = document.getElementById("history-list");
  if (!list.length) {
    el.innerHTML = `<p style="color:var(--text-muted);font-size:0.86rem">${t("empty_history")}</p>`;
    return;
  }
  el.innerHTML = list
    .map(
      (item, idx) => `
      <div class="history-item" data-history-idx="${idx}">
        <span class="mono">${escapeHtml(item.finalUrl)}</span>
        <span class="mono"><strong>${item.score}/100</strong> · HTTP ${item.statusCode} · ${item.latencyMs}ms</span>
      </div>
    `
    )
    .join("");
}

async function runAudit(url) {
  const statusEl = document.getElementById("scan-status");
  const btn = document.getElementById("run-audit-btn");
  statusEl.classList.remove("is-error");
  statusEl.textContent = t("btn_auditing");
  btn.disabled = true;

  try {
    const res = await fetch(`/api/audit?url=${encodeURIComponent(url)}`);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    renderReport(data);
    saveToHistory(data);
    lastStatusKey = "status_live";
    statusEl.textContent = t("status_live");
  } catch (err) {
    lastStatusKey = null;
    statusEl.classList.add("is-error");
    statusEl.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const savedTheme = localStorage.getItem("pa_theme") || "light";
  document.documentElement.setAttribute("data-theme", savedTheme);

  renderReport(SAMPLE_REPORT);
  lastStatusKey = "status_sample";
  applyLanguage(currentLang);

  document.getElementById("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("pa_theme", next);
  });

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });

  document.getElementById("scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const url = document.getElementById("url-input").value.trim();
    if (url) runAudit(url);
  });

  document.querySelectorAll(".preset-chip[data-url]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("url-input").value = btn.dataset.url;
      runAudit(btn.dataset.url);
    });
  });

  document.getElementById("load-sample-btn").addEventListener("click", () => {
    renderReport(SAMPLE_REPORT);
    lastStatusKey = "status_sample";
    document.getElementById("scan-status").classList.remove("is-error");
    document.getElementById("scan-status").textContent = t("status_sample");
  });

  document.getElementById("history-list").addEventListener("click", (e) => {
    const row = e.target.closest("[data-history-idx]");
    if (!row) return;
    const list = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    const entry = list[Number(row.dataset.historyIdx)];
    if (entry && entry.report) {
      document.getElementById("url-input").value = entry.finalUrl;
      renderReport(entry.report);
    }
  });

  document.getElementById("clear-history-btn").addEventListener("click", () => {
    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
  });

  document.getElementById("export-json-btn").addEventListener("click", () => {
    if (!lastReport) return;
    const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "pyaudit-report.json";
    a.click();
  });

  document.getElementById("export-md-btn").addEventListener("click", () => {
    if (!lastReport) return;
    const r = lastReport;
    const md = [
      `# PyAudit Report — ${r.finalUrl}`,
      `- **Score:** ${r.score}/100`,
      `- **HTTP Status:** ${r.statusCode} (${r.latencyMs} ms)`,
      `- **Stack:** ${r.stack.join(", ")}`,
      `\n## Security Headers`,
      ...r.security.map((s) => `- **${s.header}:** ${s.present ? s.value : "Missing"}`),
      `\n## Recommendations`,
      ...(r.recommendations.length ? r.recommendations.map((x) => `- ${x}`) : ["- None"])
    ].join("\n");
    const blob = new Blob([md], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "pyaudit-report.md";
    a.click();
  });
});
