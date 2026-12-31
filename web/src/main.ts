import { recordAad } from "./aad";
import { sealToPublicKey } from "./hpke";

interface Identity {
  sub: string;
  email: string;
  name: string;
  iat: number;
  source: string;
}

interface Me {
  identity: Identity;
  admin: boolean;
  status: string;
  onboarding: boolean;
  passkeyCount: number;
  passkeyStepUpExpiresAt: number;
  csrf: string;
  logoutUrl: string;
  reauthRequired?: boolean;
  reauthUrl?: string;
  accessConfigured: boolean;
  version?: string;
  vaultUrl: string;
  relayUrl: string;
  webAuthn?: { rpId: string; origin: string; ready: boolean };
}

let me: Me | null = null;
let createdRelay: { id: string; name: string; url: string; token: string; rotated: boolean } | null = null;

const ICONS: Record<string, string> = {
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="2"/><path d="M12 13v3"/></svg>`,
  plug: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  activity: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>`,
  scroll: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>`,
  key: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>`,
  book: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>`,
  logout: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  lock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
};

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatTime(ms: number | null | undefined): string {
  if (!ms) return `<span class="subtle">—</span>`;
  const iso = new Date(ms).toISOString();
  return `<time class="tabular" data-epoch="${ms}" datetime="${esc(iso)}" title="${esc(iso)}">${esc(iso)}</time>`;
}

function relativeTimeText(ms: number): string {
  try {
    return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }).format(new Date(ms));
  } catch {
    return new Date(ms).toISOString();
  }
}

function statusBadge(status: string): string {
  return `<span class="badge status-${esc(status)}">${esc(status)}</span>`;
}
function kindBadge(kind: string): string {
  return `<span class="badge kind-${esc(kind)}">${esc(kind)}</span>`;
}
function riskBadge(risk: string): string {
  return `<span class="badge risk-${esc(risk)}">${esc(risk)}</span>`;
}

function navItem(href: string, label: string, icon: string, active: string): string {
  return `<a class="nav-item${active === href ? " active" : ""}" href="${href}">${icon}<span>${label}</span></a>`;
}

function layout(title: string, content: string, active = "", narrow = false): string {
  if (!me) return `<main class="public-main"><section class="card"><h1>Loading…</h1></section></main>`;
  const initial = (me.identity.email.trim()[0] ?? "?").toUpperCase();
  const sourceLabel = me.identity.source === "access" ? "Cloudflare Access" : "Local Dev";
  const adminNav = me.admin && !me.onboarding
    ? `<div class="nav-group">
        <div class="nav-label">Workspace</div>
        ${navItem("/admin", "Connections", ICONS.plug!, active)}
        ${navItem("/admin/relays", "Relays", ICONS.key!, active)}
        ${navItem("/admin/access", "People &amp; Access", ICONS.users!, active)}
        ${navItem("/admin/sessions", "All Sessions", ICONS.activity!, active)}
        ${navItem("/admin/audit", "Audit Log", ICONS.scroll!, active)}
      </div>`
    : "";
  const accountNav = me.onboarding
    ? ""
    : `<div class="nav-group">
          <div class="nav-label">Account</div>
          ${navItem("/account/sessions", "Your Sessions", ICONS.activity!, active)}
          ${navItem("/account/passkeys", "Passkeys", ICONS.key!, active)}
          <a class="nav-item" href="/" data-native="1">${ICONS.book}<span>Agent Guide</span></a>
        </div>`;
  const logout =
    me.identity.source === "access"
      ? `<a class="signout-link" href="${esc(me.logoutUrl)}" data-native="1">${ICONS.logout}<span>Sign out</span></a>`
      : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(title)} — Claimcheck</title>
  <link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <a class="brand-link" href="${me.onboarding ? "/account/onboarding" : me.admin ? "/admin" : "/account/sessions"}">
        <span class="brand-mark">${ICONS.shield}</span>
        <span class="brand-text">
          <span class="brand-name">Claimcheck</span>
          <span class="brand-sub">Credential Broker</span>
        </span>
      </a>
      <nav class="sidebar-nav" aria-label="Primary">
        ${adminNav}
        ${accountNav}
      </nav>
      <div class="sidebar-footer">
        <div class="user-chip">
          <span class="user-avatar">${esc(initial)}</span>
          <span class="user-meta">
            <span class="user-email" title="${esc(me.identity.email)}">${esc(me.identity.email)}</span>
            <span class="user-source">${esc(sourceLabel)}</span>
          </span>
        </div>
        ${logout}
        <div class="app-version mono subtle">Claimcheck v${esc(me.version ?? "dev")}</div>
      </div>
    </aside>
    <div class="shell-main">
      <main class="${narrow ? "content-narrow" : "content"}">${content}</main>
    </div>
  </div>
  <script type="module" src="/assets/app.js"></script>
</body>
</html>`;
}

async function api(path: string, options: { method?: string; body?: unknown; plainBody?: string } = {}): Promise<any> {
  const method = (options.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: string | undefined;
  if (options.plainBody !== undefined) {
    body = options.plainBody;
    headers["Content-Type"] = "application/json";
  } else if (options.body !== undefined) {
    body = JSON.stringify(options.body);
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && method !== "HEAD") {
    headers["X-CSRF-Token"] = me?.csrf ?? "";
  }
  const response = await fetch(path, { method, credentials: "same-origin", headers, body });
  const data = (await response.json().catch(() => ({}))) as Record<string, any>;
  if (!response.ok) {
    if (typeof data.reauthUrl === "string" && data.reauthUrl) {
      return await redirectToReauth(data.reauthUrl);
    }
    if (data.error === "onboarding_required" && location.pathname !== "/account/onboarding") {
      window.location.assign("/account/onboarding");
    }
    if (response.status === 401 && path !== "/api/me") {
      showAccessRequired();
    }
    const message = typeof data.detail === "string" ? data.detail : typeof data.error === "string" ? data.error : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return data;
}

function redirectToReauth(url: string): Promise<never> {
  window.location.replace(url);
  return new Promise<never>(() => {});
}

function accessSessionIsStale(): boolean {
  if (!me || me.identity.source !== "access") return false;
  if (me.reauthRequired) return true;
  const iat = Number(me.identity.iat ?? 0);
  if (!Number.isFinite(iat) || iat <= 0) return false;
  return Date.now() - iat > 15 * 60 * 1000 - 5000;
}

async function ensureFreshAccess(): Promise<boolean> {
  if (!accessSessionIsStale()) return true;
  const next = location.pathname + location.search;
  const data = (await api(`/api/me?next=${encodeURIComponent(next)}`)) as Me;
  me = data;
  if (data.reauthRequired && typeof data.reauthUrl === "string" && data.reauthUrl) {
    window.location.replace(data.reauthUrl);
    return false;
  }
  return true;
}

function showAccessRequired(): void {
  const app = document.getElementById("app")!;
  app.innerHTML = `<main class="public-main"><section class="card card-accent"><div class="approve-header"><span class="approve-icon">${ICONS.shield}</span><div><h1>Access required</h1><p class="page-subtitle">This page is protected by Cloudflare Access. Sign in to continue.</p></div></div><div class="actions"><a class="button primary" href="${esc(location.pathname)}" data-native="1">Sign in</a><a class="button ghost" href="/" data-native="1">Back home</a></div></section></main>`;
}

function renderError(title: string, error: unknown): void {
  const message = error instanceof Error ? error.message : "Request failed";
  setApp(layout(title, `<section class="card"><h1>${esc(title)}</h1><div class="alert danger">${esc(message)}</div><div class="actions"><a class="button" href="/admin">Back to workspace</a></div></section>`, "", true));
}

function setApp(html: string): void {
  const app = document.getElementById("app")!;
  app.innerHTML = html;
  for (const el of Array.from(document.querySelectorAll<HTMLElement>("time[data-epoch]"))) {
    const epoch = Number(el.dataset.epoch ?? "");
    if (Number.isFinite(epoch) && epoch > 0) el.textContent = relativeTimeText(epoch);
  }
  bindCopyButtons();
}

function bindCopyButtons(): void {
  for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>("button[data-copy-target]"))) {
    button.addEventListener("click", async () => {
      const target = document.querySelector<HTMLInputElement>(button.dataset.copyTarget ?? "");
      if (!target) return;
      const old = button.textContent ?? "";
      try {
        await navigator.clipboard.writeText(target.value);
        target.select();
        button.textContent = "Copied";
        window.setTimeout(() => (button.textContent = old), 1600);
      } catch {
        target.select();
        button.textContent = "Select and copy";
      }
    });
  }
}

function messagePage(title: string, message: string, statusClass = "warn"): string {
  return `<section class="card"><h1>${esc(title)}</h1><div class="alert ${esc(statusClass)}">${esc(message)}</div><div class="actions"><a class="button" href="${me?.admin ? "/admin" : "/account/sessions"}">Back to workspace</a><a class="button ghost" href="/" data-native="1">Agent Guide</a></div></section>`;
}

function setMessagePage(title: string, message: string, statusClass = "warn"): void {
  setApp(layout(title, messagePage(title, message, statusClass), "", true));
}

// ── Admin: Connections ─────────────────────────────────────────────────────

async function viewAdminConnections(): Promise<void> {
  const data = await api("/api/admin/connections");
  const connections: any[] = data.connections ?? [];
  const activeCount = connections.filter((c) => c.status === "active").length;
  const rows = connections
    .map(
      (c) => `<tr>
        <td><a class="cell-title" href="/admin/connections/${esc(c.id)}">${esc(c.name)}</a><div class="cell-sub mono">${esc(c.id)}</div></td>
        <td><span class="mono pill">${esc(c.service)}</span></td>
        <td>${kindBadge(c.kind)}</td>
        <td class="mono tabular">v${c.currentVersion}</td>
        <td>${statusBadge(c.status)}</td>
        <td class="muted">${esc(c.description) || `<span class="subtle">—</span>`}</td>
      </tr>`,
    )
    .join("");
  const content = `<div class="page-header">
      <div class="page-header-text">
        <h1>Connections</h1>
        <p class="page-subtitle">Write-only encrypted credentials sealed in your browser and injected at the relay.</p>
      </div>
      <a class="button primary" href="/admin/connections/new">${ICONS.plus}<span>Add connection</span></a>
    </div>
    ${!data.accessConfigured ? `<div class="alert warn">Cloudflare Access is not configured on this deployment (development mode).</div>` : ""}
    <div class="stats-grid">
      <div class="stat-tile"><div class="stat-label">Total Connections</div><div class="stat-value">${connections.length}</div></div>
      <div class="stat-tile"><div class="stat-label">Active Connections</div><div class="stat-value">${activeCount}</div></div>
      <div class="stat-tile"><div class="stat-label">Global Kill Switch</div><div class="stat-value">${data.killSwitch ? statusBadge("revoked") : statusBadge("active")}</div></div>
    </div>
    <section class="card">
      <div class="card-header"><h2>Sealed Connections</h2><span class="subtle mono">${connections.length} total</span></div>
      ${rows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Connection</th><th>Service</th><th>Kind</th><th>Version</th><th>Status</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state">No connections yet. Click <strong>Add connection</strong> to seal your first credential.</div>`}
    </section>
    <section class="card card-danger">
      <div class="row-between">
        <div><h2>Global Kill Switch</h2><p class="muted">When enabled, every relay authorization call is denied immediately without a redeploy.</p></div>
        <form id="kill-switch-form" class="inline">
          <input type="hidden" name="state" value="${data.killSwitch ? "off" : "on"}">
          <button class="button ${data.killSwitch ? "primary" : "danger"}" type="submit">${data.killSwitch ? "Turn kill switch off" : "Turn kill switch on"}</button>
        </form>
      </div>
    </section>`;
  setApp(layout("Connections", content, "/admin"));
  const killForm = document.getElementById("kill-switch-form") as HTMLFormElement | null;
  killForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const state = new FormData(killForm).get("state");
      await api("/api/admin/kill-switch", { method: "POST", body: { state } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not change the kill switch.");
    }
  });
}

const PRESETS: Record<string, { kind: "http" | "postgres"; service: string; name?: string; origin?: string; basePath?: string; header?: string; scheme?: string }> = {
  cloudflare: { kind: "http", service: "cloudflare", name: "Cloudflare", origin: "https://api.cloudflare.com/client/v4/", basePath: "/client/v4/", header: "Authorization", scheme: "Bearer" },
  github: { kind: "http", service: "github", name: "GitHub", origin: "https://api.github.com", basePath: "/", header: "Authorization", scheme: "Bearer" },
  vercel: { kind: "http", service: "vercel", name: "Vercel", origin: "https://api.vercel.com", basePath: "/", header: "Authorization", scheme: "Bearer" },
  "fly-machines": { kind: "http", service: "fly", name: "Fly Machines", origin: "https://api.machines.dev/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
  "fly-registry": { kind: "http", service: "fly-registry", name: "Fly Registry", origin: "https://registry.fly.io/v2/", basePath: "/v2/", header: "Authorization", scheme: "Basic" },
  openai: { kind: "http", service: "openai", name: "OpenAI", origin: "https://api.openai.com/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
  anthropic: { kind: "http", service: "anthropic", name: "Anthropic", origin: "https://api.anthropic.com/v1/", basePath: "/v1/", header: "x-api-key", scheme: "" },
  stripe: { kind: "http", service: "stripe", name: "Stripe", origin: "https://api.stripe.com/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
  linear: { kind: "http", service: "linear", name: "Linear", origin: "https://api.linear.app", basePath: "/", header: "Authorization", scheme: "" },
  postgres: { kind: "postgres", service: "postgres", name: "Postgres" },
  custom: { kind: "http", service: "", origin: "", basePath: "/", header: "Authorization", scheme: "Bearer" },
};

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
}

async function viewConnectionForm(mode: "create" | "rotate", id?: string): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  let connection: { id: string; name: string; description: string; service: string; kind: string; version: number; requirePasskey?: boolean } | undefined;
  let rotateSettings: Record<string, any> = {};
  if (mode === "rotate" && id) {
    const detail = await api(`/api/admin/connections/${encodeURIComponent(id)}`);
    const c = detail.connection;
    rotateSettings = (detail.settings ?? {}) as Record<string, any>;
    connection = { id: c.id, name: c.name, description: c.description, service: c.service, kind: c.kind, version: c.currentVersion + 1, requirePasskey: c.requirePasskey };
  }
  const rotate = mode === "rotate" && connection;
  const initialKind = rotate ? connection!.kind : "http";
  const title = rotate ? `Rotate ${connection!.id}` : "Add connection";
  const valueOr = (key: string, fallback: string): string => esc(rotate ? String(rotateSettings[key] ?? fallback) : fallback);
  const capsDefault = "read: GET, HEAD, OPTIONS\nwrite: POST, PUT, PATCH, DELETE";
  const capsValue = rotate && rotateSettings.capabilities ? formatCapabilities(rotateSettings.capabilities) : capsDefault;
  const allowedHeaders = rotate && Array.isArray(rotateSettings.allowedRequestHeaders)
    ? rotateSettings.allowedRequestHeaders.join(", ")
    : "Accept, Content-Type, User-Agent";
  const maxTtl = valueOr("maxTtlSeconds", "900");
  const defaultTtl = valueOr("defaultTtlSeconds", "300");
  const maxBody = valueOr("maxBodyBytes", initialKind === "postgres" ? "65536" : "5242880");
  const requirePasskey = rotate ? Boolean(rotateSettings.requirePasskey ?? connection!.requirePasskey) : false;
  const content = `<div class="page-header">
      <div class="page-header-text">
        <div class="breadcrumb"><a href="/admin">Connections</a><span>/</span><span>${rotate ? esc(connection!.id) : "New"}</span></div>
        <h1>${esc(title)}</h1>
        <p class="page-subtitle">Sealed in your browser with HPKE before upload — plaintext never reaches the server or database. ${rotate ? `Creates version ${connection!.version} (current is v${connection!.version - 1}); existing sessions stay pinned to their approved version.` : "Pick a preset or enter your API URL and key below."}</p>
      </div>
    </div>
    <section class="card">
      <form id="connection-form" data-mode="${rotate ? "rotate" : "create"}"
            data-connection-id="${esc(rotate ? connection!.id : "")}"
            data-version="${rotate ? connection!.version : 1}"
            data-service="${esc(rotate ? connection!.service : "")}"
            data-kind="${esc(initialKind)}"
            data-endpoint="${rotate ? `/api/admin/connections/${encodeURIComponent(connection!.id)}/versions` : "/api/admin/connections"}">
        <div id="form-error" class="alert danger" hidden></div>
        ${rotate
          ? `<dl class="facts"><div><dt>Connection ID</dt><dd class="mono">${esc(connection!.id)}</dd></div><div><dt>Service</dt><dd class="mono">${esc(connection!.service)}</dd></div><div><dt>Type</dt><dd>${kindBadge(connection!.kind)}</dd></div></dl>`
          : `<div class="form-section"><div class="form-section-title">Quick preset</div><div class="preset-bar" role="group" aria-label="Service presets">
              ${Object.entries({ ...PRESETS, "custom": PRESETS.custom! }).map(([key, p]) => `<button type="button" class="preset-btn${key === "custom" ? " active" : ""}" data-preset="${esc(key)}">${esc(p.name ?? (key === "custom" ? "Custom HTTP" : key))}</button>`).join("")}
            </div></div>`}
        <div class="form-section">
          <div class="form-section-title">Basics</div>
          <div class="field-grid">
            <label class="field">Name <input name="name" required maxlength="120" value="${esc(rotate ? connection!.name : "")}" placeholder="GitHub API"></label>
            ${rotate ? "" : `<label class="field">Connection ID <input name="id" required maxlength="63" pattern="[a-z0-9][a-z0-9-]{1,62}" placeholder="auto-generated"><span class="field-hint" id="connection-id-preview">auto-generated</span></label>`}
            <label class="field">Description <input name="description" maxlength="500" value="${esc(rotate ? connection!.description : "")}" placeholder="What is this credential for?"></label>
            <label class="field">Type <select id="connection-kind" name="kind"${rotate ? " disabled" : ""}>
              <option value="http"${initialKind === "http" ? " selected" : ""}>HTTP API</option>
              <option value="postgres"${initialKind === "postgres" ? " selected" : ""}>Postgres</option>
            </select></label>
            <label class="field">Service key <input name="service" required maxlength="63" value="${esc(rotate ? connection!.service : "")}" placeholder="e.g. github, cloudflare, postgres"${rotate ? " readonly" : ""}></label>
          </div>
        </div>
        <div class="form-section" data-kind-field="http"${initialKind === "postgres" ? " hidden" : ""}>
          <div class="form-section-title">HTTP upstream & credential</div>
          <div class="field-grid">
            <label class="field">API URL <input name="origin" type="url" value="${valueOr("origin", "")}" placeholder="https://api.github.com"><span class="field-hint">Origin only; path is configured below.</span></label>
            <label class="field">Base path <input name="basePath" value="${valueOr("basePath", "/")}" placeholder="/"><span class="field-hint">Path prefix prepended to relayed paths.</span></label>
            <label class="field">Credential header <input name="credentialHeader" value="${valueOr("credentialHeader", "Authorization")}" placeholder="Authorization"></label>
            <label class="field">Scheme <input name="credentialScheme" value="${valueOr("credentialScheme", "Bearer")}" placeholder="Bearer"></label>
            <label class="field">Credential secret <input name="credentialSecret" type="password" autocomplete="off" placeholder="${rotate ? "Paste the replacement secret — sealed in this browser" : "Paste secret — sealed in this browser"}"><span class="field-hint">For HTTP Basic (Fly Registry), use scheme <span class="mono">Basic</span> and paste <span class="mono">base64("x:&lt;fly-token&gt;")</span>, not the raw token.</span></label>
          </div>
          <label class="field">Capabilities <textarea id="connection-capabilities" name="capabilities" rows="3" placeholder="read: GET, HEAD, OPTIONS&#10;write: POST, PUT, PATCH, DELETE">${esc(capsValue)}</textarea><span class="field-hint">One per line: <span class="mono">name: METHOD, METHOD</span>.</span></label>
          <label class="field">Allowed request headers <input name="allowedRequestHeaders" value="${esc(allowedHeaders)}"></label>
        </div>
        <div class="form-section" data-kind-field="postgres"${initialKind === "postgres" ? "" : " hidden"}>
          <div class="form-section-title">Postgres upstream</div>
          <div class="field-grid">
            <label class="field">Host <input name="pgHost" value="${valueOr("host", "")}" placeholder="db.example.com"></label>
            <label class="field">Port <input name="pgPort" type="number" value="${valueOr("port", "5432")}"></label>
            <label class="field">Database <input name="pgDatabase" value="${valueOr("database", "")}" placeholder="postgres"></label>
            <label class="field">User <input name="pgUser" value="${valueOr("user", "")}" placeholder="app_user"></label>
            <label class="field">Password <input name="pgPassword" type="password" autocomplete="off"></label>
            <label class="field">SSL mode <select name="pgSslMode"><option value="verify-full"${rotate && String(rotateSettings.sslMode ?? "verify-full") === "verify-full" ? " selected" : ""}>verify-full</option><option value="require"${rotate && rotateSettings.sslMode === "require" ? " selected" : ""}>require</option><option value="disable"${rotate && rotateSettings.sslMode === "disable" ? " selected" : ""}>disable</option></select></label>
            <label class="field">Timeout ms <input name="timeoutMs" type="number" value="${valueOr("timeoutMs", "15000")}"></label>
          </div>
        </div>
        <div class="form-section">
          <div class="form-section-title">Limits & approval</div>
          <div class="field-grid">
            <label class="field">Max TTL seconds <input name="maxTtlSeconds" type="number" value="${maxTtl}" min="60" max="3600"></label>
            <label class="field">Default TTL seconds <input name="defaultTtlSeconds" type="number" value="${defaultTtl}" min="60" max="3600"></label>
            <label class="field">Max body bytes <input name="maxBodyBytes" type="number" value="${maxBody}"></label>
            <label class="field checkbox-field"><input name="requirePasskey" type="checkbox"${requirePasskey ? " checked" : ""}> <span>Require a passkey at approval</span></label>
          </div>
        </div>
        <div class="form-actions">
          <button class="button primary" type="submit">${rotate ? "Seal & create version" : "Seal & create connection"}</button>
          <a class="button ghost" href="/admin">Cancel</a>
        </div>
      </form>
    </section>`;
  setApp(layout(title, content, "/admin"));
  bindConnectionForm();
}

function bindConnectionForm(): void {
  const form = document.querySelector<HTMLFormElement>("#connection-form");
  if (!form) return;
  const kindSelect = form.querySelector<HTMLSelectElement>("#connection-kind");
  const capabilitiesInput = form.querySelector<HTMLTextAreaElement>("#connection-capabilities");
  const nameInput = form.querySelector<HTMLInputElement>('input[name="name"]');
  const idInput = form.querySelector<HTMLInputElement>('input[name="id"]');
  const serviceInput = form.querySelector<HTMLInputElement>('input[name="service"]');
  const originInput = form.querySelector<HTMLInputElement>('input[name="origin"]');
  const basePathInput = form.querySelector<HTMLInputElement>('input[name="basePath"]');
  const headerInput = form.querySelector<HTMLInputElement>('input[name="credentialHeader"]');
  const schemeInput = form.querySelector<HTMLInputElement>('input[name="credentialScheme"]');
  const idPreview = form.querySelector<HTMLElement>("#connection-id-preview");
  let idTouched = false;
  let serviceTouched = false;
  const syncId = () => {
    if (!nameInput || !idInput || idTouched) return;
    const slug = slugify(nameInput.value);
    idInput.value = slug;
    if (idPreview) idPreview.textContent = slug || "auto-generated";
    if (serviceInput && !serviceTouched && slug) serviceInput.value = slug.split("-")[0] ?? slug;
  };
  nameInput?.addEventListener("input", syncId);
  idInput?.addEventListener("input", () => {
    idTouched = idInput.value.trim().length > 0;
    if (idPreview) idPreview.textContent = idInput.value.trim() || "auto-generated";
  });
  serviceInput?.addEventListener("input", () => {
    serviceTouched = serviceInput.value.trim().length > 0;
  });
  const applyKind = (kind: string) => {
    for (const field of Array.from(form.querySelectorAll<HTMLElement>("[data-kind-field]"))) {
      field.hidden = field.dataset.kindField !== kind;
    }
    if (capabilitiesInput) capabilitiesInput.disabled = kind === "postgres";
  };
  kindSelect?.addEventListener("change", () => applyKind(kindSelect.value));
  if (kindSelect) applyKind(form.dataset.kind === "rotate" ? (form.dataset.kind ?? "http") : kindSelect.value);
  const presetButtons = Array.from(form.querySelectorAll<HTMLButtonElement>("[data-preset]"));
  for (const button of presetButtons) {
    button.addEventListener("click", () => {
      const preset = PRESETS[button.dataset.preset ?? "custom"];
      if (!preset) return;
      for (const b of presetButtons) b.classList.toggle("active", b === button);
      if (kindSelect) {
        kindSelect.value = preset.kind;
        applyKind(preset.kind);
      }
      if (serviceInput && preset.service) {
        serviceInput.value = preset.service;
        serviceTouched = true;
      }
      if (nameInput && preset.name && (!nameInput.value.trim() || Object.values(PRESETS).some((p) => p.name === nameInput.value.trim()))) {
        nameInput.value = preset.name;
        idTouched = false;
        syncId();
      }
      if (preset.kind === "http") {
        if (originInput && preset.origin !== undefined) originInput.value = preset.origin;
        if (basePathInput && preset.basePath !== undefined) basePathInput.value = preset.basePath;
        if (headerInput && preset.header !== undefined) headerInput.value = preset.header;
        if (schemeInput && preset.scheme !== undefined) schemeInput.value = preset.scheme;
      }
    });
  }
  if (!form.dataset.mode || form.dataset.mode === "create") syncId();
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (idInput && !idInput.value.trim() && nameInput?.value.trim()) idInput.value = slugify(nameInput.value);
    void submitConnectionForm(form);
  });
}

function parseCapabilities(raw: string): Record<string, { methods: string[]; risk: string }> {
  const out: Record<string, { methods: string[]; risk: string }> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const index = trimmed.indexOf(":");
    if (index <= 0) throw new Error(`capability line needs "name: METHOD, METHOD": ${trimmed}`);
    const name = trimmed.slice(0, index).trim().toLowerCase();
    const methods = trimmed.slice(index + 1).split(",").map((m) => m.trim().toUpperCase()).filter(Boolean);
    if (!name || methods.length === 0) throw new Error(`capability line is incomplete: ${trimmed}`);
    out[name] = { methods, risk: "read" };
  }
  if (Object.keys(out).length === 0) throw new Error("at least one capability is required");
  return out;
}

function formatCapabilities(raw: Record<string, any>): string {
  return Object.entries(raw)
    .map(([name, info]: [string, any]) => `${name}: ${(Array.isArray(info?.methods) ? info.methods : []).join(", ")}`)
    .join("\n");
}

async function submitConnectionForm(form: HTMLFormElement): Promise<void> {
  const errorBox = document.querySelector<HTMLElement>("#form-error");
  const showError = (message: string) => {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    }
  };
  if (errorBox) errorBox.hidden = true;
  const value = (name: string): string =>
    form.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`[name="${name}"]`)?.value.trim() ?? "";
  try {
    const mode = form.dataset.mode === "rotate" ? "rotate" : "create";
    const id = mode === "rotate" ? (form.dataset.connectionId ?? "") : value("id").toLowerCase();
    const service = mode === "rotate" ? (form.dataset.service ?? "") : value("service").toLowerCase();
    const kind = mode === "rotate" ? (form.dataset.kind ?? "http") : (form.querySelector<HTMLSelectElement>("#connection-kind")?.value ?? "http");
    const version = mode === "rotate" ? Number(form.dataset.version ?? "1") : 1;
    if (!id) throw new Error("Connection ID is required");
    if (!service) throw new Error("Service key is required");
    if (!Number.isInteger(version) || version < 1) throw new Error("Invalid version");
    const key = (await api("/api/admin/seal-key")) as { kid: string; publicKey: string };
    if (!key.kid || !key.publicKey) throw new Error("Vault public key response is malformed");
    const requirePasskey = Boolean(form.querySelector<HTMLInputElement>('input[name="requirePasskey"]')?.checked);
    let body: Record<string, unknown>;
    if (kind === "postgres") {
      const host = value("pgHost");
      const database = value("pgDatabase");
      const user = value("pgUser");
      const password = value("pgPassword");
      if (!host) throw new Error("Database host is required");
      if (!database) throw new Error("Database name is required");
      if (!user) throw new Error("Database user is required");
      if (!password) throw new Error("Database password is required");
      body = {
        v: 1, kind, service, host, port: Number(value("pgPort") || "5432"), database, user, password,
        sslMode: value("pgSslMode") || "verify-full",
        maxTtlSeconds: Number(value("maxTtlSeconds") || "900"),
        defaultTtlSeconds: Number(value("defaultTtlSeconds") || "300"),
        maxBodyBytes: Number(value("maxBodyBytes") || "65536"),
        timeoutMs: Number(value("timeoutMs") || "15000"),
        requirePasskey,
      };
    } else {
      const secret = value("credentialSecret");
      if (!secret) throw new Error("Credential secret is required");
      const scheme = value("credentialScheme");
      if (scheme.toLowerCase() === "basic") {
        let decoded = "";
        try {
          decoded = atob(secret);
        } catch {
          decoded = "";
        }
        if (!decoded.includes(":")) {
          throw new Error('HTTP Basic secret must be base64("username:password") — for Fly Registry use base64("x:<fly-token>").');
        }
      }
      let origin = value("origin");
      if (!origin) throw new Error("API URL is required");
      let basePath = value("basePath") || "/";
      try {
        const parsed = new URL(origin);
        if (parsed.pathname && parsed.pathname !== "/" && basePath === "/") {
          basePath = parsed.pathname.endsWith("/") ? parsed.pathname : `${parsed.pathname}/`;
        }
        origin = parsed.origin;
      } catch {
        // server reports validation error
      }
      body = {
        v: 1, kind, service, origin, basePath,
        injection: { header: value("credentialHeader") || "Authorization", scheme, secret },
        capabilities: parseCapabilities(value("capabilities")),
        maxTtlSeconds: Number(value("maxTtlSeconds") || "900"),
        defaultTtlSeconds: Number(value("defaultTtlSeconds") || "300"),
        allowedRequestHeaders: value("allowedRequestHeaders").split(",").map((s) => s.trim()).filter(Boolean),
        maxBodyBytes: Number(value("maxBodyBytes") || "5242880"),
        requirePasskey,
      };
    }
    const aad = recordAad({ connectionId: id, version, service, kind, kid: key.kid });
    const envelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: key.publicKey,
      kid: key.kid,
      aad,
    });
    const payload = mode === "rotate" ? { envelope, name: value("name"), description: value("description") } : { id, name: value("name"), description: value("description"), service, kind, envelope };
    const result = await api(form.dataset.endpoint ?? "/api/admin/connections", { method: "POST", body: payload });
    window.history.pushState({}, "", `/admin/connections/${encodeURIComponent(result.connectionId ?? id)}`);
    await render();
  } catch (error) {
    showError(error instanceof Error ? error.message : "Save failed");
  } finally {
    const secretInput = form.querySelector<HTMLInputElement>('input[name="credentialSecret"]');
    if (secretInput) secretInput.value = "";
    const pgPassword = form.querySelector<HTMLInputElement>('input[name="pgPassword"]');
    if (pgPassword) pgPassword.value = "";
  }
}

async function viewConnectionDetail(id: string): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api(`/api/admin/connections/${encodeURIComponent(id)}`);
  const c = data.connection;
  const versions: any[] = data.versions ?? [];
  const permissions: any[] = data.permissions ?? [];
  const relays: any[] = data.relays ?? [];
  const assigned = new Set<string>(data.assignedRelayIds ?? []);
  const versionRows = versions
    .map(
      (v) => `<tr>
        <td class="mono">v${v.version}</td>
        <td>${statusBadge(v.status)}</td>
        <td class="mono">${esc(v.kid)}</td>
        <td>${formatTime(v.createdAt)}</td>
        <td>${esc(v.createdBy)}</td>
        <td class="cell-right">${v.status === "active" ? `<form data-action="/api/admin/connections/${esc(c.id)}/versions/${v.version}/revoke" data-confirm="Revoke this version? Existing sessions pinned to it will be denied." class="inline"><button class="button danger small" type="submit">Revoke</button></form>` : ""}</td>
      </tr>`,
    )
    .join("");
  const grantRows = permissions
    .map(
      (p) => `<tr>
        <td><span class="pill">${esc(p.subjectType ?? p.subject_type)}</span></td>
        <td>${esc(p.subjectLabel ?? p.subject_label)}</td>
        <td><span class="mono pill">${esc(p.capability)}</span></td>
        <td class="cell-right"><form data-action="/api/admin/access/${esc(p.id)}/delete" class="inline"><button class="button danger small" type="submit">Remove</button></form></td>
      </tr>`,
    )
    .join("");
  const relayOptions = relays.length
    ? `<form id="connection-relays-form"><div class="relay-connection-list">${relays
        .map(
          (relay) => `<label class="relay-connection-option"><input type="checkbox" name="relay" value="${esc(relay.id)}"${assigned.has(relay.id) ? " checked" : ""}${relay.status !== "active" ? " disabled" : ""}><span class="relay-connection-text"><span class="relay-connection-name">${esc(relay.name)} ${relay.status !== "active" ? statusBadge(relay.status) : ""}</span><span class="relay-connection-meta mono">${esc(relay.url || "no URL set")}</span></span></label>`,
        )
        .join("")}</div><div class="actions"><button class="button primary" type="submit">Save relay access</button></div></form>`
    : `<div class="empty-state">No relays provisioned yet. <a href="/admin/relays">Create a relay</a> before agents can call this connection.</div>`;
  const content = `<div class="page-header">
      <div class="page-header-text">
        <div class="breadcrumb"><a href="/admin">Connections</a><span>/</span><span class="mono">${esc(c.id)}</span></div>
        <h1>${esc(c.name)}</h1>
        ${c.description ? `<p class="page-subtitle">${esc(c.description)}</p>` : ""}
      </div>
      <div class="row-actions">
        <a class="button primary" href="/admin/connections/${esc(c.id)}/rotate">Rotate / new version</a>
        ${c.status === "active" ? `<form data-action="/api/admin/connections/${esc(c.id)}/revoke" data-confirm="Revoke every version of this connection? Existing sessions will be denied immediately." class="inline"><button class="button danger" type="submit">Revoke connection</button></form>` : ""}
      </div>
    </div>
    <section class="card">
      <dl class="facts">
        <div><dt>Connection ID</dt><dd class="mono">${esc(c.id)}</dd></div>
        <div><dt>Service</dt><dd class="mono">${esc(c.service)}</dd></div>
        <div><dt>Kind</dt><dd>${kindBadge(c.kind)}</dd></div>
        <div><dt>Status</dt><dd>${statusBadge(c.status)}</dd></div>
        <div><dt>Passkey at approval</dt><dd>${c.requirePasskey ? `<span class="badge passkey-badge">required</span>` : `<span class="subtle">not required</span>`}</dd></div>
      </dl>
      <p class="subtle">Write-only storage: there is no reveal endpoint. The stored body is HPKE-encrypted; rotating creates a new version without exposing the old value.</p>
    </section>
    <section class="card">
      <div class="card-header"><h2>Versions</h2><span class="subtle mono">${versions.length} total</span></div>
      <div class="table-scroll"><table class="grid"><thead><tr><th>Version</th><th>Status</th><th>Key</th><th>Created</th><th>By</th><th></th></tr></thead><tbody>${versionRows}</tbody></table></div>
    </section>
    <section class="card">
      <div class="card-header"><h2>Who can approve and use this connection</h2><a class="button small" href="/admin/access">Manage access</a></div>
      ${grantRows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Subject type</th><th>Subject</th><th>Capability</th><th></th></tr></thead><tbody>${grantRows}</tbody></table></div>` : `<div class="empty-state">No grants yet. Nobody can approve this connection until access is granted.</div>`}
    </section>
    <section class="card">
      <div class="card-header"><h2>Relays allowed to relay this connection</h2><a class="button small" href="/admin/relays">Manage relays</a></div>
      <p class="muted">Agents can only use this credential through an active relay checked here. A connection can be assigned to multiple relays; a relay secret plus an active agent session token is still required to obtain a credential plan.</p>
      ${relayOptions}
    </section>`;
  setApp(layout(c.name, content, "/admin"));
  bindActionForms(async () => { await render(); });
  const relayForm = document.getElementById("connection-relays-form") as HTMLFormElement | null;
  relayForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const relayIds = Array.from(relayForm.querySelectorAll<HTMLInputElement>('input[name="relay"]:checked')).map((i) => i.value);
      await api(`/api/admin/connections/${encodeURIComponent(id)}/relays`, { method: "POST", body: { relayIds } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not update relay access.");
    }
  });
}

function bindActionForms(onSuccess: () => Promise<void> | void): void {
  for (const form of Array.from(document.querySelectorAll<HTMLFormElement>("form[data-action]"))) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) return;
      try {
        await api(form.dataset.action!, { method: "POST", body: {} });
        await onSuccess();
      } catch (error) {
        alert(error instanceof Error ? error.message : "Action failed");
      }
    });
  }
}

// ── Admin: Relays ──────────────────────────────────────────────────────────

function connectionPicker(connections: any[], selected: Set<string>): string {
  if (connections.length === 0) return `<span class="subtle">No connections yet.</span>`;
  return `<div class="relay-connection-list">${connections
    .map(
      (c) => `<label class="relay-connection-option"><input type="checkbox" name="connection" value="${esc(c.id)}"${selected.has(c.id) ? " checked" : ""}${c.status !== "active" ? " disabled" : ""}><span class="relay-connection-text"><span class="relay-connection-name">${esc(c.name)}</span><span class="relay-connection-meta mono">${esc(c.id)} · ${esc(c.service)}</span></span></label>`,
    )
    .join("")}</div>`;
}

function relaySecretNotice(created: { id: string; name: string; url: string; token: string; rotated: boolean }): string {
  return `<section class="card">
    <div class="card-header"><h2>${created.rotated ? "Relay secret rotated" : "Relay provisioned"}</h2><span class="badge status-active">${esc(created.name)}</span></div>
    <div class="alert warn">Copy this secret now. The vault stores only its SHA-256 hash, so it will not be shown again. Put it on the relay as <span class="mono">VAULT_RELAY_TOKEN</span>; do not put it in the agent CLI.</div>
    <div class="field-grid"><label class="field">Relay token<input id="relay-secret-value" class="mono" readonly autocomplete="off" spellcheck="false" value="${esc(created.token)}"><span class="field-hint">Relay <span class="mono">${esc(created.name)}</span> (${esc(created.id)}) at <span class="mono">${esc(created.url)}</span>. Requests must include this token plus the agent/machine's <span class="mono">vs_...</span> session token.</span></label></div>
    <div class="form-actions"><button type="button" class="button" data-copy-target="#relay-secret-value">Copy relay token</button><a class="button ghost" href="/admin/relays/${esc(created.id)}">Manage relay access</a></div>
  </section>`;
}

async function viewRelays(): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api("/api/admin/relays");
  const relays: any[] = data.relays ?? [];
  const connections: any[] = data.connections ?? [];
  const names = new Map(connections.map((c) => [c.id, c.name]));
  const notice = createdRelay ? relaySecretNotice(createdRelay) : "";
  createdRelay = null;
  const activeCount = relays.filter((r) => r.status === "active").length;
  const rows = relays
    .map(
      (relay) => `<tr>
        <td><a class="cell-title" href="/admin/relays/${esc(relay.id)}">${esc(relay.name)}</a><div class="cell-sub mono">${esc(relay.id)}</div></td>
        <td class="mono">${relay.url ? esc(relay.url) : `<span class="subtle">not set</span>`}</td>
        <td>${relay.connectionIds?.length ? relay.connectionIds.map((id: string) => esc(names.get(id) ?? id)).join(", ") : `<span class="subtle">none</span>`}</td>
        <td>${statusBadge(relay.status)}</td>
        <td>${relay.lastUsedAt ? formatTime(relay.lastUsedAt) : `<span class="subtle">never</span>`}</td>
        <td>${relay.status === "active" ? `<a class="button ghost" href="/admin/relays/${esc(relay.id)}">Edit / access</a>` : `<span class="subtle">${relay.revokedAt ? `revoked ${esc(new Date(relay.revokedAt).toISOString())}` : "revoked"}</span>`}</td>
      </tr>`,
    )
    .join("");
  const content = `<div class="page-header"><div class="page-header-text"><h1>Relays</h1><p class="page-subtitle">Provision data-plane relays, publish their base URLs, and choose which credentials each relay may relay.</p></div></div>
    ${notice}
    <div class="stats-grid"><div class="stat-tile"><div class="stat-label">Total Relays</div><div class="stat-value">${relays.length}</div></div><div class="stat-tile"><div class="stat-label">Active Relays</div><div class="stat-value">${activeCount}</div></div></div>
    <section class="card">
      <div class="card-header"><h2>Provision relay</h2><span class="subtle">Each relay gets its own URL, revocable secret, and credential allowlist</span></div>
      <form id="relay-create-form">
        <div class="field-grid">
          <label class="field">Relay name<input name="name" required maxlength="120" placeholder="e.g. fly-claimcheck-relay-sjc"><span class="field-hint">Published in the agent catalog with the relay URL. The generated token is displayed once.</span></label>
          <label class="field">Relay URL<input name="url" type="url" required maxlength="500" placeholder="https://relay.claimcheck.example.com"><span class="field-hint">Public base URL agents use to reach this relay (no path needed).</span></label>
        </div>
        <div class="field"><span class="field-label">Credentials this relay may relay</span>${connectionPicker(connections, new Set())}<span class="field-hint">Only selected connections can be relayed by this relay. You can change this later.</span></div>
        <div class="form-actions"><button class="button primary" type="submit">${ICONS.plus}<span>Create relay</span></button></div>
      </form>
      <p class="muted">A relay secret authorizes only the relay-facing plan endpoint. The vault still requires a valid, unexpired agent/machine session grant and checks that this relay is allowed to relay the requested connection on every call.</p>
    </section>
    <section class="card">
      <div class="card-header"><h2>Registered Relays</h2><span class="subtle mono">${relays.length} total</span></div>
      ${rows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Relay</th><th>URL</th><th>Credentials</th><th>Status</th><th>Last used</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state">No relays provisioned yet. Create one to deploy a standalone Go relay.</div>`}
    </section>`;
  setApp(layout("Relays", content, "/admin/relays"));
  const form = document.getElementById("relay-create-form") as HTMLFormElement | null;
  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const fd = new FormData(form);
      const connectionIds = Array.from(form.querySelectorAll<HTMLInputElement>('input[name="connection"]:checked')).map((i) => i.value);
      const result = await api("/api/admin/relays", { method: "POST", body: { name: fd.get("name"), url: fd.get("url"), connectionIds } });
      createdRelay = result.created;
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not create the relay.");
    }
  });
}

async function viewRelayDetail(id: string): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api(`/api/admin/relays/${encodeURIComponent(id)}`);
  const relay = data.relay;
  const connections: any[] = data.connections ?? [];
  const selected = new Set<string>(data.assignedConnectionIds ?? []);
  const active = relay.status === "active";
  const assignedConnections = connections.filter((c) => selected.has(c.id));
  const facts = `<dl class="facts">
    <div><dt>Relay ID</dt><dd class="mono">${esc(relay.id)}</dd></div>
    <div><dt>Relay URL</dt><dd class="mono">${relay.url ? esc(relay.url) : `<span class="subtle">not set</span>`}</dd></div>
    <div><dt>Status</dt><dd>${statusBadge(relay.status)}</dd></div>
    <div><dt>Created</dt><dd>${formatTime(relay.createdAt)} by ${esc(relay.createdBy)}</dd></div>
    <div><dt>Last used</dt><dd>${relay.lastUsedAt ? formatTime(relay.lastUsedAt) : `<span class="subtle">never</span>`}</dd></div>
    ${relay.revokedAt ? `<div><dt>Revoked</dt><dd>${formatTime(relay.revokedAt)}</dd></div>` : ""}
  </dl>`;
  const content = `<div class="breadcrumb"><a href="/admin/relays">Relays</a><span>/</span><span>${esc(relay.name)}</span></div>
    <div class="page-header">
      <div class="page-header-text"><h1>${esc(relay.name)}</h1><p class="page-subtitle">Public relay endpoint and the credentials it is allowed to relay.</p></div>
      ${active ? `<div class="actions">
        <form id="relay-rotate-form" class="inline" data-confirm="Rotate this relay's secret? The old secret will stop working immediately."><button class="button ghost" type="submit">Rotate secret</button></form>
        <form id="relay-revoke-form" class="inline" data-confirm="Revoke this relay? Its token will stop working immediately."><button class="button danger" type="submit">Revoke relay</button></form>
      </div>` : ""}
    </div>
    <section class="card">${facts}${relay.url ? `<p class="muted">Agents will see this relay as <span class="mono">${esc(relay.name)}</span> at <span class="mono">${esc(relay.url)}</span> for every credential selected below.</p>` : `<div class="alert warn">This relay has no URL yet, so it is omitted from the agent catalog until one is set.</div>`}</section>
    <section class="card">
      <div class="card-header"><h2>Credential access</h2><span class="subtle">${assignedConnections.length} connection${assignedConnections.length === 1 ? "" : "s"}</span></div>
      ${active
        ? `<form id="relay-edit-form">
            <div class="field-grid">
              <label class="field">Relay name<input name="name" required maxlength="120" value="${esc(relay.name)}"></label>
              <label class="field">Relay URL<input name="url" type="url" required maxlength="500" value="${esc(relay.url)}" placeholder="https://relay.claimcheck.example.com"></label>
            </div>
            <div class="field"><span class="field-label">Credentials this relay may relay</span>${connectionPicker(connections, selected)}<span class="field-hint">Assignments are many-to-many: this relay can relay several credentials, and one credential can be relayed by several relays.</span></div>
            <div class="form-actions"><button class="button primary" type="submit">Save relay settings</button></div>
          </form>`
        : `<p class="muted">This relay is revoked and cannot relay credentials or be edited.</p><ul>${assignedConnections.map((c) => `<li>${esc(c.name)} <span class="mono subtle">${esc(c.id)}</span></li>`).join("")}</ul>`}
    </section>`;
  setApp(layout(`Relay ${relay.name}`, content, "/admin/relays"));
  const editForm = document.getElementById("relay-edit-form") as HTMLFormElement | null;
  editForm?.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const fd = new FormData(editForm);
      const connectionIds = Array.from(editForm.querySelectorAll<HTMLInputElement>('input[name="connection"]:checked')).map((i) => i.value);
      await api(`/api/admin/relays/${encodeURIComponent(id)}`, { method: "POST", body: { name: fd.get("name"), url: fd.get("url"), connectionIds } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not update the relay.");
    }
  });
  document.getElementById("relay-rotate-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.confirm("Rotate this relay's secret? The old secret will stop working immediately.")) return;
    try {
      const result = await api(`/api/admin/relays/${encodeURIComponent(id)}/rotate`, { method: "POST", body: {} });
      createdRelay = result.created;
      navigate("/admin/relays");
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not rotate the relay secret.");
    }
  });
  document.getElementById("relay-revoke-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!window.confirm("Revoke this relay? Its token will stop working immediately.")) return;
    try {
      await api(`/api/admin/relays/${encodeURIComponent(id)}/revoke`, { method: "POST", body: {} });
      navigate("/admin/relays");
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not revoke the relay.");
    }
  });
}

// ── Admin: Access, sessions, audit ─────────────────────────────────────────

async function viewAccess(): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api("/api/admin/access");
  const users: any[] = data.users ?? [];
  const groups: any[] = data.groups ?? [];
  const permissions: any[] = data.permissions ?? [];
  const connections: any[] = data.connections ?? [];
  const relays: any[] = data.relays ?? [];
  const userRows = users
    .map(
      (u) => {
        const statusAction =
          u.status === "invited"
            ? `<form data-action="/api/admin/users/${encodeURIComponent(u.id)}/cancel" data-confirm="Cancel the invitation for ${esc(u.email)}?" class="inline"><button class="button danger small" type="submit">Cancel invite</button></form>`
            : u.status === "onboarding"
              ? `<span class="subtle">awaiting setup</span>`
              : `<form data-action="/api/admin/users/${encodeURIComponent(u.id)}/status" data-status="${u.status === "active" ? "suspended" : "active"}" class="inline user-status-form"><button class="button ${u.status === "active" ? "danger" : ""} small" type="submit">${u.status === "active" ? "Suspend" : "Reactivate"}</button></form>`;
        const lastLogin = u.lastLoginAt ? `<div class="cell-sub">Last login ${formatTime(u.lastLoginAt)}</div>` : "";
        return `<tr>
        <td><div class="cell-title">${esc(u.email)}</div><div class="cell-sub mono">${esc(u.id)}</div>${lastLogin}</td>
        <td>${statusBadge(u.status)}</td>
        <td>${u.passkeyCount > 0 ? `<div class="row-actions"><span class="badge status-active">${u.passkeyCount} registered</span><form data-action="/api/admin/users/${encodeURIComponent(u.id)}/passkeys/reset" data-confirm="Remove all passkeys for this user? They will need to complete onboarding and add a passkey again." class="inline"><button class="button danger small" type="submit">Reset</button></form></div>` : `<span class="subtle">none</span>`}</td>
        <td>${u.groups.map((g: string) => `<span class="pill">${esc(g)}</span>`).join(" ") || `<span class="subtle">none</span>`}</td>
        <td>${u.effective.map((e: string) => `<span class="mono pill">${esc(e)}</span>`).join(" ") || `<span class="subtle">none</span>`}</td>
        <td class="cell-right">${statusAction}</td>
      </tr>`;
      },
    )
    .join("");
  const groupCards = groups
    .map(
      (group) => `<div class="group">
        <div class="row-between"><strong>${esc(group.name)}</strong><span class="mono subtle">${esc(group.id)}</span></div>
        ${group.description ? `<p class="muted">${esc(group.description)}</p>` : ""}
        <div class="group-members">${group.members.map((m: any) => `<form data-action="/api/admin/groups/${esc(group.id)}/members/${encodeURIComponent(m.id)}/remove" class="inline chip"><span>${esc(m.email)}</span><button class="link-danger" type="submit" aria-label="Remove ${esc(m.email)}">×</button></form>`).join("") || `<span class="subtle">No members</span>`}</div>
        <form class="inline-form group-member-form" data-group-id="${esc(group.id)}"><input name="email" type="email" required placeholder="user@example.com"><button class="button small" type="submit">Add member</button></form>
      </div>`,
    )
    .join("");
  const permRows = permissions
    .map(
      (p) => `<tr>
        <td><span class="pill">${esc(p.subject_type)}</span> ${esc(p.subject_label)}</td>
        <td class="mono">${esc(p.connection_id)}</td>
        <td><span class="mono pill">${esc(p.capability)}</span></td>
        <td class="cell-right"><form data-action="/api/admin/access/${esc(p.id)}/delete" class="inline"><button class="button danger small" type="submit">Remove</button></form></td>
      </tr>`,
    )
    .join("");
  const activeUsers = users.filter((u) => u.status === "active");
  const subjectOptions = [
    ...groups.map((g) => `<option value="group:${esc(g.id)}">group · ${esc(g.name)}</option>`),
    ...activeUsers.map((u) => `<option value="user:${esc(u.id)}">user · ${esc(u.email)}</option>`),
  ].join("");
  const capabilityOptions = connections
    .flatMap((c) => Object.entries(c.capabilities ?? {}).map(([name, info]: [string, any]) => `<option value="${esc(c.id)}:${esc(name)}">${esc(c.id)}:${esc(name)} (${esc(info.risk)})</option>`))
    .join("");
  const relayChecks = relays.length
    ? `<div class="relay-connection-list">${relays.map((r) => `<label class="relay-connection-option"><input type="checkbox" name="relay" value="${esc(r.id)}"><span class="relay-connection-text"><span class="relay-connection-name">${esc(r.name)}</span><span class="relay-connection-meta mono">${esc(r.url || "no URL set")}</span></span></label>`).join("")}</div><span class="field-hint">Optional. Adds these relays to the selected connection's relay allowlist (relay access is per connection, not per user or group); existing relay assignments are kept.</span>`
    : `<span class="subtle">No active relays yet. Create one under Relays first.</span>`;
  const content = `<div class="page-header"><div class="page-header-text"><h1>People &amp; Access</h1><p class="page-subtitle">Allow-only ACLs per connection and capability. Cloudflare Access controls who can sign in; this ACL controls who may approve and use each capability.</p></div></div>
    <section class="card">
      <h2>Grant access</h2>
      <form id="access-grant-form" class="field-grid">
        <label class="field">Subject <select name="subject" required>${subjectOptions}</select></label>
        <label class="field">Connection / capability <select name="resource" required>${capabilityOptions}</select></label>
        <div class="field"><span class="field-label">Also allow relays for this connection</span>${relayChecks}</div>
        <div class="field field-submit"><button class="button primary" type="submit">Grant access</button></div>
      </form>
      ${permRows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Subject</th><th>Connection</th><th>Capability</th><th></th></tr></thead><tbody>${permRows}</tbody></table></div>` : `<div class="empty-state">No permissions yet. The starting state is deny-all.</div>`}
    </section>
    <section class="card">
      <div class="card-header"><h2>Groups</h2><span class="subtle mono">${groups.length} total</span></div>
      <div class="groups-list">${groupCards || `<div class="empty-state">No groups yet.</div>`}</div>
      <form id="group-create-form" class="inline-form"><input name="name" required maxlength="60" placeholder="engineering"><input name="description" maxlength="200" placeholder="description (optional)"><button class="button" type="submit">Create group</button></form>
    </section>
    <section class="card">
      <div class="card-header"><h2>Users</h2><span class="subtle mono">${users.length} total</span></div>
      <p class="muted">Invite people by email; no email is sent. On their first Cloudflare Access login they add one or more passkeys to finish onboarding and become active. Only active users can be added to groups or granted access.</p>
      <form id="user-invite-form" class="inline-form"><input name="email" type="email" required placeholder="user@example.com"><input name="name" maxlength="100" placeholder="name (optional)"><button class="button" type="submit">Invite user</button></form>
      <div class="table-scroll"><table class="grid"><thead><tr><th>User</th><th>Status</th><th>Passkeys</th><th>Groups</th><th>Effective access</th><th></th></tr></thead><tbody>${userRows || `<tr><td colspan="6" class="subtle">No users yet.</td></tr>`}</tbody></table></div>
    </section>`;
  setApp(layout("People & access", content, "/admin/access"));
  bindActionForms(async () => { await render(); });
  for (const form of Array.from(document.querySelectorAll<HTMLFormElement>("form.user-status-form"))) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await api(form.dataset.action!, { method: "POST", body: { status: form.dataset.status } });
        await render();
      } catch (error) {
        alert(error instanceof Error ? error.message : "Could not change user status.");
      }
    });
  }
  document.getElementById("user-invite-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    try {
      const fd = new FormData(form);
      await api("/api/admin/users/invite", { method: "POST", body: { email: fd.get("email"), name: fd.get("name") } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not invite the user.");
    }
  });
  document.getElementById("access-grant-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    try {
      const fd = new FormData(form);
      const relayIds = Array.from(form.querySelectorAll<HTMLInputElement>('input[name="relay"]:checked')).map((i) => i.value);
      await api("/api/admin/access", { method: "POST", body: { subject: fd.get("subject"), resource: fd.get("resource"), relayIds } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not grant the permission.");
    }
  });
  document.getElementById("group-create-form")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    try {
      const fd = new FormData(form);
      await api("/api/admin/groups", { method: "POST", body: { name: fd.get("name"), description: fd.get("description") } });
      await render();
    } catch (error) {
      alert(error instanceof Error ? error.message : "Could not create the group.");
    }
  });
  for (const form of Array.from(document.querySelectorAll<HTMLFormElement>("form.group-member-form"))) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const fd = new FormData(form);
        await api(`/api/admin/groups/${encodeURIComponent(form.dataset.groupId ?? "")}/members`, { method: "POST", body: { email: fd.get("email") } });
        await render();
      } catch (error) {
        alert(error instanceof Error ? error.message : "Could not add the group member.");
      }
    });
  }
}

function sessionRows(sessions: any[], admin: boolean): string {
  return sessions
    .map((s) => {
      let itemsHtml = `<span class="mono small-text">${esc(s.items)}</span>`;
      try {
        const parsed = JSON.parse(s.items) as Array<{ connection?: string; capability?: string }>;
        if (Array.isArray(parsed)) {
          itemsHtml = parsed.map((i) => `<span class="mono pill">${esc(`${i.connection ?? "?"}:${i.capability ?? "?"}`)}</span>`).join(" ");
        }
      } catch {
        // raw
      }
      const canRevoke = ["pending", "approved", "delivered"].includes(s.status);
      const action = admin ? `/api/admin/sessions/${esc(s.sessionId)}/revoke` : `/api/account/sessions/${esc(s.sessionId)}/revoke`;
      return `<tr>
        <td class="mono small-text subtle">${esc((s.sessionId ?? "").slice(0, 8))}…</td>
        ${admin ? `<td>${esc(s.email ?? s.userId ?? "")}</td>` : ""}
        <td>${statusBadge(s.status)}</td>
        <td>${formatTime(s.createdAt)}</td>
        <td>${s.expiresAt ? formatTime(s.expiresAt) : `<span class="subtle">—</span>`}</td>
        <td>${esc(s.reason)}</td>
        <td>${itemsHtml}</td>
        <td class="cell-right">${canRevoke ? `<form data-action="${action}" data-confirm="Revoke this session immediately?" class="inline"><button class="button danger small" type="submit">Revoke</button></form>` : ""}</td>
      </tr>`;
    })
    .join("");
}

async function viewAdminSessions(): Promise<void> {
  const data = await api("/api/admin/sessions");
  const sessions: any[] = data.sessions ?? [];
  const content = `<div class="page-header"><div class="page-header-text"><h1>All Sessions</h1><p class="page-subtitle">Approved and pending agent requests, newest first. Revoking a session stops its token immediately.</p></div></div>
    <section class="card"><div class="table-scroll"><table class="grid"><thead><tr><th>Session</th><th>User</th><th>Status</th><th>Created</th><th>Expires</th><th>Reason</th><th>Items</th><th></th></tr></thead><tbody>${sessionRows(sessions, true) || `<tr><td colspan="8" class="subtle">No sessions yet.</td></tr>`}</tbody></table></div></section>`;
  setApp(layout("All sessions", content, "/admin/sessions"));
  bindActionForms(async () => { await render(); });
}

async function viewAccountSessions(): Promise<void> {
  const data = await api("/api/account/sessions");
  const sessions: any[] = data.sessions ?? [];
  const tokens: any[] = data.agentTokens ?? [];
  const tokenRows = tokens
    .map((t) => {
      const active = !t.revokedAt && t.expiresAt > Date.now();
      const status = t.revokedAt ? "revoked" : t.expiresAt <= Date.now() ? "expired" : "active";
      return `<tr>
        <td><div class="cell-title">${esc(t.label)}</div><div class="cell-sub mono">${esc(t.id.slice(0, 8))}…</div></td>
        <td>${statusBadge(status)}</td>
        <td>${formatTime(t.createdAt)}</td>
        <td>${t.lastUsedAt ? formatTime(t.lastUsedAt) : `<span class="subtle">never</span>`}</td>
        <td>${formatTime(t.expiresAt)}</td>
        <td class="cell-right">${active ? `<form data-action="/api/account/agent-tokens/${esc(t.id)}/revoke" data-confirm="Revoke this agent catalog token?" class="inline"><button class="button danger small" type="submit">Revoke</button></form>` : ""}</td>
      </tr>`;
    })
    .join("");
  const content = `<div class="page-header"><div class="page-header-text"><h1>Your Sessions</h1><p class="page-subtitle">Approved and pending agent requests, newest first. Revoking a session stops its token immediately.</p></div></div>
    <section class="card"><div class="table-scroll"><table class="grid"><thead><tr><th>Session</th><th>Status</th><th>Created</th><th>Expires</th><th>Reason</th><th>Items</th><th></th></tr></thead><tbody>${sessionRows(sessions, false) || `<tr><td colspan="7" class="subtle">No sessions yet.</td></tr>`}</tbody></table></div></section>
    <section class="card">
      <div class="card-header"><h2>Logged-in Agents (Catalog Tokens)</h2><span class="subtle mono">${tokens.filter((t) => !t.revokedAt && t.expiresAt > Date.now()).length} active</span></div>
      <p class="muted">Long-lived <span class="mono">va_...</span> tokens allow agents to list your permitted connections at <span class="mono">/v1/catalog</span>. They cannot access secrets or call the relay.</p>
      ${tokenRows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Agent</th><th>Status</th><th>Created</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>${tokenRows}</tbody></table></div>` : `<div class="empty-state">No logged-in agents yet.</div>`}
    </section>`;
  setApp(layout("Your sessions", content, "/account/sessions"));
  bindActionForms(async () => { await render(); });
}

async function viewAudit(): Promise<void> {
  const data = await api("/api/admin/audit");
  const events: any[] = data.events ?? [];
  const rows = events
    .map(
      (e) => `<tr>
        <td>${formatTime(e.at)}</td>
        <td>${esc(e.actorEmail)}</td>
        <td><span class="mono pill">${esc(e.action)}</span></td>
        <td class="mono">${esc([e.targetType, e.targetId].filter(Boolean).join(" ")) || `<span class="subtle">—</span>`}</td>
        <td class="mono small-text muted">${esc(e.detail)}</td>
      </tr>`,
    )
    .join("");
  const content = `<div class="page-header"><div class="page-header-text"><h1>Audit Log</h1><p class="page-subtitle">Latest 100 events. Sensitive mutations and approval decisions write synchronously and fail closed if the write fails.</p></div></div>
    <section class="card"><div class="table-scroll"><table class="grid"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>${rows || `<tr><td colspan="5" class="subtle">No audit events yet.</td></tr>`}</tbody></table></div></section>`;
  setApp(layout("Audit Log", content, "/admin/audit"));
}

// ── Account: Passkeys (WebAuthn) ───────────────────────────────────────────

function b64urlToBuffer(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function bufferToB64url(value: ArrayBuffer | ArrayBufferView): string {
  const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

interface AssertionFields {
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string;
}

async function collectAssertion(data: Record<string, any>): Promise<AssertionFields> {
  if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser does not support passkeys (WebAuthn)");
  const publicKey = data.publicKey;
  const requestOptions = {
    ...publicKey,
    challenge: b64urlToBuffer(publicKey.challenge),
    allowCredentials: (publicKey.allowCredentials ?? []).map((entry: any) => ({ ...entry, id: b64urlToBuffer(entry.id) })),
  };
  const credential = (await navigator.credentials.get({ publicKey: requestOptions as PublicKeyCredentialRequestOptions })) as PublicKeyCredential | null;
  if (!credential) throw new Error("Passkey verification was cancelled");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    challengeId: String(data.challengeId ?? ""),
    credentialId: credential.id,
    clientDataJSON: bufferToB64url(response.clientDataJSON),
    authenticatorData: bufferToB64url(response.authenticatorData),
    signature: bufferToB64url(response.signature),
    userHandle: response.userHandle ? bufferToB64url(response.userHandle) : "",
  };
}

async function getManageAssertion(): Promise<AssertionFields | null> {
  const response = await fetch("/api/account/passkeys/manage/options", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": me?.csrf ?? "" },
  });
  const data = (await response.json().catch(() => ({}))) as Record<string, any>;
  if (response.status === 409 && data.error === "no_passkeys") return null;
  if (!response.ok) {
    if (typeof data.reauthUrl === "string" && data.reauthUrl) return await redirectToReauth(data.reauthUrl);
    throw new Error(typeof data.detail === "string" ? data.detail : typeof data.error === "string" ? data.error : `Request failed (${response.status})`);
  }
  return collectAssertion(data);
}

function managePayload(manage: AssertionFields): Record<string, string> {
  return {
    manageChallengeId: manage.challengeId,
    manageCredentialId: manage.credentialId,
    manageClientDataJSON: manage.clientDataJSON,
    manageAuthenticatorData: manage.authenticatorData,
    manageSignature: manage.signature,
    manageUserHandle: manage.userHandle,
  };
}

async function registerNewPasskey(name: string, manage: AssertionFields | null): Promise<void> {
  if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser does not support passkeys (WebAuthn)");
  const options = await api("/api/account/passkeys/options", { method: "POST", body: {} });
  const publicKey = options.publicKey;
  const creationOptions = {
    ...publicKey,
    challenge: b64urlToBuffer(publicKey.challenge),
    user: { ...publicKey.user, id: b64urlToBuffer(publicKey.user.id) },
    excludeCredentials: (publicKey.excludeCredentials ?? []).map((entry: any) => ({ ...entry, id: b64urlToBuffer(entry.id) })),
  };
  const credential = (await navigator.credentials.create({ publicKey: creationOptions as PublicKeyCredentialCreationOptions })) as PublicKeyCredential | null;
  if (!credential) throw new Error("Passkey registration was cancelled");
  const response = credential.response as AuthenticatorAttestationResponse;
  const transports = typeof response.getTransports === "function" ? response.getTransports() : [];
  await api("/api/account/passkeys/register", {
    method: "POST",
    body: {
      challengeId: options.challengeId,
      name,
      credential: {
        id: credential.id,
        rawId: bufferToB64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufferToB64url(response.clientDataJSON),
          attestationObject: bufferToB64url(response.attestationObject),
          transports,
        },
      },
      ...(manage ? managePayload(manage) : {}),
    },
  });
}

function passkeyRows(passkeys: any[]): string {
  return passkeys
    .map(
      (p) => `<tr>
        <td><span class="cell-title">${esc(p.name)}</span></td>
        <td>${formatTime(p.createdAt)}</td>
        <td>${p.lastUsedAt ? formatTime(p.lastUsedAt) : `<span class="subtle">never</span>`}</td>
        <td><span class="pill">${p.backedUp ? "synced / backed up" : "device-bound"}</span></td>
        <td class="cell-right"><button class="button danger small" data-remove-passkey="${esc(p.id)}" data-confirm="Remove this passkey? Connections requiring a passkey cannot be approved with it afterward.">Remove</button></td>
      </tr>`,
    )
    .join("");
}

function bindPasskeyRemove(useManage: boolean, stepUpUntil: number, showError: (message: string) => void): void {
  for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>("button[data-remove-passkey]"))) {
    button.addEventListener("click", async () => {
      if (button.dataset.confirm && !window.confirm(button.dataset.confirm)) return;
      button.disabled = true;
      try {
        let body: Record<string, string> = {};
        if (useManage && stepUpUntil <= Date.now()) {
          const manage = await getManageAssertion();
          if (!manage) throw new Error("No registered passkey is available for verification");
          body = managePayload(manage);
        }
        await api(`/api/account/passkeys/${encodeURIComponent(button.dataset.removePasskey ?? "")}/delete`, {
          method: "POST",
          body,
        });
        await render();
      } catch (error) {
        button.disabled = false;
        showError(error instanceof Error ? error.message : "Passkey removal failed");
      }
    });
  }
}

async function viewOnboarding(): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api("/api/account/passkeys");
  const passkeys: any[] = data.passkeys ?? [];
  const rows = passkeyRows(passkeys);
  const content = `<div class="page-header"><div class="page-header-text"><h1>Set up your account</h1><p class="page-subtitle">Welcome, <strong>${esc(me!.identity.email)}</strong>. Add one or more passkeys, then finish onboarding to activate your account.</p></div></div>
    <section class="card card-accent">
      <h2>Add your passkeys</h2>
      <p class="muted">Passkeys use the biometric, screen lock, or security key on your devices. You can add several now so you have a backup. The private keys stay on your devices; the vault stores only public keys. Adding multiple passkeys is only open while you are onboarding.</p>
      <div class="inline-form"><input id="passkey-name" maxlength="60" placeholder="Passkey name (e.g. MacBook Touch ID)"><button id="passkey-register" class="button primary" type="button">${ICONS.key}<span>Add passkey</span></button></div>
      <div id="passkey-error" class="alert danger" hidden></div>
      <div class="card-header" style="margin-top:1rem"><h2>Added passkeys</h2><span class="subtle mono">${passkeys.length} registered</span></div>
      ${rows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Name</th><th>Added</th><th>Last used</th><th>Type</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state">No passkeys yet. Add at least one to finish onboarding.</div>`}
      <div class="actions"><button id="onboarding-finish" class="button primary" type="button"${passkeys.length === 0 ? " disabled" : ""}>Finish onboarding</button></div>
      <p class="field-hint">After onboarding, adding or removing passkeys requires authenticating with an existing passkey first (valid for 5 minutes).</p>
      <div id="onboarding-error" class="alert danger" hidden></div>
    </section>`;
  setApp(layout("Set up your account", content, "/account/onboarding", true));
  const errorBox = document.getElementById("passkey-error");
  const onboardingError = document.getElementById("onboarding-error");
  const showError = (message: string) => {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    }
  };
  const registerButton = document.getElementById("passkey-register") as HTMLButtonElement | null;
  registerButton?.addEventListener("click", async () => {
    if (errorBox) errorBox.hidden = true;
    registerButton.disabled = true;
    try {
      const name = document.querySelector<HTMLInputElement>("#passkey-name")?.value.trim() ?? "";
      await registerNewPasskey(name, null);
      await render();
    } catch (error) {
      showError(error instanceof Error ? error.message : "Could not register the passkey");
      registerButton.disabled = false;
    }
  });
  bindPasskeyRemove(false, 0, showError);
  document.getElementById("onboarding-finish")?.addEventListener("click", async () => {
    if (onboardingError) onboardingError.hidden = true;
    try {
      await api("/api/account/onboarding/complete", { method: "POST", body: {} });
      me = (await api("/api/me")) as Me;
      navigate(me.admin ? "/admin" : "/account/sessions");
    } catch (error) {
      if (onboardingError) {
        onboardingError.textContent = error instanceof Error ? error.message : "Could not finish onboarding";
        onboardingError.hidden = false;
      }
    }
  });
}

async function viewPasskeys(): Promise<void> {
  if (!(await ensureFreshAccess())) return;
  const data = await api("/api/account/passkeys");
  const passkeys: any[] = data.passkeys ?? [];
  const stepUpUntil = Number(data.passkeyStepUpExpiresAt ?? 0);
  const rows = passkeyRows(passkeys);
  const content = `<div class="page-header"><div class="page-header-text"><h1>Passkeys</h1><p class="page-subtitle">Registered to <strong>${esc(me!.identity.email)}</strong>. Connections marked <span class="badge passkey-badge">passkey required</span> prompt for a fresh biometric, screen lock, or hardware key assertion at approval.</p></div></div>
    <section class="card">
      <div class="card-header"><h2>Registered passkeys</h2><span class="subtle mono">${passkeys.length} registered</span></div>
      ${rows ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Name</th><th>Added</th><th>Last used</th><th>Type</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state">No passkeys registered yet. Add one below to approve passkey-protected connections.</div>`}
    </section>
    <section class="card">
      <h2>Add a passkey</h2>
      <p class="muted">The private key stays on your device; the vault stores only the public key. Requires a recent Access sign-in (within 15 minutes) and authenticating with an existing passkey. Passkey verification stays valid for 5 minutes.</p>
      <div class="inline-form"><input id="passkey-name" maxlength="60" placeholder="Passkey name (e.g. MacBook Touch ID)"><button id="passkey-register" class="button primary" type="button">${ICONS.key}<span>Register passkey</span></button></div>
      <div id="passkey-error" class="alert danger" hidden></div>
    </section>`;
  setApp(layout("Passkeys", content, "/account/passkeys"));
  const errorBox = document.getElementById("passkey-error");
  const showError = (message: string) => {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    }
  };
  const registerButton = document.getElementById("passkey-register") as HTMLButtonElement | null;
  registerButton?.addEventListener("click", async () => {
    if (errorBox) errorBox.hidden = true;
    registerButton.disabled = true;
    try {
      const manage = stepUpUntil > Date.now() ? null : await getManageAssertion();
      const name = document.querySelector<HTMLInputElement>("#passkey-name")?.value.trim() ?? "";
      await registerNewPasskey(name, manage);
      await render();
    } catch (error) {
      showError(error instanceof Error ? error.message : "Could not register the passkey");
      registerButton.disabled = false;
    }
  });
  bindPasskeyRemove(true, stepUpUntil, (message) => alert(message));
}

// ── Account: Agent login approval ──────────────────────────────────────────

async function viewAgentLogin(id: string): Promise<void> {
  let data: any;
  try {
    data = await api(`/api/account/login/${encodeURIComponent(id)}`);
  } catch (error) {
    setApp(layout("Agent login", messagePage("Not found", error instanceof Error ? error.message : "That login request does not exist."), "", true));
    return;
  }
  const login = data.login;
  const pending = login.status === "pending" && Date.now() < login.expiresAt;
  if (!pending) {
    setApp(layout("Agent login", `<section class="card"><div class="approve-header"><span class="approve-icon">${ICONS.key}</span><div><h1>Agent login request</h1><p class="page-subtitle">Status: ${statusBadge(login.status)}</p></div></div><div class="actions"><a class="button" href="/account/sessions">Your Sessions &amp; Agents</a></div></section>`, "/account/sessions", true));
    return;
  }
  const ipWarning =
    login.ipMatches === false
      ? `<div class="alert warn"><strong>Different network address.</strong> This login request came from <span class="mono">${esc(login.requesterIp)}</span>, not this browser's network address. Only authorize it if you started this login from your own agent.</div>`
      : "";
  const codeFact = login.code ? `<div><dt>Verification code</dt><dd class="mono">${esc(login.code)}</dd></div>` : "";
  const content = `<section class="card card-accent">
    <div class="approve-header"><span class="approve-icon">${ICONS.key}</span><div><h1>Authorize agent login</h1><p class="page-subtitle">Signing in <strong>${esc(login.label)}</strong> as <strong>${esc(me!.identity.email)}</strong>.</p></div></div>
    <div id="login-error" class="alert danger" hidden></div>
    ${ipWarning}
    <dl class="facts facts-approval">
      <div class="facts-wide"><dt>Agent</dt><dd>${esc(login.label)} <span class="subtle mono">· ${esc(login.requesterIp)}</span></dd></div>
      ${codeFact}
      <div><dt>Token lifetime</dt><dd>${login.ttlDays} day${login.ttlDays === 1 ? "" : "s"}</dd></div>
      <div><dt>Scope</dt><dd><span class="badge risk-read">catalog read-only</span></dd></div>
    </dl>
    <p class="muted">This issues a catalog discovery token (<span class="mono">va_...</span>) that lets this agent list connections you are permitted to use. It <strong>cannot</strong> access secrets or call the relay — every credential request still requires your explicit approval.</p>
    <p class="muted">Confirm the verification code matches the one shown by your agent, then approve with your passkey (biometric, screen lock, or security key).</p>
    <div class="actions approve-actions">
      <button class="button primary" id="login-approve" type="button">${ICONS.key}<span>Authorize with passkey</span></button>
      <button class="button danger" id="login-deny" type="button">Deny</button>
    </div>
  </section>`;
  setApp(layout("Authorize agent login", content, "/account/sessions", true));
  const submit = async (action: "approve" | "deny") => {
    try {
      let body: Record<string, unknown> = { action };
      if (action === "approve") {
        if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser does not support passkeys (WebAuthn)");
        const options = await api(`/api/account/login/${encodeURIComponent(id)}/passkey/options`, { method: "POST", body: {} });
        const assertion = await collectAssertion(options);
        body = {
          action,
          passkeyChallengeId: assertion.challengeId,
          passkeyId: assertion.credentialId,
          passkeyClientDataJSON: assertion.clientDataJSON,
          passkeyAuthenticatorData: assertion.authenticatorData,
          passkeySignature: assertion.signature,
          passkeyUserHandle: assertion.userHandle,
        };
      }
      const result = await api(`/api/account/login/${encodeURIComponent(id)}`, { method: "POST", body });
      setApp(layout(result.title, messagePage(result.title, result.message, action === "approve" ? "success" : "warn"), "/account/sessions", true));
    } catch (error) {
      const box = document.getElementById("login-error");
      if (box) {
        box.textContent = error instanceof Error ? error.message : "Could not process the login request.";
        box.hidden = false;
      }
    }
  };
  document.getElementById("login-approve")?.addEventListener("click", () => void submit("approve"));
  document.getElementById("login-deny")?.addEventListener("click", () => void submit("deny"));
}

// ── Account: Approval page ─────────────────────────────────────────────────

function approvalItemRow(item: any, allowed: boolean, pending: boolean): string {
  const selectable = allowed && pending;
  const ttlMin = Math.round(item.ttlSeconds / 60);
  const maxMin = Math.round(item.maxTtlSeconds / 60);
  const checkbox = selectable
    ? `<input class="approve-item-check" type="checkbox" name="item" value="${esc(item.key)}" data-require-passkey="${item.requiresPasskey ? "1" : "0"}" checked>`
    : `<input class="approve-item-check" type="checkbox" disabled>`;
  const body = `<div class="approve-item-body">
    <div class="approve-item-top"><div class="approve-item-heading"><span class="cell-title">${esc(item.connectionName)}</span><span class="cell-sub mono">${esc(item.connectionId)} · ${esc(item.service)}</span></div>${riskBadge(item.risk)}</div>
    <div class="approve-item-meta"><span class="mono pill">${esc(item.capability)}</span><span class="approve-item-ttl tabular">${ttlMin} min <span class="subtle">(max ${maxMin} min)</span></span>${item.requiresPasskey ? `<span class="badge passkey-badge">passkey required</span>` : ""}${allowed ? "" : `<span class="badge status-denied">not permitted</span>`}</div>
  </div>`;
  return selectable ? `<label class="approve-item">${checkbox}${body}</label>` : `<div class="approve-item is-disabled">${checkbox}${body}</div>`;
}

async function viewApprove(id: string): Promise<void> {
  let data: any;
  try {
    data = await api(`/api/approve/${encodeURIComponent(id)}`);
  } catch (error) {
    setApp(layout("Request", messagePage("Not found", error instanceof Error ? error.message : "That request does not exist."), "", true));
    return;
  }
  const state = data.state;
  const allowed = new Set<string>(data.allowedKeys ?? []);
  const pending = state.status === "pending";
  if (!pending) {
    const content = `<section class="card">
      <div class="approve-header"><span class="approve-icon">${ICONS.shield}</span><div><h1>Access request</h1><p class="page-subtitle">Status: ${statusBadge(state.status)}${state.expiresAt ? ` · Expires ${formatTime(state.expiresAt)}` : ""}</p></div></div>
      <blockquote>${esc(state.reason)}</blockquote>
      <div class="actions"><a class="button" href="${me!.admin ? "/admin/sessions" : "/account/sessions"}">View sessions</a><a class="button ghost" href="/" data-native="1">Agent Guide</a></div>
    </section>`;
    setApp(layout("Request", content, "", true));
    return;
  }
  const rows = (state.items ?? []).map((item: any) => approvalItemRow(item, allowed.has(item.key), pending)).join("");
  const anyPasskey = (state.items ?? []).some((item: any) => allowed.has(item.key) && item.requiresPasskey);
  const content = `<section class="card card-accent">
    <div class="approve-header"><span class="approve-icon">${ICONS.shield}</span><div><h1>Approve access request</h1><p class="page-subtitle">Approving as <strong>${esc(me!.identity.email)}</strong>. Only selected items become grants in this session.</p></div></div>
    <div id="approve-error" class="alert danger" hidden></div>
    <dl class="facts facts-approval">
      <div class="facts-wide"><dt>Requester</dt><dd>${esc(state.agentLabel)} <span class="subtle mono">· ${esc(state.requesterIp)}</span></dd></div>
      <div><dt>Verification code</dt><dd class="mono">${esc(state.code)}</dd></div>
      <div><dt>Requested</dt><dd>${formatTime(state.createdAt)}</dd></div>
      <div><dt>Expires</dt><dd>${formatTime(state.pendingExpiresAt)}</dd></div>
    </dl>
    <h3>Reason</h3><blockquote>${esc(state.reason)}</blockquote>
    <form id="approve-form" data-request-id="${esc(state.requestId)}">
      <div class="approve-items-header"><h3>Requested permissions</h3><span class="subtle mono">${state.items.length} item${state.items.length === 1 ? "" : "s"}</span></div>
      <div class="approve-items">${rows}</div>
      <p class="field-hint approve-footnote">A session may contain at most one connection per service. Each grant expires at the duration shown, starting at approval.</p>
      ${anyPasskey ? `<div class="passkey-notice"><strong>Passkey verification required.</strong> Approving any selected item marked <span class="badge passkey-badge">passkey required</span> prompts for a fresh passkey check (biometric, screen lock, or security key) in this browser. Manage passkeys at <a href="/account/passkeys">Account → Passkeys</a>.</div>` : ""}
      <div class="actions approve-actions">
        <button class="button primary" type="submit" name="action" value="approve">Approve selected</button>
        <button class="button danger" type="submit" name="action" value="deny">Deny request</button>
      </div>
    </form>
  </section>`;
  setApp(layout("Approve request", content, "", true));
  const form = document.getElementById("approve-form") as HTMLFormElement | null;
  const errorBox = document.getElementById("approve-error");
  const showError = (message: string) => {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    }
  };
  let passkeyVerified = false;
  let passkeyFields: Record<string, string> = {};
  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (errorBox) errorBox.hidden = true;
    const submitter = (event as SubmitEvent).submitter as HTMLButtonElement | null;
    const action = submitter?.value === "deny" ? "deny" : "approve";
    try {
      if (action === "deny") {
        const result = await api(`/api/approve/${encodeURIComponent(id)}`, { method: "POST", body: { action: "deny" } });
        setApp(layout(result.title, messagePage(result.title, result.message, "warn"), "", true));
        return;
      }
      const selected = Array.from(form.querySelectorAll<HTMLInputElement>('input[name="item"]:checked'));
      const keys = selected.map((i) => i.value);
      if (keys.length === 0) throw new Error("Select at least one permitted item.");
      if (!passkeyVerified && selected.some((i) => i.dataset.requirePasskey === "1")) {
        if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser does not support passkeys (WebAuthn)");
        const options = await api(`/api/approve/${encodeURIComponent(id)}/passkey/options`, { method: "POST", body: {} });
        const assertion = await collectAssertion(options);
        passkeyFields = {
          passkeyChallengeId: assertion.challengeId,
          passkeyId: assertion.credentialId,
          passkeyClientDataJSON: assertion.clientDataJSON,
          passkeyAuthenticatorData: assertion.authenticatorData,
          passkeySignature: assertion.signature,
          passkeyUserHandle: assertion.userHandle,
        };
        passkeyVerified = true;
      }
      const result = await api(`/api/approve/${encodeURIComponent(id)}`, {
        method: "POST",
        body: { action: "approve", items: keys, ...passkeyFields },
      });
      setApp(layout(result.title, messagePage(result.title, result.message, "success"), "", true));
    } catch (error) {
      passkeyVerified = false;
      passkeyFields = {};
      showError(error instanceof Error ? error.message : "Approval failed");
    }
  });
}

// ── Router & bootstrap ─────────────────────────────────────────────────────

async function render(): Promise<void> {
  if (me?.onboarding) {
    if (location.pathname !== "/account/onboarding") {
      window.history.replaceState({}, "", "/account/onboarding");
    }
    return viewOnboarding();
  }
  if (location.pathname === "/account/onboarding") {
    navigate(me?.admin ? "/admin" : "/account/sessions");
    return;
  }
  const pathname = location.pathname;
  if (pathname === "/admin") return viewAdminConnections();
  if (pathname === "/admin/connections/new") return viewConnectionForm("create");
  let m = pathname.match(/^\/admin\/connections\/([^/]+)\/rotate$/);
  if (m) return viewConnectionForm("rotate", decodeURIComponent(m[1]!));
  m = pathname.match(/^\/admin\/connections\/([^/]+)$/);
  if (m) return viewConnectionDetail(decodeURIComponent(m[1]!));
  if (pathname === "/admin/relays") return viewRelays();
  m = pathname.match(/^\/admin\/relays\/([^/]+)$/);
  if (m) return viewRelayDetail(decodeURIComponent(m[1]!));
  if (pathname === "/admin/access") return viewAccess();
  if (pathname === "/admin/sessions") return viewAdminSessions();
  if (pathname === "/admin/audit") return viewAudit();
  if (pathname === "/account" || pathname === "/account/sessions") return viewAccountSessions();
  if (pathname === "/account/passkeys") return viewPasskeys();
  m = pathname.match(/^\/account\/login\/([^/]+)$/);
  if (m) return viewAgentLogin(decodeURIComponent(m[1]!));
  m = pathname.match(/^\/approve\/([^/]+)$/);
  if (m) return viewApprove(decodeURIComponent(m[1]!));
  navigate(me?.admin ? "/admin" : "/account/sessions");
}

function navigate(path: string): void {
  window.history.pushState({}, "", path);
  void render().catch((error) => renderError("Error", error));
}

document.addEventListener("click", (event) => {
  const anchor = (event.target as Element | null)?.closest("a");
  if (!anchor) return;
  if (anchor.dataset.native !== undefined || anchor.target || anchor.hasAttribute("download")) return;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
  const url = new URL(anchor.href, location.href);
  if (url.origin !== location.origin) return;
  if (!(url.pathname === "/admin" || url.pathname.startsWith("/admin/") || url.pathname === "/account" || url.pathname.startsWith("/account/") || url.pathname.startsWith("/approve/"))) return;
  event.preventDefault();
  navigate(url.pathname + url.search + url.hash);
});

window.addEventListener("popstate", () => {
  void render().catch((error) => renderError("Error", error));
});

async function bootstrap(): Promise<void> {
  try {
    me = (await api("/api/me")) as Me;
  } catch (error) {
    if (error instanceof Error && /access_required|Access required|401/.test(error.message)) {
      showAccessRequired();
      return;
    }
    showAccessRequired();
    return;
  }
  try {
    await render();
  } catch (error) {
    renderError("Error", error);
  }
}

void bootstrap();
