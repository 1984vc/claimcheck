import { escapeHtml } from "../http";

import type {
  CapabilityMap,
  CatalogHttpConnection,
  Identity,
  PublicSessionState,
  RequestItem,
  Risk,
} from "../shared/types";

export interface PageContext {
  csrf: string;
  identity: Identity;
  admin: boolean;
  logoutUrl?: string;
}

type NavKey = "connections" | "relays" | "access" | "admin-sessions" | "audit" | "sessions" | "passkeys" | "guide" | "approve" | "home";

const ICONS = {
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

function navItem(href: string, label: string, icon: string, active: boolean): string {
  return `<a class="nav-item${active ? " active" : ""}" href="${href}">${icon}<span>${label}</span></a>`;
}

function formatTime(epochMs: number): string {
  const iso = new Date(epochMs).toISOString();
  return `<time class="tabular" data-epoch="${epochMs}" datetime="${escapeHtml(iso)}" title="${escapeHtml(iso)}">${escapeHtml(iso)}</time>`;
}

function layout(
  title: string,
  context: PageContext,
  content: string,
  options: { active?: NavKey; narrow?: boolean } = {},
): string {
  const active = options.active ?? "home";
  const initial = (context.identity.email.trim()[0] ?? "?").toUpperCase();
  const sourceLabel = context.identity.source === "access" ? "Cloudflare Access" : "Local Dev";
  const adminNav = context.admin
    ? `<div class="nav-group">
        <div class="nav-label">Workspace</div>
        ${navItem("/admin", "Connections", ICONS.plug, active === "connections")}
        ${navItem("/admin/relays", "Relays", ICONS.key, active === "relays")}
        ${navItem("/admin/access", "People &amp; Access", ICONS.users, active === "access")}
        ${navItem("/admin/sessions", "All Sessions", ICONS.activity, active === "admin-sessions")}
        ${navItem("/admin/audit", "Audit Log", ICONS.scroll, active === "audit")}
      </div>`
    : "";
  const logout =
    context.identity.source === "access"
      ? `<a class="signout-link" href="${escapeHtml(context.logoutUrl ?? "/cdn-cgi/access/logout")}">${ICONS.logout}<span>Sign out</span></a>`
      : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="${escapeHtml(context.csrf)}">
  <title>${escapeHtml(title)} — Claimcheck</title>
  <link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <a class="brand-link" href="${context.admin ? "/admin" : "/account/sessions"}">
        <span class="brand-mark">${ICONS.shield}</span>
        <span class="brand-text">
          <span class="brand-name">Claimcheck</span>
          <span class="brand-sub">Credential Broker</span>
        </span>
      </a>
      <nav class="sidebar-nav" aria-label="Primary">
        ${adminNav}
        <div class="nav-group">
          <div class="nav-label">Account</div>
          ${navItem("/account/sessions", "Your Sessions", ICONS.activity, active === "sessions")}
          ${navItem("/account/passkeys", "Passkeys", ICONS.key, active === "passkeys")}
          ${navItem("/", "Agent Guide", ICONS.book, active === "guide")}
        </div>
      </nav>
      <div class="sidebar-footer">
        <div class="user-chip">
          <span class="user-avatar">${escapeHtml(initial)}</span>
          <span class="user-meta">
            <span class="user-email" title="${escapeHtml(context.identity.email)}">${escapeHtml(context.identity.email)}</span>
            <span class="user-source">${escapeHtml(sourceLabel)}</span>
          </span>
        </div>
        ${logout}
      </div>
    </aside>
    <div class="shell-main">
      <main class="${options.narrow ? "content-narrow" : "content"}">${content}</main>
    </div>
  </div>
  <script type="module" src="/assets/app.js"></script>
</body>
</html>`;
}

function csrfField(csrf: string): string {
  return `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
}

function riskBadge(risk: Risk): string {
  return `<span class="badge risk-${escapeHtml(risk)}">${escapeHtml(risk)}</span>`;
}

function statusBadge(status: string): string {
  return `<span class="badge status-${escapeHtml(status)}">${escapeHtml(status)}</span>`;
}

function kindBadge(kind: string): string {
  return `<span class="badge kind-${escapeHtml(kind)}">${escapeHtml(kind)}</span>`;
}

export function homePage(context: PageContext, env: { killSwitch: boolean; accessConfigured: boolean }): string {
  return layout(
    "Home",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>Claimcheck</h1>
        <p class="page-subtitle">Signed in as <strong>${escapeHtml(context.identity.email)}</strong> via ${
          context.identity.source === "access" ? "Cloudflare Access" : "local development mode"
        }.</p>
      </div>
      ${context.admin ? `<a class="button primary" href="/admin">Open Admin</a>` : ""}
    </div>
    ${env.killSwitch ? `<div class="alert danger"><strong>Global kill switch is ON.</strong> All relay authorization calls are currently denied.</div>` : ""}
    ${!env.accessConfigured ? `<div class="alert warn"><strong>Cloudflare Access is not configured</strong> on this deployment. This is only acceptable for local development.</div>` : ""}
    <section class="card">
      <h2>How approvals work</h2>
      <p class="muted">Access to each connection and capability is granted separately by an administrator. When an agent requests access, open its approval link to review the exact connections, capabilities, and TTL before approving.</p>
      <div class="actions">
        ${context.admin ? `<a class="button primary" href="/admin">Manage Connections</a>` : ""}
        <a class="button" href="/account/sessions">Your Sessions</a>
        <a class="button" href="/account/passkeys">Manage Passkeys</a>
      </div>
    </section>`,
    { active: "home" },
  );
}

export function standaloneMessagePage(
  title: string,
  heading: string,
  message: string,
  action?: { label: string; href: string },
): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)} — Claimcheck</title>
  <link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <main class="public-main">
    <section class="card card-accent">
      <div class="approve-header">
        <span class="approve-icon">${ICONS.shield}</span>
        <div>
          <h1>${escapeHtml(heading)}</h1>
          <p class="page-subtitle">${escapeHtml(message)}</p>
        </div>
      </div>
      <div class="actions">
        ${action ? `<a class="button primary" href="${escapeHtml(action.href)}">${escapeHtml(action.label)}</a>` : ""}
        <a class="button ghost" href="/">Back home</a>
      </div>
    </section>
  </main>
</body>
</html>`;
}

export function reauthPage(context: PageContext, message: string, reauthUrl: string): string {
  return layout(
    "Re-authentication required",
    context,
    `<section class="card card-accent">
      <div class="approve-header">
        <span class="approve-icon">${ICONS.lock}</span>
        <div>
          <h1>Re-authentication required</h1>
          <p class="page-subtitle">${escapeHtml(message)}</p>
        </div>
      </div>
      <p class="muted">For your security, sensitive changes require a recent Cloudflare Access sign-in (within 15 minutes). Clicking below signs you out and back in, then returns you to this page.</p>
      <div class="actions">
        <a class="button primary" href="${escapeHtml(reauthUrl)}">Re-authenticate with Access</a>
        <a class="button ghost" href="/">Cancel</a>
      </div>
    </section>`,
    { narrow: true },
  );
}

export function messagePage(context: PageContext, title: string, message: string, statusClass = "warn"): string {
  return layout(
    title,
    context,
    `<section class="card">
      <h1>${escapeHtml(title)}</h1>
      <div class="alert ${escapeHtml(statusClass)}">${escapeHtml(message)}</div>
      <div class="actions">
        <a class="button" href="${context.admin ? "/admin" : "/account/sessions"}">Back to workspace</a>
        <a class="button ghost" href="/">Agent Guide</a>
      </div>
    </section>`,
    { narrow: true },
  );
}

function itemRow(item: RequestItem, allowed: boolean, pending: boolean): string {
  const selectable = allowed && pending;
  const ttlMin = Math.round(item.ttlSeconds / 60);
  const maxMin = Math.round(item.maxTtlSeconds / 60);
  const checkbox = selectable
    ? `<input class="approve-item-check" type="checkbox" name="item" value="${escapeHtml(item.key)}" data-require-passkey="${item.requiresPasskey ? "1" : "0"}" checked>`
    : `<input class="approve-item-check" type="checkbox" disabled>`;
  const body = `<div class="approve-item-body">
    <div class="approve-item-top">
      <div class="approve-item-heading">
        <span class="cell-title">${escapeHtml(item.connectionName)}</span>
        <span class="cell-sub mono">${escapeHtml(item.connectionId)} · ${escapeHtml(item.service)}</span>
      </div>
      ${riskBadge(item.risk)}
    </div>
    <div class="approve-item-meta">
      <span class="mono pill">${escapeHtml(item.capability)}</span>
      <span class="approve-item-ttl tabular">${ttlMin} min <span class="subtle">(max ${maxMin} min)</span></span>
      ${item.requiresPasskey ? `<span class="badge passkey-badge">passkey required</span>` : ""}
      ${allowed ? "" : `<span class="badge status-denied">not permitted</span>`}
    </div>
  </div>`;
  return selectable
    ? `<label class="approve-item">${checkbox}${body}</label>`
    : `<div class="approve-item is-disabled">${checkbox}${body}</div>`;
}

export function approvePage(
  context: PageContext,
  state: PublicSessionState,
  allowedKeys: Set<string>,
  error?: string,
): string {
  const pending = state.status === "pending";
  const rows = state.items.map((item) => itemRow(item, allowedKeys.has(item.key), pending)).join("");
  const anyPasskey = state.items.some((item) => allowedKeys.has(item.key) && item.requiresPasskey);
  if (!pending) {
    return layout(
      "Request",
      context,
      `<section class="card">
        <div class="approve-header">
          <span class="approve-icon">${ICONS.shield}</span>
          <div>
            <h1>Access request</h1>
            <p class="page-subtitle">Status: ${statusBadge(state.status)}${state.expiresAt ? ` · Expires ${formatTime(state.expiresAt)}` : ""}</p>
          </div>
        </div>
        <blockquote>${escapeHtml(state.reason)}</blockquote>
        <div class="actions">
          <a class="button" href="${context.admin ? "/admin/sessions" : "/account/sessions"}">View sessions</a>
          <a class="button ghost" href="/">Agent Guide</a>
        </div>
      </section>`,
      { active: "approve", narrow: true },
    );
  }
  return layout(
    "Approve request",
    context,
    `<section class="card card-accent">
      <div class="approve-header">
        <span class="approve-icon">${ICONS.shield}</span>
        <div>
          <h1>Approve access request</h1>
          <p class="page-subtitle">Approving as <strong>${escapeHtml(context.identity.email)}</strong>. Only selected items become grants in this session.</p>
        </div>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ""}
      <dl class="facts facts-approval">
        <div class="facts-wide"><dt>Requester</dt><dd>${escapeHtml(state.agentLabel)} <span class="subtle mono">· ${escapeHtml(state.requesterIp)}</span></dd></div>
        <div><dt>Requested</dt><dd>${formatTime(state.createdAt)}</dd></div>
        <div><dt>Expires</dt><dd>${formatTime(state.pendingExpiresAt)}</dd></div>
      </dl>
      <h3>Reason</h3>
      <blockquote>${escapeHtml(state.reason)}</blockquote>
      <form method="post" action="/approve/${escapeHtml(state.requestId)}" id="approve-form" data-request-id="${escapeHtml(state.requestId)}">
        ${csrfField(context.csrf)}
        <div class="approve-items-header">
          <h3>Requested permissions</h3>
          <span class="subtle mono">${state.items.length} item${state.items.length === 1 ? "" : "s"}</span>
        </div>
        <div class="approve-items">${rows}</div>
        <p class="field-hint approve-footnote">A session may contain at most one connection per service. Each grant expires at the duration shown, starting at approval.</p>
        ${
          anyPasskey
            ? `<div class="passkey-notice">
                 <strong>Passkey verification required.</strong>
                 Approving any selected item marked <span class="badge passkey-badge">passkey required</span>
                 prompts for a fresh passkey check (biometric, screen lock, or security key) in this browser.
                 Manage passkeys at <a href="/account/passkeys">Account → Passkeys</a>.
               </div>`
            : ""
        }
        <div id="approve-error" class="alert danger" hidden></div>
        <div class="actions approve-actions">
          <button class="button primary" type="submit" name="action" value="approve">Approve selected</button>
          <button class="button danger" type="submit" name="action" value="deny">Deny request</button>
        </div>
      </form>
    </section>`,
    { active: "approve", narrow: true },
  );
}

export function adminHomePage(
  context: PageContext,
  data: {
    connections: Array<{
      id: string;
      name: string;
      service: string;
      kind: string;
      status: string;
      currentVersion: number;
      description: string;
    }>;
    killSwitch: boolean;
    accessConfigured: boolean;
  },
): string {
  const activeCount = data.connections.filter((c) => c.status === "active").length;
  const rows = data.connections
    .map(
      (connection) => `<tr>
        <td>
          <a class="cell-title" href="/admin/connections/${escapeHtml(connection.id)}">${escapeHtml(connection.name)}</a>
          <div class="cell-sub mono">${escapeHtml(connection.id)}</div>
        </td>
        <td><span class="mono pill">${escapeHtml(connection.service)}</span></td>
        <td>${kindBadge(connection.kind)}</td>
        <td class="mono tabular">v${connection.currentVersion}</td>
        <td>${statusBadge(connection.status)}</td>
        <td class="muted">${escapeHtml(connection.description) || `<span class="subtle">—</span>`}</td>
      </tr>`,
    )
    .join("");
  return layout(
    "Connections",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>Connections</h1>
        <p class="page-subtitle">Write-only encrypted credentials sealed in your browser and injected at the relay.</p>
      </div>
      <a class="button primary" href="/admin/connections/new">${ICONS.plus}<span>Add connection</span></a>
    </div>
    ${!data.accessConfigured ? `<div class="alert warn">Cloudflare Access is not configured on this deployment (development mode).</div>` : ""}
    <div class="stats-grid">
      <div class="stat-tile">
        <div class="stat-label">Total Connections</div>
        <div class="stat-value">${data.connections.length}</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Active Connections</div>
        <div class="stat-value">${activeCount}</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Global Kill Switch</div>
        <div class="stat-value">${data.killSwitch ? statusBadge("revoked") : statusBadge("active")}</div>
      </div>
    </div>
    <section class="card">
      <div class="card-header">
        <h2>Sealed Connections</h2>
        <span class="subtle mono">${data.connections.length} total</span>
      </div>
      ${
        rows
          ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Connection</th><th>Service</th><th>Kind</th><th>Version</th><th>Status</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<div class="empty-state">No connections yet. Click <strong>Add connection</strong> to seal your first credential.</div>`
      }
    </section>
    <section class="card card-danger">
      <div class="row-between">
        <div>
          <h2>Global Kill Switch</h2>
          <p class="muted">When enabled, every relay authorization call is denied immediately without a redeploy.</p>
        </div>
        <form method="post" action="/admin/kill-switch">
          ${csrfField(context.csrf)}
          <input type="hidden" name="state" value="${data.killSwitch ? "off" : "on"}">
          <button class="button ${data.killSwitch ? "primary" : "danger"}" type="submit">${data.killSwitch ? "Turn kill switch off" : "Turn kill switch on"}</button>
        </form>
      </div>
    </section>`,
    { active: "connections" },
  );
}

interface RelayConnectionOption {
  id: string;
  name: string;
  service: string;
  kind: string;
  status: string;
}

function relayConnectionPicker(
  connections: RelayConnectionOption[],
  selected: Set<string>,
  disabled = false,
): string {
  if (connections.length === 0) return `<span class="subtle">No connections yet.</span>`;
  return `<div class="relay-connection-list">${connections
    .map(
      (connection) =>
        `<label class="relay-connection-option"><input type="checkbox" name="connection" value="${escapeHtml(connection.id)}"${selected.has(connection.id) ? " checked" : ""}${disabled || connection.status !== "active" ? " disabled" : ""}><span class="relay-connection-text"><span class="relay-connection-name">${escapeHtml(connection.name)}</span><span class="relay-connection-meta mono">${escapeHtml(connection.id)} · ${escapeHtml(connection.service)}</span></span></label>`,
    )
    .join("")}</div>`;
}

function relayFacts(relay: {
  id: string;
  name: string;
  url: string;
  status: string;
  createdAt: number;
  createdBy: string;
  lastUsedAt: number | null;
  revokedAt: number | null;
}): string {
  return `<dl class="facts">
    <div><dt>Relay ID</dt><dd class="mono">${escapeHtml(relay.id)}</dd></div>
    <div><dt>Relay URL</dt><dd class="mono">${relay.url ? escapeHtml(relay.url) : `<span class="subtle">not set</span>`}</dd></div>
    <div><dt>Status</dt><dd>${statusBadge(relay.status)}</dd></div>
    <div><dt>Created</dt><dd>${formatTime(relay.createdAt)} by ${escapeHtml(relay.createdBy)}</dd></div>
    <div><dt>Last used</dt><dd>${relay.lastUsedAt ? formatTime(relay.lastUsedAt) : `<span class="subtle">never</span>`}</dd></div>
    ${relay.revokedAt ? `<div><dt>Revoked</dt><dd>${formatTime(relay.revokedAt)}</dd></div>` : ""}
  </dl>`;
}

function relaySecretNotice(created: { id: string; name: string; url: string; token: string; rotated: boolean }): string {
  return `<section class="card">
    <div class="card-header">
      <h2>${created.rotated ? "Relay secret rotated" : "Relay provisioned"}</h2>
      <span class="badge status-active">${escapeHtml(created.name)}</span>
    </div>
    <div class="alert warn">
      Copy this secret now. The vault stores only its SHA-256 hash, so it will not be shown again.
      Put it on the relay as <span class="mono">VAULT_RELAY_TOKEN</span>; do not put it in the agent CLI.
    </div>
    <div class="field-grid">
      <label class="field">Relay token
        <input id="relay-secret-value" class="mono" readonly autocomplete="off" spellcheck="false" value="${escapeHtml(created.token)}">
        <span class="field-hint">Relay <span class="mono">${escapeHtml(created.name)}</span> (${escapeHtml(created.id)}) at <span class="mono">${escapeHtml(created.url)}</span>. Requests must include this token plus the agent/machine's <span class="mono">vs_...</span> session token.</span>
      </label>
    </div>
    <div class="form-actions">
      <button type="button" class="button" data-copy-target="#relay-secret-value">Copy relay token</button>
      <a class="button ghost" href="/admin/relays/${escapeHtml(created.id)}">Manage relay access</a>
    </div>
  </section>`;
}

export function relaysPage(
  context: PageContext,
  data: {
    relays: Array<{
      id: string;
      name: string;
      url: string;
      status: string;
      createdAt: number;
      createdBy: string;
      lastUsedAt: number | null;
      revokedAt: number | null;
      connectionIds: string[];
    }>;
    connections: RelayConnectionOption[];
    created?: { id: string; name: string; url: string; token: string; rotated: boolean } | null;
  },
): string {
  const activeCount = data.relays.filter((relay) => relay.status === "active").length;
  const connectionNames = new Map(data.connections.map((connection) => [connection.id, connection.name]));
  const createdNotice = data.created ? relaySecretNotice(data.created) : "";
  const rows = data.relays
    .map((relay) => {
      const credentials = relay.connectionIds.length
        ? relay.connectionIds
            .map((id) => escapeHtml(connectionNames.get(id) ?? id))
            .join(", ")
        : `<span class="subtle">none</span>`;
      return `<tr>
        <td>
          <a class="cell-title" href="/admin/relays/${escapeHtml(relay.id)}">${escapeHtml(relay.name)}</a>
          <div class="cell-sub mono">${escapeHtml(relay.id)}</div>
        </td>
        <td class="mono">${relay.url ? escapeHtml(relay.url) : `<span class="subtle">not set</span>`}</td>
        <td>${credentials}</td>
        <td>${statusBadge(relay.status)}</td>
        <td>${relay.lastUsedAt ? formatTime(relay.lastUsedAt) : `<span class="subtle">never</span>`}</td>
        <td>
          ${
            relay.status === "active"
              ? `<div class="actions">
                  <a class="button ghost" href="/admin/relays/${escapeHtml(relay.id)}">Edit / access</a>
                </div>`
              : `<span class="subtle">${relay.revokedAt ? `revoked ${escapeHtml(new Date(relay.revokedAt).toISOString())}` : "revoked"}</span>`
          }
        </td>
      </tr>`;
    })
    .join("");
  return layout(
    "Relays",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>Relays</h1>
        <p class="page-subtitle">Provision data-plane relays, publish their base URLs, and choose which credentials each relay may relay.</p>
      </div>
    </div>
    ${createdNotice}
    <div class="stats-grid">
      <div class="stat-tile">
        <div class="stat-label">Total Relays</div>
        <div class="stat-value">${data.relays.length}</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Active Relays</div>
        <div class="stat-value">${activeCount}</div>
      </div>
    </div>
    <section class="card">
      <div class="card-header">
        <h2>Provision relay</h2>
        <span class="subtle">Each relay gets its own URL, revocable secret, and credential allowlist</span>
      </div>
      <form method="post" action="/admin/relays">
        ${csrfField(context.csrf)}
        <div class="field-grid">
          <label class="field">Relay name
            <input name="name" required maxlength="120" placeholder="e.g. fly-claimcheck-relay-sjc">
            <span class="field-hint">Published in the agent catalog with the relay URL. The generated token is displayed once.</span>
          </label>
          <label class="field">Relay URL
            <input name="url" type="url" required maxlength="500" placeholder="https://relay.claimcheck.example.com">
            <span class="field-hint">Public base URL agents use to reach this relay (no path needed).</span>
          </label>
        </div>
        <div class="field">
          <span class="field-label">Credentials this relay may relay</span>
          ${relayConnectionPicker(data.connections, new Set())}
          <span class="field-hint">Only selected connections can be relayed by this relay. You can change this later.</span>
        </div>
        <div class="form-actions">
          <button class="button primary" type="submit">${ICONS.plus}<span>Create relay</span></button>
        </div>
      </form>
      <p class="muted">A relay secret authorizes only the relay-facing plan endpoint. The vault still requires a valid, unexpired agent/machine session grant and checks that this relay is allowed to relay the requested connection on every call.</p>
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Registered Relays</h2>
        <span class="subtle mono">${data.relays.length} total</span>
      </div>
      ${
        rows
          ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Relay</th><th>URL</th><th>Credentials</th><th>Status</th><th>Last used</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<div class="empty-state">No relays provisioned yet. Create one to deploy a standalone Go relay.</div>`
      }
    </section>`,
    { active: "relays" },
  );
}

export function relayDetailPage(
  context: PageContext,
  data: {
    relay: {
      id: string;
      name: string;
      url: string;
      status: string;
      createdAt: number;
      createdBy: string;
      lastUsedAt: number | null;
      revokedAt: number | null;
    };
    connections: RelayConnectionOption[];
    assignedConnectionIds: string[];
    saved?: boolean;
  },
): string {
  const selected = new Set(data.assignedConnectionIds);
  const active = data.relay.status === "active";
  const assignedConnections = data.connections.filter((connection) => selected.has(connection.id));
  return layout(
    `Relay ${data.relay.name}`,
    context,
    `<div class="breadcrumb"><a href="/admin/relays">Relays</a><span>/</span><span>${escapeHtml(data.relay.name)}</span></div>
    <div class="page-header">
      <div class="page-header-text">
        <h1>${escapeHtml(data.relay.name)}</h1>
        <p class="page-subtitle">Public relay endpoint and the credentials it is allowed to relay.</p>
      </div>
      ${
        active
          ? `<div class="actions">
              <form method="post" action="/admin/relays/${escapeHtml(data.relay.id)}/rotate" class="inline" data-confirm="Rotate this relay's secret? The old secret will stop working immediately.">
                ${csrfField(context.csrf)}
                <button class="button ghost" type="submit">Rotate secret</button>
              </form>
              <form method="post" action="/admin/relays/${escapeHtml(data.relay.id)}/revoke" class="inline" data-confirm="Revoke this relay? Its token will stop working immediately.">
                ${csrfField(context.csrf)}
                <button class="button danger" type="submit">Revoke relay</button>
              </form>
            </div>`
          : ""
      }
    </div>
    ${data.saved ? `<div class="alert success">Relay settings saved.</div>` : ""}
    <section class="card">
      ${relayFacts(data.relay)}
      ${
        data.relay.url
          ? `<p class="muted">Agents will see this relay as <span class="mono">${escapeHtml(data.relay.name)}</span> at <span class="mono">${escapeHtml(data.relay.url)}</span> for every credential selected below.</p>`
          : `<div class="alert warn">This relay has no URL yet, so it is omitted from the agent catalog until one is set.</div>`
      }
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Credential access</h2>
        <span class="subtle">${assignedConnections.length} connection${assignedConnections.length === 1 ? "" : "s"}</span>
      </div>
      ${
        active
          ? `<form method="post" action="/admin/relays/${escapeHtml(data.relay.id)}">
              ${csrfField(context.csrf)}
              <div class="field-grid">
                <label class="field">Relay name
                  <input name="name" required maxlength="120" value="${escapeHtml(data.relay.name)}">
                </label>
                <label class="field">Relay URL
                  <input name="url" type="url" required maxlength="500" value="${escapeHtml(data.relay.url)}" placeholder="https://relay.claimcheck.example.com">
                </label>
              </div>
              <div class="field">
                <span class="field-label">Credentials this relay may relay</span>
                ${relayConnectionPicker(data.connections, selected)}
                <span class="field-hint">Assignments are many-to-many: this relay can relay several credentials, and one credential can be relayed by several relays.</span>
              </div>
              <div class="form-actions">
                <button class="button primary" type="submit">Save relay settings</button>
              </div>
            </form>`
          : `<p class="muted">This relay is revoked and cannot relay credentials or be edited.</p>
             <ul>${assignedConnections.map((connection) => `<li>${escapeHtml(connection.name)} <span class="mono subtle">${escapeHtml(connection.id)}</span></li>`).join("")}</ul>`
      }
    </section>`,
    { active: "relays" },
  );
}

export function connectionFormPage(
  context: PageContext,
  options: {
    mode: "create" | "rotate";
    connection?: {
      id: string;
      name: string;
      description: string;
      service: string;
      kind: string;
      version: number;
    };
  },
): string {
  const rotate = options.mode === "rotate" && options.connection;
  const initialKind = rotate ? options.connection!.kind : "http";
  const isHttp = initialKind === "http";
  const isPostgres = initialKind === "postgres";
  const title = rotate ? `Rotate ${options.connection!.id}` : "Add connection";
  const endpoint = rotate
    ? `/admin/connections/${escapeHtml(options.connection!.id)}/versions`
    : "/admin/connections";
  return layout(
    title,
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <div class="breadcrumb"><a href="/admin">Connections</a><span>/</span><span>${rotate ? escapeHtml(options.connection!.id) : "New"}</span></div>
        <h1>${escapeHtml(title)}</h1>
        <p class="page-subtitle">Sealed in your browser with HPKE before upload — plaintext never reaches the server or database. ${
          rotate
            ? `Creates version ${options.connection!.version} (current is v${options.connection!.version - 1}); existing sessions stay pinned to their approved version.`
            : "Pick a preset or enter your API URL and key below."
        }</p>
      </div>
    </div>
    <section class="card">
      <form id="connection-form"
            data-mode="${rotate ? "rotate" : "create"}"
            data-endpoint="${endpoint}"
            data-connection-id="${escapeHtml(rotate ? options.connection!.id : "")}"
            data-version="${rotate ? options.connection!.version : 1}"
            data-service="${escapeHtml(rotate ? options.connection!.service : "")}"
            data-kind="${escapeHtml(initialKind)}">
        <div id="form-error" class="alert danger" hidden></div>

        ${
          rotate
            ? `<dl class="facts">
                 <div><dt>Connection ID</dt><dd class="mono">${escapeHtml(options.connection!.id)}</dd></div>
                 <div><dt>Service</dt><dd class="mono">${escapeHtml(options.connection!.service)}</dd></div>
                 <div><dt>Type</dt><dd>${kindBadge(options.connection!.kind)}</dd></div>
               </dl>`
            : `<div class="form-section">
                 <div class="form-section-title">Quick preset</div>
                 <div class="preset-bar" role="group" aria-label="Service presets">
                   <button type="button" class="preset-btn" data-preset="cloudflare">Cloudflare</button>
                   <button type="button" class="preset-btn" data-preset="github">GitHub</button>
                   <button type="button" class="preset-btn" data-preset="vercel">Vercel</button>
                   <button type="button" class="preset-btn" data-preset="fly-machines">Fly Machines</button>
                  <button type="button" class="preset-btn" data-preset="fly-registry">Fly Registry</button>
                   <button type="button" class="preset-btn" data-preset="openai">OpenAI</button>
                   <button type="button" class="preset-btn" data-preset="anthropic">Anthropic</button>
                   <button type="button" class="preset-btn" data-preset="stripe">Stripe</button>
                   <button type="button" class="preset-btn" data-preset="linear">Linear</button>
                   <button type="button" class="preset-btn" data-preset="postgres">Postgres</button>
                   <button type="button" class="preset-btn active" data-preset="custom">Custom HTTP</button>
                 </div>
               </div>`
        }

        <div class="form-section">
          <div class="form-section-title">Basics</div>
          <div class="field-grid">
            ${
              rotate
                ? ""
                : `<label class="field">Type
                     <select name="kind" id="connection-kind">
                       <option value="http" selected>HTTP API</option>
                       <option value="postgres">Postgres (SQL)</option>
                     </select>
                   </label>`
            }
            <label class="field">Name
              <input name="name" required maxlength="120" value="${escapeHtml(options.connection?.name ?? "")}" placeholder="e.g. GitHub Personal">
              ${rotate ? "" : `<span class="field-hint">Catalog ID: <span class="mono" id="connection-id-preview">auto-generated</span></span>`}
            </label>
            ${
              rotate
                ? ""
                : `<label class="field">Service
                     <input name="service" required pattern="[a-z0-9][a-z0-9\\-]{1,62}" placeholder="e.g. github, cloudflare, openai">
                     <span class="field-hint">Short tag agents search for (max one per session).</span>
                   </label>`
            }
          </div>
        </div>

        <div class="form-section" data-kind-field="http"${isHttp ? "" : " hidden"}>
          <div class="form-section-title">HTTP API Credentials</div>
          <div class="field-grid">
            <label class="field">API URL
              <input name="origin" placeholder="https://api.github.com">
              <span class="field-hint">Origin or full base URL (e.g. <span class="mono">https://api.cloudflare.com/client/v4</span>).</span>
            </label>
            <label class="field">API Key / Secret
              <input name="credentialSecret" type="password" autocomplete="new-password" spellcheck="false" placeholder="Paste token or API key">
              <span class="field-hint">Injected as <span class="mono" id="auth-preview">Authorization: Bearer …</span>. For HTTP Basic (Fly Registry), use scheme <span class="mono">Basic</span> and paste <span class="mono">base64("x:&lt;fly-token&gt;")</span> as the secret.</span>
            </label>
          </div>
        </div>

        <div class="form-section" data-kind-field="postgres"${isPostgres ? "" : " hidden"}>
          <div class="form-section-title">Postgres Credentials</div>
          <div class="field-grid">
            <label class="field">Host <input name="pgHost" placeholder="db.example.com"></label>
            <label class="field">Port <input name="pgPort" type="number" min="1" max="65535" value="5432"></label>
            <label class="field">Database <input name="pgDatabase" placeholder="postgres"></label>
            <label class="field">User <input name="pgUser" autocomplete="off" placeholder="app_user"></label>
            <label class="field">Password <input name="pgPassword" type="password" autocomplete="new-password" spellcheck="false"></label>
            <label class="field">TLS mode
              <select name="pgSslMode">
                <option value="verify-full" selected>verify-full (recommended)</option>
                <option value="require">require (encrypt, no cert verification)</option>
                <option value="disable">disable (local only)</option>
              </select>
            </label>
          </div>
        </div>

        <label class="check-field">
          <input type="checkbox" name="requirePasskey" value="1">
          <span>Require a fresh passkey check whenever this connection is approved</span>
        </label>

        <details class="advanced-box">
          <summary>Advanced options</summary>
          <div class="advanced-body">
            <div class="field-grid">
              ${
                rotate
                  ? ""
                  : `<label class="field">Connection ID
                       <input name="id" required pattern="[a-z0-9][a-z0-9\\-]{1,62}" placeholder="github-personal">
                       <span class="field-hint">Auto-filled from Name; lowercase letters, digits, hyphens.</span>
                     </label>`
              }
              <label class="field">Description (optional)
                <input name="description" maxlength="500" value="${escapeHtml(options.connection?.description ?? "")}" placeholder="Optional note shown in catalog">
              </label>
            </div>
            <div class="field-grid" data-kind-field="http"${isHttp ? "" : " hidden"}>
              <label class="field">Base path <input name="basePath" value="/" placeholder="/"></label>
              <label class="field">Injection header <input name="credentialHeader" value="Authorization"></label>
              <label class="field">Auth scheme <input name="credentialScheme" value="Bearer" placeholder="Bearer, Basic, or blank"></label>
            </div>
            <div class="field-grid">
              <label class="field">Default TTL (seconds) <input name="defaultTtlSeconds" type="number" min="60" max="3600" value="300" required></label>
              <label class="field">Max TTL (seconds) <input name="maxTtlSeconds" type="number" min="60" max="3600" value="900" required></label>
              <label class="field">Max body size (bytes) <input name="maxBodyBytes" type="number" min="0" max="10485760" value="5242880"></label>
            </div>
            <label class="field" data-kind-field="http"${isHttp ? "" : " hidden"}>Capabilities (<span class="inline-code">name: METHOD, METHOD</span>)
              <textarea name="capabilities" id="connection-capabilities" rows="3" required>read: GET, HEAD, OPTIONS
write: GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE</textarea>
            </label>
            <label class="field" data-kind-field="http"${isHttp ? "" : " hidden"}>Forwardable request headers (comma separated)
              <input name="allowedRequestHeaders" value="Accept, Content-Type, If-Match, If-None-Match, User-Agent">
            </label>
            <p class="subtle" data-kind-field="http"${isHttp ? "" : " hidden"}>The <span class="mono">read</span> capability only allows GET, HEAD, and OPTIONS; anything else is treated as write risk.</p>
            <p class="subtle" data-kind-field="postgres"${isPostgres ? "" : " hidden"}>Postgres connections always expose a single <span class="mono">write</span> capability. Use a least-privilege DB role.</p>
          </div>
        </details>

        <div class="actions">
          <button class="button primary" type="submit">${ICONS.lock}<span>Seal &amp; save</span></button>
          <a class="button ghost" href="${rotate ? `/admin/connections/${escapeHtml(options.connection!.id)}` : "/admin"}">Cancel</a>
        </div>
      </form>
    </section>`,
    { active: "connections", narrow: true },
  );
}

export function connectionDetailPage(
  context: PageContext,
  data: {
    connection: {
      id: string;
      name: string;
      description: string;
      service: string;
      kind: string;
      status: string;
      currentVersion: number;
      requirePasskey: boolean;
    };
    versions: Array<{ version: number; status: string; createdAt: number; createdBy: string; kid: string }>;
    permissions: Array<{
      id: string;
      subject_type: string;
      subject_id: string;
      subject_label: string;
      capability: string;
    }>;
    relays: Array<{ id: string; name: string; url: string; status: string }>;
    assignedRelayIds: string[];
  },
): string {
  const assignedRelays = new Set(data.assignedRelayIds);
  const versions = data.versions
    .map(
      (version) => `<tr>
        <td class="mono tabular">v${version.version}${version.version === data.connection.currentVersion ? ` <span class="badge status-active">current</span>` : ""}</td>
        <td>${statusBadge(version.status)}</td>
        <td class="mono">${escapeHtml(version.kid)}</td>
        <td>${formatTime(version.createdAt)}</td>
        <td>${escapeHtml(version.createdBy)}</td>
        <td class="cell-right">${
          version.status === "active"
            ? `<form method="post" action="/admin/connections/${escapeHtml(data.connection.id)}/versions/${version.version}/revoke" class="inline" data-confirm="Revoke this connection version? Existing sessions using it will be denied.">
                 ${csrfField(context.csrf)}<button class="button danger small" type="submit">Revoke version</button>
               </form>`
            : ""
        }</td>
      </tr>`,
    )
    .join("");
  const grants = data.permissions
    .map(
      (permission) => `<tr>
        <td><span class="pill">${escapeHtml(permission.subject_type)}</span></td>
        <td>${escapeHtml(permission.subject_label)}</td>
        <td><span class="mono pill">${escapeHtml(permission.capability)}</span></td>
        <td class="cell-right"><form method="post" action="/admin/access/${escapeHtml(permission.id)}/delete" class="inline">
          ${csrfField(context.csrf)}<button class="button danger small" type="submit">Remove</button>
        </form></td>
      </tr>`,
    )
    .join("");
  return layout(
    data.connection.name,
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <div class="breadcrumb"><a href="/admin">Connections</a><span>/</span><span class="mono">${escapeHtml(data.connection.id)}</span></div>
        <h1>${escapeHtml(data.connection.name)}</h1>
        ${data.connection.description ? `<p class="page-subtitle">${escapeHtml(data.connection.description)}</p>` : ""}
      </div>
      <div class="row-actions">
        <a class="button primary" href="/admin/connections/${escapeHtml(data.connection.id)}/rotate">Rotate / new version</a>
        ${
          data.connection.status === "active"
            ? `<form method="post" action="/admin/connections/${escapeHtml(data.connection.id)}/revoke" class="inline" data-confirm="Revoke every version of this connection? Existing sessions will be denied immediately.">${csrfField(context.csrf)}<button class="button danger" type="submit">Revoke connection</button></form>`
            : ""
        }
      </div>
    </div>
    <section class="card">
      <dl class="facts">
        <div><dt>Connection ID</dt><dd class="mono">${escapeHtml(data.connection.id)}</dd></div>
        <div><dt>Service</dt><dd class="mono">${escapeHtml(data.connection.service)}</dd></div>
        <div><dt>Kind</dt><dd>${kindBadge(data.connection.kind)}</dd></div>
        <div><dt>Status</dt><dd>${statusBadge(data.connection.status)}</dd></div>
        <div><dt>Passkey at approval</dt><dd>${data.connection.requirePasskey ? `<span class="badge passkey-badge">required</span>` : `<span class="subtle">not required</span>`}</dd></div>
      </dl>
      <p class="subtle">Write-only storage: there is no reveal endpoint. The stored body is HPKE-encrypted; rotating creates a new version without exposing the old value.</p>
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Versions</h2>
        <span class="subtle mono">${data.versions.length} total</span>
      </div>
      <div class="table-scroll">
        <table class="grid"><thead><tr><th>Version</th><th>Status</th><th>Key</th><th>Created</th><th>By</th><th></th></tr></thead><tbody>${versions}</tbody></table>
      </div>
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Who can approve and use this connection</h2>
        <a class="button small" href="/admin/access">Manage access</a>
      </div>
      ${
        grants
          ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Subject type</th><th>Subject</th><th>Capability</th><th></th></tr></thead><tbody>${grants}</tbody></table></div>`
          : `<div class="empty-state">No grants yet. Nobody can approve this connection until access is granted.</div>`
      }
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Relays allowed to relay this connection</h2>
        <a class="button small" href="/admin/relays">Manage relays</a>
      </div>
      <p class="muted">Agents can only use this credential through an active relay checked here. A connection can be assigned to multiple relays; a relay secret plus an active agent session token is still required to obtain a credential plan.</p>
      ${
        data.relays.length > 0
          ? `<form method="post" action="/admin/connections/${escapeHtml(data.connection.id)}/relays">
              ${csrfField(context.csrf)}
              <div class="relay-connection-list">
                ${data.relays
                  .map(
                    (relay) => `<label class="relay-connection-option"><input type="checkbox" name="relay" value="${escapeHtml(relay.id)}"${assignedRelays.has(relay.id) ? " checked" : ""}${relay.status !== "active" ? " disabled" : ""}><span class="relay-connection-text"><span class="relay-connection-name">${escapeHtml(relay.name)} ${relay.status !== "active" ? statusBadge(relay.status) : ""}</span><span class="relay-connection-meta mono">${escapeHtml(relay.url || "no URL set")}</span></span></label>`,
                  )
                  .join("")}
              </div>
              <div class="actions">
                <button class="button primary" type="submit">Save relay access</button>
              </div>
            </form>`
          : `<div class="empty-state">No relays provisioned yet. <a href="/admin/relays">Create a relay</a> before agents can call this connection.</div>`
      }
    </section>`,
    { active: "connections" },
  );
}

export interface AccessPageData {
  users: Array<{
    id: string;
    email: string;
    name: string;
    status: string;
    groups: string[];
    effective: string[];
    passkeyCount: number;
  }>;
  groups: Array<{
    id: string;
    name: string;
    description: string;
    members: Array<{ id: string; email: string }>;
  }>;
  permissions: Array<{
    id: string;
    subject_type: string;
    subject_label: string;
    connection_id: string;
    capability: string;
  }>;
  connections: Array<{ id: string; name: string; capabilities: CapabilityMap }>;
  relays: Array<{ id: string; name: string; url: string }>;
}

export function accessPage(context: PageContext, data: AccessPageData): string {
  const users = data.users
    .map(
      (user) => `<tr>
        <td>
          <div class="cell-title">${escapeHtml(user.email)}</div>
          <div class="cell-sub mono">${escapeHtml(user.id)}</div>
        </td>
        <td>${statusBadge(user.status)}</td>
        <td>${
          user.passkeyCount > 0
            ? `<div class="row-actions"><span class="badge status-active">${user.passkeyCount} registered</span>
               <form method="post" action="/admin/users/${encodeURIComponent(user.id)}/passkeys/reset" class="inline" data-confirm="Remove all passkeys for this user? They can register a new passkey after signing in again.">
                 ${csrfField(context.csrf)}<button class="button danger small" type="submit">Reset</button>
               </form></div>`
            : `<span class="subtle">none</span>`
        }</td>
        <td>${user.groups.map((g) => `<span class="pill">${escapeHtml(g)}</span>`).join(" ") || `<span class="subtle">none</span>`}</td>
        <td>${user.effective.map((entry) => `<span class="mono pill">${escapeHtml(entry)}</span>`).join(" ") || `<span class="subtle">none</span>`}</td>
        <td class="cell-right"><form method="post" action="/admin/users/${encodeURIComponent(user.id)}/status" class="inline">
          ${csrfField(context.csrf)}
          <input type="hidden" name="status" value="${user.status === "active" ? "suspended" : "active"}">
          <button class="button ${user.status === "active" ? "danger" : ""} small" type="submit">${user.status === "active" ? "Suspend" : "Reactivate"}</button>
        </form></td>
      </tr>`,
    )
    .join("");
  const groups = data.groups
    .map(
      (group) => `<div class="group">
        <div class="row-between"><strong>${escapeHtml(group.name)}</strong><span class="mono subtle">${escapeHtml(group.id)}</span></div>
        ${group.description ? `<p class="muted">${escapeHtml(group.description)}</p>` : ""}
        <div class="group-members">${group.members
          .map(
            (member) => `<form method="post" action="/admin/groups/${escapeHtml(group.id)}/members/${encodeURIComponent(member.id)}/remove" class="inline chip">
              ${csrfField(context.csrf)}<span>${escapeHtml(member.email)}</span><button class="link-danger" type="submit" aria-label="Remove ${escapeHtml(member.email)}">×</button>
            </form>`,
          )
          .join("") || `<span class="subtle">No members</span>`}</div>
        <form method="post" action="/admin/groups/${escapeHtml(group.id)}/members" class="inline-form">
          ${csrfField(context.csrf)}
          <input name="email" type="email" required placeholder="user@example.com">
          <button class="button small" type="submit">Add member</button>
        </form>
      </div>`,
    )
    .join("");
  const perms = data.permissions
    .map(
      (permission) => `<tr>
        <td><span class="pill">${escapeHtml(permission.subject_type)}</span> ${escapeHtml(permission.subject_label)}</td>
        <td class="mono">${escapeHtml(permission.connection_id)}</td>
        <td><span class="mono pill">${escapeHtml(permission.capability)}</span></td>
        <td class="cell-right"><form method="post" action="/admin/access/${escapeHtml(permission.id)}/delete" class="inline">${csrfField(context.csrf)}<button class="button danger small" type="submit">Remove</button></form></td>
      </tr>`,
    )
    .join("");

  const subjectOptions = [
    ...data.groups.map((group) => `<option value="group:${escapeHtml(group.id)}">group · ${escapeHtml(group.name)}</option>`),
    ...data.users.map((user) => `<option value="user:${escapeHtml(user.id)}">user · ${escapeHtml(user.email)}</option>`),
  ].join("");
  const capabilityOptions = data.connections
    .flatMap((connection) =>
      Object.entries(connection.capabilities).map(
        (entry) => `<option value="${escapeHtml(connection.id)}:${escapeHtml(entry[0])}">${escapeHtml(connection.id)}:${escapeHtml(entry[0])} (${escapeHtml(entry[1].risk)})</option>`,
      ),
    )
    .join("");

  return layout(
    "People & access",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>People &amp; Access</h1>
        <p class="page-subtitle">Allow-only ACLs per connection and capability. Cloudflare Access controls who can sign in; this ACL controls who may approve and use each capability.</p>
      </div>
    </div>
    <section class="card">
      <h2>Grant access</h2>
      <form method="post" action="/admin/access" class="field-grid">
        ${csrfField(context.csrf)}
        <label class="field">Subject <select name="subject" required>${subjectOptions}</select></label>
        <label class="field">Connection / capability <select name="resource" required>${capabilityOptions}</select></label>
        <div class="field">
          <span class="field-label">Also allow relays for this connection</span>
          ${
            data.relays.length > 0
              ? `<div class="relay-connection-list">${data.relays
                  .map(
                    (relay) => `<label class="relay-connection-option"><input type="checkbox" name="relay" value="${escapeHtml(relay.id)}"><span class="relay-connection-text"><span class="relay-connection-name">${escapeHtml(relay.name)}</span><span class="relay-connection-meta mono">${escapeHtml(relay.url || "no URL set")}</span></span></label>`,
                  )
                  .join("")}</div>
                 <span class="field-hint">Optional. Adds these relays to the selected connection's relay allowlist (relay access is per connection, not per user or group); existing relay assignments are kept.</span>`
              : `<span class="subtle">No active relays yet. Create one under Relays first.</span>`
          }
        </div>
        <div class="field field-submit"><button class="button primary" type="submit">Grant access</button></div>
      </form>
      ${
        perms
          ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Subject</th><th>Connection</th><th>Capability</th><th></th></tr></thead><tbody>${perms}</tbody></table></div>`
          : `<div class="empty-state">No permissions yet. The starting state is deny-all.</div>`
      }
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Groups</h2>
        <span class="subtle mono">${data.groups.length} total</span>
      </div>
      <div class="groups-list">${groups || `<div class="empty-state">No groups yet.</div>`}</div>
      <form method="post" action="/admin/groups" class="inline-form">
        ${csrfField(context.csrf)}
        <input name="name" required maxlength="60" placeholder="engineering">
        <input name="description" maxlength="200" placeholder="description (optional)">
        <button class="button" type="submit">Create group</button>
      </form>
    </section>
    <section class="card">
      <div class="card-header">
        <h2>Users</h2>
        <span class="subtle mono">${data.users.length} total</span>
      </div>
      <p class="muted">Users appear after their first verified visit through Cloudflare Access. Groups grant eligibility, not automatic sessions.</p>
      <div class="table-scroll">
        <table class="grid"><thead><tr><th>User</th><th>Status</th><th>Passkeys</th><th>Groups</th><th>Effective access</th><th></th></tr></thead><tbody>${users || `<tr><td colspan="6" class="subtle">No users yet.</td></tr>`}</tbody></table>
      </div>
    </section>`,
    { active: "access" },
  );
}

export function auditPage(
  context: PageContext,
  events: Array<{
    at: number;
    actor_email: string;
    action: string;
    target_type: string | null;
    target_id: string | null;
    request_id: string | null;
    detail: string;
  }>,
): string {
  const rows = events
    .map(
      (event) => `<tr>
        <td>${formatTime(event.at)}</td>
        <td>${escapeHtml(event.actor_email)}</td>
        <td><span class="mono pill">${escapeHtml(event.action)}</span></td>
        <td class="mono">${escapeHtml([event.target_type, event.target_id].filter(Boolean).join(" ")) || `<span class="subtle">—</span>`}</td>
        <td class="mono small-text muted">${escapeHtml(event.detail)}</td>
      </tr>`,
    )
    .join("");
  return layout(
    "Audit Log",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>Audit Log</h1>
        <p class="page-subtitle">Latest 100 events. Sensitive mutations and approval decisions write synchronously and fail closed if the write fails.</p>
      </div>
    </div>
    <section class="card">
      <div class="table-scroll">
        <table class="grid"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>${rows || `<tr><td colspan="5" class="subtle">No audit events yet.</td></tr>`}</tbody></table>
      </div>
    </section>`,
    { active: "audit" },
  );
}

export interface PasskeyRow {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
  backed_up: number;
  transports: string;
}

export function passkeysPage(context: PageContext, passkeys: PasskeyRow[]): string {
  const rows = passkeys
    .map(
      (passkey) => `<tr>
        <td><span class="cell-title">${escapeHtml(passkey.name)}</span></td>
        <td>${formatTime(passkey.created_at)}</td>
        <td>${passkey.last_used_at ? formatTime(passkey.last_used_at) : `<span class="subtle">never</span>`}</td>
        <td><span class="pill">${passkey.backed_up ? "synced / backed up" : "device-bound"}</span></td>
        <td class="cell-right">
          <form method="post" action="/account/passkeys/${escapeHtml(passkey.id)}/delete" class="inline" data-confirm="Remove this passkey? Connections requiring a passkey cannot be approved with it afterward." data-passkey-delete="1">
            ${csrfField(context.csrf)}<button class="button danger small" type="submit">Remove</button>
          </form>
        </td>
      </tr>`,
    )
    .join("");
  return layout(
    "Passkeys",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>Passkeys</h1>
        <p class="page-subtitle">Registered to <strong>${escapeHtml(context.identity.email)}</strong>. Connections marked <span class="badge passkey-badge">passkey required</span> prompt for a fresh biometric, screen lock, or hardware key assertion at approval.</p>
      </div>
    </div>
    <section class="card">
      <div class="card-header">
        <h2>Registered passkeys</h2>
        <span class="subtle mono">${passkeys.length} registered</span>
      </div>
      ${
        rows
          ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Name</th><th>Added</th><th>Last used</th><th>Type</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<div class="empty-state">No passkeys registered yet. Add one below to approve passkey-protected connections.</div>`
      }
    </section>
    <section class="card">
      <h2>Add a passkey</h2>
      <p class="muted">The private key stays on your device; the vault stores only the public key. Requires a recent Access sign-in (within 15 minutes).</p>
      <div class="inline-form">
        <input id="passkey-name" maxlength="60" placeholder="Passkey name (e.g. MacBook Touch ID)">
        <button id="passkey-register" class="button primary" type="button">${ICONS.key}<span>Register passkey</span></button>
      </div>
      <div id="passkey-error" class="alert danger" hidden></div>
      <div id="passkey-status" class="alert warn" hidden></div>
    </section>`,
    { active: "passkeys" },
  );
}

export interface SessionListRow {
  session_id: string;
  user_id: string | null;
  email: string | null;
  status: string;
  created_at: number;
  updated_at: number;
  expires_at: number | null;
  reason: string;
  items: string;
}

export interface AgentTokenListRow {
  id: string;
  label: string;
  created_at: number;
  last_used_at: number | null;
  expires_at: number;
  revoked_at: number | null;
}

export function agentLoginPage(
  context: PageContext,
  login: {
    id: string;
    label: string;
    requester_ip: string;
    ttl_days: number;
    status: string;
    created_at: number;
    expires_at: number;
  },
  error?: string,
): string {
  const pending = login.status === "pending" && Date.now() < login.expires_at;
  if (!pending) {
    return layout(
      "Agent login",
      context,
      `<section class="card">
        <div class="approve-header">
          <span class="approve-icon">${ICONS.key}</span>
          <div>
            <h1>Agent login request</h1>
            <p class="page-subtitle">Status: ${statusBadge(login.status)}</p>
          </div>
        </div>
        <div class="actions">
          <a class="button" href="/account/sessions">Your Sessions &amp; Agents</a>
        </div>
      </section>`,
      { active: "sessions", narrow: true },
    );
  }
  return layout(
    "Authorize agent login",
    context,
    `<section class="card card-accent">
      <div class="approve-header">
        <span class="approve-icon">${ICONS.key}</span>
        <div>
          <h1>Authorize agent login</h1>
          <p class="page-subtitle">Signing in <strong>${escapeHtml(login.label)}</strong> as <strong>${escapeHtml(context.identity.email)}</strong>.</p>
        </div>
      </div>
      ${error ? `<div class="alert danger">${escapeHtml(error)}</div>` : ""}
      <dl class="facts facts-approval">
        <div class="facts-wide"><dt>Agent</dt><dd>${escapeHtml(login.label)} <span class="subtle mono">· ${escapeHtml(login.requester_ip)}</span></dd></div>
        <div><dt>Token lifetime</dt><dd>${login.ttl_days} day${login.ttl_days === 1 ? "" : "s"}</dd></div>
        <div><dt>Scope</dt><dd><span class="badge risk-read">catalog read-only</span></dd></div>
      </dl>
      <p class="muted">This issues a catalog discovery token (<span class="mono">va_...</span>) that lets this agent list connections you are permitted to use. It <strong>cannot</strong> access secrets or call the relay — every credential request still requires your explicit approval.</p>
      <form method="post" action="/account/login/${escapeHtml(login.id)}">
        ${csrfField(context.csrf)}
        <div class="actions approve-actions">
          <button class="button primary" type="submit" name="action" value="approve">Authorize agent</button>
          <button class="button danger" type="submit" name="action" value="deny">Deny</button>
        </div>
      </form>
    </section>`,
    { active: "sessions", narrow: true },
  );
}

export function sessionsPage(
  context: PageContext,
  data: { admin: boolean; sessions: SessionListRow[]; agentTokens?: AgentTokenListRow[] },
): string {
  const rows = data.sessions
    .map((session) => {
      let itemsHtml = `<span class="mono small-text">${escapeHtml(session.items)}</span>`;
      try {
        const parsed = JSON.parse(session.items) as Array<{ connection?: string; capability?: string }>;
        if (Array.isArray(parsed)) {
          itemsHtml = parsed
            .map((item) => `<span class="mono pill">${escapeHtml(`${item.connection ?? "?"}:${item.capability ?? "?"}`)}</span>`)
            .join(" ");
        }
      } catch {
        // keep raw value
      }
      const canRevoke = ["pending", "approved", "delivered"].includes(session.status);
      const action = data.admin
        ? `/admin/sessions/${escapeHtml(session.session_id)}/revoke`
        : `/account/sessions/${escapeHtml(session.session_id)}/revoke`;
      return `<tr>
        <td class="mono small-text subtle">${escapeHtml(session.session_id.slice(0, 8))}…</td>
        ${data.admin ? `<td>${escapeHtml(session.email ?? session.user_id ?? "")}</td>` : ""}
        <td>${statusBadge(session.status)}</td>
        <td>${formatTime(session.created_at)}</td>
        <td>${session.expires_at ? formatTime(session.expires_at) : `<span class="subtle">—</span>`}</td>
        <td>${escapeHtml(session.reason)}</td>
        <td>${itemsHtml}</td>
        <td class="cell-right">${
          canRevoke
            ? `<form method="post" action="${action}" class="inline" data-confirm="Revoke this session immediately?">
                 ${csrfField(context.csrf)}<button class="button danger small" type="submit">Revoke</button>
               </form>`
            : ""
        }</td>
      </tr>`;
    })
    .join("");
  const agentTokenSection =
    !data.admin && data.agentTokens
      ? `<section class="card">
          <div class="card-header">
            <h2>Logged-in Agents (Catalog Tokens)</h2>
            <span class="subtle mono">${data.agentTokens.filter((t) => !t.revoked_at && t.expires_at > Date.now()).length} active</span>
          </div>
          <p class="muted">Long-lived <span class="mono">va_...</span> tokens allow agents to list your permitted connections at <span class="mono">/v1/catalog</span>. They cannot access secrets or call the relay.</p>
          ${
            data.agentTokens.length
              ? `<div class="table-scroll"><table class="grid"><thead><tr><th>Agent</th><th>Status</th><th>Created</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>${data.agentTokens
                  .map((token) => {
                    const active = !token.revoked_at && token.expires_at > Date.now();
                    const status = token.revoked_at ? "revoked" : token.expires_at <= Date.now() ? "expired" : "active";
                    return `<tr>
                      <td><div class="cell-title">${escapeHtml(token.label)}</div><div class="cell-sub mono">${escapeHtml(token.id.slice(0, 8))}…</div></td>
                      <td>${statusBadge(status)}</td>
                      <td>${formatTime(token.created_at)}</td>
                      <td>${token.last_used_at ? formatTime(token.last_used_at) : `<span class="subtle">never</span>`}</td>
                      <td>${formatTime(token.expires_at)}</td>
                      <td class="cell-right">${
                        active
                          ? `<form method="post" action="/account/agent-tokens/${escapeHtml(token.id)}/revoke" class="inline" data-confirm="Revoke this agent catalog token?">
                               ${csrfField(context.csrf)}<button class="button danger small" type="submit">Revoke</button>
                             </form>`
                          : ""
                      }</td>
                    </tr>`;
                  })
                  .join("")}</tbody></table></div>`
              : `<div class="empty-state">No logged-in agents yet.</div>`
          }
        </section>`
      : "";
  return layout(
    data.admin ? "All sessions" : "Your sessions",
    context,
    `<div class="page-header">
      <div class="page-header-text">
        <h1>${data.admin ? "All Sessions" : "Your Sessions"}</h1>
        <p class="page-subtitle">Approved and pending agent requests, newest first. Revoking a session stops its token immediately.</p>
      </div>
    </div>
    <section class="card">
      <div class="table-scroll">
        <table class="grid"><thead><tr><th>Session</th>${
          data.admin ? "<th>User</th>" : ""
        }<th>Status</th><th>Created</th><th>Expires</th><th>Reason</th><th>Items</th><th></th></tr></thead><tbody>${
          rows || `<tr><td colspan="${data.admin ? 8 : 7}" class="subtle">No sessions yet.</td></tr>`
        }</tbody></table>
      </div>
    </section>
    ${agentTokenSection}`,
    { active: data.admin ? "admin-sessions" : "sessions" },
  );
}

export function serviceUnavailablePage(context: PageContext, message = "The vault hit an unexpected error. Nothing was changed."): string {
  return messagePage(context, "Error", message, "danger");
}

export type { CatalogHttpConnection };
