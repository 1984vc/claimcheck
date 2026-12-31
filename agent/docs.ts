function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function base(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

export function publicDocsText(baseUrl: string, relayBaseUrl = ""): string {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  return `CLAIMCHECK — PUBLIC DOCUMENTATION
================================

Claimcheck is a human-approved credential broker and egress proxy for agents.
It lets an agent use an API or Postgres credential without ever seeing the raw
secret. A human approves an explicit, short-lived request in a browser; the
agent receives a scoped session token and sends traffic through a relay, which
injects the stored credential upstream.

Public documentation and the agent guide need no login:
  Guide (text/HTML/JSON): ${u}/  and  ${u}/guide
  Plain-text agent guide:  ${u}/llms.txt
  Structured API guide:    ${u}/v1  and  ${u}/v1/guide
  Structured docs:         ${u}/v1/docs
  Public docs (this page): ${u}/docs (JSON with ?format=json or Accept: application/json)
  Health/version:          ${u}/health
  Hosted CLI:              ${u}/v1/cli.mjs

Authentication is for credentials and approvals:
  - Listing available credentials requires an agent catalog token (va_...):
    GET ${u}/v1/catalog  Authorization: Bearer <va_...>
    Get a va_... token through the human-approved login flow:
      POST ${u}/v1/login {"label":"my-agent"}
      Human opens loginUrl, signs in through Cloudflare Access, and authorizes.
      Poll GET ${u}/v1/login/<loginId> with Authorization: Bearer <pollToken>.
      HTTP 202 = pending; HTTP 200 = approved and returns the va_... token.
  - Requesting a scoped session requires va_... + a human approval:
      POST ${u}/v1/requests  Authorization: Bearer <va_...>
      body: {"reason":"...","label":"...","items":[{"connection":"<id>","capability":"<cap>"}]}
      Show the returned approveUrl to a human. They approve in a browser
      (Cloudflare Access + passkey when required). Poll the returned pollUrl or
      waitUrl with Authorization: Bearer <pollToken> to receive a one-time
      short-lived vs_... session token.
  - Using the relay requires a vs_... session token:
      ${r}/v1/http/<connection>/<path>     (HTTP)
      ${r}/v1/sql/<connection>/query        (SQL)
      ${r}/v1/pg/<connection>               (Postgres wire tunnel over WebSocket)
      Pass X-Vault-Session: vs_... (or Authorization: Bearer vs_...).
  - Human approval/admin/account pages require Cloudflare Access sign-in:
      /admin, /account/*, /approve/* and their /api/* endpoints. These are not
      public API docs; they are the human control plane.

API SUMMARY
-----------
Public endpoints (no Claimcheck login):
  GET  /health                     Service health, version, guide/docs links
  GET  /                           Agent guide (HTML for browsers, text for curl)
  GET  /guide                      Alias for the agent guide
  GET  /llms.txt                   Plain-text agent guide
  GET  /docs                       Public docs (text/HTML/JSON)
  GET  /v1                         Structured guide JSON
  GET  /v1/guide                   Structured guide JSON
  GET  /v1/docs                    Structured public docs JSON
  GET  /v1/cli.mjs                 Hosted zero-dependency CLI
  POST /v1/login                   Start human-approved agent login
  GET  /v1/login/:id               Poll login with Bearer <pollToken>
  GET  /v1/requests/:id            Poll request with Bearer <pollToken> (or ?wait=55)
  GET  /v1/requests/:id/ws         WebSocket push for request approval
  POST /v1/revoke                  Revoke a vs_... session token
  *    /v1/http/:connection/*      Relay HTTP (requires vs_...)
  POST /v1/sql/:connection/query   Relay SQL query (requires vs_...)
  GET  /v1/pg/:connection          Relay Postgres tunnel WebSocket (requires vs_...)

Catalog/request endpoints (require va_... catalog token):
  GET  /v1/whoami                  Validate token, account, label, expiry
  GET  /v1/catalog                 List permitted connections, capabilities, relays
  POST /v1/requests                Create an explicit human-approved access request

Token types:
  va_...  Long-lived catalog token (default 30 days; 1-90) from login approval.
          Used only for /v1/whoami, /v1/catalog, and POST /v1/requests.
  vs_...  Short-lived, item-scoped, one-time session token from request approval.
          Used on relay endpoints; TTL starts at approval.
  pollToken  Secret returned when starting a login or request; used only to poll
          that login/request until the one-time token is delivered.
  Never log or share tokens. There is no endpoint that reveals stored credentials.

DETAILS AND EXAMPLES
--------------------
1. Log in as an agent:
   curl -sS -X POST ${u}/v1/login \\
     -H 'content-type: application/json' -d '{"label":"my-agent"}'
   Show loginUrl to the human; poll the returned pollUrl with
   Authorization: Bearer <pollToken> until HTTP 200 returns {"token":"va_..."}.

2. Discover credentials:
   curl -sS ${u}/v1/catalog -H "Authorization: Bearer <va_...>"
   Unauthenticated catalog access returns 401 authentication_required. The
   response includes connections[] with id, service, capabilities, TTL limits,
   requirePasskey, basePath, and allowed relays[] (each {id,name,url}).

3. Request access:
   curl -sS -X POST ${u}/v1/requests \\
     -H "Authorization: Bearer <va_...>" \\
     -H 'content-type: application/json' \\
     -d '{"reason":"Use the API for my task","label":"my-agent","items":[{"connection":"<id>","capability":"read"}]}'
   Show approveUrl to the human. Poll pollUrl/waitUrl with Bearer <pollToken>
   until HTTP 200 returns the one-time vs_... session token.

4. Call the relay:
   curl -sS -H "X-Vault-Session: <vs_...>" <relay.url>/v1/http/<connection>/<path>
   Use a relay listed for that connection in /v1/catalog. <path> is appended to
   the connection's basePath; a path already including basePath is accepted too.
   Never send the upstream credential yourself; the relay injects it.

5. SQL and Postgres tunnel:
   curl -sS -X POST <relay.url>/v1/sql/<connection>/query \\
     -H "X-Vault-Session: <vs_...>" -H 'content-type: application/json' \\
     -d '{"sql":"select now() as now","params":[]}'
   For full Postgres sessions, connect over WebSocket to
   <relay.url>/v1/pg/<connection> with the vs_... token, or use:
     grant connect <connection> --port 5433

6. Hosted CLI (Node 22+, no npm install):
   curl -fsSL ${u}/v1/cli.mjs -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant
   grant login
   grant catalog
   grant grant <connection>:<capability> --reason "why"
   grant proxy <connection> /path
   grant sql <connection> "select now()"
   grant connect <connection> --port 5433
   grant revoke

HUMAN CONTROL PLANE (NOT PUBLIC API DOCS)
-----------------------------------------
Cloudflare Access protects /admin*, /account*, /approve*, and their APIs. The
vault independently verifies the Access JWT and requires passkeys for sensitive
operations. Admin-configured people can add/rotate credentials, invite users,
manage groups/permissions/relays, and audit sessions. Stored credentials are
sealed in the browser with HPKE before upload; the vault and relay never return
them to agents.

RELAY NOTES
-----------
- Relay roots and unauthenticated responses are intentionally minimal and never
  reveal upstream credentials or the vault URL.
- Relay errors are JSON: {"error":"denied","reason":"..."} (401/403 etc.).
- A 403 HTML Cloudflare error 1010 is an edge WAF/bot rule, not a Claimcheck
  denial; set a User-Agent or use curl.
- Postgres connections expose one write capability; use a least-privilege DB role.
- Agents cannot approve their own requests. Ask a human admin to add connections
  or grant permissions; do not ask for raw secrets in chat.

More: ${u}/llms.txt  |  ${u}/v1  |  ${u}/v1/docs  |  ${u}/health
`;
}

export function publicDocsJson(baseUrl: string, relayBaseUrl = ""): Record<string, unknown> {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  return {
    service: "claimcheck",
    description:
      "Human-approved credential broker and egress proxy for agents. Public docs describe the project and API; authentication is required only for listing available credentials, creating/approving requests, and using short-lived relay sessions.",
    docs: `${u}/docs`,
    docsJson: `${u}/v1/docs`,
    guide: `${u}/`,
    guideAliases: [`${u}/guide`, `${u}/llms.txt`],
    guideJson: `${u}/v1`,
    llmsTxt: `${u}/llms.txt`,
    health: `${u}/health`,
    cli: `${u}/v1/cli.mjs`,
    relay: r,
    publicWithoutLogin: {
      summary:
        "Project overview, public documentation, agent guide, CLI download, health/version, login initiation, polling with a poll token, and relay calls with a vs_... session token do not require a human login.",
      endpoints: [
        "GET /",
        "GET /guide",
        "GET /llms.txt",
        "GET /docs",
        "GET /v1",
        "GET /v1/guide",
        "GET /v1/docs",
        "GET /v1/cli.mjs",
        "GET /health",
        "POST /v1/login",
        "GET /v1/login/:id (Bearer <pollToken>)",
        "GET /v1/requests/:id (Bearer <pollToken>)",
        "GET /v1/requests/:id/ws (Bearer <pollToken>)",
        "POST /v1/revoke",
        "ANY /v1/http/:connection/* (X-Vault-Session: vs_...)",
        "POST /v1/sql/:connection/query (X-Vault-Session: vs_...)",
        "GET /v1/pg/:connection (X-Vault-Session: vs_...; WebSocket)",
      ],
    },
    authentication: {
      humanControlPlane:
        "Cloudflare Access + passkeys protect /admin*, /account*, /approve* and their /api/* routes. Admin actions manage connections, relays, users, permissions, and sessions.",
      agentCatalog: {
        tokenPrefix: "va_...",
        lifetime: "30 days by default (1-90 days), issued after human approval of POST /v1/login",
        usedFor: ["GET /v1/whoami", "GET /v1/catalog", "POST /v1/requests"],
        header: "Authorization: Bearer <va_...>",
        purpose: "Listing available credentials and requesting scoped access requires auth; public docs do not.",
      },
      relaySession: {
        tokenPrefix: "vs_...",
        lifetime: "short-lived, item-scoped, one-time delivery; TTL starts at approval",
        usedFor: ["/v1/http/*", "/v1/sql/*", "/v1/pg/*"],
        header: "X-Vault-Session: <vs_...> or Authorization: Bearer <vs_...>",
      },
      pollToken:
        "Secret returned when starting a login or access request; used only to poll that login/request. Never log or share tokens.",
      rawCredentials:
        "There is no endpoint that returns stored credentials to agents. Credentials are sealed in the browser and injected by the relay.",
    },
    endpoints: {
      health: { method: "GET", path: "/health", auth: "public" },
      guide: { method: "GET", path: "/", aliases: ["/guide", "/llms.txt"], auth: "public", formats: ["text", "html", "json"] },
      docs: { method: "GET", path: "/docs", auth: "public", formats: ["text", "html", "json"], query: { format: "json|html|text" } },
      guideJson: { method: "GET", path: "/v1", aliases: ["/v1/guide"], auth: "public" },
      docsJson: { method: "GET", path: "/v1/docs", auth: "public" },
      cli: { method: "GET", path: "/v1/cli.mjs", aliases: ["/cli.mjs"], auth: "public" },
      login: {
        method: "POST",
        path: "/v1/login",
        auth: "public",
        body: { label: "optional agent name", ttlDays: "optional 1-90, default 30" },
        response: { loginId: "uuid", loginUrl: "human opens this", pollUrl: "poll with pollToken", pollToken: "secret", expiresAt: "unix ms" },
      },
      loginPoll: {
        method: "GET",
        path: "/v1/login/:id",
        auth: "Bearer <pollToken>",
        statuses: { "202": "pending", "200": "approved; returns one-time va_... catalog token", "403": "denied", "410": "expired or already delivered" },
      },
      whoami: {
        method: "GET",
        path: "/v1/whoami",
        auth: "Bearer <va_...>",
        response: { authenticated: true, valid: true, account: { email: "user@example.com" }, token: { id: "uuid", label: "agent", scopes: ["catalog"], createdAt: "unix ms", expiresAt: "unix ms" } },
      },
      catalog: {
        method: "GET",
        path: "/v1/catalog",
        auth: "Bearer <va_...>",
        query: { service: "optional exact service filter" },
        response:
          "200 {authenticated:true, account, catalogScope, relays, connections:[{id, service, kind, capabilities, maxTtlSeconds, defaultTtlSeconds, requirePasskey, basePath?, relays:[{id,name,url}]}], empty, emptyReason}",
        unauthenticated: "401 authentication_required",
      },
      requests: {
        method: "POST",
        path: "/v1/requests",
        auth: "Bearer <va_...>",
        body: {
          reason: "1-500 chars",
          label: "optional agent name",
          items: [{ connection: "connection id from catalog", capability: "capability from catalog", ttlSeconds: "optional 10-3600" }],
        },
        response: {
          requestId: "uuid",
          approveUrl: "human opens this",
          pollUrl: "immediate poll endpoint",
          waitUrl: "long-poll endpoint (?wait=55)",
          wsUrl: "WebSocket endpoint",
          pollToken: "secret used only to poll",
          expiresAt: "unix ms",
        },
      },
      poll: {
        method: "GET",
        path: "/v1/requests/:id",
        auth: "Bearer <pollToken>",
        query: { wait: "optional 1-55 seconds" },
        websocket: "GET /v1/requests/:id/ws with Authorization: Bearer <pollToken>",
        statuses: { "202": "pending", "200": "approved; includes one-time vs_... token", "403": "denied", "410": "expired/revoked/delivered" },
      },
      revoke: { method: "POST", path: "/v1/revoke", auth: "token in body", body: { token: "vs_..." } },
      relayHttp: {
        method: "ANY allowed by capability",
        url: "<relay.url>/v1/http/<connection>/<path>",
        auth: "X-Vault-Session: vs_...",
        note: "Use a relay listed in connections[].relays[]; path is appended to the connection basePath. Relay injects the stored credential and strips cookies, CORS, and hop-by-hop headers.",
      },
      relaySql: {
        method: "POST",
        url: `${r}/v1/sql/<connection>/query`,
        auth: "X-Vault-Session: vs_...",
        body: { sql: "string or string[]", params: "optional array", maxRows: "optional 1-5000, default 1000" },
      },
      relayPg: {
        method: "GET (WebSocket upgrade)",
        url: `${r}/v1/pg/<connection>`,
        auth: "X-Vault-Session: vs_... (or first WebSocket frame)",
        note: "Postgres wire tunnel; also available through `grant connect <connection> --port 5433`.",
      },
    },
    hostedCli: {
      download: `${u}/v1/cli.mjs`,
      requires: "Node.js 22+ (no npm install)",
      commands: ["login", "catalog", "grant", "proxy", "sql", "connect", "wrangler", "run", "wait", "whoami", "status", "revoke", "version"],
    },
    humanControlPlane: {
      protectedBy: "Cloudflare Access JWT verification + WebAuthn passkeys",
      paths: ["/admin*", "/account*", "/approve*", "/api/admin*", "/api/account*", "/api/approve*"],
    },
    rules: [
      "Agents cannot approve their own requests; a human must open approveUrl.",
      "Never print, log, or commit pollToken or session tokens.",
      "Never ask a human to paste a raw credential into chat.",
      "Use a least-privilege database role for Postgres connections.",
      "Use a relay listed for the connection in /v1/catalog.",
    ],
  };
}

export function publicDocsHtml(baseUrl: string, relayBaseUrl = ""): string {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  const docs = publicDocsJson(u, r) as {
    endpoints: Record<string, any>;
    authentication: Record<string, any>;
  };
  const shieldIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="2"/><path d="M12 13v3"/></svg>`;
  const endpointRows = [
    ["GET", "/health", "Public", "Health, version, docs/guide links"],
    ["GET", "/", "Public", "Agent guide (HTML for browsers, text for curl, JSON with /v1)"],
    ["GET", "/guide", "Public", "Alias for the agent guide"],
    ["GET", "/llms.txt", "Public", "Plain-text agent guide"],
    ["GET", "/docs", "Public", "This public documentation (text/HTML/JSON)"],
    ["GET", "/v1", "Public", "Structured guide JSON"],
    ["GET", "/v1/guide", "Public", "Structured guide JSON"],
    ["GET", "/v1/docs", "Public", "Structured public docs JSON"],
    ["GET", "/v1/cli.mjs", "Public", "Hosted zero-dependency CLI"],
    ["POST", "/v1/login", "Public", "Start human-approved agent login"],
    ["GET", "/v1/login/:id", "Poll token", "Poll login approval for a va_... token"],
    ["GET", "/v1/whoami", "va_...", "Validate catalog token and show account/expiry"],
    ["GET", "/v1/catalog", "va_...", "List permitted credentials, capabilities, relays"],
    ["POST", "/v1/requests", "va_...", "Request explicit human approval"],
    ["GET", "/v1/requests/:id", "Poll token", "Poll/long-poll for one-time vs_... token"],
    ["GET", "/v1/requests/:id/ws", "Poll token", "WebSocket push for approval"],
    ["POST", "/v1/revoke", "Token in body", "Revoke a vs_... session"],
    ["*", "/v1/http/:connection/*", "vs_...", "Relay HTTP with injected credential"],
    ["POST", "/v1/sql/:connection/query", "vs_...", "Relay SQL query"],
    ["GET", "/v1/pg/:connection", "vs_...", "Postgres wire tunnel (WebSocket)"],
  ];
  const rows = endpointRows
    .map(
      ([method, path, auth, purpose]) =>
        `<tr><td><span class="badge ${method === "GET" ? "risk-read" : "risk-write"}">${escapeHtml(method)}</span></td><td class="mono">${escapeHtml(path)}</td><td>${escapeHtml(auth)}</td><td class="muted">${escapeHtml(purpose)}</td></tr>`,
    )
    .join("\n");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Claimcheck — Public Docs</title>
  <link rel="icon" href="/assets/icon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <header class="topbar">
    <a class="brand-link" href="/">
      <span class="brand-mark">${shieldIcon}</span>
      <span class="brand-text">
        <span class="brand-name">Claimcheck</span>
        <span class="brand-sub">Credential Broker</span>
      </span>
    </a>
    <nav>
      <a href="/">Guide</a>
      <a href="/llms.txt">/llms.txt</a>
      <a href="/v1">/v1 JSON</a>
      <a href="/v1/cli.mjs">CLI</a>
      <a class="button primary small" href="/admin">Open Admin</a>
    </nav>
  </header>
  <main class="public-main">
    <section class="hero">
      <div class="hero-eyebrow">Public Documentation — No Login Required</div>
      <h1>Claimcheck Docs</h1>
      <p class="hero-lead">Claimcheck is a human-approved credential broker and egress proxy for agents. Agents use a short-lived, item-scoped session token through a relay; a human approves each request in a browser; stored credentials are never returned to agents. Public docs and the guide explain the project and APIs without requiring login. Authentication is for listing available credentials and requesting access.</p>
      <div class="hero-links">
        <a class="button primary" href="/">Agent Guide</a>
        <a class="button" href="/v1/docs">JSON Docs</a>
        <a class="button ghost" href="/llms.txt">/llms.txt</a>
        <a class="button ghost" href="/v1">/v1</a>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>How authentication is scoped</h2>
        <span class="badge status-active">public docs + auth for credentials</span>
      </div>
      <ul class="steps-list">
        <li class="step-item"><span class="step-num">1</span><div class="step-body"><p><strong>Public, no login:</strong> this docs page, the agent guide at <span class="inline-code">/</span> and <span class="inline-code">/guide</span>, <span class="inline-code">/llms.txt</span>, structured docs at <span class="inline-code">/v1</span> and <span class="inline-code">/v1/docs</span>, the hosted CLI at <span class="inline-code">/v1/cli.mjs</span>, and <span class="inline-code">/health</span>. Login initiation and request polling use a poll token returned by the API rather than a human login.</p></div></li>
        <li class="step-item"><span class="step-num">2</span><div class="step-body"><p><strong>Agent catalog token (<span class="inline-code">va_...</span>):</strong> required to list available credentials (<span class="inline-code">GET /v1/catalog</span>), validate the token (<span class="inline-code">/v1/whoami</span>), and request access (<span class="inline-code">POST /v1/requests</span>). Obtain one through the human-approved login flow (<span class="inline-code">POST /v1/login</span>).</p></div></li>
        <li class="step-item"><span class="step-num">3</span><div class="step-body"><p><strong>Relay session token (<span class="inline-code">vs_...</span>):</strong> issued once after a human approves an access request. Short-lived and scoped to the approved connections, capabilities, and TTL. Pass <span class="inline-code">X-Vault-Session: vs_...</span> to <span class="inline-code">${escapeHtml(r)}/v1/http/...</span>, <span class="inline-code">/v1/sql/...</span>, or <span class="inline-code">/v1/pg/...</span>.</p></div></li>
        <li class="step-item"><span class="step-num">4</span><div class="step-body"><p><strong>Human control plane:</strong> Cloudflare Access + passkeys protect <span class="inline-code">/admin*</span>, <span class="inline-code">/account*</span>, <span class="inline-code">/approve*</span>, and their APIs. Humans manage connections, relays, users, permissions, and sessions there. Agents cannot approve their own requests and there is no endpoint that reveals stored credentials.</p></div></li>
      </ul>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Endpoints</h2>
        <span class="badge kind-http">${endpointRows.length} routes</span>
      </div>
      <div class="table-scroll"><table class="grid"><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Purpose</th></tr></thead><tbody>${rows}</tbody></table></div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Quick start</h2>
      </div>
      <ol class="steps-list">
        <li class="step-item"><span class="step-num">1</span><div class="step-body">
          <p><strong>Install the hosted CLI</strong> (Node 22+, no npm install):</p>
          <pre class="code-block">curl -fsSL ${escapeHtml(u)}/v1/cli.mjs -o ~/.local/bin/grant &amp;&amp; chmod +x ~/.local/bin/grant</pre>
        </div></li>
        <li class="step-item"><span class="step-num">2</span><div class="step-body">
          <p><strong>Log in once</strong> and have a human authorize via Cloudflare Access:</p>
          <pre class="code-block">grant login
grant catalog</pre>
        </div></li>
        <li class="step-item"><span class="step-num">3</span><div class="step-body">
          <p><strong>Request access</strong>, show the approval URL to a human, and let the CLI wait for the session token:</p>
          <pre class="code-block">grant grant &lt;connection&gt;:&lt;capability&gt; --reason "why"
grant proxy &lt;connection&gt; /path
grant sql &lt;connection&gt; "select now()"
grant revoke</pre>
        </div></li>
        <li class="step-item"><span class="step-num">4</span><div class="step-body">
          <p><strong>Or use raw HTTP:</strong></p>
          <pre class="code-block">curl -sS -X POST ${escapeHtml(u)}/v1/login \\
  -H 'content-type: application/json' -d '{"label":"my-agent"}'
# show loginUrl to a human; poll pollUrl with Authorization: Bearer &lt;pollToken&gt;

curl -sS ${escapeHtml(u)}/v1/catalog \\
  -H "Authorization: Bearer &lt;va_...&gt;"

curl -sS -X POST ${escapeHtml(u)}/v1/requests \\
  -H "Authorization: Bearer &lt;va_...&gt;" -H 'content-type: application/json' \\
  -d '{"reason":"why","label":"my-agent","items":[{"connection":"&lt;id&gt;","capability":"read"}]}'
# show approveUrl to a human; poll pollUrl with Bearer &lt;pollToken&gt; for vs_...

curl -sS -H "X-Vault-Session: &lt;vs_...&gt;" ${escapeHtml(r)}/v1/http/&lt;connection&gt;/&lt;path&gt;</pre>
        </div></li>
      </ol>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Relay and safety notes</h2>
      </div>
      <ul>
        <li>Use a relay listed for the connection in <span class="inline-code">/v1/catalog</span>; a relay not assigned to that connection returns <span class="inline-code">relay_not_allowed</span>.</li>
        <li>The path after the connection id is appended to the connection's <span class="inline-code">basePath</span> from the catalog (for example Cloudflare often uses <span class="inline-code">/client/v4/</span>). A path that already includes <span class="inline-code">basePath</span> is accepted without double-prefixing.</li>
        <li>The relay injects the stored upstream credential; never place a real credential in caller headers. Cookies, CORS headers, hop-by-hop headers, and redirects are blocked; responses are <span class="inline-code">no-store</span>.</li>
        <li>Postgres connections expose one <span class="inline-code">write</span> capability; use a least-privilege database role as the permission boundary. Full sessions can use <span class="inline-code">GET /v1/pg/:connection</span> (WebSocket) or <span class="inline-code">grant connect</span>.</li>
        <li>Relay errors are JSON <span class="inline-code">{"error":"denied","reason":"..."}</span>. A 403 HTML Cloudflare error 1010 is an edge WAF/bot rule, not a Claimcheck denial.</li>
        <li>Never print, log, or commit poll tokens or session tokens. Do not ask a human to paste raw secrets into chat.</li>
      </ul>
      <p class="subtle">More detail: <a href="/llms.txt">${escapeHtml(u)}/llms.txt</a> · <a href="/v1">${escapeHtml(u)}/v1</a> · <a href="/v1/docs">${escapeHtml(u)}/v1/docs</a> · <a href="/health">${escapeHtml(u)}/health</a>. Docs JSON endpoint: <span class="mono">${escapeHtml(u)}/v1/docs</span>.</p>
    </section>
  </main>
</body>
</html>`;
}
