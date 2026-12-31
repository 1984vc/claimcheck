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

export function agentGuideText(baseUrl: string, relayBaseUrl = ""): string {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  return `CLAIMCHECK — AGENT GUIDE
========================

You are talking to a human-approved credential broker at ${u}.
It does NOT return raw API keys or passwords.
Public docs (no login): ${u}/docs  |  JSON docs: ${u}/v1/docs
Lifecycle:
  login -> catalog -> grant -> session -> proxy (and optional revoke)
Never ask a human to paste a secret into chat. Never print or log tokens.

EASIEST WAY — HOSTED ZERO-DEPENDENCY CLI (/v1/cli.mjs)
------------------------------------------------------
Download once (Node 22+, no npm install):
  curl -fsSL ${u}/v1/cli.mjs -o /tmp/grant.mjs && chmod +x /tmp/grant.mjs

Then follow the lifecycle in order:
  1. login    (once every 30 days; human authorizes via Cloudflare Access):
       node /tmp/grant.mjs login --label <agent-name> [--timeout 300]
       # Non-interactive agent harness? Use --no-wait, then run "wait" in background:
       node /tmp/grant.mjs login --label <agent-name> --no-wait
       node /tmp/grant.mjs wait login --timeout 300   # run in background, show loginUrl to human
  2. catalog  (list credentials permitted for this user using saved va_... token):
       node /tmp/grant.mjs catalog --service <service>
  3. grant    (request access; human approves; CLI waits via ?wait=55 and saves vs_... session):
       node /tmp/grant.mjs grant <CONNECTION_ID>:read --reason "<why>" [--timeout 300]
       # Non-interactive agent harness? Use --no-wait, start "wait" in background, show approveUrl:
       node /tmp/grant.mjs grant <CONNECTION_ID>:read --reason "<why>" --no-wait
       node /tmp/grant.mjs wait grant --timeout 300   # wakes automatically on approval; human never has to reply "approved"
  4. proxy    (call upstream HTTP or Postgres SQL through ${r} using active session):
       node /tmp/grant.mjs proxy <CONNECTION_ID> /path
       node /tmp/grant.mjs sql <CONNECTION_ID> "SELECT now()"
       node /tmp/grant.mjs wrangler <CONNECTION_ID> -- deploy
       node /tmp/grant.mjs run <CONNECTION_ID> -- <command ...>
  5. revoke   (separate subcommand when done; or pass --revoke-after to run/wrangler):
       node /tmp/grant.mjs revoke

  Tokens are saved by the CLI with mode 0600 in
  ~/.config/claimcheck/<vault-host>.json (override the catalog token with
  GRANT_CATALOG_TOKEN or the session token with GRANT_SESSION_TOKEN). Use
  "node /tmp/grant.mjs status" for non-secret local status, or
  "node /tmp/grant.mjs whoami" to validate the saved va_... token against
  GET ${u}/v1/whoami. A va_... token is a 30-day catalog token; vs_... is the
  short-lived relay session token.

Also hosted at ${u}/v1/cli.mjs. Raw curl instructions below.

THE SHORT VERSION (RAW CURL)
----------------------------
1. Log in as an agent (once every 30 days) and get the list of available credentials:
   - Start agent login (public):
       curl -sS -X POST ${u}/v1/login -H 'content-type: application/json' -d '{"label":"<agent-name>"}'
     Show the returned loginUrl to the human. They sign in through Cloudflare Access
     and click Authorize. Then poll with Authorization: Bearer <pollToken>:
       curl -sS ${u}/v1/login/<LOGIN_ID> -H "Authorization: Bearer <POLL_TOKEN>"
     HTTP 202 = still pending (poll again); HTTP 200 = approved and returns your
     "va_..." catalog token. Save that token privately (CLI: 0600 state file; env:
     GRANT_CATALOG_TOKEN) for future catalog lookups.
   - Check that your token is still valid without listing anything:
       curl -sS ${u}/v1/whoami -H "Authorization: Bearer <VA_TOKEN>"
     Returns authenticated/valid, account.email, token label/expiry, and 401
     {"authenticated":false,"valid":false,"error":"authentication_required"} when
     expired or revoked.
   - Fetch the list of credentials/connections permitted for this user:
       curl -sS ${u}/v1/catalog -H "Authorization: Bearer <VA_TOKEN>"
     Read connections[]: each entry is an available credential/connection with its
     "id", "service" (cloudflare, github, ...), capabilities, TTL limits, passkey
     flag, and (for HTTP connections) the safe "basePath" path prefix. The response
     also includes "authenticated": true, "account": {"email": ...}, and
     "empty"/"emptyReason" so an empty list is never ambiguous.
2. Send a request for the credential(s) you want to use:
     curl -sS -X POST ${u}/v1/requests \\
       -H "Authorization: Bearer <VA_TOKEN>" \\
       -H 'content-type: application/json' \\
       -d '{"reason":"Use <service> for <task>","label":"<agent-name>","items":[{"connection":"<CONNECTION_ID>","capability":"read"}]}'
   Then show the returned approveUrl to the human, wait for approval, poll
   once for the session token, and use it through the relay. Details below.

IF THE USER ASKED: "get a key/credential from ${u} for cloudflare"
------------------------------------------------------------------
Follow these steps in order. The service name comes from the catalog ("cloudflare",
"github", "openai", ...). There is no magic endpoint that returns a raw key.

STEP 1 — Log the user in to Claimcheck, then get the list of available credentials
  If you do not already hold a valid 30-day agent catalog token (va_...):
    curl -sS -X POST ${u}/v1/login -H 'content-type: application/json' -d '{"label":"<agent-name>"}'
  Send the human to the returned loginUrl in a browser to sign in through Cloudflare
  Access and click Authorize, then poll GET ${u}/v1/login/<LOGIN_ID> with
  "Authorization: Bearer <POLL_TOKEN>" to receive your 30-day "va_..." token.

  List available credentials (requires your va_... token; unauthenticated returns 401):
    curl -sS ${u}/v1/catalog -H "Authorization: Bearer <VA_TOKEN>"

  Read JSON: connections[]. Look for an entry where "service" is "cloudflare"
  (or the service the user asked for). Use its "id" below as CONNECTION_ID.
  A connection entry also tells you its allowed capabilities ("read", "write", ...),
  maxTtlSeconds, defaultTtlSeconds, whether requirePasskey is true, and for HTTP
  connections basePath (for example Cloudflare connections often have basePath
  "/client/v4/"; call <relay.url>/v1/http/cloudflare/zones, not .../client/v4/zones,
  because the relay prepends basePath). It also lists relays[] — the active relays
  allowed to relay this credential, each with {id, name, url}. Use one of those
  relay URLs; top-level relays[] deduplicates the relays referenced by the
  permitted connections. If relays[] is empty, ask an admin to assign an active
  relay at ${u}/admin/relays. If no matching connection exists, the
  catalog returns empty:true with emptyReason "no_permitted_connections" or
  "no_service_match"; tell the user an admin must add/grant it at ${u}/admin
  (never ask the user to paste a raw credential to you).

STEP 2 — Send a request for the credential(s) you want to use (requires your va_... token)
  curl -sS -X POST ${u}/v1/requests \\
    -H "Authorization: Bearer <VA_TOKEN>" \\
    -H 'content-type: application/json' \\
    -d '{"reason":"Get Cloudflare access for <task>","label":"<agent-name>","items":[{"connection":"<CONNECTION_ID>","capability":"read"}]}'

  Use a capability listed on the catalog entry. Optional: add "ttlSeconds" (10-3600)
  inside an item to request a shorter session than the connection default.
  A session may contain at most ONE connection per service. Items must be explicit.

  Response (HTTP 201):
    {
      "requestId": "...",
      "approveUrl": "${u}/approve/...",
      "pollUrl": "${u}/v1/requests/...",
      "waitUrl": "${u}/v1/requests/...?wait=55",
      "wsUrl": "${u.replace(/^https:/i, "wss:").replace(/^http:/i, "ws:")}/v1/requests/.../ws",
      "pollToken": "<secret poll token>",
      "code": "123456",
      "expiresAt": 1760000000000
    }

STEP 3 — Ask the human to approve and wait automatically (you cannot approve for them)
  Show the human the approveUrl from the response as a clickable link.
  Start a background waiter (e.g. "grant wait --timeout 300" or a background
  ?wait=55 long-poll loop with a 300s timeout) BEFORE ending your turn so you
  resume automatically the instant they click Approve — do NOT make the human
  come back and type "approved". Keep pollToken private; the human never needs it.

STEP 4 — Wait or poll for the one-time session token
  Long-poll (recommended for curl; holds open up to 55s and returns immediately on approval):
    curl -sS "${u}/v1/requests/<REQUEST_ID>?wait=55" \\
      -H "Authorization: Bearer <POLL_TOKEN>"

  Or connect via WebSocket (Postgres LISTEN/NOTIFY-backed push; zero-polling):
    wss://.../v1/requests/<REQUEST_ID>/ws with header "Authorization: Bearer <POLL_TOKEN>"
    Receives {"status":"pending",...}, then immediately {"status":"approved","token":"vs_...",...} on approval.

  Or immediate poll:
    curl -sS ${u}/v1/requests/<REQUEST_ID> \\
      -H "Authorization: Bearer <POLL_TOKEN>"

  HTTP 202 = still pending; call again (with ?wait=55).
  HTTP 200 = approved, body contains {"status":"approved","token":"vs_...","expiresAt":...,"connectionIds":[...]}.
  HTTP 403 = denied; HTTP 410 = expired/revoked/already delivered.
  The token is delivered exactly once. Save it in memory/env, not in logs or chat.
  Grant TTL counts from the moment the human approves, not from request creation;
  expiresAt in the HTTP 200 response and on the approval confirmation page is the
  exact expiry (unix ms).

  Plain immediate status check (use this instead of a blocking poll when you
  only need current state):
    curl -sS ${u}/v1/requests/<REQUEST_ID> -H "Authorization: Bearer <POLL_TOKEN>"

  WebSocket push example (Node 22+; wsUrl is in the POST /v1/requests response):
    const ws = new WebSocket(wsUrl, { headers: { Authorization: "Bearer " + pollToken } });
    ws.onmessage = (e) => { /* pending, then approved+token or denied */ };
    Note: browsers cannot set an Authorization header on WebSocket; use the
    hosted CLI or a runtime that supports headers. The HTTP long-poll above is
    the most curl-friendly option.

STEP 5 — Use the token through an allowed relay
  Pick a relay URL from connections[].relays[] (the example below uses ${r} as
  that placeholder). Requests to a relay that is not assigned to the connection
  are denied with reason "relay_not_allowed".
  curl -sS -H "X-Vault-Session: <SESSION_TOKEN>" \\
    "<relay.url>/v1/http/<CONNECTION_ID>/<upstream-path-and-query>"

  The relay holds its own relay secret; the vault only returns a credential plan
  when it receives BOTH that relay secret and your active vs_... session token.
  Drop-in SDK/CLI mode: you may also pass "Authorization: Bearer vs_..." instead of
  X-Vault-Session (e.g. set OPENAI_BASE_URL or CLOUDFLARE_API_BASE_URL to
  <relay.url>/v1/http/<CONNECTION_ID> and the API token env var to your vs_... token).
  The relay swaps it for the connection's sealed credential upstream; you never see
  the raw credential. You may call only the granted connection + capability
  methods (read = GET/HEAD/OPTIONS) until the session expires. The path after
  CONNECTION_ID is appended to the connection's base path. Query strings are preserved.
  Examples:
    read:    curl -sS -H "X-Vault-Session: $TOKEN" ${r}/v1/http/<CONNECTION_ID>/user
    write:   curl -sS -X POST -H "X-Vault-Session: $TOKEN" -H 'content-type: application/json' -d '{...}' ${r}/v1/http/<CONNECTION_ID>/<path>
  The relay accepts either path-relative-to-basePath or a path that already
  includes basePath (both /v1/http/cloudflare/zones and
  /v1/http/cloudflare/client/v4/zones reach the same URL for basePath
  /client/v4/); prefer the catalog basePath form.
  A 403 JSON body has {"error":"denied","reason":"..."} such as not_granted,
  method_not_allowed, session_expired, session_revoked, not_permitted, kill_switch.
  If a non-browser HTTP client gets an HTML 403 with Cloudflare "error code: 1010"
  before reaching Claimcheck, the edge WAF/bot rule rejected its signature; send
  an explicit User-Agent header (e.g. curl/8.x) or use curl. This is an edge rule,
  not a vault token rejection.

STEP 6 — Revoke when done (optional; sessions expire automatically)
  curl -sS -X POST ${u}/v1/revoke \\
    -H 'content-type: application/json' \\
    -d '{"token":"<SESSION_TOKEN>"}'

WORKED EXAMPLE — GITHUB API
---------------------------
Suppose GET ${u}/v1/catalog shows a connection like:
  {"id":"github-read","service":"github","capabilities":{"read":{"methods":["GET","HEAD","OPTIONS"],...},...}}

1. Log the human in at ${u}/admin and create a request for the GitHub connection:
   curl -sS -X POST ${u}/v1/requests \\
     -H "Authorization: Bearer <VA_TOKEN>" \\
     -H 'content-type: application/json' \\
     -d '{"reason":"Read GitHub repository issues","label":"my-agent","items":[{"connection":"github-read","capability":"read"}]}'

2. Show the returned approveUrl to the human. After they approve, poll:
   curl -sS ${u}/v1/requests/<REQUEST_ID> \\
     -H "Authorization: Bearer <POLL_TOKEN>"
   When it returns HTTP 200, save the one-time "token" value:
     export TOKEN='vs_...'

3. Call the GitHub API through the relay (do NOT send a GitHub Authorization header;
   the relay injects the connection's stored GitHub token):
   curl -sS -H "X-Vault-Session: $TOKEN" \\
     ${r}/v1/http/github-read/user

   The path after the connection id is appended to the connection's base path.
   If the connection was configured with basePath "/repos/", then:
   curl -sS -H "X-Vault-Session: $TOKEN" \\
     ${r}/v1/http/github-read/acme/site/issues?state=open
   calls https://api.github.com/repos/acme/site/issues?state=open with the
   injected GitHub credential and returns GitHub's JSON response to you.

   For a connection/capability that permits writes (POST/PUT/PATCH/DELETE):
   curl -sS -X POST -H "X-Vault-Session: $TOKEN" \\
     -H 'content-type: application/json' \\
     -d '{"title":"Example issue"}' \\
     ${r}/v1/http/github-read/repos/acme/site/issues

4. Revoke the session when done:
   curl -sS -X POST ${u}/v1/revoke \\
     -H 'content-type: application/json' \\
     -d "{\\"token\\":\\"$TOKEN\\"}"

The catalog entry's basePath is the configured path prefix (not a secret); join
the relay path after the connection id with that basePath. Common shapes:
  Cloudflare  basePath "/client/v4/"  -> /v1/http/<id>/zones?name=example.com
  GitHub      basePath "/"            -> /v1/http/<id>/user
  OpenAI      basePath "/v1/"         -> /v1/http/<id>/models
  Fly.io      basePath "/v1/"         -> /v1/http/<id>/apps
The upstream origin and credential remain sealed; if the catalog entry has no
basePath hint, ask the human admin for the path prefix.

POSTGRES / SQL CONNECTIONS (HTTP QUERY ENDPOINT)
-------------------------------------------------
Some catalog entries have "kind":"postgres". Request and approve them exactly like
HTTP connections (using the postgres connection's single "write" capability, TTL,
browser approval + passkey).
Then execute SQL over HTTP instead of calling the HTTP relay path:

  curl -sS -X POST ${r}/v1/sql/<CONNECTION_ID>/query \\
    -H "X-Vault-Session: $TOKEN" \\
    -H 'content-type: application/json' \\
    -d '{"sql":"select now() as now, current_user"}'

Request body:
  {"sql":"select ...","params":[...]}        one statement with optional params
  {"sql":["stmt1","stmt2"]}                  or {"statements":["stmt1","stmt2"]}
  optional {"maxRows":1000}                  default 1000, max 5000
Response (HTTP 200):
  {"results":[{"columns":["now","current_user"],"rows":[...],"rowCount":1,"truncated":false,"command":"SELECT"}]}
Errors: 400 {"error":"invalid_sql"|"sql_error","message":...}; 403 denied reason;
502 upstream_unavailable. The DB password never leaves the vault/relay; it is not
returned to you. Every SQL request is logged with metadata only; use a
least-privilege DB role for the connection. SQL approvals still require human
approval in the browser (and a passkey if the connection requires one).

PUBLIC ENDPOINTS
----------------
  GET  ${u}/                 this guide (plain text for curl, HTML in a browser)
  GET  ${u}/llms.txt         this guide as plain text
  GET  ${u}/v1               structured JSON guide
  GET  ${u}/v1/whoami        validate a va_... token: account, label, expiry (200/401)
  GET  ${u}/v1/catalog       permitted connections/capabilities (requires va_...)
  POST ${u}/v1/requests      create an approval request (requires Bearer <va_...>): {items, reason, label?}
  GET  ${u}/v1/requests/:id  poll with "Authorization: Bearer <pollToken>"
  POST ${u}/v1/revoke        revoke {"token":"vs_..."}
  POST ${r}/v1/sql/:conn/query  run SQL on a kind=postgres connection (X-Vault-Session)

HUMAN-ONLY PAGES (Cloudflare Access login required)
---------------------------------------------------
  ${u}/admin                 add/rotate connections and manage ACLs
  ${u}/account/passkeys      register passkeys
  ${u}/approve/:id           approve or deny an agent request
  ${u}/account/sessions      view/revoke sessions

IMPORTANT RULES
---------------
- You cannot read or reveal a raw credential; the vault is write-only for credentials.
- An agent cannot approve its own request. A human must open approveUrl.
- One session token is scoped to the selected connection(s), capabilities, and TTL.
- Do not reveal pollToken or session token in output; pass the token via env/header.
- The vault holds only the record key; connection credentials are sealed in
  Postgres and injected by the relay at request time.
`;
}

export function agentGuideJson(baseUrl: string, relayBaseUrl = ""): Record<string, unknown> {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  return {
    service: "claimcheck",
    description:
      "Human-approved credential broker for agents. Discover connections, create an access request, have a human approve it in a browser, poll once for a short-lived session token, then call the relay. The vault never returns raw credentials to agents.",
    guide: `${u}/`,
    guideAlias: `${u}/guide`,
    docs: `${u}/docs`,
    docsJson: `${u}/v1/docs`,
    llmsTxt: `${u}/llms.txt`,
    cli: `${u}/v1/cli.mjs`,
    catalog: `${u}/v1/catalog`,
    relay: r,
    relays:
      "GET /v1/catalog returns top-level relays[] and connections[].relays[] (each {id, name, url}). Use a relay listed for the connection's credential; a relay must be assigned to that connection. Hosted CLI commands select an allowed relay from the catalog automatically (override with --relay or GRANT_RELAY_URL).",
    lifecycle: ["login", "catalog", "grant", "session", "proxy", "revoke"],
    tokenPersistence: {
      catalogToken: "va_... token from POST /v1/login; 30 days, used only for /v1/catalog and /v1/whoami. Save privately (hosted CLI writes ~/.config/claimcheck/<vault-host>.json with mode 0600) or pass in env GRANT_CATALOG_TOKEN.",
      sessionToken: "vs_... one-time short-lived relay session token from GET /v1/requests/<id>; pass as X-Vault-Session or Authorization: Bearer. Env: GRANT_SESSION_TOKEN.",
      status: "The hosted CLI `status` prints non-secret local status and the state file path; `whoami` validates the catalog token against GET /v1/whoami.",
    },
    quickStart: [
      `Start one-time agent login with POST ${u}/v1/login {"label":"my-agent"}, have the human open loginUrl (Cloudflare Access) and authorize, then poll GET ${u}/v1/login/<loginId> with Authorization: Bearer <pollToken>. HTTP 202 = pending, HTTP 200 = approved and returns a 30-day va_... catalog token. Save it privately.`,
      `Validate the token with GET ${u}/v1/whoami (Authorization: Bearer <va_...>) or list your permitted credentials with GET ${u}/v1/catalog using Authorization: Bearer <va_...>. Unauthenticated catalog access returns 401 authentication_required; success responses include authenticated:true, account, and empty/emptyReason.`,
      `Send a request for the credential(s) you want to use with POST ${u}/v1/requests.`,
      "Show the human the returned approveUrl; they approve in a browser. Grant TTL starts at approval; approval confirmation shows expiresAt.",
      "Wait on waitUrl (?wait=55) or wsUrl (/v1/requests/<id>/ws) with Authorization: Bearer <pollToken> until the one-time vs_... session token is delivered.",
      `Call a relay listed in that connection's relays[] (name + url) with X-Vault-Session: <token> (or Authorization: Bearer <token>). The path after the connection id is appended to that connection's basePath from the catalog (e.g. Cloudflare basePath /client/v4/ -> /v1/http/cloudflare/zones). If relays[] is empty, ask an admin to assign a relay. Then POST ${u}/v1/revoke when done.`,
    ],
    ifAskedFor: {
      example: `get a key from ${u} for cloudflare`,
      steps: [
        `If you do not have a 30-day va_... catalog token yet, POST ${u}/v1/login, show loginUrl to the human to authorize via Cloudflare Access, and poll GET ${u}/v1/login/<loginId> with Bearer <pollToken>. HTTP 202 means pending; HTTP 200 returns the va_... token. You can check it at any time with GET ${u}/v1/whoami.`,
        `GET ${u}/v1/catalog with Authorization: Bearer <va_...> and find the connection where service matches (e.g. cloudflare); note its id, capabilities, basePath, and relays[] (the relay name/URL allowed to relay it). If none exists (empty:true, emptyReason no_permitted_connections or no_service_match), ask a human admin to add it and grant access at ${u}/admin. If relays[] is empty, ask an admin to assign an active relay at ${u}/admin/relays.`,
        `POST ${u}/v1/requests with a JSON body like {"reason":"...","label":"...","items":[{"connection":"<id>","capability":"read"}]}.`,
        "Give the human the returned approveUrl; they approve in a browser (Cloudflare Access / passkey). Do not try to approve yourself. TTL starts at approval.",
        `GET ${u}/v1/requests/<requestId>?wait=55 (or connect to wsUrl) with Authorization: Bearer <pollToken> until HTTP 200 returns the one-time vs_... session token. Use ${u}/v1/requests/<requestId> without wait for an immediate status check.`,
        `curl -H 'X-Vault-Session: <token>' <relay.url>/v1/http/<connection>/<path> to call the upstream through a relay listed in that connection's relays[] (the relay must be assigned to the connection; e.g. ${r} is the configured default placeholder). Paths are relative to the connection's basePath from the catalog: Cloudflare often uses /client/v4/, so use /v1/http/<id>/zones, not /v1/http/<id>/client/v4/zones.`,
        `POST ${u}/v1/revoke {"token":"<token>"} when finished.`,
        "If a non-browser client receives a 403 HTML page with Cloudflare error code 1010, set an explicit User-Agent (or use curl); that is an edge WAF/bot rule before Claimcheck.",
      ],
    },
    workedExample: {
      title: "Call the GitHub API through the relay",
      assumption: "Catalog contains a GitHub connection such as {\"id\":\"github-read\",\"service\":\"github\",\"capabilities\":{\"read\":...}}; use the actual id and capability from /v1/catalog.",
      steps: [
        {
          action: "Create request (after logging the human in at /admin)",
          curl: `curl -sS -X POST ${u}/v1/requests -H 'content-type: application/json' -d '{"reason":"Read GitHub repository issues","label":"my-agent","items":[{"connection":"github-read","capability":"read"}]}'`,
        },
        {
          action: "Show approveUrl to human, then poll and save token",
          curl: `curl -sS ${u}/v1/requests/<REQUEST_ID> -H "Authorization: Bearer <POLL_TOKEN>"`,
          result: "HTTP 200 returns one-time {\"token\":\"vs_...\"}; export TOKEN='vs_...'",
        },
        {
          action: "Call GitHub API through relay (no upstream Authorization header; relay injects the stored GitHub credential)",
          curl: `curl -sS -H "X-Vault-Session: $TOKEN" ${r}/v1/http/github-read/user`,
          basePathNote: `The path after the connection id is appended to the connection base path. With basePath "/repos/", ${r}/v1/http/github-read/acme/site/issues?state=open calls https://api.github.com/repos/acme/site/issues?state=open.`,
        },
        {
          action: "Write example when capability permits POST",
          curl: `curl -sS -X POST -H "X-Vault-Session: $TOKEN" -H 'content-type: application/json' -d '{"title":"Example issue"}' ${r}/v1/http/github-read/repos/acme/site/issues`,
        },
        {
          action: "Revoke session",
          curl: `curl -sS -X POST ${u}/v1/revoke -H 'content-type: application/json' -d '{"token":"vs_..."}'`,
        },
      ],
    },
    endpoints: {
      guide: { method: "GET", path: "/", aliases: ["/guide"], contentType: "text/plain for curl; HTML for browsers" },
      docs: { method: "GET", path: "/docs", contentType: "text/plain for curl; HTML for browsers; JSON with Accept or ?format=json" },
      docsJson: { method: "GET", path: "/v1/docs" },
      llmsTxt: { method: "GET", path: "/llms.txt" },
      guideJson: { method: "GET", path: "/v1" },
      login: {
        method: "POST",
        path: "/v1/login",
        body: { label: "optional agent name", ttlDays: "optional integer 1-90, default 30" },
        response: { loginId: "uuid", loginUrl: "human opens this", pollUrl: "poll with pollToken", pollToken: "secret", expiresAt: "unix ms" },
      },
      loginPoll: {
        method: "GET",
        path: "/v1/login/:loginId",
        headers: { Authorization: "Bearer <pollToken>" },
        statuses: { "202": "pending", "200": "approved; returns 30-day va_... catalog token", "403": "denied", "410": "expired or already delivered" },
      },
      whoami: {
        method: "GET",
        path: "/v1/whoami",
        headers: { Authorization: "Bearer <va_...>" },
        response: { authenticated: true, valid: true, account: { email: "user@example.com" }, token: { id: "uuid", label: "agent", scopes: ["catalog"], createdAt: "unix ms", expiresAt: "unix ms" } },
        unauthenticated: "401 {authenticated:false, valid:false, error:'authentication_required'}",
      },
      catalog: {
        method: "GET",
        path: "/v1/catalog",
        headers: { Authorization: "Bearer <va_...>" },
        query: { service: "optional exact service filter" },
        success: "200 {authenticated:true, account:{email}, catalogScope, relays:[{id,name,url}], connections:[{id, service, basePath?, capabilities, maxTtlSeconds, defaultTtlSeconds, requirePasskey, relays:[{id,name,url}]}], empty, emptyReason, message}",
        unauthenticated: "401 {authenticated:false, error:'authentication_required', howToLogin}",
        emptyReasons: ["no_permitted_connections", "no_service_match"],
      },
      createRequest: {
        method: "POST",
        path: "/v1/requests",
        headers: { Authorization: "Bearer <va_... catalog token>" },
        body: {
          reason: "string (1-500 chars)",
          label: "string (optional agent name, <=100 chars)",
          items: [{ connection: "connection id from catalog", capability: "from catalog", ttlSeconds: "optional 10-3600" }],
        },
        response: {
          requestId: "uuid",
          approveUrl: "human opens this",
          pollUrl: "immediate poll endpoint",
          waitUrl: "long-poll endpoint (?wait=55); returns immediately on approval",
          wsUrl: "WebSocket endpoint (/v1/requests/:id/ws); pushes approval frame immediately",
          pollToken: "secret used only in Authorization: Bearer <pollToken>",
          code: "6-digit reference code (not required for approval)",
          expiresAt: "unix ms",
        },
      },
      poll: {
        method: "GET",
        path: "/v1/requests/:id",
        headers: { Authorization: "Bearer <pollToken>" },
        query: { wait: "optional 1-55 seconds for HTTP long-poll (default 0 = immediate)" },
        websocket: "GET /v1/requests/:id/ws (or Upgrade: websocket on /v1/requests/:id) with Authorization: Bearer <pollToken>",
        statuses: {
          "202": "pending",
          "200": "approved; includes one-time token vs_...",
          "403": "denied",
          "410": "expired, revoked, or already delivered",
        },
      },
      revoke: { method: "POST", path: "/v1/revoke", body: { token: "vs_..." } },
      relayCall: {
        method: "ANY allowed by capability",
        url: "<relay.url from connections[].relays[]>/v1/http/<connection>/<path>",
        headers: { "X-Vault-Session": "vs_..." },
        note: "Use a relay URL listed for the connection in /v1/catalog; a relay not assigned to that connection returns relay_not_allowed. A relay needs both its own relay secret and your active vs_... session token to obtain a credential plan from the vault. Credential is injected upstream; use only granted methods and paths. <path> is appended to the connection's basePath from /v1/catalog (Cloudflare often /client/v4/, so /v1/http/cloudflare/zones reaches https://api.cloudflare.com/client/v4/zones). Passing a path that already includes basePath is also accepted without double-prefixing. Error bodies are JSON {\"error\":\"denied\",\"reason\":\"...\"}; a 403 HTML Cloudflare error 1010 is an edge WAF/bot rejection, so set User-Agent or use curl.",
      },
      sqlQuery: {
        method: "POST",
        url: `${r}/v1/sql/<connection>/query`,
        headers: { "X-Vault-Session": "vs_...", "Content-Type": "application/json" },
        body: {
          sql: "string or string[] (or statements: string[])",
          params: "optional array, only with a single sql string",
          maxRows: "optional 1-5000, default 1000",
        },
        response: {
          results: [
            {
              columns: "string[]",
              rows: "object[]",
              rowCount: "number",
              truncated: "boolean",
              command: "SELECT | INSERT | ...",
            },
          ],
        },
        note: "Use a kind=postgres connection. Postgres connections expose a single write capability. SQL approvals require human approval in the browser; the DB role is the permission boundary.",
      },
    },
    never: [
      "Ask a human to paste a credential into chat",
      "Try to approve your own request",
      "Print, log, or commit pollToken or session token",
      "Assume a missing connection can be created by an agent; a human admin adds it at /admin",
    ],
  };
}

export function agentGuideHtml(baseUrl: string, relayBaseUrl = ""): string {
  const u = base(baseUrl);
  const r = base(relayBaseUrl || baseUrl);
  const example = `curl -sS -X POST ${u}/v1/requests \\
  -H "Authorization: Bearer <VA_TOKEN>" \\
  -H 'content-type: application/json' \\
  -d '{"reason":"Get Cloudflare access for my task","label":"my-agent","items":[{"connection":"<CLOUDFLARE_CONNECTION_ID>","capability":"read"}]}'`;
  const shieldIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="2"/><path d="M12 13v3"/></svg>`;
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Claimcheck — Agent &amp; Human Guide</title>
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
      <a href="/docs">Docs</a>
      <a href="/v1/catalog">Catalog</a>
      <a href="/account/sessions">Sessions</a>
      <a href="/account/passkeys">Passkeys</a>
      <a class="button primary small" href="/admin">Open Admin</a>
    </nav>
  </header>
  <main class="public-main">
    <section class="hero">
      <div class="hero-eyebrow">Human-Approved Credential Broker</div>
      <h1>Claimcheck — Agent Guide</h1>
      <p class="hero-lead">Agents never receive raw API keys or database passwords. Discover available connections, request scoped access, let a human approve in a browser, and call upstream services through the relay with a short-lived session token.</p>
      <div class="hero-links">
        <a class="button primary" href="/admin">Sign in / Admin</a>
        <a class="button" href="/v1/catalog">View Catalog</a>
        <a class="button ghost" href="/llms.txt">/llms.txt</a>
        <a class="button ghost" href="/v1">/v1 JSON</a>
      </div>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Quick Start — Requesting a Credential</h2>
        <span class="badge kind-http">6 steps</span>
      </div>
      <p class="muted">If you are an agent asked to get a key or credential (for example <span class="inline-code">cloudflare</span> or <span class="inline-code">github</span>), follow these steps in order:</p>
      <ol class="steps-list">
        <li class="step-item">
          <span class="step-num">1</span>
          <div class="step-body">
            <p><strong>Log in as an agent and list available credentials.</strong> If you do not already hold a valid 30-day <span class="inline-code">va_...</span> catalog token, start a login and send its <span class="inline-code">loginUrl</span> to the human to authorize through Cloudflare Access:</p>
            <pre class="code-block">curl -sS -X POST ${escapeHtml(u)}/v1/login \\
  -H 'content-type: application/json' -d '{"label":"my-agent"}'
# poll pollUrl with Authorization: Bearer &lt;pollToken&gt;
# HTTP 202 = pending; HTTP 200 = approved and returns va_...
curl -sS ${escapeHtml(u)}/v1/whoami -H "Authorization: Bearer &lt;VA_TOKEN&gt;"
curl -sS ${escapeHtml(u)}/v1/catalog -H "Authorization: Bearer &lt;VA_TOKEN&gt;"</pre>
            <p class="muted">Unauthenticated catalog access returns 401 <span class="inline-code">authentication_required</span>. Find the connection whose <span class="inline-code">service</span> matches the request and note its <span class="inline-code">id</span>, capabilities, <span class="inline-code">basePath</span>, and <span class="inline-code">relays[]</span> (each relay has a <span class="inline-code">name</span> and <span class="inline-code">url</span>; top-level <span class="inline-code">relays[]</span> deduplicates them). Use a relay URL listed for that credential; if <span class="inline-code">relays[]</span> is empty, ask an admin to assign an active relay at <span class="inline-code">/admin/relays</span>. Append the relay path after the connection id to the connection's basePath (for Cloudflare, basePath is often <span class="inline-code">/client/v4/</span>, so use <span class="inline-code">/v1/http/cloudflare/zones</span>). An empty catalog includes <span class="inline-code">emptyReason</span> (<span class="inline-code">no_permitted_connections</span> or <span class="inline-code">no_service_match</span>).</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num">2</span>
          <div class="step-body">
            <p><strong>Create an access request</strong> with an explicit connection and capability from the catalog:</p>
            <pre class="code-block">${escapeHtml(example)}</pre>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num">3</span>
          <div class="step-body">
            <p><strong>Ask the human to approve.</strong> Show the returned <span class="inline-code">approveUrl</span> to the human. They sign in through Cloudflare Access and approve (with a passkey if required). Agents cannot approve their own requests. Grant TTL starts at approval, and the confirmation shows the expiry.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num">4</span>
          <div class="step-body">
            <p><strong>Wait for the one-time session token</strong> using <span class="inline-code">Authorization: Bearer &lt;pollToken&gt;</span> at <span class="inline-code">/v1/requests/&lt;requestId&gt;</span> or <span class="inline-code">?wait=55</span> until HTTP 200 returns <span class="inline-code">token</span> (<span class="inline-code">vs_...</span>) and <span class="inline-code">expiresAt</span>. A plain request without <span class="inline-code">?wait</span> is an immediate status check; HTTP 202 means pending.</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num">5</span>
          <div class="step-body">
            <p><strong>Call the upstream through an allowed relay.</strong> Send <span class="inline-code">X-Vault-Session: &lt;token&gt;</span> to <span class="inline-code">&lt;relay.url&gt;/v1/http/&lt;connection&gt;/&lt;path&gt;</span>, where <span class="inline-code">relay.url</span> comes from the connection's <span class="inline-code">relays[]</span> in the catalog (the default configured relay is <span class="inline-code">${escapeHtml(r)}</span>). Requests through a relay not assigned to that connection are denied with <span class="inline-code">relay_not_allowed</span>. The relay holds its own relay secret; the vault only releases a credential plan when it receives that relay secret <strong>and</strong> your active <span class="inline-code">vs_...</span> session token. The path is appended to the connection's <span class="inline-code">basePath</span> from the catalog; the relay injects the sealed credential upstream; you never see the raw secret. If a non-browser client gets an HTML 403 with Cloudflare error code 1010, set an explicit <span class="inline-code">User-Agent</span> or use curl (edge WAF/bot rule).</p>
          </div>
        </li>
        <li class="step-item">
          <span class="step-num">6</span>
          <div class="step-body">
            <p><strong>Revoke when done:</strong> <span class="inline-code">POST ${escapeHtml(u)}/v1/revoke</span> with <span class="inline-code">{"token":"&lt;token&gt;"}</span>.</p>
          </div>
        </li>
      </ol>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Worked Example — GitHub API</h2>
        <span class="badge kind-http">http relay</span>
      </div>
      <p class="muted">Suppose the catalog contains a GitHub connection such as <span class="inline-code">{"id":"github-read","service":"github",...}</span>. Use the actual id and capability from <a href="/v1/catalog">/v1/catalog</a>.</p>
      <pre class="code-block"># 1. Log the human in at ${escapeHtml(u)}/admin, then create a request:
curl -sS -X POST ${escapeHtml(u)}/v1/requests \\
  -H "Authorization: Bearer &lt;VA_TOKEN&gt;" \\
  -H 'content-type: application/json' \\
  -d '{"reason":"Read GitHub repository issues","label":"my-agent","items":[{"connection":"github-read","capability":"read"}]}'

# 2. Show approveUrl to the human. After approval, poll and save the token:
curl -sS ${escapeHtml(u)}/v1/requests/&lt;REQUEST_ID&gt; \\
  -H "Authorization: Bearer &lt;POLL_TOKEN&gt;"
export TOKEN='vs_...'

# 3. Call GitHub through the relay (relay injects the stored GitHub credential;
#    do NOT add a GitHub Authorization header):
curl -sS -H "X-Vault-Session: $TOKEN" \\
  ${escapeHtml(r)}/v1/http/github-read/user

# If the connection basePath is "/repos/":
curl -sS -H "X-Vault-Session: $TOKEN" \\
  ${escapeHtml(r)}/v1/http/github-read/acme/site/issues?state=open

# Write example if the capability permits POST:
curl -sS -X POST -H "X-Vault-Session: $TOKEN" \\
  -H 'content-type: application/json' -d '{"title":"Example issue"}' \\
  ${escapeHtml(r)}/v1/http/github-read/repos/acme/site/issues

# 4. Revoke when done:
curl -sS -X POST ${escapeHtml(u)}/v1/revoke \\
  -H 'content-type: application/json' -d '{"token":"vs_..."}'</pre>
      <p class="subtle">Replace <span class="inline-code">${escapeHtml(r)}</span> in the examples with a relay URL listed in that connection's <span class="inline-code">relays[]</span> from <a href="/v1/catalog">/v1/catalog</a>. The path after the connection id is appended to that connection's base path. The relay injects the upstream credential; you never receive it.</p>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Postgres / SQL Connections</h2>
        <span class="badge kind-postgres">postgres</span>
      </div>
      <p class="muted">Connections with <span class="inline-code">kind: "postgres"</span> use the HTTP SQL endpoint after the same human approval flow with the single <span class="inline-code">write</span> capability:</p>
      <pre class="code-block">curl -sS -X POST ${escapeHtml(r)}/v1/sql/&lt;CONNECTION_ID&gt;/query \\
  -H "X-Vault-Session: $TOKEN" \\
  -H 'content-type: application/json' \\
  -d '{"sql":"select now() as now, current_user"}'

# Multiple statements or parameters:
# {"sql":"select * from t where id = $1","params":[1]}
# {"statements":["begin","update ...","commit"]}
# optional maxRows (default 1000, max 5000)

# Response: {"results":[{"columns":[...],"rows":[...],"rowCount":1,"truncated":false,"command":"SELECT"}]}</pre>
      <p class="subtle">Postgres connections expose a single <span class="inline-code">write</span> capability; use a least-privilege DB role. The database password never leaves the vault/relay.</p>
    </section>

    <section class="card">
      <div class="card-header">
        <h2>Public Endpoints</h2>
        <span class="subtle mono">curl gets plain text · browsers get HTML</span>
      </div>
      <div class="table-scroll">
        <table class="grid">
          <thead><tr><th>Method</th><th>Endpoint</th><th>Description</th></tr></thead>
          <tbody>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono">${escapeHtml(u)}/ or <a href="/guide">/guide</a></td><td class="muted">This guide (plain text for curl, HTML in a browser; public)</td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono"><a href="/docs">${escapeHtml(u)}/docs</a></td><td class="muted">Public project and API docs (public; JSON at /v1/docs)</td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono"><a href="/llms.txt">${escapeHtml(u)}/llms.txt</a></td><td class="muted">Plain-text agent guide</td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono"><a href="/v1">${escapeHtml(u)}/v1</a></td><td class="muted">Structured JSON guide</td></tr>
            <tr><td><span class="badge risk-write">POST</span></td><td class="mono">${escapeHtml(u)}/v1/login</td><td class="muted">Start 30-day agent login: <span class="mono">{"label":"..."}</span></td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono">${escapeHtml(u)}/v1/login/:id</td><td class="muted">Poll with <span class="mono">Bearer &lt;pollToken&gt;</span>: 202 pending, 200 returns va_...</td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono">${escapeHtml(u)}/v1/whoami</td><td class="muted">Validate a va_... token: account, label, expiry</td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono"><a href="/v1/catalog">${escapeHtml(u)}/v1/catalog</a></td><td class="muted">Permitted connections, capabilities, and allowed relays with URLs (requires Bearer va_...)</td></tr>
            <tr><td><span class="badge risk-write">POST</span></td><td class="mono">${escapeHtml(u)}/v1/requests</td><td class="muted">Create approval request: <span class="mono">{items, reason, label?}</span></td></tr>
            <tr><td><span class="badge risk-read">GET</span></td><td class="mono">${escapeHtml(u)}/v1/requests/:id</td><td class="muted">Poll with <span class="mono">Authorization: Bearer &lt;pollToken&gt;</span></td></tr>
            <tr><td><span class="badge risk-write">POST</span></td><td class="mono">${escapeHtml(u)}/v1/revoke</td><td class="muted">Revoke <span class="mono">{"token":"vs_..."}</span></td></tr>
            <tr><td><span class="badge kind-postgres">POST</span></td><td class="mono">${escapeHtml(r)}/v1/sql/:conn/query</td><td class="muted">Run SQL on a <span class="mono">kind=postgres</span> connection</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>
</body>
</html>`;
  return html;
}
