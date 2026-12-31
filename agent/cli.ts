export function renderCliScript(
  vaultBaseUrl: string,
  relayBaseUrl: string,
  cliVersion = "dev",
): string {
  const vault = vaultBaseUrl.replace(/\/+$/, "");
  const relay = relayBaseUrl.replace(/\/+$/, "");
  return `#!/usr/bin/env node
/**
 * Claimcheck CLI — zero-dependency agent helper.
 * Lifecycle: login -> catalog -> grant -> session -> proxy -> revoke
 *
 * Install / run:
 *   curl -fsSL ${vault}/v1/cli.mjs -o ~/.local/bin/grant && chmod +x ~/.local/bin/grant
 *   grant login
 *   grant catalog [--service cloudflare]
 *   grant grant <connection>:<capability> --reason "why"
 *   grant proxy <connection> /path [-X POST -d '{}']
 *   grant sql <connection> "SELECT now()"
 *   grant connect <connection> [--port 5433] [--no-tls] [--revoke-after]
 *   grant wrangler <connection> -- deploy
 *   grant whoami
 *   grant status
 *   grant revoke
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";

const DEFAULT_VAULT_URL = ${JSON.stringify(vault)};
const DEFAULT_RELAY_URL = ${JSON.stringify(relay)};
const CLI_VERSION = ${JSON.stringify(cliVersion)};

function vaultUrl() {
  return (process.env.GRANT_URL || DEFAULT_VAULT_URL).replace(/\\/+$/, "");
}

function relayUrl() {
  return (process.env.GRANT_RELAY_URL || DEFAULT_RELAY_URL).replace(/\\/+$/, "");
}

function normalizeRelayBase(value) {
  return String(value || "").replace(/\\/+$/, "");
}

async function catalogRelaysFor(connection) {
  const state = loadState();
  const catalogToken = (process.env.GRANT_CATALOG_TOKEN || state.catalogToken || "").trim();
  if (!catalogToken) return null;
  try {
    const res = await fetch(\`\${vaultUrl()}/v1/catalog\`, {
      headers: { Authorization: \`Bearer \${catalogToken}\` },
    });
    if (!res.ok) return null;
    const data = await res.json();
    const entry = (data.connections || []).find((item) => item && item.id === connection);
    if (!entry) return null;
    return Array.isArray(entry.relays)
      ? entry.relays.filter((relay) => relay && typeof relay.url === "string" && relay.url)
      : [];
  } catch {
    return null;
  }
}

async function relayUrlFor(connection, flags = {}) {
  const requested = typeof flags.relay === "string" ? flags.relay.trim() : "";
  const relays = await catalogRelaysFor(connection);
  if (requested) {
    if (relays && relays.length > 0) {
      const match = relays.find((relay) => relay.name === requested || relay.url === requested || relay.id === requested);
      if (match) return normalizeRelayBase(match.url);
      die(\`Relay "\${requested}" is not allowed for connection "\${connection}". Allowed relays: \${relays.map((r) => r.name + " (" + r.url + ")").join(", ")}\`);
    }
    return normalizeRelayBase(requested);
  }
  if (process.env.GRANT_RELAY_URL) return normalizeRelayBase(process.env.GRANT_RELAY_URL);
  if (relays && relays.length > 0) return normalizeRelayBase(relays[0].url);
  if (relays && relays.length === 0) {
    die(\`No active relay is assigned to connection "\${connection}". Ask a Claimcheck admin to assign one in Admin → Relays.\`);
  }
  return relayUrl();
}

function statePath() {
  const host = new URL(vaultUrl()).hostname.replace(/[^a-z0-9.-]/gi, "_");
  return path.join(os.homedir(), ".config", "claimcheck", \`\${host}.json\`);
}

function loadState() {
  try {
    return JSON.parse(fs.readFileSync(statePath(), "utf8"));
  } catch {
    return {};
  }
}

function saveState(next) {
  const file = statePath();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, JSON.stringify(next, null, 2) + "\\n", { mode: 0o600 });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function die(msg, code = 1) {
  console.error(msg);
  process.exit(code);
}

function parseFlags(args) {
  const positional = [];
  const flags = {};
  const multi = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--") {
      flags["--"] = args.slice(i + 1);
      break;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq > 0) {
        const k = arg.slice(2, eq);
        const v = arg.slice(eq + 1);
        flags[k] = v;
        (multi[k] ||= []).push(v);
      } else {
        const k = arg.slice(2);
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[k] = next;
          (multi[k] ||= []).push(next);
          i += 1;
        } else {
          flags[k] = true;
        }
      }
    } else if (arg === "-X" || arg === "-H" || arg === "-d") {
      const k = arg.slice(1);
      const next = args[i + 1];
      if (next === undefined) die(\`Missing value for \${arg}\`);
      flags[k] = next;
      (multi[k] ||= []).push(next);
      i += 1;
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, multi };
}

function usage() {
  console.log(\`Claimcheck CLI \${CLI_VERSION} (\${vaultUrl()})
Lifecycle: login -> catalog -> grant -> session -> proxy -> revoke

Commands:
  login [--label NAME] [--ttl-days 30] [--timeout 300] [--no-wait]
      Start agent login, print loginUrl for the human to authorize via
      Cloudflare Access, wait for approval (up to --timeout seconds), and save
      the 30-day va_... token. Use --no-wait followed by "grant wait" to run
      the waiter in the background while showing loginUrl to the human.

  catalog [--service NAME]
      List connections & capabilities permitted for your account (uses va_...).

  grant <conn:cap> [conn2:cap2 ...] --reason "..." [--ttl 300] [--label NAME] [--timeout 300] [--no-wait] [--print-token]
      (alias: request) Request a short-lived vs_... credential session, print
      approveUrl, wait via long-poll (?wait=55) up to --timeout seconds, and
      save the session locally. Use --no-wait + "grant wait" in the background
      so the human does not need to reply after clicking Approve.

  wait [grant|login] [--timeout 300] [--print-token]
      Wait for a pending request started with --no-wait (via ?wait=55 long-poll
      for grants or 2s polling for logins) and save the token automatically.

  proxy <connection> <path> [-X METHOD] [-H "Key: Value"] [-d BODY] [--relay NAME|URL]
      (alias: http) Call an HTTP connection through a relay listed for it in
      /v1/catalog, using the active vs_... session token.

  sql <connection> "<SQL>" [--max-rows 1000] [--relay NAME|URL]
      Run SQL against a Postgres connection through its allowed relay.

  connect <connection> [--port 5433] [--no-tls] [--revoke-after] [--relay NAME|URL]
      Open a loopback-only Postgres wire tunnel for a Postgres connection.
      Each local client connection is forwarded over WSS through an allowed
      relay using the active vs_... session token. Local self-signed TLS is
      enabled by default (sslmode=require); pass --no-tls for plain local TCP.

  wrangler <connection> [--revoke-after] -- <wrangler args...>
      Run Wrangler through the connection's allowed relay (handles asset upload JWTs).

  run <connection> [--revoke-after] -- <command ...>
      Run any command with GRANT_SESSION_TOKEN and GRANT_RELAY_BASE set in env,
      using the connection's allowed relay. Keeps the session alive by default;
      pass --revoke-after to revoke on exit.

  A connection's allowed relays are published in GET /v1/catalog under
  connections[].relays (and deduplicated in top-level relays[]). Use
  GRANT_RELAY_URL only to override the catalog-selected relay.

  whoami
      Validate the saved va_... catalog token against GET /v1/whoami and
      print account, label, expiry, and the state file path.

  status
      Show saved catalog token and active session status (without printing tokens).

  revoke
      Revoke the active vs_... session token and clear it locally.
\`);
}

function parseTimeoutMs(flags, fallbackSec = 300) {
  const raw = flags.timeout !== undefined ? Number(flags.timeout) : fallbackSec;
  if (!Number.isFinite(raw) || raw < 10 || raw > 3600) {
    die("--timeout must be between 10 and 3600 seconds");
  }
  return Math.floor(raw) * 1000;
}

async function waitForPendingLogin(pending, flags) {
  const timeoutMs = parseTimeoutMs(flags, 300);
  const deadline = Math.min(Date.now() + timeoutMs, (pending.expiresAt || Date.now() + timeoutMs) + 5000);
  while (Date.now() < deadline) {
    let poll;
    try {
      poll = await fetch(pending.pollUrl, {
        headers: { Authorization: \`Bearer \${pending.pollToken}\` },
      });
    } catch {
      await sleep(2000);
      continue;
    }
    const data = await poll.json().catch(() => ({}));
    if (poll.status === 200 && data.token) {
      const state = loadState();
      state.catalogToken = data.token;
      state.catalogTokenId = data.tokenId;
      state.catalogExpiresAt = data.expiresAt;
      state.catalogLabel = data.label;
      delete state.pendingLogin;
      saveState(state);
      console.log(
        JSON.stringify(
          {
            status: "logged_in",
            tokenId: data.tokenId,
            label: data.label,
            expiresAt: data.expiresAt,
            stateFile: statePath(),
            ...(flags["print-token"] ? { token: data.token } : {}),
          },
          null,
          2,
        ),
      );
      return;
    }
    if (poll.status === 202) {
      await sleep(2000);
      continue;
    }
    const state = loadState();
    delete state.pendingLogin;
    saveState(state);
    die(\`login did not succeed (\${poll.status}): \${JSON.stringify(data)}\`);
  }
  const state = loadState();
  delete state.pendingLogin;
  saveState(state);
  die("login timed out waiting for approval");
}

async function waitForPendingGrant(pending, flags) {
  const timeoutMs = parseTimeoutMs(flags, 300);
  const deadline = Math.min(Date.now() + timeoutMs, (pending.expiresAt || Date.now() + timeoutMs) + 5000);
  const basePollUrl = pending.pollUrl;
  while (Date.now() < deadline) {
    const remainingSec = Math.max(1, Math.min(55, Math.ceil((deadline - Date.now()) / 1000)));
    const url = \`\${basePollUrl}?wait=\${remainingSec}\`;
    let poll;
    try {
      poll = await fetch(url, {
        headers: { Authorization: \`Bearer \${pending.pollToken}\` },
      });
    } catch {
      await sleep(2000);
      continue;
    }
    const data = await poll.json().catch(() => ({}));
    if (poll.status === 200 && data.token) {
      const state = loadState();
      state.sessionToken = data.token;
      state.sessionExpiresAt = data.expiresAt;
      state.connectionIds = data.connectionIds;
      delete state.pendingGrant;
      saveState(state);
      console.log(
        JSON.stringify(
          {
            status: "approved",
            connectionIds: data.connectionIds,
            expiresAt: data.expiresAt,
            stateFile: statePath(),
            ...(flags["print-token"] ? { token: data.token } : {}),
          },
          null,
          2,
        ),
      );
      return;
    }
    if (poll.status === 202) continue;
    const state = loadState();
    delete state.pendingGrant;
    saveState(state);
    die(\`request did not succeed (\${poll.status}): \${JSON.stringify(data)}\`);
  }
  const state = loadState();
  delete state.pendingGrant;
  saveState(state);
  die("request timed out waiting for approval");
}

async function cmdLogin(args) {
  const { flags } = parseFlags(args);
  const label = typeof flags.label === "string" ? flags.label : "grant-cli";
  const body = { label };
  if (flags["ttl-days"]) body.ttlDays = Number(flags["ttl-days"]);

  const res = await fetch(\`\${vaultUrl()}/v1/login\`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const created = await res.json().catch(() => ({}));
  if (!res.ok) die(\`login failed (\${res.status}): \${JSON.stringify(created)}\`);

  const pending = {
    loginId: created.loginId,
    loginUrl: created.loginUrl,
    pollUrl: created.pollUrl,
    pollToken: created.pollToken,
    expiresAt: created.expiresAt,
    createdAt: Date.now(),
  };
  const state = loadState();
  state.pendingLogin = pending;
  saveState(state);

  if (flags["no-wait"]) {
    console.log(
      JSON.stringify(
        {
          status: "pending",
          kind: "login",
          loginId: created.loginId,
          loginUrl: created.loginUrl,
          expiresAt: created.expiresAt,
          stateFile: statePath(),
        },
        null,
        2,
      ),
    );
    return;
  }

  console.error(\`Authorize this agent in your browser (Cloudflare Access):\\n  \${created.loginUrl}\\n\`);
  console.error(\`Waiting for authorization (up to \${Math.round(parseTimeoutMs(flags, 300) / 1000)}s)...\`);
  await waitForPendingLogin(pending, flags);
}

async function cmdCatalog(args) {
  const { flags } = parseFlags(args);
  const state = loadState();
  const token = (process.env.GRANT_CATALOG_TOKEN || state.catalogToken || "").trim();
  if (!token) die("Not logged in. Run: grant login");

  const qs = typeof flags.service === "string" ? \`?service=\${encodeURIComponent(flags.service)}\` : "";
  const res = await fetch(\`\${vaultUrl()}/v1/catalog\${qs}\`, {
    headers: { Authorization: \`Bearer \${token}\` },
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) die("Catalog token expired or revoked. Run: grant login");
  if (!res.ok) die(\`catalog failed (\${res.status}): \${JSON.stringify(data)}\`);
  console.log(JSON.stringify(data, null, 2));
}

async function cmdGrant(args) {
  const { positional, flags } = parseFlags(args);
  if (positional.length === 0) die("Usage: grant grant <connection>:<capability> --reason \\"...\\"");
  const reason = typeof flags.reason === "string" ? flags.reason : "";
  if (!reason) die("--reason is required");
  const ttlSeconds = flags.ttl ? Number(flags.ttl) : undefined;
  const label = typeof flags.label === "string" ? flags.label : "grant-cli";

  const items = positional.map((spec) => {
    const idx = spec.indexOf(":");
    if (idx <= 0 || idx === spec.length - 1) die(\`Invalid item "\${spec}" — use <connection>:<capability>\`);
    const item = { connection: spec.slice(0, idx), capability: spec.slice(idx + 1) };
    if (ttlSeconds !== undefined) item.ttlSeconds = ttlSeconds;
    return item;
  });

  const state = loadState();
  const catalogToken = (process.env.GRANT_CATALOG_TOKEN || state.catalogToken || "").trim();
  if (!catalogToken) die("Not logged in. Run: grant login");

  const res = await fetch(\`\${vaultUrl()}/v1/requests\`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      Authorization: \`Bearer \${catalogToken}\`,
    },
    body: JSON.stringify({ reason, label, items }),
  });
  const created = await res.json().catch(() => ({}));
  if (res.status === 401) die("Catalog token expired or revoked. Run: grant login");
  if (!res.ok) die(\`request failed (\${res.status}): \${JSON.stringify(created)}\`);

  const pending = {
    requestId: created.requestId,
    approveUrl: created.approveUrl,
    pollUrl: created.pollUrl,
    waitUrl: created.waitUrl,
    pollToken: created.pollToken,
    expiresAt: created.expiresAt,
    createdAt: Date.now(),
  };
  state.pendingGrant = pending;
  saveState(state);

  if (flags["no-wait"]) {
    console.log(
      JSON.stringify(
        {
          status: "pending",
          kind: "grant",
          requestId: created.requestId,
          approveUrl: created.approveUrl,
          expiresAt: created.expiresAt,
          stateFile: statePath(),
        },
        null,
        2,
      ),
    );
    return;
  }

  console.error(\`Approve this access request in your browser:\\n  \${created.approveUrl}\\n\`);
  console.error(\`Waiting for approval (up to \${Math.round(parseTimeoutMs(flags, 300) / 1000)}s)...\`);
  await waitForPendingGrant(pending, flags);
}

async function cmdWait(args) {
  const { positional, flags } = parseFlags(args);
  const kind = positional[0];
  const state = loadState();
  if (kind === "login") {
    if (!state.pendingLogin) die("No pending login found. Run: grant login --no-wait");
    await waitForPendingLogin(state.pendingLogin, flags);
    return;
  }
  if (kind === "grant") {
    if (!state.pendingGrant) die("No pending grant found. Run: grant grant <conn:cap> --reason \\"...\\" --no-wait");
    await waitForPendingGrant(state.pendingGrant, flags);
    return;
  }
  const hasGrant = Boolean(state.pendingGrant);
  const hasLogin = Boolean(state.pendingLogin);
  if (!hasGrant && !hasLogin) {
    die("No pending login or grant found. Run: grant login --no-wait or grant grant ... --no-wait");
  }
  if (hasGrant && (!hasLogin || (state.pendingGrant.createdAt || 0) >= (state.pendingLogin.createdAt || 0))) {
    await waitForPendingGrant(state.pendingGrant, flags);
    return;
  }
  await waitForPendingLogin(state.pendingLogin, flags);
}

function requireSession() {
  const state = loadState();
  const token = (process.env.GRANT_SESSION_TOKEN || state.sessionToken || "").trim();
  if (!token) die("No active session. Run: grant grant <connection>:<capability> --reason \\"...\\"");
  return token;
}

async function cmdProxy(args) {
  const { positional, flags, multi } = parseFlags(args);
  const [connection, rawPath] = positional;
  if (!connection || !rawPath) die("Usage: grant proxy <connection> <path> [-X METHOD] [-H 'Header: Val'] [-d BODY]");
  const token = requireSession();
  const method = String(flags.X || flags.method || (flags.d !== undefined ? "POST" : "GET")).toUpperCase();
  const cleanPath = rawPath.startsWith("/") ? rawPath : \`/\${rawPath}\`;
  const headers = { "X-Vault-Session": token };
  for (const h of multi.H || []) {
    const idx = h.indexOf(":");
    if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
  }
  let body;
  if (flags.d !== undefined) {
    body = String(flags.d);
    if (!Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) {
      headers["Content-Type"] = "application/json";
    }
  }
  const relayBase = await relayUrlFor(connection, flags);
  const res = await fetch(\`\${relayBase}/v1/http/\${encodeURIComponent(connection)}\${cleanPath}\`, {
    method,
    headers,
    body,
  });
  const buf = Buffer.from(await res.arrayBuffer());
  process.stdout.write(buf);
  if (!res.ok) {
    console.error(\`\\nHTTP \${res.status}\`);
    process.exit(1);
  }
}

async function cmdSql(args) {
  const { positional, flags } = parseFlags(args);
  const [connection, sql] = positional;
  if (!connection || !sql) die('Usage: grant sql <connection> "SELECT ..." [--max-rows 1000]');
  const token = requireSession();
  const payload = { sql };
  if (flags["max-rows"]) payload.maxRows = Number(flags["max-rows"]);
  const relayBase = await relayUrlFor(connection, flags);
  const res = await fetch(\`\${relayBase}/v1/sql/\${encodeURIComponent(connection)}/query\`, {
    method: "POST",
    headers: { "X-Vault-Session": token, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  console.log(text);
  if (!res.ok) process.exit(1);
}

function wsBaseUrl(relayBase) {
  const base = normalizeRelayBase(relayBase);
  if (base.startsWith("https://")) return "wss://" + base.slice(8);
  if (base.startsWith("http://")) return "ws://" + base.slice(7);
  return base;
}

function ensureLocalTls() {
  const dir = path.dirname(statePath());
  const keyPath = path.join(dir, "tunnel-key.pem");
  const certPath = path.join(dir, "tunnel-cert.pem");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  function loadValid() {
    try {
      const key = fs.readFileSync(keyPath, "utf8");
      const cert = fs.readFileSync(certPath, "utf8");
      const x509 = new crypto.X509Certificate(cert);
      const privateKey = crypto.createPrivateKey(key);
      if (!x509.checkPrivateKey(privateKey)) return null;
      if (new Date(x509.validTo).getTime() - Date.now() < 24 * 3600 * 1000) return null;
      return { key, cert, keyPath, certPath };
    } catch {
      return null;
    }
  }
  let loaded = loadValid();
  if (!loaded) {
    try {
      execFileSync(
        "openssl",
        [
          "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
          "-nodes", "-days", "365", "-subj", "/CN=127.0.0.1",
          "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
          "-keyout", keyPath, "-out", certPath,
        ],
        { stdio: "ignore" },
      );
      fs.chmodSync(keyPath, 0o600);
      fs.chmodSync(certPath, 0o644);
      loaded = loadValid();
    } catch {
      loaded = null;
    }
  }
  return loaded;
}

function readInitialBytes(socket, n, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    let settled = false;
    const timer = setTimeout(() => done(new Error("timed out reading PostgreSQL startup")), timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("end", onEnd);
      socket.off("error", onError);
    }
    function done(err, value) {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) reject(err);
      else resolve(value);
    }
    function onData(chunk) {
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      if (buf.length >= n) {
        socket.pause();
        done(null, buf);
      }
    }
    function onEnd() {
      done(new Error("connection closed before PostgreSQL startup"));
    }
    function onError(err) {
      done(err);
    }
    socket.on("data", onData);
    socket.on("end", onEnd);
    socket.on("error", onError);
  });
}

function upgradeLocalTls(socket, tlsConfig) {
  return new Promise((resolve, reject) => {
    const tlsSocket = new tls.TLSSocket(socket, {
      isServer: true,
      key: tlsConfig.key,
      cert: tlsConfig.cert,
    });
    const timer = setTimeout(() => {
      tlsSocket.destroy();
      reject(new Error("local TLS handshake timed out"));
    }, 5000);
    function cleanup() {
      clearTimeout(timer);
      tlsSocket.off("secure", onSecure);
      tlsSocket.off("error", onError);
    }
    function onSecure() {
      tlsSocket.pause();
      cleanup();
      resolve(tlsSocket);
    }
    function onError(err) {
      cleanup();
      tlsSocket.destroy();
      reject(err);
    }
    tlsSocket.once("secure", onSecure);
    tlsSocket.once("error", onError);
    tlsSocket.resume();
  });
}

async function cmdConnect(args) {
  const { positional, flags } = parseFlags(args);
  const connection = positional[0];
  if (!connection) die("Usage: grant connect <connection> [--port 5433] [--no-tls] [--revoke-after]");
  const token = requireSession();
  const relayBase = await relayUrlFor(connection, flags);
  const port = flags.port !== undefined ? Number(flags.port) : 5433;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    die("--port must be an integer between 0 and 65535");
  }

  let localTls = null;
  if (!flags["no-tls"]) {
    localTls = ensureLocalTls();
    if (!localTls) {
      console.error("[grant connect] openssl unavailable; continuing without local TLS (use sslmode=disable)");
    }
  }

  const sockets = new Set();
  const tunnels = new Set();

  async function handleLocalConnection(clientSocket) {
    sockets.add(clientSocket);
    clientSocket.once("close", () => sockets.delete(clientSocket));
    clientSocket.on("error", () => {});
    try {
      const first = await readInitialBytes(clientSocket, 8, 5000);
      let stream = clientSocket;
      let prefix = first;
      const isSslRequest = first.length >= 8 && first.readInt32BE(0) === 8 && first.readInt32BE(4) === 80877103;
      if (isSslRequest) {
        if (localTls) {
          clientSocket.write("S");
          stream = await upgradeLocalTls(clientSocket, localTls);
          sockets.add(stream);
          stream.once("close", () => sockets.delete(stream));
          prefix = Buffer.alloc(0);
        } else {
          clientSocket.write("N");
          prefix = Buffer.alloc(0);
        }
      }

      const wsUrl = wsBaseUrl(relayBase) + "/v1/pg/" + encodeURIComponent(connection);
      const ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      tunnels.add(ws);
      let ready = false;
      let finished = false;

      function finishTunnel(sendClose = true) {
        if (finished) return;
        finished = true;
        tunnels.delete(ws);
        try {
          if (sendClose && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
            ws.close(1000);
          }
        } catch {}
        try {
          stream.destroy();
        } catch {}
      }

      stream.once("close", () => {
        if (!finished) {
          finished = true;
          tunnels.delete(ws);
          try {
            ws.close(1000);
          } catch {}
        }
      });
      stream.once("error", (err) => {
        console.error("[grant connect] local socket error: " + err.message);
        finishTunnel();
      });

      ws.addEventListener("open", () => {
        ws.send(JSON.stringify({ type: "auth", sessionToken: token }));
      });

      ws.addEventListener("message", (event) => {
        if (finished) return;
        if (typeof event.data === "string") {
          let msg;
          try {
            msg = JSON.parse(event.data);
          } catch {
            return;
          }
          if (msg && msg.type === "error" && !ready) {
            console.error("[grant connect] denied: " + (msg.reason || "unknown"));
            finishTunnel();
            return;
          }
          if (msg && msg.type === "ready" && !ready) {
            ready = true;
            if (prefix && prefix.length > 0) ws.send(prefix);
            stream.on("data", (chunk) => {
              if (ws.readyState === WebSocket.OPEN) ws.send(chunk);
            });
            stream.resume();
            return;
          }
          return;
        }
        const buf = Buffer.from(event.data);
        if (buf.length > 0 && !stream.destroyed) stream.write(buf);
      });

      ws.addEventListener("close", () => {
        if (finished) return;
        finished = true;
        tunnels.delete(ws);
        try {
          stream.end();
        } catch {}
        setTimeout(() => {
          try {
            stream.destroy();
          } catch {}
        }, 100).unref?.();
      });

      ws.addEventListener("error", () => {
        if (!finished) console.error("[grant connect] relay connection failed");
        finishTunnel();
      });
    } catch (err) {
      console.error("[grant connect] local connection failed: " + (err && err.message ? err.message : String(err)));
      try {
        clientSocket.destroy();
      } catch {}
    }
  }

  const server = net.createServer((socket) => {
    void handleLocalConnection(socket);
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const actualPort = server.address().port;
  const scheme = localTls ? "require" : "disable";
  const connUrl = "postgresql://claimcheck@127.0.0.1:" + actualPort + "/postgres?sslmode=" + scheme;
  console.log("Postgres tunnel listening on 127.0.0.1:" + actualPort + " (local TLS: " + (localTls ? "self-signed" : "disabled") + ")");
  console.log("Relay: " + wsBaseUrl(relayBase) + "/v1/pg/" + encodeURIComponent(connection));
  console.log("");
  console.log("  psql \\"" + connUrl + "\\"");
  console.log("  DATABASE_URL=\\"" + connUrl + "\\"");
  if (localTls) console.log("  Self-signed cert: " + localTls.certPath);
  console.log("");
  console.log("Press Ctrl-C to stop.");

  let stopping = false;
  async function stop(signal) {
    if (stopping) return;
    stopping = true;
    console.error("[grant connect] " + signal + ", shutting down...");
    server.close();
    for (const socket of sockets) {
      try {
        socket.destroy();
      } catch {}
    }
    for (const ws of tunnels) {
      try {
        ws.close(1000);
      } catch {}
    }
    if (flags["revoke-after"]) {
      await cmdRevoke().catch(() => {});
    }
    process.exit(0);
  }
  process.once("SIGINT", () => void stop("SIGINT"));
  process.once("SIGTERM", () => void stop("SIGTERM"));
}

async function cmdWrangler(args) {
  const { positional, flags } = parseFlags(args);
  const connection = positional[0];
  const wranglerArgs = flags["--"] || positional.slice(1);
  if (!connection || wranglerArgs.length === 0) die("Usage: grant wrangler <connection> -- <wrangler args...>");
  const token = requireSession();
  const relayBase = await relayUrlFor(connection, flags);

  const server = http.createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const rawUrl = req.url || "/";
      const stripped = rawUrl.startsWith("/client/v4") ? rawUrl.slice("/client/v4".length) || "/" : rawUrl;
      const isAssetUpload = stripped.includes("/workers/assets/upload");
      const target = \`\${relayBase}/v1/http/\${encodeURIComponent(connection)}\${stripped}\`;
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (["host", "connection", "content-length", "transfer-encoding"].includes(lower)) continue;
        if (!isAssetUpload && lower === "authorization") continue;
        if (v !== undefined) headers[k] = v;
      }
      headers["X-Vault-Session"] = token;
      const upstream = await fetch(target, {
        method: req.method,
        headers,
        body: ["GET", "HEAD"].includes(req.method || "GET") ? undefined : body,
      });
      const respBuf = Buffer.from(await upstream.arrayBuffer());
      const outHeaders = {};
      upstream.headers.forEach((v, k) => {
        if (!["content-encoding", "transfer-encoding", "connection"].includes(k.toLowerCase())) outHeaders[k] = v;
      });
      res.writeHead(upstream.status, outHeaders);
      res.end(respBuf);
    } catch (err) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "relay_shim_error", message: String(err) }));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const child = spawn("npx", ["wrangler", ...wranglerArgs], {
    stdio: "inherit",
    env: {
      ...process.env,
      CLOUDFLARE_API_BASE_URL: \`http://127.0.0.1:\${port}/client/v4\`,
      CLOUDFLARE_API_TOKEN: token,
      WRANGLER_HIDE_BANNER: "true",
    },
  });
  child.on("exit", async (code, signal) => {
    server.close();
    if (flags["revoke-after"]) {
      await cmdRevoke().catch(() => {});
    }
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 1);
  });
}

async function cmdRun(args) {
  const { positional, flags } = parseFlags(args);
  const connection = positional[0];
  const cmdArgs = flags["--"] || positional.slice(1);
  if (!connection || cmdArgs.length === 0) {
    die("Usage: grant run <connection> [--revoke-after] -- <command ...>");
  }
  const token = requireSession();
  const relayBase = await relayUrlFor(connection, flags);
  const [bin, ...binArgs] = cmdArgs;
  const child = spawn(bin, binArgs, {
    stdio: "inherit",
    env: {
      ...process.env,
      GRANT_SESSION_TOKEN: token,
      GRANT_RELAY_BASE: \`\${relayBase}/v1/http/\${encodeURIComponent(connection)}\`,
      GRANT_SQL_URL: \`\${relayBase}/v1/sql/\${encodeURIComponent(connection)}/query\`,
    },
  });
  child.on("exit", async (code, signal) => {
    if (flags["revoke-after"]) {
      await cmdRevoke().catch(() => {});
    }
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 1);
  });
}

async function cmdWhoami() {
  const state = loadState();
  const token = (process.env.GRANT_CATALOG_TOKEN || state.catalogToken || "").trim();
  if (!token) die("Not logged in. Run: grant login");
  const res = await fetch(\`\${vaultUrl()}/v1/whoami\`, {
    headers: { Authorization: \`Bearer \${token}\` },
  });
  const data = await res.json().catch(() => ({}));
  console.log(JSON.stringify({ ...data, stateFile: statePath() }, null, 2));
  if (!res.ok) process.exit(1);
}

async function cmdStatus() {
  const state = loadState();
  const now = Date.now();
  console.log(
    JSON.stringify(
      {
        vaultUrl: vaultUrl(),
        relayUrl: relayUrl(),
        stateFile: statePath(),
        catalogLogin: state.catalogToken
          ? {
              active: (state.catalogExpiresAt || 0) > now,
              label: state.catalogLabel || null,
              remainingHours: Math.max(0, Math.round(((state.catalogExpiresAt || 0) - now) / 3600000)),
            }
          : null,
        session: state.sessionToken
          ? {
              active: (state.sessionExpiresAt || 0) > now,
              connectionIds: state.connectionIds || [],
              remainingSeconds: Math.max(0, Math.round(((state.sessionExpiresAt || 0) - now) / 1000)),
            }
          : null,
      },
      null,
      2,
    ),
  );
}

async function cmdRevoke() {
  const state = loadState();
  const token = (process.env.GRANT_SESSION_TOKEN || state.sessionToken || "").trim();
  if (!token) {
    console.log(JSON.stringify({ status: "no_active_session" }));
    return;
  }
  const res = await fetch(\`\${vaultUrl()}/v1/revoke\`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token }),
  });
  delete state.sessionToken;
  delete state.sessionExpiresAt;
  delete state.connectionIds;
  saveState(state);
  const data = await res.json().catch(() => ({}));
  console.log(JSON.stringify(data, null, 2));
}

const [cmd, ...rest] = process.argv.slice(2);
switch (cmd) {
  case "version":
  case "--version":
  case "-v":
    console.log(\`grant \${CLI_VERSION}\`);
    break;
  case "login":
    await cmdLogin(rest);
    break;
  case "catalog":
    await cmdCatalog(rest);
    break;
  case "grant":
  case "request":
    await cmdGrant(rest);
    break;
  case "wait":
    await cmdWait(rest);
    break;
  case "proxy":
  case "http":
    await cmdProxy(rest);
    break;
  case "sql":
    await cmdSql(rest);
    break;
  case "connect":
    await cmdConnect(rest);
    break;
  case "wrangler":
    await cmdWrangler(rest);
    break;
  case "run":
    await cmdRun(rest);
    break;
  case "whoami":
    await cmdWhoami();
    break;
  case "status":
    await cmdStatus();
    break;
  case "revoke":
    await cmdRevoke();
    break;
  default:
    usage();
    process.exit(cmd && cmd !== "help" && cmd !== "--help" && cmd !== "-h" ? 1 : 0);
}
`;
}
