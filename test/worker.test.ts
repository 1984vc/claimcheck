import { beforeEach, describe, expect, it } from "vitest";
import { env } from "cloudflare:test";
import worker from "../src/index";
import type { Env } from "../src/env";
import schemaSql from "../migrations/0001_init.sql?raw";
import passkeysSql from "../migrations/0002_passkeys.sql?raw";
import passkeyManageSql from "../migrations/0003_passkey_manage.sql?raw";
import agentTokensSql from "../migrations/0004_agent_tokens.sql?raw";
import relaysSql from "../migrations/0005_relays.sql?raw";
import relayRoutingSql from "../migrations/0006_relay_routing.sql?raw";
import { recordAad } from "../src/shared/aad";
import { sealToPublicKey } from "../src/crypto/hpke";
import type { SealedEnvelope, SealedHttpBody, SealedPostgresBody } from "../src/shared/types";
import { authorizeRequest } from "../src/vault/service";
import { SoftAuthenticator } from "./webauthn-authenticator";
import { webauthnUserId } from "../src/webauthn/config";

const testEnv = env as unknown as Env;
const ctx = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

const VAULT = "https://claimcheck.example.com";
const PROXY = "https://relay.claimcheck.example.com";
const ADMIN = "admin@example.com";
const ADMIN_SUB = `dev:${ADMIN}`;

async function appFetch(url: string, init?: RequestInit): Promise<Response> {
  return worker.fetch(new Request(url, init), testEnv, ctx);
}

async function resetDb(): Promise<void> {
  await testEnv.DB.exec(`
    DROP TABLE IF EXISTS relay_connections;
    DROP TABLE IF EXISTS relays;
    DROP TABLE IF EXISTS agent_tokens;
    DROP TABLE IF EXISTS agent_login_requests;
    DROP TABLE IF EXISTS passkey_challenges;
    DROP TABLE IF EXISTS user_passkeys;
    DROP TABLE IF EXISTS sessions_index;
    DROP TABLE IF EXISTS rate_limits;
    DROP TABLE IF EXISTS audit_events;
    DROP TABLE IF EXISTS permissions;
    DROP TABLE IF EXISTS connection_versions;
    DROP TABLE IF EXISTS connections;
    DROP TABLE IF EXISTS group_members;
    DROP TABLE IF EXISTS groups;
    DROP TABLE IF EXISTS users;
    DROP TABLE IF EXISTS settings;
  `);
  const statements = `${schemaSql}\n${passkeysSql}\n${passkeyManageSql}\n${agentTokensSql}\n${relaysSql}\n${relayRoutingSql}`
    .replace(/--.*$/gm, "")
    .split(";")
    .map((statement) => statement.trim())
    .filter(Boolean);
  for (const statement of statements) await testEnv.DB.prepare(statement).run();
}

function csrfFromHtml(html: string): string {
  const match = /<meta name="csrf-token" content="([^"]+)"/.exec(html);
  if (!match?.[1]) throw new Error("page did not contain a csrf token");
  return match[1];
}

function csrfCookieFrom(response: Response): { name: string; value: string; cookie: string } {
  const raw = response.headers.get("set-cookie") ?? "";
  const match = /(__Host-vault_csrf|vault_csrf)=([^;]+)/.exec(raw);
  if (!match?.[2]) throw new Error("response did not set a csrf cookie");
  return { name: match[1]!, value: match[2]!, cookie: `${match[1]}=${match[2]}` };
}

async function getAdminCsrf(): Promise<{ token: string; cookie: string }> {
  const response = await appFetch(`${VAULT}/admin`, { headers: { "x-dev-email": ADMIN } });
  expect(response.status).toBe(200);
  const html = await response.text();
  const cookie = csrfCookieFrom(response);
  return { token: csrfFromHtml(html), cookie: cookie.cookie };
}

async function provisionRelay(
  name: string,
  options: { url?: string; connectionIds?: string[] } = {},
): Promise<{ id: string; token: string; html: string }> {
  const csrf = await getAdminCsrf();
  const response = await humanFormPost("/admin/relays", ADMIN, csrf.token, csrf.cookie, {
    name,
    url: options.url ?? "https://relay.example.test",
    ...(options.connectionIds ? { connection: options.connectionIds } : {}),
  });
  expect(response.status).toBe(200);
  const html = await response.text();
  const token = /<input id="relay-secret-value"[^>]*value="([^"]+)"/.exec(html)?.[1];
  const id = token?.startsWith("vr_") ? token.slice(3, 39) : undefined;
  if (!token || !id) throw new Error("relay provision response did not contain token/id");
  return { id, token, html };
}

async function rotateRelayViaAdmin(id: string): Promise<{ token: string; html: string }> {
  const csrf = await getAdminCsrf();
  const response = await humanFormPost(`/admin/relays/${id}/rotate`, ADMIN, csrf.token, csrf.cookie, {});
  expect(response.status).toBe(200);
  const html = await response.text();
  const token = /<input id="relay-secret-value"[^>]*value="([^"]+)"/.exec(html)?.[1];
  if (!token) throw new Error("relay rotate response did not contain token");
  return { token, html };
}

async function humanFormPost(
  path: string,
  email: string,
  csrf: string,
  cookie: string,
  fields: Record<string, string | string[]>,
): Promise<Response> {
  const form = new URLSearchParams();
  form.set("csrf", csrf);
  for (const [key, value] of Object.entries(fields)) {
    if (Array.isArray(value)) for (const item of value) form.append(key, item);
    else form.set(key, value);
  }
  return appFetch(`${VAULT}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: VAULT,
      "sec-fetch-site": "same-origin",
      cookie,
      "x-dev-email": email,
    },
    body: form.toString(),
  });
}

async function adminJsonPost(path: string, body: unknown): Promise<Response> {
  const csrf = await getAdminCsrf();
  return appFetch(`${VAULT}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: VAULT,
      "sec-fetch-site": "same-origin",
      cookie: csrf.cookie,
      "x-csrf-token": csrf.token,
      "x-dev-email": ADMIN,
    },
    body: JSON.stringify(body),
  });
}

const ALL_CAPS = {
  read: { methods: ["GET", "HEAD", "OPTIONS"] },
  write: { methods: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] },
};

async function addConnection(options: {
  id: string;
  service?: string;
  secret?: string;
  origin?: string;
  basePath?: string;
  capabilities?: Record<string, { methods: string[] }>;
  version?: number;
  name?: string;
  requirePasskey?: boolean;
}): Promise<void> {
  const keyResponse = await appFetch(`${VAULT}/admin/api/seal-key`, { headers: { "x-dev-email": ADMIN } });
  expect(keyResponse.status).toBe(200);
  const key = (await keyResponse.json()) as { kid: string; publicKey: string };
  const service = options.service ?? "github";
  const version = options.version ?? 1;
  const body: SealedHttpBody = {
    v: 1,
    kind: "http",
    service,
    origin: options.origin ?? "https://api.example.test",
    basePath: options.basePath ?? "/repos/",
    injection: { header: "Authorization", scheme: "Bearer", secret: options.secret ?? "initial-secret" },
    capabilities: {
      read: { methods: options.capabilities?.read?.methods ?? ["GET", "HEAD", "OPTIONS"], risk: "read" },
      write: { methods: options.capabilities?.write?.methods ?? ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"], risk: "write" },
    },
    maxTtlSeconds: 900,
    defaultTtlSeconds: 300,
    allowedRequestHeaders: ["Accept", "Content-Type"],
    maxBodyBytes: 1024,
    requirePasskey: options.requirePasskey ?? false,
  };
  const envelope = await sealToPublicKey({
    plaintext: new TextEncoder().encode(JSON.stringify(body)),
    recipientPublicKey: key.publicKey,
    kid: key.kid,
    aad: recordAad({ connectionId: options.id, version, service, kind: "http", kid: key.kid }),
  });
  const response = await adminJsonPost("/admin/connections", {
    id: options.id,
    name: options.name ?? options.id,
    description: "test connection",
    service,
    kind: "http",
    envelope,
  });
  expect(response.status, await response.clone().text()).toBe(201);
}

async function addPostgresConnection(options: {
  id: string;
  service?: string;
  host?: string;
  name?: string;
  requirePasskey?: boolean;
}): Promise<void> {
  const keyResponse = await appFetch(`${VAULT}/admin/api/seal-key`, { headers: { "x-dev-email": ADMIN } });
  expect(keyResponse.status).toBe(200);
  const key = (await keyResponse.json()) as { kid: string; publicKey: string };
  const service = options.service ?? "postgres";
  const body: SealedPostgresBody = {
    v: 1,
    kind: "postgres",
    service,
    host: options.host ?? "db.example.test",
    port: 5432,
    database: "postgres",
    user: "app_user",
    password: "db-password-secret",
    sslMode: "require",
    maxTtlSeconds: 900,
    defaultTtlSeconds: 300,
    maxBodyBytes: 65_536,
    timeoutMs: 15_000,
    requirePasskey: options.requirePasskey ?? false,
  };
  const envelope = await sealToPublicKey({
    plaintext: new TextEncoder().encode(JSON.stringify(body)),
    recipientPublicKey: key.publicKey,
    kid: key.kid,
    aad: recordAad({ connectionId: options.id, version: 1, service, kind: "postgres", kid: key.kid }),
  });
  const response = await adminJsonPost("/admin/connections", {
    id: options.id,
    name: options.name ?? options.id,
    description: "test postgres connection",
    service,
    kind: "postgres",
    envelope,
  });
  expect(response.status, await response.clone().text()).toBe(201);
}

async function grant(connectionId: string, capability: string, subject = `user:${ADMIN_SUB}`): Promise<Response> {
  const csrf = await getAdminCsrf();
  return humanFormPost("/admin/access", ADMIN, csrf.token, csrf.cookie, {
    subject,
    resource: `${connectionId}:${capability}`,
  });
}

async function createRequest(
  items: Array<{ connection: string; capability: string; ttlSeconds?: number }>,
  reason = "run a test task",
  email = ADMIN,
): Promise<{ requestId: string; pollToken: string; code: string; approveUrl: string }> {
  const { token } = await agentLogin(email, "test-agent");
  const response = await appFetch(`${VAULT}/v1/requests`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ items, reason, label: "test-agent" }),
  });
  if (response.status !== 201) throw new Error(`create request failed: ${response.status} ${await response.text()}`);
  return (await response.json()) as { requestId: string; pollToken: string; code: string; approveUrl: string };
}

async function approve(
  requestId: string,
  code: string,
  itemKeys: string[],
  options: { confirmCode?: string; email?: string } = {},
): Promise<{ response: Response; csrf: { token: string; cookie: string } }> {
  const email = options.email ?? ADMIN;
  const page = await appFetch(`${VAULT}/approve/${requestId}`, { headers: { "x-dev-email": email } });
  expect(page.status).toBe(200);
  const html = await page.text();
  const cookie = csrfCookieFrom(page);
  const csrf = { token: csrfFromHtml(html), cookie: cookie.cookie };
  const fields: Record<string, string | string[]> = {
    action: "approve",
    item: itemKeys,
  };
  if (options.confirmCode !== undefined) fields.confirmCode = options.confirmCode;
  return { response: await humanFormPost(`/approve/${requestId}`, email, csrf.token, csrf.cookie, fields), csrf };
}

async function poll(requestId: string, pollToken: string): Promise<Response> {
  return appFetch(`${VAULT}/v1/requests/${requestId}`, {
    headers: { authorization: `Bearer ${pollToken}` },
  });
}

async function exchangeToken(requestId: string, pollToken: string): Promise<string> {
  const response = await poll(requestId, pollToken);
  expect(response.status).toBe(200);
  const body = (await response.json()) as { token: string };
  expect(body.token).toMatch(/^vs_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
  return body.token;
}

async function agentLogin(email = ADMIN, label = "test-agent"): Promise<{ token: string; tokenId: string }> {
  const start = await appFetch(`${VAULT}/v1/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ label, ttlDays: 30 }),
  });
  expect(start.status).toBe(201);
  const started = (await start.json()) as { loginId: string; pollToken: string; loginUrl: string };
  const page = await appFetch(`${VAULT}/account/login/${started.loginId}`, { headers: { "x-dev-email": email } });
  expect(page.status).toBe(200);
  const html = await page.text();
  const cookie = csrfCookieFrom(page);
  const csrf = csrfFromHtml(html);
  const approved = await humanFormPost(`/account/login/${started.loginId}`, email, csrf, cookie.cookie, {
    action: "approve",
  });
  expect(approved.status).toBe(200);
  const polled = await appFetch(`${VAULT}/v1/login/${started.loginId}`, {
    headers: { authorization: `Bearer ${started.pollToken}` },
  });
  expect(polled.status).toBe(200);
  const body = (await polled.json()) as { status: string; token: string; tokenId: string };
  expect(body.status).toBe("approved");
  expect(body.token).toMatch(/^va_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
  return { token: body.token, tokenId: body.tokenId };
}

async function proxyFetch(token: string, path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("x-vault-session", token);
  return appFetch(`${PROXY}${path}`, { ...init, headers });
}

describe("claimcheck end-to-end", () => {
  beforeEach(async () => {
    await resetDb();
  });

  it("explains itself to an agent on the public root, guide, and catalog endpoints", async () => {
    const root = await appFetch(`${VAULT}/`, { headers: { accept: "*/*" } });
    expect(root.status).toBe(200);
    expect(root.headers.get("content-type")).toContain("text/plain");
    const text = await root.text();
    expect(text).toContain("CLAIMCHECK — AGENT GUIDE");
    expect(text).toContain("/v1/catalog");
    expect(text).toContain("/v1/requests");
    expect(text).toContain("X-Vault-Session");
    expect(text).toContain("get a key/credential");
    expect(text).toContain("cloudflare");
    expect(text).toContain("Log the user in to Claimcheck, then get the list of available credentials");
    expect(text).toContain("/v1/login");
    expect(text).toContain("Send a request for the credential(s) you want to use");
    expect(text).toContain("you cannot approve for them");
    expect(text).toContain("WORKED EXAMPLE — GITHUB API");
    expect(text).toContain("/v1/http/github-read/user");
    expect(text).toContain("relay injects the connection's stored GitHub token");
    expect(text).toContain("POSTGRES / SQL CONNECTIONS");
    expect(text).toContain("/v1/sql/<CONNECTION_ID>/query");

    const html = await appFetch(`${VAULT}/`, { headers: { accept: "text/html" } });
    expect(html.status).toBe(200);
    expect(html.headers.get("content-type")).toContain("text/html");
    expect(await html.text()).toContain("Agent Guide");

    const llms = await appFetch(`${VAULT}/llms.txt`);
    expect(llms.status).toBe(200);
    expect(await llms.text()).toContain("CLAIMCHECK — AGENT GUIDE");

    const cli = await appFetch(`${VAULT}/cli.mjs`);
    expect(cli.status).toBe(200);
    expect(cli.headers.get("content-type")).toContain("text/javascript");
    const cliText = await cli.text();
    expect(cliText).toContain(`const DEFAULT_VAULT_URL = "${VAULT}"`);
    expect(cliText).toContain(`const DEFAULT_RELAY_URL = "${PROXY}"`);
    expect(cliText).toContain("--revoke-after");

    const cliV1 = await appFetch(`${VAULT}/v1/cli.mjs`);
    expect(cliV1.status).toBe(200);

    const guide = await appFetch(`${VAULT}/v1`);
    expect(guide.status).toBe(200);
    const guideJson = (await guide.json()) as { ifAskedFor?: { example?: string }; endpoints?: Record<string, unknown> };
    expect(guideJson.ifAskedFor?.example).toContain("cloudflare");
    expect(guideJson.endpoints?.createRequest).toBeTruthy();

    // Unauthenticated catalog request must be rejected with 401 and login instructions.
    const unauthCatalog = await appFetch(`${VAULT}/v1/catalog?service=cloudflare`);
    expect(unauthCatalog.status).toBe(401);
    const unauthJson = (await unauthCatalog.json()) as { error?: string; howToLogin?: Record<string, string> };
    expect(unauthJson.error).toBe("authentication_required");
    expect(unauthJson.howToLogin?.["1_start"]).toContain("/v1/login");

    // Unauthenticated whoami returns a typed 401.
    const unauthWhoami = await appFetch(`${VAULT}/v1/whoami`);
    expect(unauthWhoami.status).toBe(401);
    const unauthWhoamiJson = (await unauthWhoami.json()) as { authenticated?: boolean; valid?: boolean; error?: string };
    expect(unauthWhoamiJson).toMatchObject({ authenticated: false, valid: false, error: "authentication_required" });

    // After agent login, whoami reports account/token details without listing.
    const { token: vaToken, tokenId } = await agentLogin(ADMIN);
    const whoami = await appFetch(`${VAULT}/v1/whoami`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(whoami.status).toBe(200);
    const whoamiJson = (await whoami.json()) as {
      authenticated?: boolean;
      valid?: boolean;
      account?: { email?: string };
      token?: { id?: string; label?: string; expiresAt?: number; scopes?: string[] };
    };
    expect(whoamiJson).toMatchObject({
      authenticated: true,
      valid: true,
      account: { email: ADMIN },
      token: { id: tokenId, label: "test-agent", scopes: ["catalog"] },
    });
    expect(whoamiJson.token?.expiresAt).toBeGreaterThan(Date.now());

    // Catalog returns 200 with user-scoped connections and typed empty metadata.
    const catalog = await appFetch(`${VAULT}/v1/catalog?service=cloudflare`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(catalog.status).toBe(200);
    const catalogJson = (await catalog.json()) as {
      authenticated?: boolean;
      account?: { email?: string };
      catalogScope?: string;
      empty?: boolean;
      emptyReason?: string;
      message?: string;
      howTo?: Record<string, string>;
      connections?: unknown[];
      filter?: string;
    };
    expect(catalogJson.authenticated).toBe(true);
    expect(catalogJson.account?.email).toBe(ADMIN);
    expect(catalogJson.catalogScope).toContain("permitted connections");
    expect(catalogJson.filter).toBe("cloudflare");
    expect(catalogJson.connections).toEqual([]);
    expect(catalogJson.empty).toBe(true);
    expect(catalogJson.emptyReason).toBe("no_permitted_connections");
    expect(catalogJson.message).toContain("No connections are permitted");
    expect(catalogJson.howTo?.["1_login_and_list"]).toContain("No connections are permitted");
    expect(catalogJson.howTo?.["2_request"]).toContain("Send a request for the credential(s)");
    expect(catalogJson.howTo?.["5_use"]).toContain("X-Vault-Session");

    for (const path of ["/", "/llms.txt"]) {
      const relayGuide = await appFetch(`${PROXY}${path}`, { redirect: "manual" });
      expect(relayGuide.status).toBe(200);
      expect(relayGuide.headers.get("location")).toBeNull();
      const relayText = await relayGuide.text();
      expect(relayText).toContain("CLAIMCHECK RELAY");
      expect(relayText).not.toContain(VAULT);
    }
  });

  it("offers Fly Machines and Fly Registry presets on the new connection form", async () => {
    const response = await appFetch(`${VAULT}/admin/connections/new`, {
      headers: { "x-dev-email": ADMIN },
    });
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('data-preset="fly-machines"');
    expect(html).toContain('data-preset="fly-registry"');
    expect(html).toContain("Fly Machines");
    expect(html).toContain("Fly Registry");
  });

  it("creates a sealed connection and serves only permitted capabilities from the authenticated catalog without exposing the secret", async () => {
    await addConnection({ id: "github-read", secret: "ghp_super_secret_value" });
    const { token: vaToken, tokenId } = await agentLogin(ADMIN);

    // Before granting access, the user sees no connections in the catalog, with a clear reason.
    const beforeGrant = await appFetch(`${VAULT}/v1/catalog`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(beforeGrant.status).toBe(200);
    const beforeGrantJson = (await beforeGrant.json()) as {
      connections: unknown[];
      empty?: boolean;
      emptyReason?: string;
    };
    expect(beforeGrantJson.connections).toEqual([]);
    expect(beforeGrantJson.empty).toBe(true);
    expect(beforeGrantJson.emptyReason).toBe("no_permitted_connections");

    // Grant read only; write must not appear in catalog. The relay URL and
    // credential assignment are published with the connection.
    const relay = await provisionRelay("github-relay", {
      url: "https://relay-github.example.test",
      connectionIds: ["github-read"],
    });
    expect(relay.html).toContain("https://relay-github.example.test");
    expect(relay.html).toContain("github-read");
    expect((await grant("github-read", "read")).status).toBe(303);
    const catalog = await appFetch(`${VAULT}/v1/catalog`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(catalog.status).toBe(200);
    const text = await catalog.text();
    expect(text).not.toContain("ghp_super_secret_value");
    const parsed = JSON.parse(text) as {
      relays?: Array<{ id: string; name: string; url: string }>;
      connections: Array<{
        id: string;
        basePath?: string;
        capabilities: Record<string, unknown>;
        relays?: Array<{ id: string; name: string; url: string }>;
      }>;
    };
    expect(parsed).toMatchObject({
      connections: [
        {
          id: "github-read",
          service: "github",
          kind: "http",
          version: 1,
          basePath: "/repos/",
          capabilities: {
            read: { methods: ["GET", "HEAD", "OPTIONS"], risk: "read" },
          },
          relays: [
            {
              id: relay.id,
              name: "github-relay",
              url: "https://relay-github.example.test",
            },
          ],
        },
      ],
      relays: [
        {
          id: relay.id,
          name: "github-relay",
          url: "https://relay-github.example.test",
        },
      ],
    });
    expect(parsed.connections[0]?.capabilities.write).toBeUndefined();

    // Revoking the agent catalog token immediately blocks catalog access.
    const csrf = await getAdminCsrf();
    const revoke = await humanFormPost(`/account/agent-tokens/${tokenId}/revoke`, ADMIN, csrf.token, csrf.cookie, {});
    expect(revoke.status).toBe(303);
    const afterRevoke = await appFetch(`${VAULT}/v1/catalog`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(afterRevoke.status).toBe(401);
    const whoamiAfterRevoke = await appFetch(`${VAULT}/v1/whoami`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(whoamiAfterRevoke.status).toBe(401);

    const detail = await appFetch(`${VAULT}/admin/connections/github-read`, { headers: { "x-dev-email": ADMIN } });
    const html = await detail.text();
    expect(detail.status).toBe(200);
    expect(html).not.toContain("ghp_super_secret_value");
    expect(html).not.toContain("initial-secret");
  });

  it("runs request -> ACL approval -> one-time delivery -> HTTP proxy with header filtering", async () => {
    await addConnection({ id: "github-read", secret: "ghp_initial_secret" });
    expect((await grant("github-read", "read")).status).toBe(303);

    const created = await createRequest([{ connection: "github-read", capability: "read" }]);
    const pending = await poll(created.requestId, created.pollToken);
    expect(pending.status).toBe(202);

    // A wrong secret for a pending request must not reveal that it exists.
    const oracle = await appFetch(`${PROXY}/v1/http/github-read/x`, {
      headers: { "x-vault-session": `vs_${created.requestId}.${"a".repeat(43)}` },
    });
    expect(oracle.status).toBe(403);
    expect(await oracle.text()).toContain("invalid_session");

    const approvePage = await appFetch(`${VAULT}/approve/${created.requestId}`, { headers: { "x-dev-email": ADMIN } });
    const approveHtml = await approvePage.text();
    expect(approveHtml).not.toContain(created.code);
    expect(approveHtml).toContain("github-read");
    expect(approveHtml).not.toContain("ghp_initial_secret");

    const { response: approved } = await approve(created.requestId, created.code, ["github-read:read"]);
    expect(approved.status, await approved.text()).toBe(200);

    const token = await exchangeToken(created.requestId, created.pollToken);
    const secondPoll = await poll(created.requestId, created.pollToken);
    expect(secondPoll.status).toBe(410);
    expect(await secondPoll.text()).toContain("delivered");

    const proxied = await proxyFetch(token, "/v1/http/github-read/acme/site/issues?state=open", {
      headers: {
        Accept: "application/json",
        Authorization: "Bearer attacker-supplied",
        Cookie: "session=attacker",
        "X-HTTP-Method-Override": "DELETE",
        "X-Vault-Session": token,
        "Sec-Fetch-Site": "cross-site",
      },
    });
    expect(proxied.status).toBe(200);
    expect(proxied.headers.get("set-cookie")).toBeNull();
    expect(proxied.headers.get("access-control-allow-origin")).toBeNull();
    expect(proxied.headers.get("cache-control")).toBe("no-store");
    expect(proxied.headers.get("content-security-policy")).toContain("sandbox");
    const upstream = (await proxied.json()) as {
      method: string;
      path: string;
      query: string;
      headers: Record<string, string>;
    };
    expect(upstream.method).toBe("GET");
    expect(upstream.path).toBe("/repos/acme/site/issues");
    expect(upstream.query).toBe("?state=open");
    const headers = new Map(Object.entries(upstream.headers).map(([key, value]) => [key.toLowerCase(), value]));
    expect(headers.get("authorization")).toBe("Bearer ghp_initial_secret");
    expect(headers.get("cookie")).toBeUndefined();
    expect(headers.get("accept")).toBe("application/json");
    expect(headers.get("x-http-method-override")).toBeUndefined();

    // Read capability must not allow writes.
    const readPost = await proxyFetch(token, "/v1/http/github-read/acme/site/issues", { method: "POST" });
    expect(readPost.status).toBe(403);
    expect(await readPost.text()).toContain("method_not_allowed");

    // Missing session is rejected before contacting the vault.
    const noSession = await appFetch(`${PROXY}/v1/http/github-read/repos/x`);
    expect(noSession.status).toBe(401);
    expect(await noSession.text()).toContain("missing_session");
  });

  it("enforces method and capability rules for write approvals", async () => {
    await addConnection({ id: "github-write", secret: "ghp_write_secret" });
    expect((await grant("github-write", "write")).status).toBe(303);
    expect((await grant("github-write", "read")).status).toBe(303);

    const created = await createRequest([{ connection: "github-write", capability: "write" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["github-write:write"]);
    expect(approved.status, await approved.text()).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);

    const post = await proxyFetch(token, "/v1/http/github-write/acme/site/issues", {
      method: "POST",
      headers: { "content-type": "application/json", "x-http-method-override": "DELETE" },
      body: JSON.stringify({ title: "hello" }),
    });
    expect(post.status).toBe(200);
    const upstream = (await post.json()) as { method: string; headers: Record<string, string> };
    expect(upstream.method).toBe("POST");
    const headers = new Map(Object.entries(upstream.headers).map(([key, value]) => [key.toLowerCase(), value]));
    expect(headers.get("authorization")).toBe("Bearer ghp_write_secret");
    expect(headers.get("x-http-method-override")).toBeUndefined();

    // Encoded separators never reach upstream. Encoded dot segments are also
    // rejected by the validator before URL normalization could act on them.
    for (const path of ["/v1/http/github-write/repos/a%2fb", "/v1/http/github-write/repos/..%2fadmin"]) {
      const response = await proxyFetch(token, path);
      expect(response.status, path).toBe(403);
    }
    const rawTraversal = await authorizeRequest(testEnv, {
      sessionToken: token,
      connection: "github-write",
      method: "GET",
      rawPath: "/repos/%2e%2e/admin",
      rawQuery: "",
    });
    expect(rawTraversal).toEqual({ allow: false, reason: "invalid_path" });
    // SQL endpoint rejects HTTP connections instead of using them as Postgres.
    const sql = await proxyFetch(token, "/v1/sql/github-write/query", { method: "POST", body: "{}" });
    expect(sql.status).toBe(403);
    expect(await sql.text()).toContain("kind_mismatch");
  });

  it("serves execution plans over the authenticated relay HTTP endpoint", async () => {
    await addConnection({ id: "github-read", secret: "ghp_initial_secret" });
    expect((await grant("github-read", "read")).status).toBe(303);
    const created = await createRequest([{ connection: "github-read", capability: "read" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["github-read:read"]);
    expect(approved.status, await approved.text()).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);
    const relay = await provisionRelay("test-relay", { connectionIds: ["github-read"] });

    // The vault stores only a hash of the per-relay token.
    const relayRow = await testEnv.DB.prepare("SELECT secret_hash FROM relays WHERE id = ?")
      .bind(relay.id)
      .first<{ secret_hash: string }>();
    expect(relayRow?.secret_hash).toBeTruthy();
    expect(relayRow?.secret_hash).not.toContain(relay.token);

    const payload = {
      sessionToken: token,
      connection: "github-read",
      method: "GET",
      rawPath: "/repos/acme/site",
      rawQuery: "?state=open",
    };
    const post = (headers: Record<string, string>, body: unknown = payload) =>
      appFetch(`${VAULT}/v1/relay/authorize`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      });

    expect((await post({})).status).toBe(401);
    expect((await post({ "x-vault-relay-token": "wrong-token" })).status).toBe(401);
    expect((await post({ "x-vault-relay-token": "test-relay-token" })).status).toBe(401);

    // A relay secret alone never receives a credential-bearing plan.
    const noSession = await post({ "x-vault-relay-token": relay.token }, { ...payload, sessionToken: "" });
    expect(noSession.status).toBe(200);
    expect(await noSession.json()).toEqual({ allow: false, reason: "invalid_session" });

    const allowed = await post({ "x-vault-relay-token": relay.token });
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toMatchObject({
      allow: true,
      plan: {
        kind: "http",
        connectionId: "github-read",
        method: "GET",
        url: "https://api.example.test/repos/acme/site?state=open",
        headers: { Authorization: "Bearer ghp_initial_secret" },
      },
    });

    // A second relay with no assignment for this connection cannot redeem even
    // the same active session token.
    const otherRelay = await provisionRelay("other-relay", { connectionIds: [] });
    const notAssigned = await post({ "x-vault-relay-token": otherRelay.token });
    expect(notAssigned.status).toBe(200);
    expect(await notAssigned.json()).toEqual({ allow: false, reason: "relay_not_allowed" });

    // Admin editing can assign and unassign credentials many-to-many.
    const editCsrf = await getAdminCsrf();
    const assigned = await humanFormPost(`/admin/relays/${otherRelay.id}`, ADMIN, editCsrf.token, editCsrf.cookie, {
      name: "other-relay",
      url: "https://relay-other.example.test",
      connection: ["github-read"],
    });
    expect(assigned.status).toBe(303);
    expect(await (await post({ "x-vault-relay-token": otherRelay.token })).json()).toMatchObject({ allow: true });

    const editCsrf2 = await getAdminCsrf();
    const unassigned = await humanFormPost(`/admin/relays/${otherRelay.id}`, ADMIN, editCsrf2.token, editCsrf2.cookie, {
      name: "other-relay",
      url: "https://relay-other.example.test",
    });
    expect(unassigned.status).toBe(303);
    expect(await (await post({ "x-vault-relay-token": otherRelay.token })).json()).toEqual({
      allow: false,
      reason: "relay_not_allowed",
    });

    const detail = await appFetch(`${VAULT}/admin/relays/${relay.id}`, { headers: { "x-dev-email": ADMIN } });
    expect(detail.status).toBe(200);
    const detailHtml = await detail.text();
    expect(detailHtml).toContain("https://relay.example.test");
    expect(detailHtml).toContain("github-read");

    // The connections/access UI can also grant a connection to a relay.
    const adminUser = await testEnv.DB.prepare("SELECT id FROM users WHERE email = ?")
      .bind(ADMIN)
      .first<{ id: string }>();
    expect(adminUser?.id).toBeTruthy();
    const accessPage = await appFetch(`${VAULT}/admin/access`, { headers: { "x-dev-email": ADMIN } });
    expect(accessPage.status).toBe(200);
    const accessHtml = await accessPage.text();
    expect(accessHtml).toContain("Also allow relays for this connection");
    const accessCsrf = await getAdminCsrf();
    const accessGrant = await humanFormPost("/admin/access", ADMIN, accessCsrf.token, accessCsrf.cookie, {
      subject: `user:${adminUser!.id}`,
      resource: "github-read:read",
      relay: [otherRelay.id],
    });
    expect(accessGrant.status).toBe(303);
    expect(await (await post({ "x-vault-relay-token": otherRelay.token })).json()).toMatchObject({ allow: true });

    const connectionPage = await appFetch(`${VAULT}/admin/connections/github-read`, {
      headers: { "x-dev-email": ADMIN },
    });
    expect(connectionPage.status).toBe(200);
    const connectionHtml = await connectionPage.text();
    expect(connectionHtml).toContain("Relays allowed to relay this connection");
    expect(connectionHtml).toContain("other-relay");
    const connectionCsrf = await getAdminCsrf();
    const removeRelays = await humanFormPost("/admin/connections/github-read/relays", ADMIN, connectionCsrf.token, connectionCsrf.cookie, {
      relay: [relay.id],
    });
    expect(removeRelays.status).toBe(303);
    expect(await (await post({ "x-vault-relay-token": otherRelay.token })).json()).toEqual({
      allow: false,
      reason: "relay_not_allowed",
    });

    const denied = await post(
      { "x-vault-relay-token": relay.token },
      { ...payload, rawPath: "/repos/../admin" },
    );
    expect(denied.status).toBe(200);
    expect(await denied.json()).toEqual({ allow: false, reason: "invalid_path" });

    const tunnelMismatch = await post(
      { "x-vault-relay-token": relay.token },
      { ...payload, mode: "tunnel" },
    );
    expect(tunnelMismatch.status).toBe(200);
    expect(await tunnelMismatch.json()).toEqual({ allow: false, reason: "kind_mismatch" });

    // Rotating invalidates the old relay token immediately.
    const rotated = await rotateRelayViaAdmin(relay.id);
    expect(rotated.token).not.toBe(relay.token);
    expect((await post({ "x-vault-relay-token": relay.token })).status).toBe(401);
    expect((await post({ "x-vault-relay-token": rotated.token })).status).toBe(200);

    // Revoking the relay blocks every future authorization call.
    const csrf = await getAdminCsrf();
    const revoked = await humanFormPost(`/admin/relays/${relay.id}/revoke`, ADMIN, csrf.token, csrf.cookie, {});
    expect(revoked.status).toBe(303);
    expect((await post({ "x-vault-relay-token": rotated.token })).status).toBe(401);
  });

  it("creates a sealed postgres connection with one write capability and authorizes SQL plans", async () => {
    await addPostgresConnection({ id: "prod-db", service: "postgres" });
    const rotatePage = await appFetch(`${VAULT}/admin/connections/prod-db/rotate`, {
      headers: { "x-dev-email": ADMIN },
    });
    expect(rotatePage.status).toBe(200);
    const rotateHtml = await rotatePage.text();
    expect(rotateHtml).not.toContain("read: POST");
    expect(rotateHtml).not.toContain("write: POST");
    expect(rotateHtml).toContain("Postgres connections always expose a single");
    expect((await grant("prod-db", "read")).status).toBe(400);
    expect((await grant("prod-db", "write")).status).toBe(303);
    const { token: vaToken } = await agentLogin(ADMIN);
    const catalog = await appFetch(`${VAULT}/v1/catalog?service=postgres`, {
      headers: { authorization: `Bearer ${vaToken}` },
    });
    expect(catalog.status).toBe(200);
    const catalogText = await catalog.text();
    expect(catalogText).toContain("prod-db");
    expect(catalogText).not.toContain("db-password-secret");
    expect(JSON.parse(catalogText)).toMatchObject({
      connections: [
        {
          id: "prod-db",
          kind: "postgres",
          capabilities: { write: { methods: ["POST"], risk: "sql" } },
        },
      ],
    });
    expect(JSON.parse(catalogText).connections[0].capabilities.read).toBeUndefined();

    const created = await createRequest([{ connection: "prod-db", capability: "write" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["prod-db:write"]);
    expect(approved.status, await approved.text()).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);
    const relay = await provisionRelay("postgres-relay", { connectionIds: ["prod-db"] });

    const plan = await authorizeRequest(testEnv, {
      sessionToken: token,
      connection: "prod-db",
      method: "POST",
      rawPath: "/query",
      rawQuery: "",
      mode: "sql",
    });
    expect(plan).toMatchObject({
      allow: true,
      plan: {
        kind: "postgres",
        connectionId: "prod-db",
        host: "db.example.test",
        port: 5432,
        database: "postgres",
        user: "app_user",
      },
    });
    if (plan.allow) expect(plan.plan).not.toHaveProperty("readOnly");

    const tunnelPlan = await appFetch(`${VAULT}/v1/relay/authorize`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-vault-relay-token": relay.token },
      body: JSON.stringify({
        sessionToken: token,
        connection: "prod-db",
        method: "POST",
        rawPath: "/tunnel",
        rawQuery: "",
        mode: "tunnel",
      }),
    });
    expect(tunnelPlan.status).toBe(200);
    const tunnelBody = (await tunnelPlan.json()) as {
      allow: boolean;
      plan?: { kind: string; connectionId: string; expiresAt?: number; password?: string };
    };
    expect(tunnelBody).toMatchObject({
      allow: true,
      plan: { kind: "postgres", connectionId: "prod-db" },
    });
    expect(typeof tunnelBody.plan?.expiresAt).toBe("number");
    expect(tunnelBody.plan!.expiresAt!).toBeGreaterThan(Date.now());

    const workerTunnel = await proxyFetch(token, "/v1/pg/prod-db");
    expect(workerTunnel.status).toBe(501);
    expect(await workerTunnel.text()).toContain("tunnel_unsupported_on_worker");

    // Missing session gets rejected by the SQL endpoint.
    const noSession = await appFetch(`${PROXY}/v1/sql/prod-db/query`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ sql: "select 1" }),
    });
    expect(noSession.status).toBe(401);
    expect(await noSession.text()).toContain("missing_session");

    // Malformed body is rejected after authorization, before any DB connection.
    const badJson = await proxyFetch(token, "/v1/sql/prod-db/query", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "not json",
    });
    expect(badJson.status).toBe(400);
    expect(await badJson.text()).toContain("invalid_json");
  });

  it("enforces one connection per service and only grants selected items", async () => {
    await addConnection({ id: "r2-read-cloudflare", service: "cloudflare", secret: "cf-a" });
    await addConnection({ id: "cloudflare-worker-read", service: "cloudflare", secret: "cf-b" });
    await addConnection({ id: "github-read", service: "github", secret: "gh" });

    // Unauthenticated POST /v1/requests is rejected so connection/capability names cannot be enumerated.
    const unauth = await appFetch(`${VAULT}/v1/requests`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        reason: "probe",
        items: [{ connection: "r2-read-cloudflare", capability: "read" }],
      }),
    });
    expect(unauth.status).toBe(401);
    expect(await unauth.text()).toContain("authentication_required");

    const adminAgent = await agentLogin(ADMIN, "conflict-test");
    // Unpermitted and nonexistent connections return the same uniform error.
    const unpermitted = await appFetch(`${VAULT}/v1/requests`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${adminAgent.token}` },
      body: JSON.stringify({
        reason: "probe unpermitted",
        items: [{ connection: "r2-read-cloudflare", capability: "read" }],
      }),
    });
    expect(unpermitted.status).toBe(400);
    expect(await unpermitted.text()).toContain("unavailable_item");

    const nonexistent = await appFetch(`${VAULT}/v1/requests`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${adminAgent.token}` },
      body: JSON.stringify({
        reason: "probe nonexistent",
        items: [{ connection: "does-not-exist", capability: "read" }],
      }),
    });
    expect(nonexistent.status).toBe(400);
    expect(await nonexistent.text()).toContain("unavailable_item");

    expect((await grant("r2-read-cloudflare", "read")).status).toBe(303);
    expect((await grant("cloudflare-worker-read", "read")).status).toBe(303);

    const conflict = await appFetch(`${VAULT}/v1/requests`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${adminAgent.token}` },
      body: JSON.stringify({
        reason: "need both cloudflare connections",
        items: [
          { connection: "r2-read-cloudflare", capability: "read" },
          { connection: "cloudflare-worker-read", capability: "read" },
        ],
      }),
    });
    expect(conflict.status).toBe(409);
    expect(await conflict.text()).toContain("service_conflict");

    // Different services are fine together, and the approver can deselect one.
    // Bob must exist first (users are created on first verified sign-in).
    const bobSignin = await appFetch(`${VAULT}/account/passkeys`, { headers: { "x-dev-email": "bob@example.com" } });
    expect(bobSignin.status).toBe(200);
    expect((await grant("github-read", "read", "user:dev:bob@example.com")).status).toBe(303);
    expect((await grant("r2-read-cloudflare", "read", "user:dev:bob@example.com")).status).toBe(303);

    const created = await createRequest(
      [
        { connection: "github-read", capability: "read" },
        { connection: "r2-read-cloudflare", capability: "read" },
      ],
      "run a test task",
      "bob@example.com",
    );
    const page = await appFetch(`${VAULT}/approve/${created.requestId}`, { headers: { "x-dev-email": "bob@example.com" } });
    expect(page.status).toBe(200);
    const html = await page.text();
    const cookie = csrfCookieFrom(page);
    const csrf = csrfFromHtml(html);
    const response = await humanFormPost(`/approve/${created.requestId}`, "bob@example.com", csrf, cookie.cookie, {
      action: "approve",
      item: ["r2-read-cloudflare:read"],
    });
    expect(response.status, await response.text()).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);

    // Only the selected item is in the session.
    const allowed = await proxyFetch(token, "/v1/http/r2-read-cloudflare/x");
    expect(allowed.status).toBe(200);
    const denied = await proxyFetch(token, "/v1/http/github-read/x");
    expect(denied.status).toBe(403);
    expect(await denied.text()).toContain("not_granted");
  });

  it("stops existing sessions immediately on ACL removal, kill switch, and revocation", async () => {
    await addConnection({ id: "github-read", secret: "ghp_secret" });
    expect((await grant("github-read", "read")).status).toBe(303);
    const created = await createRequest([{ connection: "github-read", capability: "read" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["github-read:read"]);
    expect(approved.status).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);
    expect((await proxyFetch(token, "/v1/http/github-read/x")).status).toBe(200);

    // Kill switch denies immediately without touching the session.
    const offCsrf = await getAdminCsrf();
    const on = await humanFormPost("/admin/kill-switch", ADMIN, offCsrf.token, offCsrf.cookie, { state: "on" });
    expect(on.status).toBe(303);
    const killed = await proxyFetch(token, "/v1/http/github-read/x");
    expect(killed.status).toBe(403);
    expect(await killed.text()).toContain("kill_switch");
    const onCsrf = await getAdminCsrf();
    await humanFormPost("/admin/kill-switch", ADMIN, onCsrf.token, onCsrf.cookie, { state: "off" });
    expect((await proxyFetch(token, "/v1/http/github-read/x")).status).toBe(200);

    // Removing the ACL permission denies the existing session on its next call.
    const permission = await testEnv.DB.prepare("SELECT id FROM permissions LIMIT 1").first<{ id: string }>();
    expect(permission?.id).toBeTruthy();
    const csrf = await getAdminCsrf();
    const removed = await humanFormPost(`/admin/access/${permission!.id}/delete`, ADMIN, csrf.token, csrf.cookie, {});
    expect(removed.status).toBe(303);
    const aclDenied = await proxyFetch(token, "/v1/http/github-read/x");
    expect(aclDenied.status).toBe(403);
    expect(await aclDenied.text()).toContain("not_permitted");

    // Possession of the session token can revoke the session.
    // Re-grant so checkSession is valid; revocation itself does not need ACL.
    expect((await grant("github-read", "read")).status).toBe(303);
    const revoke = await appFetch(`${VAULT}/v1/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    expect(revoke.status).toBe(200);
    const revoked = await proxyFetch(token, "/v1/http/github-read/x");
    expect(revoked.status).toBe(403);
    expect(await revoked.text()).toContain("session_revoked");
  });

  it("keeps existing sessions pinned to the approved version across rotation", async () => {
    await addConnection({ id: "github-read", secret: "secret-v1", version: 1 });
    expect((await grant("github-read", "read")).status).toBe(303);
    const created = await createRequest([{ connection: "github-read", capability: "read" }]);
    const { response } = await approve(created.requestId, created.code, ["github-read:read"]);
    expect(response.status).toBe(200);
    const oldToken = await exchangeToken(created.requestId, created.pollToken);

    // Rotate: version 2, new secret.
    const keyResponse = await appFetch(`${VAULT}/admin/api/seal-key`, { headers: { "x-dev-email": ADMIN } });
    const key = (await keyResponse.json()) as { kid: string; publicKey: string };
    const body: SealedHttpBody = {
      v: 1,
      kind: "http",
      service: "github",
      origin: "https://api.example.test",
      basePath: "/repos/",
      injection: { header: "Authorization", scheme: "Bearer", secret: "secret-v2" },
      capabilities: {
        read: { methods: ["GET", "HEAD", "OPTIONS"], risk: "read" },
        write: { methods: ["GET", "POST"], risk: "write" },
      },
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
      allowedRequestHeaders: ["Accept", "Content-Type"],
      maxBodyBytes: 1024,
      requirePasskey: false,
    };
    const envelope: SealedEnvelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: key.publicKey,
      kid: key.kid,
      aad: recordAad({ connectionId: "github-read", version: 2, service: "github", kind: "http", kid: key.kid }),
    });
    const rotated = await adminJsonPost("/admin/connections/github-read/versions", {
      envelope,
      name: "github-read",
      description: "test connection",
    });
    expect(rotated.status, await rotated.clone().text()).toBe(201);

    const oldCall = await proxyFetch(oldToken, "/v1/http/github-read/repos/x");
    expect(oldCall.status).toBe(200);
    const oldUpstream = (await oldCall.json()) as { headers: Record<string, string> };
    expect(new Map(Object.entries(oldUpstream.headers)).get("authorization")).toBe("Bearer secret-v1");

    const next = await createRequest([{ connection: "github-read", capability: "read" }]);
    const { response: nextApproved } = await approve(next.requestId, next.code, ["github-read:read"]);
    expect(nextApproved.status).toBe(200);
    const newToken = await exchangeToken(next.requestId, next.pollToken);
    const newCall = await proxyFetch(newToken, "/v1/http/github-read/repos/x");
    expect(newCall.status).toBe(200);
    const newUpstream = (await newCall.json()) as { headers: Record<string, string> };
    expect(new Map(Object.entries(newUpstream.headers)).get("authorization")).toBe("Bearer secret-v2");

    // Revoking the old version denies the still-active old session immediately.
    const oldVersion = await testEnv.DB.prepare(
      "SELECT version FROM connection_versions WHERE connection_id = ? AND version = 1",
    )
      .bind("github-read")
      .first<{ version: number }>();
    expect(oldVersion?.version).toBe(1);
    const csrf = await getAdminCsrf();
    const revoke = await humanFormPost("/admin/connections/github-read/versions/1/revoke", ADMIN, csrf.token, csrf.cookie, {});
    expect(revoke.status).toBe(303);
    const denied = await proxyFetch(oldToken, "/v1/http/github-read/repos/x");
    expect(denied.status).toBe(403);
    expect(await denied.text()).toContain("connection_revoked");
    // New session on v2 remains usable.
    expect((await proxyFetch(newToken, "/v1/http/github-read/repos/x")).status).toBe(200);

    // Revoking the current version disables the connection and denies its session.
    const csrf2 = await getAdminCsrf();
    const revokeCurrent = await humanFormPost("/admin/connections/github-read/versions/2/revoke", ADMIN, csrf2.token, csrf2.cookie, {});
    expect(revokeCurrent.status).toBe(303);
    const currentDenied = await proxyFetch(newToken, "/v1/http/github-read/repos/x");
    expect(currentDenied.status).toBe(403);
    expect(await currentDenied.text()).toContain("connection_revoked");
  });

  it("rejects admin access for non-admins, bad CSRF, and missing development identity", async () => {
    const nonAdmin = await appFetch(`${VAULT}/admin`, { headers: { "x-dev-email": "bob@example.com" } });
    expect(nonAdmin.status).toBe(403);

    const csrf = await getAdminCsrf();
    const badCsrf = await appFetch(`${VAULT}/admin/kill-switch`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: VAULT,
        "sec-fetch-site": "same-origin",
        cookie: csrf.cookie,
        "x-dev-email": ADMIN,
      },
      body: "state=on&csrf=wrong",
    });
    expect(badCsrf.status).toBe(403);
    const badOrigin = await appFetch(`${VAULT}/admin/kill-switch`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: "https://evil.example",
        "sec-fetch-site": "cross-site",
        cookie: csrf.cookie,
        "x-dev-email": ADMIN,
      },
      body: `state=on&csrf=${encodeURIComponent(csrf.token)}`,
    });
    expect(badOrigin.status).toBe(403);

    // In production there is no dev-identity fallback.
    const productionEnv = { ...testEnv, ENVIRONMENT: "production", ACCESS_TEAM_DOMAIN: "", ACCESS_AUD: "" } as Env;
    const prod = await worker.fetch(new Request(`${VAULT}/admin`), productionEnv, ctx);
    expect(prod.status).toBe(401);
  });

  it("fails closed for invalid sessions and malformed sealed records", async () => {
    const invalid = await proxyFetch("vs_00000000-0000-4000-8000-000000000000.invalid", "/v1/http/github-read/x");
    expect(invalid.status).toBe(403);
    // Data-plane paths are not served from the vault/admin host.
    const onVaultHost = await appFetch(`${VAULT}/v1/http/github-read/x`, {
      headers: { "x-vault-session": "vs_bad.token" },
    });
    expect(onVaultHost.status).toBe(404);
    // Malformed sessions on the proxy host still fail closed with 403.
    const malformed = await appFetch(`${PROXY}/v1/http/github-read/x`, {
      headers: { "x-vault-session": "vs_bad.token" },
    });
    expect(malformed.status).toBe(403);
    expect(await malformed.text()).toContain("invalid_session");

    await addConnection({ id: "github-read" });
    // Flip one bit of public capability metadata in D1: release must fail closed.
    await testEnv.DB.prepare("UPDATE connection_versions SET capabilities = ? WHERE connection_id = ?")
      .bind(JSON.stringify({ read: { methods: ["GET", "POST"], risk: "read" } }), "github-read")
      .run();
    expect((await grant("github-read", "read")).status).toBe(303);
    const created = await createRequest([{ connection: "github-read", capability: "read" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["github-read:read"]);
    expect(approved.status).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);
    const response = await proxyFetch(token, "/v1/http/github-read/x");
    expect(response.status).toBe(403);
    expect(await response.text()).toContain("record_integrity");
  });

  it("enrolls a passkey and requires a fresh passkey assertion to approve passkey-protected connections", async () => {
    const rpId = new URL(VAULT).hostname;
    const authenticator = await SoftAuthenticator.create();

    // Enroll the passkey through the same HTTP ceremony the browser uses.
    const page = await appFetch(`${VAULT}/account/passkeys`, { headers: { "x-dev-email": ADMIN } });
    expect(page.status).toBe(200);
    const pageCookie = csrfCookieFrom(page);
    const pageCsrf = csrfFromHtml(await page.text());
    const jsonHeaders = {
      origin: VAULT,
      "sec-fetch-site": "same-origin",
      cookie: pageCookie.cookie,
      "x-csrf-token": pageCsrf,
      "x-dev-email": ADMIN,
    };
    const optionsResponse = await appFetch(`${VAULT}/account/passkeys/options`, {
      method: "POST",
      headers: jsonHeaders,
    });
    expect(optionsResponse.status).toBe(200);
    const options = (await optionsResponse.json()) as {
      challengeId: string;
      publicKey: { challenge: string; rp: { id: string }; userVerification?: string };
    };
    expect(options.publicKey.rp.id).toBe(rpId);
    expect(options.publicKey.userVerification).toBeUndefined();

    const registration = await authenticator.makeRegistration({
      challenge: options.publicKey.challenge,
      rpId,
      origin: VAULT,
    });
    const registerResponse = await appFetch(`${VAULT}/account/passkeys/register`, {
      method: "POST",
      headers: { ...jsonHeaders, "content-type": "application/json" },
      body: JSON.stringify({ challengeId: options.challengeId, name: "Test Passkey", credential: registration }),
    });
    expect(registerResponse.status, await registerResponse.clone().text()).toBe(201);
    expect(await registerResponse.clone().text()).not.toContain("private");

    const passkeyPage = await appFetch(`${VAULT}/account/passkeys`, { headers: { "x-dev-email": ADMIN } });
    expect(await passkeyPage.text()).toContain("Test Passkey");

    // Adding another passkey or removing one requires proving possession of an existing passkey.
    const manageOptionsResponse = await appFetch(`${VAULT}/account/passkeys/manage/options`, {
      method: "POST",
      headers: jsonHeaders,
    });
    expect(manageOptionsResponse.status, await manageOptionsResponse.clone().text()).toBe(200);
    const manageOptions = (await manageOptionsResponse.json()) as { challengeId: string };
    expect(manageOptions.challengeId).toBeTruthy();

    const secondOptionsResponse = await appFetch(`${VAULT}/account/passkeys/options`, {
      method: "POST",
      headers: jsonHeaders,
    });
    expect(secondOptionsResponse.status).toBe(200);
    const secondOptions = (await secondOptionsResponse.json()) as {
      challengeId: string;
      publicKey: { challenge: string };
    };
    const secondRegistration = await authenticator.makeRegistration({
      challenge: secondOptions.publicKey.challenge,
      rpId,
      origin: VAULT,
    });
    const withoutManage = await appFetch(`${VAULT}/account/passkeys/register`, {
      method: "POST",
      headers: { ...jsonHeaders, "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: secondOptions.challengeId,
        name: "Second Passkey",
        credential: secondRegistration,
      }),
    });
    expect(withoutManage.status).toBe(403);
    expect(await withoutManage.text()).toContain("passkey_verification_required");

    const passkeyRow = await testEnv.DB.prepare("SELECT id FROM user_passkeys WHERE user_id = ?")
      .bind(ADMIN_SUB)
      .first<{ id: string }>();
    expect(passkeyRow?.id).toBeTruthy();
    const deleteWithoutManage = await humanFormPost(
      `/account/passkeys/${passkeyRow!.id}/delete`,
      ADMIN,
      pageCsrf,
      pageCookie.cookie,
      {},
    );
    expect(deleteWithoutManage.status).toBe(403);
    expect(await deleteWithoutManage.text()).toContain("Passkey verification required");

    // A passkey-protected connection still requires ACL permission and a passkey assertion.
    await addConnection({ id: "github-passkey", secret: "ghp_passkey_secret", requirePasskey: true });
    expect((await grant("github-passkey", "read")).status).toBe(303);
    const created = await createRequest([{ connection: "github-passkey", capability: "read" }]);

    const approvePage = await appFetch(`${VAULT}/approve/${created.requestId}`, {
      headers: { "x-dev-email": ADMIN },
    });
    expect(approvePage.status).toBe(200);
    const approveHtml = await approvePage.text();
    expect(approveHtml).toContain("passkey required");
    expect(approveHtml).toContain('data-require-passkey="1"');
    const approveCookie = csrfCookieFrom(approvePage);
    const approveCsrf = csrfFromHtml(approveHtml);

    const withoutPasskey = await humanFormPost(`/approve/${created.requestId}`, ADMIN, approveCsrf, approveCookie.cookie, {
      action: "approve",
      item: ["github-passkey:read"],
    });
    expect(withoutPasskey.status).toBe(403);
    expect(await withoutPasskey.text()).toContain("Passkey verification is required");

    const assertionOptionsResponse = await appFetch(`${VAULT}/approve/${created.requestId}/passkey/options`, {
      method: "POST",
      headers: {
        origin: VAULT,
        "sec-fetch-site": "same-origin",
        cookie: approveCookie.cookie,
        "x-csrf-token": approveCsrf,
        "x-dev-email": ADMIN,
      },
    });
    expect(assertionOptionsResponse.status, await assertionOptionsResponse.clone().text()).toBe(200);
    const assertionOptions = (await assertionOptionsResponse.json()) as {
      challengeId: string;
      publicKey: { challenge: string; allowCredentials: Array<{ id: string }>; userVerification: string };
    };
    expect(assertionOptions.publicKey.userVerification).toBe("required");
    expect(assertionOptions.publicKey.allowCredentials[0]?.id).toBe(authenticator.credentialIdBase64Url);

    const assertion = await authenticator.makeAssertion({
      challenge: assertionOptions.publicKey.challenge,
      rpId,
      origin: VAULT,
      signCount: 1,
      userHandle: await webauthnUserId(ADMIN_SUB),
    });
    const approved = await humanFormPost(`/approve/${created.requestId}`, ADMIN, approveCsrf, approveCookie.cookie, {
      action: "approve",
      item: ["github-passkey:read"],
      passkeyChallengeId: assertionOptions.challengeId,
      passkeyId: String(assertion.id),
      passkeyClientDataJSON: String(assertion.response?.clientDataJSON),
      passkeyAuthenticatorData: String(assertion.response?.authenticatorData),
      passkeySignature: String(assertion.response?.signature),
      passkeyUserHandle: String(assertion.response?.userHandle ?? ""),
    });
    expect(approved.status, await approved.clone().text()).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);
    const proxied = await proxyFetch(token, "/v1/http/github-passkey/acme/site");
    expect(proxied.status).toBe(200);

    const auditCount = await testEnv.DB.prepare(
      "SELECT COUNT(*) AS count FROM audit_events WHERE action = 'request.passkey_verified'",
    ).first<{ count: number }>();
    expect(auditCount?.count).toBe(1);
  });

  it("wakes an HTTP long-poll immediately when a request is approved", async () => {
    await addConnection({ id: "github-longpoll", secret: "ghp_longpoll_secret" });
    expect((await grant("github-longpoll", "read")).status).toBe(303);

    const created = await createRequest([{ connection: "github-longpoll", capability: "read" }]);
    const longPollPromise = appFetch(`${VAULT}/v1/requests/${created.requestId}?wait=5`, {
      headers: { authorization: `Bearer ${created.pollToken}` },
    });

    await new Promise((resolve) => setTimeout(resolve, 40));
    const { response: approved } = await approve(created.requestId, created.code, ["github-longpoll:read"]);
    expect(approved.status).toBe(200);

    const pollResp = await longPollPromise;
    expect(pollResp.status).toBe(200);
    const body = (await pollResp.json()) as { status: string; token?: string; connectionIds?: string[] };
    expect(body.status).toBe("approved");
    expect(body.token).toMatch(/^vs_/);
    expect(body.connectionIds).toEqual(["github-longpoll"]);

    // Token is still strictly one-time delivery.
    const secondPoll = await appFetch(`${VAULT}/v1/requests/${created.requestId}`, {
      headers: { authorization: `Bearer ${created.pollToken}` },
    });
    expect(secondPoll.status).toBe(410);
    expect(await secondPoll.json()).toEqual({ status: "delivered" });
  });

  it("pushes approval immediately over a Durable Object WebSocket", async () => {
    await addConnection({ id: "github-ws", secret: "ghp_ws_secret" });
    expect((await grant("github-ws", "read")).status).toBe(303);

    const created = await createRequest([{ connection: "github-ws", capability: "read" }]);

    // Wrong poll token is rejected before upgrade.
    const badWs = await appFetch(`${VAULT}/v1/requests/${created.requestId}/ws`, {
      headers: {
        upgrade: "websocket",
        authorization: `Bearer ${"a".repeat(43)}`,
      },
    });
    expect(badWs.status).toBe(410);

    const wsResp = await appFetch(`${VAULT}/v1/requests/${created.requestId}/ws`, {
      headers: {
        upgrade: "websocket",
        authorization: `Bearer ${created.pollToken}`,
      },
    });
    expect(wsResp.status).toBe(101);
    const ws = wsResp.webSocket;
    expect(ws).toBeTruthy();
    ws!.accept();

    const messages: Array<Record<string, unknown>> = [];
    let resolveApproved: ((msg: Record<string, unknown>) => void) | null = null;
    const approvedPromise = new Promise<Record<string, unknown>>((resolve) => {
      resolveApproved = resolve;
    });
    ws!.addEventListener("message", (event) => {
      const parsed = JSON.parse(String(event.data)) as Record<string, unknown>;
      messages.push(parsed);
      if (parsed.status === "approved" && resolveApproved) resolveApproved(parsed);
    });

    const { response: approved } = await approve(created.requestId, created.code, ["github-ws:read"]);
    expect(approved.status).toBe(200);

    const delivered = await approvedPromise;
    expect(delivered.status).toBe("approved");
    expect(String(delivered.token)).toMatch(/^vs_/);
    expect(delivered.connectionIds).toEqual(["github-ws"]);
    expect(messages[0]?.status).toBe("pending");

    // Token was already delivered via WebSocket; HTTP poll returns 410 delivered.
    const afterPoll = await appFetch(`${VAULT}/v1/requests/${created.requestId}`, {
      headers: { authorization: `Bearer ${created.pollToken}` },
    });
    expect(afterPoll.status).toBe(410);
    expect(await afterPoll.json()).toEqual({ status: "delivered" });
  });

  it("accepts Authorization: Bearer vs_... on the relay and preserves Cloudflare asset upload JWTs", async () => {
    await addConnection({
      id: "cf-deploy",
      service: "cloudflare",
      origin: "https://api.cloudflare.com",
      basePath: "/client/v4/",
      secret: "cf_real_api_token",
    });
    expect((await grant("cf-deploy", "read")).status).toBe(303);
    expect((await grant("cf-deploy", "write")).status).toBe(303);

    const created = await createRequest([{ connection: "cf-deploy", capability: "write" }]);
    const { response: approved } = await approve(created.requestId, created.code, ["cf-deploy:write"]);
    expect(approved.status).toBe(200);
    const token = await exchangeToken(created.requestId, created.pollToken);

    // 1. Authorization: Bearer vs_... works without X-Vault-Session and swaps to real API token.
    const bearerResp = await appFetch(`${PROXY}/v1/http/cf-deploy/accounts`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(bearerResp.status).toBe(200);
    const bearerEcho = (await bearerResp.json()) as { path: string; headers: Record<string, string> };
    expect(bearerEcho.path).toBe("/client/v4/accounts");
    expect(bearerEcho.headers.authorization).toBe("Bearer cf_real_api_token");

    // 2. X-Vault-Session + Cloudflare upload JWT on /workers/assets/upload preserves the upload JWT.
    const uploadJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1cGxvYWQifQ.sig_part_123";
    const uploadResp = await appFetch(`${PROXY}/v1/http/cf-deploy/accounts/acc123/workers/assets/upload?base64=true`, {
      method: "POST",
      headers: {
        "x-vault-session": token,
        authorization: `Bearer ${uploadJwt}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({}),
    });
    expect(uploadResp.status).toBe(200);
    const uploadEcho = (await uploadResp.json()) as { path: string; query: string; headers: Record<string, string> };
    expect(uploadEcho.path).toBe("/client/v4/accounts/acc123/workers/assets/upload");
    expect(uploadEcho.query).toBe("?base64=true");
    expect(uploadEcho.headers.authorization).toBe(`Bearer ${uploadJwt}`);
  });
});
