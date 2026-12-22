import { Hono, type Context, type MiddlewareHandler } from "hono";
import type { Env } from "../env";
import type { Identity, PublicSessionState, RelayInfo, RequestItem } from "../shared/types";
import { authenticate, isAccessConfigured, isAdmin, isFreshIdentity } from "../auth";
import {
  auditBestEffort,
  auditOrThrow,
  auditStatement,
  checkRateLimit,
  connectionCapabilities,
  effectivePermissions,
  ensureUser,
  getActiveVersion,
  isKillSwitchOn,
} from "../db";
import {
  CsrfError,
  clientIp,
  ensureCsrf,
  htmlResponse,
  jsonResponse,
  readBoundedText,
  verifyCsrf,
} from "../http";
import { CONNECTION_ID_RE, UUID_RE } from "../shared/validation";
import { parseJsonSafe } from "./helpers";
import { currentPublicKey, loadKeyring } from "../crypto/keyring";
import { authorizeRequest, catalogEntry, catalogForEnv } from "./service";
import {
  createAccessRequest,
  pollAccessRequest,
  revokeSessionWithToken,
} from "./requests";
import {
  RegistryError,
  createConnection,
  revokeConnection,
  revokeVersion,
  rotateConnection,
} from "./registry";
import {
  RelayError,
  createRelay,
  getRelay,
  grantConnectionRelays,
  listConnectionRelayIds,
  listRelayConnectionIds,
  listRelayConnectionMap,
  listRelays,
  revokeRelay,
  rotateRelay,
  updateConnectionRelays,
  updateRelay,
  verifyRelayToken,
} from "./relays";
import {
  createAgentLogin,
  pollAgentLogin,
  verifyAgentToken,
  type AgentLoginRow,
  type AgentTokenRow,
} from "./agent-tokens";
import {
  accessPage,
  adminHomePage,
  agentLoginPage,
  approvePage,
  auditPage,
  connectionDetailPage,
  connectionFormPage,
  messagePage,
  passkeysPage,
  reauthPage,
  relayDetailPage,
  relaysPage,
  sessionsPage,
  standaloneMessagePage,
  type PageContext,
} from "../ui/pages";
import { agentGuideHtml, agentGuideJson, agentGuideText } from "../guide";
import { renderCliScript } from "../cli";
import {
  assertionOptions,
  createPasskeyChallenge,
  listPasskeys,
  passkeyCountsByUser,
  registerPasskey,
  registrationOptions,
  verifyApprovalPasskey,
  verifyManagePasskey,
} from "../passkeys";
import { WebAuthnError } from "../webauthn/verify";
import type { VaultSession } from "../session";

type AppEnv = {
  Bindings: Env;
  Variables: {
    identity: Identity;
    admin: boolean;
    userStatus: string;
  };
};

function sessionStub(env: Env, sessionId: string): VaultSession {
  return env.SESSIONS.get(env.SESSIONS.idFromName(sessionId)) as unknown as VaultSession;
}

async function buildApprovalView(
  db: D1Database,
  state: PublicSessionState,
  userId: string,
): Promise<{ state: PublicSessionState; allowedKeys: Set<string> }> {
  const allowed = await effectivePermissions(db, userId);
  const items: RequestItem[] = [];
  for (const item of state.items) {
    const active = await getActiveVersion(db, item.connectionId);
    items.push({
      ...item,
      requiresPasskey: active ? Boolean(active.require_passkey) : Boolean(item.requiresPasskey),
    });
  }
  return {
    state: { ...state, items },
    allowedKeys: new Set(
      items
        .filter((item) => allowed.has(`${item.connectionId}:${item.capability}`))
        .map((item) => item.key),
    ),
  };
}

function isHumanPath(path: string): boolean {
  return (
    path.startsWith("/approve/") ||
    path === "/admin" ||
    path.startsWith("/admin/") ||
    path === "/account" ||
    path.startsWith("/account/")
  );
}

function requestUrl(request: Request): URL {
  return new URL(request.url);
}

function publicUrls(env: Env, url: URL): { vault: string; relay: string } {
  const vault = (env.VAULT_PUBLIC_URL?.trim() || url.origin).replace(/\/+$/, "");
  const relay = (env.PROXY_PUBLIC_URL?.trim() || url.origin).replace(/\/+$/, "");
  return { vault, relay };
}

function textResponse(body: string): Response {
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'",
      "Referrer-Policy": "no-referrer",
    },
  });
}

async function readForm(request: Request, maxBytes = 16_384): Promise<URLSearchParams | null> {
  try {
    const text = await readBoundedText(request, maxBytes);
    if (text === null) return null;
    return new URLSearchParams(text);
  } catch {
    return null;
  }
}

interface PasskeyManageFields {
  challengeId: string;
  credentialId: string;
  credential: {
    id: string;
    type: string;
    response: {
      clientDataJSON: string;
      authenticatorData: string;
      signature: string;
      userHandle: string | null;
    };
  };
}

function readManageFields(get: (name: string) => unknown): PasskeyManageFields | null {
  const text = (name: string): string => {
    const value = get(name);
    return typeof value === "string" ? value.trim() : "";
  };
  const challengeId = text("manageChallengeId");
  const credentialId = text("manageCredentialId");
  const clientDataJSON = text("manageClientDataJSON");
  const authenticatorData = text("manageAuthenticatorData");
  const signature = text("manageSignature");
  const userHandle = text("manageUserHandle");
  if (
    !challengeId ||
    !credentialId ||
    !clientDataJSON ||
    !authenticatorData ||
    !signature ||
    challengeId.length > 128 ||
    credentialId.length > 1024 ||
    clientDataJSON.length > 4096 ||
    authenticatorData.length > 16384 ||
    signature.length > 2048 ||
    userHandle.length > 1024
  ) {
    return null;
  }
  return {
    challengeId,
    credentialId,
    credential: {
      id: credentialId,
      type: "public-key",
      response: {
        clientDataJSON,
        authenticatorData,
        signature,
        userHandle: userHandle || null,
      },
    },
  };
}

export function createVaultApp(): Hono<AppEnv> {
  const app = new Hono<AppEnv>();

  function accessLogoutUrl(env: Env, returnTo: string): string {
    const raw = env.ACCESS_TEAM_DOMAIN?.trim();
    if (!raw) return returnTo;
    try {
      const team = /^https?:\/\//.test(raw) ? new URL(raw).origin : `https://${raw}.cloudflareaccess.com`;
      return `${team}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(returnTo)}`;
    } catch {
      return returnTo;
    }
  }

  function safeReturnPath(request: Request, fallback: string): string {
    const referer = request.headers.get("referer");
    if (!referer) return fallback;
    try {
      const target = new URL(referer);
      if (target.origin === new URL(request.url).origin) return target.pathname || fallback;
    } catch {
      // ignore malformed referer
    }
    return fallback;
  }

  function reauthUrlFor(c: Context<AppEnv>, fallbackPath: string): string {
    const url = requestUrl(c.req.raw);
    const returnPath = safeReturnPath(c.req.raw, fallbackPath);
    return accessLogoutUrl(c.env, `${url.origin}${returnPath}`);
  }

  const pageContext = (c: Context<AppEnv>): { context: PageContext; setCookie: string | null } => {
    const identity = c.get("identity") as Identity;
    const admin = c.get("admin") as boolean;
    const csrf = ensureCsrf(c.req.raw, requestUrl(c.req.raw));
    const origin = requestUrl(c.req.raw).origin;
    return {
      context: {
        csrf: csrf.token,
        identity,
        admin,
        logoutUrl: accessLogoutUrl(c.env, `${origin}/`),
      },
      setCookie: csrf.setCookie,
    };
  };

  const sendPage = (html: string, setCookie: string | null, status = 200): Response => {
    const response = htmlResponse(html, status);
    if (setCookie) response.headers.append("Set-Cookie", setCookie);
    return response;
  };

  const errorPage = async (c: Context<AppEnv>, status: number, title: string, message: string): Promise<Response> => {
    const identity = c.get("identity");
    if (!identity) return jsonResponse({ error: message }, status);
    const { context, setCookie } = pageContext(c);
    return sendPage(messagePage(context, title, message, "danger"), setCookie, status);
  };

  // All human-facing routes require a Cloudflare Access identity (or the
  // development-only stand-in). Public agent APIs are explicitly not human.
  app.use("*", async (c, next) => {
    const path = new URL(c.req.url).pathname;
    if (isHumanPath(path)) {
      const identity = await authenticate(c.req.raw, c.env);
      if (!identity) {
        if (path.startsWith("/admin/api/")) {
          return jsonResponse({ error: "access_required" }, 401);
        }
        return htmlResponse(
          standaloneMessagePage(
            "Access required",
            "Access required",
            "This page is protected by Cloudflare Access. Sign in to continue.",
            { label: "Sign in", href: requestUrl(c.req.raw).pathname },
          ),
          401,
        );
      }
      let user: { status: string };
      try {
        user = await ensureUser(c.env.DB, identity);
      } catch (error) {
        console.error("[auth] could not upsert user", {
          error: error instanceof Error ? error.message : "unknown",
        });
        return htmlResponse(
          standaloneMessagePage("Service unavailable", "Service unavailable", "The vault is temporarily unavailable. Try again shortly."),
          503,
        );
      }
      if (user.status !== "active") {
        return htmlResponse(
          standaloneMessagePage("Suspended", "Account suspended", "Your access to this vault has been suspended."),
          403,
        );
      }
      c.set("identity", identity);
      c.set("admin", isAdmin(identity, c.env));
      c.set("userStatus", user.status);
    }
    await next();
  });

  const adminGuard: MiddlewareHandler<AppEnv> = async (c, next) => {
    if (!c.get("admin")) {
      if (new URL(c.req.url).pathname.startsWith("/admin/api/")) {
        return jsonResponse({ error: "admin_required" }, 403);
      }
      const { context, setCookie } = pageContext(c);
      return sendPage(
        messagePage(context, "Not an admin", "Your identity is signed in but is not on the vault admin allowlist.", "danger"),
        setCookie,
        403,
      );
    }
    await next();
  };
  app.use("/admin", adminGuard);
  app.use("/admin/*", adminGuard);
  // Sensitive admin mutations require a recent Access sign-in.
  app.use("/admin/*", async (c, next) => {
    if (!["POST", "PUT", "PATCH", "DELETE"].includes(c.req.method)) {
      await next();
      return;
    }
    const identity = c.get("identity");
    if (identity && isFreshIdentity(identity)) {
      await next();
      return;
    }
    const reauthUrl = reauthUrlFor(c, "/admin");
    const wantsJson =
      new URL(c.req.url).pathname.startsWith("/admin/api/") ||
      (c.req.header("content-type") ?? "").toLowerCase().includes("application/json");
    if (wantsJson) {
      return jsonResponse(
        {
          error: "reauthentication_required",
          detail: "Re-authenticate through Access before making admin changes.",
          reauthUrl,
        },
        403,
      );
    }
    const { context, setCookie } = pageContext(c);
    return sendPage(
      reauthPage(
        context,
        "Your sign-in is older than 15 minutes. Re-authenticate to make this change.",
        reauthUrl,
      ),
      setCookie,
      403,
    );
  });

  // ── Public health and agent API ──────────────────────────────────────────

  app.get("/health", async (c) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    let keyLoaded = false;
    try {
      await loadKeyring(c.env);
      keyLoaded = true;
    } catch (error) {
      console.error("[health] vault key load failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
    }
    return jsonResponse({
      ok: true,
      service: "claimcheck",
      keyLoaded,
      role: c.env.VAULT_ROLE ?? "combined",
      accessConfigured: isAccessConfigured(c.env),
      agentGuide: `${urls.vault}/`,
      llmsTxt: `${urls.vault}/llms.txt`,
      guideJson: `${urls.vault}/v1`,
      catalog: `${urls.vault}/v1/catalog`,
    });
  });

  // ── Public self-description for agents and humans ───────────────────────
  // Curl gets plain text; browsers get HTML; JSON is available at /v1.
  app.get("/", async (c) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    const format = (c.req.query("format") ?? "").toLowerCase();
    const accept = (c.req.header("accept") ?? "").toLowerCase();
    if (format === "json" || (!format && accept.includes("application/json") && !accept.includes("text/html"))) {
      return jsonResponse(agentGuideJson(urls.vault, urls.relay));
    }
    if (format === "html" || (!format && accept.includes("text/html"))) {
      return htmlResponse(agentGuideHtml(urls.vault, urls.relay));
    }
    return textResponse(agentGuideText(urls.vault, urls.relay));
  });

  app.get("/llms.txt", async (c) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    return textResponse(agentGuideText(urls.vault, urls.relay));
  });

  const serveCli = (c: Context<AppEnv>) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    return new Response(renderCliScript(urls.vault, urls.relay), {
      status: 200,
      headers: {
        "Content-Type": "text/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  };

  app.get("/cli.mjs", serveCli);
  app.get("/v1/cli.mjs", serveCli);

  app.get("/v1", async (c) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    return jsonResponse(agentGuideJson(urls.vault, urls.relay));
  });

  app.get("/v1/guide", async (c) => {
    const urls = publicUrls(c.env, requestUrl(c.req.raw));
    return jsonResponse(agentGuideJson(urls.vault, urls.relay));
  });

  app.post("/v1/login", async (c) => {
    const url = requestUrl(c.req.raw);
    const base = c.env.VAULT_PUBLIC_URL?.trim() || url.origin;
    return createAgentLogin(c.req.raw, c.env, base);
  });

  app.get("/v1/login/:id", async (c) => {
    return pollAgentLogin(c.req.raw, c.env, c.req.param("id"));
  });

  app.get("/v1/whoami", async (c) => {
    try {
      const limited = await checkRateLimit(c.env.DB, `whoami:ip:${clientIp(c.req.raw)}`, 120, 60);
      if (limited !== null) {
        return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429, { "Retry-After": String(limited) });
      }
      const urls = publicUrls(c.env, requestUrl(c.req.raw));
      const agent = await verifyAgentToken(c.req.raw, c.env);
      if (!agent) {
        return jsonResponse(
          {
            authenticated: false,
            valid: false,
            error: "authentication_required",
            message: "No valid agent catalog token was supplied. Start a login and poll for a 30-day va_... token.",
            howToLogin: {
              "1_start": `POST ${urls.vault}/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`,
              "2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
              "3_poll": `GET ${urls.vault}/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your 30-day va_... catalog token.`,
              "4_whoami": `GET ${urls.vault}/v1/whoami with Authorization: Bearer <va_...>`,
            },
            guide: `${urls.vault}/`,
          },
          401,
          { "WWW-Authenticate": 'Bearer realm="claimcheck-catalog"' },
        );
      }
      return jsonResponse({
        service: "claimcheck",
        authenticated: true,
        valid: true,
        account: { email: agent.email },
        token: {
          id: agent.tokenId,
          label: agent.label,
          scopes: ["catalog"],
          createdAt: agent.createdAt,
          expiresAt: agent.expiresAt,
          lastUsedAt: agent.lastUsedAt,
        },
        catalogScope: "permitted connections and capabilities for this account",
        guide: `${urls.vault}/`,
        catalog: `${urls.vault}/v1/catalog`,
      });
    } catch (error) {
      console.error("[whoami] failed", { error: error instanceof Error ? error.message : "unknown" });
      return jsonResponse({ error: "service_unavailable" }, 503);
    }
  });

  app.get("/v1/catalog", async (c) => {
    try {
      const limited = await checkRateLimit(c.env.DB, `catalog:ip:${clientIp(c.req.raw)}`, 120, 60);
      if (limited !== null) {
        return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429, { "Retry-After": String(limited) });
      }
      const urls = publicUrls(c.env, requestUrl(c.req.raw));
      const agent = await verifyAgentToken(c.req.raw, c.env);
      if (!agent) {
        return jsonResponse(
          {
            authenticated: false,
            error: "authentication_required",
            message: "Sign in first to list available credentials. Unauthenticated access to /v1/catalog is disabled.",
            howToLogin: {
              "1_start": `POST ${urls.vault}/v1/login with {"label":"my-agent"} (optional ttlDays 1-90, default 30)`,
              "2_approve": "Show the returned loginUrl to the human. They sign in via Cloudflare Access and click Authorize.",
              "3_poll": `GET ${urls.vault}/v1/login/<loginId> with Authorization: Bearer <pollToken> until HTTP 200 returns your 30-day va_... catalog token.`,
              "4_whoami": `GET ${urls.vault}/v1/whoami with Authorization: Bearer <va_...>`,
              "5_catalog": `GET ${urls.vault}/v1/catalog with Authorization: Bearer <va_...>`,
            },
            guide: `${urls.vault}/`,
          },
          401,
          { "WWW-Authenticate": 'Bearer realm="claimcheck-catalog"' },
        );
      }

      const serviceFilter = (c.req.query("service") ?? c.req.query("for") ?? "").trim().toLowerCase();
      const allowed = await effectivePermissions(c.env.DB, agent.userId);
      const all = await catalogForEnv(c.env.DB, c.env);
      const permitted = all
        .map((entry) => {
          const permittedCaps: typeof entry.capabilities = {};
          for (const [capName, capInfo] of Object.entries(entry.capabilities)) {
            if (allowed.has(`${entry.id}:${capName}`)) {
              permittedCaps[capName] = capInfo;
            }
          }
          return { ...entry, capabilities: permittedCaps };
        })
        .filter((entry) => Object.keys(entry.capabilities).length > 0);
      const connections = serviceFilter ? permitted.filter((entry) => entry.service === serviceFilter) : permitted;
      const relaysById = new Map<string, RelayInfo>();
      for (const entry of connections) {
        for (const relay of entry.relays) relaysById.set(relay.id, relay);
      }
      const relays = Array.from(relaysById.values()).sort((a, b) => a.name.localeCompare(b.name));
      const noPermitted = permitted.length === 0;
      const serviceMiss = Boolean(serviceFilter) && permitted.length > 0 && connections.length === 0;
      const emptyReason = noPermitted ? "no_permitted_connections" : serviceMiss ? "no_service_match" : null;
      const emptyMessage = noPermitted
        ? `No connections are permitted for this account yet. Ask a human admin to add a connection and grant your account access at ${urls.vault}/admin.`
        : serviceMiss
          ? `No permitted connection matches service "${serviceFilter}". Ask a human admin to add it and grant your account access at ${urls.vault}/admin.`
          : null;
      const listGuidance = noPermitted
        ? `No connections are permitted for this account yet. Ask a human admin to add a connection and grant your account access at ${urls.vault}/admin.`
        : serviceMiss
          ? `No permitted connection matches service "${serviceFilter}". Ask a human admin to add it and grant your account access at ${urls.vault}/admin.`
          : "Pick a connection whose service matches the target; note its id, capabilities, basePath, and relays[] (choose one of its relay URLs for requests). If relays[] is empty, ask an admin to assign an active relay to that connection.";
      return jsonResponse({
        service: "claimcheck",
        authenticated: true,
        account: { email: agent.email },
        catalogScope: "permitted connections and capabilities for this account",
        user: agent.email,
        description:
          "Human-approved credential broker for agents. Connections below are filtered to what your account is permitted to approve and use; each connection lists the active relays allowed to relay it. Send a request for the credential(s) you want, have a human approve it in a browser, wait/poll for a short-lived vs_... session token, then call an allowed relay with that token.",
        guide: `${urls.vault}/`,
        llmsTxt: `${urls.vault}/llms.txt`,
        guideJson: `${urls.vault}/v1`,
        relays,
        howTo: {
          "1_login_and_list":
            `Authenticated as ${agent.email}. Read connections[] here for the credentials you are permitted to use and each connection's relays[] for the relay name and URL to call. ` +
            listGuidance,
          "2_request":
            `Send a request for the credential(s) you want to use: POST ${urls.vault}/v1/requests with Authorization: Bearer <va_...> and {"reason":"...","label":"...","items":[{"connection":"<id>","capability":"<capability>"}]}`,
          "3_approve":
            "Show the returned approveUrl to the human. They approve in a browser (Cloudflare Access + passkey). Agents cannot approve their own request.",
          "4_poll":
            `GET ${urls.vault}/v1/requests/<requestId>?wait=55 with Authorization: Bearer <pollToken> (or connect to wsUrl) until HTTP 200 returns the one-time token.`,
          "5_use":
            "Use a relay listed in the connection's relays[] (name and URL): curl -H 'X-Vault-Session: <token>' <relay.url>/v1/http/<connection>/<path>. The relay secret is held only by the relay; the relay redeems your session token for a one-request signed plan.",
          "6_revoke": `POST ${urls.vault}/v1/revoke with {"token":"<token>"}`,
          fullGuide: `${urls.vault}/`,
        },
        filter: serviceFilter || null,
        connections,
        empty: connections.length === 0,
        emptyReason,
        message: emptyMessage,
      });
    } catch (error) {
      console.error("[catalog] failed", { error: error instanceof Error ? error.message : "unknown" });
      return jsonResponse({ error: "service_unavailable" }, 503);
    }
  });

  app.post("/v1/requests", async (c) => {
    const url = requestUrl(c.req.raw);
    const base = c.env.VAULT_PUBLIC_URL?.trim() || url.origin;
    return createAccessRequest(c.req.raw, c.env, base);
  });

  app.get("/v1/requests/:id", async (c) => {
    return pollAccessRequest(c.req.raw, c.env, c.req.param("id"));
  });

  app.get("/v1/requests/:id/ws", async (c) => {
    return pollAccessRequest(c.req.raw, c.env, c.req.param("id"));
  });

  app.post("/v1/revoke", async (c) => {
    return revokeSessionWithToken(c.req.raw, c.env);
  });

  // Standalone relays (for example the Go service on Fly.io) call this endpoint
  // to obtain a single-use execution plan. Each relay is provisioned in the
  // admin UI with its own secret; the vault stores only a hash of that secret.
  // The caller must present the relay secret AND the active agent/machine
  // session token. A relay secret alone never yields a credential.
  app.post("/v1/relay/authorize", async (c) => {
    const presented = c.req.header("x-vault-relay-token")?.trim() ?? "";
    let relay: { id: string; name: string } | null;
    try {
      relay = await verifyRelayToken(c.env.DB, presented);
    } catch (error) {
      console.error("[relay] token verification failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "service_unavailable" }, 503);
    }
    if (!relay) return jsonResponse({ error: "unauthorized" }, 401);
    const parsed = await parseJsonSafe(c.req.raw, 16_384);
    if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
    const input = parsed.value;
    const result = await authorizeRequest(
      c.env,
      {
        sessionToken: typeof input.sessionToken === "string" ? input.sessionToken : "",
        connection: typeof input.connection === "string" ? input.connection : "",
        method: typeof input.method === "string" ? input.method : "",
        rawPath: typeof input.rawPath === "string" ? input.rawPath : "",
        rawQuery: typeof input.rawQuery === "string" ? input.rawQuery : "",
        mode: input.mode === "sql" ? "sql" : input.mode === "tunnel" ? "tunnel" : "http",
      },
      { relayId: relay.id },
    );
    return jsonResponse(result);
  });

  // ── Human: approvals ─────────────────────────────────────────────────────

  app.get("/approve/:id", async (c) => {
    const id = c.req.param("id");
    if (!UUID_RE.test(id)) return errorPage(c, 404, "Not found", "That request does not exist.");
    const stub = sessionStub(c.env, id);
    const state = await stub.publicState();
    if (!state) return errorPage(c, 404, "Not found", "That request does not exist or was never created.");
    const identity = c.get("identity");
    const view = await buildApprovalView(c.env.DB, state, identity.sub);
    const { context, setCookie } = pageContext(c);
    return sendPage(approvePage(context, view.state, view.allowedKeys), setCookie);
  });

  app.post("/approve/:id/passkey/options", async (c) => {
    const id = c.req.param("id");
    if (!UUID_RE.test(id)) return jsonResponse({ error: "not_found" }, 404);
    if (!c.get("identity")) return jsonResponse({ error: "access_required" }, 401);
    const identity = c.get("identity");
    const request = c.req.raw;
    try {
      verifyCsrf(request, requestUrl(request), null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    try {
      const stub = sessionStub(c.env, id);
      const state = await stub.publicState();
      if (!state) return jsonResponse({ error: "not_found" }, 404);
      if (state.status !== "pending") return jsonResponse({ error: "not_pending" }, 409);
      const passkeys = await listPasskeys(c.env.DB, identity.sub);
      if (passkeys.length === 0) {
        return jsonResponse(
          { error: "no_passkeys", detail: "No passkey is registered to your account. Add one under Account → Passkeys first." },
          409,
        );
      }
      const limited = await checkRateLimit(c.env.DB, `passkey-approve:${id}:${identity.sub}`, 30, 600);
      if (limited !== null) return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429);
      const challenge = await createPasskeyChallenge(c.env.DB, {
        userId: identity.sub,
        purpose: "approve",
        requestId: id,
      });
      const publicKey = await assertionOptions(c.env, passkeys, challenge.challenge);
      return jsonResponse({ challengeId: challenge.id, publicKey });
    } catch (error) {
      console.error("[passkeys] approval options failed", {
        requestId: id,
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "service_unavailable" }, 503);
    }
  });

  app.post("/approve/:id", async (c) => {
    const id = c.req.param("id");
    if (!UUID_RE.test(id)) return errorPage(c, 404, "Not found", "That request does not exist.");
    const request = c.req.raw;
    const url = requestUrl(request);
    const identity = c.get("identity");
    let form: URLSearchParams;
    try {
      const text = await readBoundedText(request, 16_384);
      if (text === null) return errorPage(c, 413, "Too large", "The form submission was too large.");
      form = new URLSearchParams(text);
      verifyCsrf(request, url, form.get("csrf"));
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      return errorPage(c, 400, "Bad request", "Could not read the form submission.");
    }

    const approvalLimit = await checkRateLimit(c.env.DB, `approve:${id}:${identity.sub}`, 20, 600).catch(() => 1);
    if (approvalLimit !== null) {
      return errorPage(c, 429, "Too many attempts", "Too many approval attempts for this request. Wait a few minutes and try again.");
    }

    const stub = sessionStub(c.env, id);
    try {
      const state = await stub.publicState();
      if (!state) return errorPage(c, 404, "Not found", "That request does not exist.");
      if (state.status !== "pending") {
        const { context, setCookie } = pageContext(c);
        return sendPage(approvePage(context, state, new Set()), setCookie, 409);
      }

      const view = await buildApprovalView(c.env.DB, state, identity.sub);
      const renderViewError = (message: string, status = 400): Response => {
        const { context, setCookie } = pageContext(c);
        return sendPage(approvePage(context, view.state, view.allowedKeys, message), setCookie, status);
      };

      const action = form.get("action");
      if (action === "deny") {
        const result = await stub.deny({ sub: identity.sub, email: identity.email });
        if (!result.ok) {
          const latest = (await stub.publicState()) ?? state;
          const { context, setCookie } = pageContext(c);
          return sendPage(approvePage(context, latest, new Set(), "This request is no longer pending."), setCookie, 409);
        }
        await auditOrThrow(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "request.denied",
          targetType: "request",
          targetId: id,
          requestId: id,
          sessionId: id,
          detail: {},
        }).catch((error) => {
          console.error("[approve] deny audit failed", {
            requestId: id,
            error: error instanceof Error ? error.message : "unknown",
          });
        });
        const { context, setCookie } = pageContext(c);
        return sendPage(messagePage(context, "Request denied", "The agent has been told this request was denied."), setCookie);
      }
      if (action !== "approve") return errorPage(c, 400, "Bad request", "Unknown approval action.");

      const selectedKeys = form.getAll("item").filter((value): value is string => typeof value === "string");
      const itemsByKey = new Map<string, RequestItem>(view.state.items.map((item) => [item.key, item]));
      if (selectedKeys.length === 0) {
        return renderViewError("Select at least one permitted item.");
      }

      const selectedItems: RequestItem[] = [];
      for (const key of selectedKeys) {
        const item = itemsByKey.get(key);
        if (!item) return errorPage(c, 400, "Bad request", "An unknown item was selected.");
        if (selectedItems.some((existing) => existing.key === item.key)) {
          return errorPage(c, 400, "Bad request", "An item was selected more than once.");
        }
        if (!view.allowedKeys.has(item.key)) {
          return errorPage(c, 403, "Not permitted", "You are not allowed to approve one of the selected items.");
        }
        selectedItems.push(item);
      }
      const services = new Set<string>();
      for (const item of selectedItems) {
        if (services.has(item.service)) {
          return errorPage(c, 400, "Conflict", "A session may contain at most one connection per service.");
        }
        services.add(item.service);
      }

      type ActiveVersion = NonNullable<Awaited<ReturnType<typeof getActiveVersion>>>;
      const activeVersions = new Map<string, ActiveVersion>();
      for (const item of selectedItems) {
        const active = await getActiveVersion(c.env.DB, item.connectionId);
        if (!active) return errorPage(c, 409, "Unavailable", "A selected connection is no longer active.");
        const caps = connectionCapabilities(active.connection.kind, active.capabilities);
        if (!caps[item.capability]) return errorPage(c, 409, "Unavailable", "A selected capability is no longer available.");
        activeVersions.set(item.key, active);
      }
      const passkeyRequired = selectedItems.some((item) => Boolean(activeVersions.get(item.key)?.require_passkey));

      if (passkeyRequired) {
        const challengeId = (form.get("passkeyChallengeId") ?? "").trim();
        const credentialId = (form.get("passkeyId") ?? "").trim();
        const clientDataJSON = (form.get("passkeyClientDataJSON") ?? "").trim();
        const authenticatorData = (form.get("passkeyAuthenticatorData") ?? "").trim();
        const signature = (form.get("passkeySignature") ?? "").trim();
        const userHandle = (form.get("passkeyUserHandle") ?? "").trim();
        if (
          !challengeId ||
          !credentialId ||
          !clientDataJSON ||
          !authenticatorData ||
          !signature ||
          challengeId.length > 128 ||
          credentialId.length > 1024 ||
          clientDataJSON.length > 4096 ||
          authenticatorData.length > 16384 ||
          signature.length > 2048 ||
          userHandle.length > 1024
        ) {
          return renderViewError(
            "Passkey verification is required for the selected connection. Register a passkey under Account → Passkeys, then approve again.",
            403,
          );
        }
        try {
          await verifyApprovalPasskey({
            db: c.env.DB,
            env: c.env,
            identity,
            requestId: id,
            challengeId,
            credentialId,
            credential: {
              id: credentialId,
              type: "public-key",
              response: {
                clientDataJSON,
                authenticatorData,
                signature,
                userHandle: userHandle || null,
              },
            },
          });
        } catch (error) {
          if (error instanceof WebAuthnError) {
            return renderViewError(`Passkey verification failed: ${error.message}`, 400);
          }
          throw error;
        }
        await auditOrThrow(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "request.passkey_verified",
          targetType: "request",
          targetId: id,
          requestId: id,
          sessionId: id,
          detail: {},
        });
      }

      const grants: Array<{
        itemKey: string;
        connectionId: string;
        version: number;
        capability: string;
        ttlSeconds: number;
      }> = [];
      for (const item of selectedItems) {
        const active = activeVersions.get(item.key)!;
        grants.push({
          itemKey: item.key,
          connectionId: item.connectionId,
          version: active.version,
          capability: item.capability,
          ttlSeconds: Math.max(1, Math.min(item.ttlSeconds, active.max_ttl_seconds)),
        });
      }

      const result = await stub.approve({
        by: { sub: identity.sub, email: identity.email },
        grants,
      });
      if (!result.ok) {
        const latest = (await stub.publicState()) ?? state;
        const { context, setCookie } = pageContext(c);
        return sendPage(approvePage(context, latest, new Set(), `Could not approve: ${result.error}`), setCookie, 409);
      }
      try {
        await auditOrThrow(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "request.approved",
          targetType: "request",
          targetId: id,
          requestId: id,
          sessionId: id,
          detail: {
            passkey: passkeyRequired,
            items: grants.map((grant) => ({
              connection: grant.connectionId,
              capability: grant.capability,
              version: grant.version,
              ttlSeconds: grant.ttlSeconds,
            })),
          },
        });
      } catch (auditError) {
        // The decision was applied in the Durable Object but could not be
        // audited: revoke the undelivered session so approval fails closed.
        await stub.revoke(identity.email).catch(() => {});
        throw auditError;
      }
      const latest = await stub.publicState().catch(() => null);
      const expiresSuffix = latest?.expiresAt
        ? ` Grants expire at ${new Date(latest.expiresAt).toISOString()} (unix ms ${latest.expiresAt}).`
        : "";
      const { context, setCookie } = pageContext(c);
      return sendPage(
        messagePage(
          context,
          "Request approved",
          `The selected items are now grants in a new session. The agent can collect its session token once on the next poll.${expiresSuffix} You never see that token in this browser.`,
        ),
        setCookie,
      );
    } catch (error) {
      console.error("[approve] failed", {
        requestId: id,
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "The vault could not record or apply the decision. Nothing was approved.");
    }
  });

  // ── Account: passkeys ────────────────────────────────────────────────────

  app.get("/account/passkeys", async (c) => {
    const identity = c.get("identity");
    const passkeys = await listPasskeys(c.env.DB, identity.sub);
    const { context, setCookie } = pageContext(c);
    return sendPage(passkeysPage(context, passkeys), setCookie);
  });

  app.post("/account/passkeys/manage/options", async (c) => {
    const identity = c.get("identity");
    const request = c.req.raw;
    try {
      verifyCsrf(request, requestUrl(request), null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    if (!isFreshIdentity(identity)) {
      return jsonResponse(
        {
          error: "reauthentication_required",
          detail: "Re-authenticate through Access before changing passkeys.",
          reauthUrl: reauthUrlFor(c, "/account/passkeys"),
        },
        403,
      );
    }
    try {
      const limited = await checkRateLimit(c.env.DB, `passkey-manage-options:${identity.sub}`, 60, 600);
      if (limited !== null) return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429);
      const existing = await listPasskeys(c.env.DB, identity.sub);
      if (existing.length === 0) return jsonResponse({ error: "no_passkeys" }, 409);
      const challenge = await createPasskeyChallenge(c.env.DB, { userId: identity.sub, purpose: "manage" });
      const publicKey = await assertionOptions(c.env, existing, challenge.challenge);
      return jsonResponse({ challengeId: challenge.id, publicKey });
    } catch (error) {
      console.error("[passkeys] management options failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "passkeys_unavailable" }, 503);
    }
  });

  app.post("/account/passkeys/options", async (c) => {
    const identity = c.get("identity");
    const request = c.req.raw;
    try {
      verifyCsrf(request, requestUrl(request), null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    if (!isFreshIdentity(identity)) {
      return jsonResponse(
        {
          error: "reauthentication_required",
          detail: "Re-authenticate through Access before adding a passkey.",
          reauthUrl: reauthUrlFor(c, "/account/passkeys"),
        },
        403,
      );
    }
    try {
      const limited = await checkRateLimit(c.env.DB, `passkey-options:${identity.sub}`, 30, 600);
      if (limited !== null) return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429);
      const existing = await listPasskeys(c.env.DB, identity.sub);
      const challenge = await createPasskeyChallenge(c.env.DB, { userId: identity.sub, purpose: "register" });
      const publicKey = await registrationOptions(
        c.env,
        { id: identity.sub, email: identity.email, name: identity.name },
        existing,
      );
      return jsonResponse({ challengeId: challenge.id, publicKey: { ...publicKey, challenge: challenge.challenge } });
    } catch (error) {
      console.error("[passkeys] registration options failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "passkeys_unavailable" }, 503);
    }
  });

  app.post("/account/passkeys/register", async (c) => {
    const identity = c.get("identity");
    const request = c.req.raw;
    try {
      verifyCsrf(request, requestUrl(request), null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    if (!isFreshIdentity(identity)) {
      return jsonResponse(
        {
          error: "reauthentication_required",
          detail: "Re-authenticate through Access before adding a passkey.",
          reauthUrl: reauthUrlFor(c, "/account/passkeys"),
        },
        403,
      );
    }
    const parsed = await parseJsonSafe(request, 32_768);
    if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
    const challengeId = typeof parsed.value.challengeId === "string" ? parsed.value.challengeId : "";
    if (!challengeId || challengeId.length > 128) return jsonResponse({ error: "invalid_challenge" }, 400);
    try {
      const limited = await checkRateLimit(c.env.DB, `passkey-register:${identity.sub}`, 20, 600);
      if (limited !== null) return jsonResponse({ error: "rate_limited", retryAfter: limited }, 429);
      const existing = await listPasskeys(c.env.DB, identity.sub);
      if (existing.length >= 10) {
        return jsonResponse({ error: "passkey_limit", detail: "Remove an existing passkey before adding another." }, 409);
      }
      if (existing.length > 0) {
        const manage = readManageFields((name) => parsed.value[name]);
        if (!manage) {
          return jsonResponse(
            { error: "passkey_verification_required", detail: "Verify an existing passkey before adding another." },
            403,
          );
        }
        await verifyManagePasskey({
          db: c.env.DB,
          env: c.env,
          identity,
          challengeId: manage.challengeId,
          credentialId: manage.credentialId,
          credential: manage.credential,
        });
      }
      const passkey = await registerPasskey({
        db: c.env.DB,
        env: c.env,
        identity,
        challengeId,
        credential: parsed.value.credential,
        name: typeof parsed.value.name === "string" ? parsed.value.name : "",
      });
      try {
        await auditOrThrow(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "passkey.registered",
          targetType: "passkey",
          targetId: passkey.id,
          detail: { name: passkey.name, backedUp: Boolean(passkey.backed_up) },
        });
      } catch (auditError) {
        await c.env.DB.prepare("DELETE FROM user_passkeys WHERE id = ?").bind(passkey.id).run().catch(() => {});
        throw auditError;
      }
      return jsonResponse({ ok: true, id: passkey.id, name: passkey.name }, 201);
    } catch (error) {
      if (error instanceof WebAuthnError) return jsonResponse({ error: error.message }, 400);
      console.error("[passkeys] registration failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "passkey_registration_failed" }, 503);
    }
  });

  app.post("/account/passkeys/:id/delete", async (c) => {
    const passkeyId = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      if (!isFreshIdentity(identity)) {
        const { context, setCookie } = pageContext(c);
        return sendPage(
          reauthPage(
            context,
            "Your sign-in is older than 15 minutes. Re-authenticate to remove a passkey.",
            reauthUrlFor(c, "/account/passkeys"),
          ),
          setCookie,
          403,
        );
      }
      const limited = await checkRateLimit(c.env.DB, `passkey-manage:${identity.sub}`, 60, 600);
      if (limited !== null) {
        return errorPage(c, 429, "Too many attempts", "Too many passkey changes. Wait a few minutes and try again.");
      }
      const passkey = await c.env.DB.prepare("SELECT id FROM user_passkeys WHERE id = ? AND user_id = ?")
        .bind(passkeyId, identity.sub)
        .first<{ id: string }>();
      if (!passkey) return errorPage(c, 404, "Not found", "Passkey not found.");
      const manage = readManageFields((name) => form.get(name));
      if (!manage) {
        return errorPage(
          c,
          403,
          "Passkey verification required",
          "Verify an existing passkey before removing a passkey.",
        );
      }
      await verifyManagePasskey({
        db: c.env.DB,
        env: c.env,
        identity,
        challengeId: manage.challengeId,
        credentialId: manage.credentialId,
        credential: manage.credential,
      });
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "passkey.removed",
          targetType: "passkey",
          targetId: passkeyId,
          detail: {},
        }),
        c.env.DB.prepare("DELETE FROM user_passkeys WHERE id = ? AND user_id = ?").bind(passkeyId, identity.sub),
      ]);
      return c.redirect("/account/passkeys", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof WebAuthnError) return errorPage(c, 403, "Passkey verification failed", error.message);
      console.error("[passkeys] removal failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not remove the passkey.");
    }
  });

  // ── Account: sessions ────────────────────────────────────────────────────

  app.get("/account/sessions", async (c) => {
    const identity = c.get("identity");
    const result = await c.env.DB.prepare(
      `SELECT session_id, user_id, email, status, created_at, updated_at, expires_at, reason, items
       FROM sessions_index
       WHERE user_id = ? OR lower(email) = ?
       ORDER BY updated_at DESC LIMIT 100`,
    )
      .bind(identity.sub, identity.email.toLowerCase())
      .all<{
        session_id: string;
        user_id: string | null;
        email: string | null;
        status: string;
        created_at: number;
        updated_at: number;
        expires_at: number | null;
        reason: string;
        items: string;
      }>();
    const tokenResult = await c.env.DB.prepare(
      `SELECT id, user_id, label, created_at, last_used_at, expires_at, revoked_at
       FROM agent_tokens
       WHERE user_id = ?
       ORDER BY created_at DESC LIMIT 50`,
    )
      .bind(identity.sub)
      .all<AgentTokenRow>();
    const { context, setCookie } = pageContext(c);
    return sendPage(
      sessionsPage(context, {
        admin: false,
        sessions: result.results ?? [],
        agentTokens: tokenResult.results ?? [],
      }),
      setCookie,
    );
  });

  app.get("/account/login/:id", async (c) => {
    const id = c.req.param("id");
    if (!UUID_RE.test(id)) return errorPage(c, 404, "Not found", "That login request does not exist.");
    const row = await c.env.DB.prepare("SELECT * FROM agent_login_requests WHERE id = ?")
      .bind(id)
      .first<AgentLoginRow>();
    if (!row) return errorPage(c, 404, "Not found", "That login request does not exist or has expired.");
    const { context, setCookie } = pageContext(c);
    return sendPage(agentLoginPage(context, row), setCookie);
  });

  app.post("/account/login/:id", async (c) => {
    const id = c.req.param("id");
    const identity = c.get("identity");
    if (!UUID_RE.test(id)) return errorPage(c, 404, "Not found", "That login request does not exist.");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const row = await c.env.DB.prepare("SELECT * FROM agent_login_requests WHERE id = ?")
        .bind(id)
        .first<AgentLoginRow>();
      if (!row) return errorPage(c, 404, "Not found", "That login request does not exist.");
      const now = Date.now();
      if (row.status !== "pending" || now >= row.expires_at) {
        return errorPage(c, 409, "Expired", "That login request is no longer pending.");
      }
      const action = form.get("action");
      const { context, setCookie } = pageContext(c);
      if (action === "deny") {
        await c.env.DB.prepare("UPDATE agent_login_requests SET status = 'denied', user_id = ?, email = ? WHERE id = ? AND status = 'pending'")
          .bind(identity.sub, identity.email, id)
          .run();
        await auditBestEffort(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "agent_login.denied",
          targetType: "agent_login",
          targetId: id,
          detail: { label: row.label },
        });
        return sendPage(messagePage(context, "Login denied", "The agent login request was denied."), setCookie);
      }
      if (action !== "approve") return errorPage(c, 400, "Bad request", "Unknown action.");
      const deliveryExpiresAt = now + 120 * 1000;
      const updated = await c.env.DB.prepare(
        `UPDATE agent_login_requests
         SET status = 'approved', user_id = ?, email = ?, approved_at = ?, delivery_expires_at = ?
         WHERE id = ? AND status = 'pending'`,
      )
        .bind(identity.sub, identity.email, now, deliveryExpiresAt, id)
        .run();
      if (!updated.meta.changes) {
        return errorPage(c, 409, "Already handled", "That login request is no longer pending.");
      }
      await auditBestEffort(c.env.DB, {
        actorSub: identity.sub,
        actorEmail: identity.email,
        action: "agent_login.approved",
        targetType: "agent_login",
        targetId: id,
        detail: { label: row.label, ttlDays: row.ttl_days },
      });
      return sendPage(
        messagePage(
          context,
          "Agent authorized",
          `${row.label} can now list your permitted connections for ${row.ttl_days} days. You can revoke it anytime under Account → Your Sessions.`,
          "success",
        ),
        setCookie,
      );
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      return errorPage(c, 503, "Unavailable", "Could not process the agent login request.");
    }
  });

  app.post("/account/agent-tokens/:id/revoke", async (c) => {
    const tokenId = c.req.param("id");
    const identity = c.get("identity");
    try {
      if (!UUID_RE.test(tokenId)) return errorPage(c, 404, "Not found", "Agent token not found.");
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const existing = await c.env.DB.prepare("SELECT id, user_id, label FROM agent_tokens WHERE id = ?")
        .bind(tokenId)
        .first<{ id: string; user_id: string; label: string }>();
      if (!existing) return errorPage(c, 404, "Not found", "Agent token not found.");
      if (existing.user_id !== identity.sub) return errorPage(c, 403, "Forbidden", "That token belongs to another user.");
      await c.env.DB.prepare("UPDATE agent_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(Date.now(), tokenId)
        .run();
      await auditBestEffort(c.env.DB, {
        actorSub: identity.sub,
        actorEmail: identity.email,
        action: "agent_token.revoked",
        targetType: "agent_token",
        targetId: tokenId,
        detail: { label: existing.label },
      });
      return c.redirect("/account/sessions", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      return errorPage(c, 503, "Unavailable", "Could not revoke the agent token.");
    }
  });

  app.post("/account/sessions/:id/revoke", async (c) => {
    const sessionId = c.req.param("id");
    const identity = c.get("identity");
    try {
      if (!UUID_RE.test(sessionId)) return errorPage(c, 404, "Not found", "Session not found.");
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const session = await c.env.DB.prepare("SELECT user_id, email FROM sessions_index WHERE session_id = ?")
        .bind(sessionId)
        .first<{ user_id: string | null; email: string | null }>();
      if (!session) return errorPage(c, 404, "Not found", "Session not found.");
      if (
        session.user_id !== identity.sub &&
        (session.email ?? "").toLowerCase() !== identity.email.toLowerCase()
      ) {
        return errorPage(c, 403, "Forbidden", "That session belongs to another user.");
      }
      const stub = sessionStub(c.env, sessionId);
      await stub.revoke(identity.email);
      await auditOrThrow(c.env.DB, {
        actorSub: identity.sub,
        actorEmail: identity.email,
        action: "session.revoked_manual",
        targetType: "session",
        targetId: sessionId,
        requestId: sessionId,
        sessionId,
        detail: {},
      });
      return c.redirect("/account/sessions", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[sessions] account revoke failed", {
        sessionId,
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not revoke the session.");
    }
  });

  // ── Admin ────────────────────────────────────────────────────────────────

  app.get("/admin/sessions", async (c) => {
    const result = await c.env.DB.prepare(
      `SELECT session_id, user_id, email, status, created_at, updated_at, expires_at, reason, items
       FROM sessions_index ORDER BY updated_at DESC LIMIT 100`,
    ).all<{
      session_id: string;
      user_id: string | null;
      email: string | null;
      status: string;
      created_at: number;
      updated_at: number;
      expires_at: number | null;
      reason: string;
      items: string;
    }>();
    const { context, setCookie } = pageContext(c);
    return sendPage(sessionsPage(context, { admin: true, sessions: result.results ?? [] }), setCookie);
  });

  app.post("/admin/sessions/:id/revoke", async (c) => {
    const sessionId = c.req.param("id");
    const identity = c.get("identity");
    try {
      if (!UUID_RE.test(sessionId)) return errorPage(c, 404, "Not found", "Session not found.");
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const session = await c.env.DB.prepare("SELECT session_id FROM sessions_index WHERE session_id = ?")
        .bind(sessionId)
        .first<{ session_id: string }>();
      if (!session) return errorPage(c, 404, "Not found", "Session not found.");
      const stub = sessionStub(c.env, sessionId);
      await stub.revoke(identity.email);
      await auditOrThrow(c.env.DB, {
        actorSub: identity.sub,
        actorEmail: identity.email,
        action: "session.revoked_manual",
        targetType: "session",
        targetId: sessionId,
        requestId: sessionId,
        sessionId,
        detail: { by: "admin" },
      });
      return c.redirect("/admin/sessions", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[sessions] admin revoke failed", {
        sessionId,
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not revoke the session.");
    }
  });

  app.get("/admin", async (c) => {
    const connections = await c.env.DB.prepare(
      "SELECT id, name, description, service, kind, current_version, status FROM connections ORDER BY name COLLATE NOCASE",
    ).all<{
      id: string;
      name: string;
      description: string;
      service: string;
      kind: string;
      current_version: number;
      status: string;
    }>();
    const { context, setCookie } = pageContext(c);
    return sendPage(
      adminHomePage(context, {
        connections: (connections.results ?? []).map((row) => ({
          id: row.id,
          name: row.name,
          description: row.description,
          service: row.service,
          kind: row.kind,
          status: row.status,
          currentVersion: row.current_version,
        })),
        killSwitch: await isKillSwitchOn(c.env.DB),
        accessConfigured: isAccessConfigured(c.env),
      }),
      setCookie,
    );
  });

  const relayConnectionsData = async (db: D1Database) =>
    (await db
      .prepare("SELECT id, name, service, kind, status FROM connections ORDER BY name COLLATE NOCASE")
      .all<{ id: string; name: string; service: string; kind: string; status: string }>()).results ?? [];

  const relayPageData = async (db: D1Database) => {
    const assignments = await listRelayConnectionMap(db);
    return {
      relays: (await listRelays(db)).map((row) => ({
        id: row.id,
        name: row.name,
        url: row.url,
        status: row.status,
        createdAt: row.created_at,
        createdBy: row.created_by,
        lastUsedAt: row.last_used_at,
        revokedAt: row.revoked_at,
        connectionIds: assignments.get(row.id) ?? [],
      })),
      connections: await relayConnectionsData(db),
    };
  };

  app.get("/admin/relays", async (c) => {
    const { context, setCookie } = pageContext(c);
    return sendPage(relaysPage(context, await relayPageData(c.env.DB)), setCookie);
  });

  app.get("/admin/relays/:id", async (c) => {
    const relay = await getRelay(c.env.DB, c.req.param("id"));
    if (!relay) return errorPage(c, 404, "Not found", "Relay not found.");
    const assigned = await listRelayConnectionIds(c.env.DB, relay.id);
    const { context, setCookie } = pageContext(c);
    return sendPage(
      relayDetailPage(context, {
        relay: {
          id: relay.id,
          name: relay.name,
          url: relay.url,
          status: relay.status,
          createdAt: relay.created_at,
          createdBy: relay.created_by,
          lastUsedAt: relay.last_used_at,
          revokedAt: relay.revoked_at,
        },
        connections: await relayConnectionsData(c.env.DB),
        assignedConnectionIds: assigned,
        saved: c.req.query("saved") === "1",
      }),
      setCookie,
    );
  });

  app.post("/admin/relays", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const created = await createRelay(c.env.DB, identity, {
        name: form.get("name"),
        url: form.get("url"),
        connectionIds: form.getAll("connection"),
      });
      const { context, setCookie } = pageContext(c);
      return sendPage(
        relaysPage(context, {
          ...(await relayPageData(c.env.DB)),
          created: {
            id: created.id,
            name: created.name,
            url: created.url,
            token: created.token,
            rotated: false,
          },
        }),
        setCookie,
      );
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[relays] create failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not create the relay.");
    }
  });

  app.post("/admin/relays/:id", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const updated = await updateRelay(c.env.DB, identity, c.req.param("id"), {
        name: form.get("name"),
        url: form.get("url"),
        connectionIds: form.getAll("connection"),
      });
      return c.redirect(`/admin/relays/${encodeURIComponent(updated.id)}?saved=1`, 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[relays] update failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not update the relay.");
    }
  });

  app.post("/admin/relays/:id/rotate", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const rotated = await rotateRelay(c.env.DB, identity, c.req.param("id"));
      const { context, setCookie } = pageContext(c);
      return sendPage(
        relaysPage(context, {
          ...(await relayPageData(c.env.DB)),
          created: {
            id: rotated.id,
            name: rotated.name,
            url: rotated.url,
            token: rotated.token,
            rotated: true,
          },
        }),
        setCookie,
      );
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[relays] rotate failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not rotate the relay secret.");
    }
  });

  app.post("/admin/relays/:id/revoke", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      await revokeRelay(c.env.DB, identity, c.req.param("id"));
      return c.redirect("/admin/relays", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[relays] revoke failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not revoke the relay.");
    }
  });

  app.get("/admin/connections/new", async (c) => {
    const { context, setCookie } = pageContext(c);
    return sendPage(connectionFormPage(context, { mode: "create" }), setCookie);
  });

  app.get("/admin/connections/:id", async (c) => {
    const id = c.req.param("id");
    const connection = await c.env.DB.prepare(
      `SELECT c.*,
              (SELECT v.require_passkey FROM connection_versions v
               WHERE v.connection_id = c.id AND v.version = c.current_version) AS require_passkey
       FROM connections c WHERE c.id = ?`,
    )
      .bind(id)
      .first<{
        id: string;
        name: string;
        description: string;
        service: string;
        kind: string;
        status: string;
        current_version: number;
        require_passkey: number | null;
      }>();
    if (!connection) return errorPage(c, 404, "Not found", "Connection not found.");
    const versions = await c.env.DB.prepare(
      "SELECT version, status, created_at, created_by, envelope FROM connection_versions WHERE connection_id = ? ORDER BY version DESC",
    )
      .bind(id)
      .all<{ version: number; status: string; created_at: number; created_by: string; envelope: string }>();
    const permissions = await c.env.DB.prepare(
      `SELECT p.id, p.subject_type, p.subject_id, p.capability,
              CASE WHEN p.subject_type = 'group' THEN g.name ELSE u.email END AS subject_label
       FROM permissions p
       LEFT JOIN groups g ON p.subject_type = 'group' AND g.id = p.subject_id
       LEFT JOIN users u ON p.subject_type = 'user' AND u.id = p.subject_id
       WHERE p.connection_id = ?
       ORDER BY p.subject_type, subject_label COLLATE NOCASE, p.capability`,
    )
      .bind(id)
      .all<{ id: string; subject_type: string; subject_id: string; capability: string; subject_label: string | null }>();
    const relays = await listRelays(c.env.DB);
    const assignedRelayIds = await listConnectionRelayIds(c.env.DB, id);
    const { context, setCookie } = pageContext(c);
    return sendPage(
      connectionDetailPage(context, {
        connection: {
          id: connection.id,
          name: connection.name,
          description: connection.description,
          service: connection.service,
          kind: connection.kind,
          status: connection.status,
          currentVersion: connection.current_version,
          requirePasskey: Boolean(connection.require_passkey),
        },
        versions: (versions.results ?? []).map((row) => {
          let kid = "unknown";
          try {
            const envelope = JSON.parse(row.envelope) as { kid?: string };
            if (typeof envelope.kid === "string") kid = envelope.kid;
          } catch {
            // keep unknown
          }
          return {
            version: row.version,
            status: row.status,
            createdAt: row.created_at,
            createdBy: row.created_by,
            kid,
          };
        }),
        permissions: (permissions.results ?? []).map((row) => ({
          id: row.id,
          subject_type: row.subject_type,
          subject_id: row.subject_id,
          subject_label: row.subject_label ?? row.subject_id,
          capability: row.capability,
        })),
        relays: relays.map((row) => ({
          id: row.id,
          name: row.name,
          url: row.url,
          status: row.status,
        })),
        assignedRelayIds,
      }),
      setCookie,
    );
  });

  app.post("/admin/connections/:id/relays", async (c) => {
    const id = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      await updateConnectionRelays(c.env.DB, identity, id, form.getAll("relay"));
      return c.redirect(`/admin/connections/${encodeURIComponent(id)}`, 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[admin] update connection relays failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return errorPage(c, 503, "Unavailable", "Could not update relay access for the connection.");
    }
  });

  app.get("/admin/connections/:id/rotate", async (c) => {
    const id = c.req.param("id");
    const connection = await c.env.DB.prepare(
      "SELECT id, name, description, service, kind, current_version FROM connections WHERE id = ?",
    )
      .bind(id)
      .first<{ id: string; name: string; description: string; service: string; kind: string; current_version: number }>();
    if (!connection) return errorPage(c, 404, "Not found", "Connection not found.");
    const { context, setCookie } = pageContext(c);
    return sendPage(
      connectionFormPage(context, {
        mode: "rotate",
        connection: {
          id: connection.id,
          name: connection.name,
          description: connection.description,
          service: connection.service,
          kind: connection.kind,
          version: connection.current_version + 1,
        },
      }),
      setCookie,
    );
  });

  app.get("/admin/api/seal-key", async (c) => {
    try {
      return jsonResponse(await currentPublicKey(c.env));
    } catch (error) {
      console.error("[admin] public key unavailable", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "vault_key_not_configured" }, 503);
    }
  });

  app.post("/admin/connections", async (c) => {
    const request = c.req.raw;
    const url = requestUrl(request);
    try {
      verifyCsrf(request, url, null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    const parsed = await parseJsonSafe(request, 131_072);
    if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
    const identity = c.get("identity");
    try {
      const connection = await createConnection(c.env.DB, c.env, identity, parsed.value);
      return jsonResponse({ ok: true, connectionId: connection.id }, 201);
    } catch (error) {
      if (error instanceof RegistryError) return jsonResponse({ error: error.message }, error.status);
      console.error("[admin] create connection failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "could_not_create_connection" }, 503);
    }
  });

  app.post("/admin/connections/:id/versions", async (c) => {
    const id = c.req.param("id");
    if (!CONNECTION_ID_RE.test(id)) return jsonResponse({ error: "invalid_connection_id" }, 400);
    const request = c.req.raw;
    const url = requestUrl(request);
    try {
      verifyCsrf(request, url, null);
    } catch {
      return jsonResponse({ error: "forbidden" }, 403);
    }
    const parsed = await parseJsonSafe(request, 131_072);
    if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
    const identity = c.get("identity");
    try {
      const result = await rotateConnection(c.env.DB, c.env, identity, id, parsed.value);
      return jsonResponse({ ok: true, connectionId: id, version: result.version.version }, 201);
    } catch (error) {
      if (error instanceof RegistryError) return jsonResponse({ error: error.message }, error.status);
      console.error("[admin] rotate connection failed", {
        error: error instanceof Error ? error.message : "unknown",
      });
      return jsonResponse({ error: "could_not_rotate_connection" }, 503);
    }
  });

  app.post("/admin/connections/:id/revoke", async (c) => {
    const id = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      await revokeConnection(c.env.DB, identity, id);
      return c.redirect(`/admin/connections/${encodeURIComponent(id)}`, 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RegistryError) return errorPage(c, error.status, "Not found", error.message);
      console.error("[admin] revoke connection failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not revoke the connection.");
    }
  });

  app.post("/admin/connections/:id/versions/:version/revoke", async (c) => {
    const id = c.req.param("id");
    const version = Number(c.req.param("version"));
    if (!Number.isInteger(version) || version < 1) return errorPage(c, 400, "Bad request", "Invalid version.");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      await revokeVersion(c.env.DB, identity, id, version);
      return c.redirect(`/admin/connections/${encodeURIComponent(id)}`, 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RegistryError) return errorPage(c, error.status, "Not found", error.message);
      console.error("[admin] revoke version failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not revoke the connection version.");
    }
  });

  app.post("/admin/kill-switch", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const state = form.get("state") === "on" ? "1" : "0";
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "kill_switch.changed",
          targetType: "setting",
          targetId: "kill_switch",
          detail: { state: state === "1" ? "on" : "off" },
        }),
        c.env.DB.prepare(
          `INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('kill_switch', ?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
        ).bind(state, Date.now(), identity.email),
      ]);
      return c.redirect("/admin", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] kill switch failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not change the kill switch.");
    }
  });

  app.get("/admin/access", async (c) => {
    const db = c.env.DB;
    const usersResult = await db.prepare("SELECT id, email, name, status FROM users ORDER BY email COLLATE NOCASE").all<{
      id: string;
      email: string;
      name: string;
      status: string;
    }>();
    const groupsResult = await db.prepare("SELECT id, name, description FROM groups ORDER BY name COLLATE NOCASE").all<{
      id: string;
      name: string;
      description: string;
    }>();
    const membersResult = await db.prepare(
      `SELECT gm.group_id, gm.user_id, u.email FROM group_members gm JOIN users u ON u.id = gm.user_id`,
    ).all<{ group_id: string; user_id: string; email: string }>();
    const permissionsResult = await db.prepare(
      `SELECT p.id, p.subject_type, p.subject_id, p.connection_id, p.capability,
              CASE WHEN p.subject_type = 'group' THEN g.name ELSE u.email END AS subject_label
       FROM permissions p
       LEFT JOIN groups g ON p.subject_type = 'group' AND g.id = p.subject_id
       LEFT JOIN users u ON p.subject_type = 'user' AND u.id = p.subject_id
       ORDER BY p.created_at`,
    ).all<{
      id: string;
      subject_type: string;
      subject_id: string;
      connection_id: string;
      capability: string;
      subject_label: string | null;
    }>();
    const connectionsResult = await db.prepare(
      `SELECT c.id, c.name, c.kind, v.capabilities
       FROM connections c JOIN connection_versions v ON v.connection_id = c.id AND v.version = c.current_version
       WHERE c.status = 'active' AND v.status = 'active'
       ORDER BY c.name COLLATE NOCASE`,
    ).all<{ id: string; name: string; kind: string; capabilities: string }>();
    const passkeyCounts = await passkeyCountsByUser(db);
    const activeRelays = (await listRelays(db)).filter((relay) => relay.status === "active");

    const groups = (groupsResult.results ?? []).map((group) => ({
      id: group.id,
      name: group.name,
      description: group.description,
      members: (membersResult.results ?? [])
        .filter((member) => member.group_id === group.id)
        .map((member) => ({ id: member.user_id, email: member.email })),
    }));
    const users = (usersResult.results ?? []).map((user) => ({
      id: user.id,
      email: user.email,
      name: user.name,
      status: user.status,
      groups: groups.filter((group) => group.members.some((member) => member.id === user.id)).map((group) => group.name),
      effective: [] as string[],
      passkeyCount: passkeyCounts.get(user.id) ?? 0,
    }));
    for (const user of users) {
      const perms = await effectivePermissions(db, user.id);
      user.effective = [...perms].sort();
    }
    const { context, setCookie } = pageContext(c);
    return sendPage(
      accessPage(context, {
        users,
        groups,
        permissions: (permissionsResult.results ?? []).map((row) => ({
          id: row.id,
          subject_type: row.subject_type,
          subject_label: row.subject_label ?? row.subject_id,
          connection_id: row.connection_id,
          capability: row.capability,
        })),
        connections: (connectionsResult.results ?? []).map((row) => ({
          id: row.id,
          name: row.name,
          capabilities: connectionCapabilities(row.kind, row.capabilities),
        })),
        relays: activeRelays.map((row) => ({ id: row.id, name: row.name, url: row.url })),
      }),
      setCookie,
    );
  });

  app.post("/admin/groups", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const name = (form.get("name") ?? "").trim();
      const description = (form.get("description") ?? "").trim().slice(0, 200);
      if (!/^[A-Za-z0-9][A-Za-z0-9 _-]{1,60}$/.test(name)) {
        return errorPage(c, 400, "Bad request", "Group name must be 2-61 letters, digits, spaces, underscores, or hyphens.");
      }
      const id = crypto.randomUUID();
      try {
        await c.env.DB.batch([
          auditStatement(c.env.DB, {
            actorSub: identity.sub,
            actorEmail: identity.email,
            action: "group.created",
            targetType: "group",
            targetId: id,
            detail: { name },
          }),
          c.env.DB.prepare(
            "INSERT INTO groups (id, name, description, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
          ).bind(id, name, description, Date.now(), identity.email),
        ]);
      } catch {
        return errorPage(c, 409, "Conflict", "A group with that name already exists.");
      }
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] create group failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not create the group.");
    }
  });

  app.post("/admin/groups/:id/members", async (c) => {
    const groupId = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const email = (form.get("email") ?? "").trim().toLowerCase();
      const user = await c.env.DB.prepare("SELECT id, email FROM users WHERE email = ?").bind(email).first<{ id: string; email: string }>();
      const group = await c.env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(groupId).first();
      if (!group) return errorPage(c, 404, "Not found", "Group not found.");
      if (!user) return errorPage(c, 400, "User not found", "That person must sign in to the vault through Cloudflare Access once before being added to a group.");
      const membership = await c.env.DB.prepare("SELECT 1 AS ok FROM group_members WHERE group_id = ? AND user_id = ?")
        .bind(groupId, user.id)
        .first<{ ok: number }>();
      if (!membership) {
        await c.env.DB.batch([
          auditStatement(c.env.DB, {
            actorSub: identity.sub,
            actorEmail: identity.email,
            action: "group.member_added",
            targetType: "group",
            targetId: groupId,
            detail: { user: user.email },
          }),
          c.env.DB.prepare(
            "INSERT INTO group_members (group_id, user_id, added_by, added_at) VALUES (?, ?, ?, ?)",
          ).bind(groupId, user.id, identity.email, Date.now()),
        ]);
      }
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] add group member failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not add the group member.");
    }
  });

  app.post("/admin/groups/:id/members/:userId/remove", async (c) => {
    const groupId = c.req.param("id");
    const userId = c.req.param("userId");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const membership = await c.env.DB.prepare("SELECT 1 AS ok FROM group_members WHERE group_id = ? AND user_id = ?")
        .bind(groupId, userId)
        .first<{ ok: number }>();
      if (!membership) return errorPage(c, 404, "Not found", "Group member not found.");
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "group.member_removed",
          targetType: "group",
          targetId: groupId,
          detail: { userId },
        }),
        c.env.DB.prepare("DELETE FROM group_members WHERE group_id = ? AND user_id = ?").bind(groupId, userId),
      ]);
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] remove group member failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not remove the group member.");
    }
  });

  app.post("/admin/access", async (c) => {
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const subject = form.get("subject") ?? "";
      const resource = form.get("resource") ?? "";
      const subjectColon = subject.indexOf(":");
      const resourceColon = resource.indexOf(":");
      if (subjectColon < 0 || resourceColon < 0) return errorPage(c, 400, "Bad request", "Subject or resource was malformed.");
      const subjectType = subject.slice(0, subjectColon);
      const subjectId = subject.slice(subjectColon + 1);
      const connectionId = resource.slice(0, resourceColon);
      const capability = resource.slice(resourceColon + 1);
      if (subjectType !== "user" && subjectType !== "group") return errorPage(c, 400, "Bad request", "Invalid subject type.");
      if (!CONNECTION_ID_RE.test(connectionId) || !capability) return errorPage(c, 400, "Bad request", "Invalid resource.");
      const subjectRow =
        subjectType === "group"
          ? await c.env.DB.prepare("SELECT id FROM groups WHERE id = ?").bind(subjectId).first()
          : await c.env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(subjectId).first();
      if (!subjectRow) return errorPage(c, 404, "Not found", "The selected subject does not exist.");
      const active = await getActiveVersion(c.env.DB, connectionId);
      if (!active) return errorPage(c, 404, "Not found", "The selected connection is not active.");
      if (!connectionCapabilities(active.connection.kind, active.capabilities)[capability]) {
        return errorPage(c, 400, "Bad request", "That capability does not exist on the current connection version.");
      }
      const existingPermission = await c.env.DB.prepare(
        `SELECT id FROM permissions
         WHERE subject_type = ? AND subject_id = ? AND connection_id = ? AND capability = ?`,
      )
        .bind(subjectType, subjectId, connectionId, capability)
        .first<{ id: string }>();
      if (!existingPermission) {
        const permissionId = crypto.randomUUID();
        await c.env.DB.batch([
          auditStatement(c.env.DB, {
            actorSub: identity.sub,
            actorEmail: identity.email,
            action: "permission.granted",
            targetType: "permission",
            targetId: permissionId,
            detail: { subjectType, subjectId, connectionId, capability },
          }),
          c.env.DB.prepare(
            `INSERT INTO permissions (id, subject_type, subject_id, connection_id, capability, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ).bind(permissionId, subjectType, subjectId, connectionId, capability, identity.email, Date.now()),
        ]);
      }
      const relayIds = form.getAll("relay");
      if (relayIds.length > 0) {
        await grantConnectionRelays(c.env.DB, identity, connectionId, relayIds);
      }
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      if (error instanceof RelayError) return errorPage(c, error.status, "Relay error", error.message);
      console.error("[admin] grant permission failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not grant the permission.");
    }
  });

  app.post("/admin/access/:permissionId/delete", async (c) => {
    const permissionId = c.req.param("permissionId");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const existing = await c.env.DB.prepare("SELECT id FROM permissions WHERE id = ?")
        .bind(permissionId)
        .first<{ id: string }>();
      if (!existing) return errorPage(c, 404, "Not found", "Permission not found.");
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "permission.revoked",
          targetType: "permission",
          targetId: permissionId,
          detail: {},
        }),
        c.env.DB.prepare("DELETE FROM permissions WHERE id = ?").bind(permissionId),
      ]);
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] revoke permission failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not remove the permission.");
    }
  });

  app.post("/admin/users/:id/status", async (c) => {
    const userId = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const status = form.get("status") === "suspended" ? "suspended" : "active";
      if (userId === identity.sub && status === "suspended") {
        return errorPage(c, 400, "Bad request", "You cannot suspend your own account.");
      }
      const user = await c.env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
      if (!user) return errorPage(c, 404, "Not found", "User not found.");
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "user.status_changed",
          targetType: "user",
          targetId: userId,
          detail: { status },
        }),
        c.env.DB.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, userId),
      ]);
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] user status failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not change the user's status.");
    }
  });

  app.post("/admin/users/:id/passkeys/reset", async (c) => {
    const userId = c.req.param("id");
    const identity = c.get("identity");
    try {
      const form = await readForm(c.req.raw);
      if (!form) return errorPage(c, 413, "Too large", "The form submission was too large.");
      verifyCsrf(c.req.raw, requestUrl(c.req.raw), form.get("csrf"));
      const user = await c.env.DB.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
      if (!user) return errorPage(c, 404, "Not found", "User not found.");
      await c.env.DB.batch([
        auditStatement(c.env.DB, {
          actorSub: identity.sub,
          actorEmail: identity.email,
          action: "user.passkeys_reset",
          targetType: "user",
          targetId: userId,
          detail: {},
        }),
        c.env.DB.prepare("DELETE FROM user_passkeys WHERE user_id = ?").bind(userId),
      ]);
      return c.redirect("/admin/access", 303);
    } catch (error) {
      if (error instanceof CsrfError) return errorPage(c, 403, "Forbidden", "Request origin or CSRF token did not match.");
      console.error("[admin] reset passkeys failed", { error: error instanceof Error ? error.message : "unknown" });
      return errorPage(c, 503, "Unavailable", "Could not reset the user's passkeys.");
    }
  });

  app.get("/admin/audit", async (c) => {
    const events = await c.env.DB.prepare(
      "SELECT at, actor_email, action, target_type, target_id, request_id, detail FROM audit_events ORDER BY at DESC LIMIT 100",
    ).all<{
      at: number;
      actor_email: string;
      action: string;
      target_type: string | null;
      target_id: string | null;
      request_id: string | null;
      detail: string;
    }>();
    const { context, setCookie } = pageContext(c);
    return sendPage(auditPage(context, events.results ?? []), setCookie);
  });

  app.notFound(async (c) => jsonResponse({ error: "not_found" }, 404));

  app.onError((error, c) => {
    console.error("[vault] unhandled error", {
      path: new URL(c.req.url).pathname,
      error: error instanceof Error ? error.message : "unknown",
    });
    return c.get("identity")
      ? errorPage(c, 503, "Unavailable", "The vault hit an unexpected error. Nothing was changed.")
      : jsonResponse({ error: "internal_error" }, 500);
  });

  return app;
}

// Helper module marker kept small: shared JSON body reader plus re-exports.
export { catalogEntry, clientIp };
