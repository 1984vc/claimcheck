import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "./env";
import type { AuthorizeInput, AuthorizeResult } from "./shared/types";
import { createVaultApp } from "./vault/app";
import { authorizeRequest } from "./vault/service";
import { handleProxyRequest } from "./proxy";
import { VaultSession } from "./session";

const vaultApp = createVaultApp();

function roleOf(env: Env): "vault" | "proxy" | "combined" {
  const role = env.VAULT_ROLE;
  if (role === "vault" || role === "proxy" || role === "combined") return role;
  return "combined";
}

function configuredHost(explicit: string | undefined, url: string | undefined): string | null {
  if (explicit?.trim()) return explicit.trim().toLowerCase();
  if (url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  return null;
}

function proxyHost(env: Env): string | null {
  return configuredHost(env.PROXY_PUBLIC_HOST, env.PROXY_PUBLIC_URL);
}

function vaultHost(env: Env): string | null {
  return configuredHost(env.VAULT_PUBLIC_HOST, env.VAULT_PUBLIC_URL);
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const role = roleOf(env);
    if (role === "proxy") return handleProxyRequest(request, env);

    if (role === "combined") {
      const url = new URL(request.url);
      const host = url.hostname.toLowerCase();
      const proxy = proxyHost(env);
      const vault = vaultHost(env);
      const isProxyPath = url.pathname.startsWith("/v1/http/") || url.pathname.startsWith("/v1/sql/");
      if (proxy) {
        // Keep the credential data plane on its own host when one is configured.
        // Never serve proxied third-party responses from the admin/WebAuthn origin.
        if (host === proxy && host !== vault) return handleProxyRequest(request, env);
      } else if (isProxyPath && host !== vault) {
        return handleProxyRequest(request, env);
      }
    }
    return vaultApp.fetch(request, env, ctx);
  },
};

/**
 * Private credential-release RPC. Only a service-binding caller (the proxy
 * Worker in a split deployment) can reach this; it is never mounted on the
 * public vault fetch handler.
 */
export class VaultRpc extends WorkerEntrypoint<Env> {
  async authorize(input: AuthorizeInput): Promise<AuthorizeResult> {
    return authorizeRequest(this.env, input);
  }
}

export { VaultSession };
