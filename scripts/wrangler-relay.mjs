#!/usr/bin/env node
/**
 * Run Wrangler through Claimcheck's relay (including static asset uploads).
 *
 * Usage:
 *   VAULT_SESSION="vs_..." node scripts/wrangler-relay.mjs deploy -c wrangler.jsonc
 *
 * Required env:
 *   VAULT_SESSION         one-time vs_... session granting write access to the Cloudflare API
 *   VAULT_RELAY_URL       relay origin, e.g. https://relay.claimcheck.example.com
 *   VAULT_CONNECTION      connection id for a Cloudflare account with Workers deploy access
 *   CLOUDFLARE_ACCOUNT_ID target Cloudflare account id
 */
import http from "node:http";
import { spawn } from "node:child_process";

const token = (process.env.VAULT_SESSION ?? "").trim();
if (!token.startsWith("vs_")) {
  console.error("Set VAULT_SESSION=vs_... before running scripts/wrangler-relay.mjs");
  process.exit(1);
}

const relayBase = (process.env.VAULT_RELAY_URL ?? "").trim().replace(/\/+$/, "");
const connection = (process.env.VAULT_CONNECTION ?? "").trim();
const accountId = (process.env.CLOUDFLARE_ACCOUNT_ID ?? "").trim();
if (!relayBase || !connection || !accountId) {
  console.error(
    "Set VAULT_RELAY_URL, VAULT_CONNECTION, CLOUDFLARE_ACCOUNT_ID, and VAULT_SESSION=vs_... before running scripts/wrangler-relay.mjs",
  );
  process.exit(1);
}
const wranglerArgs = process.argv.slice(2);

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length ? Buffer.concat(chunks) : undefined;
    const rawUrl = req.url || "/";
    const stripped = rawUrl.startsWith("/client/v4") ? rawUrl.slice("/client/v4".length) || "/" : rawUrl;
    const isAssetUpload = stripped.includes("/workers/assets/upload");
    const target = `${relayBase}/v1/http/${encodeURIComponent(connection)}${stripped}`;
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
      if (!["content-encoding", "transfer-encoding", "connection"].includes(k.toLowerCase())) {
        outHeaders[k] = v;
      }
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
    CLOUDFLARE_API_BASE_URL: `http://127.0.0.1:${port}/client/v4`,
    CLOUDFLARE_API_TOKEN: token,
    CLOUDFLARE_ACCOUNT_ID: accountId,
    WRANGLER_HIDE_BANNER: "true",
  },
});

child.on("exit", (code, signal) => {
  server.close();
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 1);
});
