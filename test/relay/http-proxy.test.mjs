import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { startMockPostgres, startMockVault, startRelay } from "./helpers.mjs";

const SESSION_TOKEN = "vs_11111111-2222-3333-4444-555555555555.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async function listen(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server.address().port;
}

test("Go relay serves health, HTTP proxy filtering, body limits, and redirect refusal", async (t) => {
  const upstream = http.createServer(async (req, res) => {
    if (req.url?.startsWith("/redirect")) {
      res.statusCode = 302;
      res.setHeader("Location", "/other");
      res.end();
      return;
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    res.statusCode = 200;
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Set-Cookie", "leak=1; Path=/");
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Strict-Transport-Security", "max-age=60");
    res.setHeader("X-Upstream", "ok");
    res.end(
      JSON.stringify({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      }),
    );
  });
  const upstreamPort = await listen(upstream);
  const vault = await startMockVault((input) => {
    if (input.sessionToken !== SESSION_TOKEN) return { allow: false, reason: "invalid_session" };
    if (input.connection !== "demo") return { allow: false, reason: "not_granted" };
    const path = input.rawPath === "/redirect" ? "/redirect" : "/hello";
    return {
      allow: true,
      plan: {
        kind: "http",
        connectionId: "demo",
        url: `http://127.0.0.1:${upstreamPort}${path}?x=1`,
        method: input.method,
        headers: { Authorization: "Bearer injected-secret" },
        allowedRequestHeaders: ["Accept", "Content-Type", "User-Agent"],
        maxBodyBytes: 64,
        timeoutMs: 5000,
      },
    };
  });
  const relay = await startRelay({ vaultUrl: vault.url });
  t.after(async () => {
    await relay.stop();
    await vault.close();
    await new Promise((resolve) => upstream.close(resolve));
  });

  const health = await fetch(`${relay.httpUrl}/health`);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), {
    ok: true,
    service: "claimcheck",
    role: "proxy",
  });

  for (const path of ["/", "/llms.txt"]) {
    const root = await fetch(`${relay.httpUrl}${path}`, { redirect: "manual" });
    assert.equal(root.status, 200);
    assert.equal(root.headers.get("location"), null);
    const text = await root.text();
    assert.match(text, /CLAIMCHECK RELAY/);
    assert.doesNotMatch(text, new RegExp(vault.url.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.doesNotMatch(text, /grant\.1984vc\.com/i);
  }
  assert.doesNotMatch(await (await fetch(`${relay.httpUrl}/health`)).text(), /grant\.1984vc\.com/i);

  const probe = await fetch(`${relay.httpUrl}/v1/pg/probe`);
  assert.equal(probe.status, 501);
  assert.equal((await probe.json()).error, "tunnel_unsupported_on_worker");

  const missing = await fetch(`${relay.httpUrl}/v1/http/demo/anything`);
  assert.equal(missing.status, 401);
  assert.equal((await missing.json()).error, "denied");

  const allowed = await fetch(`${relay.httpUrl}/v1/http/demo/anything`, {
    headers: {
      "X-Vault-Session": SESSION_TOKEN,
      Accept: "application/json",
      Authorization: "Bearer must-not-forward",
      "X-Http-Method-Override": "DELETE",
      Cookie: "session=must-not-forward",
    },
  });
  assert.equal(allowed.status, 200);
  const body = await allowed.json();
  assert.equal(body.method, "GET");
  assert.equal(body.url, "/hello?x=1");
  assert.equal(body.headers.authorization, "Bearer injected-secret");
  assert.equal(body.headers["x-http-method-override"], undefined);
  assert.equal(body.headers.cookie, undefined);
  assert.equal(allowed.headers.get("set-cookie"), null);
  assert.equal(allowed.headers.get("access-control-allow-origin"), null);
  assert.equal(allowed.headers.get("strict-transport-security"), null);
  assert.equal(allowed.headers.get("cache-control"), "no-store");
  assert.equal(allowed.headers.get("x-content-type-options"), "nosniff");
  assert.equal(allowed.headers.get("x-upstream"), "ok");

  const tooLarge = await fetch(`${relay.httpUrl}/v1/http/demo/anything`, {
    method: "POST",
    headers: { "X-Vault-Session": SESSION_TOKEN, "Content-Type": "text/plain" },
    body: "x".repeat(100),
  });
  assert.equal(tooLarge.status, 413);
  assert.equal((await tooLarge.json()).reason, "request_body_too_large");

  const redirect = await fetch(`${relay.httpUrl}/v1/http/demo/redirect`, {
    headers: { "X-Vault-Session": SESSION_TOKEN },
    redirect: "manual",
  });
  assert.equal(redirect.status, 302);
  assert.equal(redirect.headers.get("location"), "/other");

  const logs = relay.stdout.join("") + relay.stderr.join("");
  assert.ok(!logs.includes(SESSION_TOKEN));
  assert.ok(!logs.includes("injected-secret"));
});

test("Go relay SQL endpoint preserves request validation and executes simple queries", async (t) => {
  const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
  const vault = await startMockVault((input) => {
    if (input.mode !== "sql") return { allow: false, reason: "invalid_request" };
    return {
      allow: true,
      plan: {
        kind: "postgres",
        connectionId: input.connection,
        host: "127.0.0.1",
        port: pgServer.port,
        database: "postgres",
        user: "app_user",
        password: "db-password-secret",
        sslMode: "disable",
        maxBodyBytes: 65536,
        timeoutMs: 15000,
        expiresAt: Date.now() + 60_000,
      },
    };
  });
  const relay = await startRelay({ vaultUrl: vault.url });
  t.after(async () => {
    await relay.stop();
    await vault.close();
    await pgServer.close();
  });

  const query = (body) =>
    fetch(`${relay.httpUrl}/v1/sql/app-db/query`, {
      method: "POST",
      headers: { "X-Vault-Session": SESSION_TOKEN, "Content-Type": "application/json" },
      body,
    });

  const selected = await query(JSON.stringify({ sql: "SELECT 1" }));
  assert.equal(selected.status, 200);
  const result = await selected.json();
  assert.equal(result.results.length, 1);
  assert.deepEqual(result.results[0].columns, ["?column?"]);
  assert.equal(Number(Object.values(result.results[0].rows[0])[0]), 1);
  assert.equal(result.results[0].rowCount, 1);
  assert.equal(result.results[0].truncated, false);
  assert.equal(result.results[0].command, "SELECT");

  const identity = await query(JSON.stringify({ sql: "SELECT current_user, current_database()" }));
  assert.equal(identity.status, 200);
  const identityResult = await identity.json();
  assert.equal(identityResult.results[0].rows[0].current_user, "app_user");
  assert.equal(identityResult.results[0].rows[0].current_database, "postgres");

  const badJson = await query("not json");
  assert.equal(badJson.status, 400);
  assert.equal((await badJson.json()).error, "invalid_json");

  const badColumns = await query(JSON.stringify({ statements: [] }));
  assert.equal(badColumns.status, 400);
  assert.equal((await badColumns.json()).error, "invalid_sql");

  const wrongKind = await fetch(`${relay.httpUrl}/v1/sql/app-db/query`, {
    method: "GET",
    headers: { "X-Vault-Session": SESSION_TOKEN },
  });
  assert.equal(wrongKind.status, 405);
});
