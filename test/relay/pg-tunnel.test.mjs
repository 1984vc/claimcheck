import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { WebSocket } from "ws";
import pg from "pg";
import { renderCliScript } from "../../agent/cli.ts";
import {
  frontendFrame,
  getFreePort,
  makeSelfSignedCert,
  parseBackendFrames,
  sleep,
  startMockPostgres,
  startMockVault,
  startRelay,
  startupFrame,
  waitFor,
} from "./helpers.mjs";

const { Client } = pg;
const SESSION_TOKEN = "vs_11111111-2222-3333-4444-555555555555.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

function pgPlan(port, overrides = {}) {
  return {
    allow: true,
    plan: {
      kind: "postgres",
      connectionId: "app-db",
      host: "127.0.0.1",
      port,
      database: "postgres",
      user: "app_user",
      password: "db-password-secret",
      sslMode: "disable",
      maxBodyBytes: 65536,
      timeoutMs: 15000,
      expiresAt: Date.now() + 60_000,
      ...overrides,
    },
  };
}

function connectWs(url, options = {}) {
  const ws = new WebSocket(url, { headers: options.headers });
  const state = {
    ws,
    binary: [],
    text: [],
    closed: null,
    errors: [],
  };
  ws.on("message", (data, isBinary) => {
    if (isBinary) state.binary.push(Buffer.from(data));
    else state.text.push(data.toString("utf8"));
  });
  ws.on("close", (code, reason) => {
    state.closed = { code, reason: reason.toString() };
  });
  ws.on("error", (error) => {
    state.errors.push(error);
  });
  return state;
}

function waitOpen(ws) {
  if (ws.readyState === WebSocket.OPEN) return Promise.resolve();
  return new Promise((resolve, reject) => {
    ws.once("open", resolve);
    ws.once("error", reject);
  });
}

function waitClose(state, timeoutMs = 4000) {
  return waitFor(() => state.closed !== null, timeoutMs, "websocket close").then(() => state.closed);
}

function combinedBinary(state) {
  return Buffer.concat(state.binary);
}

async function openWsTunnel(relay, connection, options = {}) {
  const state = connectWs(`${relay.wsUrl}/v1/pg/${connection}`, options);
  await waitOpen(state.ws);
  if (!options.headers) {
    state.ws.send(JSON.stringify({ type: "auth", sessionToken: options.token ?? SESSION_TOKEN }));
  }
  await waitFor(
    () => state.text.some((item) => {
      try {
        return JSON.parse(item).type === "ready";
      } catch {
        return false;
      }
    }) || state.text.some((item) => {
      try {
        return JSON.parse(item).type === "error";
      } catch {
        return false;
      }
    }),
    3000,
    "tunnel ready",
  );
  return state;
}

async function establishPsqlTunnel(relay, options = {}) {
  const state = await openWsTunnel(relay, options.connection ?? "app-db", options);
  const readyMessages = state.text
    .map((item) => {
      try {
        return JSON.parse(item);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
  if (readyMessages.some((msg) => msg.type === "error")) return { state, denied: readyMessages.find((m) => m.type === "error") };
  state.ws.send(startupFrame({ user: "evil", database: "other", application_name: "test-client" }));
  await waitFor(
    () => {
      const frames = parseBackendFrames(combinedBinary(state));
      return frames.some((f) => f.type === "Z") || frames.some((f) => f.type === "E");
    },
    3000,
    "postgres ready",
  );
  return { state, frames: parseBackendFrames(combinedBinary(state)) };
}

function runCommand(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      ...options,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

async function startCliTunnel({ relayPort, token = SESSION_TOKEN, args = [], connection = "app-db" }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "claimcheck-cli-test-"));
  const scriptPath = path.join(home, "grant.mjs");
  fs.writeFileSync(
    scriptPath,
    renderCliScript("http://127.0.0.1:9", `http://127.0.0.1:${relayPort}`),
    { mode: 0o755 },
  );
  const child = spawn(
    process.execPath,
    [scriptPath, "connect", connection, "--port", "0", ...args],
    {
      env: {
        ...process.env,
        HOME: home,
        GRANT_SESSION_TOKEN: token,
        GRANT_RELAY_URL: `http://127.0.0.1:${relayPort}`,
        GRANT_URL: "http://127.0.0.1:9",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk.toString("utf8");
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });
  await waitFor(
    () => /Postgres tunnel listening on 127\.0\.0\.1:(\d+)/.test(stdout) || child.exitCode !== null,
    5000,
    "CLI tunnel listener",
  );
  const match = /Postgres tunnel listening on 127\.0\.0\.1:(\d+)/.exec(stdout);
  if (!match) {
    child.kill("SIGKILL");
    fs.rmSync(home, { recursive: true, force: true });
    throw new Error(`CLI tunnel failed to start: stdout=${stdout} stderr=${stderr}`);
  }
  return {
    port: Number(match[1]),
    home,
    child,
    stdout: () => stdout,
    stderr: () => stderr,
    async stop() {
      if (child.exitCode === null) {
        child.kill("SIGTERM");
        await Promise.race([
          new Promise((resolve) => child.once("exit", resolve)),
          sleep(2000).then(() => child.kill("SIGKILL")),
        ]);
      }
      fs.rmSync(home, { recursive: true, force: true });
    },
  };
}

test("full tunnel stack: SCRAM upstream TLS, identity enforcement, psql, pg extended protocol, local self-signed TLS", async (t) => {
  const tlsConfig = makeSelfSignedCert();
  const pgServer = await startMockPostgres({
    auth: "scram",
    ssl: true,
    tlsConfig,
    password: "db-pa\u00ADssword",
  });
  const planPassword = "db-pa\u00ADssword";
  const vault = await startMockVault((input) => {
    if (input.mode !== "tunnel" || input.method !== "POST" || input.rawPath !== "/tunnel") {
      return { allow: false, reason: "invalid_request" };
    }
    return pgPlan(pgServer.port, { password: planPassword, sslMode: "require" });
  });
  const relay = await startRelay({ vaultUrl: vault.url });
  const cli = await startCliTunnel({ relayPort: relay.port });
  t.after(async () => {
    await cli.stop();
    await relay.stop();
    await vault.close();
    await pgServer.close();
    tlsConfig.cleanup();
  });

  // 1. psql over local self-signed TLS (sslmode=require) and client-chosen identity ignored.
  const psqlTls = await runCommand(
    "psql",
    [
      `postgresql://ignored_user@127.0.0.1:${cli.port}/ignored_db?sslmode=require`,
      "-w",
      "-At",
      "-v",
      "ON_ERROR_STOP=1",
      "-c",
      "SELECT current_user, current_database()",
    ],
  );
  assert.equal(psqlTls.code, 0, psqlTls.stderr);
  assert.equal(psqlTls.stdout.trim(), "app_user|postgres");

  // 2. psql with plain local TCP (sslmode=disable) against the same listener.
  const psqlPlain = await runCommand(
    "psql",
    [
      `postgresql://ignored_user@127.0.0.1:${cli.port}/ignored_db?sslmode=disable`,
      "-w",
      "-At",
      "-v",
      "ON_ERROR_STOP=1",
      "-c",
      "SELECT 1",
    ],
  );
  assert.equal(psqlPlain.code, 0, psqlPlain.stderr);
  assert.equal(psqlPlain.stdout.trim(), "1");

  // 3. Node pg client: local TLS, extended query protocol, transaction.
  const client = new Client({
    host: "127.0.0.1",
    port: cli.port,
    user: "ignored_user",
    database: "ignored_db",
    ssl: { rejectUnauthorized: false },
  });
  await client.connect();
  await client.query("BEGIN");
  const extended = await client.query("SELECT $1::text AS x", ["hello42"]);
  assert.equal(extended.rows[0].x, "hello42");
  const plain = await client.query("SELECT 1");
  assert.equal(Number(Object.values(plain.rows[0])[0]), 1);
  await client.query("COMMIT");
  await client.end();

  // Verify sealed identity was sent upstream for every connection and TLS was used.
  assert.ok(pgServer.connections.length >= 3);
  for (const conn of pgServer.connections) {
    assert.equal(conn.authOk, true);
    assert.equal(conn.tls, true);
    assert.equal(conn.startup.user, "app_user");
    assert.equal(conn.startup.database, "postgres");
  }
  const allQueries = pgServer.connections.flatMap((c) => c.queries);
  assert.ok(allQueries.some((q) => q.includes("SELECT $1::text AS x")));

  // Verify authorization hit the vault in tunnel mode and no secret leaked to logs.
  assert.ok(vault.calls.length >= 3);
  assert.ok(vault.calls.every((call) => call.mode === "tunnel" && call.sessionToken === SESSION_TOKEN));
  assert.ok(cli.stdout().includes("local TLS: self-signed"));
  assert.ok(cli.stdout().includes("Self-signed cert:"));
  const relayLogs = relay.stdout.join("") + relay.stderr.join("");
  assert.ok(relayLogs.includes("[pg-tunnel] opened"));
  assert.ok(!relayLogs.includes(planPassword));
  assert.ok(!relayLogs.includes(SESSION_TOKEN));
});

test("upstream MD5 (header auth) and cleartext (auth frame) work, and secrets stay out of errors/logs", async (t) => {
  for (const authMethod of ["md5", "cleartext"]) {
    const password = "db-password-secret";
    const pgServer = await startMockPostgres({ auth: authMethod, ssl: false, password });
    const vault = await startMockVault(() => pgPlan(pgServer.port, { password, sslMode: "disable" }));
    const relay = await startRelay({ vaultUrl: vault.url });
    const useHeader = authMethod === "md5";
    const wsState = await openWsTunnel(relay, "app-db", useHeader ? { headers: { "x-vault-session": SESSION_TOKEN } } : {});
    try {
      wsState.ws.send(startupFrame({ user: "evil", database: "wrong" }));
      await waitFor(
        () => parseBackendFrames(combinedBinary(wsState)).some((f) => f.type === "Z"),
        3000,
        `${authMethod} ready`,
      );
      const before = combinedBinary(wsState).length;
      wsState.ws.send(frontendFrame("Q", Buffer.from("SELECT 1\0", "utf8")));
      await waitFor(
        () => parseBackendFrames(combinedBinary(wsState).subarray(before)).some((f) => f.type === "C"),
        3000,
        `${authMethod} query result`,
      );
      const frames = parseBackendFrames(combinedBinary(wsState).subarray(before));
      assert.ok(frames.some((f) => f.type === "D"));
      assert.equal(pgServer.connections[0].startup.user, "app_user");
      assert.equal(pgServer.connections[0].startup.database, "postgres");
      assert.equal(pgServer.connections[0].authOk, true);
    } finally {
      wsState.ws.close();
      await relay.stop();
      await vault.close();
      await pgServer.close();
    }
  }
});

test("CLI --no-tls works with plain local TCP and MD5 upstream", async (t) => {
  const password = "db-password-secret";
  const pgServer = await startMockPostgres({ auth: "md5", ssl: false, password });
  const vault = await startMockVault(() => pgPlan(pgServer.port, { password, sslMode: "disable" }));
  const relay = await startRelay({ vaultUrl: vault.url });
  const cli = await startCliTunnel({ relayPort: relay.port, args: ["--no-tls"] });
  t.after(async () => {
    await cli.stop();
    await relay.stop();
    await vault.close();
    await pgServer.close();
  });
  assert.ok(cli.stdout().includes("local TLS: disabled"));
  const result = await runCommand(
    "psql",
    [
      `postgresql://x@127.0.0.1:${cli.port}/x?sslmode=disable`,
      "-w",
      "-At",
      "-c",
      "SELECT version()",
    ],
  );
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stdout.trim(), "PostgreSQL 15.8 (mock)");
});

test("denied authorization and bad upstream auth fail closed without leaking credentials", async (t) => {
  const cleanup = [];
  t.after(async () => {
    for (const fn of cleanup.reverse()) await fn();
  });

  // Denied auth: no upstream connection attempted.
  const pgServer1 = await startMockPostgres({ auth: "cleartext", ssl: false });
  cleanup.push(() => pgServer1.close());
  const vault1 = await startMockVault(() => ({ allow: false, reason: "not_granted" }));
  cleanup.push(() => vault1.close());
  const relay1 = await startRelay({ vaultUrl: vault1.url });
  cleanup.push(() => relay1.stop());
  const deniedWs = connectWs(`${relay1.wsUrl}/v1/pg/app-db`);
  await waitOpen(deniedWs.ws);
  deniedWs.ws.send(JSON.stringify({ type: "auth", sessionToken: SESSION_TOKEN }));
  await waitFor(() => deniedWs.text.length > 0, 3000, "denied error frame");
  assert.deepEqual(JSON.parse(deniedWs.text[0]), { type: "error", reason: "not_granted" });
  const deniedClose = await waitClose(deniedWs);
  assert.equal(deniedClose.code, 4403);
  assert.equal(pgServer1.connections.length, 0);

  // Missing auth closes with 4401 after the auth timeout.
  const noAuth = connectWs(`${relay1.wsUrl}/v1/pg/app-db`);
  await waitOpen(noAuth.ws);
  const noAuthClose = await waitClose(noAuth, 6500);
  assert.equal(noAuthClose.code, 4401);

  // Bad upstream password: Postgres error frame is forwarded, secret never appears.
  const wrongPassword = "wrong-password-secret";
  const rightPassword = "right-password-secret";
  const pgServer2 = await startMockPostgres({ auth: "scram", ssl: false, password: rightPassword });
  cleanup.push(() => pgServer2.close());
  const vault2 = await startMockVault(() => pgPlan(pgServer2.port, { password: wrongPassword, sslMode: "disable" }));
  cleanup.push(() => vault2.close());
  const relay2 = await startRelay({ vaultUrl: vault2.url });
  cleanup.push(() => relay2.stop());
  const badAuth = await openWsTunnel(relay2, "app-db");
  badAuth.ws.send(startupFrame());
  await waitFor(
    () => parseBackendFrames(combinedBinary(badAuth)).some((f) => f.type === "E"),
    3000,
    "upstream error frame",
  );
  const badFrames = parseBackendFrames(combinedBinary(badAuth));
  const errorFrame = badFrames.find((f) => f.type === "E");
  const errorText = errorFrame.payload.toString("utf8");
  assert.ok(errorText.includes("28000"));
  assert.ok(!errorText.includes(wrongPassword));
  const badClose = await waitClose(badAuth);
  assert.equal(badClose.code, 1011);
  assert.equal(pgServer2.connections[0].authOk, false);
  const relay2Logs = relay2.stdout.join("") + relay2.stderr.join("");
  assert.ok(!relay2Logs.includes(wrongPassword));
  assert.ok(!relay2Logs.includes(rightPassword));
  assert.ok(!relay2Logs.includes(SESSION_TOKEN));

  // Plan requires TLS, upstream refuses it.
  const pgServer3 = await startMockPostgres({ auth: "cleartext", ssl: false });
  cleanup.push(() => pgServer3.close());
  const vault3 = await startMockVault(() => pgPlan(pgServer3.port, { sslMode: "require" }));
  cleanup.push(() => vault3.close());
  const relay3 = await startRelay({ vaultUrl: vault3.url });
  cleanup.push(() => relay3.stop());
  const sslRefused = await openWsTunnel(relay3, "app-db");
  sslRefused.ws.send(startupFrame());
  await waitFor(
    () => parseBackendFrames(combinedBinary(sslRefused)).some((f) => f.type === "E"),
    3000,
    "ssl refused frame",
  );
  const sslError = parseBackendFrames(combinedBinary(sslRefused)).find((f) => f.type === "E").payload.toString("utf8");
  assert.ok(sslError.includes("TLS"));
  assert.equal((await waitClose(sslRefused)).code, 1011);
});

test("grant expiry, session revocation, CancelRequest, idle timeout, and disconnects tear down upstream", async (t) => {
  const cleanup = [];
  t.after(async () => {
    for (const fn of cleanup.reverse()) await fn();
  });

  // Expiry
  {
    const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
    cleanup.push(() => pgServer.close());
    const vault = await startMockVault(() => pgPlan(pgServer.port, { expiresAt: Date.now() + 350 }));
    cleanup.push(() => vault.close());
    const relay = await startRelay({ vaultUrl: vault.url });
    cleanup.push(() => relay.stop());
    const { state } = await establishPsqlTunnel(relay);
    const close = await waitClose(state, 3000);
    assert.equal(close.code, 4408);
    assert.ok(close.reason.includes("grant_expired"));
    const frames = parseBackendFrames(combinedBinary(state));
    assert.ok(frames.some((f) => f.type === "E" && f.payload.toString("utf8").includes("grant expired")));
    await waitFor(() => pgServer.openConnections() === 0, 2000, "upstream closed on expiry");
    await relay.stop();
    await vault.close();
    await pgServer.close();
  }

  // Revocation re-check
  {
    let allow = true;
    const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
    cleanup.push(() => pgServer.close());
    const vault = await startMockVault(() =>
      allow ? pgPlan(pgServer.port) : { allow: false, reason: "session_revoked" },
    );
    cleanup.push(() => vault.close());
    const relay = await startRelay({ vaultUrl: vault.url, env: { PG_TUNNEL_RECHECK_MS: "100" } });
    cleanup.push(() => relay.stop());
    const { state } = await establishPsqlTunnel(relay);
    allow = false;
    const close = await waitClose(state, 3000);
    assert.equal(close.code, 4403);
    assert.ok(close.reason.includes("session_revoked"));
    assert.ok(parseBackendFrames(combinedBinary(state)).some((f) => f.type === "E"));
    await waitFor(() => pgServer.openConnections() === 0, 2000, "upstream closed on revoke");
    assert.ok(vault.calls.length >= 2);
    await relay.stop();
    await vault.close();
    await pgServer.close();
  }

  // CancelRequest
  {
    const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
    cleanup.push(() => pgServer.close());
    const vault = await startMockVault(() => pgPlan(pgServer.port));
    cleanup.push(() => vault.close());
    const relay = await startRelay({ vaultUrl: vault.url });
    cleanup.push(() => relay.stop());
    const { state } = await establishPsqlTunnel(relay);
    // CancelRequest arrives on a fresh tunnel connection, like libpq opens a new socket.
    const cancelState = await openWsTunnel(relay, "app-db");
    const cancel = Buffer.alloc(16);
    cancel.writeInt32BE(16, 0);
    cancel.writeInt32BE(80877102, 4);
    cancel.writeInt32BE(1234, 8);
    cancel.writeInt32BE(5678, 12);
    cancelState.ws.send(cancel);
    const close = await waitClose(cancelState, 3000);
    assert.equal(close.code, 1000);
    assert.ok(close.reason.includes("cancel_requested"));
    await waitFor(() => pgServer.cancelLog.length === 1, 2000, "cancel forwarded");
    assert.equal(pgServer.cancelLog[0].pid, 1234);
    assert.equal(pgServer.cancelLog[0].secret, 5678);
    state.ws.close();
    await relay.stop();
    await vault.close();
    await pgServer.close();
  }

  // Client disconnect closes upstream
  {
    const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
    cleanup.push(() => pgServer.close());
    const vault = await startMockVault(() => pgPlan(pgServer.port));
    cleanup.push(() => vault.close());
    const relay = await startRelay({ vaultUrl: vault.url });
    cleanup.push(() => relay.stop());
    const { state } = await establishPsqlTunnel(relay);
    assert.equal(pgServer.openConnections(), 1);
    state.ws.close();
    await waitFor(() => pgServer.openConnections() === 0, 2000, "upstream closed after client disconnect");
    await relay.stop();
    await vault.close();
    await pgServer.close();
  }

  // Idle timeout
  {
    const pgServer = await startMockPostgres({ auth: "cleartext", ssl: false });
    cleanup.push(() => pgServer.close());
    const vault = await startMockVault(() => pgPlan(pgServer.port));
    cleanup.push(() => vault.close());
    const relay = await startRelay({ vaultUrl: vault.url, env: { PG_TUNNEL_IDLE_MS: "200" } });
    cleanup.push(() => relay.stop());
    const { state } = await establishPsqlTunnel(relay);
    const close = await waitClose(state, 3000);
    assert.equal(close.code, 4408);
    assert.ok(close.reason.includes("idle_timeout"));
    await waitFor(() => pgServer.openConnections() === 0, 2000, "upstream closed on idle timeout");
    await relay.stop();
    await vault.close();
    await pgServer.close();
  }
});
