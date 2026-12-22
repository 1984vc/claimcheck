import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function waitFor(predicate, timeoutMs = 5000, label = "condition") {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await sleep(20);
  }
  throw new Error(`timed out waiting for ${label}`);
}

export async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

export function makeSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "claimcheck-test-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1",
      "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
      "-keyout", keyPath, "-out", certPath,
    ],
    { stdio: "ignore" },
  );
  return {
    key: fs.readFileSync(keyPath, "utf8"),
    cert: fs.readFileSync(certPath, "utf8"),
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ── PostgreSQL backend frame builders ───────────────────────────────────────
function frame(type, payload) {
  const header = Buffer.alloc(5);
  header[0] = type.charCodeAt(0);
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

function int32(value) {
  const buf = Buffer.alloc(4);
  buf.writeInt32BE(value, 0);
  return buf;
}

function int16(value) {
  const buf = Buffer.alloc(2);
  buf.writeInt16BE(value, 0);
  return buf;
}

function cstring(value) {
  return Buffer.from(`${value}\0`, "utf8");
}

const callbacks = {
  authOk: () => frame("R", int32(0)),
  authCleartext: () => frame("R", int32(3)),
  authMd5: (salt) => frame("R", Buffer.concat([int32(5), salt])),
  authSasl: () => frame("R", Buffer.concat([int32(10), Buffer.from("SCRAM-SHA-256\0\0", "utf8")])),
  authSaslContinue: (data) => frame("R", Buffer.concat([int32(11), Buffer.from(data, "utf8")])),
  authSaslFinal: (data) => frame("R", Buffer.concat([int32(12), Buffer.from(data, "utf8")])),
  paramStatus: (name, value) => frame("S", Buffer.concat([cstring(name), cstring(value)])),
  backendKeyData: (pid, secret) => frame("K", Buffer.concat([int32(pid), int32(secret)])),
  ready: (status) => frame("Z", Buffer.from(status, "utf8")),
  rowDescription: (fields) => {
    const parts = [int16(fields.length)];
    for (const field of fields) {
      parts.push(
        cstring(field.name),
        int32(0),
        int16(0),
        int32(field.oid ?? 25),
        int16(field.size ?? -1),
        int32(-1),
        int16(0),
      );
    }
    return frame("T", Buffer.concat(parts));
  },
  dataRow: (values) => {
    const parts = [int16(values.length)];
    for (const value of values) {
      if (value === null || value === undefined) {
        parts.push(int32(-1));
      } else {
        const buf = Buffer.from(String(value), "utf8");
        parts.push(int32(buf.length), buf);
      }
    }
    return frame("D", Buffer.concat(parts));
  },
  commandComplete: (tag) => frame("C", cstring(tag)),
  parseComplete: () => frame("1", Buffer.alloc(0)),
  bindComplete: () => frame("2", Buffer.alloc(0)),
  closeComplete: () => frame("3", Buffer.alloc(0)),
  noData: () => frame("n", Buffer.alloc(0)),
  emptyQuery: () => frame("I", Buffer.alloc(0)),
  parameterDescription: (oids) =>
    frame("t", Buffer.concat([int16(oids.length), ...oids.map((oid) => int32(oid))])),
  error: (severity, code, message) => {
    const payload = Buffer.concat([
      Buffer.from(`S${severity}\0`, "utf8"),
      Buffer.from(`V${severity}\0`, "utf8"),
      Buffer.from(`C${code}\0`, "utf8"),
      Buffer.from(`M${message}\0`, "utf8"),
      Buffer.from([0]),
    ]);
    return frame("E", payload);
  },
};

class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.ended = false;
    this.error = null;
    this.waiter = null;
    this.onData = (chunk) => {
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
      this.wake();
    };
    this.onEnd = () => {
      this.ended = true;
      this.wake();
    };
    this.onError = (err) => {
      this.error = err instanceof Error ? err : new Error(String(err));
      this.wake();
    };
    socket.on("data", this.onData);
    socket.on("end", this.onEnd);
    socket.on("close", this.onEnd);
    socket.on("error", this.onError);
  }
  wake() {
    const waiter = this.waiter;
    this.waiter = null;
    waiter?.();
  }
  async waitForData() {
    if (this.error) throw this.error;
    if (this.buf.length > 0 || this.ended) return;
    await new Promise((resolve) => {
      this.waiter = resolve;
    });
    if (this.error) throw this.error;
  }
  async readExact(n) {
    while (this.buf.length < n) {
      if (this.ended) throw new Error("closed");
      await this.waitForData();
    }
    const out = Buffer.from(this.buf.subarray(0, n));
    this.buf = this.buf.subarray(n);
    return out;
  }
  async readFrontendFrame() {
    const header = await this.readExact(5);
    const type = String.fromCharCode(header[0]);
    const length = header.readInt32BE(1);
    if (length < 4) throw new Error("bad frame length");
    const payload = length > 4 ? await this.readExact(length - 4) : Buffer.alloc(0);
    return { type, payload };
  }
  detach() {
    this.socket.off("data", this.onData);
    this.socket.off("end", this.onEnd);
    this.socket.off("close", this.onEnd);
    this.socket.off("error", this.onError);
    return this.buf;
  }
}

function saslPrep(password) {
  const nonAsciiSpace = /[\u00A0\u1680\u2000-\u200B\u202F\u205F\u3000]/g;
  const mappedToNothing = /[\u00AD\u034F\u1806\u180B\u180C\u180D\u200C\u200D\u2060\uFE00-\uFE0F\uFEFF]/g;
  return password.replace(nonAsciiSpace, " ").replace(mappedToNothing, "").normalize("NFKC");
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function xorBuffers(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i += 1) out[i] = a[i] ^ b[i];
  return out;
}

function readCString(buf, offset) {
  const end = buf.indexOf(0, offset);
  if (end < 0) return { value: buf.subarray(offset).toString("utf8"), next: buf.length };
  return { value: buf.subarray(offset, end).toString("utf8"), next: end + 1 };
}

function parseBindPayload(payload) {
  let offset = 0;
  const portal = readCString(payload, offset);
  offset = portal.next;
  const statement = readCString(payload, offset);
  offset = statement.next;
  const formatCount = payload.readInt16BE(offset);
  offset += 2 + formatCount * 2;
  const paramCount = payload.readInt16BE(offset);
  offset += 2;
  const params = [];
  for (let i = 0; i < paramCount; i += 1) {
    const len = payload.readInt32BE(offset);
    offset += 4;
    if (len === -1) {
      params.push(null);
    } else {
      params.push(payload.subarray(offset, offset + len).toString("utf8"));
      offset += len;
    }
  }
  return { portal: portal.value, statement: statement.value, params };
}

function parseParsePayload(payload) {
  let offset = 0;
  const statement = readCString(payload, offset);
  offset = statement.next;
  const query = readCString(payload, offset);
  offset = query.next;
  const paramCount = payload.readInt16BE(offset);
  offset += 2;
  const oids = [];
  for (let i = 0; i < paramCount; i += 1) {
    oids.push(payload.readUInt32BE(offset));
    offset += 4;
  }
  return { statement: statement.value, query: query.value, oids };
}

function selectResult(query, params, startup) {
  const q = query.trim();
  if (/current_user/i.test(q) && /current_database/i.test(q)) {
    return {
      fields: [
        { name: "current_user", oid: 25, size: -1 },
        { name: "current_database", oid: 25, size: -1 },
      ],
      rows: [[startup.user, startup.database]],
      tag: "SELECT 1",
    };
  }
  if (/version\(\)/i.test(q)) {
    return {
      fields: [{ name: "version", oid: 25, size: -1 }],
      rows: [["PostgreSQL 15.8 (mock)"]],
      tag: "SELECT 1",
    };
  }
  if (/\$1/.test(q)) {
    const alias = /AS\s+([A-Za-z_][A-Za-z0-9_]*)/i.exec(q);
    return {
      fields: [{ name: alias ? alias[1] : "?column?", oid: 25, size: -1 }],
      rows: [[params.length > 0 ? params[0] : null]],
      tag: "SELECT 1",
    };
  }
  const m = /^SELECT\s+(-?\d+)\b/i.exec(q);
  if (m) {
    return {
      fields: [{ name: "?column?", oid: 23, size: 4 }],
      rows: [[m[1]]],
      tag: "SELECT 1",
    };
  }
  return null;
}

async function upgradeServerTls(socket, tlsConfig) {
  return await new Promise((resolve, reject) => {
    const tlsSocket = new tls.TLSSocket(socket, {
      isServer: true,
      key: tlsConfig.key,
      cert: tlsConfig.cert,
    });
    const timer = setTimeout(() => {
      tlsSocket.destroy();
      reject(new Error("mock PG TLS timeout"));
    }, 5000);
    tlsSocket.once("secure", () => {
      clearTimeout(timer);
      tlsSocket.pause();
      resolve(tlsSocket);
    });
    tlsSocket.once("error", (err) => {
      clearTimeout(timer);
      tlsSocket.destroy();
      reject(err);
    });
    tlsSocket.resume();
  });
}

export async function startMockPostgres(options = {}) {
  const auth = options.auth ?? "scram";
  const expectedUser = options.user ?? "app_user";
  const expectedPassword = options.password ?? "db-password-secret";
  const tlsConfig = options.ssl ? options.tlsConfig ?? makeSelfSignedCert() : null;
  const connections = [];
  const cancelLog = [];
  const sockets = new Set();
  let nextPid = 1000;

  const server = net.createServer((rawSocket) => {
    sockets.add(rawSocket);
    const conn = {
      id: connections.length + 1,
      startup: null,
      tls: false,
      openedAt: Date.now(),
      closed: false,
      queries: [],
      authOk: false,
    };
    connections.push(conn);
    rawSocket.on("close", () => {
      conn.closed = true;
      sockets.delete(rawSocket);
    });
    rawSocket.on("error", () => {});

    void (async () => {
      let socket = rawSocket;
      let reader = new SocketReader(socket);
      try {
        // Startup-negotiation loop: skip SSLRequest, handle CancelRequest.
        let startup = null;
        for (;;) {
          const lenBuf = await reader.readExact(4);
          const length = lenBuf.readInt32BE(0);
          if (length < 8 || length > 65536) throw new Error("invalid startup length");
          const codeBuf = await reader.readExact(4);
          const code = codeBuf.readInt32BE(0);
          if (code === 80877103) {
            // SSLRequest
            if (tlsConfig) {
              socket.write("S");
              reader.detach();
              socket = await upgradeServerTls(rawSocket, tlsConfig);
              conn.tls = true;
              reader = new SocketReader(socket);
              socket.resume();
            } else {
              socket.write("N");
            }
            continue;
          }
          if (code === 80877102) {
            const rest = await reader.readExact(8);
            cancelLog.push({
              pid: rest.readInt32BE(0),
              secret: rest.readInt32BE(4),
              tls: conn.tls,
            });
            socket.end();
            return;
          }
          if (code !== 196608) throw new Error(`unexpected startup code ${code}`);
          const rest = await reader.readExact(length - 8);
          const params = {};
          let offset = 0;
          while (offset < rest.length) {
            if (rest[offset] === 0) break;
            const k = readCString(rest, offset);
            offset = k.next;
            const v = readCString(rest, offset);
            offset = v.next;
            if (k.value) params[k.value] = v.value;
          }
          startup = params;
          break;
        }
        conn.startup = startup;
        const startupUser = startup.user ?? "";
        const startupPassword = expectedPassword;
        void expectedUser;

        const authMethod = options.authForUser ? options.authForUser(startupUser) : auth;
        if (authMethod === "scram") {
          socket.write(callbacks.authSasl());
          const first = await reader.readFrontendFrame();
          if (first.type !== "p") throw new Error(`expected SASL initial, got ${first.type}`);
          const mechEnd = first.payload.indexOf(0);
          const mechanism = first.payload.subarray(0, mechEnd).toString("utf8");
          if (mechanism !== "SCRAM-SHA-256") throw new Error("unsupported SASL mechanism");
          const len = first.payload.readInt32BE(mechEnd + 1);
          const clientFirst = first.payload.subarray(mechEnd + 5, mechEnd + 5 + len).toString("utf8");
          const gs2End = clientFirst.indexOf(",,");
          if (gs2End < 0) throw new Error("bad client-first-message");
          const clientFirstBare = clientFirst.slice(gs2End + 2);
          const nonceMatch = /(?:^|,)r=([^,]+)/.exec(clientFirstBare);
          if (!nonceMatch) throw new Error("missing client nonce");
          const clientNonce = nonceMatch[1];
          const serverNonce = `${clientNonce}${crypto.randomBytes(12).toString("base64")}`;
          const salt = crypto.randomBytes(16);
          const iterations = 4096;
          const serverFirst = `r=${serverNonce},s=${salt.toString("base64")},i=${iterations}`;
          socket.write(callbacks.authSaslContinue(serverFirst));
          const second = await reader.readFrontendFrame();
          if (second.type !== "p") throw new Error(`expected SASL response, got ${second.type}`);
          const clientFinal = second.payload.toString("utf8");
          const proofIdx = clientFinal.lastIndexOf(",p=");
          const clientFinalWithoutProof = clientFinal.slice(0, proofIdx);
          const proof = clientFinal.slice(proofIdx + 3);
          const saltedPassword = crypto.pbkdf2Sync(
            Buffer.from(saslPrep(startupPassword), "utf8"),
            salt,
            iterations,
            32,
            "sha256",
          );
          const clientKey = hmacSha256(saltedPassword, "Client Key");
          const storedKey = crypto.createHash("sha256").update(clientKey).digest();
          const authMessage = `${clientFirstBare},${serverFirst},${clientFinalWithoutProof}`;
          const expectedProof = xorBuffers(clientKey, hmacSha256(storedKey, authMessage)).toString("base64");
          if (proof !== expectedProof) {
            socket.write(callbacks.error("FATAL", "28P01", "password authentication failed"));
            socket.end();
            return;
          }
          const serverSignature = hmacSha256(hmacSha256(saltedPassword, "Server Key"), authMessage).toString("base64");
          socket.write(callbacks.authSaslFinal(`v=${serverSignature}`));
          socket.write(callbacks.authOk());
        } else if (authMethod === "md5") {
          const salt = crypto.randomBytes(4);
          socket.write(callbacks.authMd5(salt));
          const response = await reader.readFrontendFrame();
          if (response.type !== "p") throw new Error(`expected password message, got ${response.type}`);
          const presented = response.payload.toString("utf8").replace(/\0$/, "");
          const inner = crypto.createHash("md5").update(startupPassword + startupUser, "utf8").digest("hex");
          const outer = crypto
            .createHash("md5")
            .update(Buffer.concat([Buffer.from(inner, "utf8"), salt]))
            .digest("hex");
          if (presented !== `md5${outer}`) {
            socket.write(callbacks.error("FATAL", "28P01", "password authentication failed"));
            socket.end();
            return;
          }
          socket.write(callbacks.authOk());
        } else if (authMethod === "cleartext") {
          socket.write(callbacks.authCleartext());
          const response = await reader.readFrontendFrame();
          if (response.type !== "p") throw new Error(`expected password message, got ${response.type}`);
          const presented = response.payload.toString("utf8").replace(/\0$/, "");
          if (presented !== startupPassword) {
            socket.write(callbacks.error("FATAL", "28P01", "password authentication failed"));
            socket.end();
            return;
          }
          socket.write(callbacks.authOk());
        } else {
          throw new Error(`unknown auth method ${authMethod}`);
        }
        conn.authOk = true;
        const pid = nextPid++;
        const secret = crypto.randomBytes(4).readInt32BE(0);
        socket.write(callbacks.paramStatus("server_version", "15.8"));
        socket.write(callbacks.paramStatus("client_encoding", "UTF8"));
        socket.write(callbacks.paramStatus("standard_conforming_strings", "on"));
        socket.write(callbacks.backendKeyData(pid, secret));
        socket.write(callbacks.ready("I"));

        let txStatus = "I";
        const statements = new Map();
        const portals = new Map();

        const executeSelectOrCommand = (query, params) => {
          const q = query.trim();
          if (/^(BEGIN|START\s+TRANSACTION)\b/i.test(q)) {
            txStatus = "T";
            socket.write(callbacks.commandComplete("BEGIN"));
            return true;
          }
          if (/^(COMMIT|END)\b/i.test(q)) {
            txStatus = "I";
            socket.write(callbacks.commandComplete("COMMIT"));
            return true;
          }
          if (/^ROLLBACK\b/i.test(q)) {
            txStatus = "I";
            socket.write(callbacks.commandComplete("ROLLBACK"));
            return true;
          }
          const result = selectResult(q, params, startup);
          if (!result) return false;
          for (const row of result.rows) socket.write(callbacks.dataRow(row));
          socket.write(callbacks.commandComplete(result.tag));
          return true;
        };

        for (;;) {
          const message = await reader.readFrontendFrame();
          if (message.type === "X") {
            socket.end();
            return;
          }
          if (message.type === "Q") {
            const query = message.payload.toString("utf8").replace(/\0$/, "");
            conn.queries.push(query);
            const statementsList = query
              .split(";")
              .map((part) => part.trim())
              .filter(Boolean);
            let failed = false;
            for (const statement of statementsList) {
              const q = statement.trim();
              if (/^(BEGIN|START\s+TRANSACTION)\b/i.test(q)) {
                txStatus = "T";
                socket.write(callbacks.commandComplete("BEGIN"));
                continue;
              }
              if (/^(COMMIT|END)\b/i.test(q)) {
                txStatus = "I";
                socket.write(callbacks.commandComplete("COMMIT"));
                continue;
              }
              if (/^ROLLBACK\b/i.test(q)) {
                txStatus = "I";
                socket.write(callbacks.commandComplete("ROLLBACK"));
                continue;
              }
              const result = selectResult(q, [], startup);
              if (!result) {
                socket.write(callbacks.error("ERROR", "42601", `unsupported mock query: ${q}`));
                failed = true;
                break;
              }
              socket.write(callbacks.rowDescription(result.fields));
              for (const row of result.rows) socket.write(callbacks.dataRow(row));
              socket.write(callbacks.commandComplete(result.tag));
            }
            if (!failed) socket.write(callbacks.ready(txStatus));
            else socket.write(callbacks.ready("E"));
            continue;
          }
          if (message.type === "P") {
            const parsed = parseParsePayload(message.payload);
            statements.set(parsed.statement, parsed);
            socket.write(callbacks.parseComplete());
            continue;
          }
          if (message.type === "B") {
            const parsed = parseBindPayload(message.payload);
            const stmt = statements.get(parsed.statement);
            portals.set(parsed.portal, { statement: parsed.statement, query: stmt?.query ?? "", params: parsed.params });
            socket.write(callbacks.bindComplete());
            continue;
          }
          if (message.type === "D") {
            const kind = String.fromCharCode(message.payload[0]);
            const { value: name } = readCString(message.payload, 1);
            const portal = portals.get(name);
            const stmt = kind === "S" ? statements.get(name) : statements.get(portal?.statement ?? "");
            if (kind === "S") {
              socket.write(callbacks.parameterDescription(stmt?.oids ?? []));
            }
            const query = (kind === "P" ? portal?.query : stmt?.query) ?? "";
            if (!/^\s*SELECT\b/i.test(query)) {
              socket.write(callbacks.noData());
            } else {
              const result = selectResult(query, portal?.params ?? [], startup);
              socket.write(callbacks.rowDescription(result?.fields ?? [{ name: "?column?", oid: 25, size: -1 }]));
            }
            continue;
          }
          if (message.type === "E") {
            const { value: portalName } = readCString(message.payload, 0);
            const portal = portals.get(portalName);
            conn.queries.push(portal?.query ?? "");
            if (!executeSelectOrCommand(portal?.query ?? "", portal?.params ?? [])) {
              socket.write(callbacks.error("ERROR", "42601", `unsupported mock query: ${portal?.query}`));
            }
            continue;
          }
          if (message.type === "S") {
            socket.write(callbacks.ready(txStatus));
            continue;
          }
          if (message.type === "C") {
            socket.write(callbacks.closeComplete());
            continue;
          }
          if (message.type === "H") continue;
          if (message.type === "d" || message.type === "c" || message.type === "f") continue;
          socket.write(callbacks.error("ERROR", "08P01", `unsupported message ${message.type}`));
        }
      } catch (error) {
        if (!conn.closed) {
          // Ignore routine disconnects in tests.
          void error;
        }
      } finally {
        try {
          socket.end();
        } catch {}
        try {
          rawSocket.destroy();
        } catch {}
      }
    })();
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    port,
    connections,
    cancelLog,
    openConnections() {
      return connections.filter((c) => !c.closed).length;
    },
    async close() {
      for (const socket of sockets) {
        try {
          socket.destroy();
        } catch {}
      }
      await new Promise((resolve) => server.close(resolve));
    },
    tlsConfig,
  };
}

export async function startMockVault(handler, relayToken = "test-relay-token") {
  const calls = [];
  const server = http.createServer(async (req, res) => {
    if (req.method === "POST" && req.url === "/v1/relay/authorize") {
      if (req.headers["x-vault-relay-token"] !== relayToken) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }
      calls.push(body);
      try {
        const result = await handler(body, calls.length);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(result));
      } catch (error) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(error) }));
      }
      return;
    }
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    calls,
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

export async function startRelay({ vaultUrl, relayToken = "test-relay-token", env = {} }) {
  const port = await getFreePort();
  const stdout = [];
  const stderr = [];
  const child = spawn(path.join(projectRoot, "dist", "relay"), [], {
    cwd: projectRoot,
    env: {
      ...process.env,
      PORT: String(port),
      HOST: "127.0.0.1",
      VAULT_URL: vaultUrl,
      VAULT_RELAY_TOKEN: relayToken,
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (chunk) => stdout.push(chunk.toString("utf8")));
  child.stderr.on("data", (chunk) => stderr.push(chunk.toString("utf8")));
  await waitFor(
    () => stdout.join("").includes("[relay] listening"),
    5000,
    "relay listening",
  );
  return {
    port,
    httpUrl: `http://127.0.0.1:${port}`,
    wsUrl: `ws://127.0.0.1:${port}`,
    child,
    stdout,
    stderr,
    async stop() {
      if (child.exitCode !== null) return;
      child.kill("SIGTERM");
      await Promise.race([
        new Promise((resolve) => child.once("exit", resolve)),
        sleep(2000).then(() => {
          child.kill("SIGKILL");
        }),
      ]);
    },
  };
}

export function startupFrame(params = {}) {
  const chunks = [int32(196608)];
  const merged = { user: "ignored_user", database: "ignored_db", ...params };
  for (const [key, value] of Object.entries(merged)) {
    chunks.push(cstring(key), cstring(value));
  }
  chunks.push(Buffer.from([0]));
  const body = Buffer.concat(chunks);
  return Buffer.concat([int32(body.length + 4), body]);
}

export function frontendFrame(type, payload = Buffer.alloc(0)) {
  return frame(type, payload);
}

export function parseBackendFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset + 5 <= buffer.length) {
    const type = String.fromCharCode(buffer[offset]);
    const length = buffer.readInt32BE(offset + 1);
    if (offset + 1 + length > buffer.length) break;
    frames.push({ type, payload: buffer.subarray(offset + 5, offset + 1 + length) });
    offset += 1 + length;
  }
  return frames;
}
