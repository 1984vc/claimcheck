import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import type { SqlPlan } from "../shared/types";
import { sanitizeErrorMessage } from "../shared/headers";

const SSL_REQUEST = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
const PG_SSL_REQUEST = 80877103;
const PG_CANCEL_REQUEST = 80877102;
const PG_PROTOCOL_V3 = 196608;
const MAX_STARTUP_BYTES = 16 * 1024;
const MAX_SCRAM_ITERATIONS = 1_000_000;
const MIN_SCRAM_ITERATIONS = 4096;

const ALLOWED_CLIENT_PARAMS = [
  "client_encoding",
  "DateStyle",
  "IntervalStyle",
  "TimeZone",
  "extra_float_digits",
  "search_path",
  "application_name",
] as const;

export class PgWireError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
    this.name = "PgWireError";
  }
}

export type ClientStartup =
  | { kind: "startup"; params: Record<string, string>; consumed: number }
  | { kind: "cancel"; raw: Buffer; consumed: number }
  | { kind: "ssl"; consumed: number };

/**
 * Parse the first PostgreSQL frontend frame sent after optional local TLS.
 * Returns null when more bytes are needed.
 */
export function parseClientStartup(buffer: Buffer): ClientStartup | null {
  if (buffer.length < 4) return null;
  const length = buffer.readInt32BE(0);
  if (length < 8 || length > MAX_STARTUP_BYTES) {
    throw new PgWireError("invalid_startup", "invalid PostgreSQL startup packet length");
  }
  if (buffer.length < length) return null;
  const raw = buffer.subarray(0, length);
  const code = raw.readInt32BE(4);
  if (code === PG_SSL_REQUEST) {
    if (length !== 8) throw new PgWireError("invalid_startup", "invalid SSLRequest length");
    return { kind: "ssl", consumed: length };
  }
  if (code === PG_CANCEL_REQUEST) {
    if (length !== 16) throw new PgWireError("invalid_startup", "invalid CancelRequest length");
    return { kind: "cancel", raw: Buffer.from(raw), consumed: length };
  }
  if (code !== PG_PROTOCOL_V3) {
    throw new PgWireError("unsupported_protocol", `unsupported PostgreSQL protocol code ${code}`);
  }
  const params: Record<string, string> = {};
  let offset = 8;
  while (offset < length) {
    if (raw[offset] === 0) break;
    const keyEnd = raw.indexOf(0, offset);
    if (keyEnd < 0 || keyEnd >= length) {
      throw new PgWireError("invalid_startup", "malformed PostgreSQL startup parameters");
    }
    const key = raw.subarray(offset, keyEnd).toString("utf8");
    offset = keyEnd + 1;
    const valueEnd = raw.indexOf(0, offset);
    if (valueEnd < 0 || valueEnd >= length) {
      throw new PgWireError("invalid_startup", "malformed PostgreSQL startup parameters");
    }
    const value = raw.subarray(offset, valueEnd).toString("utf8");
    offset = valueEnd + 1;
    if (key.length > 0 && key.length <= 128 && value.length <= 2048) params[key] = value;
  }
  return { kind: "startup", params, consumed: length };
}

/**
 * Rebuild a StartupMessage for the upstream server. The sealed identity is
 * always authoritative; only harmless client session parameters pass through.
 */
export function buildUpstreamStartupMessage(plan: Pick<SqlPlan, "user" | "database">, clientParams: Record<string, string>): Buffer {
  const entries: Array<[string, string]> = [];
  const applicationName = clientParams.application_name?.slice(0, 256) || "claimcheck-pg-tunnel";
  entries.push(["user", plan.user]);
  entries.push(["database", plan.database]);
  entries.push(["application_name", applicationName]);
  for (const key of ALLOWED_CLIENT_PARAMS) {
    if (key === "application_name") continue;
    const value = clientParams[key];
    if (typeof value !== "string" || value.length === 0 || value.length > 512) continue;
    entries.push([key, value]);
  }
  const chunks: Buffer[] = [Buffer.from([0x00, 0x03, 0x00, 0x00])];
  for (const [key, value] of entries) {
    chunks.push(Buffer.from(key, "utf8"), Buffer.from([0]), Buffer.from(value, "utf8"), Buffer.from([0]));
  }
  chunks.push(Buffer.from([0]));
  const body = Buffer.concat(chunks);
  const header = Buffer.alloc(4);
  header.writeInt32BE(body.length + 4, 0);
  return Buffer.concat([header, body]);
}

export function buildPgErrorResponse(severity: string, code: string, message: string): Buffer {
  const safeMessage = message.replace(/\0/g, "").slice(0, 500);
  const safeSeverity = severity.replace(/[^A-Z]/g, "") || "FATAL";
  const safeCode = /^[0-9A-Z]{5}$/.test(code) ? code : "08006";
  const payload = Buffer.concat([
    Buffer.from(`S${safeSeverity}\0`, "utf8"),
    Buffer.from(`V${safeSeverity}\0`, "utf8"),
    Buffer.from(`C${safeCode}\0`, "utf8"),
    Buffer.from(`M${safeMessage}\0`, "utf8"),
    Buffer.from([0]),
  ]);
  const header = Buffer.alloc(5);
  header[0] = 0x45; // 'E'
  header.writeInt32BE(payload.length + 4, 1);
  return Buffer.concat([header, payload]);
}

export function buildTerminateMessage(): Buffer {
  return Buffer.from([0x58, 0x00, 0x00, 0x00, 0x04]);
}

function failWith(err: unknown, password: string): PgWireError {
  if (err instanceof PgWireError) return err;
  return new PgWireError("upstream_error", sanitizeErrorMessage(err, [password]));
}

class SocketByteReader {
  private buf = Buffer.alloc(0);
  private error: Error | null = null;
  private ended = false;
  private waiter: (() => void) | null = null;

  constructor(private readonly socket: net.Socket | tls.TLSSocket) {
    socket.on("data", this.onData);
    socket.on("error", this.onError);
    socket.on("end", this.onEnd);
    socket.on("close", this.onClose);
  }

  private onData = (chunk: Buffer): void => {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    this.wake();
  };

  private onError = (error: Error): void => {
    this.fail(error);
  };

  private onEnd = (): void => {
    this.ended = true;
    this.wake();
  };

  private onClose = (): void => {
    this.ended = true;
    this.wake();
  };

  fail(error: Error): void {
    if (!this.error) this.error = error;
    this.wake();
  }

  private wake(): void {
    const waiter = this.waiter;
    this.waiter = null;
    waiter?.();
  }

  private async waitForData(): Promise<void> {
    if (this.error) throw this.error;
    if (this.buf.length > 0 || this.ended) return;
    await new Promise<void>((resolve) => {
      this.waiter = resolve;
    });
    if (this.error) throw this.error;
  }

  async readByte(): Promise<number> {
    while (this.buf.length < 1) {
      if (this.ended) throw new PgWireError("upstream_closed", "upstream closed during handshake");
      await this.waitForData();
    }
    const value = this.buf[0]!;
    this.buf = this.buf.subarray(1);
    return value;
  }

  async readExact(n: number): Promise<Buffer> {
    while (this.buf.length < n) {
      if (this.ended) throw new PgWireError("upstream_closed", "upstream closed during handshake");
      await this.waitForData();
    }
    const out = Buffer.from(this.buf.subarray(0, n));
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readFrame(): Promise<{ type: string; payload: Buffer; raw: Buffer }> {
    const header = await this.readExact(5);
    const type = String.fromCharCode(header[0]!);
    const length = header.readInt32BE(1);
    if (length < 4 || length > 128 * 1024 * 1024) {
      throw new PgWireError("upstream_protocol_error", "invalid PostgreSQL backend message length");
    }
    const payload = await this.readExact(length - 4);
    return { type, payload, raw: Buffer.concat([header, payload]) };
  }

  detach(): Buffer {
    this.socket.off("data", this.onData);
    this.socket.off("error", this.onError);
    this.socket.off("end", this.onEnd);
    this.socket.off("close", this.onClose);
    return this.buf;
  }
}

function connectTcp(host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const swallow = () => {};
    socket.on("error", swallow);
    socket.setNoDelay(true);
    const timer = setTimeout(() => {
      cleanup();
      socket.destroy();
      reject(new PgWireError("upstream_timeout", "upstream connection timed out"));
    }, timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("connect", onConnect);
      socket.off("error", onError);
    };
    const onConnect = () => {
      cleanup();
      socket.off("error", swallow);
      resolve(socket);
    };
    const onError = (error: Error) => {
      cleanup();
      socket.off("error", swallow);
      socket.destroy();
      reject(error);
    };
    socket.once("connect", onConnect);
    socket.once("error", onError);
  });
}

function upgradeTls(socket: net.Socket, plan: SqlPlan, timeoutMs: number): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const tlsSocket = tls.connect({
      socket,
      rejectUnauthorized: plan.sslMode === "verify-full",
      ...(net.isIP(plan.host) === 0 ? { servername: plan.host } : {}),
    });
    const timer = setTimeout(() => {
      cleanup();
      tlsSocket.destroy();
      reject(new PgWireError("upstream_tls_timeout", "upstream TLS handshake timed out"));
    }, timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      tlsSocket.off("secureConnect", onSecure);
      tlsSocket.off("error", onError);
    };
    const onSecure = () => {
      cleanup();
      resolve(tlsSocket);
    };
    const onError = (error: Error) => {
      cleanup();
      tlsSocket.destroy();
      reject(new PgWireError("upstream_tls_failed", sanitizeErrorMessage(error, [plan.password])));
    };
    tlsSocket.once("secureConnect", onSecure);
    tlsSocket.once("error", onError);
  });
}

async function openUpstream(
  plan: SqlPlan,
  timeoutMs: number,
  onSocket?: (socket: net.Socket | tls.TLSSocket) => void,
): Promise<{ socket: net.Socket | tls.TLSSocket; reader: SocketByteReader }> {
  const tcp = await connectTcp(plan.host, plan.port, timeoutMs);
  onSocket?.(tcp);
  let reader = new SocketByteReader(tcp);
  if (plan.sslMode === "disable") {
    return { socket: tcp, reader };
  }
  const swallow = () => {};
  tcp.write(SSL_REQUEST);
  let response: number;
  try {
    response = await reader.readByte();
  } catch (error) {
    reader.detach();
    reader.fail(error instanceof Error ? error : new Error(String(error)));
    tcp.destroy();
    throw error;
  }
  if (response !== 0x53) {
    reader.detach();
    tcp.destroy();
    throw new PgWireError("upstream_ssl_refused", "upstream server refused TLS");
  }
  // The server cannot have sent TLS bytes before our ClientHello; discard any
  // unexpected residual bytes and wrap the raw TCP socket in TLS.
  void reader.detach();
  tcp.on("error", swallow);
  let tlsSocket: tls.TLSSocket;
  try {
    tlsSocket = await upgradeTls(tcp, plan, timeoutMs);
  } catch (error) {
    tcp.off("error", swallow);
    throw error;
  }
  onSocket?.(tlsSocket);
  reader = new SocketByteReader(tlsSocket);
  tcp.off("error", swallow);
  return { socket: tlsSocket, reader };
}

function writeFrontendMessage(socket: net.Socket | tls.TLSSocket, type: string, payload: Buffer): void {
  const header = Buffer.alloc(5);
  header[0] = type.charCodeAt(0);
  header.writeInt32BE(payload.length + 4, 1);
  socket.write(Buffer.concat([header, payload]));
}

function parseErrorFields(payload: Buffer): { code?: string; message?: string } {
  let code: string | undefined;
  let message: string | undefined;
  let offset = 0;
  while (offset < payload.length) {
    const field = payload[offset]!;
    offset += 1;
    if (field === 0) break;
    const end = payload.indexOf(0, offset);
    if (end < 0) break;
    const value = payload.subarray(offset, end).toString("utf8");
    offset = end + 1;
    if (field === 0x43) code = value; // 'C'
    if (field === 0x4d) message = value; // 'M'
  }
  return { code, message };
}

function saslPrep(password: string): string {
  const nonAsciiSpace = /[\u00A0\u1680\u2000-\u200B\u202F\u205F\u3000]/g;
  const mappedToNothing = /[\u00AD\u034F\u1806\u180B\u180C\u180D\u200C\u200D\u2060\uFE00-\uFE0F\uFEFF]/g;
  return password.replace(nonAsciiSpace, " ").replace(mappedToNothing, "").normalize("NFKC");
}

function xorBuffers(left: Buffer, right: Buffer): Buffer {
  if (left.length !== right.length) {
    throw new PgWireError("scram_error", "SCRAM proof length mismatch");
  }
  const out = Buffer.alloc(left.length);
  for (let i = 0; i < left.length; i += 1) out[i] = left[i]! ^ right[i]!;
  return out;
}

function hmacSha256(key: Buffer | string, data: string | Buffer): Buffer {
  return crypto.createHmac("sha256", key).update(data).digest();
}

/**
 * Connect to the upstream Postgres server using the sealed execution plan,
 * negotiate TLS according to plan.sslMode, authenticate with the stored
 * credentials, and return the socket plus all backend frames needed to bring
 * the local client to ReadyForQuery. After this returns, raw byte forwarding
 * reproduces the full PostgreSQL session (simple/extended queries, COPY, etc.).
 */
export async function connectUpstreamAndAuthenticate(
  plan: SqlPlan,
  clientParams: Record<string, string>,
  options: { timeoutMs?: number } = {},
): Promise<{ socket: net.Socket | tls.TLSSocket; serverBytes: Buffer }> {
  const timeoutMs = options.timeoutMs ?? 12_000;
  let activeSocket: net.Socket | tls.TLSSocket | null = null;
  let activeReader: SocketByteReader | null = null;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    activeReader?.fail(new PgWireError("upstream_timeout", "upstream handshake timed out"));
    activeSocket?.destroy();
  }, timeoutMs);
  timer.unref?.();

  try {
    const opened = await openUpstream(plan, Math.min(5000, timeoutMs), (socket) => {
      activeSocket = socket;
    });
    activeSocket = opened.socket;
    activeReader = opened.reader;
    if (timedOut) throw new PgWireError("upstream_timeout", "upstream handshake timed out");

    const startup = buildUpstreamStartupMessage(plan, clientParams);
    opened.socket.write(startup);

    const replay: Buffer[] = [];
    let authenticated = false;
    let scram:
      | {
          clientNonce: string;
          clientFirstBare: string;
          expectedServerSignature: string | null;
        }
      | null = null;

    for (;;) {
      const frame = await opened.reader.readFrame();
      if (frame.type === "R") {
        if (frame.payload.length < 4) {
          throw new PgWireError("upstream_protocol_error", "invalid Authentication message");
        }
        const authType = frame.payload.readInt32BE(0);
        if (authType === 0) {
          authenticated = true;
          replay.push(frame.raw);
          continue;
        }
        if (authType === 3) {
          writeFrontendMessage(opened.socket, "p", Buffer.from(`${plan.password}\0`, "utf8"));
          continue;
        }
        if (authType === 5) {
          if (frame.payload.length < 8) {
            throw new PgWireError("upstream_protocol_error", "invalid MD5 auth salt");
          }
          const salt = frame.payload.subarray(4, 8);
          const inner = crypto.createHash("md5").update(plan.password + plan.user, "utf8").digest("hex");
          const outer = crypto
            .createHash("md5")
            .update(Buffer.concat([Buffer.from(inner, "utf8"), salt]))
            .digest("hex");
          writeFrontendMessage(opened.socket, "p", Buffer.from(`md5${outer}\0`, "utf8"));
          continue;
        }
        if (authType === 10) {
          const mechanisms = frame.payload
            .subarray(4)
            .toString("utf8")
            .split("\0")
            .filter((item) => item.length > 0);
          if (!mechanisms.includes("SCRAM-SHA-256")) {
            throw new PgWireError("unsupported_auth_method", "upstream does not offer SCRAM-SHA-256");
          }
          const clientNonce = crypto.randomBytes(18).toString("base64");
          const clientFirstBare = `n=*,r=${clientNonce}`;
          const clientFirst = Buffer.from(`n,,${clientFirstBare}`, "utf8");
          const mechanism = Buffer.from("SCRAM-SHA-256", "utf8");
          const length = Buffer.alloc(4);
          length.writeInt32BE(clientFirst.length, 0);
          writeFrontendMessage(
            opened.socket,
            "p",
            Buffer.concat([mechanism, Buffer.from([0]), length, clientFirst]),
          );
          scram = { clientNonce, clientFirstBare, expectedServerSignature: null };
          continue;
        }
        if (authType === 11) {
          if (!scram) throw new PgWireError("scram_error", "unexpected SCRAM continue message");
          const serverData = frame.payload.subarray(4).toString("utf8");
          const attrs = new Map<string, string>();
          for (const part of serverData.split(",")) {
            const eq = part.indexOf("=");
            if (eq > 0) attrs.set(part.slice(0, eq), part.slice(eq + 1));
          }
          const salt = attrs.get("s");
          const iterationsRaw = attrs.get("i");
          const serverNonce = attrs.get("r");
          if (!salt || !iterationsRaw || !serverNonce) {
            throw new PgWireError("scram_error", "SCRAM server-first-message is missing attributes");
          }
          if (!serverNonce.startsWith(scram.clientNonce) || serverNonce.length === scram.clientNonce.length) {
            throw new PgWireError("scram_error", "SCRAM server nonce is invalid");
          }
          const iterations = Number(iterationsRaw);
          if (
            !Number.isInteger(iterations) ||
            iterations < MIN_SCRAM_ITERATIONS ||
            iterations > MAX_SCRAM_ITERATIONS
          ) {
            throw new PgWireError("scram_error", "SCRAM iteration count is out of range");
          }
          const saltBytes = Buffer.from(salt, "base64");
          if (saltBytes.length === 0) throw new PgWireError("scram_error", "SCRAM salt is empty");
          const saltedPassword = crypto.pbkdf2Sync(
            Buffer.from(saslPrep(plan.password), "utf8"),
            saltBytes,
            iterations,
            32,
            "sha256",
          );
          const clientKey = hmacSha256(saltedPassword, "Client Key");
          const storedKey = crypto.createHash("sha256").update(clientKey).digest();
          const clientFinalWithoutProof = `c=biws,r=${serverNonce}`;
          const authMessage = `${scram.clientFirstBare},${serverData},${clientFinalWithoutProof}`;
          const clientSignature = hmacSha256(storedKey, authMessage);
          const proof = xorBuffers(clientKey, clientSignature).toString("base64");
          const serverKey = hmacSha256(saltedPassword, "Server Key");
          scram.expectedServerSignature = hmacSha256(serverKey, authMessage).toString("base64");
          writeFrontendMessage(
            opened.socket,
            "p",
            Buffer.from(`${clientFinalWithoutProof},p=${proof}`, "utf8"),
          );
          continue;
        }
        if (authType === 12) {
          if (!scram || !scram.expectedServerSignature) {
            throw new PgWireError("scram_error", "unexpected SCRAM final message");
          }
          const serverFinal = frame.payload.subarray(4).toString("utf8");
          const attrs = new Map<string, string>();
          for (const part of serverFinal.split(",")) {
            const eq = part.indexOf("=");
            if (eq > 0) attrs.set(part.slice(0, eq), part.slice(eq + 1));
          }
          const presented = Buffer.from(attrs.get("v") ?? "", "utf8");
          const expected = Buffer.from(scram.expectedServerSignature, "utf8");
          if (presented.length !== expected.length || !crypto.timingSafeEqual(presented, expected)) {
            throw new PgWireError("scram_verification_failed", "SCRAM server signature did not verify");
          }
          scram = null;
          continue;
        }
        throw new PgWireError("unsupported_auth_method", `unsupported PostgreSQL auth type ${authType}`);
      }
      if (frame.type === "E") {
        const { code, message } = parseErrorFields(frame.payload);
        const detail = `upstream rejected authentication${code ? ` (${code})` : ""}: ${message ?? "unknown error"}`;
        throw new PgWireError("upstream_auth_failed", sanitizeErrorMessage(new Error(detail), [plan.password]));
      }
      if (frame.type === "S" || frame.type === "K" || frame.type === "N") {
        replay.push(frame.raw);
        continue;
      }
      if (frame.type === "Z") {
        if (!authenticated) {
          throw new PgWireError("upstream_not_authenticated", "upstream became ready without authenticating");
        }
        replay.push(frame.raw);
        const leftover = opened.reader.detach();
        opened.socket.pause();
        if (leftover.length > 0) replay.push(leftover);
        return { socket: opened.socket, serverBytes: Buffer.concat(replay) };
      }
      throw new PgWireError("upstream_protocol_error", `unexpected backend message '${frame.type}' during handshake`);
    }
  } catch (error) {
    activeReader?.fail(error instanceof Error ? error : new Error(String(error)));
    activeSocket?.destroy();
    throw failWith(error, plan.password);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Forward a client CancelRequest to the upstream server over a short-lived
 * connection using the same TLS mode as the tunnel.
 */
export async function sendCancelRequest(plan: SqlPlan, raw: Buffer, timeoutMs = 5000): Promise<void> {
  let activeSocket: net.Socket | tls.TLSSocket | null = null;
  try {
    const opened = await openUpstream(plan, timeoutMs, (socket) => {
      activeSocket = socket;
    });
    activeSocket = opened.socket;
    const swallow = () => {};
    opened.socket.on("error", swallow);
    opened.socket.write(raw);
    await new Promise<void>((resolve) => {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const done = () => {
        if (timer) clearTimeout(timer);
        opened.socket.off("close", done);
        opened.socket.off("end", done);
        resolve();
      };
      timer = setTimeout(done, 1000);
      timer.unref?.();
      opened.socket.once("close", done);
      opened.socket.once("end", done);
    });
    opened.reader.detach();
    opened.socket.off("error", swallow);
    opened.socket.destroy();
  } catch (error) {
    activeSocket?.destroy();
    throw failWith(error, plan.password);
  }
}
