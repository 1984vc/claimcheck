import { describe, expect, it } from "vitest";
import {
  CONNECTION_ID_RE,
  SESSION_TOKEN_RE,
  normalizeHttpBody,
  normalizePostgresBody,
  validateOrigin,
} from "../src/shared/validation";
import { buildTargetUrl, splitRawRequestUrl, validateRelativePath } from "../src/shared/path";
import {
  base64UrlDecode,
  base64UrlEncode,
  constantTimeEqualStrings,
  randomToken,
  sha256Base64Url,
} from "../src/shared/encoding";
import { legacyRecordAad, recordAad } from "../src/shared/aad";
import { sealToPublicKey, openWithPrivateKey, parseEnvelope } from "../src/crypto/hpke";
import { generateKeyConfig, testDecryptHttpRecord } from "../src/crypto/keyring";
import { redactSecrets } from "../src/shared/headers";

describe("HPKE sealing", () => {
  it("round-trips a sealed connection body and rejects altered AAD or metadata", async () => {
    const key = await generateKeyConfig("unit-key");
    const aad = recordAad({ connectionId: "github-read", version: 1, service: "github", kind: "http", kid: key.id });
    const body = {
      v: 1,
      kind: "http",
      service: "github",
      origin: "https://api.github.com",
      basePath: "/",
      injection: { header: "Authorization", scheme: "Bearer", secret: "unit-secret" },
      capabilities: { read: { methods: ["GET", "HEAD"] } },
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
      allowedRequestHeaders: ["Accept"],
      maxBodyBytes: 1024,
    };
    const envelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: key.publicKey,
      kid: key.id,
      aad,
    });
    expect(parseEnvelope(JSON.stringify(envelope))).toEqual(envelope);

    const opened = await openWithPrivateKey({ envelope, recipientPrivateKey: key.privateKey, aad });
    expect(JSON.parse(new TextDecoder().decode(opened))).toEqual(body);

    const wrongAad = recordAad({ connectionId: "github-read", version: 2, service: "github", kind: "http", kid: key.id });
    await expect(openWithPrivateKey({ envelope, recipientPrivateKey: key.privateKey, aad: wrongAad })).rejects.toThrow(/decrypt/);

    const wrongKey = await generateKeyConfig("other-key");
    await expect(
      openWithPrivateKey({ envelope, recipientPrivateKey: wrongKey.privateKey, aad }),
    ).rejects.toThrow(/decrypt/);
  });

  it("opens records sealed to the previous key during rotation, but only while it is configured", async () => {
    const oldKey = await generateKeyConfig("old-key");
    const newKey = await generateKeyConfig("new-key");
    const body = {
      v: 1,
      kind: "http",
      service: "github",
      origin: "https://api.github.com",
      basePath: "/",
      injection: { header: "Authorization", scheme: "Bearer", secret: "old-secret" },
      capabilities: { read: { methods: ["GET"] } },
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
      allowedRequestHeaders: ["Accept"],
      maxBodyBytes: 1024,
    };
    const envelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: oldKey.publicKey,
      kid: oldKey.id,
      aad: recordAad({ connectionId: "github-read", version: 1, service: "github", kind: "http", kid: oldKey.id }),
    });
    const input = {
      envelope,
      connectionId: "github-read",
      version: 1,
      service: "github",
      kind: "http",
      blockedHosts: new Set<string>(),
    };
    const withPrevious = await testDecryptHttpRecord({
      ...input,
      env: { VAULT_KEY_CURRENT: JSON.stringify(newKey), VAULT_KEY_PREVIOUS: JSON.stringify(oldKey) },
    });
    expect(withPrevious.body.injection.secret).toBe("old-secret");
    await expect(
      testDecryptHttpRecord({
        ...input,
        env: { VAULT_KEY_CURRENT: JSON.stringify(newKey), VAULT_KEY_PREVIOUS: "" },
      }),
    ).rejects.toThrow(/unknown vault key id/);
  });
});

describe("connection validation", () => {
  const blocked = new Set(["claimcheck.example.com", "auth.example.com", "blocked.example"]);

  it("accepts a well-formed HTTP connection", () => {
    const body = normalizeHttpBody(
      {
        v: 1,
        kind: "http",
        service: "github",
        origin: "https://api.github.com",
        basePath: "/repos",
        injection: { header: "Authorization", scheme: "Bearer", secret: "secret" },
        capabilities: { read: { methods: ["GET", "HEAD"] }, write: { methods: ["POST", "DELETE"] } },
        maxTtlSeconds: 900,
        defaultTtlSeconds: 300,
      },
      blocked,
    );
    expect(body.basePath).toBe("/repos/");
    expect(body.capabilities.read).toEqual({ methods: ["GET", "HEAD"], risk: "read" });
    expect(body.capabilities.write).toEqual({ methods: ["POST", "DELETE"], risk: "write" });
  });

  it("gives every Postgres connection one fixed write capability", () => {
    const base = {
      v: 1,
      kind: "postgres",
      service: "postgres",
      host: "db.example.com",
      port: 5432,
      database: "postgres",
      user: "app_user",
      password: "secret",
      sslMode: "require",
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
    };
    expect(normalizePostgresBody(base, blocked).capabilities).toEqual({
      write: { methods: ["POST"], risk: "sql" },
    });
    // Older sealed records may still carry read/write capabilities; normalize
    // them to the single write capability so they stay usable.
    expect(
      normalizePostgresBody(
        {
          ...base,
          capabilities: {
            read: { methods: ["POST"], risk: "sql" },
            write: { methods: ["POST"], risk: "sql" },
          },
        },
        blocked,
      ).capabilities,
    ).toEqual({ write: { methods: ["POST"], risk: "sql" } });
  });

  it("rejects SSRF hosts, non-HTTPS origins, and IP literals", () => {
    for (const origin of [
      "http://api.github.com",
      "https://localhost",
      "https://127.0.0.1",
      "https://[::1]",
      "https://service.internal",
      "https://claimcheck.example.com",
      "https://user:pass@api.github.com",
      "https://api.github.com/some/path",
      "https://claimcheck.example.com.",
      "https://api.github.com:8443",
    ]) {
      expect(() => validateOrigin(origin, blocked)).toThrow();
    }
    expect(validateOrigin("https://api.github.com", blocked)).toBe("https://api.github.com");
  });

  it("rejects unsafe injection headers and read capabilities that permit writes", () => {
    const base = {
      v: 1,
      kind: "http",
      service: "github",
      origin: "https://api.github.com",
      basePath: "/",
      injection: { header: "Authorization", scheme: "Bearer", secret: "secret" },
      capabilities: { read: { methods: ["GET"] } },
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
    };
    for (const header of ["Host", "Cookie", "X-Vault-Session", "CF-Connecting-IP", "X-HTTP-Method-Override", "Proxy-Authorization"]) {
      expect(() => normalizeHttpBody({ ...base, injection: { ...base.injection, header } }, blocked)).toThrow();
    }
    expect(() =>
      normalizeHttpBody({ ...base, capabilities: { read: { methods: ["POST"] } } }, blocked),
    ).toThrow(/read capability/);
    expect(() =>
      normalizeHttpBody({ ...base, injection: { ...base.injection, secret: "a\r\nb" } }, blocked),
    ).toThrow();
  });
});

describe("path, query, and target validation", () => {
  it("rejects traversal, encoded separators, backslashes, and control characters", () => {
    for (const path of [
      "/repos/../admin",
      "/repos/%2e%2e/admin",
      "/repos/%2E/admin",
      "/repos/a%2fb",
      "/repos/a%5cb",
      "/repos/a\\b",
      "/repos/%00x",
      "/repos/a\nb",
      "repos/no-slash",
      "/repos/a?x=1",
      "/repos/a#frag",
    ]) {
      expect(() => validateRelativePath(path), path).toThrow();
    }
    expect(validateRelativePath("/repos/acme/site/issues")).toBe("/repos/acme/site/issues");
  });

  it("keeps target origin and base path boundaries", () => {
    const url = buildTargetUrl("https://api.example.test", "/repos/", "/acme/site", "?state=open");
    expect(url).toBe("https://api.example.test/repos/acme/site?state=open");
    expect(buildTargetUrl("https://api.cloudflare.com", "/client/v4/", "/client/v4/zones", "?x=1")).toBe(
      "https://api.cloudflare.com/client/v4/zones?x=1",
    );
    expect(buildTargetUrl("https://api.cloudflare.com", "/client/v4/", "/zones", "?x=1")).toBe(
      "https://api.cloudflare.com/client/v4/zones?x=1",
    );
    expect(buildTargetUrl("https://api.cloudflare.com", "/client/v4/", "/client/v4", "")).toBe(
      "https://api.cloudflare.com/client/v4/",
    );
    expect(() => buildTargetUrl("https://api.example.test", "/repos/", "/x", "?a=#b")).toThrow();
  });

  it("splits raw request URLs without hiding encoded traversal", () => {
    expect(splitRawRequestUrl("https://relay.claimcheck.example.com/v1/http/github/a?x=1")).toEqual({
      rawPath: "/v1/http/github/a",
      rawQuery: "?x=1",
    });
    expect(() => splitRawRequestUrl("https://relay.claimcheck.example.com/a#frag")).toThrow();
  });
});

describe("tokens and redaction", () => {
  it("hashes tokens and compares them in constant time", async () => {
    const token = randomToken(32);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const hash = await sha256Base64Url(token);
    expect(hash).toBe(await sha256Base64Url(token));
    expect(constantTimeEqualStrings(hash, await sha256Base64Url(token))).toBe(true);
    expect(constantTimeEqualStrings(hash, await sha256Base64Url(token + "x"))).toBe(false);
    expect(base64UrlEncode(base64UrlDecode("ab_cd-ef"))).toBe("ab_cd-ef");
    expect(CONNECTION_ID_RE.test("github-read")).toBe(true);
    expect(SESSION_TOKEN_RE.test(`vs_00000000-0000-4000-8000-000000000000.${token}`)).toBe(true);
  });

  it("redacts session tokens, agent tokens, bearer values, and active credentials", () => {
    const text = `token=vs_00000000-0000-4000-8000-000000000000.${randomToken(32)} agent=va_00000000-0000-4000-8000-000000000000.${randomToken(32)} auth=Bearer abcdefghijklmnop secret=top-secret-value`;
    const redacted = redactSecrets(text, ["top-secret-value"]);
    expect(redacted).not.toContain("top-secret-value");
    expect(redacted).not.toContain("abcdefghijklmnop");
    expect(redacted).toContain("vs_<redacted>");
    expect(redacted).toContain("va_<redacted>");
  });
});

describe("Claimcheck rename compatibility", () => {
  it("opens records sealed with the legacy AAD domain", async () => {
    const key = await generateKeyConfig("legacy-key");
    const body = {
      v: 1,
      kind: "http",
      service: "github",
      origin: "https://api.github.com",
      basePath: "/",
      injection: { header: "Authorization", scheme: "Bearer", secret: "legacy-secret" },
      capabilities: { read: { methods: ["GET"] } },
      maxTtlSeconds: 900,
      defaultTtlSeconds: 300,
      allowedRequestHeaders: ["Accept"],
      maxBodyBytes: 1024,
    };
    const aadInput = { connectionId: "github-read", version: 1, service: "github", kind: "http", kid: key.id };
    const envelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: key.publicKey,
      kid: key.id,
      aad: legacyRecordAad(aadInput),
    });
    const opened = await testDecryptHttpRecord({
      env: { VAULT_KEY_CURRENT: JSON.stringify(key), VAULT_KEY_PREVIOUS: "" },
      envelope,
      connectionId: "github-read",
      version: 1,
      service: "github",
      kind: "http",
      blockedHosts: new Set<string>(),
    });
    expect(opened.body.injection.secret).toBe("legacy-secret");
  });
});
