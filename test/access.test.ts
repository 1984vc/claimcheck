import { describe, expect, it } from "vitest";
import { env } from "cloudflare:test";
import { verifyAccessJwt, isAdmin } from "../src/auth";

const testBindings = env as unknown as Record<string, string>;
const privateJwk = JSON.parse(testBindings.TEST_ACCESS_PRIVATE_JWK!) as JsonWebKey;

function b64url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function signJwt(payload: Record<string, unknown>, kid = "test-access-key"): Promise<string> {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
  const body = b64url(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(`${header}.${body}`),
  );
  return `${header}.${body}.${b64url(new Uint8Array(signature))}`;
}

const now = Math.floor(Date.now() / 1000);
const baseClaims = {
  iss: "https://team-test.cloudflareaccess.com",
  aud: ["aud-test"],
  sub: "access-user-123",
  email: "Person@Example.com",
  name: "Person",
  iat: now,
  nbf: now,
  exp: now + 3600,
};
const accessEnv = { ACCESS_TEAM_DOMAIN: "team-test", ACCESS_AUD: "aud-test" } as const;

describe("Cloudflare Access JWT verification", () => {
  it("accepts a valid, correctly scoped RS256 Access assertion", async () => {
    const token = await signJwt(baseClaims);
    const identity = await verifyAccessJwt(token, accessEnv, Date.now());
    expect(identity).toMatchObject({
      sub: "access-user-123",
      email: "person@example.com",
      name: "Person",
      source: "access",
    });
  });

  it("rejects wrong audience, issuer, expiry, and tampered tokens", async () => {
    const wrongAud = await signJwt({ ...baseClaims, aud: ["other-app"] });
    expect(await verifyAccessJwt(wrongAud, accessEnv, Date.now())).toBeNull();

    const wrongIssuer = await signJwt({ ...baseClaims, iss: "https://evil.cloudflareaccess.com" });
    expect(await verifyAccessJwt(wrongIssuer, accessEnv, Date.now())).toBeNull();

    const expired = await signJwt({ ...baseClaims, iat: now - 7200, nbf: now - 7200, exp: now - 60 });
    expect(await verifyAccessJwt(expired, accessEnv, Date.now())).toBeNull();

    const missingIat = await signJwt({ ...baseClaims, iat: undefined });
    expect(await verifyAccessJwt(missingIat, accessEnv, Date.now())).toBeNull();

    const [header, payload, signature] = (await signJwt(baseClaims)).split(".");
    const tamperedPayload = b64url(
      JSON.stringify({ ...baseClaims, email: "attacker@evil.example" }),
    );
    expect(await verifyAccessJwt(`${header}.${tamperedPayload}.${signature}`, accessEnv, Date.now())).toBeNull();
  });

  it("rejects unknown key ids and unsigned/wrong-alg tokens", async () => {
    const unknownKid = await signJwt(baseClaims, "unknown-kid");
    expect(await verifyAccessJwt(unknownKid, accessEnv, Date.now())).toBeNull();

    const header = b64url(JSON.stringify({ alg: "none", typ: "JWT" }));
    const body = b64url(JSON.stringify(baseClaims));
    expect(await verifyAccessJwt(`${header}.${body}.`, accessEnv, Date.now())).toBeNull();
    expect(await verifyAccessJwt("not-a-jwt", accessEnv, Date.now())).toBeNull();
    expect(await verifyAccessJwt(await signJwt(baseClaims), { ACCESS_TEAM_DOMAIN: "", ACCESS_AUD: "" }, Date.now())).toBeNull();
  });

  it("keeps the admin allowlist separate from Access sign-in", () => {
    const person = { sub: "access-user-123", email: "person@example.com", name: "", iat: 0, source: "access" as const };
    expect(isAdmin(person, { ADMIN_EMAILS: "", ADMIN_SUBS: "" })).toBe(false);
    expect(isAdmin(person, { ADMIN_EMAILS: "PERSON@EXAMPLE.COM", ADMIN_SUBS: "" })).toBe(true);
    expect(isAdmin(person, { ADMIN_EMAILS: "", ADMIN_SUBS: "access-user-123" })).toBe(true);
    expect(isAdmin(person, { ADMIN_EMAILS: "admin@example.com", ADMIN_SUBS: "" })).toBe(false);
  });
});
