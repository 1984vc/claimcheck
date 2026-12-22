import { describe, expect, it } from "vitest";
import { SoftAuthenticator } from "./webauthn-authenticator";
import { verifyAssertion, verifyRegistration, WebAuthnError } from "../src/webauthn/verify";
import { legacyWebauthnUserId, webauthnConfig, webauthnUserId } from "../src/webauthn/config";

const rpId = "claimcheck.example.com";
const origin = "https://claimcheck.example.com";

describe("WebAuthn verification", () => {
  it("derives origin and relying party from VAULT_PUBLIC_URL", () => {
    const config = webauthnConfig({ VAULT_PUBLIC_URL: "https://claimcheck.example.com" });
    expect(config).toMatchObject({ rpId: "claimcheck.example.com", origin: "https://claimcheck.example.com" });
    expect(webauthnConfig({ VAULT_PUBLIC_URL: "http://localhost:8787" })).toMatchObject({
      rpId: "localhost",
      origin: "http://localhost:8787",
    });
  });

  it("verifies registration and requires user presence, verification, and consumed authData", async () => {
    const authenticator = await SoftAuthenticator.create();
    const challenge = "registration-challenge";
    const response = await authenticator.makeRegistration({ challenge, rpId, origin });
    const verified = await verifyRegistration({
      response,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(verified.credentialId).toBe(authenticator.credentialIdBase64Url);
    expect(verified.publicKeyJwk).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(verified.alg).toBe(-7);
    expect(verified.backedUp).toBe(false);

    const noUv = await authenticator.makeRegistration({ challenge, rpId, origin, userVerified: false });
    await expect(
      verifyRegistration({ response: noUv, expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: rpId }),
    ).rejects.toBeInstanceOf(WebAuthnError);
    await expect(
      verifyRegistration({ response, expectedChallenge: "wrong", expectedOrigin: origin, expectedRpId: rpId }),
    ).rejects.toThrow(/challenge/);
    await expect(
      verifyRegistration({ response, expectedChallenge: challenge, expectedOrigin: "https://evil.example", expectedRpId: rpId }),
    ).rejects.toThrow(/origin/);
    await expect(
      verifyRegistration({ response, expectedChallenge: challenge, expectedOrigin: origin, expectedRpId: "evil.example" }),
    ).rejects.toThrow(/relying party/);
  });

  it("verifies assertions, checks UV, counter, challenge, origin, and signature", async () => {
    const authenticator = await SoftAuthenticator.create();
    const registrationChallenge = "reg-challenge";
    const registration = await authenticator.makeRegistration({ challenge: registrationChallenge, rpId, origin });
    const registered = await verifyRegistration({
      response: registration,
      expectedChallenge: registrationChallenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    const challenge = "approval-challenge";
    const userHandle = await webauthnUserId("dev:admin@example.com");
    const assertion = await authenticator.makeAssertion({
      challenge,
      rpId,
      origin,
      signCount: 4,
      userHandle,
    });
    const verified = await verifyAssertion({
      response: assertion,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credentialId: registered.credentialId,
      publicKeyJwk: registered.publicKeyJwk,
      alg: registered.alg,
      storedSignCount: 3,
      expectedUserHandle: userHandle,
    });
    expect(verified.newSignCount).toBe(4);

    const base = {
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRpId: rpId,
      credentialId: registered.credentialId,
      publicKeyJwk: registered.publicKeyJwk,
      alg: -7,
      storedSignCount: 3,
      expectedUserHandle: userHandle,
    };
    const noUv = await authenticator.makeAssertion({ challenge, rpId, origin, signCount: 5, userVerified: false });
    await expect(verifyAssertion({ ...base, response: noUv })).rejects.toThrow(/user verification/);
    const staleCounter = await authenticator.makeAssertion({ challenge, rpId, origin, signCount: 3, userHandle });
    await expect(verifyAssertion({ ...base, response: staleCounter })).rejects.toThrow(/counter/);
    // A counter regression to zero must also be rejected once a nonzero counter was seen.
    const zeroCounter = await authenticator.makeAssertion({ challenge, rpId, origin, signCount: 0, userHandle });
    await expect(verifyAssertion({ ...base, response: zeroCounter })).rejects.toThrow(/counter/);
    const tampered = await authenticator.makeAssertion({ challenge, rpId, origin, signCount: 5, userHandle, tamperSignature: true });
    await expect(verifyAssertion({ ...base, response: tampered })).rejects.toThrow(/signature/);
    const otherKey = await SoftAuthenticator.create();
    const wrongKey = await otherKey.makeAssertion({ challenge, rpId, origin, signCount: 5 });
    await expect(
      verifyAssertion({ ...base, response: { ...wrongKey, id: registered.credentialId, rawId: registered.credentialId } }),
    ).rejects.toThrow(/signature/);
    const wrongUserHandle = await authenticator.makeAssertion({ challenge, rpId, origin, signCount: 5, userHandle: "d3Jvbmc" });
    await expect(verifyAssertion({ ...base, response: wrongUserHandle })).rejects.toThrow(/user handle/);
    const wrongOrigin = await authenticator.makeAssertion({ challenge, rpId, origin: "https://evil.example", signCount: 5, userHandle });
    await expect(verifyAssertion({ ...base, response: wrongOrigin })).rejects.toThrow(/origin/);
    await expect(
      verifyAssertion({ ...base, response: assertion, expectedChallenge: "different" }),
    ).rejects.toThrow(/challenge/);
  });

  it("accepts both current and legacy user handles during assertion", async () => {
    const authenticator = await SoftAuthenticator.create();
    const registration = await authenticator.makeRegistration({ challenge: "reg-handle", rpId, origin });
    const registered = await verifyRegistration({
      response: registration,
      expectedChallenge: "reg-handle",
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    const current = await webauthnUserId("dev:admin@example.com");
    const legacy = await legacyWebauthnUserId("dev:admin@example.com");
    expect(current).not.toBe(legacy);
    const assertion = await authenticator.makeAssertion({
      challenge: "assert-handle",
      rpId,
      origin,
      signCount: 2,
      userHandle: legacy,
    });
    const verified = await verifyAssertion({
      response: assertion,
      expectedChallenge: "assert-handle",
      expectedOrigin: origin,
      expectedRpId: rpId,
      credentialId: registered.credentialId,
      publicKeyJwk: registered.publicKeyJwk,
      alg: registered.alg,
      storedSignCount: 1,
      expectedUserHandle: [current, legacy],
    });
    expect(verified.newSignCount).toBe(2);
  });
});
