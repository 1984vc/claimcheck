import { recordAad } from "../shared/aad";
import { sealToPublicKey } from "../crypto/hpke";
import type { CapabilityMap } from "../shared/types";

function metaCsrf(): string {
  return document.querySelector<HTMLMetaElement>('meta[name="csrf-token"]')?.content ?? "";
}

function parseCapabilities(raw: string): CapabilityMap {
  const out: CapabilityMap = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const index = trimmed.indexOf(":");
    if (index <= 0) throw new Error(`capability line needs "name: METHOD, METHOD": ${trimmed}`);
    const name = trimmed.slice(0, index).trim().toLowerCase();
    const methods = trimmed
      .slice(index + 1)
      .split(",")
      .map((method) => method.trim().toUpperCase())
      .filter(Boolean);
    if (!name || methods.length === 0) throw new Error(`capability line is incomplete: ${trimmed}`);
    out[name] = { methods, risk: "read" };
  }
  if (Object.keys(out).length === 0) throw new Error("at least one capability is required");
  // Risk is recomputed by the Worker from the methods; the client value is ignored.
  return out;
}

async function submitConnectionForm(form: HTMLFormElement): Promise<void> {
  const errorBox = document.querySelector<HTMLElement>("#form-error");
  const secretInput = form.querySelector<HTMLInputElement>('input[name="credentialSecret"]');
  const showError = (message: string) => {
    if (errorBox) {
      errorBox.textContent = message;
      errorBox.hidden = false;
    }
  };
  if (errorBox) errorBox.hidden = true;

  const value = (name: string): string =>
    form.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name="${name}"]`)?.value.trim() ?? "";

  try {
    const mode = form.dataset.mode === "rotate" ? "rotate" : "create";
    const id = mode === "rotate" ? (form.dataset.connectionId ?? "") : value("id").toLowerCase();
    const service = mode === "rotate" ? (form.dataset.service ?? "") : value("service").toLowerCase();
    const kind =
      mode === "rotate"
        ? form.dataset.kind ?? "http"
        : ((form.querySelector("#connection-kind") as HTMLSelectElement | null)?.value ?? "http");
    const version = mode === "rotate" ? Number(form.dataset.version ?? "1") : 1;
    if (!id) throw new Error("Connection ID is required");
    if (!service) throw new Error("Service key is required");
    if (!Number.isInteger(version) || version < 1) throw new Error("Invalid version");

    const keyResponse = await fetch("/admin/api/seal-key", {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!keyResponse.ok) throw new Error("Could not load the vault public key");
    const key = (await keyResponse.json()) as { kid: string; publicKey: string };
    if (!key.kid || !key.publicKey) throw new Error("Vault public key response is malformed");

    const requirePasskey = Boolean(
      form.querySelector<HTMLInputElement>('input[name="requirePasskey"]')?.checked,
    );
    let body: Record<string, unknown>;
    if (kind === "postgres") {
      const host = value("pgHost");
      const database = value("pgDatabase");
      const user = value("pgUser");
      const password = value("pgPassword");
      if (!host) throw new Error("Database host is required");
      if (!database) throw new Error("Database name is required");
      if (!user) throw new Error("Database user is required");
      if (!password) throw new Error("Database password is required");
      body = {
        v: 1,
        kind,
        service,
        host,
        port: Number(value("pgPort") || "5432"),
        database,
        user,
        password,
        sslMode: value("pgSslMode") || "verify-full",
        maxTtlSeconds: Number(value("maxTtlSeconds") || "900"),
        defaultTtlSeconds: Number(value("defaultTtlSeconds") || "300"),
        maxBodyBytes: Number(value("maxBodyBytes") || "5242880"),
        requirePasskey,
      };
    } else {
      const secret = value("credentialSecret");
      if (!secret) throw new Error("Credential secret is required");
      let origin = value("origin");
      if (!origin) throw new Error("API URL is required");
      let basePath = value("basePath") || "/";
      try {
        const parsedUrl = new URL(origin);
        if (parsedUrl.pathname && parsedUrl.pathname !== "/" && basePath === "/") {
          basePath = parsedUrl.pathname.endsWith("/") ? parsedUrl.pathname : `${parsedUrl.pathname}/`;
        }
        origin = parsedUrl.origin;
      } catch {
        // Let server/validator report invalid origin if URL parsing fails
      }
      body = {
        v: 1,
        kind,
        service,
        origin,
        basePath,
        injection: {
          header: value("credentialHeader") || "Authorization",
          scheme: value("credentialScheme"),
          secret,
        },
        capabilities: parseCapabilities(value("capabilities")),
        maxTtlSeconds: Number(value("maxTtlSeconds") || "900"),
        defaultTtlSeconds: Number(value("defaultTtlSeconds") || "300"),
        allowedRequestHeaders: value("allowedRequestHeaders")
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean),
        maxBodyBytes: Number(value("maxBodyBytes") || "5242880"),
        requirePasskey,
      };
    }

    const aad = recordAad({ connectionId: id, version, service, kind, kid: key.kid });
    const envelope = await sealToPublicKey({
      plaintext: new TextEncoder().encode(JSON.stringify(body)),
      recipientPublicKey: key.publicKey,
      kid: key.kid,
      aad,
    });

    const payload =
      mode === "rotate"
        ? {
            envelope,
            name: value("name"),
            description: value("description"),
          }
        : {
            id,
            name: value("name"),
            description: value("description"),
            service,
            kind,
            envelope,
          };

    const response = await fetch(form.dataset.endpoint ?? "/admin/connections", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": metaCsrf(),
      },
      body: JSON.stringify(payload),
    });
    const result = (await response.json().catch(() => ({}))) as {
      error?: string;
      detail?: string;
      connectionId?: string;
      reauthUrl?: string;
    };
    if (!response.ok) {
      if (result.reauthUrl) {
        window.location.assign(result.reauthUrl);
        return;
      }
      throw new Error(result.detail || result.error || `Save failed (${response.status})`);
    }
    window.location.assign(`/admin/connections/${encodeURIComponent(result.connectionId ?? id)}`);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Save failed");
  } finally {
    if (secretInput) secretInput.value = "";
    const pgPasswordInput = form.querySelector<HTMLInputElement>('input[name="pgPassword"]');
    if (pgPasswordInput) pgPasswordInput.value = "";
  }
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

const form = document.querySelector<HTMLFormElement>("#connection-form");
if (form) {
  const kindSelect = form.querySelector("#connection-kind") as HTMLSelectElement | null;
  const capabilitiesInput = form.querySelector<HTMLTextAreaElement>("#connection-capabilities");
  const nameInput = form.querySelector<HTMLInputElement>('input[name="name"]');
  const idInput = form.querySelector<HTMLInputElement>('input[name="id"]');
  const serviceInput = form.querySelector<HTMLInputElement>('input[name="service"]');
  const originInput = form.querySelector<HTMLInputElement>('input[name="origin"]');
  const basePathInput = form.querySelector<HTMLInputElement>('input[name="basePath"]');
  const headerInput = form.querySelector<HTMLInputElement>('input[name="credentialHeader"]');
  const schemeInput = form.querySelector<HTMLInputElement>('input[name="credentialScheme"]');
  const idPreview = form.querySelector<HTMLElement>("#connection-id-preview");
  const authPreview = form.querySelector<HTMLElement>("#auth-preview");

  let idTouched = false;
  let serviceTouched = false;

  const updateAuthPreview = (): void => {
    if (!authPreview) return;
    const h = headerInput?.value.trim() || "Authorization";
    const s = schemeInput?.value.trim() ?? "";
    authPreview.textContent = s ? `${h}: ${s} …` : `${h}: …`;
  };

  const syncIdFromName = (): void => {
    if (!nameInput || !idInput || idTouched) return;
    const slug = slugify(nameInput.value);
    idInput.value = slug;
    if (idPreview) idPreview.textContent = slug || "auto-generated";
    if (serviceInput && !serviceTouched && slug) {
      serviceInput.value = slug.split("-")[0] ?? slug;
    }
  };

  nameInput?.addEventListener("input", syncIdFromName);
  idInput?.addEventListener("input", () => {
    idTouched = idInput.value.trim().length > 0;
    if (idPreview) idPreview.textContent = idInput.value.trim() || "auto-generated";
  });
  serviceInput?.addEventListener("input", () => {
    serviceTouched = serviceInput.value.trim().length > 0;
  });
  headerInput?.addEventListener("input", updateAuthPreview);
  schemeInput?.addEventListener("input", updateAuthPreview);
  updateAuthPreview();

  const applyKind = (kind: string): void => {
    for (const field of form.querySelectorAll<HTMLElement>("[data-kind-field]")) {
      field.hidden = field.dataset.kindField !== kind;
    }
    if (capabilitiesInput) {
      capabilitiesInput.disabled = kind === "postgres";
    }
  };

  if (kindSelect) {
    kindSelect.addEventListener("change", () => applyKind(kindSelect.value));
    applyKind(kindSelect.value);
  }

  const presets: Record<
    string,
    { kind: "http" | "postgres"; service: string; name?: string; origin?: string; basePath?: string; header?: string; scheme?: string }
  > = {
    cloudflare: { kind: "http", service: "cloudflare", name: "Cloudflare", origin: "https://api.cloudflare.com/client/v4/", basePath: "/client/v4/", header: "Authorization", scheme: "Bearer" },
    github: { kind: "http", service: "github", name: "GitHub", origin: "https://api.github.com", basePath: "/", header: "Authorization", scheme: "Bearer" },
    vercel: { kind: "http", service: "vercel", name: "Vercel", origin: "https://api.vercel.com", basePath: "/", header: "Authorization", scheme: "Bearer" },
    fly: { kind: "http", service: "fly", name: "Fly Machines", origin: "https://api.machines.dev/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
    "fly-machines": { kind: "http", service: "fly", name: "Fly Machines", origin: "https://api.machines.dev/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
    "fly-registry": { kind: "http", service: "fly-registry", name: "Fly Registry", origin: "https://registry.fly.io/v2/", basePath: "/v2/", header: "Authorization", scheme: "Basic" },
    openai: { kind: "http", service: "openai", name: "OpenAI", origin: "https://api.openai.com/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
    anthropic: { kind: "http", service: "anthropic", name: "Anthropic", origin: "https://api.anthropic.com/v1/", basePath: "/v1/", header: "x-api-key", scheme: "" },
    stripe: { kind: "http", service: "stripe", name: "Stripe", origin: "https://api.stripe.com/v1/", basePath: "/v1/", header: "Authorization", scheme: "Bearer" },
    linear: { kind: "http", service: "linear", name: "Linear", origin: "https://api.linear.app", basePath: "/", header: "Authorization", scheme: "" },
    postgres: { kind: "postgres", service: "postgres", name: "Postgres" },
    custom: { kind: "http", service: "", origin: "", basePath: "/", header: "Authorization", scheme: "Bearer" },
  };

  const presetButtons = Array.from(form.querySelectorAll<HTMLButtonElement>("[data-preset]"));
  for (const btn of presetButtons) {
    btn.addEventListener("click", () => {
      const key = btn.dataset.preset ?? "custom";
      const preset = presets[key];
      if (!preset) return;
      for (const b of presetButtons) b.classList.toggle("active", b === btn);
      if (kindSelect) {
        kindSelect.value = preset.kind;
        applyKind(preset.kind);
      }
      if (serviceInput && preset.service) {
        serviceInput.value = preset.service;
        serviceTouched = true;
      }
      if (nameInput && preset.name && (!nameInput.value.trim() || Object.values(presets).some((p) => p.name === nameInput.value.trim()))) {
        nameInput.value = preset.name;
        idTouched = false;
        syncIdFromName();
      }
      if (preset.kind === "http") {
        if (originInput && preset.origin !== undefined) originInput.value = preset.origin;
        if (basePathInput && preset.basePath !== undefined) basePathInput.value = preset.basePath;
        if (headerInput && preset.header !== undefined) headerInput.value = preset.header;
        if (schemeInput && preset.scheme !== undefined) schemeInput.value = preset.scheme;
        updateAuthPreview();
      }
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (idInput && !idInput.value.trim() && nameInput?.value.trim()) {
      idInput.value = slugify(nameInput.value);
    }
    void submitConnectionForm(form);
  });
}

for (const element of document.querySelectorAll<HTMLFormElement>("form[data-confirm]")) {
  element.addEventListener("submit", (event) => {
    if (element.dataset.skipConfirm === "1") return;
    const message = element.dataset.confirm ?? "Are you sure?";
    if (!window.confirm(message)) event.preventDefault();
  });
}

for (const form of document.querySelectorAll<HTMLFormElement>("form[data-passkey-delete]")) {
  const button = form.querySelector<HTMLButtonElement>('button[type="submit"]');
  if (!button) continue;
  button.addEventListener("click", async (event) => {
    event.preventDefault();
    if (!window.confirm(form.dataset.confirm ?? "Remove this passkey?")) return;
    button.disabled = true;
    try {
      const manage = await getManageAssertion();
      if (!manage) throw new Error("No registered passkey is available for verification");
      setHiddenField(form, "manageChallengeId", manage.challengeId);
      setHiddenField(form, "manageCredentialId", manage.credentialId);
      setHiddenField(form, "manageClientDataJSON", manage.clientDataJSON);
      setHiddenField(form, "manageAuthenticatorData", manage.authenticatorData);
      setHiddenField(form, "manageSignature", manage.signature);
      setHiddenField(form, "manageUserHandle", manage.userHandle);
      form.dataset.skipConfirm = "1";
      form.requestSubmit(button);
    } catch (error) {
      button.disabled = false;
      window.alert(error instanceof Error ? error.message : "Passkey verification failed");
    }
  });
}

// ── Passkeys (WebAuthn) ─────────────────────────────────────────────────────

function b64urlToBuffer(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function bufferToB64url(value: ArrayBuffer | ArrayBufferView): string {
  const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function showBox(id: string, message: string | null): void {
  const box = document.querySelector<HTMLElement>(`#${id}`);
  if (!box) return;
  if (!message) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.textContent = message;
  box.hidden = false;
}

async function jsonOrError(response: Response): Promise<Record<string, unknown>> {
  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    if (typeof data.reauthUrl === "string" && data.reauthUrl) {
      window.location.assign(data.reauthUrl);
    }
    const message =
      typeof data.detail === "string"
        ? data.detail
        : typeof data.error === "string"
          ? data.error
          : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return data;
}

interface ManageAssertion {
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string;
}

function setHiddenField(form: HTMLFormElement, name: string, value: string): void {
  let field = form.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (!field) {
    field = document.createElement("input");
    field.type = "hidden";
    field.name = name;
    form.appendChild(field);
  }
  field.value = value;
}

async function collectAssertion(data: Record<string, unknown>): Promise<ManageAssertion> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error("This browser does not support passkeys (WebAuthn)");
  }
  const publicKey = data.publicKey as {
    challenge: string;
    allowCredentials?: Array<{ type: string; id: string; transports?: string[] }>;
  };
  const requestOptions = {
    ...publicKey,
    challenge: b64urlToBuffer(publicKey.challenge),
    allowCredentials: (publicKey.allowCredentials ?? []).map((entry) => ({
      ...entry,
      id: b64urlToBuffer(entry.id),
    })),
  };
  const credential = (await navigator.credentials.get({
    publicKey: requestOptions as unknown as PublicKeyCredentialRequestOptions,
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("Passkey verification was cancelled");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    challengeId: String(data.challengeId ?? ""),
    credentialId: credential.id,
    clientDataJSON: bufferToB64url(response.clientDataJSON),
    authenticatorData: bufferToB64url(response.authenticatorData),
    signature: bufferToB64url(response.signature),
    userHandle: response.userHandle ? bufferToB64url(response.userHandle) : "",
  };
}

async function getManageAssertion(): Promise<ManageAssertion | null> {
  const response = await fetch("/account/passkeys/manage/options", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": metaCsrf() },
  });
  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (response.status === 409 && data.error === "no_passkeys") return null;
  if (!response.ok) {
    throw new Error(typeof data.error === "string" ? data.error : `Request failed (${response.status})`);
  }
  return collectAssertion(data);
}

const registerPasskeyButton = document.querySelector<HTMLButtonElement>("#passkey-register");
if (registerPasskeyButton) {
  registerPasskeyButton.addEventListener("click", async () => {
    showBox("passkey-error", null);
    showBox("passkey-status", null);
    registerPasskeyButton.disabled = true;
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        throw new Error("This browser does not support passkeys (WebAuthn)");
      }
      // If a passkey already exists, prove possession of one before adding another.
      const manage = await getManageAssertion();
      const options = await jsonOrError(
        await fetch("/account/passkeys/options", {
          method: "POST",
          credentials: "same-origin",
          headers: { "X-CSRF-Token": metaCsrf() },
        }),
      );
      const publicKey = options.publicKey as {
        challenge: string;
        user: { id: string; name: string; displayName: string };
        excludeCredentials?: Array<{ type: string; id: string; transports?: string[] }>;
      };
      const creationOptions = {
        ...publicKey,
        challenge: b64urlToBuffer(publicKey.challenge),
        user: { ...publicKey.user, id: b64urlToBuffer(publicKey.user.id) },
        excludeCredentials: (publicKey.excludeCredentials ?? []).map((entry) => ({
          ...entry,
          id: b64urlToBuffer(entry.id),
        })),
      };
      const credential = (await navigator.credentials.create({
        publicKey: creationOptions as unknown as PublicKeyCredentialCreationOptions,
      })) as PublicKeyCredential | null;
      if (!credential) throw new Error("Passkey registration was cancelled");
      const response = credential.response as AuthenticatorAttestationResponse;
      const transports = typeof response.getTransports === "function" ? response.getTransports() : [];
      const name = document.querySelector<HTMLInputElement>("#passkey-name")?.value.trim() ?? "";
      await jsonOrError(
        await fetch("/account/passkeys/register", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": metaCsrf() },
          body: JSON.stringify({
            challengeId: options.challengeId,
            name,
            credential: {
              id: credential.id,
              rawId: bufferToB64url(credential.rawId),
              type: credential.type,
              response: {
                clientDataJSON: bufferToB64url(response.clientDataJSON),
                attestationObject: bufferToB64url(response.attestationObject),
                transports,
              },
            },
            ...(manage
              ? {
                  manageChallengeId: manage.challengeId,
                  manageCredentialId: manage.credentialId,
                  manageClientDataJSON: manage.clientDataJSON,
                  manageAuthenticatorData: manage.authenticatorData,
                  manageSignature: manage.signature,
                  manageUserHandle: manage.userHandle,
                }
              : {}),
          }),
        }),
      );
      window.location.reload();
    } catch (error) {
      showBox(
        "passkey-error",
        error instanceof Error ? error.message : "Could not register the passkey",
      );
      registerPasskeyButton.disabled = false;
    }
  });
}

const approveForm = document.querySelector<HTMLFormElement>("#approve-form");
if (approveForm) {
  let passkeyVerified = false;
  approveForm.addEventListener("submit", async (event) => {
    if (passkeyVerified) return;
    const submitter = (event as SubmitEvent).submitter as HTMLButtonElement | null;
    if (submitter?.value === "deny") return;
    const selected = Array.from(
      approveForm.querySelectorAll<HTMLInputElement>('input[name="item"]:checked'),
    );
    if (!selected.some((input) => input.dataset.requirePasskey === "1")) return;

    event.preventDefault();
    showBox("approve-error", null);
    const requestId = approveForm.dataset.requestId ?? "";
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        throw new Error("This browser does not support passkeys (WebAuthn)");
      }
      const options = await jsonOrError(
        await fetch(`/approve/${encodeURIComponent(requestId)}/passkey/options`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "X-CSRF-Token": metaCsrf() },
        }),
      );
      const publicKey = options.publicKey as {
        challenge: string;
        allowCredentials?: Array<{ type: string; id: string; transports?: string[] }>;
      };
      const requestOptions = {
        ...publicKey,
        challenge: b64urlToBuffer(publicKey.challenge),
        allowCredentials: (publicKey.allowCredentials ?? []).map((entry) => ({
          ...entry,
          id: b64urlToBuffer(entry.id),
        })),
      };
      const credential = (await navigator.credentials.get({
        publicKey: requestOptions as unknown as PublicKeyCredentialRequestOptions,
      })) as PublicKeyCredential | null;
      if (!credential) throw new Error("Passkey verification was cancelled");
      const response = credential.response as AuthenticatorAssertionResponse;
      const setHidden = (name: string, value: string) => {
        let field = approveForm.querySelector<HTMLInputElement>(`input[name="${name}"]`);
        if (!field) {
          field = document.createElement("input");
          field.type = "hidden";
          field.name = name;
          approveForm.appendChild(field);
        }
        field.value = value;
      };
      setHidden("passkeyChallengeId", String(options.challengeId ?? ""));
      setHidden("passkeyId", credential.id);
      setHidden("passkeyClientDataJSON", bufferToB64url(response.clientDataJSON));
      setHidden("passkeyAuthenticatorData", bufferToB64url(response.authenticatorData));
      setHidden("passkeySignature", bufferToB64url(response.signature));
      setHidden("passkeyUserHandle", response.userHandle ? bufferToB64url(response.userHandle) : "");
      passkeyVerified = true;
      if (submitter) approveForm.requestSubmit(submitter);
      else approveForm.requestSubmit();
    } catch (error) {
      showBox(
        "approve-error",
        error instanceof Error ? error.message : "Passkey verification failed",
      );
    }
  });
}

// ── Copy-to-clipboard fields ─────────────────────────────────────────────────

for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-copy-target]")) {
  button.addEventListener("click", async () => {
    const selector = button.dataset.copyTarget ?? "";
    const input = selector ? document.querySelector<HTMLInputElement>(selector) : null;
    if (!input) return;
    const original = button.textContent;
    try {
      await navigator.clipboard.writeText(input.value);
      input.select();
      button.textContent = "Copied";
      window.setTimeout(() => {
        button.textContent = original;
      }, 1600);
    } catch {
      input.select();
      button.textContent = "Select and copy";
    }
  });
}

// ── Local timestamp formatting ──────────────────────────────────────────────

const timeFormatter = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});

for (const el of document.querySelectorAll<HTMLTimeElement>("time[data-epoch]")) {
  const epoch = Number(el.dataset.epoch);
  if (Number.isFinite(epoch) && epoch > 0) {
    el.textContent = timeFormatter.format(new Date(epoch));
  }
}
