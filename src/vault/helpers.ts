import { readBoundedText } from "../http";

export type JsonParseResult =
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; status: number; error: string };

export async function parseJsonSafe(request: Request, maxBytes: number): Promise<JsonParseResult> {
  let text: string | null;
  try {
    text = await readBoundedText(request, maxBytes);
  } catch {
    return { ok: false, status: 400, error: "invalid_body" };
  }
  if (text === null) return { ok: false, status: 413, error: "request_too_large" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "invalid_request" };
  }
  return { ok: true, value: parsed as Record<string, unknown> };
}
