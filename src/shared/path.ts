export class PathValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PathValidationError";
  }
}

const FORBIDDEN_PATH_PATTERN = /\.\.|\\|%(?:2e|2f|5c|00)/i;
const CONTROL_PATTERN = /[\u0000-\u001f\u007f]/;

/**
 * Validates an untrusted path relative to the connection route (no leading
 * connection prefix). Rejects traversal, encoded separators, backslashes,
 * NUL/control characters, and fragments.
 */
export function validateRelativePath(rawPath: string): string {
  if (typeof rawPath !== "string") throw new PathValidationError("path must be a string");
  if (rawPath.length > 4096) throw new PathValidationError("path is too long");
  if (!rawPath.startsWith("/")) throw new PathValidationError("path must start with /");
  if (rawPath.includes("#") || rawPath.includes("?") || CONTROL_PATTERN.test(rawPath)) {
    throw new PathValidationError("path contains disallowed characters");
  }
  if (FORBIDDEN_PATH_PATTERN.test(rawPath)) {
    throw new PathValidationError("path contains a forbidden sequence");
  }
  try {
    // One decoding pass catches double-encoded separators after another layer
    // decodes them. If decoding itself fails, reject.
    const decoded = decodeURIComponent(rawPath);
    if (FORBIDDEN_PATH_PATTERN.test(decoded) || CONTROL_PATTERN.test(decoded)) {
      throw new PathValidationError("path contains a forbidden sequence after decoding");
    }
  } catch (error) {
    if (error instanceof PathValidationError) throw error;
    throw new PathValidationError("path is not valid percent-encoding");
  }
  return rawPath;
}

/** Validates raw query including the leading '?' (or empty). Fragments are rejected. */
export function validateRawQuery(rawQuery: string): string {
  if (rawQuery === "") return "";
  if (!rawQuery.startsWith("?")) throw new PathValidationError("query must start with ?");
  if (rawQuery.length > 4096) throw new PathValidationError("query is too long");
  if (rawQuery.includes("#") || CONTROL_PATTERN.test(rawQuery)) {
    throw new PathValidationError("query contains disallowed characters");
  }
  return rawQuery;
}

export function buildTargetUrl(origin: string, basePath: string, relativePath: string, rawQuery: string): string {
  const validatedQuery = validateRawQuery(rawQuery);
  const target = new URL(origin);
  // Accept either a path relative to the connection's basePath or a path that
  // already includes basePath. This avoids double-prefixing common API roots
  // such as /client/v4/ or /v1/ without allowing any path outside basePath.
  let suffix = relativePath.replace(/^\/+/, "");
  if (basePath !== "/") {
    const withoutSlash = basePath.slice(0, -1);
    if (relativePath === withoutSlash || relativePath === `${withoutSlash}/`) {
      suffix = "";
    } else if (relativePath.startsWith(basePath)) {
      suffix = relativePath.slice(basePath.length).replace(/^\/+/, "");
    }
  }
  const joined = basePath + suffix;
  target.pathname = joined;
  target.search = validatedQuery;
  if (target.origin !== origin) throw new PathValidationError("target origin changed");
  if (!target.pathname.startsWith(basePath)) throw new PathValidationError("target escaped base path");
  return target.toString();
}

/**
 * Extract the raw request-target from a URL string without letting URL
 * normalization hide encoded traversal. Returns path and query separately.
 */
export function splitRawRequestUrl(urlString: string): { rawPath: string; rawQuery: string } {
  const authorityEnd = urlString.indexOf("/", urlString.indexOf("//") + 2);
  if (authorityEnd < 0) return { rawPath: "/", rawQuery: "" };
  const rest = urlString.slice(authorityEnd);
  const hashIndex = rest.indexOf("#");
  if (hashIndex >= 0) throw new PathValidationError("fragments are not allowed");
  const queryIndex = rest.indexOf("?");
  if (queryIndex >= 0) {
    return { rawPath: rest.slice(0, queryIndex), rawQuery: rest.slice(queryIndex) };
  }
  return { rawPath: rest, rawQuery: "" };
}
