/**
 * Typed access to the payroll API.
 *
 * The JWT lives in an HttpOnly cookie the page cannot read, so every request
 * sends credentials and echoes the CSRF cookie in a header. A 401 triggers one
 * refresh attempt before the caller is told the session has gone.
 */

/**
 * Where the API lives.
 *
 * In production this is deliberately the empty string: the frontend's nginx
 * reverse-proxies /api/* to the API service, so the browser talks to one
 * origin. That is what keeps the session cookie `SameSite=Strict` -- a PaaS
 * hostname such as *.run.app sits on the Public Suffix List, so a separate API
 * subdomain would be cross-site and the cookie would simply never be sent.
 * Same-origin also means no CORS and a CSP that never has to name a host.
 *
 * A non-empty value (local development, or a split deployment) still works.
 */
const CONFIGURED = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim();

export const API_BASE: string =
  CONFIGURED === undefined ? "http://127.0.0.1:8001" : CONFIGURED;

/** Resolves an API path against the configured base, or the current origin. */
function apiUrl(path: string): URL {
  if (path.startsWith("http://") || path.startsWith("https://")) {
    return new URL(path);
  }
  // `new URL("/api/...")` throws without a base, which is exactly the
  // same-origin case, so fall back to the page's own origin.
  return API_BASE === ""
    ? new URL(path, window.location.origin)
    : new URL(`${API_BASE}${path}`);
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

let refreshing: Promise<boolean> | null = null;

async function refreshSession(): Promise<boolean> {
  if (refreshing === null) {
    refreshing = (async () => {
      try {
        const response = await fetch(apiUrl("/api/v1/auth/refresh"), {
          method: "POST",
          credentials: "include",
          headers: csrfHeaders("POST", "csrf_refresh_token"),
        });
        return response.ok;
      } catch {
        return false;
      } finally {
        // Let the next 401 try again rather than caching a stale verdict.
        setTimeout(() => {
          refreshing = null;
        }, 0);
      }
    })();
  }
  return refreshing;
}

function csrfHeaders(method: string, cookieName = "csrf_access_token"): HeadersInit {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (!["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())) {
    const token = readCookie(cookieName);
    if (token) headers["X-CSRF-TOKEN"] = token;
  }
  return headers;
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined>;
  signal?: AbortSignal;
  /** Set false for the refresh endpoint itself, to avoid recursion. */
  retryOnUnauthorized?: boolean;
}

export async function request<T = unknown>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const url = apiUrl(path);
  for (const [key, value] of Object.entries(options.query ?? {})) {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  }

  const send = async (): Promise<Response> =>
    fetch(url.toString(), {
      method,
      credentials: "include",
      signal: options.signal ?? null,
      headers: {
        ...csrfHeaders(method),
        ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: options.body === undefined ? null : JSON.stringify(options.body),
    });

  let response: Response;
  try {
    response = await send();
  } catch (error) {
    throw new ApiError(
      0,
      "network_unreachable",
      "The payroll service could not be reached. Check that it is running, then try again.",
      error,
    );
  }

  if (response.status === 401 && (options.retryOnUnauthorized ?? true)) {
    if (await refreshSession()) {
      response = await send();
    }
  }

  if (response.status === 204 || response.headers.get("Content-Length") === "0") {
    return undefined as T;
  }

  let body: unknown;
  const text = await response.text();
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = { raw: text };
  }

  if (!response.ok) {
    const error = (body as { error?: { code?: string; message?: string; details?: unknown } })
      ?.error;
    throw new ApiError(
      response.status,
      error?.code ?? "unknown_error",
      error?.message ?? `Request failed with status ${response.status}.`,
      error?.details,
    );
  }
  return body as T;
}

export const api = {
  get: <T>(path: string, query?: RequestOptions["query"]) =>
    request<T>(path, { method: "GET", query }),
  post: <T>(path: string, body?: unknown) => request<T>(path, { method: "POST", body }),
  patch: <T>(path: string, body?: unknown) => request<T>(path, { method: "PATCH", body }),
};

/** Unwraps `{"batch": {...}}`-style envelopes the API uses for some resources. */
export function unwrap<T>(body: unknown, ...keys: string[]): T {
  if (body && typeof body === "object") {
    for (const key of keys) {
      const value = (body as Record<string, unknown>)[key];
      if (value && typeof value === "object") return value as T;
    }
  }
  return body as T;
}
