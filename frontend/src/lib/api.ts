/**
 * Typed access to the payroll API.
 *
 * The JWT lives in an HttpOnly cookie the page cannot read, so every request
 * sends credentials and echoes the CSRF cookie in a header. A 401 triggers one
 * refresh attempt before the caller is told the session has gone.
 */

export const API_BASE: string =
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? "http://127.0.0.1:8001";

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
        const response = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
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
  const url = new URL(path.startsWith("http") ? path : `${API_BASE}${path}`);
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
