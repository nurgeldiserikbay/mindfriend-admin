export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  /** One key per user intent; a retry of the same intent reuses it. */
  idempotencyKey?: string;
  ifMatch?: string;
}

export type Fetch = (input: string, init: RequestInit) => Promise<Response>;

/**
 * Admin API client. The session lives in an HttpOnly cookie the page cannot
 * read; the CSRF token is kept in memory only, never in browser storage
 * (doc 37), so a reload means signing in again.
 */
export class AdminApi {
  csrf: string | null = null;

  constructor(
    private readonly fetchImpl: Fetch = (i, r) => fetch(i, r),
    private readonly base = '/admin/v1',
  ) {}

  /** Forgets the CSRF token; the cookie is cleared by logout or expiry. */
  forget() {
    this.csrf = null;
  }

  async request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const method = opts.method ?? 'GET';
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET' && this.csrf) headers['X-CSRF-Token'] = this.csrf;
    if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;
    if (opts.ifMatch) headers['If-Match'] = `"${opts.ifMatch}"`;
    const res = await this.fetchImpl(this.base + path, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      credentials: 'same-origin',
      cache: 'no-store',
    });
    const json = (await res.json().catch(() => null)) as
      (T & { code?: string; message?: string }) | null;
    if (!res.ok) {
      throw new ApiError(
        res.status,
        json?.code ?? 'error',
        json?.message ?? 'Запрос не выполнен',
      );
    }
    return json as T;
  }
}

export const newKey = () => crypto.randomUUID();
