import { render } from '@testing-library/react';
import { AdminApi, type Fetch } from '../src/api';
import { App } from '../src/App';
import type { WebAuthnPort } from '../src/auth';

export interface Call {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

type Handler = (call: Call) => { status?: number; json: unknown } | undefined;

/** In-memory admin API: handlers are matched by "METHOD /path" (query ignored). */
export function fakeServer(handlers: Record<string, Handler>) {
  const calls: Call[] = [];
  const fetchImpl: Fetch = async (input, init) => {
    const path = input.replace('/admin/v1', '');
    const call: Call = {
      method: init.method ?? 'GET',
      path,
      headers: (init.headers ?? {}) as Record<string, string>,
      body: init.body ? JSON.parse(init.body as string) : undefined,
    };
    calls.push(call);
    const route = `${call.method} ${path.split('?')[0]}`;
    const h =
      handlers[route] ??
      Object.entries(handlers).find(([k]) => {
        const re = new RegExp('^' + k.replace(/:[a-z]+/g, '[^/]+') + '$');
        return re.test(route);
      })?.[1];
    const out = h?.(call) ?? {
      status: 404,
      json: { code: 'not_found', message: 'Not found' },
    };
    return new Response(JSON.stringify(out.json), {
      status: out.status ?? 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };
  return { calls, api: new AdminApi(fetchImpl) };
}

export const fakeWebAuthn = (): WebAuthnPort & { uses: string[] } => {
  const uses: string[] = [];
  return {
    uses,
    authenticate: async (opts) => {
      uses.push(`auth:${opts.optionsJSON.challenge}`);
      return {
        id: 'cred1',
        rawId: 'cred1',
        type: 'public-key',
        clientExtensionResults: {},
        response: {
          clientDataJSON: 'Y2Q',
          authenticatorData: 'YWQ',
          signature: 'c2ln',
          userHandle: 'dWg',
        },
      };
    },
    register: async (opts) => {
      uses.push(`register:${opts.optionsJSON.challenge}`);
      return {
        id: 'new1',
        rawId: 'new1',
        type: 'public-key',
        clientExtensionResults: {},
        response: {
          clientDataJSON: 'Y2Q',
          attestationObject: 'YXR0',
          transports: ['usb'],
        },
      };
    },
  };
};

const challenge = (id: string) => ({
  json: {
    data: {
      challengeId: id,
      challenge: `ch-${id}`,
      rpId: 'admin.test',
      timeout: 60000,
      userVerification: 'required',
    },
  },
});

export const ADMIN_ID = '00000000-0000-4000-8000-000000000001';

/** Handlers for sign-in and step-up; each step-up issues a fresh CSRF token. */
export function authHandlers(roles: string[], email = 'admin@example.test') {
  let n = 0;
  return {
    'POST /auth/challenge': () => challenge('login'),
    'POST /auth/verify': () => ({
      json: { data: { id: 's1', csrfToken: 'csrf-0' } },
    }),
    'POST /auth/step-up/challenge': () => challenge('step'),
    'POST /auth/step-up/verify': () => ({
      json: { data: { id: 's1', csrfToken: `csrf-${++n}` } },
    }),
    'GET /auth/session': () => ({
      json: {
        data: {
          id: 's1',
          adminId: ADMIN_ID,
          email,
          roles,
          stepUpAt: '2026-01-01T00:00:00Z',
        },
      },
    }),
    'POST /auth/logout': () => ({ json: { data: { ok: true } } }),
    'GET /health': () => ({ json: { data: { status: 'ok' } } }),
  } satisfies Record<string, Handler>;
}

export function renderApp(api: AdminApi, webauthn: WebAuthnPort) {
  return render(<App api={api} webauthn={webauthn} />);
}
