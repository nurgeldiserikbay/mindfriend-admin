import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
} from '@simplewebauthn/browser';
import { AdminApi, ApiError } from './api';

export interface WebAuthnPort {
  authenticate: typeof startAuthentication;
  register: typeof startRegistration;
}

export const browserWebAuthn: WebAuthnPort = {
  authenticate: startAuthentication,
  register: startRegistration,
};

interface Challenge {
  data: {
    challengeId: string;
    challenge: string;
    rpId: string;
    timeout: number;
    userVerification: 'required';
  };
}

interface SessionData {
  data: { id: string; csrfToken: string };
}

async function assertion(port: WebAuthnPort, ch: Challenge['data']) {
  const r = await port.authenticate({
    optionsJSON: {
      challenge: ch.challenge,
      rpId: ch.rpId,
      timeout: ch.timeout,
      userVerification: 'required',
      allowCredentials: [],
    },
  });
  return {
    challengeId: ch.challengeId,
    id: r.id,
    clientDataJSON: r.response.clientDataJSON,
    authenticatorData: r.response.authenticatorData,
    signature: r.response.signature,
    userHandle: r.response.userHandle ?? null,
  };
}

/** A01: e-mail, then the security key with user verification. */
export async function signIn(api: AdminApi, port: WebAuthnPort, email: string) {
  const ch = await api.request<Challenge>('/auth/challenge', {
    method: 'POST',
    body: { email },
  });
  const s = await api.request<SessionData>('/auth/verify', {
    method: 'POST',
    body: await assertion(port, ch.data),
  });
  api.csrf = s.data.csrfToken;
}

/** Step-up for publish, revoke, role and factor changes (doc 37). */
export async function stepUp(api: AdminApi, port: WebAuthnPort) {
  const ch = await api.request<Challenge>('/auth/step-up/challenge', {
    method: 'POST',
  });
  const s = await api.request<SessionData>('/auth/step-up/verify', {
    method: 'POST',
    body: await assertion(port, ch.data),
  });
  api.csrf = s.data.csrfToken;
}

/**
 * Runs [action]; if the server asks for step-up, confirms with the key and
 * runs the same action again (same idempotency key, held by the caller).
 */
export async function withStepUp<T>(
  api: AdminApi,
  port: WebAuthnPort,
  action: () => Promise<T>,
): Promise<T> {
  try {
    return await action();
  } catch (e) {
    if (e instanceof ApiError && e.code === 'step_up_required') {
      await stepUp(api, port);
      return action();
    }
    throw e;
  }
}

/** Registers a security key, with a one-time credential or a fresh session. */
export async function registerKey(
  api: AdminApi,
  port: WebAuthnPort,
  enrollmentCredential?: string,
) {
  const ch = await api.request<{
    data: {
      challengeId: string;
      publicKey: PublicKeyCredentialCreationOptionsJSON;
    };
  }>('/auth/factors/register/challenge', {
    method: 'POST',
    body: enrollmentCredential ? { credential: enrollmentCredential } : {},
  });
  const credential = await port.register({ optionsJSON: ch.data.publicKey });
  await api.request('/auth/factors/register/verify', {
    method: 'POST',
    body: {
      challengeId: ch.data.challengeId,
      credential,
      ...(enrollmentCredential ? { enrollmentCredential } : {}),
    },
  });
}
