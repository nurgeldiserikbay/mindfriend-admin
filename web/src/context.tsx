import { createContext, useContext } from 'react';
import type { AdminApi } from './api';
import type { WebAuthnPort } from './auth';

export interface Session {
  id: string;
  adminId: string;
  email: string;
  roles: string[];
}

export interface Ctx {
  api: AdminApi;
  webauthn: WebAuthnPort;
  session: Session;
  signOut: () => void;
}

export const AppContext = createContext<Ctx | null>(null);

export function useApp(): Ctx {
  const c = useContext(AppContext);
  if (!c) throw new Error('AppContext missing');
  return c;
}

export const hasRole = (s: Session, ...roles: string[]) =>
  roles.some((r) => s.roles.includes(r));
