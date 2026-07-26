import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { ApiError, api } from "../lib/api";
import type { Identity, RoleCode } from "../lib/types";

interface AuthValue {
  identity: Identity | null;
  loading: boolean;
  error: string | null;
  signIn: (username: string, password: string) => Promise<void>;
  signOut: () => Promise<void>;
  refresh: () => Promise<void>;
  /** Mints a single-use step-up nonce for a sensitive action (FR6, FR10). */
  stepUp: (action: string, password: string, batchUid?: string) => Promise<string>;
  hasRole: (...roles: RoleCode[]) => boolean;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setIdentity(await api.get<Identity>("/api/v1/auth/me"));
      setError(null);
    } catch (caught) {
      if (caught instanceof ApiError && (caught.status === 401 || caught.status === 403)) {
        setIdentity(null);
      } else {
        setError((caught as Error).message);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const signIn = useCallback(
    async (username: string, password: string) => {
      setError(null);
      await api.post("/api/v1/auth/login", { username, password });
      await refresh();
    },
    [refresh],
  );

  const signOut = useCallback(async () => {
    try {
      await api.post("/api/v1/auth/logout");
    } finally {
      setIdentity(null);
    }
  }, []);

  const stepUp = useCallback(
    async (action: string, password: string, batchUid?: string) => {
      const body: Record<string, unknown> = { action, password };
      if (batchUid) body.batch_uid = batchUid;
      const response = await api.post<{ nonce: string }>("/api/v1/auth/step-up", body);
      return response.nonce;
    },
    [],
  );

  const value = useMemo<AuthValue>(
    () => ({
      identity,
      loading,
      error,
      signIn,
      signOut,
      refresh,
      stepUp,
      hasRole: (...roles: RoleCode[]) =>
        identity !== null && roles.includes(identity.user.role.code),
      // Permissions drive which links are shown. They are a convenience only:
      // the server re-checks every request, and hiding a link is not a control.
      can: (permission: string) => Boolean(identity?.permissions?.[permission]),
    }),
    [identity, loading, error, signIn, signOut, refresh, stepUp],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (value === null) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return value;
}
