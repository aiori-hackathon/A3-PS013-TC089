import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { authApi } from '../services/api';
import type { AuthStatus, AuthUser } from '../types';

interface AuthContextValue {
  ready: boolean;
  enabled: boolean;
  user: AuthUser | null;
  expiresAt: string | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

const AUTH_DISABLED: AuthStatus = {
  enabled: false,
  authenticated: true,
  user: null,
  session_expires_at: null,
};

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<AuthStatus | null>(null);

  const refresh = useCallback(async () => {
    try {
      const response = await authApi.status();
      setStatus(response.data);
    } catch {
      // Keep the local workspace usable when the API is temporarily unavailable.
      setStatus(AUTH_DISABLED);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const login = useCallback(async (email: string, password: string) => {
    const response = await authApi.login(email, password);
    setStatus(response.data);
  }, []);

  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } finally {
      setStatus((current) =>
        current ? { ...current, authenticated: false, user: null } : AUTH_DISABLED,
      );
    }
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      ready: status !== null,
      enabled: status?.enabled ?? false,
      user: status?.user ?? null,
      expiresAt: status?.session_expires_at ?? null,
      login,
      logout,
      refresh,
    }),
    [status, login, logout, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return context;
}
