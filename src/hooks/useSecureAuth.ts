// src/hooks/useSecureAuth.ts
// React hook for secure authentication state management

import { useState, useEffect, useCallback, useRef } from 'react';
import {
  startSecureSession,
  endSecureSession,
  getSessionManager,
} from '../security/session-manager';
import {
  CredentialStore,
  CREDENTIAL_KEYS,
} from '../security/secure-storage';

export interface AuthState {
  isAuthenticated: boolean;
  isLoading: boolean;
  sessionTimeRemaining: number | null;
}

interface UseSecureAuthOptions {
  onSessionExpired: () => void;
  refreshTokenEndpoint: string;
}

export function useSecureAuth(options: UseSecureAuthOptions) {
  const [authState, setAuthState] = useState<AuthState>({
    isAuthenticated: false,
    isLoading: true,
    sessionTimeRemaining: null,
  });

  const refreshEndpoint = useRef(options.refreshTokenEndpoint);

  // Check for existing session on mount
  useEffect(() => {
    checkExistingSession();
  }, []);

  // Update time remaining every second when authenticated
  useEffect(() => {
    if (!authState.isAuthenticated) return;

    const interval = setInterval(() => {
      try {
        const manager = getSessionManager();
        const remaining = manager.getTimeRemaining();

        if (remaining <= 0) {
          setAuthState((prev) => ({
            ...prev,
            isAuthenticated: false,
            sessionTimeRemaining: null,
          }));
        } else {
          setAuthState((prev) => ({
            ...prev,
            sessionTimeRemaining: remaining,
          }));
        }
      } catch {
        // Session manager not initialized
      }
    }, 1000);

    return () => clearInterval(interval);
  }, [authState.isAuthenticated]);

  const checkExistingSession = useCallback(async () => {
    try {
      const token = await CredentialStore.getToken(
        CREDENTIAL_KEYS.ACCESS_TOKEN
      );

      if (token) {
        // Token exists — but is it still valid?
        // In a real app, verify with the server or check JWT expiry
        setAuthState({
          isAuthenticated: true,
          isLoading: false,
          sessionTimeRemaining: null,
        });
      } else {
        setAuthState({
          isAuthenticated: false,
          isLoading: false,
          sessionTimeRemaining: null,
        });
      }
    } catch {
      setAuthState({
        isAuthenticated: false,
        isLoading: false,
        sessionTimeRemaining: null,
      });
    }
  }, []);

  const login = useCallback(
    async (params: {
      accessToken: string;
      refreshToken: string;
      expiresAt: number;
    }) => {
      await startSecureSession({
        accessToken: params.accessToken,
        refreshToken: params.refreshToken,
        expiresAt: params.expiresAt,
        onSessionExpired: () => {
          setAuthState({
            isAuthenticated: false,
            isLoading: false,
            sessionTimeRemaining: null,
          });
          options.onSessionExpired();
        },
        onTokenRefreshNeeded: async () => {
          try {
            const refreshToken = await CredentialStore.getToken(
              CREDENTIAL_KEYS.REFRESH_TOKEN
            );
            if (!refreshToken) return false;

            const response = await fetch(refreshEndpoint.current, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ refreshToken }),
            });

            if (!response.ok) return false;

            const data = await response.json();
            await CredentialStore.setToken(
              CREDENTIAL_KEYS.ACCESS_TOKEN,
              data.accessToken
            );
            await CredentialStore.setToken(
              CREDENTIAL_KEYS.REFRESH_TOKEN,
              data.refreshToken
            );
            return true;
          } catch {
            return false;
          }
        },
      });

      setAuthState({
        isAuthenticated: true,
        isLoading: false,
        sessionTimeRemaining: null,
      });
    },
    [options.onSessionExpired]
  );

  const logout = useCallback(async () => {
    await endSecureSession();
    setAuthState({
      isAuthenticated: false,
      isLoading: false,
      sessionTimeRemaining: null,
    });
  }, []);

  const recordActivity = useCallback(() => {
    try {
      getSessionManager().recordActivity();
    } catch {
      // Session manager not initialized
    }
  }, []);

  return {
    ...authState,
    login,
    logout,
    recordActivity,
  };
}
