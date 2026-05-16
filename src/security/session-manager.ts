// src/security/session-manager.ts
// M1 - Improper Credential Usage (session timeout)
// Session lifecycle management for fintech apps

import { AppState, AppStateStatus } from 'react-native';
import { CredentialStore, CREDENTIAL_KEYS } from './secure-storage';

/**
 * Session management for fintech apps.
 *
 * Key requirements:
 * 1. Sessions expire after inactivity (configurable, default 5 minutes)
 * 2. Sessions expire on background (configurable, default 2 minutes)
 * 3. Refresh tokens have absolute expiry (server-side enforced)
 * 4. Session state is NOT stored in AsyncStorage
 * 5. Token refresh is transparent to the UI layer
 *
 * PEN TEST FINDING: Most RN apps store tokens with no expiry and never
 * invalidate them. A stolen token = permanent access. This manager
 * handles the full lifecycle.
 */

export interface SessionConfig {
  /** Max idle time before requiring re-authentication (ms) */
  inactivityTimeoutMs: number;
  /** Max background time before session expires (ms) */
  backgroundTimeoutMs: number;
  /** How often to check session validity (ms) */
  heartbeatIntervalMs: number;
  /** Called when session expires — navigate to login */
  onSessionExpired: () => void;
  /** Called when token needs refresh */
  onTokenRefreshNeeded: () => Promise<boolean>;
}

const DEFAULT_CONFIG: SessionConfig = {
  inactivityTimeoutMs: 5 * 60 * 1000, // 5 minutes — standard for banking apps
  backgroundTimeoutMs: 2 * 60 * 1000, // 2 minutes in background
  heartbeatIntervalMs: 30 * 1000, // Check every 30 seconds
  onSessionExpired: () => {},
  onTokenRefreshNeeded: async () => false,
};

class SessionManager {
  private config: SessionConfig;
  private lastActivityTimestamp: number = Date.now();
  private backgroundTimestamp: number | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private appStateSubscription: ReturnType<typeof AppState.addEventListener> | null = null;
  private isActive: boolean = false;
  private tokenExpiryMs: number | null = null;

  constructor(config: Partial<SessionConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Start session monitoring. Call after successful login.
   */
  start(tokenExpiryMs?: number): void {
    if (this.isActive) this.stop();

    this.isActive = true;
    this.lastActivityTimestamp = Date.now();
    this.backgroundTimestamp = null;
    this.tokenExpiryMs = tokenExpiryMs ?? null;

    // Monitor app state changes (foreground/background)
    this.appStateSubscription = AppState.addEventListener(
      'change',
      this.handleAppStateChange
    );

    // Periodic heartbeat to check session validity
    this.heartbeatTimer = setInterval(
      () => this.checkSession(),
      this.config.heartbeatIntervalMs
    );
  }

  /**
   * Stop session monitoring. Call on logout.
   */
  stop(): void {
    this.isActive = false;

    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    if (this.appStateSubscription) {
      this.appStateSubscription.remove();
      this.appStateSubscription = null;
    }
  }

  /**
   * Record user activity. Call on meaningful interactions:
   * screen navigation, button taps, API calls.
   *
   * DON'T call on: scroll events, passive animations, background tasks.
   */
  recordActivity(): void {
    this.lastActivityTimestamp = Date.now();
  }

  /**
   * Check if the current session is valid.
   */
  isSessionValid(): boolean {
    if (!this.isActive) return false;

    const now = Date.now();

    // Check inactivity timeout
    if (now - this.lastActivityTimestamp > this.config.inactivityTimeoutMs) {
      return false;
    }

    // Check absolute token expiry
    if (this.tokenExpiryMs && now > this.tokenExpiryMs) {
      return false;
    }

    return true;
  }

  /**
   * Get time remaining before session expires (ms).
   * Useful for showing "session expiring" warnings.
   */
  getTimeRemaining(): number {
    if (!this.isActive) return 0;

    const inactivityRemaining =
      this.config.inactivityTimeoutMs -
      (Date.now() - this.lastActivityTimestamp);

    const tokenRemaining = this.tokenExpiryMs
      ? this.tokenExpiryMs - Date.now()
      : Infinity;

    return Math.max(0, Math.min(inactivityRemaining, tokenRemaining));
  }

  private handleAppStateChange = (nextState: AppStateStatus): void => {
    if (nextState === 'background' || nextState === 'inactive') {
      // App going to background — start the background timer
      this.backgroundTimestamp = Date.now();
    } else if (nextState === 'active') {
      // App returning to foreground — check if we've been gone too long
      if (this.backgroundTimestamp) {
        const backgroundDuration = Date.now() - this.backgroundTimestamp;

        if (backgroundDuration > this.config.backgroundTimeoutMs) {
          this.expireSession('background_timeout');
          return;
        }

        this.backgroundTimestamp = null;
      }

      // Check general session validity on resume
      this.checkSession();
    }
  };

  private async checkSession(): Promise<void> {
    if (!this.isActive) return;

    const now = Date.now();

    // Check inactivity
    if (now - this.lastActivityTimestamp > this.config.inactivityTimeoutMs) {
      this.expireSession('inactivity');
      return;
    }

    // Check if token needs refresh (refresh when 80% of lifetime elapsed)
    if (this.tokenExpiryMs) {
      const timeRemaining = this.tokenExpiryMs - now;
      const totalLifetime =
        this.tokenExpiryMs -
        this.lastActivityTimestamp +
        this.config.inactivityTimeoutMs;

      if (timeRemaining < totalLifetime * 0.2 && timeRemaining > 0) {
        const refreshed = await this.config.onTokenRefreshNeeded();
        if (!refreshed) {
          this.expireSession('token_refresh_failed');
          return;
        }
      }

      if (timeRemaining <= 0) {
        this.expireSession('token_expired');
        return;
      }
    }
  }

  private async expireSession(
    reason:
      | 'inactivity'
      | 'background_timeout'
      | 'token_expired'
      | 'token_refresh_failed'
  ): Promise<void> {
    this.stop();

    // Clear stored tokens
    await Promise.all([
      CredentialStore.deleteToken(CREDENTIAL_KEYS.ACCESS_TOKEN),
      CredentialStore.deleteToken(CREDENTIAL_KEYS.REFRESH_TOKEN),
    ]);

    // Notify the app to navigate to login
    this.config.onSessionExpired();
  }
}

// Singleton instance
let sessionManagerInstance: SessionManager | null = null;

export function initializeSessionManager(
  config: Partial<SessionConfig>
): SessionManager {
  if (sessionManagerInstance) {
    sessionManagerInstance.stop();
  }
  sessionManagerInstance = new SessionManager(config);
  return sessionManagerInstance;
}

export function getSessionManager(): SessionManager {
  if (!sessionManagerInstance) {
    throw new Error(
      'SessionManager not initialized. Call initializeSessionManager() first.'
    );
  }
  return sessionManagerInstance;
}

/**
 * Store tokens securely and start session monitoring.
 *
 * Call this after successful login/token refresh.
 */
export async function startSecureSession(params: {
  accessToken: string;
  refreshToken: string;
  /** Token expiry time as Unix timestamp (ms) */
  expiresAt: number;
  onSessionExpired: () => void;
  onTokenRefreshNeeded: () => Promise<boolean>;
}): Promise<void> {
  // Store tokens in Keychain/Keystore — NOT AsyncStorage
  await Promise.all([
    CredentialStore.setToken(CREDENTIAL_KEYS.ACCESS_TOKEN, params.accessToken),
    CredentialStore.setToken(
      CREDENTIAL_KEYS.REFRESH_TOKEN,
      params.refreshToken
    ),
  ]);

  const manager = initializeSessionManager({
    onSessionExpired: params.onSessionExpired,
    onTokenRefreshNeeded: params.onTokenRefreshNeeded,
  });

  manager.start(params.expiresAt);
}

/**
 * End session and clear all credentials.
 */
export async function endSecureSession(): Promise<void> {
  sessionManagerInstance?.stop();
  sessionManagerInstance = null;

  await CredentialStore.clearAll([
    CREDENTIAL_KEYS.ACCESS_TOKEN,
    CREDENTIAL_KEYS.REFRESH_TOKEN,
  ]);
}
