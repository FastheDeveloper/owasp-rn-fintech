// src/api/secureClient.ts
// Secure API client with SSL pinning, auth headers, and request signing

import { createPinnedFetch, SSLPinningError } from '../security/ssl-pinning';
import { CredentialStore, CREDENTIAL_KEYS } from '../security/secure-storage';
import { getSessionManager } from '../security/session-manager';
import { hmacSha256, generateSecureHex } from '../security/crypto-utils';

type Environment = 'production' | 'staging' | 'development';

interface SecureClientConfig {
  baseUrl: string;
  environment: Environment;
  /** Secret for request signing (stored in SecureStore, not hardcoded) */
  requestSigningKey?: string;
  /** Timeout in milliseconds */
  timeout?: number;
}

interface ApiResponse<T = any> {
  data: T;
  status: number;
  headers: Headers;
}

interface ApiError {
  message: string;
  status?: number;
  code: 'NETWORK' | 'SSL_PIN' | 'AUTH' | 'SERVER' | 'TIMEOUT' | 'UNKNOWN';
}

/**
 * Secure API client that wraps fetch with:
 * 1. SSL public key pinning (M5)
 * 2. Automatic auth token injection (M1)
 * 3. Request signing for tamper detection (M10)
 * 4. Session activity recording (M1)
 * 5. Privacy-safe error handling (M6)
 *
 * ❌ WRONG — Typical insecure RN API setup:
 *   const api = axios.create({ baseURL: 'https://api.example.com' });
 *   api.defaults.headers.common['Authorization'] = `Bearer ${token}`;
 *   // No pinning, token stored in memory, no request signing
 *
 * ✅ RIGHT — Use this secure client.
 */
export function createSecureClient(config: SecureClientConfig) {
  const pinnedFetch = createPinnedFetch(config.environment);
  const timeout = config.timeout ?? 30000;

  async function request<T>(
    method: string,
    path: string,
    options?: {
      body?: Record<string, any>;
      headers?: Record<string, string>;
      skipAuth?: boolean;
    }
  ): Promise<ApiResponse<T>> {
    const url = `${config.baseUrl}${path}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...options?.headers,
    };

    // Inject auth token from SecureStore
    if (!options?.skipAuth) {
      const token = await CredentialStore.getToken(
        CREDENTIAL_KEYS.ACCESS_TOKEN
      );
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
    }

    // Add request nonce to prevent replay attacks
    const nonce = await generateSecureHex(16);
    const timestamp = Date.now().toString();
    headers['X-Request-Nonce'] = nonce;
    headers['X-Request-Timestamp'] = timestamp;

    // Sign the request if signing key is available
    if (config.requestSigningKey) {
      const payload = `${method}:${path}:${timestamp}:${nonce}:${
        options?.body ? JSON.stringify(options.body) : ''
      }`;
      const signature = await hmacSha256(payload, config.requestSigningKey);
      headers['X-Request-Signature'] = signature;
    }

    // Record session activity
    try {
      getSessionManager().recordActivity();
    } catch {
      // Session manager may not be initialized yet (e.g., login request)
    }

    // Create abort controller for timeout
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    try {
      const response = await pinnedFetch(url, {
        method,
        headers,
        body: options?.body ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      if (response.status === 401) {
        // Token expired or invalid — don't retry, let session manager handle it
        throw createApiError('Authentication required. Please log in again.', {
          status: 401,
          code: 'AUTH',
        });
      }

      if (!response.ok) {
        const errorBody = await response.text().catch(() => '');
        throw createApiError(
          `Request failed: ${response.status}`,
          {
            status: response.status,
            code: 'SERVER',
          }
        );
      }

      const data = await response.json();

      return {
        data: data as T,
        status: response.status,
        headers: response.headers,
      };
    } catch (error: any) {
      clearTimeout(timeoutId);

      if (error instanceof SSLPinningError) {
        throw createApiError(
          'Secure connection failed. Please update the app.',
          { code: 'SSL_PIN' }
        );
      }

      if (error.name === 'AbortError') {
        throw createApiError('Request timed out. Please try again.', {
          code: 'TIMEOUT',
        });
      }

      if (error.code) {
        // Already an ApiError
        throw error;
      }

      throw createApiError('Network error. Please check your connection.', {
        code: 'NETWORK',
      });
    }
  }

  function createApiError(
    message: string,
    details: { status?: number; code: ApiError['code'] }
  ): ApiError {
    return {
      message,
      status: details.status,
      code: details.code,
    };
  }

  return {
    get: <T>(path: string, headers?: Record<string, string>) =>
      request<T>('GET', path, { headers }),

    post: <T>(
      path: string,
      body: Record<string, any>,
      headers?: Record<string, string>
    ) => request<T>('POST', path, { body, headers }),

    put: <T>(
      path: string,
      body: Record<string, any>,
      headers?: Record<string, string>
    ) => request<T>('PUT', path, { body, headers }),

    delete: <T>(path: string, headers?: Record<string, string>) =>
      request<T>('DELETE', path, { headers }),

    /** Unauthenticated request (for login/register) */
    publicPost: <T>(
      path: string,
      body: Record<string, any>,
      headers?: Record<string, string>
    ) => request<T>('POST', path, { body, headers, skipAuth: true }),
  };
}

// ═══════════════════════════════════════════════════════════════
// Privacy-safe logger (M6)
// ═══════════════════════════════════════════════════════════════

/**
 * Masks sensitive data in API logs.
 *
 * ❌ WRONG:
 *   console.log('API response:', JSON.stringify(response));
 *   // Logs full account numbers, balances, PII to Flipper/Sentry
 *
 * ✅ RIGHT:
 *   secureLog('API response', response);
 *   // Masks sensitive fields before logging
 */
const SENSITIVE_FIELDS = [
  'token',
  'accessToken',
  'refreshToken',
  'password',
  'pin',
  'ssn',
  'accountNumber',
  'routingNumber',
  'cardNumber',
  'cvv',
  'authorization',
];

export function maskSensitiveData(
  data: Record<string, any>
): Record<string, any> {
  const masked = { ...data };

  for (const key of Object.keys(masked)) {
    const lowerKey = key.toLowerCase();

    if (SENSITIVE_FIELDS.some((field) => lowerKey.includes(field.toLowerCase()))) {
      const value = masked[key];
      if (typeof value === 'string') {
        masked[key] = value.length > 4
          ? `***${value.slice(-4)}`
          : '***';
      } else {
        masked[key] = '***';
      }
    } else if (typeof masked[key] === 'object' && masked[key] !== null) {
      masked[key] = maskSensitiveData(masked[key]);
    }
  }

  return masked;
}

export function secureLog(label: string, data?: any): void {
  if (!__DEV__) return; // No logging in production

  if (data && typeof data === 'object') {
    console.log(`[SECURE] ${label}`, maskSensitiveData(data));
  } else {
    console.log(`[SECURE] ${label}`);
  }
}
