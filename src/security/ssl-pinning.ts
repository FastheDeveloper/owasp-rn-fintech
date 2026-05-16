// src/security/ssl-pinning.ts
// M1 - Improper Credential Usage / M5 - Insecure Communication
// SSL Public Key Pinning for React Native fintech apps

import { fetch as pinnedFetch } from 'react-native-ssl-public-key-pinning';
import type { PinningConfiguration } from 'react-native-ssl-public-key-pinning';

/**
 * Pin configuration using SPKI (Subject Public Key Info) hashes.
 *
 * WHY hash pinning over certificate pinning:
 * - Hash pins survive cert renewals if the same key pair is reused
 * - Smaller attack surface: you pin the public key, not the entire cert chain
 * - Works with Let's Encrypt rotations as long as you pin both current + backup
 *
 * HOW TO EXTRACT YOUR PIN HASH:
 * openssl s_client -connect api.yourfintech.com:443 -servername api.yourfintech.com < /dev/null 2>/dev/null \
 *   | openssl x509 -pubkey -noout \
 *   | openssl pkey -pubin -outform DER \
 *   | openssl dgst -sha256 -binary \
 *   | base64
 *
 * CRITICAL: Always include at least 2 pins — your current key and a backup key.
 * If you only pin one and your cert rotates, your app is bricked until an app store update.
 */

// Production pin configuration
const PINNING_CONFIG: PinningConfiguration = {
  'api.yourfintech.com': {
    includeSubdomains: true,
    publicKeyHashes: [
      // Primary: current certificate's public key hash (SHA-256, base64)
      'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      // Backup: next certificate's public key hash (pre-generated backup keypair)
      'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
      // Disaster recovery: CA intermediate key hash (last resort)
      'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=',
    ],
    // ⚠️ expirationDate prevents app bricking if all pins fail
    // After this date, pinning is disabled and normal TLS validation takes over
    // Set this to your cert's expiry + a buffer, then update via OTA before it hits
    expirationDate: '2026-12-31',
  },
};

// Staging environment uses different pins
const STAGING_PINNING_CONFIG: PinningConfiguration = {
  'staging-api.yourfintech.com': {
    includeSubdomains: true,
    publicKeyHashes: [
      'STAGING_PIN_HASH_1_AAAAAAAAAAAAAAAAAAAAAAAAA=',
      'STAGING_PIN_HASH_2_BBBBBBBBBBBBBBBBBBBBBBBBB=',
    ],
    expirationDate: '2026-12-31',
  },
};

type Environment = 'production' | 'staging' | 'development';

function getPinConfig(env: Environment): PinningConfiguration {
  switch (env) {
    case 'production':
      return PINNING_CONFIG;
    case 'staging':
      return STAGING_PINNING_CONFIG;
    case 'development':
      // No pinning in dev — you'd pin localhost which is pointless
      return {};
    default:
      return PINNING_CONFIG;
  }
}

/**
 * Creates a pinned fetch function for the current environment.
 *
 * Usage:
 *   const response = await secureFetch('https://api.yourfintech.com/v1/balance');
 *
 * If the server's public key doesn't match any pinned hash, the request
 * throws an error BEFORE any data is sent — protecting against MITM even
 * if the attacker has a valid CA-signed cert.
 */
export function createPinnedFetch(env: Environment = 'production') {
  const config = getPinConfig(env);

  // In development, fall back to standard fetch (no pinning)
  if (env === 'development') {
    return globalThis.fetch;
  }

  return async (input: RequestInfo, init?: RequestInit): Promise<Response> => {
    try {
      const response = await pinnedFetch(
        typeof input === 'string' ? input : (input as Request).url,
        {
          ...init,
          sslPinning: {
            certs: Object.entries(config).map(([hostname, hostConfig]) => ({
              hostname,
              ...hostConfig,
            })),
          },
        } as any
      );
      return response;
    } catch (error: any) {
      // Distinguish pin failures from network errors
      if (
        error.message?.includes('SSL') ||
        error.message?.includes('pin') ||
        error.message?.includes('certificate')
      ) {
        // ⚠️ This is a potential MITM attack or a pin rotation issue
        // In production, report this to your security monitoring
        console.error('[SSL_PIN_FAILURE]', {
          url: typeof input === 'string' ? input : (input as Request).url,
          error: error.message,
          timestamp: new Date().toISOString(),
        });

        throw new SSLPinningError(
          'Secure connection could not be established. ' +
            'Please update the app or try again later.',
          error
        );
      }
      throw error;
    }
  };
}

export class SSLPinningError extends Error {
  public readonly originalError: Error;

  constructor(message: string, originalError: Error) {
    super(message);
    this.name = 'SSLPinningError';
    this.originalError = originalError;
  }
}

/**
 * Validates that pinning is working by making a test request.
 * Call this on app startup in non-production environments to catch
 * pin misconfigurations early.
 */
export async function validatePinConfiguration(
  env: Environment,
  testEndpoint: string
): Promise<{ valid: boolean; error?: string }> {
  if (env === 'development') {
    return { valid: true };
  }

  const secureFetch = createPinnedFetch(env);

  try {
    const response = await secureFetch(testEndpoint, {
      method: 'HEAD',
    });
    return { valid: response.ok || response.status === 401 };
  } catch (error: any) {
    return {
      valid: false,
      error: error instanceof SSLPinningError
        ? `Pin validation failed: ${error.originalError.message}`
        : `Network error: ${error.message}`,
    };
  }
}
