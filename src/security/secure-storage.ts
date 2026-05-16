// src/security/secure-storage.ts
// M9 - Insecure Data Storage
// Unified secure storage abstraction for React Native fintech apps

import * as SecureStore from 'expo-secure-store';
import { MMKV } from 'react-native-mmkv';
import * as Crypto from 'expo-crypto';
import { Platform } from 'react-native';

// ═══════════════════════════════════════════════════════════════
// LAYER 1: Sensitive credentials (tokens, keys, PII)
// Uses Keychain (iOS) / Keystore (Android) via expo-secure-store
// ═══════════════════════════════════════════════════════════════

/**
 * SecureStore is backed by:
 * - iOS: Keychain Services (hardware-encrypted on devices with Secure Enclave)
 * - Android: AndroidKeyStore + EncryptedSharedPreferences
 *
 * Use this for: auth tokens, refresh tokens, API keys, encryption keys,
 * biometric enrollment flags, PII like SSN or account numbers.
 *
 * DO NOT use for: large data, frequently accessed data, non-sensitive preferences.
 * SecureStore has a ~2KB value limit and is slower than MMKV.
 */

const SECURE_STORE_OPTIONS: SecureStore.SecureStoreOptions = {
  // requireAuthentication: true would require biometric/PIN on every read
  // Good for payment confirmation tokens, too aggressive for session tokens
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

// Options for high-security items that require biometric auth to read
const HIGH_SECURITY_OPTIONS: SecureStore.SecureStoreOptions = {
  requireAuthentication: true,
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  authenticationPrompt: 'Authenticate to access secure data',
};

export const CredentialStore = {
  async setToken(key: string, value: string): Promise<void> {
    await SecureStore.setItemAsync(key, value, SECURE_STORE_OPTIONS);
  },

  async getToken(key: string): Promise<string | null> {
    return SecureStore.getItemAsync(key, SECURE_STORE_OPTIONS);
  },

  async deleteToken(key: string): Promise<void> {
    await SecureStore.deleteItemAsync(key);
  },

  /**
   * Store a value that requires biometric authentication to retrieve.
   * Use for: payment PINs, transaction signing keys, sensitive PII.
   */
  async setHighSecurityItem(key: string, value: string): Promise<void> {
    await SecureStore.setItemAsync(key, value, HIGH_SECURITY_OPTIONS);
  },

  async getHighSecurityItem(key: string): Promise<string | null> {
    return SecureStore.getItemAsync(key, HIGH_SECURITY_OPTIONS);
  },

  /**
   * Securely wipe all stored credentials.
   * Call on: logout, account deletion, too many failed auth attempts.
   */
  async clearAll(keys: string[]): Promise<void> {
    await Promise.all(keys.map((key) => SecureStore.deleteItemAsync(key)));
  },
};

// Known credential keys — centralize to avoid typos and enable clearAll
export const CREDENTIAL_KEYS = {
  ACCESS_TOKEN: 'fintech_access_token',
  REFRESH_TOKEN: 'fintech_refresh_token',
  DEVICE_ID: 'fintech_device_id',
  ENCRYPTION_KEY: 'fintech_encryption_key',
  BIOMETRIC_ENROLLED: 'fintech_biometric_enrolled',
  PAYMENT_PIN_HASH: 'fintech_payment_pin_hash',
} as const;

// ═══════════════════════════════════════════════════════════════
// LAYER 2: Non-sensitive but private app data
// Uses MMKV with encryption key stored in Keychain/Keystore
// ═══════════════════════════════════════════════════════════════

/**
 * MMKV is ~30x faster than AsyncStorage and supports encryption.
 * The encryption key is generated once and stored in SecureStore (Keychain).
 *
 * Use this for: user preferences, cached API responses, feature flags,
 * onboarding state, non-PII user data.
 *
 * This is the "default" storage layer — anything that doesn't need
 * Keychain-level security but should still be encrypted at rest.
 */

let encryptedMMKV: MMKV | null = null;

async function getOrCreateEncryptionKey(): Promise<string> {
  let key = await SecureStore.getItemAsync(CREDENTIAL_KEYS.ENCRYPTION_KEY);

  if (!key) {
    // Generate a 256-bit key using CSPRNG
    const randomBytes = await Crypto.getRandomBytesAsync(32);
    key = Array.from(new Uint8Array(randomBytes))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    await SecureStore.setItemAsync(
      CREDENTIAL_KEYS.ENCRYPTION_KEY,
      key,
      SECURE_STORE_OPTIONS
    );
  }

  return key;
}

export async function getEncryptedStorage(): Promise<MMKV> {
  if (encryptedMMKV) return encryptedMMKV;

  const encryptionKey = await getOrCreateEncryptionKey();

  encryptedMMKV = new MMKV({
    id: 'fintech-encrypted-storage',
    encryptionKey,
  });

  return encryptedMMKV;
}

/**
 * Convenience wrapper for encrypted MMKV.
 */
export const AppStorage = {
  async getString(key: string): Promise<string | undefined> {
    const storage = await getEncryptedStorage();
    return storage.getString(key);
  },

  async setString(key: string, value: string): Promise<void> {
    const storage = await getEncryptedStorage();
    storage.set(key, value);
  },

  async getBoolean(key: string): Promise<boolean | undefined> {
    const storage = await getEncryptedStorage();
    return storage.getBoolean(key);
  },

  async setBoolean(key: string, value: boolean): Promise<void> {
    const storage = await getEncryptedStorage();
    storage.set(key, value);
  },

  async getNumber(key: string): Promise<number | undefined> {
    const storage = await getEncryptedStorage();
    return storage.getNumber(key);
  },

  async setNumber(key: string, value: number): Promise<void> {
    const storage = await getEncryptedStorage();
    storage.set(key, value);
  },

  async delete(key: string): Promise<void> {
    const storage = await getEncryptedStorage();
    storage.delete(key);
  },

  async clearAll(): Promise<void> {
    const storage = await getEncryptedStorage();
    storage.clearAll();
  },
};

// ═══════════════════════════════════════════════════════════════
// LAYER 3: Encrypted local database (SQLCipher alternative)
// Uses expo-sqlite with application-level encryption
// ═══════════════════════════════════════════════════════════════

/**
 * For structured data (transaction history, contacts, etc.), use
 * expo-sqlite with parameterized queries (see M4 for SQL injection prevention).
 *
 * expo-sqlite v16+ uses the new synchronous API.
 * While it doesn't have built-in SQLCipher, you can:
 * 1. Encrypt sensitive column values before storage using crypto-utils.ts
 * 2. Store the encryption key in SecureStore
 *
 * For full-database encryption, use react-native-quick-sqlite with SQLCipher.
 */

// ═══════════════════════════════════════════════════════════════
// ANTI-PATTERN: What NOT to do
// ═══════════════════════════════════════════════════════════════

/**
 * ❌ WRONG — AsyncStorage stores data as PLAINTEXT JSON files:
 *
 *   import AsyncStorage from '@react-native-async-storage/async-storage';
 *   await AsyncStorage.setItem('auth_token', token);        // PLAINTEXT on disk
 *   await AsyncStorage.setItem('user_ssn', '123-45-6789');  // 😱 PLAINTEXT
 *
 * On a rooted/jailbroken device, or via a backup extraction:
 *   /data/data/com.yourapp/files/RCTAsyncLocalStorage/manifest.json
 *   ↑ Every "secure" token is right there in cleartext
 *
 * AsyncStorage is fine for: theme preference, language selection, onboarding seen.
 * AsyncStorage is NOT fine for: tokens, PII, financial data, anything sensitive.
 *
 * ✅ RIGHT — Use the tiered approach above:
 *   - Credentials → CredentialStore (Keychain/Keystore)
 *   - App data → AppStorage (encrypted MMKV)
 *   - Structured data → expo-sqlite with column-level encryption
 */
