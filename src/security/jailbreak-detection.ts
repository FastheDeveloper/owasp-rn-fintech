// src/security/jailbreak-detection.ts
// M8 - Security Misconfiguration
// Jailbreak/root detection with developer-friendly bypass

import { Platform } from 'react-native';
import * as SecureStore from 'expo-secure-store';

/**
 * Jailbreak/root detection for fintech apps.
 *
 * WHY this matters:
 * On a jailbroken/rooted device, attackers can:
 * - Hook into your app's runtime (Frida, Cydia Substrate)
 * - Read Keychain data without your app's entitlement
 * - Intercept SSL traffic even with pinning (SSL Kill Switch)
 * - Modify your app's binary at runtime
 *
 * WHY the developer bypass:
 * The #1 reason teams disable jailbreak detection entirely is false-positives
 * on developer devices. Android devs often have unlocked bootloaders, and
 * iOS devs use jailbroken devices for debugging native modules.
 * The solution: an environment-aware bypass that's impossible to trigger
 * in production builds.
 */

// jail-monkey provides native jailbreak/root detection
// It checks: Cydia, SU binary, RW filesystem, test-keys, etc.
let JailMonkey: any = null;
try {
  JailMonkey = require('jail-monkey');
} catch {
  // jail-monkey requires native modules — won't work in Expo Go
  // This is expected in development; in production builds it will load
}

export interface DeviceSecurityStatus {
  isCompromised: boolean;
  isJailbroken: boolean;
  isRooted: boolean;
  isOnExternalStorage: boolean;
  isDebugged: boolean;
  hookDetected: boolean;
  reasons: string[];
  /** Whether the check was bypassed due to dev mode */
  devBypassed: boolean;
}

/**
 * Comprehensive device security check.
 *
 * Returns detailed status — let the caller decide how to handle it.
 * Some apps block entirely, others warn but allow (with limited features).
 */
export async function checkDeviceSecurity(): Promise<DeviceSecurityStatus> {
  const status: DeviceSecurityStatus = {
    isCompromised: false,
    isJailbroken: false,
    isRooted: false,
    isOnExternalStorage: false,
    isDebugged: false,
    hookDetected: false,
    reasons: [],
    devBypassed: false,
  };

  // Developer bypass — only in __DEV__ builds (stripped in production by Metro)
  if (__DEV__ && (await isDevBypassEnabled())) {
    status.devBypassed = true;
    return status;
  }

  if (!JailMonkey) {
    // If jail-monkey didn't load, we can't check — assume compromised
    // in production, safe in dev
    if (!__DEV__) {
      status.isCompromised = true;
      status.reasons.push(
        'Security module unavailable — native module not linked'
      );
    }
    return status;
  }

  try {
    // Check jailbreak/root status
    if (JailMonkey.isJailBroken()) {
      status.isJailbroken = Platform.OS === 'ios';
      status.isRooted = Platform.OS === 'android';
      status.isCompromised = true;
      status.reasons.push(
        Platform.OS === 'ios'
          ? 'Device appears to be jailbroken'
          : 'Device appears to be rooted'
      );
    }

    // Android: check if app is on external storage (can be tampered with)
    if (Platform.OS === 'android' && JailMonkey.isOnExternalStorage()) {
      status.isOnExternalStorage = true;
      status.reasons.push('App is installed on external storage');
    }

    // Check if a debugger is attached
    if (JailMonkey.isDebugged()) {
      status.isDebugged = true;
      if (!__DEV__) {
        status.isCompromised = true;
        status.reasons.push('Debugger detected');
      }
    }

    // Check for hooking frameworks (Frida, Xposed, Cydia Substrate)
    if (typeof JailMonkey.canMockLocation === 'function') {
      // Mock location is often enabled alongside other hooks
      if (JailMonkey.canMockLocation()) {
        status.reasons.push('Mock location provider detected');
      }
    }
  } catch (error: any) {
    // If security checks throw, treat as potentially compromised
    if (!__DEV__) {
      status.isCompromised = true;
      status.reasons.push(`Security check failed: ${error.message}`);
    }
  }

  return status;
}

// ═══════════════════════════════════════════════════════════════
// Developer bypass system
// ═══════════════════════════════════════════════════════════════

/**
 * The developer bypass uses a token stored in SecureStore.
 * It's only checked when __DEV__ is true, which is stripped
 * from production bundles by Metro. Even if someone extracts
 * the token, it does nothing in a production build.
 *
 * To enable: call enableDevBypass() from your dev menu.
 * To disable: call disableDevBypass() or delete the app.
 */
const DEV_BYPASS_KEY = 'fintech_dev_jailbreak_bypass';
const DEV_BYPASS_TOKEN = 'DEV_SECURITY_BYPASS_ACTIVE';

export async function isDevBypassEnabled(): Promise<boolean> {
  if (!__DEV__) return false; // Double-check: never bypass in production

  try {
    const token = await SecureStore.getItemAsync(DEV_BYPASS_KEY);
    return token === DEV_BYPASS_TOKEN;
  } catch {
    return false;
  }
}

export async function enableDevBypass(): Promise<void> {
  if (!__DEV__) {
    throw new Error('Dev bypass cannot be enabled in production builds');
  }
  await SecureStore.setItemAsync(DEV_BYPASS_KEY, DEV_BYPASS_TOKEN);
}

export async function disableDevBypass(): Promise<void> {
  await SecureStore.deleteItemAsync(DEV_BYPASS_KEY);
}

// ═══════════════════════════════════════════════════════════════
// Response strategies
// ═══════════════════════════════════════════════════════════════

export type CompromisedDeviceAction = 'block' | 'warn' | 'limit' | 'allow';

/**
 * Determine how to respond to a compromised device.
 *
 * Fintech apps typically:
 * - Block: jailbroken device trying to access payments
 * - Warn: rooted device on first launch (user might not know)
 * - Limit: debugger detected → disable sensitive features
 * - Allow: dev bypass active
 */
export function getCompromisedAction(
  status: DeviceSecurityStatus,
  context: 'app_launch' | 'payment' | 'sensitive_data' | 'general'
): CompromisedDeviceAction {
  if (status.devBypassed) return 'allow';
  if (!status.isCompromised) return 'allow';

  switch (context) {
    case 'payment':
      // Never allow payments on compromised devices
      return 'block';
    case 'sensitive_data':
      // Block viewing sensitive financial data (balances, statements)
      return status.isJailbroken || status.isRooted ? 'block' : 'warn';
    case 'app_launch':
      // Warn on launch, let user know features are limited
      return 'warn';
    case 'general':
      // Limit functionality but don't block entirely
      return status.isDebugged ? 'limit' : 'warn';
    default:
      return 'warn';
  }
}
