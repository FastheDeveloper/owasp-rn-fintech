// src/security/biometric-auth.ts
// M3 - Insecure Authentication / M1 - Credential security
// Biometric authentication for React Native fintech apps

import * as LocalAuthentication from 'expo-local-authentication';
import { Platform, Alert } from 'react-native';
import { CredentialStore, CREDENTIAL_KEYS } from './secure-storage';

export type BiometricType = 'fingerprint' | 'facial' | 'iris' | 'none';

export interface BiometricCapability {
  isAvailable: boolean;
  biometricType: BiometricType;
  isEnrolled: boolean;
  securityLevel: LocalAuthentication.SecurityLevel;
}

export interface BiometricAuthResult {
  success: boolean;
  error?: string;
  errorCode?: string;
  /** Whether the user cancelled intentionally (don't show error for this) */
  userCancelled: boolean;
}

/**
 * Check device biometric capabilities.
 *
 * IMPORTANT: This checks three things:
 * 1. Hardware exists (Face ID sensor, fingerprint reader)
 * 2. Biometrics are enrolled (user has set up Face ID / fingerprint)
 * 3. Security level (biometric vs device passcode)
 *
 * A device can have hardware but no enrollment — handle both states in UX.
 */
export async function checkBiometricCapability(): Promise<BiometricCapability> {
  const isAvailable = await LocalAuthentication.hasHardwareAsync();

  if (!isAvailable) {
    return {
      isAvailable: false,
      biometricType: 'none',
      isEnrolled: false,
      securityLevel: LocalAuthentication.SecurityLevel.NONE,
    };
  }

  const isEnrolled = await LocalAuthentication.isEnrolledAsync();
  const securityLevel = await LocalAuthentication.getEnrolledLevelAsync();
  const supportedTypes =
    await LocalAuthentication.supportedAuthenticationTypesAsync();

  let biometricType: BiometricType = 'none';
  if (
    supportedTypes.includes(
      LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION
    )
  ) {
    biometricType = 'facial';
  } else if (
    supportedTypes.includes(
      LocalAuthentication.AuthenticationType.FINGERPRINT
    )
  ) {
    biometricType = 'fingerprint';
  } else if (
    supportedTypes.includes(LocalAuthentication.AuthenticationType.IRIS)
  ) {
    biometricType = 'iris';
  }

  return { isAvailable, biometricType, isEnrolled, securityLevel };
}

/**
 * Prompt the user for biometric authentication.
 *
 * WHY we use disableDeviceFallback differently per context:
 * - Login: Allow device passcode fallback (user locked out of biometrics)
 * - Payment confirmation: NO fallback — biometric only (regulatory requirement)
 * - View sensitive data: Allow fallback with warning
 *
 * SIMULATOR GOTCHA: LocalAuthentication.authenticateAsync() always succeeds
 * on iOS Simulator with enrolled biometrics (Features > Face ID > Enrolled).
 * On Android emulator, it depends on the emulator version.
 * Always test on a real device before security audit.
 */
export async function authenticateWithBiometrics(options: {
  reason: string;
  /** If true, user can fall back to device PIN/password */
  allowDeviceFallback?: boolean;
  /** If true, cancellation is treated as an error */
  cancelIsError?: boolean;
}): Promise<BiometricAuthResult> {
  const {
    reason,
    allowDeviceFallback = false,
    cancelIsError = false,
  } = options;

  const capability = await checkBiometricCapability();

  if (!capability.isAvailable) {
    return {
      success: false,
      error: 'Biometric hardware not available on this device.',
      errorCode: 'NO_HARDWARE',
      userCancelled: false,
    };
  }

  if (!capability.isEnrolled) {
    return {
      success: false,
      error:
        Platform.OS === 'ios'
          ? 'Please set up Face ID or Touch ID in Settings to use this feature.'
          : 'Please set up fingerprint or face unlock in Settings to use this feature.',
      errorCode: 'NOT_ENROLLED',
      userCancelled: false,
    };
  }

  try {
    const result = await LocalAuthentication.authenticateAsync({
      promptMessage: reason,
      // On iOS, this controls whether "Enter Password" appears
      disableDeviceFallback: !allowDeviceFallback,
      // Android-specific: which authenticators to accept
      // BIOMETRIC_STRONG = Class 3 biometrics only (hardware-backed)
      // DEVICE_CREDENTIAL = PIN/password/pattern
      ...(Platform.OS === 'android' && {
        // Don't show "Cancel" button text on Android
        cancelLabel: 'Cancel',
      }),
      // Fallback prompt on iOS when biometric fails
      fallbackLabel: allowDeviceFallback ? 'Use Passcode' : '',
    });

    if (result.success) {
      return { success: true, userCancelled: false };
    }

    // Authentication failed — determine why
    const userCancelled =
      result.error === 'user_cancel' || result.error === 'system_cancel';

    if (userCancelled && !cancelIsError) {
      return { success: false, userCancelled: true };
    }

    return {
      success: false,
      error: getBiometricErrorMessage(result.error),
      errorCode: result.error,
      userCancelled,
    };
  } catch (error: any) {
    return {
      success: false,
      error: 'Biometric authentication failed unexpectedly.',
      errorCode: 'UNKNOWN',
      userCancelled: false,
    };
  }
}

function getBiometricErrorMessage(errorCode: string): string {
  switch (errorCode) {
    case 'user_cancel':
      return 'Authentication was cancelled.';
    case 'system_cancel':
      return 'Authentication was interrupted by the system.';
    case 'not_available':
      return 'Biometric authentication is not available.';
    case 'not_enrolled':
      return 'No biometrics are enrolled on this device.';
    case 'lockout':
      return 'Too many failed attempts. Please try again later.';
    case 'authentication_failed':
      return 'Biometric authentication failed. Please try again.';
    default:
      return 'Authentication failed. Please try again.';
  }
}

/**
 * Enroll biometric authentication for this app.
 * Stores enrollment flag in Keychain — not in AsyncStorage.
 *
 * Call this during onboarding after the user opts in to biometrics.
 */
export async function enrollBiometrics(): Promise<boolean> {
  const capability = await checkBiometricCapability();

  if (!capability.isAvailable || !capability.isEnrolled) {
    return false;
  }

  // Verify the user can authenticate before marking as enrolled
  const authResult = await authenticateWithBiometrics({
    reason: 'Verify your identity to enable biometric login',
    allowDeviceFallback: false,
  });

  if (authResult.success) {
    await CredentialStore.setToken(CREDENTIAL_KEYS.BIOMETRIC_ENROLLED, 'true');
    return true;
  }

  return false;
}

/**
 * Check if the user has enrolled biometrics for this app.
 */
export async function isBiometricEnrolled(): Promise<boolean> {
  const enrolled = await CredentialStore.getToken(
    CREDENTIAL_KEYS.BIOMETRIC_ENROLLED
  );
  return enrolled === 'true';
}

/**
 * Require biometric auth for a sensitive action.
 * This is the main function you'll use in payment flows.
 *
 * Usage:
 *   const canProceed = await requireBiometricForAction('Confirm payment of $50.00');
 *   if (canProceed) { executePayment(); }
 */
export async function requireBiometricForAction(
  reason: string
): Promise<boolean> {
  const enrolled = await isBiometricEnrolled();

  if (!enrolled) {
    // Biometrics not enrolled — fall through to whatever secondary auth
    // your app uses (PIN, password re-entry, etc.)
    return false;
  }

  const result = await authenticateWithBiometrics({
    reason,
    allowDeviceFallback: false, // Strict for financial actions
    cancelIsError: false,
  });

  return result.success;
}
