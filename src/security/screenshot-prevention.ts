// src/security/screenshot-prevention.ts
// M6 - Inadequate Privacy Controls
// Cross-platform screenshot & screen recording prevention (iOS + Android)

import * as ScreenCapture from 'expo-screen-capture';
import { Platform, AppState, AppStateStatus } from 'react-native';
import { useEffect, useCallback, useRef } from 'react';

/**
 * Screenshot prevention for fintech apps.
 *
 * What this covers:
 * ┌──────────────────────────┬─────────┬─────────┐
 * │ Threat                   │ Android │   iOS   │
 * ├──────────────────────────┼─────────┼─────────┤
 * │ Screenshots              │   ✅    │   ✅    │
 * │ Screen recordings        │   ✅    │   ✅    │
 * │ App switcher preview     │   ✅*   │   ✅    │
 * │ AirPlay / screen mirror  │   N/A   │   ✅    │
 * └──────────────────────────┴─────────┴─────────┘
 *
 * Android: Uses FLAG_SECURE on the window — blocks screenshots,
 *          recordings, AND shows blank in recent apps (*built-in).
 *
 * iOS:     Uses UITextField.isSecureTextEntry trick (iOS 13+) to block
 *          screenshots and recordings. App switcher protection uses a
 *          separate blur overlay via enableAppSwitcherProtectionAsync().
 *
 * WHY per-screen, not app-wide:
 * Blocking screenshots globally is hostile UX. Users should be able to
 * screenshot their transaction history or support chat. Only block on
 * screens showing: card details, CVV, balances, payment confirmation,
 * OTP entry, PIN entry.
 */

// ═══════════════════════════════════════════════════════════════
// Imperative API — for use outside React components
// ═══════════════════════════════════════════════════════════════

/**
 * Prevent screenshots and screen recording for a specific screen/context.
 *
 * @param key - Unique key per screen/context. Allows multiple screens
 *   to independently manage protection without conflicts.
 *   e.g., 'payment-screen', 'card-details', 'otp-entry'
 *
 * Call `allowScreenCapture(key)` when leaving the screen.
 */
export async function preventScreenCapture(
  key: string = 'default'
): Promise<void> {
  try {
    await ScreenCapture.preventScreenCaptureAsync(key);
  } catch (error) {
    // Fail silently — screenshot prevention is defense-in-depth,
    // not a hard security boundary. Don't crash the app over it.
    if (__DEV__) {
      console.warn(`[ScreenCapture] preventScreenCapture failed for "${key}":`, error);
    }
  }
}

/**
 * Re-allow screenshots for a specific screen/context.
 *
 * Only fully re-enables capture when ALL active keys have been released.
 * e.g., if both 'payment-screen' and 'card-details' called prevent,
 * capture stays blocked until both call allow.
 */
export async function allowScreenCapture(
  key: string = 'default'
): Promise<void> {
  try {
    await ScreenCapture.allowScreenCaptureAsync(key);
  } catch (error) {
    if (__DEV__) {
      console.warn(`[ScreenCapture] allowScreenCapture failed for "${key}":`, error);
    }
  }
}

/**
 * Enable blur overlay in the app switcher (iOS only).
 *
 * On Android, FLAG_SECURE already blanks the app switcher preview.
 * On iOS, we need a separate blur overlay.
 *
 * @param blurIntensity - 0.0 (no blur) to 1.0 (max blur). Default 0.8 for fintech.
 */
export async function enableAppSwitcherBlur(
  blurIntensity: number = 0.8
): Promise<void> {
  if (Platform.OS !== 'ios') return; // Android handles this via FLAG_SECURE

  try {
    await ScreenCapture.enableAppSwitcherProtectionAsync(blurIntensity);
  } catch (error) {
    if (__DEV__) {
      console.warn('[ScreenCapture] enableAppSwitcherBlur failed:', error);
    }
  }
}

/**
 * Disable the app switcher blur overlay.
 */
export async function disableAppSwitcherBlur(): Promise<void> {
  if (Platform.OS !== 'ios') return;

  try {
    await ScreenCapture.disableAppSwitcherProtectionAsync();
  } catch (error) {
    if (__DEV__) {
      console.warn('[ScreenCapture] disableAppSwitcherBlur failed:', error);
    }
  }
}

// ═══════════════════════════════════════════════════════════════
// React hooks — for use in screen components
// ═══════════════════════════════════════════════════════════════

/**
 * Prevents screenshots and screen recording while the component is mounted.
 * Automatically cleans up on unmount.
 *
 * Usage:
 *   function PaymentScreen() {
 *     usePreventScreenCapture('payment');
 *     return <View>...</View>;
 *   }
 *
 * This is the primary hook — use it on any sensitive screen.
 */
export function usePreventScreenCapture(key: string = 'default'): void {
  useEffect(() => {
    preventScreenCapture(key);

    return () => {
      allowScreenCapture(key);
    };
  }, [key]);
}

/**
 * Combines screenshot prevention + app switcher blur for maximum protection.
 * Use on the most sensitive screens (card details, CVV, payment confirmation).
 *
 * Usage:
 *   function CardDetailsScreen() {
 *     useSecureScreen('card-details');
 *     return <View>...</View>;
 *   }
 */
export function useSecureScreen(key: string = 'default'): void {
  useEffect(() => {
    preventScreenCapture(key);
    enableAppSwitcherBlur(0.8);

    return () => {
      allowScreenCapture(key);
      disableAppSwitcherBlur();
    };
  }, [key]);
}

/**
 * Detects when the user takes a screenshot and fires a callback.
 *
 * Use this for:
 * - Logging screenshot attempts on sensitive screens to your SIEM
 * - Showing a warning toast ("Screenshots of payment info are not recommended")
 * - Notifying the server (some compliance frameworks require this)
 *
 * Note: This DETECTS screenshots — it does NOT prevent them.
 * Use `usePreventScreenCapture` to prevent. Use this alongside it
 * as a monitoring layer.
 *
 * Usage:
 *   useScreenshotDetection(() => {
 *     Alert.alert('Screenshot detected', 'Please be careful with sensitive data.');
 *     logSecurityEvent('screenshot_attempt', { screen: 'PaymentScreen' });
 *   });
 */
export function useScreenshotDetection(
  onScreenshot: () => void
): void {
  const callbackRef = useRef(onScreenshot);
  callbackRef.current = onScreenshot;

  useEffect(() => {
    const subscription = ScreenCapture.addScreenshotListener(() => {
      callbackRef.current();
    });

    return () => {
      subscription.remove();
    };
  }, []);
}

/**
 * App-level protection that enables blur when backgrounding.
 *
 * Call this ONCE in your root App component. It protects the app switcher
 * preview globally, independent of per-screen screenshot prevention.
 *
 * Usage in App.tsx:
 *   export default function App() {
 *     useAppSwitcherProtection();
 *     return <Navigator />;
 *   }
 */
export function useAppSwitcherProtection(blurIntensity: number = 0.8): void {
  useEffect(() => {
    enableAppSwitcherBlur(blurIntensity);

    return () => {
      disableAppSwitcherBlur();
    };
  }, [blurIntensity]);
}
