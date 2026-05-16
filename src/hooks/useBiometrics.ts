// src/hooks/useBiometrics.ts
// React hook for biometric authentication

import { useState, useEffect, useCallback } from 'react';
import {
  checkBiometricCapability,
  authenticateWithBiometrics,
  enrollBiometrics,
  isBiometricEnrolled,
  type BiometricCapability,
  type BiometricAuthResult,
} from '../security/biometric-auth';

export interface UseBiometricsReturn {
  /** Device biometric capabilities */
  capability: BiometricCapability | null;
  /** Whether user has enrolled biometrics for this app */
  isEnrolled: boolean;
  /** Whether a biometric prompt is currently showing */
  isAuthenticating: boolean;
  /** Last authentication result */
  lastResult: BiometricAuthResult | null;
  /** Prompt for biometric authentication */
  authenticate: (reason: string, options?: {
    allowDeviceFallback?: boolean;
  }) => Promise<BiometricAuthResult>;
  /** Enroll biometrics for this app */
  enroll: () => Promise<boolean>;
  /** Loading state for initial capability check */
  isLoading: boolean;
}

export function useBiometrics(): UseBiometricsReturn {
  const [capability, setCapability] = useState<BiometricCapability | null>(null);
  const [isEnrolled, setIsEnrolled] = useState(false);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [lastResult, setLastResult] = useState<BiometricAuthResult | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    async function init() {
      const [cap, enrolled] = await Promise.all([
        checkBiometricCapability(),
        isBiometricEnrolled(),
      ]);
      setCapability(cap);
      setIsEnrolled(enrolled);
      setIsLoading(false);
    }
    init();
  }, []);

  const authenticate = useCallback(
    async (
      reason: string,
      options?: { allowDeviceFallback?: boolean }
    ): Promise<BiometricAuthResult> => {
      setIsAuthenticating(true);
      try {
        const result = await authenticateWithBiometrics({
          reason,
          allowDeviceFallback: options?.allowDeviceFallback ?? false,
        });
        setLastResult(result);
        return result;
      } finally {
        setIsAuthenticating(false);
      }
    },
    []
  );

  const enroll = useCallback(async (): Promise<boolean> => {
    const success = await enrollBiometrics();
    if (success) {
      setIsEnrolled(true);
    }
    return success;
  }, []);

  return {
    capability,
    isEnrolled,
    isAuthenticating,
    lastResult,
    authenticate,
    enroll,
    isLoading,
  };
}
