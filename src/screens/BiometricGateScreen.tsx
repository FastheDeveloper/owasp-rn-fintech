// src/screens/BiometricGateScreen.tsx
// M3 - Biometric gate for sensitive screens

import React, { useEffect, useState } from 'react';
import {
  View,
  Text,
  TouchableOpacity,
  StyleSheet,
  ActivityIndicator,
  Platform,
} from 'react-native';
import { useBiometrics } from '../hooks/useBiometrics';

interface BiometricGateScreenProps {
  /** Screen to render after successful authentication */
  children: React.ReactNode;
  /** Reason shown in biometric prompt */
  reason?: string;
  /** Whether to allow device passcode as fallback */
  allowFallback?: boolean;
  /** Called when user cannot authenticate */
  onAuthFailure?: () => void;
}

/**
 * Wraps a sensitive screen with biometric authentication.
 *
 * Usage:
 *   <BiometricGateScreen reason="View account balance">
 *     <AccountBalanceScreen />
 *   </BiometricGateScreen>
 *
 * The child screen only renders after successful biometric auth.
 * This prevents the sensitive screen from even mounting before auth —
 * important because mount-time effects might fetch sensitive data.
 */
export function BiometricGateScreen({
  children,
  reason = 'Authenticate to continue',
  allowFallback = false,
  onAuthFailure,
}: BiometricGateScreenProps) {
  const {
    capability,
    isEnrolled,
    isAuthenticating,
    authenticate,
    isLoading,
  } = useBiometrics();

  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attempts, setAttempts] = useState(0);

  const MAX_ATTEMPTS = 3;

  useEffect(() => {
    // Auto-prompt on mount if biometrics are available
    if (!isLoading && capability?.isAvailable && isEnrolled) {
      handleAuthenticate();
    }
  }, [isLoading, capability, isEnrolled]);

  const handleAuthenticate = async () => {
    if (attempts >= MAX_ATTEMPTS) {
      setError(
        'Too many failed attempts. Please log in again.'
      );
      onAuthFailure?.();
      return;
    }

    setError(null);
    const result = await authenticate(reason, { allowDeviceFallback: allowFallback });

    if (result.success) {
      setIsAuthenticated(true);
    } else if (result.userCancelled) {
      setError('Authentication is required to access this screen.');
    } else {
      setAttempts((prev) => prev + 1);
      setError(result.error ?? 'Authentication failed.');
    }
  };

  // Loading state
  if (isLoading) {
    return (
      <View style={styles.container}>
        <ActivityIndicator size="large" color="#007AFF" />
        <Text style={styles.loadingText}>Checking security...</Text>
      </View>
    );
  }

  // Biometrics not available — show alternative
  if (!capability?.isAvailable || !isEnrolled) {
    return (
      <View style={styles.container}>
        <Text style={styles.icon}>🔐</Text>
        <Text style={styles.title}>Biometric Authentication Required</Text>
        <Text style={styles.description}>
          {!capability?.isAvailable
            ? 'This device does not support biometric authentication. Please use a device with Face ID, Touch ID, or fingerprint support.'
            : `Please set up ${
                Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'fingerprint'
              } in your device Settings to access this feature.`}
        </Text>
        <TouchableOpacity
          style={styles.secondaryButton}
          onPress={onAuthFailure}
        >
          <Text style={styles.secondaryButtonText}>Go Back</Text>
        </TouchableOpacity>
      </View>
    );
  }

  // Authenticated — render the protected content
  if (isAuthenticated) {
    return <>{children}</>;
  }

  // Waiting for authentication
  return (
    <View style={styles.container}>
      <Text style={styles.icon}>
        {Platform.OS === 'ios' ? '👤' : '👆'}
      </Text>
      <Text style={styles.title}>Authentication Required</Text>
      <Text style={styles.description}>{reason}</Text>

      {error && <Text style={styles.error}>{error}</Text>}

      {attempts < MAX_ATTEMPTS && (
        <TouchableOpacity
          style={[
            styles.button,
            isAuthenticating && styles.buttonDisabled,
          ]}
          onPress={handleAuthenticate}
          disabled={isAuthenticating}
        >
          {isAuthenticating ? (
            <ActivityIndicator color="#fff" />
          ) : (
            <Text style={styles.buttonText}>
              {Platform.OS === 'ios'
                ? 'Use Face ID / Touch ID'
                : 'Use Fingerprint'}
            </Text>
          )}
        </TouchableOpacity>
      )}

      <TouchableOpacity
        style={styles.secondaryButton}
        onPress={onAuthFailure}
      >
        <Text style={styles.secondaryButtonText}>Cancel</Text>
      </TouchableOpacity>

      {attempts > 0 && attempts < MAX_ATTEMPTS && (
        <Text style={styles.attemptText}>
          {MAX_ATTEMPTS - attempts} attempts remaining
        </Text>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
    padding: 32,
    backgroundColor: '#F8F9FA',
  },
  icon: {
    fontSize: 64,
    marginBottom: 24,
  },
  title: {
    fontSize: 22,
    fontWeight: '700',
    color: '#1A1A2E',
    textAlign: 'center',
    marginBottom: 12,
  },
  description: {
    fontSize: 16,
    color: '#6B7280',
    textAlign: 'center',
    marginBottom: 32,
    lineHeight: 24,
  },
  error: {
    fontSize: 14,
    color: '#DC2626',
    textAlign: 'center',
    marginBottom: 16,
    paddingHorizontal: 16,
  },
  button: {
    backgroundColor: '#007AFF',
    paddingVertical: 16,
    paddingHorizontal: 32,
    borderRadius: 12,
    marginBottom: 16,
    minWidth: 240,
    alignItems: 'center',
  },
  buttonDisabled: {
    opacity: 0.6,
  },
  buttonText: {
    color: '#FFFFFF',
    fontSize: 17,
    fontWeight: '600',
  },
  secondaryButton: {
    paddingVertical: 12,
    paddingHorizontal: 24,
  },
  secondaryButtonText: {
    color: '#6B7280',
    fontSize: 16,
  },
  attemptText: {
    marginTop: 16,
    fontSize: 13,
    color: '#9CA3AF',
  },
  loadingText: {
    marginTop: 16,
    fontSize: 16,
    color: '#6B7280',
  },
});
