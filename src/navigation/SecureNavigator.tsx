// src/navigation/SecureNavigator.tsx
// Route guards for sensitive screens

import React, { useEffect } from 'react';
import { View, Text, ActivityIndicator, StyleSheet } from 'react-native';
import { useSecureAuth } from '../hooks/useSecureAuth';
import { useJailbreakCheck } from '../hooks/useJailbreakCheck';

interface SecureRouteProps {
  /** The screen component to render when all checks pass */
  children: React.ReactNode;
  /** Security level required for this route */
  securityLevel: 'general' | 'sensitive_data' | 'payment';
  /** Called when the user needs to authenticate */
  onRequireAuth: () => void;
  /** Called when the device fails security checks */
  onSecurityFailure?: () => void;
}

/**
 * Route guard that checks authentication AND device security
 * before rendering sensitive screens.
 *
 * Usage in a navigator:
 *   <Stack.Screen name="Payment">
 *     {() => (
 *       <SecureRoute
 *         securityLevel="payment"
 *         onRequireAuth={() => navigation.navigate('Login')}
 *       >
 *         <SecurePaymentScreen />
 *       </SecureRoute>
 *     )}
 *   </Stack.Screen>
 *
 * This is DIFFERENT from a biometric gate:
 * - SecureRoute: checks auth state + device security (navigation level)
 * - BiometricGateScreen: prompts for biometric auth (screen level)
 *
 * A payment flow uses BOTH:
 * SecureRoute → BiometricGateScreen → PaymentForm
 */
export function SecureRoute({
  children,
  securityLevel,
  onRequireAuth,
  onSecurityFailure,
}: SecureRouteProps) {
  const { isAuthenticated, isLoading: authLoading } = useSecureAuth({
    onSessionExpired: onRequireAuth,
    refreshTokenEndpoint: 'https://api.yourfintech.com/v1/auth/refresh',
  });

  const { isChecking, action, status } = useJailbreakCheck(
    securityLevel === 'payment'
      ? 'payment'
      : securityLevel === 'sensitive_data'
      ? 'sensitive_data'
      : 'general'
  );

  // Redirect unauthenticated users
  useEffect(() => {
    if (!authLoading && !isAuthenticated) {
      onRequireAuth();
    }
  }, [authLoading, isAuthenticated, onRequireAuth]);

  // Handle security failures
  useEffect(() => {
    if (!isChecking && action === 'block') {
      onSecurityFailure?.();
    }
  }, [isChecking, action, onSecurityFailure]);

  // Loading state
  if (authLoading || isChecking) {
    return (
      <View style={styles.loading}>
        <ActivityIndicator size="large" color="#007AFF" />
        <Text style={styles.loadingText}>
          {authLoading ? 'Verifying session...' : 'Running security checks...'}
        </Text>
      </View>
    );
  }

  // Not authenticated
  if (!isAuthenticated) {
    return null; // Will redirect via useEffect
  }

  // Device blocked
  if (action === 'block') {
    return (
      <View style={styles.blocked}>
        <Text style={styles.blockedTitle}>Access Denied</Text>
        <Text style={styles.blockedText}>
          This feature is not available on this device.
        </Text>
      </View>
    );
  }

  // All checks passed — render the protected content
  return <>{children}</>;
}

/**
 * Higher-order component version for class components or
 * when you want to wrap an entire screen.
 */
export function withSecureRoute(
  WrappedComponent: React.ComponentType<any>,
  securityLevel: SecureRouteProps['securityLevel']
) {
  return function SecureScreen(props: any) {
    return (
      <SecureRoute
        securityLevel={securityLevel}
        onRequireAuth={props.onRequireAuth ?? (() => {})}
        onSecurityFailure={props.onSecurityFailure}
      >
        <WrappedComponent {...props} />
      </SecureRoute>
    );
  };
}

const styles = StyleSheet.create({
  loading: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
    backgroundColor: '#F8F9FA',
  },
  loadingText: {
    marginTop: 16,
    fontSize: 16,
    color: '#6B7280',
  },
  blocked: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
    padding: 32,
    backgroundColor: '#F8F9FA',
  },
  blockedTitle: {
    fontSize: 22,
    fontWeight: '700',
    color: '#DC2626',
    marginBottom: 12,
  },
  blockedText: {
    fontSize: 16,
    color: '#6B7280',
    textAlign: 'center',
  },
});
