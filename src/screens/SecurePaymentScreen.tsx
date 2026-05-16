// src/screens/SecurePaymentScreen.tsx
// Ties together all OWASP controls in a single payment flow

import React, { useEffect, useState, useCallback } from 'react';
import {
  View,
  Text,
  TextInput,
  TouchableOpacity,
  StyleSheet,
  Alert,
  ActivityIndicator,
  Platform,
} from 'react-native';
import { BiometricGateScreen } from './BiometricGateScreen';
import { useJailbreakCheck } from '../hooks/useJailbreakCheck';
import { createSecureClient, secureLog } from '../api/secureClient';
import { requireBiometricForAction } from '../security/biometric-auth';
import { sha256 } from '../security/crypto-utils';
import { validateDeepLink } from '../security/certificate-check';
import { getSessionManager } from '../security/session-manager';
import {
  useSecureScreen,
  useScreenshotDetection,
} from '../security/screenshot-prevention';

// M9: Secure client with SSL pinning — NOT a plain axios instance
const api = createSecureClient({
  baseUrl: 'https://api.yourfintech.com',
  environment: __DEV__ ? 'development' : 'production',
  timeout: 15000,
});

/**
 * SecurePaymentScreen demonstrates ALL 10 OWASP controls working together:
 *
 * M1  - Tokens in SecureStore, session timeout active
 * M2  - Dependencies audited (CI/CD concern, not runtime)
 * M3  - Biometric gate on screen entry + payment confirmation
 * M4  - Input validation on amount + recipient
 * M5  - SSL-pinned API client
 * M6  - PII masking in logs, screenshot prevention
 * M7  - Binary protections (build-time concern)
 * M8  - Jailbreak check blocks payments on compromised devices
 * M9  - No sensitive data in AsyncStorage
 * M10 - CSPRNG for transaction IDs, proper hashing
 */

function PaymentForm() {
  const [amount, setAmount] = useState('');
  const [recipient, setRecipient] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const [transactionId, setTransactionId] = useState<string | null>(null);

  // M8: Check device security — block payments on compromised devices
  const { status, isChecking, action, isSafe } = useJailbreakCheck('payment');

  // M6: Prevent screenshots + screen recording + app switcher preview
  // Works on BOTH iOS and Android — cleanup is automatic on unmount
  useSecureScreen('payment-screen');

  // M6: Detect and log screenshot attempts (monitoring layer)
  useScreenshotDetection(() => {
    // In production, report to your SIEM / security monitoring
    secureLog('Screenshot attempt detected on PaymentScreen');
    Alert.alert(
      'Screenshot Detected',
      'For your security, please avoid capturing screenshots of payment information.'
    );
  });

  // M4: Input validation
  const validateAmount = (value: string): string | null => {
    const num = parseFloat(value);
    if (isNaN(num)) return 'Please enter a valid amount.';
    if (num <= 0) return 'Amount must be positive.';
    if (num > 50000) return 'Amount exceeds single transaction limit.';
    // Check for precision attacks (e.g., 0.001 to drain funds)
    if (value.includes('.') && value.split('.')[1].length > 2) {
      return 'Amount cannot have more than 2 decimal places.';
    }
    return null;
  };

  const validateRecipient = (value: string): string | null => {
    // Alphanumeric account IDs only — no SQL injection, no XSS
    const sanitized = value.trim();
    if (sanitized.length === 0) return 'Recipient is required.';
    if (!/^[A-Za-z0-9\-_]{4,64}$/.test(sanitized)) {
      return 'Invalid recipient ID format.';
    }
    return null;
  };

  const handlePayment = useCallback(async () => {
    // M4: Validate inputs
    const amountError = validateAmount(amount);
    if (amountError) {
      Alert.alert('Invalid Amount', amountError);
      return;
    }

    const recipientError = validateRecipient(recipient);
    if (recipientError) {
      Alert.alert('Invalid Recipient', recipientError);
      return;
    }

    // M8: Block on compromised devices
    if (!isSafe) {
      Alert.alert(
        'Security Error',
        'Payments are not available on this device for security reasons.',
        [{ text: 'OK' }]
      );
      return;
    }

    // M3: Require biometric confirmation for the payment
    const biometricConfirmed = await requireBiometricForAction(
      `Confirm payment of $${parseFloat(amount).toFixed(2)} to ${recipient}`
    );

    if (!biometricConfirmed) {
      // Biometrics failed or not enrolled — require alternative auth
      Alert.alert(
        'Authentication Required',
        'Please verify your identity to complete this payment.'
      );
      return;
    }

    setIsProcessing(true);

    try {
      // M1: Session activity recorded automatically by secure client
      // M5: Request goes through SSL-pinned client
      // M10: Transaction ID generated with CSPRNG (server-side)
      const response = await api.post<{
        transactionId: string;
        status: string;
      }>('/v1/payments', {
        amount: parseFloat(amount),
        recipientId: recipient.trim(),
        // M10: Hash the amount as integrity check
        amountHash: await sha256(`${amount}:${recipient.trim()}`),
      });

      setTransactionId(response.data.transactionId);

      // M6: Log safely — mask sensitive data
      secureLog('Payment completed', {
        transactionId: response.data.transactionId,
        amount: parseFloat(amount),
        recipientId: recipient.trim(),
      });

      Alert.alert(
        'Payment Sent',
        `Transaction ${response.data.transactionId} completed successfully.`
      );
    } catch (error: any) {
      // M6: Don't expose internal errors to the user
      const userMessage =
        error.code === 'SSL_PIN'
          ? 'Secure connection failed. Please update the app.'
          : error.code === 'AUTH'
          ? 'Session expired. Please log in again.'
          : 'Payment failed. Please try again.';

      Alert.alert('Payment Failed', userMessage);

      // M6: Log the real error securely (dev only)
      secureLog('Payment error', { error: error.message, code: error.code });
    } finally {
      setIsProcessing(false);
    }
  }, [amount, recipient, isSafe]);

  // Show security check loading state
  if (isChecking) {
    return (
      <View style={styles.container}>
        <ActivityIndicator size="large" color="#007AFF" />
        <Text style={styles.checkingText}>Running security checks...</Text>
      </View>
    );
  }

  // M8: Show blocked state for compromised devices
  if (action === 'block') {
    return (
      <View style={styles.container}>
        <Text style={styles.blockedIcon}>⛔</Text>
        <Text style={styles.blockedTitle}>Payments Unavailable</Text>
        <Text style={styles.blockedDescription}>
          This device does not meet security requirements for financial
          transactions.
          {status?.reasons.map((reason, i) => `\n• ${reason}`).join('')}
        </Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <Text style={styles.title}>Send Payment</Text>

      {/* M8: Warning banner for partially compromised devices */}
      {action === 'warn' && (
        <View style={styles.warningBanner}>
          <Text style={styles.warningText}>
            Security warning: {status?.reasons[0]}
          </Text>
        </View>
      )}

      <View style={styles.form}>
        <Text style={styles.label}>Recipient ID</Text>
        <TextInput
          style={styles.input}
          value={recipient}
          onChangeText={setRecipient}
          placeholder="Enter recipient account ID"
          autoCapitalize="none"
          autoCorrect={false}
          // M6: Prevent keyboard from caching sensitive input
          textContentType="none"
          autoComplete="off"
        />

        <Text style={styles.label}>Amount (USD)</Text>
        <TextInput
          style={styles.input}
          value={amount}
          onChangeText={setAmount}
          placeholder="0.00"
          keyboardType="decimal-pad"
          textContentType="none"
          autoComplete="off"
        />

        <TouchableOpacity
          style={[
            styles.payButton,
            isProcessing && styles.payButtonDisabled,
          ]}
          onPress={handlePayment}
          disabled={isProcessing}
        >
          {isProcessing ? (
            <ActivityIndicator color="#fff" />
          ) : (
            <Text style={styles.payButtonText}>
              Send Payment
            </Text>
          )}
        </TouchableOpacity>

        {transactionId && (
          <View style={styles.successBanner}>
            <Text style={styles.successText}>
              Last transaction: {transactionId}
            </Text>
          </View>
        )}
      </View>

      {/* Session timer indicator */}
      <SessionTimer />
    </View>
  );
}

function SessionTimer() {
  const [timeRemaining, setTimeRemaining] = useState<number | null>(null);

  useEffect(() => {
    const interval = setInterval(() => {
      try {
        const manager = getSessionManager();
        setTimeRemaining(manager.getTimeRemaining());
      } catch {
        // Session manager not initialized
      }
    }, 1000);

    return () => clearInterval(interval);
  }, []);

  if (timeRemaining === null) return null;

  const minutes = Math.floor(timeRemaining / 60000);
  const seconds = Math.floor((timeRemaining % 60000) / 1000);
  const isExpiring = timeRemaining < 60000;

  return (
    <View style={styles.sessionTimer}>
      <Text
        style={[
          styles.sessionTimerText,
          isExpiring && styles.sessionTimerExpiring,
        ]}
      >
        Session: {minutes}:{seconds.toString().padStart(2, '0')}
      </Text>
    </View>
  );
}

/**
 * The exported screen wraps the payment form in a biometric gate.
 * The form doesn't even mount until biometrics pass — preventing
 * any sensitive data from loading prematurely.
 */
export function SecurePaymentScreen({
  onAuthFailure,
}: {
  onAuthFailure?: () => void;
}) {
  return (
    <BiometricGateScreen
      reason="Authenticate to access payments"
      onAuthFailure={onAuthFailure}
    >
      <PaymentForm />
    </BiometricGateScreen>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    padding: 24,
    backgroundColor: '#F8F9FA',
  },
  title: {
    fontSize: 28,
    fontWeight: '700',
    color: '#1A1A2E',
    marginBottom: 24,
    marginTop: 60,
  },
  form: {
    gap: 16,
  },
  label: {
    fontSize: 14,
    fontWeight: '600',
    color: '#374151',
    marginBottom: 4,
  },
  input: {
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#D1D5DB',
    borderRadius: 12,
    padding: 16,
    fontSize: 16,
    color: '#1A1A2E',
  },
  payButton: {
    backgroundColor: '#10B981',
    paddingVertical: 18,
    borderRadius: 12,
    alignItems: 'center',
    marginTop: 8,
  },
  payButtonDisabled: {
    opacity: 0.6,
  },
  payButtonText: {
    color: '#FFFFFF',
    fontSize: 18,
    fontWeight: '700',
  },
  warningBanner: {
    backgroundColor: '#FEF3C7',
    padding: 12,
    borderRadius: 8,
    marginBottom: 16,
  },
  warningText: {
    color: '#92400E',
    fontSize: 14,
  },
  successBanner: {
    backgroundColor: '#D1FAE5',
    padding: 12,
    borderRadius: 8,
    marginTop: 8,
  },
  successText: {
    color: '#065F46',
    fontSize: 14,
  },
  blockedIcon: {
    fontSize: 64,
    textAlign: 'center',
    marginTop: 100,
  },
  blockedTitle: {
    fontSize: 22,
    fontWeight: '700',
    color: '#DC2626',
    textAlign: 'center',
    marginTop: 24,
  },
  blockedDescription: {
    fontSize: 16,
    color: '#6B7280',
    textAlign: 'center',
    marginTop: 12,
    lineHeight: 24,
  },
  checkingText: {
    marginTop: 16,
    fontSize: 16,
    color: '#6B7280',
    textAlign: 'center',
  },
  sessionTimer: {
    position: 'absolute',
    top: 60,
    right: 24,
  },
  sessionTimerText: {
    fontSize: 13,
    color: '#6B7280',
  },
  sessionTimerExpiring: {
    color: '#DC2626',
    fontWeight: '600',
  },
});
