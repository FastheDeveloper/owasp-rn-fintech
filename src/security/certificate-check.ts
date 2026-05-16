// src/security/certificate-check.ts
// M5 - Insecure Communication
// Certificate transparency and validation helpers

/**
 * Certificate Transparency (CT) checking for React Native.
 *
 * CT logs are public, append-only logs of all SSL certificates issued by CAs.
 * If an attacker obtains a fraudulent cert for your domain, CT logs will show it.
 *
 * On mobile, CT enforcement varies:
 * - iOS 12.1.1+: Apple enforces CT for all new certs
 * - Android: Chrome enforces CT, but apps using HttpsURLConnection don't by default
 *
 * For fintech: monitor CT logs for your domain to detect fraudulent certs.
 * Services: crt.sh, Facebook CT monitoring, Google Transparency Report
 */

export interface CertificateInfo {
  domain: string;
  issuer: string;
  validFrom: Date;
  validTo: Date;
  publicKeyHash: string;
}

/**
 * Log certificate information for monitoring.
 * In production, send this to your security monitoring service.
 *
 * This catches:
 * 1. Unexpected certificate changes (possible compromise)
 * 2. Certificates close to expiry (rotation needed)
 * 3. Certificates from unexpected issuers (possible MITM)
 */
export function logCertificateEvent(
  event: 'connection' | 'pin_failure' | 'rotation_detected',
  details: {
    domain: string;
    expectedHash?: string;
    actualHash?: string;
    error?: string;
  }
): void {
  // In production, send to your SIEM (Splunk, Datadog, etc.)
  // NEVER log to console in production — use a structured logger
  if (__DEV__) {
    console.log(`[CERT_EVENT] ${event}`, details);
  }

  // Example: send to monitoring endpoint
  // This should use a separate, non-pinned endpoint (chicken-and-egg problem)
  // or use a hardcoded IP with TLS but without pinning
  reportToSecurityMonitoring(event, details);
}

async function reportToSecurityMonitoring(
  event: string,
  details: Record<string, any>
): Promise<void> {
  // Fire-and-forget — don't block the user on monitoring
  try {
    // Use native fetch (no pinning) to avoid circular dependency
    await globalThis.fetch('https://security-monitor.yourfintech.com/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event,
        details,
        timestamp: new Date().toISOString(),
        platform: require('react-native').Platform.OS,
      }),
    }).catch(() => {
      // Silently fail — monitoring should never break the app
    });
  } catch {
    // Silently fail
  }
}

/**
 * Check if a certificate is approaching expiry.
 * Call this periodically to catch rotation issues before they cause outages.
 *
 * The #1 production gotcha with SSL pinning: cert rotation.
 * If your cert expires and you haven't updated the pins, every user
 * is locked out until they update the app through the store.
 *
 * Mitigation strategy:
 * 1. Always pin at least 2 keys (current + backup)
 * 2. Set expirationDate on pin config (graceful degradation)
 * 3. Monitor cert expiry server-side and push new pins via OTA
 * 4. Have a kill switch: remote config flag to disable pinning in emergency
 */
export function isCertificateExpiringSoon(
  expiryDate: Date,
  warningDays: number = 30
): boolean {
  const now = new Date();
  const diffMs = expiryDate.getTime() - now.getTime();
  const diffDays = diffMs / (1000 * 60 * 60 * 24);
  return diffDays <= warningDays;
}

/**
 * Deep link validation — M4 related but affects communication security.
 *
 * Malicious deep links can redirect to phishing domains or trigger
 * unintended API calls. Validate ALL deep link parameters.
 */
export function validateDeepLink(url: string): {
  valid: boolean;
  sanitizedUrl?: string;
  reason?: string;
} {
  try {
    const parsed = new URL(url);

    // Only allow your app's registered schemes
    const allowedSchemes = ['yourfintech', 'https'];
    if (!allowedSchemes.includes(parsed.protocol.replace(':', ''))) {
      return { valid: false, reason: `Disallowed scheme: ${parsed.protocol}` };
    }

    // For https links, only allow your domains
    if (parsed.protocol === 'https:') {
      const allowedHosts = [
        'yourfintech.com',
        'www.yourfintech.com',
        'app.yourfintech.com',
      ];
      if (!allowedHosts.includes(parsed.hostname)) {
        return { valid: false, reason: `Disallowed host: ${parsed.hostname}` };
      }
    }

    // Strip any script injection attempts from parameters
    const sanitizedParams = new URLSearchParams();
    for (const [key, value] of parsed.searchParams) {
      // Reject parameters containing script tags or javascript: URIs
      if (
        /<script/i.test(value) ||
        /javascript:/i.test(value) ||
        /data:text\/html/i.test(value)
      ) {
        return {
          valid: false,
          reason: `Suspicious parameter value in ${key}`,
        };
      }
      sanitizedParams.set(key, value);
    }

    parsed.search = sanitizedParams.toString();
    return { valid: true, sanitizedUrl: parsed.toString() };
  } catch {
    return { valid: false, reason: 'Malformed URL' };
  }
}
