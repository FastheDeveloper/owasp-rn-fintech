// src/hooks/useJailbreakCheck.ts
// React hook for jailbreak/root detection

import { useState, useEffect, useCallback } from 'react';
import {
  checkDeviceSecurity,
  getCompromisedAction,
  type DeviceSecurityStatus,
  type CompromisedDeviceAction,
} from '../security/jailbreak-detection';

export interface UseJailbreakCheckReturn {
  /** Full device security status */
  status: DeviceSecurityStatus | null;
  /** Whether the security check is still running */
  isChecking: boolean;
  /** Recommended action for the current context */
  action: CompromisedDeviceAction;
  /** Re-run the security check */
  recheck: () => Promise<void>;
  /** Whether the device is safe to proceed */
  isSafe: boolean;
}

export function useJailbreakCheck(
  context: 'app_launch' | 'payment' | 'sensitive_data' | 'general' = 'general'
): UseJailbreakCheckReturn {
  const [status, setStatus] = useState<DeviceSecurityStatus | null>(null);
  const [isChecking, setIsChecking] = useState(true);

  const runCheck = useCallback(async () => {
    setIsChecking(true);
    try {
      const result = await checkDeviceSecurity();
      setStatus(result);
    } catch {
      // If the check itself fails, assume compromised in production
      setStatus({
        isCompromised: !__DEV__,
        isJailbroken: false,
        isRooted: false,
        isOnExternalStorage: false,
        isDebugged: false,
        hookDetected: false,
        reasons: ['Security check failed'],
        devBypassed: false,
      });
    } finally {
      setIsChecking(false);
    }
  }, []);

  useEffect(() => {
    runCheck();
  }, [runCheck]);

  const action = status
    ? getCompromisedAction(status, context)
    : 'allow';

  const isSafe = action === 'allow' || action === 'warn';

  return {
    status,
    isChecking,
    action,
    recheck: runCheck,
    isSafe,
  };
}
