# OWASP Mobile Top 10 — React Native Fintech Checklist

Print this. Check every item before submitting for security review.

---

## M1: Improper Credential Usage
- [ ] Auth tokens stored in `expo-secure-store` (Keychain/Keystore), never AsyncStorage
- [ ] Session timeout enforced: 5-min inactivity, 2-min background
- [ ] Tokens cleared on logout, session expiry, and excessive failed auth
- [ ] No API keys, secrets, or tokens hardcoded in source code
- [ ] `redux-persist` does NOT persist auth state to AsyncStorage

## M2: Inadequate Supply Chain Security
- [ ] `npm audit --audit-level=high` runs in CI and blocks on findings
- [ ] Security-critical packages use exact versions (no `^` or `~`)
- [ ] Native module permissions reviewed before adding new dependencies
- [ ] `package-lock.json` committed and reviewed in PRs
- [ ] No packages with 12+ months of inactivity in security-critical paths

## M3: Insecure Authentication and Authorization
- [ ] Biometric auth gates on payment, balance view, and settings screens
- [ ] Max attempt limit (3) with lockout after failures
- [ ] Tested on real devices, not just simulators
- [ ] Fallback strategy: device passcode for low-risk, NO fallback for payments
- [ ] Biometric enrollment flag stored in SecureStore, not AsyncStorage

## M4: Insufficient Input/Output Validation
- [ ] All SQLite queries use parameterized statements (`?` placeholders)
- [ ] Deep links validated against allowlist of schemes and hosts
- [ ] Payment amounts validated: range, precision (max 2 decimal places), format
- [ ] TextInput uses `textContentType="none"` and `autoComplete="off"` for sensitive fields
- [ ] Recipient IDs validated with strict regex (alphanumeric only)

## M5: Insecure Communication
- [ ] SSL public key pinning enabled for all API endpoints
- [ ] Minimum 2 pin hashes (current certificate + backup key pair)
- [ ] `expirationDate` set on pin config as safety valve
- [ ] Cert rotation plan documented and tested
- [ ] Pin validation tested on real device through proxy (must fail)
- [ ] Security monitoring endpoint for pin failure events

## M6: Inadequate Privacy Controls
- [ ] PII masking applied to all log outputs (console, Sentry, Crashlytics)
- [ ] Network request/response bodies stripped from crash reports
- [ ] `useSecureScreen()` on payment, card, OTP, and PIN screens (blocks capture on iOS + Android)
- [ ] App switcher blur enabled on iOS (`enableAppSwitcherProtectionAsync`)
- [ ] Screenshot detection + logging to SIEM via `useScreenshotDetection()`
- [ ] Flipper and Reactotron disabled in production builds
- [ ] Sentry `beforeSend` strips user email and IP address
- [ ] Keyboard autocomplete disabled on sensitive inputs

## M7: Insufficient Binary Protections
- [ ] Hermes engine enabled (bytecode compilation)
- [ ] ProGuard/R8 enabled for Android release builds
- [ ] Source maps NOT bundled in app — uploaded to crash service only
- [ ] `console.log` stripped in production (`drop_console: true`)
- [ ] `__DEV__` verified as `false` in release builds

## M8: Security Misconfiguration
- [ ] Jailbreak/root detection active in production builds
- [ ] Developer bypass uses `__DEV__` compile-time guard (dead-code eliminated)
- [ ] Graduated response: block payments, warn on general use
- [ ] OTA updates configured with code signing verification
- [ ] Debug token for jailbreak bypass NOT present in production binary

## M9: Insecure Data Storage
- [ ] **Tier 1:** Tokens, API keys, PII in `expo-secure-store` (Keychain/Keystore)
- [ ] **Tier 2:** App data in encrypted `react-native-mmkv` with Keychain-stored key
- [ ] **Tier 3:** SQLite with column-level encryption for sensitive structured data
- [ ] AsyncStorage used ONLY for: theme, language, onboarding state
- [ ] MMKV encryption key generated with CSPRNG, stored in SecureStore
- [ ] Data wiped on account deletion and excessive failed auth attempts

## M10: Insufficient Cryptography
- [ ] `Math.random()` NEVER used for security-sensitive values
- [ ] All random generation uses `expo-crypto` CSPRNG
- [ ] Key derivation uses iterated hashing with salt (PBKDF2 or 10K+ SHA-256 iterations)
- [ ] No MD5 or SHA1 anywhere in the codebase
- [ ] Encryption keys generated with CSPRNG, stored in Keychain/Keystore
- [ ] No custom/rolled cryptographic implementations

---

## Pre-Audit Quick Check

Before your pen test, verify these five things — they catch 80% of critical findings:

1. **Proxy test:** Install mitmproxy on a test device. Can you see API traffic? If yes, SSL pinning is broken.
2. **Storage dump:** On a rooted device, pull `/data/data/com.yourapp/`. Search for tokens/PII in plaintext.
3. **Bundle analysis:** Extract APK, unzip, examine `index.android.bundle`. Search for API keys and secrets.
4. **Session test:** Log in, background the app for 3 minutes, return. Are you still authenticated? (Should not be.)
5. **Biometric bypass:** Navigate directly to payment screen URL/deep link. Does it require re-authentication?

---

*Generated from the companion article: "OWASP Mobile Top 10 for React Native Fintech Apps"*
*Packages: expo-secure-store@15.x, expo-crypto@15.x, expo-local-authentication@17.x, react-native-ssl-public-key-pinning@1.2.x, react-native-mmkv@4.x, jail-monkey@3.x*
