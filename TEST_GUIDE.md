# OWASP React Native Fintech — Test Guide

This guide walks you through every interactive security demo in the app. Each screen is designed to visually demonstrate a security concept with before/after states, side-by-side comparisons, and live interactions.

---

## Prerequisites

### Option A: Simulator Only (fastest start)

Secure Storage, Crypto, Deep Links, PII Masking, and SSL Pinning (partial) work in Expo Go on the simulator:

```bash
cd /Users/fas/2025.nosync/owasp-rn-fintech
npx expo start
# Press 'i' to open in iOS Simulator
```

### Option B: Dev Build (full test coverage)

Screenshot prevention, jailbreak detection, and SSL pinning (native) require a dev build:

```bash
cd /Users/fas/2025.nosync/owasp-rn-fintech
npx expo prebuild --clean
npx expo run:ios              # Simulator
npx expo run:ios --device     # Physical iPhone
```

> When running on a physical device, Xcode may ask you to set a development team. Open `ios/owasprnfintech.xcworkspace` in Xcode, select the project target, and set your Apple ID under Signing & Capabilities.

---

## Test 1: Secure Storage (M1 / M9)

**What you see:** A side-by-side comparison of AsyncStorage (plaintext) vs SecureStore (Keychain), followed by a step-by-step vault demo.

**Where:** Home > "Secure Storage"

### Steps

1. Open the screen — observe the comparison boxes at the top:
   - **Left (red):** AsyncStorage stores `"my_auth_token_abc123"` as plaintext JSON on disk
   - **Right (green):** SecureStore encrypts it with AES-256-GCM in the Secure Enclave
2. In the "Live Demo" section, enter any secret text (or keep the default token)
3. Tap **Store in Keychain** — see the stored confirmation
4. Tap **Retrieve from Keychain** — see the value matches (green text)
5. Tap **Delete from Keychain** — see `null` result confirming the entry is wiped
6. Tap **Reset Demo** to try again with a different value

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Comparison view | The red vs green side-by-side at the top |
| After storing | The "Stored securely" result box |
| After retrieving | "Values match — round-trip verified" in green |
| After deleting | "Confirmed: Keychain entry wiped" with null value |

### Screenshots

> ![Secure Storage Comparison](./screenshots/01-secure-storage-compare.png)
>
> ![Secure Storage Flow](./screenshots/01-secure-storage-flow.png)

---

## Test 2: Biometric Authentication (M3)

**What you see:** Device capability grid showing hardware/enrollment status, then two auth buttons with different security levels.

**Where:** Home > "Biometric Auth"

### Simulator Setup (Face ID)

Before testing: **Simulator menu > Features > Face ID > Enrolled** (check it)

### Steps

1. Observe the **Device Capability** grid:
   - Hardware: Available / Not found
   - Enrolled: Yes / No
   - Security Level: Biometric / PIN / None
   - Types: Face ID / Fingerprint
2. Tap **Login Auth (with passcode fallback)** — Face ID prompt appears
   - Simulator: Features > Face ID > Matching Face = success
   - Simulator: Features > Face ID > Non-matching Face = failure
3. Tap **Payment Auth (biometric only, no fallback)** — stricter prompt
   - No passcode fallback allowed — biometric or nothing

### Expected Results

| Test | Simulator (Enrolled) | Real iPhone |
|------|---------------------|-------------|
| Hardware Available | Green | Green |
| Enrolled | Green | Green (if set up) |
| Security Level | Biometric | Biometric |
| Types | Facial Recognition | Facial Recognition or Fingerprint |

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Capability grid | All 4 rows with green dots |
| Face ID prompt | The system biometric dialog |
| Success result | Green "Authenticated successfully" box |
| Failure result | Red "Failed" box after non-matching face |

### Screenshots

> ![Biometric Capability](./screenshots/02-biometrics-capability.png)
>
> ![Face ID Prompt](./screenshots/02-biometrics-faceid-prompt.png)
>
> ![Auth Success](./screenshots/02-biometrics-success.png)
>
> ![Auth Failure](./screenshots/02-biometrics-failure.png)

---

## Test 3: Crypto Utils (M10)

**What you see:** Math.random() vs CSPRNG side-by-side generation, live SHA-256 hashing, and key derivation with timing.

**Where:** Home > "Crypto Utils"

### Steps

1. Tap **Generate 5 Random Values** — two columns appear:
   - **Left (red):** Math.random() — predictable PRNG
   - **Right (green):** expo-crypto — hardware CSPRNG
2. In the SHA-256 section, type text (default: "hello") and tap **Hash It**
   - For "hello", verify the hash starts with `2cf24dba` (known reference)
   - Change input and hash again — same input always gives same output
3. Tap **Derive Key from PIN "1234"** — watch the timing
   - 1000 iterations of SHA-256 makes brute force slow
   - Notice the milliseconds displayed — that's intentional security

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Random comparison | Red vs green columns with 5 values each |
| SHA-256 hash | The hash output with "Matches known reference" |
| Key derivation | The derived key with timing (e.g., "142ms for 1000 iterations") |

### Screenshots

> ![Random Comparison](./screenshots/03-crypto-random.png)
>
> ![SHA-256 Hash](./screenshots/03-crypto-hash.png)
>
> ![Key Derivation](./screenshots/03-crypto-derive.png)

---

## Test 4: Screenshot Prevention (M6)

**What you see:** Toggle protection on/off, screenshot detection counter, and sensitive payment data that should go BLACK when protected.

**Where:** Home > "Screenshot Prevention"

> **Requires dev build.** Expo Go cannot use `expo-screen-capture`.

### Steps

1. Note the **UNPROTECTED** status pill (red) and the fake payment data visible
2. **Take a screenshot NOW** — check Photos, you'll see the card data
3. Tap **Enable Protection** — status changes to **PROTECTED** (green)
4. **Take another screenshot** — check Photos, it should be **BLACK/blank**
5. The "Screenshots Detected" counter should increment
6. Swipe up to App Switcher — app preview should be **blurred**
7. Return to app, tap **Disable Protection**
8. Take a final screenshot — it captures normally again

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Before protection | The screen with visible card data + red UNPROTECTED pill |
| After protection | The PROTECTED status (screenshot the phone screen with another device, since the screenshot itself will be black) |
| App Switcher | Blurred app preview in the app switcher |
| Detection counter | The counter after it increments |

### Screenshots

> ![Before Protection](./screenshots/04-screenshot-before.png)
>
> ![Protection Active](./screenshots/04-screenshot-active.png)
>
> ![App Switcher Blur](./screenshots/04-screenshot-appswitcher.png)

---

## Test 5: Deep Link Validation (M4)

**What you see:** A live URL input that validates in real-time, plus preset malicious URLs you can tap to test.

**Where:** Home > "Deep Link Validation"

### Steps

1. Type a URL in the input field — it validates as you type
   - Input border turns **green** for valid, **red** for blocked
2. Try the preset buttons:
   - **Valid app link** (`yourfintech://pay?amount=50`) — ALLOWED (green)
   - **Valid HTTPS** (`https://yourfintech.com/account`) — ALLOWED
   - **Phishing domain** (`https://evil.com/phishing`) — BLOCKED
   - **Wrong scheme** (`ftp://files.com/data`) — BLOCKED
   - **XSS payload** (`<script>alert(1)</script>`) — BLOCKED
   - **JS injection** (`javascript:void(0)`) — BLOCKED
3. Try typing your own malicious URLs to see them rejected

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Valid URL | Green border + "ALLOWED" result |
| Blocked URL | Red border + "BLOCKED" with reason |
| Preset buttons | The list of tap-to-test presets |

### Screenshots

> ![Valid Deep Link](./screenshots/05-deeplink-valid.png)
>
> ![Blocked Deep Link](./screenshots/05-deeplink-blocked.png)

---

## Test 6: PII Masking (M6)

**What you see:** Raw sensitive data (red) vs masked data (green) side by side, field by field.

**Where:** Home > "PII Masking"

### Steps

1. Observe the **Before masking** block (red border):
   - Full tokens, passwords, SSN, card numbers visible
2. Observe the **After masking** block (green border):
   - Sensitive fields show `***` with only last 4 chars
   - Non-sensitive fields (userName, email, balance) pass through unchanged
   - Each masked field is labeled with "(masked)"

### Expected Masking

| Field | Before | After |
|-------|--------|-------|
| accessToken | `eyJhbGciOiJIU...` | `***xyz` (last 4) |
| password | `SuperSecret123!` | `***23!` (last 4) |
| ssn | `123-45-6789` | `***6789` |
| cardNumber | `4111111111111111` | `***1111` |
| cvv | `847` | `***` (fully masked, < 4 chars) |
| userName | `John Doe` | `John Doe` (unchanged) |
| email | `john@example.com` | `john@example.com` (unchanged) |
| balance | `$42,069.00` | `$42,069.00` (unchanged) |

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Full view | Both red and green blocks visible, showing the transformation |

### Screenshots

> ![PII Masking](./screenshots/06-pii-masking.png)

---

## Test 7: SSL Pinning (M5)

**What you see:** Live HTTPS requests — normal fetch succeeds, wrong-pin fetch gets BLOCKED, with an ASCII diagram explaining the attack.

**Where:** Home > "SSL Pinning"

> SSL pinning native module requires dev build. The normal fetch works in Expo Go.

### Steps

1. Read the explanation box at the top
2. Tap **Fetch jsonplaceholder.typicode.com** (normal HTTPS, no pinning)
   - Result: Green — `OK (200)` with the post title
   - This shows the request works normally
3. Tap **Fetch with Wrong Pin** (HTTPS with deliberately wrong SPKI hash)
   - **Dev build:** Red/Green BLOCKED message — the connection was killed before any data was sent
   - **Expo Go:** Yellow warning — "SSL module not loaded, need dev build"
4. Observe the ASCII diagram showing proxy attack vs pinned connection

### What to Screenshot

| Screenshot | What to Capture |
|-----------|----------------|
| Normal fetch | Green "OK (200)" result |
| Wrong pin blocked | "BLOCKED" result showing the connection was killed |
| Diagram | The ASCII art showing the proxy attack scenario |

### Screenshots

> ![Normal Fetch](./screenshots/07-ssl-normal.png)
>
> ![Wrong Pin Blocked](./screenshots/07-ssl-blocked.png)

---

## Test 8: Jailbreak Detection (M8)

**What you see:** A device security scan with graduated response display.

**Where:** Home > "Jailbreak Detection"

> **Requires dev build.** `jail-monkey` is a native module.

### Steps

1. Tap **Scan Device**
2. Review results:
   - **Native module:** jail-monkey loaded (or "Not available" in Expo Go)
   - **Jailbreak/Root:** Clean or DETECTED
   - **Debugger:** Detected (OK in dev) or None
   - **`__DEV__` guard:** Shows whether bypass is available
   - **Payment action:** ALLOWED or BLOCKED based on results
3. Read the response strategy in the explanation box

### Expected Results

| Check | Simulator (Dev Build) | Jailbroken Device |
|-------|----------------------|-------------------|
| Native module | Green — loaded | Green — loaded |
| Jailbreak | Green — Clean | Red — DETECTED |
| Debugger | Green — OK in dev | Varies |
| `__DEV__` guard | Green — bypass available | Green |
| Payment action | Green — ALLOWED | Red — BLOCKED |

### Screenshots

> ![Jailbreak Scan](./screenshots/08-jailbreak-scan.png)

---

## Test Matrix Summary

Run each test in both environments and record results:

| Test | Expo Go (Sim) | Dev Build (Sim) | Dev Build (iPhone) |
|------|--------------|-----------------|-------------------|
| Secure Storage | | | |
| Biometrics | | | |
| Crypto Utils | | | |
| Screenshot Prevention | N/A | | |
| Deep Link Validation | | | |
| PII Masking | | | |
| SSL Pinning | Partial | | |
| Jailbreak Detection | N/A | | |

---

## How to Capture Screenshots

### Simulator

```bash
# From terminal
xcrun simctl io booted screenshot ~/Desktop/test-screenshot.png

# Or Cmd+S in the Simulator app
```

### Physical iPhone

- **Screenshot:** Power + Volume Up
- AirDrop to Mac, or find in Photos

### Organizing

```bash
mkdir -p /Users/fas/2025.nosync/owasp-rn-fintech/screenshots

# Rename captures to match the guide:
# 01-secure-storage-compare.png
# 01-secure-storage-flow.png
# 02-biometrics-capability.png
# 02-biometrics-faceid-prompt.png
# 02-biometrics-success.png
# 02-biometrics-failure.png
# 03-crypto-random.png
# 03-crypto-hash.png
# 03-crypto-derive.png
# 04-screenshot-before.png
# 04-screenshot-active.png
# 04-screenshot-appswitcher.png
# 05-deeplink-valid.png
# 05-deeplink-blocked.png
# 06-pii-masking.png
# 07-ssl-normal.png
# 07-ssl-blocked.png
# 08-jailbreak-scan.png
```

---

## Troubleshooting

### "expo-screen-capture is not available"
You're running in Expo Go. Need: `npx expo prebuild --clean && npx expo run:ios`

### "jail-monkey" module not found
Same — native module needs a dev build.

### "SSL module not loaded"
`react-native-ssl-public-key-pinning` needs a dev build. The normal fetch still works.

### Face ID prompt doesn't appear on simulator
Go to **Features > Face ID > Enrolled** and make sure it's checked.

### Xcode signing error
Open the `.xcworkspace` file (not `.xcodeproj`), select the target, add your Apple ID as development team.

### "No bundle URL present" on device
Make sure your Mac and iPhone are on the same WiFi network, or use `--device` flag with USB.

### App crashes on launch after prebuild
Run `npx expo prebuild --clean` again to regenerate native files cleanly.
