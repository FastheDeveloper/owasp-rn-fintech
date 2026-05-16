// App.tsx — Visual test harness for OWASP security controls
// Each screen demonstrates a security concept with before/after visuals

import React, { useState, useEffect, useRef } from 'react';
import {
  View,
  Text,
  TouchableOpacity,
  ScrollView,
  StyleSheet,
  Alert,
  Platform,
  SafeAreaView,
  TextInput,
  Animated,
  ActivityIndicator,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';

import * as SecureStore from 'expo-secure-store';
import * as Crypto from 'expo-crypto';
import * as LocalAuthentication from 'expo-local-authentication';
import * as ScreenCapture from 'expo-screen-capture';

import {
  generateSecureHex,
  generateSecureId,
  sha256,
  deriveKey,
  generateSalt,
} from './src/security/crypto-utils';
import { validateDeepLink } from './src/security/certificate-check';
import { maskSensitiveData } from './src/api/secureClient';
import {
  useSecureScreen,
  useScreenshotDetection,
  useAppSwitcherProtection,
} from './src/security/screenshot-prevention';

// ─────────────────────────────────────────────
type Screen =
  | 'home'
  | 'secure-storage'
  | 'biometrics'
  | 'crypto'
  | 'screenshot'
  | 'deeplink'
  | 'pii-masking'
  | 'ssl-pinning'
  | 'jailbreak';

export default function App() {
  const [screen, setScreen] = useState<Screen>('home');
  useAppSwitcherProtection(0.6);

  if (screen === 'home') return <HomeScreen onNavigate={setScreen} />;

  return (
    <SafeAreaView style={S.root}>
      <TouchableOpacity style={S.back} onPress={() => setScreen('home')}>
        <Text style={S.backText}>{'< Back'}</Text>
      </TouchableOpacity>
      {screen === 'secure-storage' && <SecureStorageDemo />}
      {screen === 'biometrics' && <BiometricsDemo />}
      {screen === 'crypto' && <CryptoDemo />}
      {screen === 'screenshot' && <ScreenshotDemo />}
      {screen === 'deeplink' && <DeepLinkDemo />}
      {screen === 'pii-masking' && <PIIMaskingDemo />}
      {screen === 'ssl-pinning' && <SSLPinningDemo />}
      {screen === 'jailbreak' && <JailbreakDemo />}
      <StatusBar style="light" />
    </SafeAreaView>
  );
}

// ═══════════════════════════════════════════════
// HOME
// ═══════════════════════════════════════════════

function HomeScreen({ onNavigate }: { onNavigate: (s: Screen) => void }) {
  const cards: { s: Screen; t: string; m: string; desc: string; native?: boolean }[] = [
    { s: 'secure-storage', t: 'Secure Storage', m: 'M1/M9', desc: 'See tokens stored in Keychain vs plaintext' },
    { s: 'biometrics', t: 'Biometric Auth', m: 'M3', desc: 'Face ID / Touch ID gating' },
    { s: 'crypto', t: 'Crypto Utils', m: 'M10', desc: 'Math.random() vs CSPRNG side by side' },
    { s: 'screenshot', t: 'Screenshot Prevention', m: 'M6', desc: 'Toggle protection on/off, take screenshots', native: true },
    { s: 'deeplink', t: 'Deep Link Validation', m: 'M4', desc: 'Type any URL, see it validated live' },
    { s: 'pii-masking', t: 'PII Masking', m: 'M6', desc: 'Raw data vs masked data side by side' },
    { s: 'ssl-pinning', t: 'SSL Pinning', m: 'M5', desc: 'Watch requests fail with wrong pins', native: true },
    { s: 'jailbreak', t: 'Jailbreak Detection', m: 'M8', desc: 'Device security scan results', native: true },
  ];

  return (
    <SafeAreaView style={S.root}>
      <ScrollView contentContainerStyle={{ padding: 24, paddingTop: 56 }}>
        <Text style={S.hero}>OWASP Mobile Top 10</Text>
        <Text style={S.heroSub}>Interactive Security Lab</Text>
        <Text style={S.heroPlatform}>
          {Platform.OS === 'ios' ? 'iOS' : 'Android'} {__DEV__ ? 'DEV' : 'PROD'}
        </Text>
        {cards.map((c) => (
          <TouchableOpacity key={c.s} style={[S.card, c.native && S.cardNative]} onPress={() => onNavigate(c.s)}>
            <View style={S.cardRow}>
              <Text style={S.cardTitle}>{c.t}</Text>
              <Text style={S.badge}>{c.m}</Text>
            </View>
            <Text style={S.cardDesc}>{c.desc}</Text>
            {c.native && <Text style={S.nativeTag}>Requires dev build</Text>}
          </TouchableOpacity>
        ))}
      </ScrollView>
      <StatusBar style="light" />
    </SafeAreaView>
  );
}

// ═══════════════════════════════════════════════
// 1. SECURE STORAGE — Visual vault demo
// ═══════════════════════════════════════════════

function SecureStorageDemo() {
  const [step, setStep] = useState(0);
  const [storedValue, setStoredValue] = useState<string | null>(null);
  const [retrievedValue, setRetrievedValue] = useState<string | null>(null);
  const [deleted, setDeleted] = useState(false);
  const [inputSecret, setInputSecret] = useState('my_auth_token_abc123');

  const KEY = 'demo_secure_token';

  async function storeSecret() {
    await SecureStore.setItemAsync(KEY, inputSecret, {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    });
    setStoredValue(inputSecret);
    setStep(1);
  }

  async function retrieveSecret() {
    const val = await SecureStore.getItemAsync(KEY);
    setRetrievedValue(val);
    setStep(2);
  }

  async function deleteSecret() {
    await SecureStore.deleteItemAsync(KEY);
    const afterDelete = await SecureStore.getItemAsync(KEY);
    setDeleted(true);
    setRetrievedValue(afterDelete);
    setStep(3);
  }

  function reset() {
    setStep(0);
    setStoredValue(null);
    setRetrievedValue(null);
    setDeleted(false);
  }

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Secure Storage</Text>
      <Text style={S.subtitle}>M1 / M9 — Keychain (iOS) / Keystore (Android)</Text>

      {/* Comparison */}
      <View style={S.compareRow}>
        <View style={[S.compareBox, S.compareBad]}>
          <Text style={S.compareLabel}>AsyncStorage</Text>
          <Text style={S.compareIcon}>{'!!'}</Text>
          <Text style={S.compareDetail}>Plaintext JSON file on disk</Text>
          <View style={S.codeMini}>
            <Text style={S.codeMiniText}>
              {'{'}"auth_token":{'\n'} "my_auth_token_abc123"{'\n'}{'}'}
            </Text>
          </View>
          <Text style={S.compareWarn}>Readable by any root access</Text>
        </View>
        <View style={[S.compareBox, S.compareGood]}>
          <Text style={S.compareLabel}>SecureStore</Text>
          <Text style={S.compareIcon}>OK</Text>
          <Text style={S.compareDetail}>Hardware-encrypted Keychain</Text>
          <View style={S.codeMini}>
            <Text style={S.codeMiniText}>
              [AES-256-GCM]{'\n'}0x8A2F...E91D{'\n'}(Secure Enclave)
            </Text>
          </View>
          <Text style={S.compareOk}>Requires device unlock to read</Text>
        </View>
      </View>

      <Text style={S.sectionHead}>Live Demo — Try It</Text>

      {/* Step 0: Input */}
      <Text style={S.stepLabel}>1. Enter a secret to store:</Text>
      <TextInput
        style={S.input}
        value={inputSecret}
        onChangeText={setInputSecret}
        placeholder="Enter a token or secret..."
        placeholderTextColor="#64748B"
      />
      <TouchableOpacity style={S.btnGreen} onPress={storeSecret}>
        <Text style={S.btnText}>Store in Keychain</Text>
      </TouchableOpacity>

      {/* Step 1: Stored */}
      {step >= 1 && (
        <View style={S.resultBox}>
          <Text style={S.resultTitle}>Stored securely</Text>
          <Text style={S.resultMono}>Key: "{KEY}"</Text>
          <Text style={S.resultMono}>Value: "{storedValue}"</Text>
          <Text style={S.resultNote}>
            This is now in the iOS Keychain, NOT a plaintext file.{'\n'}
            It cannot be read without the device being unlocked.
          </Text>
          <TouchableOpacity style={S.btnBlue} onPress={retrieveSecret}>
            <Text style={S.btnText}>Retrieve from Keychain</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* Step 2: Retrieved */}
      {step >= 2 && !deleted && (
        <View style={S.resultBox}>
          <Text style={S.resultTitle}>Retrieved successfully</Text>
          <Text style={S.resultMono}>Got: "{retrievedValue}"</Text>
          <Text style={[S.resultNote, { color: '#34D399' }]}>
            {retrievedValue === storedValue ? 'Values match — round-trip verified' : 'MISMATCH!'}
          </Text>
          <TouchableOpacity style={S.btnRed} onPress={deleteSecret}>
            <Text style={S.btnText}>Delete from Keychain</Text>
          </TouchableOpacity>
        </View>
      )}

      {/* Step 3: Deleted */}
      {step >= 3 && (
        <View style={S.resultBox}>
          <Text style={S.resultTitle}>Deleted</Text>
          <Text style={S.resultMono}>
            After delete, value is: {retrievedValue === null ? 'null' : `"${retrievedValue}"`}
          </Text>
          <Text style={[S.resultNote, { color: '#34D399' }]}>
            {retrievedValue === null
              ? 'Confirmed: Keychain entry wiped. No trace remains.'
              : 'ERROR: Value still present after delete!'}
          </Text>
          <TouchableOpacity style={S.btnOutline} onPress={reset}>
            <Text style={S.btnOutlineText}>Reset Demo</Text>
          </TouchableOpacity>
        </View>
      )}

      <View style={{ height: 80 }} />
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 2. BIOMETRICS
// ═══════════════════════════════════════════════

function BiometricsDemo() {
  const [cap, setCap] = useState<any>(null);
  const [authResult, setAuthResult] = useState<string | null>(null);
  const [authColor, setAuthColor] = useState('#94A3B8');

  useEffect(() => {
    (async () => {
      const hw = await LocalAuthentication.hasHardwareAsync();
      const enrolled = await LocalAuthentication.isEnrolledAsync();
      const level = await LocalAuthentication.getEnrolledLevelAsync();
      const types = await LocalAuthentication.supportedAuthenticationTypesAsync();
      setCap({ hw, enrolled, level, types });
    })();
  }, []);

  async function tryAuth(strict: boolean) {
    setAuthResult(null);
    const r = await LocalAuthentication.authenticateAsync({
      promptMessage: strict ? 'Payment: Confirm $500 transfer' : 'Verify your identity',
      disableDeviceFallback: strict,
      fallbackLabel: strict ? '' : 'Use Passcode',
    });
    if (r.success) {
      setAuthResult('Authenticated successfully');
      setAuthColor('#34D399');
    } else {
      setAuthResult(`Failed: ${r.error}`);
      setAuthColor('#F87171');
    }
  }

  const typeNames: Record<number, string> = { 1: 'Fingerprint', 2: 'Face ID', 3: 'Iris' };

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Biometric Auth</Text>
      <Text style={S.subtitle}>M3 — Gating sensitive actions</Text>

      {/* Device capability */}
      <Text style={S.sectionHead}>Device Capability</Text>
      {cap ? (
        <View style={S.infoGrid}>
          <InfoRow label="Hardware" value={cap.hw ? 'Available' : 'Not found'} ok={cap.hw} />
          <InfoRow label="Enrolled" value={cap.enrolled ? 'Yes' : 'No'} ok={cap.enrolled} />
          <InfoRow label="Security Level" value={['None', 'PIN/Password', 'Biometric'][cap.level]} ok={cap.level >= 2} />
          <InfoRow label="Types" value={cap.types.map((t: number) => typeNames[t] || t).join(', ') || 'None'} ok={cap.types.length > 0} />
        </View>
      ) : (
        <ActivityIndicator color="#38BDF8" />
      )}

      {/* Auth tests */}
      <Text style={S.sectionHead}>Try Authentication</Text>
      <TouchableOpacity style={S.btnBlue} onPress={() => tryAuth(false)}>
        <Text style={S.btnText}>Login Auth (with passcode fallback)</Text>
      </TouchableOpacity>
      <TouchableOpacity style={S.btnGreen} onPress={() => tryAuth(true)}>
        <Text style={S.btnText}>Payment Auth (biometric only, no fallback)</Text>
      </TouchableOpacity>

      {authResult && (
        <View style={[S.resultBox, { borderColor: authColor }]}>
          <Text style={[S.resultTitle, { color: authColor }]}>{authResult}</Text>
          <Text style={S.resultNote}>
            {authResult.includes('success')
              ? 'In production, this gates the payment flow. The screen content only renders AFTER this passes.'
              : 'Simulator: Features > Face ID > Enrolled, then Features > Face ID > Matching Face'}
          </Text>
        </View>
      )}

      <Text style={S.sectionHead}>How This Works</Text>
      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {'Login screen: allows passcode fallback\n'}
          {'Payment screen: biometric ONLY (no fallback)\n\n'}
          {'The BiometricGateScreen component wraps\n'}
          {'sensitive screens. Children don\'t mount\n'}
          {'(and don\'t fetch data) until auth passes.'}
        </Text>
      </View>
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 3. CRYPTO — Math.random vs CSPRNG
// ═══════════════════════════════════════════════

function CryptoDemo() {
  const [mathRandoms, setMathRandoms] = useState<string[]>([]);
  const [csprngValues, setCsprngValues] = useState<string[]>([]);
  const [hashInput, setHashInput] = useState('hello');
  const [hashOutput, setHashOutput] = useState('');
  const [derivedKey, setDerivedKey] = useState('');
  const [deriving, setDeriving] = useState(false);

  async function generateBoth() {
    // Math.random — insecure
    const insecure = Array.from({ length: 5 }, () =>
      Math.random().toString(16).slice(2, 10)
    );
    setMathRandoms(insecure);

    // CSPRNG — secure
    const secure: string[] = [];
    for (let i = 0; i < 5; i++) {
      secure.push(await generateSecureHex(4));
    }
    setCsprngValues(secure);
  }

  async function doHash() {
    const h = await sha256(hashInput);
    setHashOutput(h);
  }

  async function doDerive() {
    setDeriving(true);
    const salt = await generateSalt();
    const start = Date.now();
    const key = await deriveKey('user_pin_1234', salt, 1000);
    const elapsed = Date.now() - start;
    setDerivedKey(`${key.slice(0, 32)}...\n(${elapsed}ms for 1000 iterations)`);
    setDeriving(false);
  }

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Crypto Utils</Text>
      <Text style={S.subtitle}>M10 — Insufficient Cryptography</Text>

      {/* Random comparison */}
      <Text style={S.sectionHead}>Math.random() vs CSPRNG</Text>
      <TouchableOpacity style={S.btnBlue} onPress={generateBoth}>
        <Text style={S.btnText}>Generate 5 Random Values</Text>
      </TouchableOpacity>

      {mathRandoms.length > 0 && (
        <View style={S.compareRow}>
          <View style={[S.compareBox, S.compareBad]}>
            <Text style={S.compareLabel}>Math.random()</Text>
            <Text style={S.compareWarn}>Predictable PRNG</Text>
            {mathRandoms.map((v, i) => (
              <Text key={i} style={S.codeMiniText}>{v}</Text>
            ))}
          </View>
          <View style={[S.compareBox, S.compareGood]}>
            <Text style={S.compareLabel}>expo-crypto</Text>
            <Text style={S.compareOk}>Hardware CSPRNG</Text>
            {csprngValues.map((v, i) => (
              <Text key={i} style={S.codeMiniText}>{v}</Text>
            ))}
          </View>
        </View>
      )}

      {/* Hashing */}
      <Text style={S.sectionHead}>SHA-256 Hashing</Text>
      <TextInput
        style={S.input}
        value={hashInput}
        onChangeText={setHashInput}
        placeholder="Text to hash..."
        placeholderTextColor="#64748B"
      />
      <TouchableOpacity style={S.btnBlue} onPress={doHash}>
        <Text style={S.btnText}>Hash It</Text>
      </TouchableOpacity>
      {hashOutput !== '' && (
        <View style={S.resultBox}>
          <Text style={S.resultMono}>sha256("{hashInput}") ={'\n'}{hashOutput}</Text>
          <Text style={S.resultNote}>
            {hashInput === 'hello' && hashOutput.startsWith('2cf24dba')
              ? 'Matches known reference value'
              : 'Change the input and hash again — same input always gives same output'}
          </Text>
        </View>
      )}

      {/* Key derivation */}
      <Text style={S.sectionHead}>Key Derivation (PIN stretching)</Text>
      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {"A 4-digit PIN has only 10,000 combinations.\n"}
          {"Key derivation makes brute force slow by\n"}
          {"running SHA-256 thousands of times."}
        </Text>
      </View>
      <TouchableOpacity style={[S.btnGreen, deriving && { opacity: 0.5 }]} onPress={doDerive} disabled={deriving}>
        <Text style={S.btnText}>{deriving ? 'Deriving...' : 'Derive Key from PIN "1234"'}</Text>
      </TouchableOpacity>
      {derivedKey !== '' && (
        <View style={S.resultBox}>
          <Text style={S.resultMono}>{derivedKey}</Text>
          <Text style={S.resultNote}>Notice the time — that delay is intentional security.</Text>
        </View>
      )}
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 4. SCREENSHOT PREVENTION
// ═══════════════════════════════════════════════

function ScreenshotDemo() {
  const [isProtected, setIsProtected] = useState(false);
  const [screenshotCount, setScreenshotCount] = useState(0);

  useScreenshotDetection(() => {
    setScreenshotCount((c) => c + 1);
  });

  async function toggle() {
    try {
      if (isProtected) {
        await ScreenCapture.allowScreenCaptureAsync('demo');
        if (Platform.OS === 'ios') await ScreenCapture.disableAppSwitcherProtectionAsync();
        setIsProtected(false);
      } else {
        await ScreenCapture.preventScreenCaptureAsync('demo');
        if (Platform.OS === 'ios') await ScreenCapture.enableAppSwitcherProtectionAsync(0.8);
        setIsProtected(true);
      }
    } catch (e: any) {
      Alert.alert('Error', `${e.message}\n\nNeeds a dev build (npx expo run:ios)`);
    }
  }

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Screenshot Prevention</Text>
      <Text style={S.subtitle}>M6 — Inadequate Privacy Controls</Text>

      <TouchableOpacity style={isProtected ? S.btnRed : S.btnGreen} onPress={toggle}>
        <Text style={S.btnText}>{isProtected ? 'Disable Protection' : 'Enable Protection'}</Text>
      </TouchableOpacity>

      <View style={[S.statusPill, isProtected ? S.statusOn : S.statusOff]}>
        <Text style={S.statusText}>{isProtected ? 'PROTECTED' : 'UNPROTECTED'}</Text>
      </View>

      <View style={S.counterBox}>
        <Text style={S.counterLabel}>Screenshots Detected</Text>
        <Text style={S.counterValue}>{screenshotCount}</Text>
      </View>

      {/* Sensitive content */}
      <View style={[S.sensitiveBox, isProtected && S.sensitiveBoxActive]}>
        <Text style={S.sensitiveTitle}>Simulated Payment Data</Text>
        <Text style={S.sensitiveLine}>Card: 4111 1111 1111 1111</Text>
        <Text style={S.sensitiveLine}>CVV: 847</Text>
        <Text style={S.sensitiveLine}>Balance: $42,069.00</Text>
        <Text style={S.sensitiveLine}>Routing: 021000021</Text>
        <Text style={[S.sensitiveNote, { color: isProtected ? '#34D399' : '#F87171' }]}>
          {isProtected
            ? 'Screenshot this screen now — it should be BLACK'
            : 'Screenshot this — you will see the data (bad!)'}
        </Text>
      </View>

      <Text style={S.sectionHead}>Test Steps</Text>
      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {"1. Take a screenshot NOW (unprotected)\n"}
          {"2. Check Photos — you see the card data\n"}
          {"3. Tap 'Enable Protection'\n"}
          {"4. Take another screenshot\n"}
          {"5. Check Photos — screenshot is BLACK\n"}
          {"6. Background the app — preview is blurred\n"}
          {"7. Tap 'Disable' — screenshots work again"}
        </Text>
      </View>
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 5. DEEP LINK VALIDATION — Interactive
// ═══════════════════════════════════════════════

function DeepLinkDemo() {
  const [url, setUrl] = useState('');

  const presets = [
    { url: 'yourfintech://pay?amount=50', label: 'Valid app link' },
    { url: 'https://yourfintech.com/account', label: 'Valid HTTPS' },
    { url: 'https://evil.com/phishing', label: 'Phishing domain' },
    { url: 'ftp://files.com/data', label: 'Wrong scheme' },
    { url: 'yourfintech://pay?note=<script>alert(1)</script>', label: 'XSS payload' },
    { url: 'yourfintech://pay?url=javascript:void(0)', label: 'JS injection' },
  ];

  const result = url.length > 0 ? validateDeepLink(url) : null;

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Deep Link Validation</Text>
      <Text style={S.subtitle}>M4 — Input Validation</Text>

      <Text style={S.sectionHead}>Type or paste any URL</Text>
      <TextInput
        style={[S.input, result && { borderColor: result.valid ? '#34D399' : '#F87171' }]}
        value={url}
        onChangeText={setUrl}
        placeholder="yourfintech://pay?amount=50"
        placeholderTextColor="#64748B"
        autoCapitalize="none"
        autoCorrect={false}
      />

      {result && (
        <View style={[S.resultBox, { borderColor: result.valid ? '#065F46' : '#7F1D1D' }]}>
          <Text style={[S.resultTitle, { color: result.valid ? '#34D399' : '#F87171' }]}>
            {result.valid ? 'ALLOWED' : 'BLOCKED'}
          </Text>
          {result.reason && <Text style={S.resultMono}>Reason: {result.reason}</Text>}
          {result.sanitizedUrl && <Text style={S.resultMono}>Sanitized: {result.sanitizedUrl}</Text>}
        </View>
      )}

      <Text style={S.sectionHead}>Tap to test presets</Text>
      {presets.map((p, i) => (
        <TouchableOpacity key={i} style={S.presetBtn} onPress={() => setUrl(p.url)}>
          <Text style={S.presetLabel}>{p.label}</Text>
          <Text style={S.presetUrl} numberOfLines={1}>{p.url}</Text>
        </TouchableOpacity>
      ))}
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 6. PII MASKING — Side by side
// ═══════════════════════════════════════════════

function PIIMaskingDemo() {
  const raw = {
    accessToken: 'eyJhbGciOiJIUzI1NiJ9.abc123xyz',
    password: 'SuperSecret123!',
    ssn: '123-45-6789',
    cardNumber: '4111111111111111',
    cvv: '847',
    userName: 'John Doe',
    email: 'john@example.com',
    balance: '$42,069.00',
  };

  const masked = maskSensitiveData(raw as any);

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>PII Masking</Text>
      <Text style={S.subtitle}>M6 — What your logs should look like</Text>

      <Text style={S.sectionHead}>Before masking (what Sentry/Flipper captures)</Text>
      <View style={[S.codeBlock, S.codeBlockBad]}>
        {Object.entries(raw).map(([k, v]) => (
          <Text key={k} style={S.codeLine}>
            <Text style={S.codeKey}>{k}: </Text>
            <Text style={S.codeValBad}>{String(v)}</Text>
          </Text>
        ))}
      </View>

      <Text style={S.sectionHead}>After masking (safe to log)</Text>
      <View style={[S.codeBlock, S.codeBlockGood]}>
        {Object.entries(masked).map(([k, v]) => {
          const changed = String(v) !== String((raw as any)[k]);
          return (
            <Text key={k} style={S.codeLine}>
              <Text style={S.codeKey}>{k}: </Text>
              <Text style={changed ? S.codeValGood : S.codeValNeutral}>{String(v)}</Text>
              {changed && <Text style={S.codeValGood}> (masked)</Text>}
            </Text>
          );
        })}
      </View>

      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {"Sensitive fields are detected by name:\n"}
          {"token, password, pin, ssn, cardNumber,\n"}
          {"cvv, accountNumber, routingNumber\n\n"}
          {"Non-sensitive fields (userName, email,\n"}
          {"balance) pass through unchanged.\n\n"}
          {"Use maskSensitiveData() in your Sentry\n"}
          {"beforeSend hook and all console.log calls."}
        </Text>
      </View>
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 7. SSL PINNING — Live request demo
// ═══════════════════════════════════════════════

function SSLPinningDemo() {
  const [normalResult, setNormalResult] = useState<{ status: string; color: string } | null>(null);
  const [pinnedResult, setPinnedResult] = useState<{ status: string; color: string } | null>(null);
  const [wrongPinResult, setWrongPinResult] = useState<{ status: string; color: string } | null>(null);
  const [loading, setLoading] = useState<string | null>(null);

  // We use a real public API to demonstrate
  const TEST_URL = 'https://jsonplaceholder.typicode.com/posts/1';

  async function normalRequest() {
    setLoading('normal');
    setNormalResult(null);
    try {
      const r = await fetch(TEST_URL);
      const data = await r.json();
      setNormalResult({
        status: `OK (${r.status}) — Got: "${data.title?.slice(0, 40)}..."`,
        color: '#34D399',
      });
    } catch (e: any) {
      setNormalResult({ status: `Error: ${e.message}`, color: '#F87171' });
    }
    setLoading(null);
  }

  async function wrongPinRequest() {
    setLoading('wrongPin');
    setWrongPinResult(null);

    let sslModule: any;
    try {
      sslModule = require('react-native-ssl-public-key-pinning');
      if (!sslModule.isSslPinningAvailable()) {
        setWrongPinResult({
          status: 'SSL native module not available — need dev build',
          color: '#F59E0B',
        });
        setLoading(null);
        return;
      }
    } catch {
      setWrongPinResult({
        status: 'SSL module not loaded — need dev build',
        color: '#F59E0B',
      });
      setLoading(null);
      return;
    }

    try {
      // Initialize pinning with a deliberately WRONG hash
      await sslModule.initializeSslPinning({
        'jsonplaceholder.typicode.com': {
          includeSubdomains: true,
          publicKeyHashes: [
            'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
          ],
        },
      });

      // Now fetch — this should FAIL because the pin doesn't match
      await fetch(TEST_URL);

      // Should NOT reach here
      setWrongPinResult({
        status: 'Request succeeded — pinning may not be active',
        color: '#F59E0B',
      });
    } catch (e: any) {
      setWrongPinResult({
        status: `BLOCKED: ${e.message?.slice(0, 80)}`,
        color: '#34D399', // Green = good, because blocking is correct behavior
      });
    } finally {
      // Disable pinning so the normal fetch still works after
      try { await sslModule.disableSslPinning(); } catch {}
    }
    setLoading(null);
  }

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>SSL Pinning</Text>
      <Text style={S.subtitle}>M5 — Insecure Communication</Text>

      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {"SSL pinning ensures your app ONLY talks to\n"}
          {"YOUR server — even if an attacker has a valid\n"}
          {"CA certificate (proxy, corporate MITM, etc.).\n\n"}
          {"Watch: normal request succeeds, wrong-pin fails."}
        </Text>
      </View>

      {/* Test 1: Normal fetch */}
      <Text style={S.sectionHead}>1. Normal HTTPS (no pinning)</Text>
      <TouchableOpacity style={S.btnBlue} onPress={normalRequest} disabled={loading !== null}>
        <Text style={S.btnText}>{loading === 'normal' ? 'Fetching...' : 'Fetch jsonplaceholder.typicode.com'}</Text>
      </TouchableOpacity>
      {normalResult && (
        <View style={[S.resultBox, { borderColor: normalResult.color }]}>
          <Text style={[S.resultMono, { color: normalResult.color }]}>{normalResult.status}</Text>
          <Text style={S.resultNote}>No pinning = works from anywhere, including through a proxy.</Text>
        </View>
      )}

      {/* Test 2: Wrong pin */}
      <Text style={S.sectionHead}>2. HTTPS with WRONG pin hash</Text>
      <TouchableOpacity style={S.btnRed} onPress={wrongPinRequest} disabled={loading !== null}>
        <Text style={S.btnText}>{loading === 'wrongPin' ? 'Fetching...' : 'Fetch with Wrong Pin'}</Text>
      </TouchableOpacity>
      {wrongPinResult && (
        <View style={[S.resultBox, { borderColor: wrongPinResult.color }]}>
          <Text style={[S.resultMono, { color: wrongPinResult.color }]}>{wrongPinResult.status}</Text>
          <Text style={S.resultNote}>
            {wrongPinResult.status.includes('BLOCKED')
              ? 'The request was killed BEFORE any data was sent. This is what happens when an attacker proxies your traffic — the pin mismatch stops the connection.'
              : 'SSL pinning requires a dev build with native modules.'}
          </Text>
        </View>
      )}

      {/* Visual explanation */}
      <Text style={S.sectionHead}>What This Looks Like</Text>
      <View style={S.diagramBox}>
        <Text style={S.diagramText}>
          {"Without pinning:\n"}
          {"  App ---HTTPS---> Proxy ---HTTPS---> Server\n"}
          {"       (attacker reads traffic)\n\n"}
          {"With pinning:\n"}
          {"  App ---HTTPS-X-> Proxy    (BLOCKED)\n"}
          {"  App ---HTTPS---> Server   (pin matches)\n\n"}
          {"Pin = SHA-256 hash of server's public key\n"}
          {"Attacker's proxy has a different key = FAIL"}
        </Text>
      </View>
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// 8. JAILBREAK DETECTION
// ═══════════════════════════════════════════════

function JailbreakDemo() {
  const [results, setResults] = useState<{ label: string; value: string; ok: boolean }[]>([]);
  const [ran, setRan] = useState(false);

  async function runCheck() {
    const r: typeof results = [];

    let JailMonkey: any = null;
    try {
      const mod = require('jail-monkey');
      JailMonkey = mod?.default ?? mod;
      r.push({ label: 'Native module', value: 'jail-monkey loaded', ok: true });
    } catch {
      r.push({ label: 'Native module', value: 'Not available (need dev build)', ok: false });
      setResults(r);
      setRan(true);
      return;
    }

    try {
      const jb = JailMonkey.isJailBroken();
      r.push({
        label: Platform.OS === 'ios' ? 'Jailbreak' : 'Root',
        value: jb ? 'DETECTED — device is compromised' : 'Clean',
        ok: !jb,
      });
    } catch (e: any) {
      r.push({ label: 'Jailbreak/Root', value: e.message, ok: false });
    }

    try {
      const dbg = await JailMonkey.isDebuggedMode();
      r.push({
        label: 'Debugger',
        value: dbg ? `Detected ${__DEV__ ? '(OK in dev)' : '(ALERT!)'}` : 'None',
        ok: !dbg || __DEV__,
      });
    } catch (e: any) {
      r.push({ label: 'Debugger', value: e.message, ok: false });
    }

    r.push({
      label: '__DEV__ guard',
      value: `__DEV__ = ${__DEV__} — bypass ${__DEV__ ? 'available' : 'stripped'}`,
      ok: true,
    });

    r.push({
      label: 'Payment action',
      value: r.some(x => x.label.includes('Jailbreak') && !x.ok)
        ? 'BLOCKED — payments disabled on compromised device'
        : 'ALLOWED — device passes security checks',
      ok: !r.some(x => x.label.includes('Jailbreak') && !x.ok),
    });

    setResults(r);
    setRan(true);
  }

  return (
    <ScrollView style={S.screen} contentContainerStyle={S.screenInner}>
      <Text style={S.title}>Jailbreak Detection</Text>
      <Text style={S.subtitle}>M8 — Security Misconfiguration</Text>

      <TouchableOpacity style={S.btnBlue} onPress={runCheck}>
        <Text style={S.btnText}>Scan Device</Text>
      </TouchableOpacity>

      {ran && results.map((r, i) => (
        <View key={i} style={S.infoRow}>
          <View style={[S.infoDot, { backgroundColor: r.ok ? '#34D399' : '#F87171' }]} />
          <View style={{ flex: 1 }}>
            <Text style={S.infoLabel}>{r.label}</Text>
            <Text style={S.infoValue}>{r.value}</Text>
          </View>
        </View>
      ))}

      <View style={S.explainBox}>
        <Text style={S.explainText}>
          {"On jailbroken/rooted devices, attackers can:\n"}
          {"- Hook app runtime (Frida, Cydia Substrate)\n"}
          {"- Read Keychain without entitlements\n"}
          {"- Bypass SSL pinning (SSL Kill Switch)\n"}
          {"- Modify your binary at runtime\n\n"}
          {"Response strategy:\n"}
          {"  Payment screens  -> BLOCK\n"}
          {"  Balance/data     -> BLOCK\n"}
          {"  App launch       -> WARN\n"}
          {"  Dev device       -> BYPASS (__DEV__ only)"}
        </Text>
      </View>
    </ScrollView>
  );
}

// ═══════════════════════════════════════════════
// Shared components
// ═══════════════════════════════════════════════

function InfoRow({ label, value, ok }: { label: string; value: string; ok: boolean }) {
  return (
    <View style={S.infoRow}>
      <View style={[S.infoDot, { backgroundColor: ok ? '#34D399' : '#F87171' }]} />
      <View style={{ flex: 1 }}>
        <Text style={S.infoLabel}>{label}</Text>
        <Text style={S.infoValue}>{value}</Text>
      </View>
    </View>
  );
}

// ═══════════════════════════════════════════════
// Styles
// ═══════════════════════════════════════════════

const S = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#0F172A' },
  back: { paddingHorizontal: 24, paddingTop: Platform.OS === 'ios' ? 8 : 16, paddingBottom: 8 },
  backText: { fontSize: 16, color: '#38BDF8', fontWeight: '500' },
  hero: { fontSize: 28, fontWeight: '800', color: '#F8FAFC', letterSpacing: -0.5 },
  heroSub: { fontSize: 16, color: '#94A3B8', marginTop: 4 },
  heroPlatform: { fontSize: 13, color: '#64748B', marginBottom: 24, fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },
  card: { backgroundColor: '#1E293B', borderRadius: 12, padding: 16, marginBottom: 10, borderWidth: 1, borderColor: '#334155' },
  cardNative: { borderColor: '#F59E0B40' },
  cardRow: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  cardTitle: { fontSize: 16, fontWeight: '600', color: '#F1F5F9' },
  cardDesc: { fontSize: 13, color: '#94A3B8', marginTop: 4 },
  badge: { fontSize: 11, fontWeight: '700', color: '#38BDF8', backgroundColor: '#0C4A6E', paddingHorizontal: 8, paddingVertical: 3, borderRadius: 6, overflow: 'hidden' },
  nativeTag: { fontSize: 11, color: '#F59E0B', marginTop: 4 },

  screen: { flex: 1 },
  screenInner: { padding: 24 },
  title: { fontSize: 24, fontWeight: '800', color: '#F8FAFC' },
  subtitle: { fontSize: 14, fontWeight: '600', color: '#38BDF8', marginTop: 4, marginBottom: 20 },
  sectionHead: { fontSize: 16, fontWeight: '700', color: '#E2E8F0', marginTop: 24, marginBottom: 12 },
  stepLabel: { fontSize: 14, color: '#94A3B8', marginBottom: 8 },

  input: { backgroundColor: '#1E293B', borderWidth: 1, borderColor: '#475569', borderRadius: 10, padding: 14, fontSize: 15, color: '#F8FAFC', marginBottom: 12, fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },

  btnGreen: { backgroundColor: '#059669', paddingVertical: 14, borderRadius: 10, alignItems: 'center', marginBottom: 10 },
  btnBlue: { backgroundColor: '#2563EB', paddingVertical: 14, borderRadius: 10, alignItems: 'center', marginBottom: 10 },
  btnRed: { backgroundColor: '#DC2626', paddingVertical: 14, borderRadius: 10, alignItems: 'center', marginBottom: 10 },
  btnOutline: { borderWidth: 1, borderColor: '#475569', paddingVertical: 14, borderRadius: 10, alignItems: 'center', marginBottom: 10 },
  btnText: { color: '#FFF', fontSize: 16, fontWeight: '600' },
  btnOutlineText: { color: '#94A3B8', fontSize: 15, fontWeight: '500' },

  resultBox: { backgroundColor: '#1E293B', borderRadius: 12, padding: 16, marginTop: 8, marginBottom: 8, borderWidth: 1, borderColor: '#334155' },
  resultTitle: { fontSize: 16, fontWeight: '700', color: '#34D399', marginBottom: 4 },
  resultMono: { fontSize: 13, color: '#CBD5E1', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', lineHeight: 20 },
  resultNote: { fontSize: 12, color: '#94A3B8', marginTop: 8, lineHeight: 18 },

  explainBox: { backgroundColor: '#1E293B', borderRadius: 10, padding: 16, borderWidth: 1, borderColor: '#334155', marginBottom: 8 },
  explainText: { fontSize: 13, color: '#94A3B8', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', lineHeight: 20 },

  compareRow: { flexDirection: 'row', gap: 10, marginTop: 8 },
  compareBox: { flex: 1, borderRadius: 10, padding: 12, borderWidth: 1 },
  compareBad: { backgroundColor: '#1C1017', borderColor: '#7F1D1D' },
  compareGood: { backgroundColor: '#0D1F17', borderColor: '#065F46' },
  compareLabel: { fontSize: 13, fontWeight: '700', color: '#E2E8F0', marginBottom: 4 },
  compareIcon: { fontSize: 20, marginBottom: 4 },
  compareDetail: { fontSize: 11, color: '#94A3B8', marginBottom: 6 },
  compareWarn: { fontSize: 11, color: '#F87171', fontWeight: '600' },
  compareOk: { fontSize: 11, color: '#34D399', fontWeight: '600' },
  codeMini: { backgroundColor: '#00000040', borderRadius: 6, padding: 8, marginVertical: 4 },
  codeMiniText: { fontSize: 11, color: '#CBD5E1', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', lineHeight: 16 },

  statusPill: { alignSelf: 'center', paddingHorizontal: 24, paddingVertical: 10, borderRadius: 20, marginVertical: 16 },
  statusOn: { backgroundColor: '#065F46' },
  statusOff: { backgroundColor: '#7F1D1D' },
  statusText: { fontSize: 18, fontWeight: '800', color: '#FFF', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },

  counterBox: { backgroundColor: '#1E293B', borderRadius: 12, padding: 16, flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center', borderWidth: 1, borderColor: '#334155', marginBottom: 16 },
  counterLabel: { fontSize: 15, color: '#CBD5E1' },
  counterValue: { fontSize: 32, fontWeight: '800', color: '#F8FAFC' },

  sensitiveBox: { backgroundColor: '#1E293B', borderRadius: 12, padding: 16, borderWidth: 2, borderColor: '#EF4444', marginBottom: 16 },
  sensitiveBoxActive: { borderColor: '#059669' },
  sensitiveTitle: { fontSize: 14, fontWeight: '700', color: '#FCA5A5', marginBottom: 8 },
  sensitiveLine: { fontSize: 18, color: '#F8FAFC', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', lineHeight: 30 },
  sensitiveNote: { fontSize: 12, marginTop: 10, fontWeight: '600' },

  presetBtn: { backgroundColor: '#1E293B', borderRadius: 10, padding: 14, marginBottom: 8, borderWidth: 1, borderColor: '#334155' },
  presetLabel: { fontSize: 14, fontWeight: '600', color: '#E2E8F0' },
  presetUrl: { fontSize: 12, color: '#64748B', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', marginTop: 2 },

  codeBlock: { borderRadius: 10, padding: 14, marginBottom: 8, borderWidth: 1 },
  codeBlockBad: { backgroundColor: '#1C1017', borderColor: '#7F1D1D' },
  codeBlockGood: { backgroundColor: '#0D1F17', borderColor: '#065F46' },
  codeLine: { fontSize: 13, lineHeight: 22, fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },
  codeKey: { color: '#94A3B8' },
  codeValBad: { color: '#FCA5A5' },
  codeValGood: { color: '#34D399' },
  codeValNeutral: { color: '#CBD5E1' },

  diagramBox: { backgroundColor: '#0F172A', borderRadius: 10, padding: 16, borderWidth: 1, borderColor: '#334155' },
  diagramText: { fontSize: 12, color: '#94A3B8', fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace', lineHeight: 20 },

  infoGrid: { marginBottom: 8 },
  infoRow: { flexDirection: 'row', alignItems: 'center', backgroundColor: '#1E293B', borderRadius: 10, padding: 14, marginBottom: 6, borderWidth: 1, borderColor: '#334155' },
  infoDot: { width: 10, height: 10, borderRadius: 5, marginRight: 12 },
  infoLabel: { fontSize: 14, fontWeight: '600', color: '#E2E8F0' },
  infoValue: { fontSize: 12, color: '#94A3B8', marginTop: 2 },
});
