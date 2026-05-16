# LinkedIn Posts

Copy-paste ready. Replace `[LINK]` with your actual article URL and `[REPO]` with your GitHub repo URL.

---

## Main Post

```
I audited a production fintech app built in React Native and found auth tokens stored in plaintext, no SSL pinning, and Math.random() generating transaction IDs.

So I did something about it.

I built a complete implementation guide for every OWASP Mobile Top 10 (2024) control — specifically for React Native fintech apps. Not theory. Not a list of package names. Real TypeScript code you can drop into your project.

Here's what the article covers:

M1 — Secure credential storage with Keychain/Keystore (and why AsyncStorage is a plaintext JSON file an attacker can read in 30 seconds on a rooted device)

M3 — Biometric authentication gates on every sensitive screen, not just login. Your payment screen needs Face ID too.

M4 — Deep link validation that catches phishing domains, XSS payloads, and JavaScript injection in URL parameters

M5 — SSL public key pinning with a cert rotation safety valve (because if you only pin one hash and your cert rotates, every user is locked out until they update)

M6 — Screenshot and screen recording prevention on iOS AND Android with a single hook. Plus PII masking so your crash reporter stops exfiltrating card numbers.

M8 — Jailbreak/root detection with a developer bypass that's architecturally impossible to trigger in production (the bypass code is dead-code-eliminated by Metro)

M10 — Replacing Math.random() with hardware CSPRNG, and key derivation that makes PIN brute-force take hours instead of milliseconds

I also built an interactive demo app where you can see each control working visually — store a secret in Keychain and retrieve it, toggle screenshot prevention on/off and take screenshots to see the difference, type a phishing URL and watch it get blocked in real time.

The full article (~5,500 words with code): [LINK]
The companion repo: [REPO]

If you're building mobile fintech in React Native and have a security audit coming up — this is the prep guide I wish I'd had.

#ReactNative #MobileSecurity #OWASP #Fintech #AppSec #TypeScript #MobileDevelopment
```

---

## Shorter Alternative Post

```
New article: OWASP Mobile Top 10 for React Native Fintech Apps — A Practical Implementation Checklist

I wrote the security guide I wish existed when I was prepping for my first fintech security audit.

What's inside:
- Real TypeScript code for all 10 OWASP mobile controls
- An interactive demo app you can run on your phone
- A printable 30+ item pre-audit checklist
- Production gotchas I learned the hard way (like: if you only pin one SSL hash and your cert rotates with a new key pair, every user is locked out)

The gap I kept seeing: everyone knows what "insecure data storage" means. Nobody shows the actual code. This article is the code.

[LINK]

#ReactNative #MobileSecurity #OWASP #Fintech #CyberSecurity
```

---

## Follow-up Post (2-3 days later, single topic deep dive)

```
The most common critical finding in React Native fintech security audits:

No SSL pinning.

Here's what that means in practice:

An attacker on the same WiFi as your user opens mitmproxy, installs a self-signed CA certificate on a rooted test device, and intercepts every API call your app makes.

Auth tokens. Account numbers. Transaction amounts. Routing numbers. All in plaintext.

HTTPS alone doesn't prevent this. The attacker's proxy terminates the TLS connection with a valid certificate (from their own CA). Your app trusts it because the device trusts it.

SSL pinning fixes this by checking the server's public key hash against a hardcoded list. If the hash doesn't match (because there's a proxy in the middle with a different key), the connection is killed before any data is sent.

The implementation is straightforward with react-native-ssl-public-key-pinning — but there's a critical production gotcha:

If you only pin one hash and your certificate rotates with a new key pair, every single user is locked out of your app until they update through the App Store.

The fix: always pin at least 2 hashes (current + a pre-generated backup key pair), set an expiration date as a safety valve, and have a remote kill switch to disable pinning in emergencies.

Full implementation with code: [LINK]

#AppSec #MobileSecurity #SSLPinning #ReactNative #Fintech
```
