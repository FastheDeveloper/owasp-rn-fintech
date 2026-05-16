# X (Twitter) Posts

Copy-paste ready. Replace `[LINK]` with your actual article URL and `[REPO]` with your GitHub repo URL.

---

## Teaser Posts (publish 1-3 days before the article)

### Teaser 1 — The call-out

```
So you're vibecoding a fintech app.

You want me to put MY money there?

You. That I know didn't think about security in your app.

Bro. Na my money dem go steal.

I audited a "production-ready" RN fintech app last month. Auth tokens stored in a plaintext JSON file. On a rooted phone that's one command to read everything.

Your users' money deserves better than AsyncStorage.

Article dropping soon.
```

### Teaser 2 — The receipt

```
"I vibecoded my fintech app in 2 weeks"

Cool. Let me check your security real quick:

- Auth tokens in AsyncStorage (plaintext file on disk)
- No SSL pinning (I can read your API traffic from CafeOne WiFi)
- Biometric auth only on login (steal the phone, send money freely)
- Math.random() for transaction IDs (predictable)
- No screenshot prevention (card numbers in the photo library)

2 weeks to build. 2 minutes to hack.

I wrote the fix for all of this. Dropping this week.
```

### Teaser 2b — The mitmproxy explainer

```
"I vibecoded my fintech app in 2 weeks"

Let me show you what I can do to your app in 2 minutes.

Your user opens your app at CafeOne. I'm at the next table. Same WiFi.

I open a tool called mitmproxy. Free. Open source. Takes 30 seconds to set up.

What it does:

It sits between your user's phone and your server. Your app sends an API call — mitmproxy intercepts it before it reaches your server.

I now see:
→ Their auth token (full access to their account)
→ Their account balance
→ Their transaction history
→ The transfer they're about to make — amount, recipient, everything

"But my app uses HTTPS?"

Doesn't matter. mitmproxy generates its own TLS certificate. Your app sees a valid HTTPS connection and trusts it. The data flows through me in plaintext.

This works on EVERY app without SSL pinning. Including yours.

The fix is called SSL public key pinning. Your app checks the server's public key hash against a hardcoded list. If it doesn't match (because there's a proxy in the middle) — connection killed. Zero data sent.

Most vibecoded fintech apps don't have this. Yours probably doesn't either.

I wrote a full guide with the implementation. Dropping this week.
```

### Teaser 2c — The short mitmproxy rage

```
"I vibecoded my fintech app in 2 weeks"

I can sit next to your user at CafeOne, open a free tool called mitmproxy, and read every API call your app makes over WiFi.

Their auth token. Their balance. Their transfers. All of it. In plaintext. While they're using YOUR app.

"But I use HTTPS"

Your app doesn't check WHO it's talking to. mitmproxy fakes a valid certificate. Your app says "looks good" and sends everything through.

This is not a theoretical attack. This is a Saturday afternoon with a laptop.

The fix is 10 lines of code. You didn't write them. I did.

Dropping this week.
```

### Teaser 3 — The scenario

```
Your vibecoded fintech app:

User opens app at a coffee shop.
Attacker on same WiFi runs mitmproxy.
Reads every API call. Auth tokens. Account balances. Transaction data.

"But I use HTTPS"

Doesn't matter. No SSL pinning = proxy reads everything.

The user doesn't know. You don't know. The attacker knows.

And you want people to trust you with their money?

I built a demo that shows exactly how to prevent this. Article soon.
```

### Teaser 4 — The dare

```
If you vibecoded a fintech app, open your codebase right now and search for:

AsyncStorage

If your auth tokens are in there, that's a plaintext JSON file any rooted device can read.

Now search for:

Math.random()

If that's generating transaction IDs or OTPs, an attacker can predict the sequence.

Now search for:

SSL pin

If you get zero results... bro. Someone on public WiFi can intercept every API call your app makes.

You're holding people's money. Act like it.

Fix incoming this week.
```

### Teaser 5 — The short one

```
"I vibecoded a whole fintech app in one weekend"

Your users' bank details are stored in a plaintext JSON file on their phone right now.

But sure. Ship it.
```

### Teaser 6 — The visual

```
Built an interactive app that exposes every security hole in your vibecoded fintech app.

- Your token storage? Plaintext. I show the fix live.
- Math.random() vs real crypto? Side by side. It's embarrassing.
- Type a phishing URL into your app? Watch it sail right through.
- Screenshot your card details? Straight to the photo library.

Each screen: the problem, then the fix.

Screenshots dropping soon.
```

---

## Main Post (publish with the article)

### Option A — The vibecoder wake-up call

```
You vibecoded a fintech app. People are putting their money in it.

I looked at what "vibecoded fintech" actually ships with:

- Auth tokens in a plaintext file on the phone
- No SSL pinning (coffee shop WiFi = I read all your API calls)
- Face ID on login only (steal the unlocked phone, send money freely)
- Math.random() generating transaction IDs (predictable)
- Card numbers screenshottable straight to iCloud

So I wrote the guide that fixes all of it. Real TypeScript. Every OWASP Mobile Top 10 control. Copy-paste ready.

[LINK]

Your users trust you with their money. This is the minimum.
```

### Option B — The thread

```
"I vibecoded a fintech app" is the scariest sentence in tech right now.

I built a complete security implementation for React Native fintech — every OWASP Mobile Top 10 control with actual code.

Here's what most vibecoded fintech apps are missing (thread):

1/ Your tokens are in AsyncStorage. That's a plaintext JSON file. On a rooted phone: one command, all credentials.

2/ No SSL pinning. Anyone on the same WiFi with a proxy reads every API call. Auth tokens. Balances. Everything.

3/ Biometrics only on login. Steal an unlocked phone → open app → send money. No re-auth on payments.

4/ Math.random() for transaction IDs. It's a predictable PRNG. An attacker can reproduce the sequence.

5/ Card numbers visible in screenshots. Those sync to iCloud, Google Photos, shared albums. Your user's CVV is in the cloud.

6/ No jailbreak detection. Frida bypasses your biometrics in 5 minutes on a rooted device.

The fix for all of this — with real code, interactive demos, and a printable checklist:

[LINK]

Repo: [REPO]

Stop vibecoding people's money. Or at least vibecode it securely.
```

### Option C — Short and sharp

```
If you vibecoded a fintech app and didn't think about security:

Na people money you dey play with.

I wrote the fix. Every OWASP control. Real code. Copy-paste ready.

[LINK]
```

---

## Follow-up Posts (publish 1-2 days after)

### Follow-up 1 — The coffee shop attack

```
Your vibecoded fintech app user sits down at Starbucks.

Attacker at the next table:
1. Opens mitmproxy
2. Same WiFi
3. Reads every API call

Auth tokens. Account balances. Transaction data. Everything.

"But I use HTTPS"

Doesn't matter without SSL pinning. The proxy terminates TLS with its own cert. Your app trusts it.

One config fixes this. Most vibecoded apps don't have it.

I show the fix AND a live demo where you watch a wrong-pinned request get killed:

[LINK]
```

### Follow-up 2 — The screenshot problem

```
Your vibecoded fintech app shows:

4111 1111 1111 1111
CVV: 847
Balance: $42,069.00

User screenshots it. That image now lives in:
- Their photo library
- iCloud backup
- Google Photos
- Shared albums
- Any app with photo access

One hook blocks this on iOS AND Android:

useSecureScreen('payment-screen');

Screenshots go black. Recordings go black. App switcher blurs.

Your user's card number stays on their screen, not in the cloud.

Full implementation: [LINK]
```

### Follow-up 3 — The Math.random() disaster

```
Vibecoder: "I'll generate a transaction ID"

const txId = Math.random().toString(36).substring(2);

That's not random. It's a PRNG seeded from system time.

An attacker who knows when the transaction happened can narrow the seed space and predict your IDs.

For transaction IDs. For OTPs. For session tokens.

The fix is one import:

import * as Crypto from 'expo-crypto';

Hardware CSPRNG. Secure Enclave on iOS. StrongBox on Android. Actually random.

I built a demo that shows Math.random() vs CSPRNG side by side. The difference is visible:

[LINK]
```

### Follow-up 4 — The vibe check

```
Vibecoder security checklist:

Search your codebase for "AsyncStorage" → tokens there? You're cooked.
Search for "Math.random" → generating IDs? Predictable.
Search for "SSL" or "pin" → zero results? Traffic is readable.
Search for "screenshot" → nothing? Card data in photo libraries.
Search for "jailbreak" → nothing? Frida bypasses your biometrics in 5 min.

0/5? Read this before someone's money disappears:

[LINK]
```
