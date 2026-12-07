# Veritas Mesh — Live Judge Demo Script (< 115 Seconds) & Submission Kit

**Strict Runtime Target:** `1 minute 50 seconds` (`110s` — strictly under the 2-minute challenge limit)  
**Recommended Setup:** Run `pnpm run dev:multi-origin` and open `http://127.0.0.1:4600` in Chromium at `1440×900`.

---

## 1. Narrated Video Script (`110 Seconds` Total)

### `[0:00 – 0:15]` Opening Hook — Persistent Non-Extractable Browser Kernel (15s)
- **On Screen:** Hub loaded at `http://127.0.0.1:4600`. Hover briefly over **`● READY · 3 Cross-Origin Iframes`** (or `Workers`) and **`🔒 IDB Key · Non-Extractable`** pill in the header to show the persisted IndexedDB ECDSA P-256 JWK thumbprint (`extractable: false`).
- **Voiceover:**
  > *"Hi, I'm [Name], and this is **Veritas Mesh** — a cryptographic, browser-native agent runtime built for Cognizant's WWAW MVP Profile 0.3, Mozilla Otari, and MIT NANDA. It boots in milliseconds and persists a physically non-extractable ECDSA P-256 key directly inside IndexedDB — even across page reloads."*

### `[0:15 – 0:42]` 1-Click Judge Demo — Live Zero-PHI Clinical Trial Matching (27s)
- **On Screen:** Click **`▶ Judge Demo`** in the top header. Watch the live DAG complete (`ClinicalTrials.gov API v2` + `OpenFDA` + `Cloudflare DoH`), highlighting the KPI strip: **`5 Recruiting`**, **`LOCAL PHI MATCH`**, **`PHI TRANSMITTED: 0 Bytes`**, and **`3 Verified`**.
- **Voiceover:**
  > *"One click on **Judge Demo** solves a high-stakes Open Agentic Web problem: matching a cancer patient to recruiting clinical trials without leaking a single byte of PHI. Our federated peers query live ClinicalTrials.gov v2, OpenFDA, and Cloudflare DNS-over-HTTPS using broad non-identifying queries, while `$sly:patient_biomarkers` and `$sly:patient_allergies` are evaluated strictly inside the user's browser."*

### `[0:42 – 1:05]` Auto-Verified `.oaw-proof.json` + 1-Byte Tamper Detection (23s)
- **On Screen:** Click **`Inspect Auto-Verified Proof →`** on the green banner. Immediately point to **`CRYPTOGRAPHICALLY VALID`** (all 5 WebCrypto checks green). Click **`Tamper 1 Byte`** and show WebCrypto ECDSA P-256 + SHA-256 Merkle instantly turn crimson on the exact altered envelope & sequence number.
- **Voiceover:**
  > *"Clicking **Inspect Auto-Verified Proof** automatically loads and cryptographically verifies the entire session via WebCrypto ECDSA P-256 and SHA-256 Merkle hashing. Tamper even a single byte, and both the browser verifier and our zero-dependency Node CLI immediately pinpoint the exact forged envelope and audit sequence."*

### `[1:05 – 1:30]` Live 10/10 WWAW MVP 0.3 Conformance Scorecard + 4-Origin Isolation Proof (25s)
- **On Screen:** Click **`MVP 0.3 Manifest & Bridge`** (`Run Live Audit` on `http://127.0.0.1:4601` → **`10/10 PASS (100%)`**). Then click **`Federation (3)`** → **`Live Cross-Origin Sandboxed Iframes`** → **`Probe Isolation (SecurityError)`** showing `window.parent.document`, `window.top.localStorage`, and `document.cookie` blocked by real Blink/V8 `SecurityError` (`origin="null"`).
- **Voiceover:**
  > *"Our built-in WWAW MVP 0.3 validator audits any external agent origin live — checking `/agent-manifest.json`, CORS/CORP headers, HOCON/JSON networks, `/links.json`, and a live sandboxed iframe ECDSA handshake for a downloadable 10-of-10 scorecard. Across 4 real HTTP origins (`:4600–:4603`), every peer runs inside `<iframe sandbox="allow-scripts">` without `allow-same-origin` — our live probe proves Chromium Blink throws a real `SecurityError` on every DOM, storage, or cookie exfiltration attempt."*

### `[1:30 – 1:50]` BYOK Mozilla Otari Auto-Detect & Closing (20s)
- **On Screen:** Click **`BYOK Engine`** briefly to flash **Mozilla Otari** (`otk_` / `otk_v1_eu_` auto-detection) + OpenAI/Anthropic/Gemini/Ollama/Local Engine, close drawer (`Escape`), end cleanly on the live mesh.
- **Voiceover:**
  > *"Bring a Mozilla Otari US or EU key directly in-browser, or run completely offline with zero keys. Four real origins, non-extractable WebCrypto identity, zero PHI leakage, and 100% open web standards. That's **Veritas Mesh**."*

---

## 2. Ready-to-Paste Submission Platform Answers

### Tagline (< 120 chars)
`Cryptographic browser-native WWAW MVP 0.3 runtime: 4-origin sandboxed iframes, non-extractable ES256, and Zero-PHI sly_data.`

### Inspiration
Today's agent demos either lock users into centralized cloud proxies or simulate federation on a single origin with zero cryptographic accountability. To realize the Open Agentic Web vision championed by Cognizant AI Lab, Mozilla, AWS, and MIT NANDA, websites must collaborate directly inside the browser with **physical origin isolation**, **verifiable cryptographic provenance**, and **strict local privacy (`sly_data`)**.

### What It Does
Veritas Mesh turns any static website into a cryptographically verifiable **WWAW MVP Profile 0.3** agent runtime:
- **Zero-PHI Sovereign Clinical Trial Matching:** Queries live ClinicalTrials.gov v2, OpenFDA, and Cloudflare DoH across isolated peers while evaluating private patient biomarkers & allergies strictly inside the local browser `sly_data` vault (`0 Bytes` PHI transmitted).
- **Real 4-Origin Browser Federation (`:4600–:4603`):** Mounts remote peer origins inside physical `<iframe sandbox="allow-scripts">` elements (no `allow-same-origin`, `origin="null"`) communicating via ECDSA P-256 signed `MessageChannel` JSON-RPC 2.0.
- **Persistent Non-Extractable Browser Identity:** Stores the Hub's `extractable: false` WebCrypto ECDSA P-256 `CryptoKey` natively in IndexedDB alongside a SHA-256 Merkle audit chain and UCAN capability grants that survive `Page.reload()`.
- **Live 10-Check WWAW MVP 0.3 Conformance Auditor & Independent Proof Verifier:** Audits any external origin into a downloadable JSON scorecard and verifies `.oaw-proof.json` bundles both in-browser and offline via zero-dependency Node.js CLI.

### How We Built It
Built with **TypeScript, React 19, Tailwind CSS v4, Vite 6**, native **WebCrypto API** (`ECDSA P-256`, `SHA-256`), **IndexedDB**, **ES Module Web Workers**, **Opaque-Origin Sandboxed Iframes (`MessageChannel`)**, **Neuro-SAN HOCON ↔ JSON parser**, **WebMCP (`navigator.modelContext`)**, and client-side **BYOK routing** (auto-detecting Mozilla Otari US/EU keys). Verified with **85 Vitest unit/integration tests**, **Biome linting**, a **dist smoke E2E**, and a **real headless Chromium 4-origin E2E proof harness** (`pnpm run test:cross-origin`).

### Challenges We Ran Into
1. **Cross-Origin Header Visibility vs. Enforcement:** Ensuring both real browser CORS enforcement and raw header inspection in the live WWAW auditor required adding `Access-Control-Expose-Headers` alongside `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin` across all deployment targets (`vercel.json`, `netlify.toml`, `public/_headers`, `deploy/nginx.conf`, and `multi-origin-federation.mjs`).
2. **Non-Extractable WebCrypto Persistence in IndexedDB:** Structured-cloning `extractable: false` private `CryptoKey` handles directly in IndexedDB while maintaining SHA-256 Merkle continuity across `Page.reload()` and clean memory fallbacks for Node/Vitest.
3. **LRU Map Live-Iterator Safety:** Updating peer trust scores inside a live `Map` iterator exposed an infinite re-insertion loop in our initial LRU map — resolved cleanly by updating existing keys in-place and snapshotting iterators.

### Accomplishments That We're Proud Of
- **12/12 real Chromium Blink/V8 `SecurityError` captures** proving physical iframe isolation blocks every attempt to read `window.parent.document`, `window.top.localStorage`, and `document.cookie` from remote origins.
- **10/10 PASS live WWAW MVP 0.3 conformance scorecards** across all 3 remote cross-origin peers including live sandbox ECDSA handshakes.
- **Zero-bloat engineering:** `95.91 kB` entry chunk (`27.97 kB` gzip), `0 :any`, `0 console.log`, `0` files `>= 400 LOC`, and **107/107 passing tests** (including 22 adversarial security & non-circular proof tests).

### What's Next
Publishing reference peer hubs across 4 public HTTPS domains (Cloudflare Pages + Vercel + Netlify), expanding DID resolution to full `did:web` `.well-known/did.json` document verification, and contributing our 10-check WWAW MVP 0.3 conformance suite back to the Cognizant & NANDA open-source ecosystems.
