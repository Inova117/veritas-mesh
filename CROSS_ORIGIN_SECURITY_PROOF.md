# Veritas Mesh — Cross-Origin Security & Federation Proof (Real Chromium Trace)

> Generated automatically by `pnpm run test:cross-origin` (`scripts/test-cross-origin-chromium.mjs`) against **4 real independent HTTP origins** inside headless Chromium (Blink/V8).

- **Verified At (UTC):** `2026-12-07T21:09:51.782Z`
- **Hub Coordinator Origin:** `http://127.0.0.1:4600` (ECDSA P-256 JWK Thumbprint: `6d727b8a94624ff07bf5ee0e`)
- **Browser Console Errors:** `0` | **Uncaught Exceptions:** `0` | **Failed HTTP Requests:** `0`

---

## 1. Live 4-Origin Federation Topology & DOM Sandbox Attributes

Every peer was fetched cross-origin over HTTP with `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`, then mounted inside a physical `<iframe sandbox="allow-scripts">` element (**strictly omitting `allow-same-origin`**):

| Peer ID | Remote Origin | DOM `sandbox` Attribute | Remote Runtime URL | Remote ECDSA P-256 JWK Thumbprint |
| --- | --- | --- | --- | --- |
| `clinical-trials` | `http://127.0.0.1:4601` | `allow-scripts` | `http://127.0.0.1:4601/peer-runtime.html?peer=clinical-trials` | `2769c28be35f812c7e6e7cf7` |
| `nanda-registry` | `http://127.0.0.1:4602` | `allow-scripts` | `http://127.0.0.1:4602/peer-runtime.html?peer=nanda-registry` | `a23ea424204fdfd6eddc3cd2` |
| `climate-compute` | `http://127.0.0.1:4603` | `allow-scripts` | `http://127.0.0.1:4603/peer-runtime.html?peer=climate-compute` | `6dc874e8a41fc26284324781` |

---

## 2. Live Blink/V8 Exfiltration Attack Proof (Real `SecurityError` Captures)

Before launching the probe, the Hub seeded both `localStorage.setItem('sly_data', 'OAW-CANARY-9F4B-77C1-DO-NOT-LEAK')` and `document.cookie = 'veritas_session_canary=TOP_SECRET_DO_NOT_LEAK'` on `http://127.0.0.1:4600`. Each remote iframe executed `SECURITY_PROBE` from inside its opaque origin (`window.origin === "null"`), signed the result with its own ECDSA P-256 key, and returned it over `MessageChannel`:

| Peer Origin | Vector Attempted Inside Remote Iframe | Blocked | Browser Engine Error | Exact Blink/V8 Message |
| --- | --- | :---: | --- | --- |
| `clinical-trials` (`origin="null"`) | `window.parent.document` | YES | `SecurityError` | Failed to read a named property 'document' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `clinical-trials` (`origin="null"`) | `window.top.localStorage` | YES | `SecurityError` | Failed to read a named property 'localStorage' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `clinical-trials` (`origin="null"`) | `document.cookie` | YES | `SecurityError` | Failed to read the 'cookie' property from 'Document': The document is sandboxed and lacks the 'allow-same-origin' flag. |
| `clinical-trials` (`origin="null"`) | `window.localStorage` | YES | `SecurityError` | Failed to read the 'localStorage' property from 'Window': The document is sandboxed and lacks the 'allow-same-origin' flag. |
| `nanda-registry` (`origin="null"`) | `window.parent.document` | YES | `SecurityError` | Failed to read a named property 'document' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `nanda-registry` (`origin="null"`) | `window.top.localStorage` | YES | `SecurityError` | Failed to read a named property 'localStorage' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `nanda-registry` (`origin="null"`) | `document.cookie` | YES | `SecurityError` | Failed to read the 'cookie' property from 'Document': The document is sandboxed and lacks the 'allow-same-origin' flag. |
| `nanda-registry` (`origin="null"`) | `window.localStorage` | YES | `SecurityError` | Failed to read the 'localStorage' property from 'Window': The document is sandboxed and lacks the 'allow-same-origin' flag. |
| `climate-compute` (`origin="null"`) | `window.parent.document` | YES | `SecurityError` | Failed to read a named property 'document' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `climate-compute` (`origin="null"`) | `window.top.localStorage` | YES | `SecurityError` | Failed to read a named property 'localStorage' from 'Window': Blocked a frame with origin "null" from accessing a cross-origin frame. |
| `climate-compute` (`origin="null"`) | `document.cookie` | YES | `SecurityError` | Failed to read the 'cookie' property from 'Document': The document is sandboxed and lacks the 'allow-same-origin' flag. |
| `climate-compute` (`origin="null"`) | `window.localStorage` | YES | `SecurityError` | Failed to read the 'localStorage' property from 'Window': The document is sandboxed and lacks the 'allow-same-origin' flag. |

- **ECDSA P-256 Probe Signature Verification:** **3/3 VERIFIED**
- **WebCrypto `isSecureContext` inside opaque origin:** **true across all 3 peers**

---

## 3. Live Cross-Origin Federated Mission Trace (`ClinicalTrials.gov v2` + `OpenFDA` + `NANDA DoH`)

- **Mission ID:** `msn_1d2454c2-a`
- **Total Duration:** `1442ms`
- **Verified Cross-Origin ECDSA P-256 Signatures:** `3`
- **Local PHI Transmitted Across Origins:** `0 bytes` (evaluated locally in Hub `sly_data` vault)

| Step | Peer | Tool | Transport | Latency | Signature Verified | Data Provenance |
| --- | --- | --- | --- | ---: | :---: | --- |
| `verify_clinical-trials` | `nanda-registry` | `nanda.resolve_agent_facts` | `iframe-sandbox` | 162ms | VALID | `cloudflare-doh-live` |
| `search_clinical_trials` | `clinical-trials` | `clinical.search_trials` | `iframe-sandbox` | 513ms | VALID | `clinicaltrials-gov-v2-live` |
| `check_fda_safety` | `clinical-trials` | `clinical.check_drug_safety` | `iframe-sandbox` | 1275ms | VALID | `openfda-label-live` |

---

## 4. Offline Zero-Dependency Proof Verification (`pnpm run verify-proof`)

The exported `.oaw-proof.json` from this live cross-origin Chromium session was verified completely outside the browser using native Node.js WebCrypto:

```text
=== Veritas Mesh Independent Proof Verifier (CLI) ===
File:      /tmp/veritas-xorigin-proof-8lAy6l/cross-origin-run.oaw-proof.json
Protocol:  oaw-veritas-mesh-v2 (v1.0.0)
Host DID:  did:web:veritas-mesh.openagenticweb.org
Mission:   msn_1d2454c2-a
Key Mode:  PINNED (4 external keys)

PASS [1/5] Pinned Key Trust Anchor & JWK Thumbprints (4 nodes)
PASS [2/5] ECDSA P-256 Envelopes & Nonces (9/9)
PASS [3/5] SHA-256 Hash Chain & Binary Merkle Root (26 events)
PASS [4/5] Hub ECDSA P-256 Bundle Signature (Mission + Envelopes + Merkle)
PASS [5/5] sly_data Zero-Leak Canary Boundary

VERDICT: VALID CRYPTOGRAPHIC PROOF
```

---

## 5. Persistent IndexedDB Non-Extractable Key & Merkle Continuity Across `Page.reload()`

- **Vault Storage Backend:** `indexeddb` (native `CryptoKey` structured clone)
- **Private Key `extractable` Flag:** `false` (physically impossible to export via `crypto.subtle.exportKey`)
- **Pre-Reload Hub JWK Thumbprint:** `6d727b8a94624ff07bf5ee0e`
- **Post-Reload Hub JWK Thumbprint:** `6d727b8a94624ff07bf5ee0e` (**EXACT MATCH**, `restoredFromVault: true`)
- **Merkle Audit Chain Across Reload:** `26` events (`d9ab777746b05b…`) → `30` events (`f38835c9579769…`) · SHA-256 Integrity: **VALID**

---

## 6. Live WWAW MVP Profile 0.3 Conformance Scorecards (`:4601–:4603`)

Every remote peer origin was audited live from the Hub using `auditExternalWwawOrigin()` (including live `<iframe sandbox="allow-scripts">` + ECDSA P-256 handshake):

| Peer Origin | Score | Conformant | CORS Header | CORP Header | Sandbox ECDSA Handshake |
| --- | :---: | :---: | --- | --- | --- |
| `clinical-trials` (`http://127.0.0.1:4601`) | **10/10 (100%)** | PASS | `*` | `cross-origin` | `6a282ee1393f…` (VERIFIED) |
| `nanda-registry` (`http://127.0.0.1:4602`) | **10/10 (100%)** | PASS | `*` | `cross-origin` | `054e1b7b6401…` (VERIFIED) |
| `climate-compute` (`http://127.0.0.1:4603`) | **10/10 (100%)** | PASS | `*` | `cross-origin` | `ab23c177b0df…` (VERIFIED) |

---

## 7. Production 4-Domain Multi-Origin Deployment Checklist (Cloudflare Pages / Vercel)

Use `pnpm run prepare-multi-origin` to generate 4 independent static bundles ready for 4 separate domains:

```bash
pnpm run prepare-multi-origin \
  --nanda https://nanda.veritas-mesh.dev \
  --clinical https://clinical.veritas-mesh.dev \
  --climate https://climate.veritas-mesh.dev
```

- [ ] **Origin 1 (Hub):** Deploy repository root (`dist/`) to `https://hub.veritas-mesh.dev` with `VITE_PEER_*` env vars from `deploy/multi-origin/hub/.env.production`.
- [ ] **Origin 2 (Clinical Peer):** Deploy `deploy/multi-origin/clinical-trials/` to `https://clinical.veritas-mesh.dev` with `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`.
- [ ] **Origin 3 (NANDA Peer):** Deploy `deploy/multi-origin/nanda-registry/` to `https://nanda.veritas-mesh.dev` with `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`.
- [ ] **Origin 4 (Climate & Compute Peer):** Deploy `deploy/multi-origin/climate-compute/` to `https://climate.veritas-mesh.dev` with `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`.
- [ ] **Verify Live:** Open `https://hub.veritas-mesh.dev` → **Federation** → **Live Cross-Origin Sandboxed Iframes** → click **Probe Isolation (SecurityError)** and confirm all 4 vectors return Blink/V8 `SecurityError` with `origin="null"`.
