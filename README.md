# Veritas Mesh — Cryptographic Browser-Native Kernel & WWAW MVP 0.3 Reference Runtime

> **Open Agentic Web Challenge** · Cognizant AI Lab × AWS × Mozilla × MIT Media Lab NANDA × UT Austin × AI Commons

**Veritas Mesh** is a production-grade, browser-native cryptographic agent kernel, cross-origin federation runtime, and live **Cognizant WWAW MVP Profile 0.3** conformance validator. It proves that autonomous multi-site agent workflows can run **100% client-side with zero server trust**, enforcing physical browser origin isolation (`<iframe sandbox="allow-scripts">` without `allow-same-origin`), **non-extractable IndexedDB WebCrypto ECDSA P-256 keys (`extractable: false`)**, local **`sly_data` Zero-PHI isolation**, **SHA-256 Merkle audit chains**, and **independently verifiable `.oaw-proof.json` execution bundles**.

---

## Verified Engineering Benchmarks (Real Chromium & CI Evidence)

| Dimension | Verified Result | Proof / Artifact |
| --- | --- | --- |
| **Real 4-Origin Cross-Origin Federation** | **4 independent HTTP origins** (`:4600` Hub + `:4601` Clinical + `:4602` NANDA + `:4603` Climate) over `<iframe sandbox="allow-scripts">` + `MessageChannel` + **`did:web` root-key session attestation** | [`scripts/multi-origin-federation.mjs`](./scripts/multi-origin-federation.mjs) · [`src/kernel/didWebPinning.ts`](./src/kernel/didWebPinning.ts) |
| **Physical Blink/V8 Isolation + Anti-Clickjacking** | **12/12 real DOM/storage/cookie exfiltration probes blocked with Chromium `SecurityError` (`origin="null"`)**, hostile iframe `postMessage` hard-blocked (`MOUNTED_PEER_IFRAME_BLOCKED` + strict allowlist), and Hub enforces `X-Frame-Options: DENY` + `frame-ancestors 'none'` | [`CROSS_ORIGIN_SECURITY_PROOF.md`](./CROSS_ORIGIN_SECURITY_PROOF.md) · [`src/kernel/externalBridge.ts`](./src/kernel/externalBridge.ts) |
| **Non-Extractable Identity & Unforgeable Proofs** | Hub ECDSA P-256 `CryptoKey` (`extractable: false`) in **IndexedDB** survives `Page.reload()`; `.oaw-proof.json` commits `sha256(mission)`, `sha256(envelopes)`, full-field audit hashes, and a **binary SHA-256 Merkle root** under a **mandatory Hub ES256 `hub_bundle_signature`**; rejects unpinned/forged bundles (`UNTRUSTED_KEY_SOURCE` / `UNVERIFIED_KEY_SOURCE`) and fails closed on unpinned remote peers | [`src/kernel/proofBundle.ts`](./src/kernel/proofBundle.ts) · [`scripts/verify-proof.mjs`](./scripts/verify-proof.mjs) |
| **Strict 10/10 WWAW MVP 0.3 + MCP Streamable HTTP + A2A** | **10/10 PASS (100%, all checks mandatory)** live conformance across `:4601–:4603` (requiring exact `profile="wwaw-mvp-0.3"` & HTTP `Cross-Origin-Resource-Policy: cross-origin`), plus full **MCP Streamable HTTP** (`initialize` + `Mcp-Session-Id` + `notifications/initialized` + JSON/SSE `tools/list` & live `tools/call`, wired in Federation UI), **A2A** (`/.well-known/agent.json` + live `POST /a2a` `message/send`), and real P-256 **W3C `did:web`** (`/.well-known/did.json`) | [`src/kernel/wwawConformance.ts`](./src/kernel/wwawConformance.ts) · [`src/kernel/mcpClient.ts`](./src/kernel/mcpClient.ts) |
| **Zero-PHI Structural Scrubber, Parallel DAG & Zero Fake Fallbacks** | **0 Bytes PHI transmitted** (structural object-tree `sly_data` scrubber preserves valid JSON numbers like `gpu_hours: 58`, catches `"EGFR L858R"`/`"PD-L1 50%"` without mangling `"21800"`; `INSUFFICIENT_DATA` clinical default); true **Kahn parallel waves (`Promise.allSettled`)** + **FIFO concurrent HITL queue** + **Deny & Replan**; strict `\b` planner refuses out-of-scope prompts (`no_capable_peer`) with zero silent defaults | [`src/kernel/missionExecutor.ts`](./src/kernel/missionExecutor.ts) · [`src/kernel/security/slyVault.ts`](./src/kernel/security/slyVault.ts) |
| **Automated Quality, Adversarial Security & Bundle Budget** | **117/117 unit, integration & adversarial PoC tests (14 suites)**, **0 Biome lint issues**, **0 `: any`**, **0 `console.log`**, **0 files `>= 400 LOC`** (max 399 LOC), entry JS chunk **`96.65 kB` (`28.19 kB` gzip)** | [`tests/v10JuryClosure.test.ts`](./tests/v10JuryClosure.test.ts) · [`tests/v9AdversarialSecurity.test.ts`](./tests/v9AdversarialSecurity.test.ts) |

---

## System Architecture

```mermaid
flowchart LR
  User["Human Operator / Judge (1-Click Judge Demo)"] --> Hub["Veritas Mesh Hub (:4600)\nDynamic DAG Planner + WWAW MVP 0.3"]
  Hub <--> IDB["IndexedDB Crypto Vault\nNon-Extractable ES256 Key\n+ SHA-256 Merkle Chain\n+ UCAN Grants"]
  Hub <--> Sly["Local sly_data PHI Vault\n$sly:patient_biomarkers\n$sly:patient_allergies\n(0 Bytes Transmitted)"]
  Hub <--> FW["Taint Firewall\nIndirect Prompt-Injection\n& Canary Leak Blocker"]

  Hub <== "Signed JSON-RPC 2.0\nMessageChannel / ES256" ==> P1["Origin :4601 (sandbox='allow-scripts')\nClinicalTrials & OpenFDA Peer\norigin='null' · SecurityError Isolated"]
  Hub <== "Signed JSON-RPC 2.0\nMessageChannel / ES256" ==> P2["Origin :4602 (sandbox='allow-scripts')\nNANDA Trust Registry Peer\norigin='null' · SecurityError Isolated"]
  Hub <== "Signed JSON-RPC 2.0\nMessageChannel / ES256" ==> P3["Origin :4603 (sandbox='allow-scripts')\nClimate & Compute Peer\norigin='null' · SecurityError Isolated"]

  P1 --> API1["ClinicalTrials.gov API v2\n& OpenFDA Drug Labels"]
  P2 --> API2["Cloudflare DoH\ndid:web + DNSSEC"]
  P3 --> API3["Open-Meteo Geocoding\n& UK Carbon Intensity"]
  Hub --> Proof[".oaw-proof.json Export\nIn-Browser + Offline CLI Verifier"]
```

---

## Live Workbench Gallery (Captured in Headless Chromium `1440×900`)

### 1. 30-Second Judge Proof — Live Zero-PHI Clinical DAG + Non-Extractable IDB Identity
![Veritas Mesh Live DAG & Zero-PHI Report](./docs/screenshots/01-live-dag-zero-phi.png)

### 2. Auto-Loaded & Auto-Verified Cryptographic Execution Proof (`.oaw-proof.json`)
![Independent WebCrypto Proof Verifier](./docs/screenshots/02-auto-proof-verifier.png)

### 3. Live 10-Check External Cognizant WWAW MVP 0.3 Conformance Scorecard (`10/10 PASS`)
![External WWAW MVP 0.3 Conformance Auditor](./docs/screenshots/03-wwaw-conformance-auditor.png)

---

## Quick Start, Multi-Origin Federation & Verification Commands

```bash
# 1. Install dependencies
pnpm install

# 2. Launch REAL 4-origin federation cluster (:4600 Hub + :4601/:4602/:4603 Peers)
pnpm run dev:multi-origin

# 3. Run full real headless Chromium 4-origin E2E proof:
#    - 12/12 Blink/V8 SecurityError exfiltration probes
#    - Live ClinicalTrials.gov v2 + OpenFDA + NANDA DoH DAG over sandboxed iframes
#    - IndexedDB extractable:false identity + Merkle continuity across Page.reload()
#    - 10/10 WWAW MVP 0.3 live conformance scorecards on :4601-:4603
#    - Offline CLI verification via scripts/verify-proof.mjs
pnpm run test:cross-origin

# 4. Run full CI quality gate (TypeScript, Biome lint, 117 Vitest tests, Vite build, Smoke E2E)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke

# 5. Independently verify any exported .oaw-proof.json against externally pinned keys (zero deps)
pnpm run verify-proof ./veritas-mesh-mission.oaw-proof.json --trusted-keys ./trusted-keys.json

# 6. Prepare 4 independent static origins for Vercel / Netlify / Cloudflare Pages
pnpm run prepare-multi-origin -- \
  --nanda https://nanda-peer.your-domain.dev \
  --clinical https://clinical-peer.your-domain.dev \
  --climate https://climate-peer.your-domain.dev
```

---

## Multi-Platform Static & Container Deployment

All production configs enforce `Access-Control-Allow-Origin: *`, `Cross-Origin-Resource-Policy: cross-origin`, `Access-Control-Expose-Headers`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and Worker/Sandboxed-Iframe compatible CSP:

- **Vercel:** [`vercel.json`](./vercel.json)
- **Netlify:** [`netlify.toml`](./netlify.toml)
- **Cloudflare Pages:** [`public/_headers`](./public/_headers)
- **Docker / Nginx:** [`Dockerfile`](./Dockerfile) + [`deploy/nginx.conf`](./deploy/nginx.conf)

---

## Key Documentation & Specification Artifacts

- [`CROSS_ORIGIN_SECURITY_PROOF.md`](./CROSS_ORIGIN_SECURITY_PROOF.md) — Live Chromium Blink/V8 `SecurityError`, `Page.reload()` persistence, and 10/10 WWAW conformance trace.
- [`SPEC.md`](./SPEC.md) — Formal OAW/1.0 & WWAW MVP 0.3 protocol specification.
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — Threat model, Moonshot alignment, and architectural rationale.
- [`DEMO_SCRIPT.md`](./DEMO_SCRIPT.md) — `< 115s` narrated live judge demo script & submission answers.

## License
Apache-2.0 — Open infrastructure for the Open Agentic Web.
