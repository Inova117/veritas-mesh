# VERITAS MESH v3 — Cryptographic Browser Kernel & WWAW MVP Profile 0.3 Reference Implementation

> **Built for the Open Agentic Web Challenge** (Cognizant AI Lab × Mozilla × MIT Media Lab NANDA × AWS × UT Austin × AI Commons)

**Veritas Mesh v3** is a browser-native reference kernel, dynamic DAG planner, and independent cryptographic proof verifier conforming 100% to **Cognizant AI Lab's Worldwide Agentic Web MVP Specification (Profile 0.3, 18 Nov 2026)** while advancing the open web with **Zero-DOM Web Workers + Opaque-Origin Sandboxed Iframes (`MessageChannel`)**, **WebCrypto ECDSA P-256 + 128-bit anti-replay nonces**, **SHA-256 Merkle Audit Proofs (`.oaw-proof.json`)**, **Human-in-the-Loop capability escalation**, **Mozilla Otari US/EU auto-detected BYOK**, and **Zero-PHI Sovereign Clinical Trial Matching** over live **ClinicalTrials.gov API v2** & **OpenFDA**.

---

## Flagship High-Impact Use Case: Zero-PHI Sovereign Clinical Trial Matching

Why does the Open Agentic Web need client-side `sly_data` + Zero-DOM Workers + cryptographic proofs?
- A patient holds ultra-sensitive genomic & medical facts strictly inside their local browser vault (`$sly:patient_biomarkers = "EGFR-L858R, PD-L1>=50%"`, `$sly:patient_age = "58"`, `$sly:patient_allergies = "Carboplatin, Sulfa"`).
- **Zero bytes of patient PHI ever leave the browser.** The `clinical-trials` federated peer queries live **ClinicalTrials.gov API v2** and **OpenFDA Drug Labeling API** (100% public CORS `*`, zero API keys) using broad non-identifying condition/drug queries, signs every response with its isolated Web Worker ECDSA P-256 key, and passes it through our Taint Firewall.
- Local eligibility matching runs inside `sly_data_vault`, scoring `HIGH_MATCH` trials and flagging `CONTRAINDICATED_ALLERGY` protocols without disclosing a single biomarker or allergy to remote peers or LLMs.

---

## Cognizant WWAW MVP Profile 0.3 & Open Agentic Web Compliance Matrix

| Artifact / Requirement | Public Path / Code | Status |
|---|---|---|
| **Cognizant WWAW MVP 0.3 Index** | [`/agent-manifest.json`](./public/agent-manifest.json) + [`/links.json`](./public/links.json) | **100% Conformant (6/6 checks)** |
| **Resolved Portable Neuro-SAN Artifacts** | [`/veritas_mesh.network.json`](./public/veritas_mesh.network.json) + [`/veritas_mesh.hocon`](./public/veritas_mesh.hocon) | Validated bidirectional HOCON ↔ JSON |
| **OAW `agent-network.json` + Schema** | [`/agent-network.json`](./public/agent-network.json), [`/.well-known/agent-network.json`](./public/.well-known/agent-network.json), [`/schema/agent-network.schema.json`](./public/schema/agent-network.schema.json) | Strict Draft 2020-12 validated |
| **3 Executable Cross-Site Peer Sites** | [`nanda-registry`](./public/federation/nanda-registry/), [`clinical-trials`](./public/federation/clinical-trials/), [`climate-compute`](./public/federation/climate-compute/) + [`peer-agent-runtime.js`](./public/federation/peer-agent-runtime.js) | Dual transport: Zero-DOM Web Workers **or** Sandboxed `<iframe>` (`MessageChannel`) |
| **Client-Side BYOK + Mozilla Otari** | [`src/kernel/providers.ts`](./src/kernel/providers.ts) + [`src/components/ByokDrawer.tsx`](./src/components/ByokDrawer.tsx) | Auto-detects `otk_` (`api.otari.ai`) & `otk_v1_eu_` (`eu.api.otari.ai`) + OpenAI, Anthropic, Gemini, OpenRouter, Ollama, Local Engine |
| **Independent `.oaw-proof.json` Verifier** | [`src/components/ProofVerifierPanel.tsx`](./src/components/ProofVerifierPanel.tsx) + [`scripts/verify-proof.mjs`](./scripts/verify-proof.mjs) | In-browser 1-byte tamper demo + zero-dep Node CLI |
| **4-Origin HTTPS Deployment Kit** | [`scripts/prepare-multi-origin.mjs`](./scripts/prepare-multi-origin.mjs) + [`.env.example`](./.env.example) | Deploys Hub + 3 Peers on 4 independent HTTPS domains |

---

## Quick Start, Tests & Multi-Origin Deployment

```bash
# 1. Install dependencies
pnpm install

# 2. Run strict typecheck + full 71-test suite (8 suites)
pnpm run typecheck && pnpm test

# 3. Start local dev server (CORS headers enabled)
pnpm run dev

# 4. Production static build & preview
pnpm run build && pnpm run preview

# 5. Independently verify any exported .oaw-proof.json outside the browser (zero deps)
pnpm run verify-proof ./veritas-mesh-mission.oaw-proof.json

# 6. Prepare 4 independent static origins (Hub + 3 Cross-Origin Peers) for Vercel / Cloudflare Pages
pnpm run prepare-multi-origin -- \
  --nanda https://nanda-peer.your-domain.dev \
  --clinical https://clinical-peer.your-domain.dev \
  --climate https://climate-peer.your-domain.dev
```

## Documentation
- [`SPEC.md`](./SPEC.md) — Formal protocol specification.
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — System architecture, Moonshot selection matrix & threat model.
- [`DEMO_SCRIPT.md`](./DEMO_SCRIPT.md) — <2-minute Devpost live demo script.

## License
Apache-2.0 — Open infrastructure for the Open Agentic Web.
