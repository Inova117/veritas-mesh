# Open Agentic Web Protocol & `agent-network.json` Specification (Veritas v2 Profile)

**Status:** Reference Implementation v2.0.0  
**Alignment:** Open Agentic Web Challenge (Cognizant AI Lab · Mozilla · MIT Media Lab NANDA · AWS · UT Austin · AI Commons)  
**Machine-Readable JSON Schema:** [`/schema/agent-network.schema.json`](./public/schema/agent-network.schema.json)

---

## 1. Core Architectural Guarantees

1. **Zero Server Lock-In + Anti-Clickjacking:** 100% static/edge hostable; Hub enforces `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`; remote peer origins expose `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`.
2. **Dual Browser Sandbox Isolation (No Silent Downgrades):**
   - **Zero-DOM Web Workers** (`new Worker(..., { type: "module" })`)
   - **Opaque-Origin Sandboxed Iframes** (`<iframe sandbox="allow-scripts">` — omitting `allow-same-origin` — communicating strictly over `MessageChannel`)
   - If neither is available, transport is explicitly marked `degraded-in-process` (`degradedFallback: true`, unmistakable `DEGRADED FALLBACK` badge, and `SECURITY_PROBE` honestly reports `allBlocked: false`).
3. **Hardened `postMessage` Boundary:** Inbound `window.addEventListener('message')` enforces a strict origin allowlist (rejecting `'*'`, `'null'`, and unlisted origins), hard-blocks any message originating from a mounted peer iframe (`MOUNTED_PEER_IFRAME_BLOCKED`), and gates `oaw.orchestrate_mission` on explicit human approval or a Hub-issued `callerToken`.
4. **`did:web` Key Pinning & Request-Bound ES256 Envelopes:** Remote origins publish `/.well-known/did.json` and sign ephemeral non-extractable session keys via `POST /oaw/attest-session`. Every JSON-RPC 2.0 frame carries `requestNonce`, canonical `payloadHash`, a **128-bit `nonce`**, `expiresAt` TTL, and an **ECDSA P-256 (ES256)** signature checked by `ReplayGuard` and bound to the exact outbound request (`RESPONSE_BINDING_MISMATCH` on mismatch).
5. **Non-Circular `.oaw-proof.json` Verification:** Audit events hash **all fields** (`seq`, `timestamp`, `prevHash`, `category`, `severity`, `sourcePeer`, `targetPeer`, `capability`, `summary`, `latencyMs`, `metadata`) and commit to a **binary SHA-256 Merkle root** plus a Hub non-extractable ES256 **`hub_bundle_signature`**. `verifyProofBundle()` requires externally pinned/resolved `trustedPublicKeys` (rejecting forged self-signed bundles with `UNTRUSTED_KEY_SOURCE` / `UNVERIFIED_KEY_SOURCE`).
6. **Parallel Topological DAG + Honest Refusal & Deny-Replan:** Kahn's algorithm executes independent steps concurrently (`Promise.all` waves), refuses unmatched arbitrary prompts honestly (`status: 'no_capable_peer'`), skips downstream dependents or reroutes on HITL denial, and never fabricates offline clinical/FDA/geocoding data (`upstream_unavailable`).
7. **Open Protocol Interoperability:** Native **WWAW MVP Profile 0.3** (`exact profile === "wwaw-mvp-0.3"`), **MCP Streamable HTTP** (`initialize`, `tools/list`, `tools/call`), **A2A AgentCard** (`/.well-known/agent.json`), **W3C `did:web`** (`/.well-known/did.json`), **Cognizant Neuro-SAN HOCON ↔ JSON**, and **WebMCP (`navigator.modelContext`)**.
8. **`sly_data` Zero-PHI Privacy & Taint Firewall:** Scrubs ALL vault values regardless of length (including 2-char `patient_age = "58"` and comma-delimited sub-tokens) plus raw PHI in the user goal before planning/LLM calls; structured Inclusion/Exclusion clinical eligibility evaluation runs strictly in-browser.

---

## 2. Signed JSON-RPC 2.0 Envelope Wire Format (Anti-Replay)

```json
{
  "jsonrpc": "2.0",
  "id": "env_a1b2c3d4e5f6",
  "nonce": "9f86d081884c7d659a2feaa0c55ad015",
  "method": "climate.estimate_route",
  "timestamp": "2026-12-05T02:00:00.000Z",
  "expiresAt": "2026-12-05T02:02:00.000Z",
  "sourcePeer": "climate-ledger",
  "sourceDid": "did:web:climate-ledger.openagenticweb.org",
  "targetPeer": "veritas-mesh.hub",
  "capabilityUsed": "climate:estimate_route",
  "tainted": true,
  "transport": "web-worker",
  "payload": { "...": "..." },
  "payloadHash": "<SHA-256 hex of canonicalJson(payload)>",
  "signature": "<Base64URL ECDSA P-256 SHA-256 signature>",
  "publicKeyThumbprint": "<first 24 hex chars of SHA-256(canonicalJson(JWK))>"
}
```

### Verification Rules
1. `computeJwkThumbprint(publicKeyJwk) === envelope.publicKeyThumbprint`
2. `SHA-256(canonicalJson(envelope.payload)) === envelope.payloadHash`
3. `ECDSA-P256-SHA256.verify(publicKeyJwk, canonicalSigningMaterial, envelope.signature) === true`
4. `ReplayGuard`: `nonce.length >= 16`, `nonce` unseen, `timestamp <= now + maxSkew`, `now <= expiresAt`.

---

## 3. Verifiable Execution Proof Bundle (`.oaw-proof.json`)

```json
{
  "proof_version": "1.0.0",
  "protocol": "oaw-veritas-mesh-v2",
  "generated_at": "2026-12-05T02:00:05.000Z",
  "host_did": "did:web:veritas-mesh.openagenticweb.org",
  "mission": { "...": "..." },
  "public_keys": { "<peerId>": { "did": "...", "thumbprint": "...", "publicKeyJwk": {} } },
  "envelopes": [ "..." ],
  "audit_chain": { "genesis_hash": "0000...0000", "head_hash": "...", "events": [ "..." ] },
  "sly_data_attestation": { "protected_handles": ["$sly:user_budget_usd"], "raw_secrets_excluded": true }
}
```

Verify offline using zero third-party dependencies:
```bash
pnpm run verify-proof ./mission.oaw-proof.json
```

---

## 4. Open-Web Live Data & External Tool HTTP Execution

- **`climate-ledger`**: Live Open-Meteo Geocoding API (`geocoding-api.open-meteo.com`) + Open-Meteo Forecast API (`api.open-meteo.com`) + WGS-84 Haversine + DEFRA/EEA lifecycle emission factors.
- **`nanda-registry`**: Live Cloudflare DNS-over-HTTPS JSON API (`cloudflare-dns.com/dns-query`) + algorithmic cryptographic & structural trust scoring.
- **`cloud-compute`**: Live UK National Grid Carbon Intensity API (`api.carbonintensity.org.uk/intensity`) + multi-region energy/PUE/carbon optimization + SPDX license auditor.
- **External Peers**: Any tool declaring `"endpoint_url"` in an imported `agent-network.json` or `.hocon` executes a real sandboxed CORS HTTP request inside its isolated Web Worker and wraps the response in a signed `tainted: true` envelope.
