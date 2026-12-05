# Open Agentic Web Protocol & `agent-network.json` Specification (Veritas v2 Profile)

**Status:** Reference Implementation v2.0.0  
**Alignment:** Open Agentic Web Challenge (Cognizant AI Lab · Mozilla · MIT Media Lab NANDA · AWS · UT Austin · AI Commons)  
**Machine-Readable JSON Schema:** [`/schema/agent-network.schema.json`](./public/schema/agent-network.schema.json)

---

## 1. Core Architectural Guarantees

1. **Zero Server Lock-In:** 100% static/edge hostable with CORS (`Access-Control-Allow-Origin: *`).
2. **Dual Browser Sandbox Isolation:**
   - **Zero-DOM Web Workers** (`new Worker(..., { type: "module" })`)
   - **Opaque-Origin Sandboxed Iframes** (`<iframe sandbox="allow-scripts">` — omitting `allow-same-origin` — communicating strictly over `MessageChannel`)
3. **Verifiable Cryptographic Provenance & Anti-Replay:** Every JSON-RPC 2.0 frame carries a canonical `payloadHash`, a **128-bit cryptographic `nonce`**, an `expiresAt` TTL, and a WebCrypto **ECDSA P-256 (ES256)** signature verified against the peer's public JWK and checked by `ReplayGuard`.
4. **SHA-256 Merkle Audit Chain & Exportable `.oaw-proof.json`:** Every event is hash-chained from genesis to head and exportable as a self-contained `.oaw-proof.json` verifiable independently in-browser or via `scripts/verify-proof.mjs`.
5. **Human-in-the-Loop Capability Escalation:** Default-deny capability policy pauses DAG execution on a Promise whenever an ungranted/revoked capability is requested (`Allow Once` | `Grant Session` | `Deny & Replan`).
6. **Cognizant Neuro-SAN Interoperability:** Native client-side `sly_data` boundary vault + bidirectional **Neuro-SAN `.hocon` ↔ OAW `agent-network.json`** converter.
7. **Indirect Prompt-Injection Taint Firewall:** All remote outputs are tagged `tainted: true` and scanned for instruction override, `sly_data` exfiltration, capability escalation, zero-width/bidi Unicode smuggling, role delimiters, and canary leakage.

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
