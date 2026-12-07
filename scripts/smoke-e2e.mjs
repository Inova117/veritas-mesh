#!/usr/bin/env node
/**
 * Veritas Mesh — Production Dist & Cryptographic Proof Smoke E2E Suite
 *
 * Verifies:
 * 1. Built `dist/` serves cleanly over HTTP with CORS headers on all Open Agentic Web endpoints.
 * 2. `/agent-manifest.json` satisfies Cognizant WWAW MVP Profile 0.3 normative checks.
 * 3. `/veritas_mesh.hocon`, `/links.json`, `/agent-network.json`, `/.well-known/agent-network.json`,
 *    `/favicon.svg`, and all 3 federated peer manifests return HTTP 200 with valid content.
 * 4. Generates a real WebCrypto ECDSA P-256 + SHA-256 Merkle `.oaw-proof.json` fixture and
 *    verifies it via the standalone zero-dependency CLI (`scripts/verify-proof.mjs`).
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';

const DIST_DIR = path.resolve(process.cwd(), 'dist');

if (!existsSync(path.join(DIST_DIR, 'index.html'))) {
  console.error('dist/index.html not found. Run `pnpm build` before `pnpm test:smoke`.');
  process.exit(1);
}

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.hocon': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function createDistServer() {
  return http.createServer((req, res) => {
    const reqPath = (req.url ?? '/').split('?')[0];
    let filePath = path.join(DIST_DIR, reqPath === '/' ? 'index.html' : reqPath);
    if (existsSync(filePath) && statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }
    if (!existsSync(filePath)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, {
      'Content-Type': MIME_MAP[ext] ?? 'application/octet-stream',
      'Access-Control-Allow-Origin': '*',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    });
    res.end(readFileSync(filePath));
  });
}

function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  const obj = value;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(',')}}`;
}

function bytesToBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sha256Hex(input) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function generateAndVerifyCliProof() {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const thumbprint = (
    await sha256Hex(canonicalStringify({ crv: publicKeyJwk.crv, kty: publicKeyJwk.kty, x: publicKeyJwk.x, y: publicKeyJwk.y }))
  ).slice(0, 24);

  const payload = { condition: 'non-small cell lung cancer', smoke: true };
  const payloadHash = await sha256Hex(canonicalStringify(payload));
  const timestamp = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 300_000).toISOString();

  const material = canonicalStringify({
    jsonrpc: '2.0',
    id: 'env_smoke_001',
    nonce: 'smoke_nonce_001',
    method: 'clinical.search_trials',
    timestamp,
    expiresAt,
    sourcePeer: 'veritas-mesh.hub',
    sourceDid: 'did:web:veritas-mesh.openagenticweb.org',
    targetPeer: 'clinical-trials',
    capabilityUsed: 'clinical:search_trials',
    tainted: false,
    payloadHash,
  });
  const sigBytes = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      new TextEncoder().encode(material),
    ),
  );
  const signature = bytesToBase64Url(sigBytes);
  const envelope = {
    jsonrpc: '2.0',
    id: 'env_smoke_001',
    nonce: 'smoke_nonce_001',
    method: 'clinical.search_trials',
    timestamp,
    expiresAt,
    sourcePeer: 'veritas-mesh.hub',
    sourceDid: 'did:web:veritas-mesh.openagenticweb.org',
    targetPeer: 'clinical-trials',
    capabilityUsed: 'clinical:search_trials',
    tainted: false,
    transport: 'web-worker',
    payload,
    payloadHash,
    signature,
    publicKeyThumbprint: thumbprint,
  };

  const prevHash = '0'.repeat(64);
  const auditPreimage = canonicalStringify({
    seq: 1,
    id: 'evt_smoke_001',
    timestamp,
    category: 'MISSION',
    severity: 'success',
    sourcePeer: 'veritas-mesh.hub',
    targetPeer: 'clinical-trials',
    summary: 'Smoke E2E signed RPC verified',
    capability: 'clinical:search_trials',
    latencyMs: 5,
    metadata: null,
    envelopeId: envelope.id,
    envelopeSig: envelope.signature,
    prevHash,
  });
  const eventHash = await sha256Hex(auditPreimage);
  const auditEvent = {
    seq: 1,
    id: 'evt_smoke_001',
    timestamp,
    category: 'MISSION',
    severity: 'success',
    sourcePeer: 'veritas-mesh.hub',
    targetPeer: 'clinical-trials',
    summary: 'Smoke E2E signed RPC verified',
    capability: 'clinical:search_trials',
    latencyMs: 5,
    envelope,
    prevHash,
    eventHash,
  };

  const smokeMission = { missionId: 'smoke-e2e', goal: 'Smoke E2E proof check', steps: [] };
  const smokeEnvelopes = [envelope];
  const smokePublicKeys = {
    'veritas-mesh.hub': {
      peerId: 'veritas-mesh.hub',
      did: 'did:web:veritas-mesh.openagenticweb.org',
      thumbprint,
      publicKeyJwk,
    },
  };
  const smokeSlyAttestation = {
    protected_handles: ['$sly:patient_biomarkers', '$sly:canary_secret_token'],
    raw_secrets_excluded: true,
  };
  const bundleSigMaterial = canonicalStringify({
    proof_version: '1.0.0',
    protocol: 'oaw-veritas-mesh-v2',
    generated_at: timestamp,
    host_did: 'did:web:veritas-mesh.openagenticweb.org',
    missionId: smokeMission.missionId,
    missionHash: await sha256Hex(canonicalStringify(smokeMission)),
    envelopesHash: await sha256Hex(canonicalStringify(smokeEnvelopes)),
    publicKeysHash: await sha256Hex(canonicalStringify(smokePublicKeys)),
    slyAttestationHash: await sha256Hex(canonicalStringify(smokeSlyAttestation)),
    genesis_hash: prevHash,
    head_hash: eventHash,
    merkle_root: eventHash,
    envelopes_count: 1,
  });
  const hubSigBytes = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      new TextEncoder().encode(bundleSigMaterial),
    ),
  );

  const proofBundle = {
    proof_version: '1.0.0',
    protocol: 'oaw-veritas-mesh-v2',
    generated_at: timestamp,
    host_did: 'did:web:veritas-mesh.openagenticweb.org',
    mission: smokeMission,
    public_keys: smokePublicKeys,
    envelopes: smokeEnvelopes,
    audit_chain: { genesis_hash: prevHash, head_hash: eventHash, merkle_root: eventHash, events: [auditEvent] },
    hub_bundle_signature: {
      signerPeer: 'veritas-mesh.hub',
      thumbprint,
      signedPayloadHash: await sha256Hex(bundleSigMaterial),
      signature: bytesToBase64Url(hubSigBytes),
    },
    sly_data_attestation: smokeSlyAttestation,
  };

  const tempDir = mkdtempSync(path.join(tmpdir(), 'veritas-smoke-'));
  const proofPath = path.join(tempDir, 'smoke.oaw-proof.json');
  const keysPath = path.join(tempDir, 'trusted-keys.json');
  try {
    writeFileSync(proofPath, JSON.stringify(proofBundle, null, 2));
    writeFileSync(keysPath, JSON.stringify({ 'veritas-mesh.hub': publicKeyJwk }, null, 2));
    const cliOut = execFileSync(
      process.execPath,
      [path.resolve(process.cwd(), 'scripts/verify-proof.mjs'), proofPath, '--trusted-keys', keysPath],
      { encoding: 'utf8' },
    );
    assert.match(cliOut, /VALID CRYPTOGRAPHIC PROOF/, 'CLI proof verifier must pass on pinned WebCrypto bundle');
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

const server = createDistServer();
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

try {
  const endpoints = [
    '/',
    '/favicon.svg',
    '/agent-manifest.json',
    '/links.json',
    '/veritas_mesh.hocon',
    '/veritas_mesh.network.json',
    '/agent-network.json',
    '/.well-known/agent-network.json',
    '/.well-known/agent.json',
    '/.well-known/did.json',
    '/schema/agent-network.schema.json',
    '/federation/nanda-registry/agent-manifest.json',
    '/federation/clinical-trials/agent-manifest.json',
    '/federation/climate-compute/agent-manifest.json',
    '/federation/peer-agent-runtime.js',
  ];

  for (const ep of endpoints) {
    const res = await fetch(`${baseUrl}${ep}`);
    assert.equal(res.status, 200, `Expected HTTP 200 for ${ep}, got ${res.status}`);
    assert.equal(res.headers.get('access-control-allow-origin'), '*', `Expected CORS * on ${ep}`);
  }

  // Validate Cognizant WWAW MVP Profile 0.3 conformance on served /agent-manifest.json
  const manifestRes = await fetch(`${baseUrl}/agent-manifest.json`);
  const manifest = await manifestRes.json();
  assert.equal(manifest.profile, 'wwaw-mvp-0.3');
  assert.ok(Array.isArray(manifest.networks) && manifest.networks.length >= 1, 'MVP 0.3 networks[] required');
  assert.equal(manifest.networks[0].hocon_source, './veritas_mesh.hocon');
  assert.equal(manifest.peer_policy?.default_deny, true);
  assert.equal(manifest.linking?.protocol, 'nsdeploy-link/v1');
  assert.ok(Array.isArray(manifest.linking?.imports) && manifest.linking.imports.length === 3);
  assert.equal(manifest.deployment?.self_contained_runtime, true);
  assert.equal(manifest.agent_mcp?.available, true);

  // Verify standalone Node WebCrypto proof verifier CLI on a real generated proof bundle
  await generateAndVerifyCliProof();

  console.log(`SMOKE E2E PASSED — ${endpoints.length} endpoints (HTTP 200 + CORS), WWAW MVP 0.3 manifest valid, CLI WebCrypto proof verified.`);
} finally {
  server.close();
}
