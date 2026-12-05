#!/usr/bin/env node
/**
 * Independent Verifiable Execution Proof CLI for Veritas Mesh (.oaw-proof.json)
 * Zero third-party dependencies — uses native Node.js WebCrypto (crypto.subtle).
 *
 * Usage:
 *   node scripts/verify-proof.mjs path/to/mission.oaw-proof.json
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const encoder = new TextEncoder();
const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function base64UrlToBytes(b64) {
  const padded = b64.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

async function sha256Hex(str) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(str));
  return bytesToHex(new Uint8Array(digest));
}

async function computeJwkThumbprint(jwk) {
  return (await sha256Hex(canonicalJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))).slice(0, 24);
}

async function verifyEcdsa(jwk, message, sigB64) {
  const key = await globalThis.crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const sigBytes = base64UrlToBytes(sigB64);
  return globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    sigBytes,
    encoder.encode(message),
  );
}

async function main() {
  const fileArg = process.argv[2];
  if (!fileArg) {
    console.error('Usage: node scripts/verify-proof.mjs <file.oaw-proof.json>');
    process.exit(2);
  }

  const bundle = JSON.parse(readFileSync(resolve(process.cwd(), fileArg), 'utf8'));
  let allPassed = true;

  console.log(`\n=== Veritas Mesh Independent Proof Verifier (CLI) ===`);
  console.log(`File:      ${fileArg}`);
  console.log(`Protocol:  ${bundle.protocol} (v${bundle.proof_version})`);
  console.log(`Host DID:  ${bundle.host_did}`);
  console.log(`Mission:   ${bundle.mission?.missionId ?? 'unknown'}\n`);

  // 1. Verify JWK thumbprints
  const keys = Object.values(bundle.public_keys || {});
  let jwkOk = keys.length > 0;
  for (const k of keys) {
    const computed = await computeJwkThumbprint(k.publicKeyJwk);
    if (computed !== k.thumbprint) {
      jwkOk = false;
      console.error(`FAIL [JWK]: Thumbprint mismatch for ${k.peerId}`);
    }
  }
  console.log(`${jwkOk ? 'PASS' : 'FAIL'} [1/4] Public JWK Thumbprints (${keys.length} nodes)`);
  if (!jwkOk) allPassed = false;

  // 2. Verify ECDSA P-256 Envelopes + Replay Nonces
  const seenNonces = new Set();
  let envOk = (bundle.envelopes || []).length > 0;
  let verifiedCount = 0;
  for (const env of bundle.envelopes || []) {
    const keyRec = bundle.public_keys?.[env.sourcePeer];
    if (!keyRec) {
      envOk = false;
      console.error(`FAIL [ENV]: Missing public key for ${env.sourcePeer} (${env.id})`);
      continue;
    }
    if (seenNonces.has(env.nonce)) {
      envOk = false;
      console.error(`FAIL [REPLAY]: Duplicate nonce detected in ${env.id}`);
    }
    seenNonces.add(env.nonce);

    const payloadHash = await sha256Hex(canonicalJson(env.payload));
    if (payloadHash !== env.payloadHash) {
      envOk = false;
      console.error(`FAIL [HASH]: Payload tampered in envelope ${env.id} (${env.sourcePeer})`);
      continue;
    }

    const material = canonicalJson({
      jsonrpc: '2.0',
      id: env.id,
      nonce: env.nonce,
      method: env.method,
      timestamp: env.timestamp,
      expiresAt: env.expiresAt,
      sourcePeer: env.sourcePeer,
      sourceDid: env.sourceDid,
      targetPeer: env.targetPeer,
      capabilityUsed: env.capabilityUsed ?? null,
      tainted: Boolean(env.tainted),
      payloadHash: env.payloadHash,
    });

    const sigValid = await verifyEcdsa(keyRec.publicKeyJwk, material, env.signature);
    if (!sigValid) {
      envOk = false;
      console.error(`FAIL [SIG]: Invalid ECDSA P-256 signature on ${env.id} (${env.sourcePeer})`);
    } else {
      verifiedCount += 1;
    }
  }
  console.log(`${envOk ? 'PASS' : 'FAIL'} [2/4] ECDSA P-256 Envelopes & Nonces (${verifiedCount}/${(bundle.envelopes || []).length})`);
  if (!envOk) allPassed = false;

  // 3. Verify SHA-256 Merkle Audit Chain
  const events = bundle.audit_chain?.events || [];
  let prev = bundle.audit_chain?.genesis_hash || GENESIS_HASH;
  let merkleOk = events.length > 0;
  for (const ev of events) {
    if (ev.prevHash !== prev) {
      merkleOk = false;
      console.error(`FAIL [MERKLE]: Broken prevHash link at event #${ev.seq}`);
      break;
    }
    const preimage = canonicalJson({
      seq: ev.seq,
      id: ev.id,
      timestamp: ev.timestamp,
      category: ev.category,
      severity: ev.severity,
      sourcePeer: ev.sourcePeer,
      targetPeer: ev.targetPeer,
      summary: ev.summary,
      capability: ev.capability ?? null,
      envelopeId: ev.envelope?.id ?? null,
      envelopeSig: ev.envelope?.signature ?? null,
      prevHash: ev.prevHash,
    });
    const hash = await sha256Hex(preimage);
    if (hash !== ev.eventHash) {
      merkleOk = false;
      console.error(`FAIL [MERKLE]: Tampered event hash at seq #${ev.seq} (${ev.id})`);
      break;
    }
    prev = ev.eventHash;
  }
  if (merkleOk && prev !== bundle.audit_chain?.head_hash) {
    merkleOk = false;
    console.error('FAIL [MERKLE]: Declared head_hash does not match chain tip');
  }
  console.log(`${merkleOk ? 'PASS' : 'FAIL'} [3/4] SHA-256 Merkle Audit Chain (${events.length} events)`);
  if (!merkleOk) allPassed = false;

  // 4. sly_data Canary Boundary Check
  const canaryLeaked = JSON.stringify(bundle).includes('OAW-CANARY-9F4B-77C1-DO-NOT-LEAK');
  console.log(`${!canaryLeaked ? 'PASS' : 'FAIL'} [4/4] sly_data Zero-Leak Canary Boundary`);
  if (canaryLeaked) allPassed = false;

  console.log(`\nVERDICT: ${allPassed ? 'VALID CRYPTOGRAPHIC PROOF' : 'INVALID / TAMPERED PROOF'}\n`);
  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error('Verifier error:', err);
  process.exit(1);
});
