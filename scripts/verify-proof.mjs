#!/usr/bin/env node
/**
 * Independent Verifiable Execution Proof CLI for Veritas Mesh (.oaw-proof.json)
 * Zero third-party dependencies — uses native Node.js WebCrypto (crypto.subtle).
 *
 * Usage:
 *   node scripts/verify-proof.mjs <file.oaw-proof.json> --trusted-keys <pinned-keys.json>
 *   node scripts/verify-proof.mjs <file.oaw-proof.json> --allow-unpinned   (structural-only check)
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

async function computeBinaryMerkleRoot(leafHashes) {
  if (leafHashes.length === 0) return GENESIS_HASH;
  let layer = [...leafHashes];
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = layer[i + 1] ?? left;
      next.push(await sha256Hex(`${left}:${right}`));
    }
    layer = next;
  }
  return layer[0];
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
    console.error('Usage: node scripts/verify-proof.mjs <file.oaw-proof.json> [--trusted-keys <keys.json> | --allow-unpinned]');
    process.exit(2);
  }

  const trustedKeysIdx = process.argv.indexOf('--trusted-keys');
  const trustedKeysPath = trustedKeysIdx !== -1 ? process.argv[trustedKeysIdx + 1] : null;
  const allowUnpinned = process.argv.includes('--allow-unpinned');
  const trustedKeys = trustedKeysPath
    ? JSON.parse(readFileSync(resolve(process.cwd(), trustedKeysPath), 'utf8'))
    : null;

  const bundle = JSON.parse(readFileSync(resolve(process.cwd(), fileArg), 'utf8'));
  let allPassed = true;

  console.log(`\n=== Veritas Mesh Independent Proof Verifier (CLI) ===`);
  console.log(`File:      ${fileArg}`);
  console.log(`Protocol:  ${bundle.protocol} (v${bundle.proof_version})`);
  console.log(`Host DID:  ${bundle.host_did}`);
  console.log(`Mission:   ${bundle.mission?.missionId ?? 'unknown'}`);
  console.log(`Key Mode:  ${trustedKeys ? `PINNED (${Object.keys(trustedKeys).length} external keys)` : allowUnpinned ? 'UNPINNED (structural-only)' : 'STRICT (missing --trusted-keys)'}\n`);

  // 1. Verify Key Trust Anchor + JWK thumbprints
  const keys = Object.values(bundle.public_keys || {});
  let jwkOk = keys.length > 0;
  for (const k of keys) {
    const computed = await computeJwkThumbprint(k.publicKeyJwk);
    if (computed !== k.thumbprint) {
      jwkOk = false;
      console.error(`FAIL [JWK]: Thumbprint mismatch for ${k.peerId}`);
    }
  }
  if (trustedKeys) {
    for (const env of bundle.envelopes || []) {
      const pinned = trustedKeys[env.sourcePeer];
      if (!pinned) {
        jwkOk = false;
        console.error(`FAIL [TRUST_ANCHOR]: Signer "${env.sourcePeer}" not present in --trusted-keys`);
      } else if ((await computeJwkThumbprint(pinned)) !== env.publicKeyThumbprint) {
        jwkOk = false;
        console.error(`FAIL [TRUST_ANCHOR]: Signer "${env.sourcePeer}" key does not match pinned trusted key`);
      }
    }
  } else if (!allowUnpinned) {
    jwkOk = false;
    console.error('FAIL [UNVERIFIED_KEY_SOURCE]: No --trusted-keys provided. Refusing circular self-validation (pass --trusted-keys <file> or --allow-unpinned).');
  }
  console.log(`${jwkOk ? 'PASS' : 'FAIL'} [1/5] Pinned Key Trust Anchor & JWK Thumbprints (${keys.length} nodes)`);
  if (!jwkOk) allPassed = false;

  // 2. Verify ECDSA P-256 Envelopes + Replay Nonces
  const seenNonces = new Set();
  let envOk = (bundle.envelopes || []).length > 0;
  let verifiedCount = 0;
  for (const env of bundle.envelopes || []) {
    const verificationJwk = trustedKeys?.[env.sourcePeer] ?? bundle.public_keys?.[env.sourcePeer]?.publicKeyJwk;
    if (!verificationJwk) {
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

    const materialObj = {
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
    };
    if (env.requestNonce !== undefined) materialObj.requestNonce = env.requestNonce;

    const sigValid = await verifyEcdsa(verificationJwk, canonicalJson(materialObj), env.signature);
    if (!sigValid) {
      envOk = false;
      console.error(`FAIL [SIG]: Invalid ECDSA P-256 signature on ${env.id} (${env.sourcePeer})`);
    } else {
      verifiedCount += 1;
    }
  }
  console.log(`${envOk ? 'PASS' : 'FAIL'} [2/5] ECDSA P-256 Envelopes & Nonces (${verifiedCount}/${(bundle.envelopes || []).length})`);
  if (!envOk) allPassed = false;

  // 3. Verify Signed SHA-256 Hash Chain + Binary Merkle Root (ALL audit fields hashed!)
  const events = bundle.audit_chain?.events || [];
  let prev = bundle.audit_chain?.genesis_hash || GENESIS_HASH;
  let merkleOk = events.length > 0;
  const leafHashes = [];
  for (const ev of events) {
    if (ev.prevHash !== prev) {
      merkleOk = false;
      console.error(`FAIL [CHAIN]: Broken prevHash link at event #${ev.seq}`);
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
      latencyMs: ev.latencyMs ?? null,
      metadata: ev.metadata ?? null,
      envelopeId: ev.envelope?.id ?? null,
      envelopeSig: ev.envelope?.signature ?? null,
      prevHash: ev.prevHash,
    });
    const hash = await sha256Hex(preimage);
    if (hash !== ev.eventHash) {
      merkleOk = false;
      console.error(`FAIL [CHAIN]: Tampered event hash at seq #${ev.seq} (${ev.id})`);
      break;
    }
    prev = ev.eventHash;
    leafHashes.push(ev.eventHash);
  }
  const recomputedRoot = await computeBinaryMerkleRoot(leafHashes);
  if (merkleOk && prev !== bundle.audit_chain?.head_hash) {
    merkleOk = false;
    console.error('FAIL [CHAIN]: Declared head_hash does not match chain tip');
  }
  if (!bundle.audit_chain?.merkle_root || typeof bundle.audit_chain.merkle_root !== 'string') {
    merkleOk = false;
    console.error('FAIL [MERKLE]: Missing mandatory audit_chain.merkle_root');
  } else if (merkleOk && recomputedRoot !== bundle.audit_chain.merkle_root) {
    merkleOk = false;
    console.error('FAIL [MERKLE]: Declared binary merkle_root does not match recomputed root');
  }
  console.log(`${merkleOk ? 'PASS' : 'FAIL'} [3/5] SHA-256 Hash Chain & Binary Merkle Root (${events.length} events)`);
  if (!merkleOk) allPassed = false;

  // 4. Verify MANDATORY Hub Bundle Signature (commits mission + envelopes + merkle_root)
  let hubSigOk = false;
  if (!bundle.hub_bundle_signature?.signature || !bundle.hub_bundle_signature?.signerPeer) {
    console.error('FAIL [HUB_SIG]: Missing mandatory hub_bundle_signature');
  } else {
    const hubJwk =
      trustedKeys?.[bundle.hub_bundle_signature.signerPeer] ??
      (allowUnpinned ? bundle.public_keys?.[bundle.hub_bundle_signature.signerPeer]?.publicKeyJwk : undefined);
    if (!hubJwk) {
      console.error('FAIL [HUB_SIG]: Missing externally pinned Hub public key');
    } else {
      const [missionHash, envelopesHash, publicKeysHash, slyAttestationHash] = await Promise.all([
        sha256Hex(canonicalJson(bundle.mission)),
        sha256Hex(canonicalJson(bundle.envelopes || [])),
        sha256Hex(canonicalJson(bundle.public_keys || {})),
        sha256Hex(canonicalJson(bundle.sly_data_attestation || {})),
      ]);
      const material = canonicalJson({
        proof_version: bundle.proof_version,
        protocol: bundle.protocol,
        generated_at: bundle.generated_at,
        host_did: bundle.host_did,
        missionId: bundle.mission?.missionId,
        missionHash,
        envelopesHash,
        publicKeysHash,
        slyAttestationHash,
        genesis_hash: bundle.audit_chain?.genesis_hash,
        head_hash: bundle.audit_chain?.head_hash,
        merkle_root: bundle.audit_chain?.merkle_root,
        envelopes_count: (bundle.envelopes || []).length,
      });
      const recomputedPayloadHash = await sha256Hex(material);
      const hashOk = recomputedPayloadHash === bundle.hub_bundle_signature.signedPayloadHash;
      hubSigOk = hashOk && (await verifyEcdsa(hubJwk, material, bundle.hub_bundle_signature.signature));
      if (!hubSigOk) console.error('FAIL [HUB_SIG]: Hub ES256 bundle signature invalid (mission, envelopes, or Merkle root tampered)');
    }
  }
  console.log(`${hubSigOk ? 'PASS' : 'FAIL'} [4/5] Hub ECDSA P-256 Bundle Signature (Mission + Envelopes + Merkle)`);
  if (!hubSigOk) allPassed = false;

  // 5. sly_data Canary Boundary Check
  const canaryLeaked = JSON.stringify(bundle).includes('OAW-CANARY-9F4B-77C1-DO-NOT-LEAK');
  console.log(`${!canaryLeaked ? 'PASS' : 'FAIL'} [5/5] sly_data Zero-Leak Canary Boundary`);
  if (canaryLeaked) allPassed = false;

  console.log(`\nVERDICT: ${allPassed ? 'VALID CRYPTOGRAPHIC PROOF' : 'INVALID / TAMPERED PROOF'}\n`);
  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error('Verifier error:', err);
  process.exit(1);
});
