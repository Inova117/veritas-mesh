import { describe, expect, it } from 'vitest';
import {
  AuditChain,
  canonicalJson,
  computeJwkThumbprint,
  createSignedEnvelope,
  generateNodeIdentity,
  ReplayGuard,
  verifySignedEnvelope,
} from '../src/kernel/crypto';

describe('WebCrypto ECDSA P-256 Envelopes, ReplayGuard & SHA-256 Merkle Audit Chain', () => {
  it('produces deterministic canonical JSON regardless of nested key order', () => {
    const a = canonicalJson({ z: [3, { b: 1, a: 2 }], a: { y: 1, x: 0 } });
    const b = canonicalJson({ a: { x: 0, y: 1 }, z: [3, { a: 2, b: 1 }] });
    expect(a).toBe(b);
  });

  it('computes deterministic SHA-256 JWK thumbprints matching node identity', async () => {
    const identity = await generateNodeIdentity('nanda-registry', 'did:web:nanda-registry.openagenticweb.org');
    const recomputed = await computeJwkThumbprint(identity.publicKeyJwk);
    expect(recomputed).toBe(identity.thumbprint);
    expect(identity.thumbprint).toHaveLength(24);
  });

  it('signs and verifies JSON-RPC envelopes with 128-bit nonces', async () => {
    const identity = await generateNodeIdentity('climate-ledger', 'did:web:climate-ledger.openagenticweb.org');
    const envelope = await createSignedEnvelope({
      identity,
      method: 'climate.estimate_route',
      targetPeer: 'veritas-mesh.hub',
      capabilityUsed: 'climate:estimate_route',
      tainted: true,
      payload: { route: 'Tokyo → Kyoto', total_travel_usd: 560, selected_co2_kg: 9.4 },
    });

    expect(envelope.nonce).toHaveLength(32);
    const check = await verifySignedEnvelope(envelope, identity.publicKeyJwk);
    expect(check.valid).toBe(true);
  });

  it('rejects tampered payloads with PAYLOAD_HASH_MISMATCH', async () => {
    const identity = await generateNodeIdentity('climate-ledger', 'did:web:climate-ledger.openagenticweb.org');
    const envelope = await createSignedEnvelope({
      identity,
      method: 'climate.estimate_route',
      targetPeer: 'veritas-mesh.hub',
      payload: { total_travel_usd: 560 },
    });

    const tampered = { ...envelope, payload: { total_travel_usd: 9999 } };
    const check = await verifySignedEnvelope(tampered, identity.publicKeyJwk);
    expect(check.valid).toBe(false);
    expect(check.reason).toBe('PAYLOAD_HASH_MISMATCH');
  });

  it('rejects forged signatures and wrong public keys', async () => {
    const idA = await generateNodeIdentity('peer-a', 'did:web:a.example');
    const idB = await generateNodeIdentity('peer-b', 'did:web:b.example');
    const envelope = await createSignedEnvelope({
      identity: idA,
      method: 'tool.run',
      targetPeer: 'veritas-mesh.hub',
      payload: { ok: true },
    });

    const wrongKey = await verifySignedEnvelope(envelope, idB.publicKeyJwk);
    expect(wrongKey.valid).toBe(false);
    expect(wrongKey.reason).toBe('JWK_THUMBPRINT_MISMATCH');

    const badSig = await verifySignedEnvelope(
      { ...envelope, signature: `${envelope.signature.slice(0, -4)}AAAA` },
      idA.publicKeyJwk,
    );
    expect(badSig.valid).toBe(false);
    expect(badSig.reason).toBe('ECDSA_SIGNATURE_INVALID');
  });

  it('blocks replay attacks when the same nonce is submitted twice', async () => {
    const guard = new ReplayGuard();
    const id = await generateNodeIdentity('peer-a', 'did:web:a.example');
    const env = await createSignedEnvelope({
      identity: id,
      method: 'ping',
      targetPeer: 'hub',
      payload: {},
    });

    expect(guard.validateAndRecord(env).ok).toBe(true);
    const replay = guard.validateAndRecord(env);
    expect(replay.ok).toBe(false);
    expect(replay.reason).toBe('REPLAY_NONCE_DETECTED');
  });

  it('blocks expired envelopes and future-skewed timestamps', async () => {
    const guard = new ReplayGuard(10_000);
    const id = await generateNodeIdentity('peer-a', 'did:web:a.example');

    const expiredEnv = await createSignedEnvelope({
      identity: id,
      method: 'ping',
      targetPeer: 'hub',
      payload: {},
      nowMs: Date.now() - 300_000,
      ttlSeconds: 60,
    });
    const expCheck = guard.validateAndRecord(expiredEnv);
    expect(expCheck.ok).toBe(false);
    expect(expCheck.reason).toBe('ENVELOPE_EXPIRED');

    const futureEnv = await createSignedEnvelope({
      identity: id,
      method: 'ping',
      targetPeer: 'hub',
      payload: {},
      nowMs: Date.now() + 120_000,
      ttlSeconds: 120,
    });
    const futureCheck = guard.validateAndRecord(futureEnv);
    expect(futureCheck.ok).toBe(false);
    expect(futureCheck.reason).toBe('ENVELOPE_FUTURE_TIMESTAMP');
  });

  it('blocks missing or weak nonces', () => {
    const guard = new ReplayGuard();
    const res = guard.validateAndRecord({
      nonce: 'short',
      timestamp: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(res.ok).toBe(false);
    expect(res.reason).toBe('MISSING_OR_WEAK_NONCE');
  });

  it('maintains verifiable SHA-256 Merkle audit chain and pinpoints mid-chain tampering', async () => {
    const chain = new AuditChain();
    for (let i = 1; i <= 4; i++) {
      await chain.append({
        category: 'RPC_CALL',
        severity: 'info',
        sourcePeer: 'hub',
        targetPeer: `peer-${i}`,
        summary: `Step ${i}`,
      });
    }

    const ok = await chain.verifyIntegrity();
    expect(ok.valid).toBe(true);
    expect(ok.checkedCount).toBe(4);

    const internal = (chain as unknown as { events: Array<{ summary: string }> }).events;
    internal[2].summary = 'Mutated event #3';
    const broken = await chain.verifyIntegrity();
    expect(broken.valid).toBe(false);
    expect(broken.brokenAtSeq).toBe(3);
  });
});
