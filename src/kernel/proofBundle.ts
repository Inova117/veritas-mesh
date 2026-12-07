import {
  computeJwkThumbprint,
  GENESIS_HASH,
  ReplayGuard,
  verifyAuditEventsList,
  verifySignedEnvelope,
} from './crypto';
import type {
  AuditEvent,
  MissionReport,
  ProofBundlePublicKey,
  ProofVerificationCheck,
  ProofVerificationReport,
  SignedEnvelope,
  VerifiableProofBundle,
} from './schema';

export function buildVerifiableProofBundle(params: {
  hostDid: string;
  mission: MissionReport;
  publicKeys: Record<string, ProofBundlePublicKey>;
  auditEvents: AuditEvent[];
  protectedSlyHandles: string[];
}): VerifiableProofBundle {
  const seenEnvelopeIds = new Set<string>();
  const envelopes: SignedEnvelope[] = [];
  for (const ev of params.auditEvents) {
    if (ev.envelope && !seenEnvelopeIds.has(ev.envelope.id)) {
      seenEnvelopeIds.add(ev.envelope.id);
      envelopes.push(ev.envelope);
    }
  }

  return {
    proof_version: '1.0.0',
    protocol: 'oaw-veritas-mesh-v2',
    generated_at: new Date().toISOString(),
    host_did: params.hostDid,
    mission: params.mission,
    public_keys: params.publicKeys,
    envelopes,
    audit_chain: {
      genesis_hash: params.auditEvents.length > 0 ? params.auditEvents[0].prevHash : GENESIS_HASH,
      head_hash:
        params.auditEvents.length > 0
          ? params.auditEvents[params.auditEvents.length - 1].eventHash
          : GENESIS_HASH,
      events: params.auditEvents,
    },
    sly_data_attestation: {
      protected_handles: params.protectedSlyHandles,
      raw_secrets_excluded: true,
    },
  };
}

export async function verifyProofBundle(
  bundle: VerifiableProofBundle,
  options?: { ignoreExpiryForArchivalProof?: boolean },
): Promise<ProofVerificationReport> {
  const checks: ProofVerificationCheck[] = [];
  const envelopesFailed: Array<{ id: string; sourcePeer: string; reason: string }> = [];

  // 1. Verify JWK thumbprints for all declared public keys
  let jwkThumbprintsValid = true;
  const keyEntries = Object.values(bundle.public_keys ?? {});
  for (const keyEntry of keyEntries) {
    const computed = await computeJwkThumbprint(keyEntry.publicKeyJwk);
    if (computed !== keyEntry.thumbprint) {
      jwkThumbprintsValid = false;
    }
  }
  checks.push({
    id: 'jwk_thumbprints',
    label: 'ECDSA P-256 Public JWK Thumbprints',
    passed: jwkThumbprintsValid && keyEntries.length > 0,
    details: jwkThumbprintsValid
      ? `Verified SHA-256 JWK thumbprints for ${keyEntries.length} cryptographic node identities.`
      : 'One or more public JWK thumbprints do not match their key coordinates!',
  });

  // 2. Verify every signed JSON-RPC 2.0 envelope (payloadHash + ECDSA P-256 signature)
  let envelopesVerified = 0;
  const replayGuard = new ReplayGuard();
  let replayCheckValid = true;
  let replayFailureReason = '';

  for (const env of bundle.envelopes ?? []) {
    const keyRecord = bundle.public_keys[env.sourcePeer];
    if (!keyRecord) {
      envelopesFailed.push({
        id: env.id,
        sourcePeer: env.sourcePeer,
        reason: `UNKNOWN_SIGNER_PUBLIC_KEY (${env.sourcePeer})`,
      });
      continue;
    }

    const res = await verifySignedEnvelope(env, keyRecord.publicKeyJwk);
    if (!res.valid) {
      envelopesFailed.push({
        id: env.id,
        sourcePeer: env.sourcePeer,
        reason: res.reason ?? 'SIGNATURE_INVALID',
      });
    } else {
      envelopesVerified += 1;
    }

    // Check nonce uniqueness (replay protection)
    const refNow = options?.ignoreExpiryForArchivalProof ? Date.parse(env.timestamp) + 1000 : Date.now();
    const replay = replayGuard.validateAndRecord(env, Number.isFinite(refNow) ? refNow : Date.now());
    if (!replay.ok) {
      replayCheckValid = false;
      replayFailureReason = `${env.id}: ${replay.reason}`;
    }
  }

  checks.push({
    id: 'ecdsa_envelopes',
    label: 'WebCrypto ECDSA P-256 Signed Envelopes',
    passed: envelopesFailed.length === 0 && envelopesVerified > 0,
    details:
      envelopesFailed.length === 0
        ? `All ${envelopesVerified} JSON-RPC envelopes passed canonical payloadHash + ECDSA P-256 signature checks.`
        : `${envelopesFailed.length} envelope(s) FAILED verification: ${envelopesFailed.map((f) => `${f.id} (${f.reason})`).join(', ')}`,
  });

  checks.push({
    id: 'replay_nonces',
    label: 'Anti-Replay Nonce & Expiry Integrity',
    passed: replayCheckValid,
    details: replayCheckValid
      ? `All ${bundle.envelopes.length} envelopes carry unique 128-bit cryptographic nonces within valid TTL.`
      : `Replay / TTL violation detected: ${replayFailureReason}`,
  });

  // 3. Verify SHA-256 Merkle Audit Chain from genesis to head
  const merkle = await verifyAuditEventsList(
    bundle.audit_chain?.events ?? [],
    bundle.audit_chain?.genesis_hash ?? GENESIS_HASH,
  );
  const headMatches = merkle.valid && merkle.headHash === bundle.audit_chain?.head_hash;

  checks.push({
    id: 'merkle_audit_chain',
    label: 'SHA-256 Merkle Audit Chain Continuity',
    passed: headMatches,
    details: headMatches
      ? `SHA-256 chain intact across all ${merkle.checkedCount} events (head ${merkle.headHash.slice(0, 16)}…).`
      : merkle.brokenAtSeq
        ? `TAMPER DETECTED at audit event #${merkle.brokenAtSeq}! Hash chain broken.`
        : 'Declared head_hash does not match recomputed Merkle chain tip.',
  });

  // 4. Verify sly_data boundary attestation (canary must never appear in exported bundle)
  const serializedBundle = JSON.stringify(bundle);
  const canaryLeaked = serializedBundle.includes('OAW-CANARY-9F4B-77C1-DO-NOT-LEAK');
  checks.push({
    id: 'sly_data_boundary',
    label: 'sly_data Zero-Leak Privacy Boundary',
    passed: !canaryLeaked && Boolean(bundle.sly_data_attestation?.raw_secrets_excluded),
    details: !canaryLeaked
      ? `Zero raw sly_data canary secrets present anywhere in proof bundle (${bundle.sly_data_attestation?.protected_handles?.length ?? 0} handles attested).`
      : 'CRITICAL: Raw sly_data canary secret detected inside proof bundle!',
  });

  const valid = checks.every((c) => c.passed);

  return {
    valid,
    checkedAt: new Date().toISOString(),
    checks,
    envelopesVerified,
    envelopesFailed,
    merkleChainValid: headMatches,
    merkleBrokenAtSeq: merkle.brokenAtSeq,
    jwkThumbprintsValid,
    replayCheckValid,
  };
}
