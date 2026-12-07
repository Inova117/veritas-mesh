import {
  canonicalJson,
  computeBinaryMerkleRoot,
  computeJwkThumbprint,
  GENESIS_HASH,
  ReplayGuard,
  sha256Hex,
  signString,
  verifyAuditEventsList,
  verifySignedEnvelope,
  verifyString,
  type NodeCryptoIdentity,
} from './crypto';
import type {
  AuditEvent,
  DiscoveredPeer,
  MissionReport,
  ProofBundlePublicKey,
  ProofVerificationCheck,
  ProofVerificationReport,
  SignedEnvelope,
  VerifiableProofBundle,
} from './schema';

export function collectProofBundlePublicKeys(
  hostIdentity: NodeCryptoIdentity,
  peers: Iterable<DiscoveredPeer>,
): Record<string, ProofBundlePublicKey> {
  const publicKeys: Record<string, ProofBundlePublicKey> = {
    [hostIdentity.nodeId]: {
      peerId: hostIdentity.nodeId,
      did: hostIdentity.did,
      thumbprint: hostIdentity.thumbprint,
      publicKeyJwk: hostIdentity.publicKeyJwk,
      keyTrustStatus: 'hub-non-extractable',
    },
  };
  for (const peer of peers) {
    publicKeys[peer.peerId] = {
      peerId: peer.peerId,
      did: peer.did,
      thumbprint: peer.keyThumbprint,
      publicKeyJwk: peer.publicKeyJwk,
      keyTrustStatus: peer.keyTrustStatus ?? 'self-asserted-unpinned',
    };
  }
  return publicKeys;
}

export async function buildBundleSignatureMaterial(bundle: {
  proof_version: string;
  protocol: string;
  generated_at: string;
  host_did: string;
  mission: MissionReport;
  public_keys: Record<string, ProofBundlePublicKey>;
  envelopes: SignedEnvelope[];
  sly_data_attestation: VerifiableProofBundle['sly_data_attestation'];
  genesis_hash: string;
  head_hash: string;
  merkle_root: string;
}): Promise<string> {
  const [missionHash, envelopesHash, publicKeysHash, slyAttestationHash] = await Promise.all([
    sha256Hex(canonicalJson(bundle.mission)),
    sha256Hex(canonicalJson(bundle.envelopes)),
    sha256Hex(canonicalJson(bundle.public_keys)),
    sha256Hex(canonicalJson(bundle.sly_data_attestation)),
  ]);
  return canonicalJson({
    proof_version: bundle.proof_version,
    protocol: bundle.protocol,
    generated_at: bundle.generated_at,
    host_did: bundle.host_did,
    missionId: bundle.mission.missionId,
    missionHash,
    envelopesHash,
    publicKeysHash,
    slyAttestationHash,
    genesis_hash: bundle.genesis_hash,
    head_hash: bundle.head_hash,
    merkle_root: bundle.merkle_root,
    envelopes_count: bundle.envelopes.length,
  });
}

export async function buildVerifiableProofBundle(params: {
  hostDid: string;
  hostIdentity?: NodeCryptoIdentity | null;
  mission: MissionReport;
  publicKeys: Record<string, ProofBundlePublicKey>;
  auditEvents: AuditEvent[];
  protectedSlyHandles: string[];
}): Promise<VerifiableProofBundle> {
  const seenEnvelopeIds = new Set<string>();
  const envelopes: SignedEnvelope[] = [];
  for (const ev of params.auditEvents) {
    if (ev.envelope && !seenEnvelopeIds.has(ev.envelope.id)) {
      seenEnvelopeIds.add(ev.envelope.id);
      envelopes.push(ev.envelope);
    }
  }

  const genesisHash = params.auditEvents.length > 0 ? params.auditEvents[0].prevHash : GENESIS_HASH;
  const headHash =
    params.auditEvents.length > 0
      ? params.auditEvents[params.auditEvents.length - 1].eventHash
      : GENESIS_HASH;
  const merkleRoot = await computeBinaryMerkleRoot(params.auditEvents.map((e) => e.eventHash));

  const generatedAt = new Date().toISOString();
  const slyAttestation: VerifiableProofBundle['sly_data_attestation'] = {
    protected_handles: params.protectedSlyHandles,
    raw_secrets_excluded: true,
  };

  let hubBundleSignature: VerifiableProofBundle['hub_bundle_signature'];
  if (params.hostIdentity) {
    const material = await buildBundleSignatureMaterial({
      proof_version: '1.0.0',
      protocol: 'oaw-veritas-mesh-v2',
      generated_at: generatedAt,
      host_did: params.hostDid,
      mission: params.mission,
      public_keys: params.publicKeys,
      envelopes,
      sly_data_attestation: slyAttestation,
      genesis_hash: genesisHash,
      head_hash: headHash,
      merkle_root: merkleRoot,
    });
    const signedPayloadHash = await sha256Hex(material);
    const signature = await signString(params.hostIdentity.privateKey, material);
    hubBundleSignature = {
      signerPeer: params.hostIdentity.nodeId,
      thumbprint: params.hostIdentity.thumbprint,
      signedPayloadHash,
      signature,
    };
  }

  return {
    proof_version: '1.0.0',
    protocol: 'oaw-veritas-mesh-v2',
    generated_at: generatedAt,
    host_did: params.hostDid,
    mission: params.mission,
    public_keys: params.publicKeys,
    envelopes,
    audit_chain: {
      genesis_hash: genesisHash,
      head_hash: headHash,
      merkle_root: merkleRoot,
      events: params.auditEvents,
    },
    hub_bundle_signature: hubBundleSignature,
    sly_data_attestation: slyAttestation,
  };
}

export async function verifyProofBundle(
  bundle: VerifiableProofBundle,
  options?: {
    ignoreExpiryForArchivalProof?: boolean;
    /** Pinned/resolved external public keys (peerId -> JsonWebKey). REQUIRED to prevent circular self-signed forgery. */
    trustedPublicKeys?: Record<string, JsonWebKey>;
    /** Explicit opt-in ONLY for structural offline inspection when no external key store is available. */
    allowUnpinnedSelfContained?: boolean;
    /** Additional secret strings that MUST NOT appear anywhere in the exported bundle. */
    forbiddenSecrets?: string[];
  },
): Promise<ProofVerificationReport> {
  const checks: ProofVerificationCheck[] = [];
  const envelopesFailed: Array<{ id: string; sourcePeer: string; reason: string }> = [];

  // 1. Key Trust Anchor & JWK Thumbprint Verification (NEVER trust arbitrary unpinned keys silently!)
  const keyEntries = Object.values(bundle.public_keys ?? {});
  let jwkThumbprintsValid = keyEntries.length > 0;
  for (const keyEntry of keyEntries) {
    const computed = await computeJwkThumbprint(keyEntry.publicKeyJwk);
    if (computed !== keyEntry.thumbprint) jwkThumbprintsValid = false;
  }

  const trustedMap = options?.trustedPublicKeys;
  let trustAnchorValid = false;
  let trustAnchorDetails = '';

  if (trustedMap && Object.keys(trustedMap).length > 0) {
    const unpinnedSigners: string[] = [];
    for (const env of bundle.envelopes ?? []) {
      const pinnedJwk = trustedMap[env.sourcePeer];
      if (!pinnedJwk) {
        unpinnedSigners.push(`${env.sourcePeer} (NOT_PINNED)`);
        continue;
      }
      const pinnedThumb = await computeJwkThumbprint(pinnedJwk);
      if (pinnedThumb !== env.publicKeyThumbprint) {
        unpinnedSigners.push(`${env.sourcePeer} (KEY_MISMATCH)`);
      }
    }
    if (bundle.hub_bundle_signature) {
      const hubPinned = trustedMap[bundle.hub_bundle_signature.signerPeer];
      if (!hubPinned || (await computeJwkThumbprint(hubPinned)) !== bundle.hub_bundle_signature.thumbprint) {
        unpinnedSigners.push(`${bundle.hub_bundle_signature.signerPeer} (HUB_KEY_MISMATCH)`);
      }
    }
    trustAnchorValid = jwkThumbprintsValid && unpinnedSigners.length === 0;
    trustAnchorDetails = trustAnchorValid
      ? `Verified all signers against externally pinned/resolved DID public keys (${Object.keys(trustedMap).length} trusted keys).`
      : `UNTRUSTED_KEY_SOURCE: Forged or unpinned signer key(s) detected: ${unpinnedSigners.join(', ')}`;
  } else if (options?.allowUnpinnedSelfContained) {
    trustAnchorValid = jwkThumbprintsValid;
    trustAnchorDetails = jwkThumbprintsValid
      ? `Structural self-contained check only (${keyEntries.length} JWK thumbprints match; provide trustedPublicKeys for external identity pinning).`
      : 'One or more public JWK thumbprints do not match their key coordinates.';
  } else {
    trustAnchorValid = false;
    trustAnchorDetails =
      'UNVERIFIED_KEY_SOURCE: Bundle embeds self-supplied keys with no externally pinned/resolved trustedPublicKeys supplied. Refusing circular self-validation.';
  }

  checks.push({
    id: 'jwk_thumbprints',
    label: 'Pinned Public Key Trust Anchor & JWK Thumbprints',
    passed: trustAnchorValid,
    details: trustAnchorDetails,
  });

  // 2. Verify every signed JSON-RPC 2.0 envelope (preferring pinned trustedPublicKeys when available)
  let envelopesVerified = 0;
  const replayGuard = new ReplayGuard();
  let replayCheckValid = true;
  let replayFailureReason = '';

  for (const env of bundle.envelopes ?? []) {
    const pinnedJwk = trustedMap?.[env.sourcePeer];
    const verificationJwk = pinnedJwk ?? bundle.public_keys?.[env.sourcePeer]?.publicKeyJwk;
    if (!verificationJwk) {
      envelopesFailed.push({ id: env.id, sourcePeer: env.sourcePeer, reason: `UNKNOWN_SIGNER_PUBLIC_KEY (${env.sourcePeer})` });
      continue;
    }

    const res = await verifySignedEnvelope(env, verificationJwk);
    if (!res.valid) {
      envelopesFailed.push({ id: env.id, sourcePeer: env.sourcePeer, reason: res.reason ?? 'SIGNATURE_INVALID' });
    } else {
      envelopesVerified += 1;
    }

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
        ? `All ${envelopesVerified} JSON-RPC envelopes passed canonical payloadHash + ECDSA P-256 verification.`
        : `${envelopesFailed.length} envelope(s) FAILED verification: ${envelopesFailed.map((f) => `${f.id} (${f.reason})`).join(', ')}`,
  });

  checks.push({
    id: 'replay_nonces',
    label: 'Anti-Replay Nonce & Expiry Integrity',
    passed: replayCheckValid,
    details: replayCheckValid
      ? `All ${(bundle.envelopes ?? []).length} envelopes carry unique 128-bit cryptographic nonces within valid TTL.`
      : `Replay / TTL violation detected: ${replayFailureReason}`,
  });

  // 3. Verify Signed SHA-256 Hash Chain + MANDATORY Binary Merkle Root + MANDATORY Hub Bundle Signature
  const chainRes = await verifyAuditEventsList(
    bundle.audit_chain?.events ?? [],
    bundle.audit_chain?.genesis_hash ?? GENESIS_HASH,
  );
  const headMatches = chainRes.valid && chainRes.headHash === bundle.audit_chain?.head_hash;
  const declaredMerkleRoot =
    typeof bundle.audit_chain?.merkle_root === 'string' && bundle.audit_chain.merkle_root.length === 64
      ? bundle.audit_chain.merkle_root
      : null;
  const hasMerkleRoot = declaredMerkleRoot !== null;
  const merkleRootMatches = hasMerkleRoot && chainRes.merkleRoot === declaredMerkleRoot;

  let hubSigValid = false;
  let hubSigDetail = 'MISSING_HUB_BUNDLE_SIGNATURE: Proof bundle omits mandatory Hub ECDSA P-256 signature.';
  if (bundle.hub_bundle_signature?.signature && bundle.hub_bundle_signature?.signerPeer) {
    const hubJwk =
      trustedMap?.[bundle.hub_bundle_signature.signerPeer] ??
      (options?.allowUnpinnedSelfContained
        ? bundle.public_keys?.[bundle.hub_bundle_signature.signerPeer]?.publicKeyJwk
        : undefined);
    if (!hubJwk) {
      hubSigValid = false;
      hubSigDetail = 'UNTRUSTED_HUB_SIGNER: Missing externally pinned Hub public key for bundle signature.';
    } else if (declaredMerkleRoot) {
      const material = await buildBundleSignatureMaterial({
        proof_version: bundle.proof_version,
        protocol: bundle.protocol,
        generated_at: bundle.generated_at,
        host_did: bundle.host_did,
        mission: bundle.mission,
        public_keys: bundle.public_keys,
        envelopes: bundle.envelopes ?? [],
        sly_data_attestation: bundle.sly_data_attestation,
        genesis_hash: bundle.audit_chain.genesis_hash,
        head_hash: bundle.audit_chain.head_hash,
        merkle_root: declaredMerkleRoot,
      });
      const recomputedPayloadHash = await sha256Hex(material);
      const hashMatches = recomputedPayloadHash === bundle.hub_bundle_signature.signedPayloadHash;
      const sigOk = hashMatches && (await verifyString(hubJwk, material, bundle.hub_bundle_signature.signature));
      hubSigValid = sigOk;
      hubSigDetail = sigOk
        ? 'Hub ES256 signature verified over mission, envelopes, and binary Merkle root.'
        : 'HUB_BUNDLE_SIGNATURE_INVALID: Mission report, envelopes, or Merkle root tampered!';
    } else {
      hubSigDetail = 'MISSING_MERKLE_ROOT: Cannot verify Hub bundle signature without merkle_root.';
    }
  }

  const auditChainValid = headMatches && merkleRootMatches && hubSigValid;
  checks.push({
    id: 'merkle_audit_chain',
    label: 'Signed SHA-256 Hash Chain, Binary Merkle Root & Mission Integrity',
    passed: auditChainValid,
    details: auditChainValid
      ? `SHA-256 chain & binary Merkle root (${chainRes.merkleRoot.slice(0, 14)}…) verified across ${chainRes.checkedCount} events. ${hubSigDetail}`
      : chainRes.brokenAtSeq
        ? `TAMPER DETECTED at audit event #${chainRes.brokenAtSeq}! Hash chain broken.`
        : !hasMerkleRoot
          ? 'MISSING_MERKLE_ROOT: Proof bundle omits mandatory audit_chain.merkle_root.'
          : !merkleRootMatches
            ? 'Recomputed binary SHA-256 Merkle root does not match declared merkle_root.'
            : !hubSigValid
              ? hubSigDetail
              : 'Declared head_hash does not match recomputed chain tip.',
  });

  // 4. Verify sly_data boundary attestation
  const serializedBundle = JSON.stringify(bundle);
  const secretsToScan = ['OAW-CANARY-9F4B-77C1-DO-NOT-LEAK', ...(options?.forbiddenSecrets ?? [])].filter(Boolean);
  const leakedSecret = secretsToScan.find((s) => serializedBundle.includes(s));
  checks.push({
    id: 'sly_data_boundary',
    label: 'sly_data Zero-Leak Privacy Boundary',
    passed: !leakedSecret && Boolean(bundle.sly_data_attestation?.raw_secrets_excluded),
    details: !leakedSecret
      ? `Zero raw sly_data secrets present anywhere in proof bundle (${bundle.sly_data_attestation?.protected_handles?.length ?? 0} handles attested).`
      : 'CRITICAL: Raw sly_data secret detected inside proof bundle!',
  });

  return {
    valid: checks.every((c) => c.passed),
    checkedAt: new Date().toISOString(),
    checks,
    envelopesVerified,
    envelopesFailed,
    merkleChainValid: auditChainValid,
    merkleBrokenAtSeq: chainRes.brokenAtSeq,
    jwkThumbprintsValid: trustAnchorValid,
    replayCheckValid,
  };
}
