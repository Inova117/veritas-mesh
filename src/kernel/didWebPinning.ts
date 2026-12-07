import { canonicalJson, computeJwkThumbprint, verifyString } from './crypto';

export interface ResolvedDidWebKey {
  did: string;
  origin: string;
  didDocumentUrl: string;
  keyId: string;
  publicKeyJwk: JsonWebKey;
  thumbprint: string;
}

export interface PeerSessionAttestation {
  did: string;
  peerId: string;
  sessionThumbprint: string;
  sessionPublicKeyJwk: JsonWebKey;
  issuedAt: string;
  expiresAt: string;
  rootKeyThumbprint: string;
  signature: string;
}

/**
 * Resolves and pins a remote origin's W3C `/.well-known/did.json` ECDSA P-256 verification key.
 * Prevents trusting self-asserted keys embedded only inside untrusted postMessage frames.
 */
export async function resolveDidWebDocument(
  originUrl: string,
  customFetch: typeof fetch = fetch,
): Promise<ResolvedDidWebKey | null> {
  try {
    const parsed = new URL(originUrl);
    const didDocumentUrl = `${parsed.origin}/.well-known/did.json`;
    const res = await customFetch(didDocumentUrl, { headers: { Accept: 'application/json' } });
    if (!res.ok) return null;

    const doc = (await res.json()) as {
      id?: string;
      verificationMethod?: Array<{ id?: string; publicKeyJwk?: JsonWebKey }>;
    };
    const vm = Array.isArray(doc.verificationMethod)
      ? doc.verificationMethod.find((m) => m.publicKeyJwk?.kty === 'EC' && m.publicKeyJwk?.crv === 'P-256')
      : undefined;
    if (!vm?.publicKeyJwk || typeof doc.id !== 'string') return null;

    const thumbprint = await computeJwkThumbprint(vm.publicKeyJwk);
    return {
      did: doc.id,
      origin: parsed.origin,
      didDocumentUrl,
      keyId: vm.id ?? `${doc.id}#key-1`,
      publicKeyJwk: vm.publicKeyJwk,
      thumbprint,
    };
  } catch {
    return null;
  }
}

/**
 * Verifies that a remote origin's `did:web` root key cryptographically attested the
 * sandboxed iframe's non-extractable session keypair.
 */
export async function verifyPeerSessionAttestation(params: {
  attestation: PeerSessionAttestation;
  pinnedRoot: ResolvedDidWebKey;
  expectedPeerId: string;
  expectedSessionThumbprint: string;
}): Promise<{ valid: boolean; reason?: string }> {
  const { attestation, pinnedRoot, expectedPeerId, expectedSessionThumbprint } = params;
  if (attestation.peerId !== expectedPeerId) {
    return { valid: false, reason: 'ATTESTATION_PEER_ID_MISMATCH' };
  }
  if (attestation.sessionThumbprint !== expectedSessionThumbprint) {
    return { valid: false, reason: 'ATTESTATION_SESSION_THUMBPRINT_MISMATCH' };
  }
  if (attestation.rootKeyThumbprint !== pinnedRoot.thumbprint) {
    return { valid: false, reason: 'ATTESTATION_ROOT_KEY_MISMATCH' };
  }
  const expMs = Date.parse(attestation.expiresAt);
  if (!Number.isFinite(expMs) || Date.now() > expMs) {
    return { valid: false, reason: 'ATTESTATION_EXPIRED' };
  }

  const computedSessionThumb = await computeJwkThumbprint(attestation.sessionPublicKeyJwk);
  if (computedSessionThumb !== expectedSessionThumbprint) {
    return { valid: false, reason: 'SESSION_JWK_THUMBPRINT_MISMATCH' };
  }

  const material = canonicalJson({
    did: attestation.did,
    peerId: attestation.peerId,
    sessionThumbprint: attestation.sessionThumbprint,
    sessionPublicKeyJwk: attestation.sessionPublicKeyJwk,
    issuedAt: attestation.issuedAt,
    expiresAt: attestation.expiresAt,
    rootKeyThumbprint: attestation.rootKeyThumbprint,
  });

  const sigOk = await verifyString(pinnedRoot.publicKeyJwk, material, attestation.signature);
  return sigOk ? { valid: true } : { valid: false, reason: 'ATTESTATION_SIGNATURE_INVALID' };
}
