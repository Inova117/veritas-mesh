import { BoundedLruMap } from '../boundedCache';
import type { PeerExecutionTransport, SignedEnvelope } from '../schema';

const encoder = new TextEncoder();

export interface NodeCryptoIdentity {
  nodeId: string;
  did: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
  thumbprint: string;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(b64: string): Uint8Array {
  const padded = b64.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomNonceHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function computeJwkThumbprint(publicKeyJwk: JsonWebKey): Promise<string> {
  const thumbprintInput = canonicalJson({
    crv: publicKeyJwk.crv,
    kty: publicKeyJwk.kty,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y,
  });
  return (await sha256Hex(thumbprintInput)).slice(0, 24);
}

export async function generateNodeIdentity(
  nodeId: string,
  did: string,
  options?: { extractablePrivateKey?: boolean },
): Promise<NodeCryptoIdentity> {
  const extractable = options?.extractablePrivateKey ?? false;
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    extractable,
    ['sign', 'verify'],
  );
  const publicKeyJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const thumbprint = await computeJwkThumbprint(publicKeyJwk);
  return { nodeId, did, privateKey: keyPair.privateKey, publicKey: keyPair.publicKey, publicKeyJwk, thumbprint };
}

export async function signString(privateKey: CryptoKey, message: string): Promise<string> {
  const sigBuffer = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    encoder.encode(message),
  );
  return bytesToBase64Url(new Uint8Array(sigBuffer));
}

export async function verifyString(publicKeyJwk: JsonWebKey, message: string, signatureB64: string): Promise<boolean> {
  try {
    const publicKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const sigBytes = base64UrlToBytes(signatureB64);
    const sigBuffer = sigBytes.buffer.slice(
      sigBytes.byteOffset,
      sigBytes.byteOffset + sigBytes.byteLength,
    ) as ArrayBuffer;
    return await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      sigBuffer,
      encoder.encode(message),
    );
  } catch {
    return false;
  }
}

export function buildEnvelopeSigningMaterial(envelope: {
  id: string;
  nonce: string;
  requestNonce?: string;
  method: string;
  timestamp: string;
  expiresAt: string;
  sourcePeer: string;
  sourceDid: string;
  targetPeer: string;
  capabilityUsed?: string;
  tainted?: boolean;
  payloadHash: string;
}): string {
  const base: Record<string, unknown> = {
    jsonrpc: '2.0',
    id: envelope.id,
    nonce: envelope.nonce,
    method: envelope.method,
    timestamp: envelope.timestamp,
    expiresAt: envelope.expiresAt,
    sourcePeer: envelope.sourcePeer,
    sourceDid: envelope.sourceDid,
    targetPeer: envelope.targetPeer,
    capabilityUsed: envelope.capabilityUsed ?? null,
    tainted: Boolean(envelope.tainted),
    payloadHash: envelope.payloadHash,
  };
  if (envelope.requestNonce !== undefined) {
    base.requestNonce = envelope.requestNonce;
  }
  return canonicalJson(base);
}

export async function createSignedEnvelope<T>(params: {
  identity: NodeCryptoIdentity;
  method: string;
  targetPeer: string;
  payload: T;
  requestNonce?: string;
  capabilityUsed?: string;
  tainted?: boolean;
  transport?: PeerExecutionTransport | 'host-kernel' | 'broadcast-channel';
  id?: string;
  ttlSeconds?: number;
  nowMs?: number;
}): Promise<SignedEnvelope<T>> {
  const now = params.nowMs ?? Date.now();
  const ttlMs = (params.ttlSeconds ?? 120) * 1000;
  const timestamp = new Date(now).toISOString();
  const expiresAt = new Date(now + ttlMs).toISOString();
  const id = params.id ?? `env_${globalThis.crypto.randomUUID().slice(0, 12)}`;
  const nonce = randomNonceHex(16);
  const payloadHash = await sha256Hex(canonicalJson(params.payload));

  const signingMaterial = buildEnvelopeSigningMaterial({
    id,
    nonce,
    requestNonce: params.requestNonce,
    method: params.method,
    timestamp,
    expiresAt,
    sourcePeer: params.identity.nodeId,
    sourceDid: params.identity.did,
    targetPeer: params.targetPeer,
    capabilityUsed: params.capabilityUsed,
    tainted: params.tainted,
    payloadHash,
  });

  const signature = await signString(params.identity.privateKey, signingMaterial);

  return {
    jsonrpc: '2.0',
    id,
    nonce,
    ...(params.requestNonce !== undefined ? { requestNonce: params.requestNonce } : {}),
    method: params.method,
    timestamp,
    expiresAt,
    sourcePeer: params.identity.nodeId,
    sourceDid: params.identity.did,
    targetPeer: params.targetPeer,
    capabilityUsed: params.capabilityUsed,
    tainted: params.tainted,
    transport: params.transport,
    payload: params.payload,
    payloadHash,
    signature,
    publicKeyThumbprint: params.identity.thumbprint,
    verified: true,
  };
}

export async function verifySignedEnvelope<T>(
  envelope: SignedEnvelope<T>,
  publicKeyJwk: JsonWebKey,
): Promise<{ valid: boolean; reason?: string }> {
  const expectedThumbprint = await computeJwkThumbprint(publicKeyJwk);
  if (envelope.publicKeyThumbprint !== expectedThumbprint) {
    return { valid: false, reason: 'JWK_THUMBPRINT_MISMATCH' };
  }
  const expectedPayloadHash = await sha256Hex(canonicalJson(envelope.payload));
  if (expectedPayloadHash !== envelope.payloadHash) {
    return { valid: false, reason: 'PAYLOAD_HASH_MISMATCH' };
  }
  const sigValid = await verifyString(publicKeyJwk, buildEnvelopeSigningMaterial(envelope), envelope.signature);
  return sigValid ? { valid: true } : { valid: false, reason: 'ECDSA_SIGNATURE_INVALID' };
}

export class ReplayGuard {
  private seenNonces: BoundedLruMap<string, number>;
  private maxClockSkewMs: number;

  constructor(maxClockSkewMs = 30_000, maxTrackedNonces = 2048) {
    this.maxClockSkewMs = maxClockSkewMs;
    this.seenNonces = new BoundedLruMap<string, number>(maxTrackedNonces);
  }

  validateAndRecord(
    envelope: Pick<SignedEnvelope, 'nonce' | 'timestamp' | 'expiresAt'>,
    nowMs = Date.now(),
  ): { ok: boolean; reason?: string } {
    if (!envelope.nonce || envelope.nonce.length < 16) return { ok: false, reason: 'MISSING_OR_WEAK_NONCE' };
    const tsMs = Date.parse(envelope.timestamp);
    const expMs = Date.parse(envelope.expiresAt);
    if (!Number.isFinite(tsMs) || !Number.isFinite(expMs)) return { ok: false, reason: 'INVALID_TIMESTAMP_FORMAT' };
    if (tsMs > nowMs + this.maxClockSkewMs) return { ok: false, reason: 'ENVELOPE_FUTURE_TIMESTAMP' };
    if (nowMs > expMs) return { ok: false, reason: 'ENVELOPE_EXPIRED' };

    for (const [n, exp] of this.seenNonces.entries()) {
      if (exp < nowMs) this.seenNonces.delete(n);
    }
    if (this.seenNonces.has(envelope.nonce)) return { ok: false, reason: 'REPLAY_NONCE_DETECTED' };

    this.seenNonces.set(envelope.nonce, expMs);
    return { ok: true };
  }

  clear(): void {
    this.seenNonces.clear();
  }
}
