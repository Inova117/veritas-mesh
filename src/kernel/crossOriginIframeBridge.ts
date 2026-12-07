import { computeJwkThumbprint, verifySignedEnvelope } from './crypto';
import {
  resolveDidWebDocument,
  verifyPeerSessionAttestation,
  type PeerSessionAttestation,
} from './didWebPinning';
import type {
  CrossOriginProbeAttempt,
  CrossOriginSecurityProbeReport,
  PeerExecutionTransport,
} from './schema';
import type { WorkerRequest, WorkerResponse } from '../workers/workerCore';

export const DEFAULT_MULTI_ORIGIN_PEERS: Record<string, string> = {
  'clinical-trials': 'http://127.0.0.1:4601',
  'nanda-registry': 'http://127.0.0.1:4602',
  'climate-compute': 'http://127.0.0.1:4603',
};

export interface ProbedCrossOriginPeer {
  peerId: string;
  origin: string;
  manifestUrl: string;
  mvpManifestUrl: string;
  runtimeUrl: string;
  mvpManifest: Record<string, unknown> | null;
  rawAgentNetwork: unknown;
}

export interface CrossOriginIframeHandle {
  peerId: string;
  transport: PeerExecutionTransport;
  isRealBrowserSandbox: boolean;
  remoteOrigin: string;
  runtimeUrl: string;
  sandboxAttribute: string;
  didWebPinned?: { did: string; rootThumbprint: string; verified: boolean };
  getIframeWindow: () => Window | null;
  send: (req: WorkerRequest) => Promise<WorkerResponse>;
  terminate: () => void;
}

export function normalizeOriginUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!trimmed) throw new Error('Origin URL is required.');
  if (trimmed.startsWith('/')) return trimmed;
  const parsed = new URL(trimmed);
  return `${parsed.protocol}//${parsed.host}`;
}

export function resolvePeerRuntimeUrl(siteOrOriginUrl: string, peerId: string): string {
  const trimmed = siteOrOriginUrl.trim();
  if (trimmed.endsWith('.html') || trimmed.includes('.html?')) {
    return trimmed;
  }
  const base = trimmed.replace(/\/+$/, '');
  if (base.startsWith('http://') || base.startsWith('https://')) {
    const parsed = new URL(base);
    if (parsed.pathname === '' || parsed.pathname === '/') {
      return `${parsed.origin}/peer-runtime.html?peer=${encodeURIComponent(peerId)}`;
    }
    return `${base}/index.html`;
  }
  return `${base}/index.html`;
}

export async function probeCrossOriginPeerManifest(
  originUrl: string,
  expectedPeerId?: string,
  customFetch: typeof fetch = fetch,
): Promise<ProbedCrossOriginPeer> {
  const base = normalizeOriginUrl(originUrl);
  const mvpManifestUrl = `${base}/agent-manifest.json`;

  let mvpManifest: Record<string, unknown> | null = null;
  let resolvedNetworkPath = `${base}/agent-network.json`;

  try {
    const mvpRes = await customFetch(mvpManifestUrl, { headers: { Accept: 'application/json' } });
    if (mvpRes.ok) {
      const parsed = (await mvpRes.json()) as Record<string, unknown>;
      mvpManifest = parsed;
      const networks = Array.isArray(parsed.networks) ? (parsed.networks as Array<Record<string, unknown>>) : [];
      const defPath = networks[0]?.resolved_definition_url ?? networks[0]?.hocon;
      if (typeof defPath === 'string' && defPath.endsWith('.json')) {
        resolvedNetworkPath = new URL(defPath, `${base}/`).toString();
      }
    }
  } catch {
    // Fall back directly to /agent-network.json below
  }

  const netRes = await customFetch(resolvedNetworkPath, { headers: { Accept: 'application/json' } });
  if (!netRes.ok) {
    throw new Error(`Cross-origin manifest probe failed (${netRes.status}) at ${resolvedNetworkPath}`);
  }
  const rawAgentNetwork = (await netRes.json()) as Record<string, unknown>;

  const peerId =
    expectedPeerId ??
    (typeof rawAgentNetwork.network_id === 'string'
      ? rawAgentNetwork.network_id.replace(/[^a-zA-Z0-9._-]/g, '-')
      : `peer-${new URL(base).port || 'remote'}`);

  return {
    peerId,
    origin: base,
    manifestUrl: resolvedNetworkPath,
    mvpManifestUrl,
    runtimeUrl: resolvePeerRuntimeUrl(base, peerId),
    mvpManifest,
    rawAgentNetwork,
  };
}

/**
 * Mounts a real physical browser `<iframe sandbox="allow-scripts">` (NO `allow-same-origin`!)
 * pointing to a remote HTTP(S) origin and establishes a MessageChannel + WebCrypto ECDSA P-256 bridge.
 */
export async function createCrossOriginIframeBridge(params: {
  peerId: string;
  siteUrl: string;
  timeoutMs?: number;
}): Promise<CrossOriginIframeHandle> {
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    throw new Error('Cross-origin sandboxed iframes require a browser DOM environment.');
  }

  const runtimeUrl = resolvePeerRuntimeUrl(params.siteUrl, params.peerId);
  const remoteOrigin = runtimeUrl.startsWith('http') ? new URL(runtimeUrl).origin : window.location.origin;
  const sandboxAttribute = 'allow-scripts';

  const iframe = document.createElement('iframe');
  iframe.setAttribute('sandbox', sandboxAttribute);
  iframe.style.display = 'none';
  iframe.setAttribute('data-oaw-peer', params.peerId);
  iframe.setAttribute('data-oaw-origin', remoteOrigin);
  iframe.setAttribute('data-oaw-runtime', runtimeUrl);
  iframe.title = `Veritas Mesh Sandboxed Peer (${params.peerId})`;
  iframe.src = runtimeUrl;

  const readyTimeoutMs = params.timeoutMs ?? 5000;
  const pinnedDidRoot = runtimeUrl.startsWith('http') ? await resolveDidWebDocument(remoteOrigin) : null;
  let didWebPinned: { did: string; rootThumbprint: string; verified: boolean } | undefined;

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      window.removeEventListener('message', onReady);
      iframe.remove();
      reject(new Error(`Timed out booting cross-origin sandboxed iframe for ${params.peerId} (${runtimeUrl})`));
    }, readyTimeoutMs);

    const onReady = async (ev: MessageEvent) => {
      if (ev.source !== iframe.contentWindow) return;
      const d = ev.data as Record<string, unknown> | undefined;
      if (d?.type !== 'OAW_IFRAME_READY') return;
      if (d.peerId !== params.peerId && d.peerId !== 'remote-peer') return;

      // Verify claimed JWK thumbprint cryptographically on handshake
      if (d.publicKeyJwk && typeof d.thumbprint === 'string') {
        const computed = await computeJwkThumbprint(d.publicKeyJwk as JsonWebKey);
        if (computed !== d.thumbprint) {
          clearTimeout(timer);
          window.removeEventListener('message', onReady);
          iframe.remove();
          reject(new Error(`Remote iframe JWK thumbprint mismatch for ${params.peerId}`));
          return;
        }
      }

      // If remote origin publishes /.well-known/did.json, cryptographically verify the session attestation!
      if (pinnedDidRoot) {
        const attestation = d.sessionAttestation as PeerSessionAttestation | undefined;
        if (!attestation || typeof d.thumbprint !== 'string') {
          clearTimeout(timer);
          window.removeEventListener('message', onReady);
          iframe.remove();
          reject(new Error(`Remote origin ${remoteOrigin} publishes /.well-known/did.json but iframe omitted signed sessionAttestation.`));
          return;
        }
        const attCheck = await verifyPeerSessionAttestation({
          attestation,
          pinnedRoot: pinnedDidRoot,
          expectedPeerId: String(d.peerId),
          expectedSessionThumbprint: d.thumbprint,
        });
        if (!attCheck.valid) {
          clearTimeout(timer);
          window.removeEventListener('message', onReady);
          iframe.remove();
          reject(new Error(`did:web attestation FAILED for ${params.peerId}: ${attCheck.reason}`));
          return;
        }
        didWebPinned = { did: pinnedDidRoot.did, rootThumbprint: pinnedDidRoot.thumbprint, verified: true };
      }

      clearTimeout(timer);
      window.removeEventListener('message', onReady);
      resolve();
    };

    window.addEventListener('message', onReady);
    document.body.appendChild(iframe);
  });

  return {
    peerId: params.peerId,
    transport: 'iframe-sandbox',
    isRealBrowserSandbox: true,
    remoteOrigin,
    runtimeUrl,
    sandboxAttribute,
    didWebPinned,
    getIframeWindow: () => iframe.contentWindow,
    send: (req: WorkerRequest) =>
      new Promise<WorkerResponse>((resolve) => {
        const channel = new MessageChannel();
        const timer = setTimeout(() => {
          channel.port1.close();
          resolve({
            requestId: req.requestId,
            ok: false,
            type: 'ERROR',
            error: `Cross-origin sandboxed iframe RPC timeout for ${params.peerId} (${remoteOrigin})`,
          });
        }, 9000);

        channel.port1.onmessage = (ev: MessageEvent<WorkerResponse>) => {
          clearTimeout(timer);
          channel.port1.close();
          resolve(ev.data);
        };

        iframe.contentWindow?.postMessage(req, '*', [channel.port2]);
      }),
    terminate: () => {
      iframe.remove();
    },
  };
}

export async function verifyCrossOriginProbeResponse(params: {
  peerId: string;
  response: WorkerResponse;
  publicKeyJwk: JsonWebKey;
  sandboxAttribute: string;
}): Promise<CrossOriginSecurityProbeReport> {
  const { peerId, response, publicKeyJwk, sandboxAttribute } = params;
  if (!response.ok || !response.envelope) {
    throw new Error(response.error ?? `Security probe failed on ${peerId}`);
  }

  const verification = await verifySignedEnvelope(response.envelope, publicKeyJwk);
  const payload = response.envelope.payload;
  const attempts = Array.isArray(payload.attempts) ? (payload.attempts as CrossOriginProbeAttempt[]) : [];

  return {
    peerId,
    sandboxId: String(payload.sandboxId ?? response.workerId ?? 'unknown'),
    remoteHref: String(payload.remoteHref ?? ''),
    iframeOrigin: String(payload.iframeOrigin ?? 'unknown'),
    isSecureContext: Boolean(payload.isSecureContext),
    sandboxAttribute,
    allBlocked: Boolean(payload.allBlocked) && attempts.length > 0 && attempts.every((a) => a.blocked),
    signatureVerified: verification.valid,
    peerThumbprint: response.envelope.publicKeyThumbprint,
    envelopeId: response.envelope.id,
    latencyMs: response.latencyMs ?? 1,
    probedAt: new Date().toISOString(),
    attempts,
  };
}
