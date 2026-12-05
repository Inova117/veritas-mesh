import {
  DEFAULT_MULTI_ORIGIN_PEERS,
  probeCrossOriginPeerManifest,
  verifyCrossOriginProbeResponse,
} from './crossOriginIframeBridge';
import type { AuditChain, NodeCryptoIdentity } from './crypto';
import { computeInitialStructuralTrust } from './federationDiscovery';
import {
  validateAgentNetworkManifest,
  type CrossOriginSecurityProbeReport,
  type DiscoveredPeer,
  type PeerExecutionTransport,
} from './schema';
import type { CapabilityManager } from './security';
import {
  createInProcessTransport,
  createSandboxedIframeTransport,
  createWebWorkerTransport,
  type PeerTransport,
} from './workerTransport';

export interface PeerMountHost {
  hostId: string;
  hostIdentity: NodeCryptoIdentity | null;
  forceInProcessWorkers: boolean;
  transports: Map<string, PeerTransport>;
  peers: Map<string, DiscoveredPeer>;
  capabilityManager: CapabilityManager;
  auditChain: AuditChain;
}

export async function mountPeerSandbox(
  host: PeerMountHost,
  params: {
    peerId: string;
    manifestUrl: string;
    rawManifest: unknown;
    originType: DiscoveredPeer['originType'];
    trustTier: DiscoveredPeer['trustTier'];
    siteUrl?: string;
    defaultGrant?: boolean;
    requestedTransport?: PeerExecutionTransport;
    deferSignAll?: boolean;
  },
): Promise<DiscoveredPeer> {
  const baseVal = validateAgentNetworkManifest(params.rawManifest);
  const validation =
    params.originType === 'hocon-import'
      ? { ...baseVal, compatibilityMode: 'neuro-san-hocon' as const }
      : baseVal;
  if (!validation.valid || !validation.normalized) {
    throw new Error(`Schema validation failed: ${validation.errors.join(' | ')}`);
  }

  const manifest = validation.normalized;
  host.transports.get(params.peerId)?.terminate();

  let transport: PeerTransport;
  if (params.requestedTransport === 'iframe-sandbox' && params.siteUrl && !host.forceInProcessWorkers) {
    transport = await createSandboxedIframeTransport(params.peerId, params.siteUrl).catch(() =>
      createWebWorkerTransport(params.peerId, host.forceInProcessWorkers),
    );
  } else {
    transport = createWebWorkerTransport(params.peerId, host.forceInProcessWorkers);
  }

  let initRes = await transport.send({
    type: 'INIT',
    requestId: `init_${params.peerId}_${Date.now()}`,
    peerId: params.peerId,
    manifest,
  });

  if (!initRes.ok) {
    transport.terminate();
    transport = createInProcessTransport(params.peerId);
    initRes = await transport.send({
      type: 'INIT',
      requestId: `init_${params.peerId}_fb_${Date.now()}`,
      peerId: params.peerId,
      manifest,
    });
  }

  if (!initRes.ok || !initRes.publicKeyJwk || !initRes.thumbprint || !initRes.did || !initRes.workerId) {
    transport.terminate();
    throw new Error(initRes.error ?? `Sandbox init failed for ${params.peerId}`);
  }

  host.transports.set(params.peerId, transport);
  const declaredCaps = Array.from(
    new Set([
      ...(manifest.security?.allowed_capabilities ?? []),
      ...manifest.agents.flatMap((a) => a.capabilities),
      ...manifest.agents.flatMap((a) => (a.tools ?? []).map((t) => t.required_capability)),
    ]),
  );
  host.capabilityManager.registerPeerCapabilities(
    params.peerId,
    declaredCaps.length > 0 ? declaredCaps : [`${params.peerId}:invoke`],
    Boolean(params.defaultGrant),
  );
  if (!params.deferSignAll && host.hostIdentity) {
    await host.capabilityManager.signAll(host.hostIdentity);
  }

  const peer: DiscoveredPeer = {
    peerId: params.peerId,
    name: manifest.name,
    manifestUrl: params.manifestUrl,
    siteUrl: params.siteUrl,
    originType: params.originType,
    trustTier: params.trustTier,
    status: 'online',
    transport: transport.transport,
    workerActive: true,
    workerId: initRes.workerId,
    did: initRes.did,
    keyThumbprint: initRes.thumbprint,
    publicKeyJwk: initRes.publicKeyJwk,
    nandaTrustScore: computeInitialStructuralTrust(manifest, validation),
    manifest,
    validation,
    lastSeenAt: new Date().toISOString(),
    callCount: 0,
  };

  host.peers.set(params.peerId, peer);
  await host.auditChain.append({
    category: 'DISCOVERY',
    severity: 'info',
    sourcePeer: host.hostId,
    targetPeer: params.peerId,
    summary: `Mounted ${manifest.name} in ${transport.transport === 'iframe-sandbox' ? 'Sandboxed Iframe' : 'Zero-DOM Web Worker'} ${initRes.workerId} (JWK ${initRes.thumbprint.slice(0, 10)}…)`,
    metadata: { manifestUrl: params.manifestUrl, originType: params.originType, transport: transport.transport, trustTier: params.trustTier },
  });

  return peer;
}

export async function mountCrossOriginPeerCluster(
  host: PeerMountHost,
  originOverrides?: Record<string, string>,
): Promise<{ mounted: DiscoveredPeer[]; errors: string[] }> {
  const targets = { ...DEFAULT_MULTI_ORIGIN_PEERS, ...(originOverrides ?? {}) };
  const mounted: DiscoveredPeer[] = [];
  const errors: string[] = [];

  await Promise.all(
    Object.entries(targets).map(async ([peerId, originUrl]) => {
      try {
        const probed = await probeCrossOriginPeerManifest(originUrl, peerId);
        const peer = await mountPeerSandbox(host, {
          peerId,
          manifestUrl: probed.manifestUrl,
          rawManifest: probed.rawAgentNetwork,
          originType: 'external-url',
          trustTier: 'verified',
          siteUrl: probed.runtimeUrl,
          defaultGrant: true,
          requestedTransport: 'iframe-sandbox',
          deferSignAll: true,
        });
        mounted.push(peer);
      } catch (err) {
        const msg = `${peerId} (${originUrl}): ${err instanceof Error ? err.message : String(err)}`;
        errors.push(msg);
      }
    }),
  );

  if (host.hostIdentity && mounted.length > 0) {
    await host.capabilityManager.signAll(host.hostIdentity);
  }
  return { mounted, errors };
}

export async function runPeerSandboxSecurityProbe(
  host: PeerMountHost,
  peerId: string,
): Promise<CrossOriginSecurityProbeReport> {
  const peer = host.peers.get(peerId);
  const transport = host.transports.get(peerId);
  if (!peer || !transport) {
    throw new Error(`Peer "${peerId}" is not mounted.`);
  }

  const response = await transport.send({
    type: 'SECURITY_PROBE',
    requestId: `probe_${peerId}_${Date.now()}`,
    callerPeer: host.hostId,
  });

  const report = await verifyCrossOriginProbeResponse({
    peerId,
    response,
    publicKeyJwk: peer.publicKeyJwk,
    sandboxAttribute: transport.sandboxAttribute ?? (transport.transport === 'iframe-sandbox' ? 'allow-scripts' : 'web-worker'),
  });

  await host.auditChain.append({
    category: 'SECURITY_BLOCK',
    severity: report.allBlocked && report.signatureVerified ? 'success' : 'critical',
    sourcePeer: peerId,
    targetPeer: host.hostId,
    latencyMs: report.latencyMs,
    summary: `Cross-origin DOM/PHI isolation probe on ${peerId} (origin="${report.iframeOrigin}"): ${report.attempts.filter((a) => a.blocked).length}/${report.attempts.length} exfiltration vectors blocked by Blink/V8 SecurityError (ES256 sig ${report.signatureVerified ? 'VALID' : 'INVALID'}).`,
    envelope: response.envelope,
    metadata: {
      remoteHref: report.remoteHref,
      iframeOrigin: report.iframeOrigin,
      sandboxAttribute: report.sandboxAttribute,
      attempts: report.attempts,
    },
  });

  return report;
}
