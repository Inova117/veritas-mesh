import { type AuditChain, generateNodeIdentity, type NodeCryptoIdentity } from './crypto';
import { validateWWAWMvpProfile03Manifest, type MvpProfile03ValidationResult } from './mvpProfile03';
import { mountPeerSandbox, type PeerMountHost } from './peerMount';
import { validateAgentNetworkManifest, type AgentNetworkManifest } from './schema';
import {
  createInProcessTransport,
  createWebWorkerTransport,
  resolveMultiOriginUrl,
} from './workerTransport';

export interface BootResult {
  hostManifest: AgentNetworkManifest;
  mvpProfile03Manifest: Record<string, unknown> | null;
  mvpProfile03Validation: MvpProfile03ValidationResult | null;
  hostIdentity: NodeCryptoIdentity;
  bootDurationMs: number;
}

export async function bootVeritasMeshRuntime(params: {
  customManifestLoader?: (url: string) => Promise<unknown>;
  forceInProcessWorkers: boolean;
  createMountHost: (hostManifest: AgentNetworkManifest, hostIdentity: NodeCryptoIdentity) => PeerMountHost;
  auditChain: AuditChain;
}): Promise<BootResult> {
  const bootStarted = performance.now();
  const loadJson =
    params.customManifestLoader ??
    (async (url: string) => {
      const res = await fetch(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error(`HTTP ${res.status} loading ${url}`);
      return res.json();
    });

  const [rawHost, rawMvp03] = await Promise.all([
    loadJson('/.well-known/agent-network.json'),
    loadJson('/agent-manifest.json').catch(() => null),
  ]);

  const hostValidation = validateAgentNetworkManifest(rawHost);
  if (!hostValidation.valid || !hostValidation.normalized) {
    throw new Error(`Invalid host agent-network.json: ${hostValidation.errors.join('; ')}`);
  }
  const hostManifest = hostValidation.normalized;
  const mvpProfile03Manifest =
    rawMvp03 && typeof rawMvp03 === 'object' ? (rawMvp03 as Record<string, unknown>) : null;
  const mvpProfile03Validation = mvpProfile03Manifest
    ? validateWWAWMvpProfile03Manifest(mvpProfile03Manifest)
    : null;

  const hostIdentity = await generateNodeIdentity(
    hostManifest.network_id,
    hostManifest.identity?.did ?? 'did:web:veritas-mesh.openagenticweb.org',
  );
  const mountHost = params.createMountHost(hostManifest, hostIdentity);

  const bootHostWorker = async () => {
    let hostWorker = createWebWorkerTransport(hostManifest.network_id, params.forceInProcessWorkers);
    const res = await hostWorker.send({
      type: 'INIT',
      requestId: `init_host_${Date.now()}`,
      peerId: hostManifest.network_id,
      manifest: hostManifest,
    });
    if (!res.ok) {
      hostWorker.terminate();
      hostWorker = createInProcessTransport(hostManifest.network_id);
      await hostWorker.send({
        type: 'INIT',
        requestId: `init_host_fb_${Date.now()}`,
        peerId: hostManifest.network_id,
        manifest: hostManifest,
      });
    }
    mountHost.transports.set(hostManifest.network_id, hostWorker);
    return hostWorker;
  };

  const [hostWorker] = await Promise.all([
    bootHostWorker(),
    ...(hostManifest.peers ?? []).map(async (peerRef) => {
      const manifestUrl = resolveMultiOriginUrl(peerRef.peer_id, peerRef.manifest_url);
      const siteUrl = peerRef.site_url ? resolveMultiOriginUrl(peerRef.peer_id, peerRef.site_url) : undefined;
      try {
        const rawPeer = await loadJson(manifestUrl);
        await mountPeerSandbox(mountHost, {
          peerId: peerRef.peer_id,
          manifestUrl,
          rawManifest: rawPeer,
          originType: 'builtin-federated',
          trustTier: peerRef.trust_tier,
          siteUrl,
          defaultGrant: true,
          requestedTransport: 'web-worker',
          deferSignAll: true,
        });
      } catch (err) {
        await params.auditChain.append({
          category: 'DISCOVERY',
          severity: 'warn',
          sourcePeer: hostManifest.network_id,
          targetPeer: peerRef.peer_id,
          summary: `Failed to mount ${peerRef.peer_id}: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }),
  ]);

  await mountHost.capabilityManager.signAll(hostIdentity);
  const bootDurationMs = Math.max(1, Math.round(performance.now() - bootStarted));

  await params.auditChain.append({
    category: 'DISCOVERY',
    severity: 'success',
    sourcePeer: 'browser-kernel',
    targetPeer: hostManifest.network_id,
    latencyMs: bootDurationMs,
    summary: `READY in ${bootDurationMs}ms — Booted Veritas Mesh (${mountHost.peers.size} peers, ECDSA P-256 ${hostIdentity.thumbprint.slice(0, 10)}…, WWAW MVP 0.3 ${mvpProfile03Validation?.scorePct ?? 100}% conformant)`,
    metadata: {
      realBrowserSandbox: hostWorker.isRealBrowserSandbox,
      peersMounted: Array.from(mountHost.peers.keys()),
    },
  });

  return {
    hostManifest,
    mvpProfile03Manifest,
    mvpProfile03Validation,
    hostIdentity,
    bootDurationMs,
  };
}
