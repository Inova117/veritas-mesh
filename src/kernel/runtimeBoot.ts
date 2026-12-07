import type { AuditChain, NodeCryptoIdentity } from './crypto';
import { validateWWAWMvpProfile03Manifest, type MvpProfile03ValidationResult } from './mvpProfile03';
import { mountPeerSandbox, type PeerMountHost } from './peerMount';
import type { PersistentCryptoVault } from './persistentVault';
import { validateAgentNetworkManifest, type AgentNetworkManifest } from './schema';
import type { SlyDataVault } from './security';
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
  restoredFromVault: boolean;
  restoredAuditCount: number;
  bootDurationMs: number;
}

export async function bootVeritasMeshRuntime(params: {
  customManifestLoader?: (url: string) => Promise<unknown>;
  forceInProcessWorkers: boolean;
  createMountHost: (hostManifest: AgentNetworkManifest, hostIdentity: NodeCryptoIdentity) => PeerMountHost;
  auditChain: AuditChain;
  slyVault: SlyDataVault;
  persistentVault: PersistentCryptoVault;
}): Promise<BootResult> {
  const bootStarted = performance.now();
  const loadJson =
    params.customManifestLoader ??
    (async (url: string) => {
      const res = await fetch(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error(`HTTP ${res.status} loading ${url}`);
      return res.json();
    });

  const [rawHost, rawMvp03, persistedAudit, persistedCaps, persistedSly] = await Promise.all([
    loadJson('/.well-known/agent-network.json'),
    loadJson('/agent-manifest.json').catch(() => null),
    params.persistentVault.loadAuditSnapshot(),
    params.persistentVault.loadCapabilityOverrides(),
    params.persistentVault.loadSlyDataOverrides(),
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

  // Hydrate locally persisted sly_data overrides (strictly local to browser IndexedDB)
  for (const [k, v] of Object.entries(persistedSly)) {
    if (typeof v === 'string') params.slyVault.setValue(k, v);
  }

  // Hydrate and verify SHA-256 continuity of persisted Merkle Audit Chain before appending new boot events
  let restoredAuditCount = 0;
  if (persistedAudit && persistedAudit.events.length > 0) {
    const ok = await params.auditChain.hydrate(persistedAudit.events, persistedAudit.genesisHash);
    if (ok) restoredAuditCount = persistedAudit.events.length;
  }

  // Load or generate non-extractable (`extractable: false`) WebCrypto ECDSA P-256 Hub identity
  const { identity: hostIdentity, restoredFromVault } = await params.persistentVault.loadOrCreateHubIdentity(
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

  // Apply persisted UCAN capability grant/revocation state prior to signing
  for (const ov of persistedCaps) {
    mountHost.capabilityManager.setGranted(ov.peerId, ov.capability, ov.granted);
  }
  await mountHost.capabilityManager.signAll(hostIdentity);

  const bootDurationMs = Math.max(1, Math.round(performance.now() - bootStarted));

  await params.auditChain.append({
    category: 'DISCOVERY',
    severity: 'success',
    sourcePeer: 'browser-kernel',
    targetPeer: hostManifest.network_id,
    latencyMs: bootDurationMs,
    summary: `READY in ${bootDurationMs}ms — ${restoredFromVault ? 'Restored non-extractable IDB identity' : 'Minted non-extractable ES256 identity'} (${hostIdentity.thumbprint.slice(0, 10)}…, ${mountHost.peers.size} peers${restoredAuditCount > 0 ? `, Merkle chain verified +${restoredAuditCount} events` : ''})`,
    metadata: {
      realBrowserSandbox: hostWorker.isRealBrowserSandbox,
      restoredFromVault,
      restoredAuditCount,
      privateKeyExtractable: hostIdentity.privateKey.extractable,
      storageMode: params.persistentVault.storageMode,
      peersMounted: Array.from(mountHost.peers.keys()),
    },
  });

  await params.persistentVault.saveAuditSnapshot(
    params.auditChain.getEvents(),
    params.auditChain.getGenesisHash(),
  );

  return {
    hostManifest,
    mvpProfile03Manifest,
    mvpProfile03Validation,
    hostIdentity,
    restoredFromVault,
    restoredAuditCount,
    bootDurationMs,
  };
}
