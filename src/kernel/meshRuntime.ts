import { BoundedLruMap } from './boundedCache';
import { loadSessionByok, mergeByokConfig } from './byokState';
import { AuditChain, ReplayGuard, type NodeCryptoIdentity } from './crypto';
import { ExternalAgentBridge, type ExternalRpcRequest } from './externalBridge';
import { fetchExternalManifestOverCors, parseImportedHocon, parsePastedManifestJson } from './federationDiscovery';
import {
  invokePeerToolCore,
  runMissionCore,
  type ActivePacket,
  type MissionExecutorContext,
  type RunMissionInput,
} from './missionExecutor';
import type { MvpProfile03ValidationResult } from './mvpProfile03';
import { discoverMcpStreamableHttpServer } from './mcpClient';
import { mountCrossOriginPeerCluster, mountPeerSandbox, runPeerSandboxSecurityProbe } from './peerMount';
import { PersistentCryptoVault, type VaultStorageBackend } from './persistentVault';
import { buildVerifiableProofBundle, collectProofBundlePublicKeys } from './proofBundle';
import { DEFAULT_BYOK_CONFIG } from './providers';
import { bootVeritasMeshRuntime } from './runtimeBoot';
import type { HitlDecisionHandler, MeshSnapshot, SnapshotListener } from './runtimeTypes';
import type {
  AgentNetworkManifest,
  ByokConfig,
  CapabilityDecision,
  CrossOriginSecurityProbeReport,
  DiscoveredPeer,
  MissionReport,
  MissionStepResult,
  PeerExecutionTransport,
  PendingCapabilityRequest,
  SignedEnvelope,
  VerifiableProofBundle,
} from './schema';
import { CapabilityManager, SlyDataVault } from './security';
import type { PeerTransport } from './workerTransport';

export { MISSION_PRESETS, type MissionPreset } from './presets';
export type { MeshSnapshot } from './runtimeTypes';

const MAX_PEERS = 64;
const MAX_LISTENERS = 64;

export class VeritasMeshRuntime {
  private initialized = false;
  private bootPromise: Promise<void> | null = null;
  private lastManifestLoader?: (url: string) => Promise<unknown>;
  private bootDurationMs = 0;
  private restoredFromVault = false;
  private hostManifest: AgentNetworkManifest | null = null;
  private mvpProfile03Manifest: Record<string, unknown> | null = null;
  private mvpProfile03Validation: MvpProfile03ValidationResult | null = null;
  private hostIdentity: NodeCryptoIdentity | null = null;
  private transports = new BoundedLruMap<string, PeerTransport>(MAX_PEERS, (_k, t) => t.terminate());
  private peers = new BoundedLruMap<string, DiscoveredPeer>(MAX_PEERS);
  private capabilityManager = new CapabilityManager();
  private slyVault = new SlyDataVault();
  private persistentVault: PersistentCryptoVault;
  private auditChain: AuditChain;
  private replayGuard = new ReplayGuard();
  private byokConfig: ByokConfig = { ...DEFAULT_BYOK_CONFIG };
  private attackSimulation = false;
  private interactiveHitl = true;
  private preferredTransport: PeerExecutionTransport = 'web-worker';
  private pendingCapabilityRequest: PendingCapabilityRequest | null = null;
  private approvalQueue = new Map<string, { request: PendingCapabilityRequest; resolve: (decision: CapabilityDecision) => void }>();
  private customHitlHandler: HitlDecisionHandler | null = null;
  private lastMissionReport: MissionReport | null = null;
  private listeners = new Set<SnapshotListener>();
  private activePacket: ActivePacket | undefined = undefined;
  private forceInProcessWorkers: boolean;
  private bridge: ExternalAgentBridge;

  constructor(options?: {
    forceInProcessWorkers?: boolean;
    interactiveHitl?: boolean;
    hitlHandler?: HitlDecisionHandler;
    vaultBackend?: VaultStorageBackend;
  }) {
    this.forceInProcessWorkers = Boolean(options?.forceInProcessWorkers);
    this.interactiveHitl = options?.interactiveHitl ?? true;
    this.customHitlHandler = options?.hitlHandler ?? null;
    this.persistentVault = new PersistentCryptoVault(options?.vaultBackend);
    this.auditChain = new AuditChain({
      maxEvents: 500,
      onAppend: (events) => {
        void this.persistentVault.saveAuditSnapshot(events, this.auditChain.getGenesisHash());
      },
    });
    this.bridge = new ExternalAgentBridge({
      getHostIdentity: () => this.hostIdentity,
      getHostManifest: () => this.hostManifest,
      getMvp03Manifest: () => this.mvpProfile03Manifest,
      getPeersCount: () => this.peers.size,
      listCapabilities: () => this.capabilityManager.listAll(),
      verifyAuditChain: () => this.verifyAuditChainIntegrity(),
      runMission: (input) => this.runMission(input),
      exportProofBundle: () => this.exportProofBundle(),
      connectCrossOriginPeers: (origins) => this.connectCrossOriginPeers(origins),
      runIframeSecurityProbe: (peerId) => this.runIframeSecurityProbe(peerId),
      resetCryptographicSession: () => this.resetCryptographicSession(),
      isMountedPeerWindow: (source) => {
        if (!source) return false;
        for (const t of this.transports.values()) {
          if (t.getIframeWindow?.() === source) return true;
        }
        return false;
      },
      getSnapshot: () => this.getSnapshot(),
      auditChain: this.auditChain,
      slyVault: this.slyVault,
      emit: () => this.emit(),
    });
  }

  subscribe(listener: SnapshotListener): () => void {
    if (this.listeners.size >= MAX_LISTENERS) {
      const oldest = this.listeners.values().next().value;
      if (oldest) this.listeners.delete(oldest);
    }
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => this.listeners.delete(listener);
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const listener of this.listeners) listener(snap);
  }

  private getMountHost(hostManifest = this.hostManifest, hostIdentity = this.hostIdentity) {
    return {
      hostId: hostManifest?.network_id ?? 'veritas-mesh.hub',
      hostIdentity,
      forceInProcessWorkers: this.forceInProcessWorkers,
      transports: this.transports,
      peers: this.peers,
      capabilityManager: this.capabilityManager,
      auditChain: this.auditChain,
    };
  }

  getSnapshot(): MeshSnapshot {
    const realWebWorkersCount = Array.from(this.transports.values()).filter((w) => w.isRealBrowserSandbox).length;
    return {
      initialized: this.initialized,
      bootDurationMs: this.bootDurationMs,
      hostManifest: this.hostManifest,
      mvpProfile03Manifest: this.mvpProfile03Manifest,
      mvpProfile03Validation: this.mvpProfile03Validation,
      hostDid: this.hostIdentity?.did ?? 'initializing...',
      hostThumbprint: this.hostIdentity?.thumbprint ?? '...',
      hostKeyExtractable: this.hostIdentity ? this.hostIdentity.privateKey.extractable : false,
      vaultStorageMode: this.persistentVault.storageMode,
      restoredFromVault: this.restoredFromVault,
      realWebWorkersCount,
      preferredTransport: this.preferredTransport,
      peers: Array.from(this.peers.values()),
      capabilities: this.capabilityManager.listAll(),
      slyData: this.slyVault.listEntries(),
      auditEvents: this.auditChain.getEvents(),
      auditHeadHash: this.auditChain.getHeadHash(),
      byok: { ...this.byokConfig },
      attackSimulation: this.attackSimulation,
      interactiveHitl: this.interactiveHitl,
      pendingCapabilityRequest: this.pendingCapabilityRequest,
      lastMissionReport: this.lastMissionReport,
      externalBridgeReady: this.bridge.ready,
      webmcpRegistered: this.bridge.webmcpRegistered,
      activePacket: this.activePacket,
    };
  }

  async boot(customManifestLoader?: (url: string) => Promise<unknown>): Promise<void> {
    if (this.initialized) return;
    if (this.bootPromise) return this.bootPromise;
    this.lastManifestLoader = customManifestLoader;
    this.bootPromise = bootVeritasMeshRuntime({
      customManifestLoader,
      forceInProcessWorkers: this.forceInProcessWorkers,
      createMountHost: (manifest, identity) => this.getMountHost(manifest, identity),
      auditChain: this.auditChain,
      slyVault: this.slyVault,
      persistentVault: this.persistentVault,
    })
      .then((res) => {
        this.hostManifest = res.hostManifest;
        this.mvpProfile03Manifest = res.mvpProfile03Manifest;
        this.mvpProfile03Validation = res.mvpProfile03Validation;
        this.hostIdentity = res.hostIdentity;
        this.restoredFromVault = res.restoredFromVault;
        this.bootDurationMs = res.bootDurationMs;
        this.bridge.attach();
        this.initialized = true;
        this.emit();
      })
      .catch((err) => {
        this.bootPromise = null;
        throw err;
      });
    return this.bootPromise;
  }

  async resetCryptographicSession(): Promise<void> {
    for (const transport of this.transports.values()) transport.terminate();
    this.transports.clear(); this.peers.clear(); this.auditChain.clear(); this.replayGuard.clear();
    this.capabilityManager = new CapabilityManager(); this.slyVault = new SlyDataVault();
    this.hostIdentity = null; this.lastMissionReport = null; this.restoredFromVault = false;
    this.initialized = false; this.bootPromise = null;
    await this.persistentVault.resetAll();
    this.emit();
    await this.boot(this.lastManifestLoader);
  }

  async setPreferredTransport(transport: PeerExecutionTransport): Promise<void> {
    this.preferredTransport = transport;
    const tasks = Array.from(this.peers.values()).filter((p) => Boolean(p.siteUrl)).map((p) =>
      mountPeerSandbox(this.getMountHost(), {
        peerId: p.peerId, manifestUrl: p.manifestUrl, rawManifest: p.manifest,
        originType: p.originType, trustTier: p.trustTier, siteUrl: p.siteUrl,
        defaultGrant: true, requestedTransport: transport, deferSignAll: true,
      }),
    );
    await Promise.all(tasks);
    if (this.hostIdentity) await this.capabilityManager.signAll(this.hostIdentity);
    this.emit();
  }

  async connectCrossOriginPeers(originOverrides?: Record<string, string>) {
    const result = await mountCrossOriginPeerCluster(this.getMountHost(), originOverrides);
    if (result.mounted.length > 0) this.preferredTransport = 'iframe-sandbox';
    this.emit();
    return result;
  }

  async runIframeSecurityProbe(peerId?: string): Promise<CrossOriginSecurityProbeReport> {
    const targetId = peerId ?? this.peers.keys().next().value;
    if (!targetId) throw new Error('No federated peers mounted.');
    const report = await runPeerSandboxSecurityProbe(this.getMountHost(), targetId);
    this.emit();
    return report;
  }

  async discoverExternalUrl(rawUrl: string): Promise<DiscoveredPeer> {
    const hostId = this.hostManifest?.network_id ?? 'veritas-mesh.hub';
    const capCheck = this.capabilityManager.checkAndConsume(hostId, 'federation:discover_external');
    if (!capCheck.allowed) {
      await this.auditChain.append({ category: 'CAPABILITY_CHECK', severity: 'critical', sourcePeer: hostId, targetPeer: rawUrl, capability: 'federation:discover_external', summary: capCheck.reason ?? 'Blocked.' });
      this.emit();
      throw new Error(capCheck.reason);
    }
    const found = await fetchExternalManifestOverCors(rawUrl);
    const peer = await mountPeerSandbox(this.getMountHost(), {
      peerId: found.peerId, manifestUrl: found.manifestUrl, rawManifest: found.rawManifest,
      originType: 'external-url', trustTier: 'untrusted', siteUrl: found.siteUrl,
      defaultGrant: false, requestedTransport: this.preferredTransport,
    });
    this.emit();
    return peer;
  }

  async importPastedManifest(jsonText: string, defaultGrant = false): Promise<DiscoveredPeer> {
    const { peerId, parsed } = parsePastedManifestJson(jsonText);
    const peer = await mountPeerSandbox(this.getMountHost(), {
      peerId, manifestUrl: `inline://${peerId}/agent-network.json`, rawManifest: parsed,
      originType: 'pasted-manifest', trustTier: 'community', defaultGrant,
    });
    this.emit();
    return peer;
  }

  async importNeuroSanHocon(hoconText: string, defaultGrant = false): Promise<DiscoveredPeer> {
    const { peerId, manifest } = parseImportedHocon(hoconText);
    const peer = await mountPeerSandbox(this.getMountHost(), {
      peerId, manifestUrl: `hocon://${peerId}.hocon`, rawManifest: manifest,
      originType: 'hocon-import', trustTier: 'community', defaultGrant,
    });
    this.emit();
    return peer;
  }

  resolvePendingCapabilityRequest(decision: CapabilityDecision, requestId?: string): void {
    const targetId = requestId ?? this.pendingCapabilityRequest?.requestId ?? this.approvalQueue.keys().next().value;
    if (!targetId) return;
    const entry = this.approvalQueue.get(targetId);
    if (!entry) return;
    this.approvalQueue.delete(targetId);
    const nextEntry = this.approvalQueue.values().next().value;
    this.pendingCapabilityRequest = nextEntry?.request ?? null;
    this.emit();
    entry.resolve(decision);
  }

  private buildExecutorContext(): MissionExecutorContext {
    if (!this.hostIdentity) throw new Error('Veritas Mesh runtime is not initialized.');
    return {
      hostId: this.hostManifest?.network_id ?? 'veritas-mesh.hub',
      hostIdentity: this.hostIdentity,
      peers: this.peers, transports: this.transports, capabilityManager: this.capabilityManager,
      slyVault: this.slyVault, auditChain: this.auditChain, replayGuard: this.replayGuard,
      bridge: this.bridge, byok: this.byokConfig, interactiveHitl: this.interactiveHitl,
      attackSimulation: this.attackSimulation,
      setActivePacket: (p) => { this.activePacket = p; this.emit(); },
      requestCapabilityApproval: async (req) => {
        await this.auditChain.append({ category: 'CAPABILITY_ESCALATION', severity: 'warn', sourcePeer: req.peerId, targetPeer: 'human-operator', capability: req.capability, summary: `PAUSED: ${req.peerName} requested "${req.capability}" for ${req.toolName}.`, metadata: { argsPreview: req.argsPreview } });
        if (this.customHitlHandler) return this.customHitlHandler(req);
        return new Promise<CapabilityDecision>((resolve) => {
          this.approvalQueue.set(req.requestId, { request: req, resolve });
          if (!this.pendingCapabilityRequest) this.pendingCapabilityRequest = req;
          this.emit();
        });
      },
      emit: () => this.emit(),
    };
  }

  async invokePeerTool(params: { stepId?: string; peerId: string; toolName: string; capability: string; args: Record<string, unknown>; simulateAttack?: boolean; allowHitlEscalation?: boolean }): Promise<{ step: MissionStepResult; envelope?: SignedEnvelope<Record<string, unknown>> }> {
    return invokePeerToolCore(this.buildExecutorContext(), params);
  }

  async runMission(input: RunMissionInput): Promise<MissionReport> {
    if (!this.initialized) await this.boot();
    const report = await runMissionCore(this.buildExecutorContext(), input);
    this.lastMissionReport = report;
    this.emit();
    return report;
  }

  async discoverMcpServer(endpointUrl: string, defaultGrant = false): Promise<DiscoveredPeer> {
    const discovered = await discoverMcpStreamableHttpServer(endpointUrl);
    const peer = await mountPeerSandbox(this.getMountHost(), {
      peerId: discovered.peerId, manifestUrl: endpointUrl, rawManifest: discovered.manifest,
      originType: 'mcp-streamable-http', trustTier: 'untrusted', defaultGrant,
    });
    this.emit();
    return peer;
  }

  getPinnedPublicKeys(options?: { includeDegradedTestKeys?: boolean }): Record<string, JsonWebKey> {
    const map: Record<string, JsonWebKey> = {};
    if (this.hostIdentity) map[this.hostIdentity.nodeId] = this.hostIdentity.publicKeyJwk;
    for (const peer of this.peers.values()) {
      if (peer.keyTrustStatus === 'did-web-pinned' || peer.keyTrustStatus === 'hub-spawned-worker') {
        map[peer.peerId] = peer.publicKeyJwk;
      } else if (options?.includeDegradedTestKeys && peer.keyTrustStatus === 'degraded-in-process') {
        map[peer.peerId] = peer.publicKeyJwk;
      }
    }
    return map;
  }

  getExternalBridge(): ExternalAgentBridge { return this.bridge; }

  async exportProofBundle(mission?: MissionReport): Promise<VerifiableProofBundle> {
    const targetMission = mission ?? this.lastMissionReport;
    if (!targetMission || !this.hostIdentity) throw new Error('Run a federated mission first before exporting a proof bundle.');
    return buildVerifiableProofBundle({
      hostDid: this.hostIdentity.did,
      hostIdentity: this.hostIdentity,
      mission: targetMission,
      publicKeys: collectProofBundlePublicKeys(this.hostIdentity, this.peers.values()),
      auditEvents: this.auditChain.getEvents(),
      protectedSlyHandles: this.slyVault.listEntries().map((e) => e.handle),
    });
  }

  setByokConfig(next: Partial<ByokConfig>): void { this.byokConfig = mergeByokConfig(this.byokConfig, next); this.emit(); }
  restoreSessionByok(): void { const saved = loadSessionByok(); if (saved) this.byokConfig = saved; }
  setAttackSimulation(enabled: boolean): void { this.attackSimulation = enabled; this.emit(); }
  setInteractiveHitl(enabled: boolean): void { this.interactiveHitl = enabled; this.emit(); }

  async toggleCapability(peerId: string, capability: string, granted: boolean): Promise<void> {
    this.capabilityManager.setGranted(peerId, capability, granted);
    if (this.hostIdentity) await this.capabilityManager.signAll(this.hostIdentity);
    await this.persistentVault.saveCapabilityOverrides(this.capabilityManager.listAll());
    await this.auditChain.append({ category: 'CAPABILITY_CHECK', severity: granted ? 'info' : 'warn', sourcePeer: 'human-operator', targetPeer: peerId, capability, summary: `User ${granted ? 'GRANTED' : 'REVOKED'} "${capability}" on ${peerId}.` });
    this.emit();
  }

  async updateSlyData(key: string, value: string): Promise<void> {
    this.slyVault.setValue(key, value);
    await this.persistentVault.saveSlyDataOverrides(this.slyVault.listEntries());
    await this.auditChain.append({ category: 'SLY_DATA_GUARD', severity: 'info', sourcePeer: 'human-operator', targetPeer: 'sly_data_vault', summary: `Updated local "$sly:${key}" (value never logged).` });
    this.emit();
  }

  verifyAuditChainIntegrity() { return this.auditChain.verifyIntegrity(); }
  handleExternalJsonRpc(request: ExternalRpcRequest) { return this.bridge.handleJsonRpc(request); }

  dispose(): void {
    for (const transport of this.transports.values()) transport.terminate();
    this.transports.clear();
    this.bridge.dispose();
    this.listeners.clear();
  }

  destroy(): void { this.dispose(); }
}

export const meshRuntime = new VeritasMeshRuntime();
