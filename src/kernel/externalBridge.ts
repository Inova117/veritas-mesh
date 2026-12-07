import { auditExternalWwawOrigin, type WwawConformanceScorecard } from './wwawConformance';
import { createSignedEnvelope, type AuditChain, type NodeCryptoIdentity } from './crypto';
import type {
  AgentNetworkManifest,
  CapabilityGrant,
  CrossOriginSecurityProbeReport,
  DiscoveredPeer,
  MissionReport,
  VerifiableProofBundle,
} from './schema';
import { scanForPromptInjection, type SlyDataVault } from './security';

export interface ExternalRpcRequest {
  jsonrpc?: string;
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
  origin?: string;
}

export interface ExternalBridgeHost {
  getHostIdentity: () => NodeCryptoIdentity | null;
  getHostManifest: () => AgentNetworkManifest | null;
  getMvp03Manifest: () => Record<string, unknown> | null;
  getPeersCount: () => number;
  listCapabilities: () => CapabilityGrant[];
  verifyAuditChain: () => Promise<{ valid: boolean; checkedCount: number; brokenAtSeq?: number; headHash: string }>;
  runMission: (input: { goal: string; simulateAttack?: boolean }) => Promise<MissionReport>;
  exportProofBundle: () => VerifiableProofBundle;
  connectCrossOriginPeers?: (
    origins?: Record<string, string>,
  ) => Promise<{ mounted: DiscoveredPeer[]; errors: string[] }>;
  runIframeSecurityProbe?: (peerId?: string) => Promise<CrossOriginSecurityProbeReport>;
  resetCryptographicSession?: () => Promise<void>;
  getSnapshot: () => unknown;
  auditChain: AuditChain;
  slyVault: SlyDataVault;
  emit: () => void;
}

export class ExternalAgentBridge {
  private broadcastChannel: BroadcastChannel | null = null;
  private messageListener: ((event: MessageEvent) => void) | null = null;
  public ready = false;
  public webmcpRegistered = false;

  constructor(private host: ExternalBridgeHost) {}

  async handleJsonRpc(request: ExternalRpcRequest): Promise<Record<string, unknown>> {
    const reqId = request.id ?? `ext_${Date.now()}`;
    const caller = request.origin ?? 'external-agent';
    const hostManifest = this.host.getHostManifest();
    const hostIdentity = this.host.getHostIdentity();

    await this.host.auditChain.append({
      category: 'EXTERNAL_BRIDGE',
      severity: 'info',
      sourcePeer: caller,
      targetPeer: hostManifest?.network_id ?? 'veritas-mesh.hub',
      summary: `Inbound external JSON-RPC "${request.method}" from ${caller}`,
      metadata: { params: request.params ?? {} },
    });
    this.host.emit();

    const signResult = async (resultObj: Record<string, unknown>) => {
      const signedEnvelope = hostIdentity
        ? await createSignedEnvelope({
            identity: hostIdentity,
            method: request.method,
            targetPeer: caller,
            transport: 'host-kernel',
            payload: resultObj,
          })
        : undefined;
      return {
        jsonrpc: '2.0',
        id: reqId,
        result: resultObj,
        veritas_signature: signedEnvelope
          ? {
              envelopeId: signedEnvelope.id,
              nonce: signedEnvelope.nonce,
              signature: signedEnvelope.signature,
              publicKeyThumbprint: signedEnvelope.publicKeyThumbprint,
            }
          : undefined,
      };
    };

    if (request.method === 'oaw.discover') {
      return signResult({
        agent_manifest: this.host.getMvp03Manifest(),
        manifest: hostManifest,
        did: hostIdentity?.did,
        publicKeyJwk: hostIdentity?.publicKeyJwk,
        peersCount: this.host.getPeersCount(),
      });
    }

    if (request.method === 'oaw.listCapabilities') {
      return signResult({ capabilities: this.host.listCapabilities() });
    }

    if (request.method === 'oaw.verifyAuditChain') {
      const integrity = await this.host.verifyAuditChain();
      return signResult(integrity as unknown as Record<string, unknown>);
    }

    if (request.method === 'oaw.orchestrate_mission' || request.method === 'oaw.invoke') {
      const goal = String(
        request.params?.goal ??
          'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety',
      );
      const report = await this.host.runMission({
        goal,
        simulateAttack: Boolean(request.params?.simulate_attack),
      });
      return signResult(report as unknown as Record<string, unknown>);
    }

    if (request.method === 'firewall.scan_remote_payload') {
      const payload = request.params?.payload ?? '';
      const sourcePeer = String(request.params?.source_peer ?? caller);
      const scan = scanForPromptInjection(payload, sourcePeer, this.host.slyVault.getCanaryValues());
      return signResult(scan as unknown as Record<string, unknown>);
    }

    return {
      jsonrpc: '2.0',
      id: reqId,
      error: {
        code: -32601,
        message: `Method "${request.method}" not found. Supported: oaw.discover, oaw.listCapabilities, oaw.orchestrate_mission, firewall.scan_remote_payload, oaw.verifyAuditChain`,
      },
    };
  }

  broadcastEnvelope(
    type: string,
    sourcePeer: string,
    targetPeer: string,
    method: string,
    envelopeId: string,
  ): void {
    this.broadcastChannel?.postMessage({
      type,
      sourcePeer,
      targetPeer,
      method,
      envelopeId,
      timestamp: new Date().toISOString(),
    });
  }

  attach(): void {
    if (typeof window === 'undefined' || this.ready) return;

    if ('BroadcastChannel' in window && !this.broadcastChannel) {
      this.broadcastChannel = new BroadcastChannel('open-agentic-web-v1');
      this.broadcastChannel.onmessage = async (event) => {
        const data = event.data as Record<string, unknown> | undefined;
        if (!data) return;
        if (data.type === 'oaw.peer_online' && typeof data.peerId === 'string') {
          await this.host.auditChain.append({
            category: 'EXTERNAL_BRIDGE',
            severity: 'success',
            sourcePeer: data.peerId,
            targetPeer: this.host.getHostManifest()?.network_id ?? 'veritas-mesh.hub',
            summary: `Live executable peer tab detected for "${data.peerId}" (JWK ${String(data.thumbprint ?? '').slice(0, 10)}…) over BroadcastChannel.`,
          });
          this.host.emit();
        }
        if (data.jsonrpc === '2.0' && typeof data.method === 'string') {
          const response = await this.handleJsonRpc({
            jsonrpc: '2.0',
            id: typeof data.id === 'string' || typeof data.id === 'number' ? data.id : undefined,
            method: data.method,
            params: (data.params as Record<string, unknown>) ?? {},
            origin: 'broadcast-channel-tab',
          });
          this.broadcastChannel?.postMessage(response);
        }
      };
    }

    this.messageListener = async (event: MessageEvent) => {
      const data = event.data as Record<string, unknown> | undefined;
      if (data?.jsonrpc !== '2.0' || typeof data.method !== 'string') return;
      if (!data.method.startsWith('oaw.') && !data.method.startsWith('firewall.')) return;
      const response = await this.handleJsonRpc({
        jsonrpc: '2.0',
        id: typeof data.id === 'string' || typeof data.id === 'number' ? data.id : undefined,
        method: data.method,
        params: (data.params as Record<string, unknown>) ?? {},
        origin: event.origin || 'window.postMessage',
      });
      if (event.source && 'postMessage' in event.source) {
        (event.source as Window).postMessage(response, event.origin === 'null' ? '*' : event.origin);
      }
    };
    window.addEventListener('message', this.messageListener);

    (window as unknown as Record<string, unknown>).__OAW_AGENT_NETWORK__ = {
      spec: 'wwaw-mvp-0.3+oaw-1.0',
      agentManifestUrl: '/agent-manifest.json',
      manifestUrl: '/.well-known/agent-network.json',
      rpc: (method: string, params?: Record<string, unknown>) =>
        this.handleJsonRpc({
          jsonrpc: '2.0',
          method,
          params,
          origin: 'window.__OAW_AGENT_NETWORK__',
        }),
      exportProofBundle: () => this.host.exportProofBundle(),
      connectCrossOriginPeers: (origins?: Record<string, string>) =>
        this.host.connectCrossOriginPeers?.(origins),
      runIframeSecurityProbe: (peerId?: string) => this.host.runIframeSecurityProbe?.(peerId),
      auditWwawConformance: (baseUrl: string, options?: { probeSandbox?: boolean }): Promise<WwawConformanceScorecard> =>
        auditExternalWwawOrigin(baseUrl, options),
      resetCryptographicSession: () => this.host.resetCryptographicSession?.(),
      getSnapshot: () => this.host.getSnapshot(),
    };

    const nav = navigator as unknown as {
      modelContext?: {
        registerTool?: (tool: {
          name: string;
          description: string;
          inputSchema: Record<string, unknown>;
          execute: (args: Record<string, unknown>) => Promise<unknown>;
        }) => void;
      };
    };

    if (nav.modelContext?.registerTool) {
      try {
        nav.modelContext.registerTool({
          name: 'oaw.orchestrate_mission',
          description: 'Run a cryptographically verified cross-site Open Agentic Web DAG mission in Veritas Mesh.',
          inputSchema: {
            type: 'object',
            required: ['goal'],
            properties: {
              goal: { type: 'string' },
              simulate_attack: { type: 'boolean' },
            },
          },
          execute: (args) =>
            this.handleJsonRpc({
              jsonrpc: '2.0',
              method: 'oaw.orchestrate_mission',
              params: args,
              origin: 'navigator.modelContext',
            }),
        });
        this.webmcpRegistered = true;
      } catch {
        this.webmcpRegistered = false;
      }
    }

    this.ready = true;
  }

  dispose(): void {
    if (typeof window !== 'undefined' && this.messageListener) {
      window.removeEventListener('message', this.messageListener);
      this.messageListener = null;
    }
    this.broadcastChannel?.close();
    this.broadcastChannel = null;
    this.ready = false;
  }
}
