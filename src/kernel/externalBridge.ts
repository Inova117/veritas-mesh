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
import { auditExternalWwawOrigin, type WwawConformanceScorecard } from './wwawConformance';

export interface ExternalRpcRequest {
  jsonrpc?: string;
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
  origin?: string;
  channel?: 'host-api' | 'postMessage' | 'broadcastChannel' | 'webmcp';
  callerToken?: string;
}

export interface ExternalBridgeHost {
  getHostIdentity: () => NodeCryptoIdentity | null;
  getHostManifest: () => AgentNetworkManifest | null;
  getMvp03Manifest: () => Record<string, unknown> | null;
  getPeersCount: () => number;
  listCapabilities: () => CapabilityGrant[];
  verifyAuditChain: () => Promise<{ valid: boolean; checkedCount: number; brokenAtSeq?: number; headHash: string }>;
  runMission: (input: { goal: string; simulateAttack?: boolean }) => Promise<MissionReport>;
  exportProofBundle: () => Promise<VerifiableProofBundle> | VerifiableProofBundle;
  connectCrossOriginPeers?: (
    origins?: Record<string, string>,
  ) => Promise<{ mounted: DiscoveredPeer[]; errors: string[] }>;
  runIframeSecurityProbe?: (peerId?: string) => Promise<CrossOriginSecurityProbeReport>;
  resetCryptographicSession?: () => Promise<void>;
  isMountedPeerWindow?: (source: MessageEventSource | null) => boolean;
  requestBridgeMissionApproval?: (caller: string, goal: string) => Promise<boolean>;
  getSnapshot: () => unknown;
  auditChain: AuditChain;
  slyVault: SlyDataVault;
  emit: () => void;
}

export interface PostMessagePolicyCheck {
  allowed: boolean;
  reason?: 'MOUNTED_PEER_IFRAME_BLOCKED' | 'OPAQUE_OR_WILDCARD_ORIGIN_BLOCKED' | 'ORIGIN_NOT_IN_ALLOWLIST';
}

export function evaluatePostMessageOriginPolicy(params: {
  origin: string;
  isMountedPeerSource: boolean;
  allowedOrigins: ReadonlySet<string>;
}): PostMessagePolicyCheck {
  if (params.isMountedPeerSource) {
    return { allowed: false, reason: 'MOUNTED_PEER_IFRAME_BLOCKED' };
  }
  const cleanOrigin = params.origin.trim();
  if (!cleanOrigin || cleanOrigin === 'null' || cleanOrigin === '*') {
    return { allowed: false, reason: 'OPAQUE_OR_WILDCARD_ORIGIN_BLOCKED' };
  }
  if (!params.allowedOrigins.has(cleanOrigin)) {
    return { allowed: false, reason: 'ORIGIN_NOT_IN_ALLOWLIST' };
  }
  return { allowed: true };
}

export class ExternalAgentBridge {
  private broadcastChannel: BroadcastChannel | null = null;
  private messageListener: ((event: MessageEvent) => void) | null = null;
  private allowedOrigins = new Set<string>();
  private authorizedTokens = new Set<string>();
  public ready = false;
  public webmcpRegistered = false;

  constructor(private host: ExternalBridgeHost) {
    if (typeof window !== 'undefined' && window.location.origin && window.location.origin !== 'null') {
      this.allowedOrigins.add(window.location.origin);
    }
  }

  allowOrigin(origin: string): void {
    const clean = origin.trim();
    if (!clean || clean === '*' || clean === 'null') {
      throw new Error('Wildcard (*) and opaque (null) origins are permanently forbidden in the bridge allowlist.');
    }
    const parsed = new URL(clean);
    this.allowedOrigins.add(parsed.origin);
  }

  issueCallerToken(): string {
    const token = `oaw_tok_${globalThis.crypto.randomUUID()}`;
    this.authorizedTokens.add(token);
    return token;
  }

  getAllowedOrigins(): string[] {
    return Array.from(this.allowedOrigins);
  }

  private isSourceMountedPeerIframe(source: MessageEventSource | null): boolean {
    if (!source) return false;
    if (this.host.isMountedPeerWindow?.(source)) return true;
    if (typeof document !== 'undefined') {
      const frames = document.querySelectorAll('iframe[data-oaw-peer]');
      for (const frame of frames) {
        if ((frame as HTMLIFrameElement).contentWindow === source) return true;
      }
    }
    return false;
  }

  async handleInboundPostMessageEvent(event: {
    origin: string;
    source: MessageEventSource | null;
    data: unknown;
  }): Promise<{ handled: boolean; blocked: boolean; reason?: string; response?: Record<string, unknown> }> {
    const data = event.data as Record<string, unknown> | undefined;
    if (data?.jsonrpc !== '2.0' || typeof data.method !== 'string') {
      return { handled: false, blocked: false };
    }
    if (!data.method.startsWith('oaw.') && !data.method.startsWith('firewall.')) {
      return { handled: false, blocked: false };
    }

    const policy = evaluatePostMessageOriginPolicy({
      origin: event.origin,
      isMountedPeerSource: this.isSourceMountedPeerIframe(event.source),
      allowedOrigins: this.allowedOrigins,
    });

    if (!policy.allowed) {
      await this.host.auditChain.append({
        category: 'SECURITY_BLOCK',
        severity: 'critical',
        sourcePeer: event.origin || 'opaque-iframe',
        targetPeer: this.host.getHostManifest()?.network_id ?? 'veritas-mesh.hub',
        summary: `HARD-BLOCKED hostile postMessage "${data.method}" (${policy.reason}) from origin="${event.origin || 'null'}".`,
        metadata: { reason: policy.reason, method: data.method, origin: event.origin },
      });
      this.host.emit();
      return { handled: true, blocked: true, reason: policy.reason };
    }

    const response = await this.handleJsonRpc({
      jsonrpc: '2.0',
      id: typeof data.id === 'string' || typeof data.id === 'number' ? data.id : undefined,
      method: data.method,
      params: (data.params as Record<string, unknown>) ?? {},
      origin: event.origin,
      channel: 'postMessage',
      callerToken: typeof data.callerToken === 'string' ? data.callerToken : undefined,
    });

    if (event.source && 'postMessage' in event.source) {
      (event.source as Window).postMessage(response, event.origin);
    }
    return { handled: true, blocked: false, response };
  }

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
      summary: `Inbound JSON-RPC "${request.method}" from ${caller} (${request.channel ?? 'host-api'})`,
      metadata: { channel: request.channel ?? 'host-api' },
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
      const goal = String(request.params?.goal ?? '').trim();
      const isExternalChannel =
        request.channel === 'postMessage' || request.channel === 'broadcastChannel';

      if (isExternalChannel) {
        const hasValidToken = Boolean(request.callerToken && this.authorizedTokens.has(request.callerToken));
        const humanApproved = hasValidToken
          ? true
          : this.host.requestBridgeMissionApproval
            ? await this.host.requestBridgeMissionApproval(caller, goal)
            : false;

        if (!humanApproved) {
          await this.host.auditChain.append({
            category: 'SECURITY_BLOCK',
            severity: 'critical',
            sourcePeer: caller,
            targetPeer: hostManifest?.network_id ?? 'veritas-mesh.hub',
            summary: `BLOCKED unauthorized external ${request.method} via ${request.channel} from ${caller} (explicit human approval or caller token required).`,
          });
          this.host.emit();
          return {
            jsonrpc: '2.0',
            id: reqId,
            error: {
              code: -32001,
              message: 'BRIDGE_MISSION_UNAUTHORIZED: External postMessage/BroadcastChannel mission execution requires explicit human approval or a Hub-issued caller token.',
            },
          };
        }
      }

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
            channel: 'broadcastChannel',
            callerToken: typeof data.callerToken === 'string' ? data.callerToken : undefined,
          });
          this.broadcastChannel?.postMessage(response);
        }
      };
    }

    this.messageListener = (event: MessageEvent) => {
      void this.handleInboundPostMessageEvent({
        origin: event.origin,
        source: event.source,
        data: event.data,
      });
    };
    window.addEventListener('message', this.messageListener);

    (window as unknown as Record<string, unknown>).__OAW_AGENT_NETWORK__ = {
      spec: 'wwaw-mvp-0.3+oaw-1.0',
      agentManifestUrl: '/agent-manifest.json',
      manifestUrl: '/.well-known/agent-network.json',
      rpc: (method: string, params?: Record<string, unknown>) =>
        this.handleJsonRpc({ jsonrpc: '2.0', method, params, origin: 'window.__OAW_AGENT_NETWORK__', channel: 'host-api' }),
      exportProofBundle: () => this.host.exportProofBundle(),
      connectCrossOriginPeers: (origins?: Record<string, string>) => this.host.connectCrossOriginPeers?.(origins),
      runIframeSecurityProbe: (peerId?: string) => this.host.runIframeSecurityProbe?.(peerId),
      auditWwawConformance: (baseUrl: string, options?: { probeSandbox?: boolean }): Promise<WwawConformanceScorecard> =>
        auditExternalWwawOrigin(baseUrl, options),
      resetCryptographicSession: () => this.host.resetCryptographicSession?.(),
      getSnapshot: () => this.host.getSnapshot(),
    };

    const nav = navigator as unknown as {
      modelContext?: { registerTool?: (tool: Record<string, unknown>) => void };
    };
    if (nav.modelContext?.registerTool) {
      try {
        nav.modelContext.registerTool({
          name: 'oaw.orchestrate_mission',
          description: 'Run a cryptographically verified cross-site Open Agentic Web DAG mission in Veritas Mesh.',
          inputSchema: { type: 'object', required: ['goal'], properties: { goal: { type: 'string' }, simulate_attack: { type: 'boolean' } } },
          execute: (args: Record<string, unknown>) =>
            this.handleJsonRpc({ jsonrpc: '2.0', method: 'oaw.orchestrate_mission', params: args, origin: 'navigator.modelContext', channel: 'webmcp' }),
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
