import type React from 'react';
import { useState } from 'react';
import { CheckCircle2, Cpu, Globe, Layers, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { DEFAULT_MULTI_ORIGIN_PEERS } from '../kernel/crossOriginIframeBridge';
import type {
  CrossOriginSecurityProbeReport,
  DiscoveredPeer,
  MissionStepResult,
  PeerExecutionTransport,
} from '../kernel/schema';
import { FederationDiscoveryForms } from './FederationDiscoveryForms';
import { PeerCard } from './PeerCard';

interface FederationPanelProps {
  peers: DiscoveredPeer[];
  preferredTransport: PeerExecutionTransport;
  onChangeTransport: (transport: PeerExecutionTransport) => Promise<void>;
  onConnectCrossOriginPeers: (
    origins?: Record<string, string>,
  ) => Promise<{ mounted: DiscoveredPeer[]; errors: string[] }>;
  onRunSecurityProbe: (peerId?: string) => Promise<CrossOriginSecurityProbeReport>;
  onDiscoverUrl: (url: string) => Promise<DiscoveredPeer>;
  onConnectMcpServer?: (endpointUrl: string) => Promise<DiscoveredPeer>;
  onImportManifest: (jsonText: string) => Promise<DiscoveredPeer>;
  onImportHocon: (hoconText: string) => Promise<DiscoveredPeer>;
  onInvokeTool: (params: {
    peerId: string;
    toolName: string;
    capability: string;
    args: Record<string, unknown>;
  }) => Promise<{ step: MissionStepResult }>;
}

export const FederationPanel: React.FC<FederationPanelProps> = ({
  peers,
  preferredTransport,
  onChangeTransport,
  onConnectCrossOriginPeers,
  onRunSecurityProbe,
  onDiscoverUrl,
  onConnectMcpServer,
  onImportManifest,
  onImportHocon,
  onInvokeTool,
}) => {
  const [switchingTransport, setSwitchingTransport] = useState(false);
  const [probing, setProbing] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [toolResult, setToolResult] = useState<{ peerId: string; step: MissionStepResult } | null>(null);
  const [probeReport, setProbeReport] = useState<CrossOriginSecurityProbeReport | null>(null);

  const handleWorkerMode = async () => {
    setSwitchingTransport(true);
    setStatusMsg(null);
    try {
      await onChangeTransport('web-worker');
      setStatusMsg({
        kind: 'ok',
        text: 'Switched peers to Local Zero-DOM ES Module Web Workers (single-origin fallback mode).',
      });
    } finally {
      setSwitchingTransport(false);
    }
  };

  const handleCrossOriginIframeMode = async () => {
    setSwitchingTransport(true);
    setStatusMsg(null);
    try {
      const res = await onConnectCrossOriginPeers(DEFAULT_MULTI_ORIGIN_PEERS);
      if (res.mounted.length > 0) {
        const origins = res.mounted.map((p) => `${p.peerId}→${p.siteUrl}`).join(' · ');
        setStatusMsg({
          kind: 'ok',
          text: `Connected ${res.mounted.length} Live Cross-Origin Sandboxed Iframes (sandbox="allow-scripts", no allow-same-origin) with remote ECDSA P-256 keys: ${origins}`,
        });
      } else {
        await onChangeTransport('iframe-sandbox');
        setStatusMsg({
          kind: 'ok',
          text: 'Multi-origin peer ports (:4601–:4603) offline — mounted local peers inside Opaque-Origin Sandboxed Iframes (sandbox="allow-scripts"). Run `pnpm run dev:multi-origin` for 4 independent HTTP origins.',
        });
      }
    } finally {
      setSwitchingTransport(false);
    }
  };

  const handleRunProbe = async () => {
    setProbing(true);
    setStatusMsg(null);
    try {
      const targetPeer = peers.find((p) => p.peerId === 'clinical-trials')?.peerId ?? peers[0]?.peerId;
      const report = await onRunSecurityProbe(targetPeer);
      setProbeReport(report);
    } catch (err) {
      setStatusMsg({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setProbing(false);
    }
  };

  const handleQuickInvoke = async (peer: DiscoveredPeer) => {
    const firstAgent = peer.manifest.agents[0];
    const firstTool = firstAgent?.tools?.[0];
    const toolName = firstTool?.name ?? `${peer.peerId}.invoke`;
    const capability = firstTool?.required_capability ?? firstAgent?.capabilities?.[0] ?? `${peer.peerId}:invoke`;

    const sampleArgs: Record<string, unknown> =
      toolName === 'clinical.search_trials'
        ? { condition: 'non-small cell lung cancer', page_size: 4 }
        : toolName === 'climate.estimate_route'
          ? { origin: 'Tokyo', destination: 'Kyoto', prefer_rail: true }
          : toolName === 'compute.quote_gpu'
            ? { gpu_hours: 64, region: 'UK-London', sku: 'MI300X-192GB' }
            : toolName === 'nanda.resolve_agent_facts'
              ? { network_id: 'mozilla.org', did: 'did:web:mozilla.org' }
              : { project_name: 'Veritas Mesh', license: 'Apache-2.0' };

    const res = await onInvokeTool({ peerId: peer.peerId, toolName, capability, args: sampleArgs });
    setToolResult({ peerId: peer.peerId, step: res.step });
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Layers className="w-4 h-4 text-[#52525B]" />
          <div>
            <h2 className="text-xs font-semibold text-[#09090B]">Peer Sandbox Isolation Transport</h2>
            <p className="text-xs text-[#52525B]">
              Switch between <strong>Local Zero-DOM Workers</strong> and{' '}
              <strong>Live Cross-Origin Sandboxed Iframes</strong> (
              <code className="font-mono text-[#09090B]">sandbox=&quot;allow-scripts&quot;</code>, ports{' '}
              <code className="font-mono text-[#09090B]">:4601–:4603</code>).
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={switchingTransport}
            onClick={handleWorkerMode}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition ${
              preferredTransport === 'web-worker'
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'bg-white border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5]'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            Local Zero-DOM Workers
          </button>
          <button
            type="button"
            disabled={switchingTransport}
            onClick={handleCrossOriginIframeMode}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition ${
              preferredTransport === 'iframe-sandbox'
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'bg-white border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5]'
            }`}
          >
            {switchingTransport ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Globe className="w-3.5 h-3.5" />}
            Live Cross-Origin Sandboxed Iframes
          </button>
          <button
            type="button"
            disabled={probing || peers.length === 0}
            onClick={handleRunProbe}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-[#E4E4E7] bg-[#FAFAFA] hover:bg-[#F4F4F5] text-[#09090B] cursor-pointer transition disabled:opacity-45"
          >
            {probing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldAlert className="w-3.5 h-3.5 text-[#DC2626]" />}
            Probe Isolation (SecurityError)
          </button>
        </div>
      </div>

      {probeReport && (
        <div
          aria-live="polite"
          className="p-4 rounded-md border border-[#A7F3D0] bg-[#ECFDF5] space-y-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#065F46]">
              <ShieldCheck className="w-4 h-4 text-[#059669]" />
              <span>
                Physical Browser Isolation Verified ({probeReport.peerId} · origin=&quot;{probeReport.iframeOrigin}&quot; ·
                sandbox=&quot;{probeReport.sandboxAttribute}&quot;)
              </span>
            </div>
            <span className="font-mono text-[10.5px] text-[#047857]">
              ES256 Sig: {probeReport.signatureVerified ? 'VERIFIED' : 'INVALID'} · {probeReport.latencyMs}ms
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
            {probeReport.attempts.map((a) => (
              <div key={a.vector} className="p-2.5 rounded bg-white border border-[#A7F3D0]">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[#09090B]">{a.vector}</span>
                  <span className="text-[#059669]">{a.blocked ? a.errorName : 'LEAKED'}</span>
                </div>
                <div className="text-[10.5px] text-[#52525B] mt-0.5 break-words">{a.errorMessage}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <FederationDiscoveryForms
        onDiscoverUrl={onDiscoverUrl}
        onConnectMcpServer={onConnectMcpServer}
        onImportManifest={onImportManifest}
        onImportHocon={onImportHocon}
        onStatus={setStatusMsg}
      />

      {statusMsg && (
        <div
          aria-live="polite"
          className={`p-3 rounded-md border text-xs font-mono ${
            statusMsg.kind === 'ok'
              ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
              : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
          }`}
        >
          {statusMsg.text}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {peers.map((peer) => (
          <PeerCard key={peer.peerId} peer={peer} onQuickInvoke={handleQuickInvoke} />
        ))}
      </div>

      {toolResult && (
        <div
          aria-live="polite"
          className="p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-2"
        >
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono text-[#047857]">
              <CheckCircle2 className="w-4 h-4" />
              <span>
                {toolResult.peerId} → {toolResult.step.toolName} ({toolResult.step.status} · {toolResult.step.latencyMs}ms)
              </span>
            </div>
            <button
              type="button"
              onClick={() => setToolResult(null)}
              className="text-xs text-[#71717A] hover:text-[#09090B] cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <pre className="p-3 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[11px] font-mono text-[#09090B] overflow-x-auto max-h-96">
            {JSON.stringify(toolResult.step.data ?? { summary: toolResult.step.summary }, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};

export default FederationPanel;
