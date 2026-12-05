import type React from 'react';
import { useState } from 'react';
import { CheckCircle2, Cpu, Globe, Layers, Loader2 } from 'lucide-react';
import type { DiscoveredPeer, MissionStepResult, PeerExecutionTransport } from '../kernel/schema';
import { FederationDiscoveryForms } from './FederationDiscoveryForms';
import { PeerCard } from './PeerCard';

interface FederationPanelProps {
  peers: DiscoveredPeer[];
  preferredTransport: PeerExecutionTransport;
  onChangeTransport: (transport: PeerExecutionTransport) => Promise<void>;
  onDiscoverUrl: (url: string) => Promise<DiscoveredPeer>;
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
  onDiscoverUrl,
  onImportManifest,
  onImportHocon,
  onInvokeTool,
}) => {
  const [switchingTransport, setSwitchingTransport] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [toolResult, setToolResult] = useState<{ peerId: string; step: MissionStepResult } | null>(null);

  const handleTransportSwitch = async (next: PeerExecutionTransport) => {
    setSwitchingTransport(true);
    setStatusMsg(null);
    try {
      await onChangeTransport(next);
      setStatusMsg({
        kind: 'ok',
        text:
          next === 'iframe-sandbox'
            ? 'Switched peers to Opaque-Origin Sandboxed Iframes (sandbox="allow-scripts") communicating over MessageChannel + ECDSA P-256.'
            : 'Switched peers to Zero-DOM ES Module Web Workers.',
      });
    } finally {
      setSwitchingTransport(false);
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
              Execute federated peer sites in <strong>Zero-DOM Web Workers</strong> or{' '}
              <strong>Opaque-Origin Sandboxed Iframes</strong> (
              <code className="font-mono text-[#09090B]">sandbox=&quot;allow-scripts&quot;</code>).
            </p>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={switchingTransport}
            onClick={() => handleTransportSwitch('web-worker')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition ${
              preferredTransport === 'web-worker'
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'bg-white border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5]'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            Web Workers
          </button>
          <button
            type="button"
            disabled={switchingTransport}
            onClick={() => handleTransportSwitch('iframe-sandbox')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition ${
              preferredTransport === 'iframe-sandbox'
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'bg-white border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5]'
            }`}
          >
            {switchingTransport ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Globe className="w-3.5 h-3.5" />}
            Sandboxed Iframes
          </button>
        </div>
      </div>

      <FederationDiscoveryForms
        onDiscoverUrl={onDiscoverUrl}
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
