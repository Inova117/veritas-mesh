import type React from 'react';
import { useState } from 'react';
import { FileCode2, Globe, Loader2, Plus, Upload } from 'lucide-react';
import { SAMPLE_NEURO_SAN_HOCON } from '../kernel/hocon';
import type { DiscoveredPeer } from '../kernel/schema';

const SAMPLE_EXTERNAL_LIVE_API_MANIFEST = JSON.stringify(
  {
    oaw_version: '1.0.0',
    network_id: 'uk-grid-carbon-oracle.org',
    name: 'Live Open Carbon Intensity Oracle',
    description:
      'External Open Agentic Website declaring a live public CORS endpoint_url to query real-time UK National Grid carbon intensity inside a Zero-DOM Web Worker.',
    entry_agent: 'grid_oracle',
    identity: { did: 'did:web:api.carbonintensity.org.uk', algorithm: 'ECDSA-P256-SHA256' },
    security: {
      default_deny: true,
      require_signed_envelopes: true,
      taint_track_remote_outputs: true,
      sly_data_keys: [],
      allowed_capabilities: ['grid:read_intensity'],
      max_federation_hops: 1,
    },
    agents: [
      {
        id: 'grid_oracle',
        name: 'UK Grid Intensity Oracle',
        role: 'specialist',
        instructions: 'Fetch live UK electrical grid carbon intensity (gCO2/kWh).',
        capabilities: ['grid:read_intensity'],
        tools: [
          {
            name: 'grid.read_live_intensity',
            description: 'Live CORS GET to https://api.carbonintensity.org.uk/intensity inside isolated worker.',
            required_capability: 'grid:read_intensity',
            read_only: true,
            endpoint_url: 'https://api.carbonintensity.org.uk/intensity',
            http_method: 'GET',
            input_schema: { type: 'object', properties: {} },
          },
        ],
      },
    ],
  },
  null,
  2,
);

interface FederationDiscoveryFormsProps {
  onDiscoverUrl: (url: string) => Promise<DiscoveredPeer>;
  onConnectMcpServer?: (endpointUrl: string) => Promise<DiscoveredPeer>;
  onImportManifest: (jsonText: string) => Promise<DiscoveredPeer>;
  onImportHocon: (hoconText: string) => Promise<DiscoveredPeer>;
  onStatus: (status: { kind: 'ok' | 'err'; text: string } | null) => void;
}

export const FederationDiscoveryForms: React.FC<FederationDiscoveryFormsProps> = ({
  onDiscoverUrl,
  onConnectMcpServer,
  onImportManifest,
  onImportHocon,
  onStatus,
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [mcpUrlInput, setMcpUrlInput] = useState('');
  const [importMode, setImportMode] = useState<'json' | 'hocon'>('json');
  const [importText, setImportText] = useState('');
  const [busy, setBusy] = useState(false);

  const handleConnectMcp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mcpUrlInput.trim() || !onConnectMcpServer) return;
    setBusy(true);
    onStatus(null);
    try {
      const peer = await onConnectMcpServer(mcpUrlInput.trim());
      onStatus({
        kind: 'ok',
        text: `Connected live MCP Streamable HTTP server "${peer.name}" (${peer.manifest.agents[0]?.tools?.length ?? 0} tools discovered via initialize + tools/list, default-deny).`,
      });
      setMcpUrlInput('');
    } catch (err) {
      onStatus({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleDiscover = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setBusy(true);
    onStatus(null);
    try {
      const peer = await onDiscoverUrl(urlInput.trim());
      onStatus({
        kind: 'ok',
        text: `Discovered "${peer.name}" (${peer.did}) in Zero-DOM Worker ${peer.workerId}. Capabilities start in DEFAULT-DENY — invoking it triggers Human-in-the-Loop approval.`,
      });
      setUrlInput('');
    } catch (err) {
      onStatus({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    if (!importText.trim()) return;
    setBusy(true);
    onStatus(null);
    try {
      const peer = importMode === 'hocon' ? await onImportHocon(importText) : await onImportManifest(importText);
      onStatus({
        kind: 'ok',
        text: `Validated & mounted "${peer.name}" (${peer.validation.compatibilityMode}) in Zero-DOM Worker ${peer.workerId} (default-deny).`,
      });
    } catch (err) {
      onStatus({ kind: 'err', text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <form
        onSubmit={handleDiscover}
        className="p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-3"
      >
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#0055FF]" />
          <h3 className="text-xs font-semibold text-[#09090B]">Discover External Open-Agentic Website (CORS)</h3>
        </div>
        <p className="text-xs text-[#52525B]">
          Probes <code className="font-mono text-[#09090B]">/agent-manifest.json</code> (MVP 0.3) &amp;{' '}
          <code className="font-mono text-[#09090B]">/.well-known/agent-network.json</code> and isolates the peer in default-deny mode.
        </p>
        <div className="flex gap-2">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            aria-label="External agent website URL"
            placeholder="https://example-agent-site.dev or /federation/clinical-trials/agent-network.json"
            className="flex-1 px-3 py-2 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
          />
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer disabled:opacity-45"
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
            Discover
          </button>
        </div>

        {onConnectMcpServer && (
          <div className="pt-3 border-t border-[#E4E4E7] space-y-2">
            <div className="text-xs font-semibold text-[#09090B]">
              Connect External MCP Server (Streamable HTTP)
            </div>
            <p className="text-[11px] text-[#52525B]">
              Runs live <code className="font-mono text-[#09090B]">initialize</code> →{' '}
              <code className="font-mono text-[#09090B]">notifications/initialized</code> →{' '}
              <code className="font-mono text-[#09090B]">tools/list</code> (JSON or SSE) and mounts tools in default-deny.
            </p>
            <div className="flex gap-2">
              <input
                type="text"
                value={mcpUrlInput}
                onChange={(e) => setMcpUrlInput(e.target.value)}
                aria-label="External MCP Streamable HTTP endpoint URL"
                placeholder="http://127.0.0.1:4601/mcp or https://mcp.example.com/mcp"
                className="flex-1 px-3 py-2 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
              />
              <button
                type="button"
                disabled={busy || !mcpUrlInput.trim()}
                onClick={(e) => void handleConnectMcp(e)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-[#0055FF] hover:bg-[#0044CC] text-white text-xs font-medium cursor-pointer disabled:opacity-45 whitespace-nowrap"
              >
                Connect MCP
              </button>
            </div>
          </div>
        )}
      </form>

      <div className="p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {importMode === 'hocon' ? (
              <FileCode2 className="w-4 h-4 text-[#D97706]" />
            ) : (
              <Upload className="w-4 h-4 text-[#059669]" />
            )}
            <div className="flex gap-1 bg-[#F4F4F5] p-0.5 rounded-md border border-[#E4E4E7]">
              <button
                type="button"
                onClick={() => setImportMode('json')}
                className={`px-2 py-0.5 rounded text-[10.5px] font-mono cursor-pointer ${
                  importMode === 'json' ? 'bg-white text-[#09090B] font-medium shadow-xs' : 'text-[#71717A]'
                }`}
              >
                OAW JSON
              </button>
              <button
                type="button"
                onClick={() => setImportMode('hocon')}
                className={`px-2 py-0.5 rounded text-[10.5px] font-mono cursor-pointer ${
                  importMode === 'hocon' ? 'bg-white text-[#09090B] font-medium shadow-xs' : 'text-[#71717A]'
                }`}
              >
                Neuro-SAN HOCON
              </button>
            </div>
          </div>
          <button
            type="button"
            onClick={() =>
              setImportText(importMode === 'hocon' ? SAMPLE_NEURO_SAN_HOCON : SAMPLE_EXTERNAL_LIVE_API_MANIFEST)
            }
            className="text-xs font-medium text-[#0055FF] hover:underline cursor-pointer"
          >
            {importMode === 'hocon' ? 'Load Sample HOCON' : 'Load Live HTTP Oracle Sample'}
          </button>
        </div>
        <textarea
          value={importText}
          onChange={(e) => setImportText(e.target.value)}
          rows={3}
          aria-label="Paste OAW JSON or Neuro-SAN HOCON manifest"
          placeholder={
            importMode === 'hocon'
              ? 'Paste Cognizant Neuro-SAN .hocon network...'
              : 'Paste any OAW agent-network.json (with optional live CORS endpoint_url)...'
          }
          className="w-full px-3 py-2 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[11px] font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
        />
        <button
          type="button"
          disabled={busy || !importText.trim()}
          onClick={handleImport}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer disabled:opacity-40"
        >
          {importMode === 'hocon' ? 'Parse HOCON & Mount Worker' : 'Validate & Mount Worker'}
        </button>
      </div>
    </div>
  );
};
