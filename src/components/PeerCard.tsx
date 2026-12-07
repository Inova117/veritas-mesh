import type React from 'react';
import { ExternalLink, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { DiscoveredPeer } from '../kernel/schema';

interface PeerCardProps {
  peer: DiscoveredPeer;
  onQuickInvoke: (peer: DiscoveredPeer) => void;
}

export const PeerCard: React.FC<PeerCardProps> = ({ peer, onQuickInvoke }) => {
  const tools = peer.manifest.agents.flatMap((a) => a.tools ?? []);

  return (
    <div className="flex flex-col justify-between p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] space-y-3">
      <div className="space-y-2.5">
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              {peer.status === 'quarantined' ? (
                <ShieldAlert className="w-4 h-4 text-[#DC2626] shrink-0" />
              ) : (
                <ShieldCheck className="w-4 h-4 text-[#059669] shrink-0" />
              )}
              <h4 className="text-sm font-semibold text-[#09090B]">{peer.name}</h4>
            </div>
            <div className="font-mono text-[10.5px] text-[#71717A] mt-0.5">{peer.did}</div>
          </div>
          <div className="flex flex-col items-end gap-1">
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                peer.degradedFallback || peer.transport === 'degraded-in-process'
                  ? 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                  : 'bg-[#F4F4F5] border-[#E4E4E7] text-[#52525B]'
              }`}
            >
              {peer.degradedFallback || peer.transport === 'degraded-in-process'
                ? 'DEGRADED FALLBACK'
                : peer.transport === 'iframe-sandbox'
                  ? 'IFRAME SANDBOX'
                  : 'WORKER'}
            </span>
            {peer.keyTrustStatus && (
              <span
                className={`px-1.5 py-0.2 rounded text-[9.5px] font-mono border ${
                  peer.keyTrustStatus === 'did-web-pinned'
                    ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                    : 'bg-[#FFFBEB] border-[#FDE68A] text-[#92400E]'
                }`}
              >
                {peer.keyTrustStatus === 'did-web-pinned' ? 'did:web PINNED' : 'UNPINNED KEY'}
              </span>
            )}
          </div>
        </div>

        <p className="text-xs text-[#52525B] leading-relaxed">{peer.manifest.description}</p>

        <div className="grid grid-cols-2 gap-2 p-2.5 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] font-mono text-[10.5px]">
          <div>
            <span className="text-[#71717A] block">SANDBOX</span>
            <span className="text-[#0055FF]">{peer.workerId}</span>
          </div>
          <div>
            <span className="text-[#71717A] block">TRUST SCORE</span>
            <span className="text-[#059669]">{(peer.nandaTrustScore * 100).toFixed(0)}%</span>
          </div>
          <div>
            <span className="text-[#71717A] block">JWK</span>
            <span className="text-[#09090B]">{peer.keyThumbprint.slice(0, 12)}…</span>
          </div>
          <div>
            <span className="text-[#71717A] block">CALLS</span>
            <span className="text-[#09090B]">{peer.callCount} signed</span>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {tools.map((t) => (
            <span
              key={t.name}
              className="px-2 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] font-mono text-[10px] text-[#27272A]"
            >
              {t.name}
              {t.endpoint_url ? ' [HTTP]' : ''}
            </span>
          ))}
        </div>
      </div>

      <div className="pt-3 border-t border-[#E4E4E7] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3 text-[11px] font-mono">
          {peer.manifestUrl.startsWith('/') || peer.manifestUrl.startsWith('http') ? (
            <a
              href={peer.manifestUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#52525B] hover:text-[#09090B]"
            >
              JSON <ExternalLink className="w-3 h-3" />
            </a>
          ) : null}
          {peer.siteUrl && (
            <a
              href={peer.siteUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[#0055FF] hover:underline"
            >
              Open Peer Tab <ExternalLink className="w-3 h-3" />
            </a>
          )}
        </div>

        <button
          type="button"
          onClick={() => onQuickInvoke(peer)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B] text-[11px] font-medium cursor-pointer transition"
        >
          <Play className="w-3 h-3" />
          Invoke Tool
        </button>
      </div>
    </div>
  );
};
