import type React from 'react';
import { useMemo, useState } from 'react';
import { Cpu, Globe, KeyRound, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { MeshSnapshot } from '../kernel/meshRuntime';
import type { DiscoveredPeer } from '../kernel/schema';

interface TopologyGraphProps {
  snapshot: MeshSnapshot;
}

interface NodePos {
  id: string;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  kind: 'hub' | 'security' | 'peer';
  status: 'online' | 'quarantined' | 'error';
  accent: string;
  peer?: DiscoveredPeer;
}

export const TopologyGraph: React.FC<TopologyGraphProps> = ({ snapshot }) => {
  const [selectedId, setSelectedId] = useState<string>('veritas-mesh.hub');

  const nodes = useMemo<NodePos[]>(() => {
    const list: NodePos[] = [
      {
        id: 'veritas-mesh.hub',
        label: 'Veritas Coordinator',
        sublabel: `Hub · JWK ${snapshot.hostThumbprint.slice(0, 8)}`,
        x: 312,
        y: 170,
        kind: 'hub',
        status: 'online',
        accent: '#09090B',
      },
      {
        id: 'sly_data_vault',
        label: 'sly_data PHI Vault',
        sublabel: `${snapshot.slyData.length} Local Secrets`,
        x: 100,
        y: 96,
        kind: 'security',
        status: 'online',
        accent: '#D97706',
      },
      {
        id: 'injection_firewall',
        label: 'Taint Firewall',
        sublabel: snapshot.attackSimulation ? 'Red-Team Armed' : 'Default-Deny Active',
        x: 100,
        y: 244,
        kind: 'security',
        status: snapshot.peers.some((p) => p.status === 'quarantined') ? 'quarantined' : 'online',
        accent: snapshot.peers.some((p) => p.status === 'quarantined') ? '#DC2626' : '#0055FF',
      },
    ];

    const peerCount = Math.max(1, snapshot.peers.length);
    snapshot.peers.forEach((peer, idx) => {
      const startY = peerCount <= 3 ? 62 : 46;
      const endY = peerCount <= 3 ? 278 : 294;
      const y = peerCount === 1 ? 170 : startY + (idx * (endY - startY)) / (peerCount - 1);
      list.push({
        id: peer.peerId,
        label: peer.name,
        sublabel: `${peer.workerId} · Trust ${(peer.nandaTrustScore * 100).toFixed(0)}%`,
        x: 530,
        y,
        kind: 'peer',
        status: peer.status,
        accent: peer.status === 'quarantined' ? '#DC2626' : '#059669',
        peer,
      });
    });

    return list;
  }, [snapshot]);

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const selectedNode = nodeMap.get(selectedId) ?? nodes[0];
  const activePacket = snapshot.activePacket;

  return (
    <div className="flex flex-col rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#E4E4E7] bg-[#FAFAFA]">
        <div className="flex items-center gap-2">
          <Globe className="w-3.5 h-3.5 text-[#52525B]" />
          <span className="text-xs font-semibold tracking-tight text-[#09090B]">
            Federation Topology
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono text-[#71717A]">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-[#0055FF]" /> Signed RPC
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-[#D97706]" /> sly_data
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-[#DC2626]" /> Blocked
          </span>
        </div>
      </div>

      <div className="relative h-[352px] shrink-0 bg-dot-grid flex items-center justify-center p-2">
        <svg
          viewBox="0 0 640 340"
          preserveAspectRatio="xMidYMid meet"
          role="img"
          aria-label="Federated Open Agentic Web Topology Graph"
          className="w-full h-full block"
        >
          <defs>
            <filter id="node-shadow" x="-5%" y="-5%" width="110%" height="118%">
              <feDropShadow dx="0" dy="1" stdDeviation="1.5" floodColor="#09090B" floodOpacity="0.06" />
            </filter>
            <marker id="arrow-cobalt" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#0055FF" />
            </marker>
            <marker id="arrow-crimson" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#DC2626" />
            </marker>
            <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#D97706" />
            </marker>
          </defs>

          {/* Static Topology Edges */}
          {nodes
            .filter((n) => n.id !== 'veritas-mesh.hub')
            .map((node) => {
              const hub = nodeMap.get('veritas-mesh.hub')!;
              const isPacketEdge =
                activePacket &&
                ((activePacket.from === hub.id && activePacket.to === node.id) ||
                  (activePacket.to === hub.id && activePacket.from === node.id) ||
                  (activePacket.from === node.id && activePacket.to === 'injection_firewall'));

              const stroke =
                node.status === 'quarantined'
                  ? '#FCA5A5'
                  : isPacketEdge
                    ? '#0055FF'
                    : '#D4D4D8';

              return (
                <line
                  key={`edge-${node.id}`}
                  x1={hub.x}
                  y1={hub.y}
                  x2={node.x}
                  y2={node.y}
                  stroke={stroke}
                  strokeWidth={isPacketEdge ? 2 : 1.25}
                  className={isPacketEdge ? 'animate-dash-flow' : ''}
                />
              );
            })}

          {/* Active Packet Overlay */}
          {activePacket &&
            (() => {
              const src = nodeMap.get(activePacket.from) ?? nodeMap.get('veritas-mesh.hub');
              const dst = nodeMap.get(activePacket.to) ?? nodeMap.get('veritas-mesh.hub');
              if (!src || !dst) return null;
              const color =
                activePacket.kind === 'security_block'
                  ? '#DC2626'
                  : activePacket.kind === 'sly_data'
                    ? '#D97706'
                    : '#0055FF';
              const marker =
                activePacket.kind === 'security_block'
                  ? 'url(#arrow-crimson)'
                  : activePacket.kind === 'sly_data'
                    ? 'url(#arrow-amber)'
                    : 'url(#arrow-cobalt)';
              const midX = (src.x + dst.x) / 2;
              const midY = (src.y + dst.y) / 2 - 12;
              return (
                <g>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke={color}
                    strokeWidth={2.2}
                    markerEnd={marker}
                    className="animate-dash-flow"
                  />
                  <rect
                    x={midX - 72}
                    y={midY - 10}
                    width={144}
                    height={20}
                    rx={4}
                    fill="#FFFFFF"
                    stroke={color}
                    strokeWidth={1}
                  />
                  <text
                    x={midX}
                    y={midY + 3}
                    textAnchor="middle"
                    fill={color}
                    fontSize={9}
                    fontWeight={500}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {activePacket.label.slice(0, 24)}
                  </text>
                </g>
              );
            })()}

          {/* Crisp Daylight Node Cards with 3px Semantic Left Accent Bar */}
          {nodes.map((node) => {
            const isSelected = node.id === selectedNode.id;
            const w = node.kind === 'peer' ? 184 : node.kind === 'hub' ? 172 : 164;
            const h = node.kind === 'hub' ? 62 : 52;

            return (
              // biome-ignore lint/a11y/useSemanticElements: interactive SVG node cannot be an HTML button
              <g
                key={node.id}
                role="button"
                tabIndex={0}
                aria-label={`Inspect ${node.label}`}
                transform={`translate(${node.x - w / 2}, ${node.y - h / 2})`}
                onClick={() => setSelectedId(node.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedId(node.id);
                  }
                }}
                className="cursor-pointer focus:outline-none"
                filter="url(#node-shadow)"
              >
                <rect
                  width={w}
                  height={h}
                  rx={6}
                  fill="#FFFFFF"
                  stroke={isSelected ? '#09090B' : '#E4E4E7'}
                  strokeWidth={isSelected ? 1.5 : 1}
                />
                {/* 3px Left Semantic Accent Bar */}
                <rect x={0.5} y={0.5} width={3.5} height={h - 1} rx={2} fill={node.accent} />

                <text
                  x={14}
                  y={20}
                  fill="#09090B"
                  fontSize={11.2}
                  fontWeight={600}
                  fontFamily="Inter, sans-serif"
                >
                  {node.label}
                </text>
                <text
                  x={14}
                  y={36}
                  fill="#71717A"
                  fontSize={9.2}
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {node.sublabel}
                </text>
                {node.kind === 'hub' && (
                  <text
                    x={14}
                    y={51}
                    fill="#059669"
                    fontSize={8.8}
                    fontWeight={500}
                    fontFamily="IBM Plex Mono, monospace"
                  >
                    {snapshot.initialized
                      ? (() => {
                          const iframes = snapshot.peers.filter((p) => p.transport === 'iframe-sandbox').length;
                          const degraded = snapshot.peers.filter((p) => p.degradedFallback || p.transport === 'degraded-in-process').length;
                          const label =
                            iframes > 0
                              ? `${iframes} Iframes`
                              : degraded > 0
                                ? `${degraded} DEGRADED`
                                : `${snapshot.realWebWorkersCount || snapshot.peers.length} Workers`;
                          return `READY · ${label} · ES256`;
                        })()
                      : 'Initializing Kernel…'}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Selected Node Inspector Footer */}
      <div className="px-4 py-3 border-t border-[#E4E4E7] bg-[#FAFAFA] text-xs">
        {selectedNode.peer ? (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2 font-semibold text-[#09090B]">
                {selectedNode.peer.status === 'quarantined' ? (
                  <ShieldAlert className="w-3.5 h-3.5 text-[#DC2626]" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5 text-[#059669]" />
                )}
                <span>{selectedNode.peer.name}</span>
                <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[#F4F4F5] border border-[#E4E4E7] text-[#52525B]">
                  {selectedNode.peer.transport}
                </span>
              </div>
              <div className="font-mono text-[11px] text-[#71717A]">
                DID: <span className="text-[#09090B]">{selectedNode.peer.did}</span> · Sandbox:{' '}
                <span className="text-[#0055FF]">{selectedNode.peer.workerId}</span> · Calls:{' '}
                <span className="text-[#09090B]">{selectedNode.peer.callCount}</span>
              </div>
            </div>
            <span className="px-2 py-1 rounded border border-[#E4E4E7] bg-white font-mono text-[11px] text-[#52525B]">
              JWK {selectedNode.peer.keyThumbprint.slice(0, 12)}…
            </span>
          </div>
        ) : selectedNode.id === 'sly_data_vault' ? (
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[#92400E] font-medium">
              <Lock className="w-3.5 h-3.5 text-[#D97706]" />
              <span>Local sly_data PHI Vault — Raw biomarkers &amp; secrets never leave browser</span>
            </div>
            <span className="font-mono text-[11px] text-[#71717A]">{snapshot.slyData.length} keys</span>
          </div>
        ) : selectedNode.id === 'injection_firewall' ? (
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[#09090B] font-medium">
              <ShieldAlert className="w-3.5 h-3.5 text-[#0055FF]" />
              <span>Taint Firewall — Scans every cross-site output for prompt injection &amp; PHI leaks</span>
            </div>
            <span className="font-mono text-[11px] text-[#71717A]">5 rules + canary</span>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[#09090B] font-medium">
              <Cpu className="w-3.5 h-3.5 text-[#52525B]" />
              <span>Host Kernel: {snapshot.hostDid}</span>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#71717A]">
              <KeyRound className="w-3 h-3 text-[#059669]" />
              <span>ECDSA P-256 ({snapshot.hostThumbprint.slice(0, 12)}…)</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
