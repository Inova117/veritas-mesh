import type React from 'react';
import {
  Activity,
  Code2,
  ExternalLink,
  FileCheck2,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Play,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { PROVIDER_PRESETS } from '../kernel/providers';
import type { MeshSnapshot } from '../kernel/runtimeTypes';

export type WorkspaceTab = 'mesh' | 'federation' | 'security' | 'verifier' | 'manifest';

interface WorkbenchHeaderProps {
  snapshot: MeshSnapshot;
  activeTab: WorkspaceTab;
  runningJudgeDemo: boolean;
  onSelectTab: (tab: WorkspaceTab) => void;
  onToggleAttack: () => void;
  onOpenByok: () => void;
  onRunJudgeDemo: () => void;
}

export const WorkbenchHeader: React.FC<WorkbenchHeaderProps> = ({
  snapshot,
  activeTab,
  runningJudgeDemo,
  onSelectTab,
  onToggleAttack,
  onOpenByok,
  onRunJudgeDemo,
}) => {
  const activeProviderPreset = PROVIDER_PRESETS[snapshot.byok.provider];
  const idbTooltip = `Persistent ${snapshot.vaultStorageMode === 'indexeddb' ? 'IndexedDB' : 'Memory'} ECDSA P-256 CryptoKey (extractable: ${String(snapshot.hostKeyExtractable)}) · JWK Thumbprint: ${snapshot.hostThumbprint}${snapshot.restoredFromVault ? ' · Restored across reload' : ''}`;
  const iframePeers = snapshot.peers.filter((p) => p.transport === 'iframe-sandbox').length;
  const workerPeers = snapshot.peers.filter((p) => p.transport === 'web-worker').length;
  const degradedPeers = snapshot.peers.filter((p) => p.degradedFallback || p.transport === 'degraded-in-process').length;
  const transportSummary =
    iframePeers > 0
      ? `${iframePeers} Cross-Origin Iframes`
      : degradedPeers > 0
        ? `${degradedPeers} DEGRADED`
        : `${workerPeers || snapshot.realWebWorkersCount} Workers`;

  return (
    <header className="sticky top-0 z-30 bg-white border-b border-[#E4E4E7]">
      <div className="max-w-[1480px] mx-auto px-4 sm:px-6 h-[52px] flex items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-7 h-7 rounded-md bg-[#09090B] flex items-center justify-center shrink-0">
            <Shield className="w-3.5 h-3.5 text-white" />
          </div>
          <div className="flex items-center gap-2 min-w-0">
            <h1 className="text-sm font-semibold tracking-tight text-[#09090B] whitespace-nowrap">
              Veritas Mesh
            </h1>
            <span className="hidden sm:inline-flex px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[10px] font-mono text-[#52525B]">
              WWAW MVP 0.3
            </span>
            <span className="hidden md:inline-block h-3.5 w-px bg-[#E4E4E7]" />
            <span
              className={`inline-flex items-center gap-1.5 text-xs font-mono truncate ${
                snapshot.initialized ? 'text-[#059669]' : 'text-[#D97706]'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  snapshot.initialized ? 'bg-[#059669]' : 'bg-[#D97706] animate-pulse'
                }`}
              />
              {snapshot.initialized
                ? `READY · ${transportSummary} (${snapshot.bootDurationMs}ms)`
                : 'Initializing…'}
            </span>
            {snapshot.initialized && (
              <span
                title={idbTooltip}
                data-testid="idb-key-pill"
                className="hidden xl:inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#FAFAFA] border border-[#E4E4E7] text-[10.5px] font-mono text-[#3F3F46] cursor-help whitespace-nowrap"
              >
                <Lock className="w-2.5 h-2.5 text-[#059669]" />
                IDB Key · Non-Extractable
              </span>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            data-testid="judge-demo-btn"
            disabled={!snapshot.initialized || runningJudgeDemo}
            onClick={onRunJudgeDemo}
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium transition cursor-pointer disabled:opacity-45"
          >
            {runningJudgeDemo ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3 h-3" />}
            <span>{runningJudgeDemo ? 'Running Demo…' : 'Judge Demo'}</span>
          </button>

          <button
            type="button"
            onClick={onToggleAttack}
            className={`inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md text-xs font-medium border transition cursor-pointer ${
              snapshot.attackSimulation
                ? 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                : 'bg-white border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5] hover:text-[#09090B]'
            }`}
          >
            <ShieldAlert className={`w-3.5 h-3.5 ${snapshot.attackSimulation ? 'text-[#DC2626]' : 'text-[#71717A]'}`} />
            <span className="hidden sm:inline">
              {snapshot.attackSimulation ? 'Attack Sim: ON' : 'Simulate Attack'}
            </span>
          </button>

          <button
            type="button"
            onClick={onOpenByok}
            className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-medium text-[#09090B] transition cursor-pointer"
          >
            <KeyRound className="w-3.5 h-3.5 text-[#52525B]" />
            <span className="hidden md:inline">
              {snapshot.byok.provider === 'builtin-local' ? 'BYOK Engine' : activeProviderPreset.name}
            </span>
            <span className="md:hidden">BYOK</span>
          </button>

          <a
            href="/agent-manifest.json"
            target="_blank"
            rel="noreferrer"
            className="hidden lg:inline-flex items-center gap-1 h-8 px-2.5 rounded-md bg-[#FAFAFA] hover:bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-mono text-[#52525B] hover:text-[#09090B] transition"
          >
            /agent-manifest.json
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </div>

      {/* Clean Underline Navigation Tabs */}
      <div
        role="tablist"
        aria-label="Veritas Mesh Workbench Views"
        className="max-w-[1480px] mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto border-t border-[#E4E4E7] bg-white"
      >
        {(
          [
            { id: 'mesh', label: 'Live Mesh & DAG', icon: Activity },
            { id: 'federation', label: `Federation (${snapshot.peers.length})`, icon: Globe },
            { id: 'security', label: 'Security & sly_data', icon: Lock },
            { id: 'verifier', label: 'Independent Proof Verifier', icon: FileCheck2 },
            { id: 'manifest', label: 'MVP 0.3 Manifest & Bridge', icon: Code2 },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              id={`tab-${tab.id}`}
              data-tab={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              aria-controls={`panel-${tab.id}`}
              onClick={() => onSelectTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition whitespace-nowrap cursor-pointer ${
                active
                  ? 'border-[#09090B] text-[#09090B]'
                  : 'border-transparent text-[#71717A] hover:text-[#09090B]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>
    </header>
  );
};
