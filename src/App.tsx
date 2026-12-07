import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Code2,
  ExternalLink,
  FileCheck2,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { AuditInspector } from './components/AuditInspector';
import { CapabilityPromptModal } from './components/CapabilityPromptModal';
import { MissionCommandBar } from './components/MissionCommandBar';
import { MissionReportCard } from './components/MissionReportCard';
import { TopologyGraph } from './components/TopologyGraph';
import { meshRuntime, MISSION_PRESETS, type MeshSnapshot, type MissionPreset } from './kernel/meshRuntime';
import { PROVIDER_PRESETS } from './kernel/providers';
import type { MissionReport } from './kernel/schema';

const FederationPanel = lazy(() => import('./components/FederationPanel'));
const SecurityPanel = lazy(() => import('./components/SecurityPanel'));
const ProofVerifierPanel = lazy(() => import('./components/ProofVerifierPanel'));
const ManifestStudio = lazy(() => import('./components/ManifestStudio'));
const ByokDrawer = lazy(() => import('./components/ByokDrawer'));

type WorkspaceTab = 'mesh' | 'federation' | 'security' | 'verifier' | 'manifest';

function TabFallback() {
  return (
    <div className="p-8 rounded-md border border-[#E4E4E7] bg-white flex items-center justify-center gap-2 text-xs font-mono text-[#71717A]">
      <Loader2 className="w-4 h-4 animate-spin" />
      Loading workbench module…
    </div>
  );
}

export function App() {
  const [snapshot, setSnapshot] = useState<MeshSnapshot>(() => meshRuntime.getSnapshot());
  const [bootError, setBootError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('mesh');
  const [byokOpen, setByokOpen] = useState(false);

  const [goalInput, setGoalInput] = useState(MISSION_PRESETS[0].goal);
  const [selectedPresetId, setSelectedPresetId] = useState<string>(MISSION_PRESETS[0].id);
  const [runningMission, setRunningMission] = useState(false);
  const [lastReport, setLastReport] = useState<MissionReport | null>(null);

  const handleExportLatest = useCallback(() => meshRuntime.exportProofBundle(), []);

  useEffect(() => {
    meshRuntime.restoreSessionByok();
    const unsub = meshRuntime.subscribe(setSnapshot);
    meshRuntime.boot().catch((err) => {
      setBootError(err instanceof Error ? err.message : String(err));
    });
    return () => unsub();
  }, []);

  const handleRunMission = useCallback(
    async (override?: {
      goal?: string;
      clinicalCondition?: string;
      drugName?: string;
      origin?: string;
      destination?: string;
      gpuHours?: number;
      region?: string;
      carbonCapKg?: number;
      simulateAttack?: boolean;
    }) => {
      setRunningMission(true);
      try {
        const report = await meshRuntime.runMission({
          goal: override?.goal ?? goalInput,
          clinicalCondition: override?.clinicalCondition,
          drugName: override?.drugName,
          origin: override?.origin,
          destination: override?.destination,
          gpuHours: override?.gpuHours,
          region: override?.region,
          carbonCapKg: override?.carbonCapKg,
          simulateAttack: override?.simulateAttack ?? snapshot.attackSimulation,
        });
        setLastReport(report);
      } finally {
        setRunningMission(false);
      }
    },
    [goalInput, snapshot.attackSimulation],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && byokOpen) {
        e.preventDefault();
        setByokOpen(false);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && activeTab === 'mesh' && snapshot.initialized && !runningMission) {
        e.preventDefault();
        void handleRunMission({ goal: goalInput });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeTab, byokOpen, goalInput, handleRunMission, runningMission, snapshot.initialized]);

  const handlePresetClick = async (preset: MissionPreset) => {
    setSelectedPresetId(preset.id);
    setGoalInput(preset.goal);
    const attackFlag = Boolean(preset.simulateAttack);
    meshRuntime.setAttackSimulation(attackFlag);
    await handleRunMission({
      goal: preset.goal,
      clinicalCondition: preset.clinicalCondition,
      drugName: preset.drugName,
      origin: preset.origin,
      destination: preset.destination,
      gpuHours: preset.gpuHours,
      region: preset.region,
      carbonCapKg: preset.carbonCapKg,
      simulateAttack: attackFlag,
    });
  };

  const activeProviderPreset = PROVIDER_PRESETS[snapshot.byok.provider];

  return (
    <div className="min-h-screen flex flex-col bg-[#FAFAFA] text-[#09090B]">
      {/* 52px Pure-White Protocol Header */}
      <header className="sticky top-0 z-30 bg-white border-b border-[#E4E4E7]">
        <div className="max-w-[1480px] mx-auto px-4 sm:px-6 h-[52px] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-7 h-7 rounded-md bg-[#09090B] flex items-center justify-center shrink-0">
              <Shield className="w-3.5 h-3.5 text-white" />
            </div>
            <div className="flex items-center gap-2.5 min-w-0">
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
                  ? `READY · ${snapshot.realWebWorkersCount || snapshot.peers.length + 1} Workers (${snapshot.bootDurationMs}ms)`
                  : 'Initializing…'}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => meshRuntime.setAttackSimulation(!snapshot.attackSimulation)}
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
              onClick={() => setByokOpen(true)}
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
                type="button"
                role="tab"
                aria-selected={active}
                aria-controls={`panel-${tab.id}`}
                onClick={() => setActiveTab(tab.id)}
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

      {/* Main Content */}
      <main className="flex-1 max-w-[1480px] w-full mx-auto px-4 sm:px-6 py-5 space-y-4">
        {bootError && (
          <div className="p-3 rounded-md border border-[#FECACA] bg-[#FEF2F2] text-xs font-mono text-[#B91C1C] flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>Runtime Boot Error: {bootError}</span>
          </div>
        )}

        {activeTab === 'mesh' && (
          <div id="panel-mesh" role="tabpanel" aria-labelledby="tab-mesh" className="space-y-4">
            <MissionCommandBar
              goalInput={goalInput}
              selectedPresetId={selectedPresetId}
              running={runningMission}
              ready={snapshot.initialized}
              onChangeGoal={setGoalInput}
              onSubmitGoal={() => handleRunMission({ goal: goalInput })}
              onSelectPreset={handlePresetClick}
            />

            {lastReport && (
              <MissionReportCard
                report={lastReport}
                onOpenProofVerifier={() => setActiveTab('verifier')}
              />
            )}

            <section className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
              <div className="xl:col-span-6">
                <TopologyGraph snapshot={snapshot} />
              </div>
              <div className="xl:col-span-6">
                <AuditInspector
                  events={snapshot.auditEvents}
                  headHash={snapshot.auditHeadHash}
                  onVerifyChain={() => meshRuntime.verifyAuditChainIntegrity()}
                />
              </div>
            </section>
          </div>
        )}

        <Suspense fallback={<TabFallback />}>
          {activeTab === 'federation' && (
            <div id="panel-federation" role="tabpanel" aria-labelledby="tab-federation">
              <FederationPanel
                peers={snapshot.peers}
                preferredTransport={snapshot.preferredTransport}
                onChangeTransport={(t) => meshRuntime.setPreferredTransport(t)}
                onConnectCrossOriginPeers={(origins) => meshRuntime.connectCrossOriginPeers(origins)}
                onRunSecurityProbe={(peerId) => meshRuntime.runIframeSecurityProbe(peerId)}
                onDiscoverUrl={(url) => meshRuntime.discoverExternalUrl(url)}
                onImportManifest={(text) => meshRuntime.importPastedManifest(text, false)}
                onImportHocon={(text) => meshRuntime.importNeuroSanHocon(text, false)}
                onInvokeTool={(params) => meshRuntime.invokePeerTool(params)}
              />
            </div>
          )}

          {activeTab === 'security' && (
            <div id="panel-security" role="tabpanel" aria-labelledby="tab-security">
              <SecurityPanel
                capabilities={snapshot.capabilities}
                slyData={snapshot.slyData}
                hostThumbprint={snapshot.hostThumbprint}
                hostKeyExtractable={snapshot.hostKeyExtractable}
                vaultStorageMode={snapshot.vaultStorageMode}
                restoredFromVault={snapshot.restoredFromVault}
                onToggleCapability={(peerId, cap, granted) => meshRuntime.toggleCapability(peerId, cap, granted)}
                onUpdateSlyData={(key, value) => meshRuntime.updateSlyData(key, value)}
                onResetCryptographicSession={() => meshRuntime.resetCryptographicSession()}
              />
            </div>
          )}

          {activeTab === 'verifier' && (
            <div id="panel-verifier" role="tabpanel" aria-labelledby="tab-verifier">
              <ProofVerifierPanel
                hasMission={Boolean(snapshot.lastMissionReport)}
                onExportLatest={handleExportLatest}
              />
            </div>
          )}

          {activeTab === 'manifest' && (
            <div id="panel-manifest" role="tabpanel" aria-labelledby="tab-manifest">
              <ManifestStudio
                manifest={snapshot.hostManifest}
                mvp03Manifest={snapshot.mvpProfile03Manifest}
                mvp03Validation={snapshot.mvpProfile03Validation}
                webmcpRegistered={snapshot.webmcpRegistered}
                onExecuteExternalRpc={(method, params) =>
                  meshRuntime.handleExternalJsonRpc({
                    jsonrpc: '2.0',
                    method,
                    params,
                    origin: 'external-agent-simulator',
                  })
                }
              />
            </div>
          )}

          {byokOpen && (
            <ByokDrawer
              open={byokOpen}
              config={snapshot.byok}
              onClose={() => setByokOpen(false)}
              onChange={(next) => meshRuntime.setByokConfig(next)}
            />
          )}
        </Suspense>
      </main>

      <footer className="border-t border-[#E4E4E7] bg-white py-3 px-4 sm:px-6">
        <div className="max-w-[1480px] mx-auto flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#71717A]">
          <span>Veritas Mesh · Open Agentic Web Reference Runtime (Cognizant WWAW MVP 0.3 × Mozilla Otari × MIT NANDA)</span>
          <span>Zero-DOM Workers · Sandboxed Iframes · WebCrypto ES256 · SHA-256 Merkle · WebMCP</span>
        </div>
      </footer>

      <CapabilityPromptModal
        request={snapshot.pendingCapabilityRequest}
        onDecide={(decision) => meshRuntime.resolvePendingCapabilityRequest(decision)}
      />
    </div>
  );
}

export default App;
