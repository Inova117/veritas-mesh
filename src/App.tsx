import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { AuditInspector } from './components/AuditInspector';
import { CapabilityPromptModal } from './components/CapabilityPromptModal';
import { JudgeDemoBanner } from './components/JudgeDemoBanner';
import { MissionCommandBar } from './components/MissionCommandBar';
import { MissionReportCard } from './components/MissionReportCard';
import { TopologyGraph } from './components/TopologyGraph';
import { WorkbenchHeader, type WorkspaceTab } from './components/WorkbenchHeader';
import { meshRuntime, MISSION_PRESETS, type MeshSnapshot, type MissionPreset } from './kernel/meshRuntime';
import type { MissionReport } from './kernel/schema';

const FederationPanel = lazy(() => import('./components/FederationPanel'));
const SecurityPanel = lazy(() => import('./components/SecurityPanel'));
const ProofVerifierPanel = lazy(() => import('./components/ProofVerifierPanel'));
const ManifestStudio = lazy(() => import('./components/ManifestStudio'));
const ByokDrawer = lazy(() => import('./components/ByokDrawer'));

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
  const [judgeDemoCompleted, setJudgeDemoCompleted] = useState(false);
  const [lastReport, setLastReport] = useState<MissionReport | null>(null);

  const handleExportLatest = useCallback(() => meshRuntime.exportProofBundle(), []);
  const getTrustedPublicKeys = useCallback(() => meshRuntime.getPinnedPublicKeys(), []);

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
        return report;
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

  const handleJudgeDemo = async () => {
    const flagship = MISSION_PRESETS[0];
    setActiveTab('mesh');
    setSelectedPresetId(flagship.id);
    setGoalInput(flagship.goal);
    setJudgeDemoCompleted(false);
    meshRuntime.setAttackSimulation(false);
    const report = await handleRunMission({
      goal: flagship.goal,
      clinicalCondition: flagship.clinicalCondition,
      drugName: flagship.drugName,
      simulateAttack: false,
    });
    if (report) setJudgeDemoCompleted(true);
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#FAFAFA] text-[#09090B]">
      <WorkbenchHeader
        snapshot={snapshot}
        activeTab={activeTab}
        runningJudgeDemo={runningMission}
        onSelectTab={setActiveTab}
        onToggleAttack={() => meshRuntime.setAttackSimulation(!snapshot.attackSimulation)}
        onOpenByok={() => setByokOpen(true)}
        onRunJudgeDemo={() => void handleJudgeDemo()}
      />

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
              onSubmitGoal={() => void handleRunMission({ goal: goalInput })}
              onSelectPreset={(p) => void handlePresetClick(p)}
            />

            {judgeDemoCompleted && lastReport && (
              <JudgeDemoBanner
                report={lastReport}
                hostThumbprint={snapshot.hostThumbprint}
                onInspectProof={() => setActiveTab('verifier')}
                onRunWwawScorecard={() => setActiveTab('manifest')}
                onDismiss={() => setJudgeDemoCompleted(false)}
              />
            )}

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
                onConnectMcpServer={(url) => meshRuntime.discoverMcpServer(url, false)}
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
                getTrustedPublicKeys={getTrustedPublicKeys}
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
          <span>Zero-DOM Workers · Sandboxed Iframes · Non-Extractable ES256 · SHA-256 Merkle · WebMCP</span>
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
