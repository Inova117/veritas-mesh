import type React from 'react';
import { ArrowRight, Loader2, ShieldAlert, Terminal } from 'lucide-react';
import { MISSION_PRESETS, type MissionPreset } from '../kernel/presets';

interface MissionCommandBarProps {
  goalInput: string;
  selectedPresetId: string;
  running: boolean;
  ready: boolean;
  onChangeGoal: (val: string) => void;
  onSubmitGoal: () => void;
  onSelectPreset: (preset: MissionPreset) => void;
}

export const MissionCommandBar: React.FC<MissionCommandBarProps> = ({
  goalInput,
  selectedPresetId,
  running,
  ready,
  onChangeGoal,
  onSubmitGoal,
  onSelectPreset,
}) => {
  return (
    <section className="bg-white border border-[#E4E4E7] rounded-md shadow-[0_1px_2px_rgba(0,0,0,0.04)]">
      <div className="px-4 py-3 border-b border-[#E4E4E7] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="w-3.5 h-3.5 text-[#52525B]" />
          <h2 className="text-xs font-semibold tracking-tight text-[#09090B]">
            Zero-PHI Federated Agent Command
          </h2>
          <span className="text-[11px] text-[#71717A] hidden sm:inline">
            — Patient PHI stays inside local <code className="font-mono text-[#09090B]">sly_data</code>; untrusted cross-origin peers run in opaque sandboxes with ECDSA P-256 proofs
          </span>
        </div>
        <span className="text-[11px] font-mono text-[#71717A]">
          ClinicalTrials.gov v2 · OpenFDA · Cloudflare DoH · Open-Meteo
        </span>
      </div>

      <div className="p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSubmitGoal();
          }}
          className="flex flex-col sm:flex-row gap-2"
        >
          <input
            type="text"
            value={goalInput}
            onChange={(e) => onChangeGoal(e.target.value)}
            aria-label="Mission command prompt"
            placeholder="Describe a cross-site mission (e.g. Find melanoma trials and check Pembrolizumab safety, or Tokyo to Kyoto with 120h H100 compute)..."
            className="flex-1 h-10 px-3.5 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-[13px] text-[#09090B] placeholder:text-[#A1A1AA] focus:outline-none focus:bg-white focus:border-[#09090B] transition"
          />
          <button
            type="submit"
            disabled={running || !ready}
            className="h-10 px-4 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium inline-flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-45 shrink-0"
          >
            {running ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                Running DAG…
              </>
            ) : (
              <>
                Run Federated DAG
                <ArrowRight className="w-3.5 h-3.5" />
              </>
            )}
          </button>
        </form>

        {/* Quiet Spotlight-style preset chips */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11px] font-mono text-[#71717A] mr-0.5">Presets:</span>
          {MISSION_PRESETS.map((preset) => {
            const active = selectedPresetId === preset.id;
            const isAdversarial = preset.id === 'red-team-phi-defense';
            return (
              <button
                key={preset.id}
                type="button"
                disabled={running}
                onClick={() => onSelectPreset(preset)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border transition cursor-pointer ${
                  active
                    ? isAdversarial
                      ? 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                      : 'bg-[#F4F4F5] border-[#09090B] text-[#09090B]'
                    : 'bg-[#FAFAFA] border-[#E4E4E7] text-[#52525B] hover:bg-[#F4F4F5] hover:text-[#09090B]'
                }`}
              >
                {isAdversarial && <ShieldAlert className="w-3 h-3 text-[#DC2626]" />}
                <span>{preset.chipLabel}</span>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
};
