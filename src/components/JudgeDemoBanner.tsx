import type React from 'react';
import { ArrowRight, CheckCircle2, FileCheck2, ShieldCheck, X } from 'lucide-react';
import type { MissionReport } from '../kernel/schema';

interface JudgeDemoBannerProps {
  report: MissionReport;
  hostThumbprint: string;
  onInspectProof: () => void;
  onRunWwawScorecard: () => void;
  onDismiss: () => void;
}

export const JudgeDemoBanner: React.FC<JudgeDemoBannerProps> = ({
  report,
  hostThumbprint,
  onInspectProof,
  onRunWwawScorecard,
  onDismiss,
}) => {
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="judge-demo-banner"
      className="p-3.5 rounded-md border border-[#A7F3D0] bg-[#ECFDF5] flex flex-wrap items-center justify-between gap-3"
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <CheckCircle2 className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
        <div className="min-w-0">
          <div className="text-xs font-semibold text-[#065F46]">
            30s Judge Proof Complete — ClinicalTrials.gov v2 + OpenFDA + NANDA DoH Verified ({report.durationMs}ms)
          </div>
          <div className="font-mono text-[11px] text-[#047857] mt-0.5">
            0 Bytes PHI transmitted · {report.verifiedSignaturesCount} ES256 signatures verified · Non-Extractable IDB
            JWK {hostThumbprint.slice(0, 12)}…
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={onInspectProof}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer transition"
        >
          <FileCheck2 className="w-3.5 h-3.5" />
          Inspect Auto-Verified Proof
          <ArrowRight className="w-3 h-3" />
        </button>

        <button
          type="button"
          onClick={onRunWwawScorecard}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#A7F3D0] text-[#065F46] text-xs font-medium cursor-pointer transition"
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          Run WWAW 0.3 Scorecard
        </button>

        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss judge proof banner"
          className="p-1 rounded text-[#047857] hover:bg-[#D1FAE5] cursor-pointer"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
};
