import type React from 'react';
import { CheckCircle2, FileCheck2, GitBranch, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { MissionReport } from '../kernel/schema';

interface MissionReportCardProps {
  report: MissionReport;
  onOpenProofVerifier: () => void;
}

function renderInlineTokens(text: string): React.ReactNode {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g);
  return parts.map((part, pIdx) => {
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code
          key={pIdx}
          className="px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B] font-mono text-[11.5px]"
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**') && part.endsWith('**')) {
      return (
        <strong key={pIdx} className="text-[#09090B] font-semibold">
          {renderInlineTokens(part.slice(2, -2))}
        </strong>
      );
    }
    if (part.startsWith('*') && part.endsWith('*') && part.length > 2) {
      return (
        <em key={pIdx} className="text-[#52525B] not-italic font-normal">
          {part.slice(1, -1)}
        </em>
      );
    }
    return <span key={pIdx}>{part}</span>;
  });
}

function renderCleanMarkdown(md: string): React.ReactNode {
  const lines = md.split('\n').filter((l) => l.trim().length > 0);
  return (
    <div className="space-y-1.5 text-[13px] leading-relaxed text-[#27272A]">
      {lines.map((line, idx) => {
        if (line.startsWith('### ')) {
          return (
            <h4 key={idx} className="text-xs font-semibold uppercase tracking-wider text-[#71717A] mb-2">
              {line.replace(/^###\s+/, '')}
            </h4>
          );
        }
        const cleaned = line.replace(/^[-*]\s+/, '');
        return (
          <div key={idx} className="flex items-start gap-2.5">
            <span className="mt-2 w-1 h-1 rounded-full bg-[#09090B] shrink-0" />
            <p>{renderInlineTokens(cleaned)}</p>
          </div>
        );
      })}
    </div>
  );
}

export const MissionReportCard: React.FC<MissionReportCardProps> = ({ report, onOpenProofVerifier }) => {
  const isClinical = report.metrics.clinicalTrialsFound !== undefined;

  return (
    <section
      aria-live="polite"
      className="bg-white border border-[#E4E4E7] rounded-md shadow-[0_1px_2px_rgba(0,0,0,0.04)] overflow-hidden"
    >
      {/* Header Strip */}
      <div className="px-4 py-2.5 border-b border-[#E4E4E7] bg-[#FAFAFA] flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {report.blockedThreatsCount > 0 ? (
            <ShieldAlert className="w-4 h-4 text-[#DC2626]" />
          ) : (
            <CheckCircle2 className="w-4 h-4 text-[#059669]" />
          )}
          <span className="text-xs font-mono font-semibold text-[#09090B]">{report.missionId}</span>
          <span className="px-2 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[10.5px] font-mono text-[#52525B]">
            {report.plannerMode}
          </span>
          <span className="text-[11px] font-mono text-[#71717A]">
            {report.providerUsed} · {report.durationMs}ms
          </span>
        </div>

        <button
          type="button"
          onClick={onOpenProofVerifier}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-medium text-[#09090B] cursor-pointer transition"
        >
          <FileCheck2 className="w-3.5 h-3.5 text-[#059669]" />
          Verify .oaw-proof.json
        </button>
      </div>

      {/* Hairline KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-[#E4E4E7] border-b border-[#E4E4E7] font-mono tabular-nums">
        {isClinical ? (
          <>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">LIVE TRIALS</div>
              <div className="text-sm font-semibold text-[#09090B] mt-0.5">
                {report.metrics.clinicalTrialsFound} Recruiting
              </div>
            </div>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">LOCAL PHI MATCH</div>
              <div className="text-sm font-semibold text-[#059669] mt-0.5">
                {report.metrics.clinicalMatchesCount} Eligible
              </div>
            </div>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">PHI TRANSMITTED</div>
              <div className="text-sm font-semibold text-[#0055FF] mt-0.5">0 Bytes</div>
            </div>
          </>
        ) : (
          <>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">EST. TOTAL</div>
              <div className="text-sm font-semibold text-[#09090B] mt-0.5">
                {report.metrics.estimatedCostUsd !== undefined ? `$${report.metrics.estimatedCostUsd.toFixed(0)}` : 'N/A'}
              </div>
            </div>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">SLY_DATA CAP</div>
              <div
                className={`text-sm font-semibold mt-0.5 ${
                  report.metrics.budgetCompliant === true
                    ? 'text-[#059669]'
                    : report.metrics.budgetCompliant === false
                      ? 'text-[#DC2626]'
                      : 'text-[#71717A]'
                }`}
              >
                {report.metrics.budgetCompliant === true
                  ? 'COMPLIANT'
                  : report.metrics.budgetCompliant === false
                    ? 'OVER CAP'
                    : 'N/A'}
              </div>
            </div>
            <div className="p-3">
              <div className="text-[10px] text-[#71717A]">COMBINED CO2E</div>
              <div className="text-sm font-semibold text-[#0055FF] mt-0.5">
                {report.metrics.co2Kg !== undefined ? `${report.metrics.co2Kg} kg` : 'N/A'}
              </div>
            </div>
          </>
        )}
        <div className="p-3">
          <div className="text-[10px] text-[#71717A]">LIVE WEB APIS</div>
          <div className="text-sm font-semibold text-[#09090B] mt-0.5">{report.metrics.liveApiCallsCount} Live</div>
        </div>
        <div className="p-3">
          <div className="text-[10px] text-[#71717A]">ES256 + NONCE</div>
          <div className="text-sm font-semibold text-[#059669] mt-0.5">{report.verifiedSignaturesCount} Verified</div>
        </div>
        <div className="p-3">
          <div className="text-[10px] text-[#71717A]">INJECTIONS</div>
          <div
            className={`text-sm font-semibold mt-0.5 ${
              report.blockedThreatsCount > 0 ? 'text-[#DC2626]' : 'text-[#52525B]'
            }`}
          >
            {report.blockedThreatsCount} Blocked
          </div>
        </div>
      </div>

      {/* Synthesized Executive Output */}
      <div className="p-4 space-y-3">
        {renderCleanMarkdown(report.synthesisMarkdown)}

        <div className="pt-3 border-t border-[#E4E4E7] flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 text-[10.5px] font-mono text-[#71717A] mr-1">
            <GitBranch className="w-3 h-3" />
            DAG ({report.steps.length}):
          </span>
          {report.steps.map((step, idx) => (
            <span
              key={`${step.peerId}-${step.toolName}-${idx}`}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-mono ${
                step.status === 'verified'
                  ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                  : step.status === 'quarantined_injection'
                    ? 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                    : 'bg-[#FFFBEB] border-[#FDE68A] text-[#92400E]'
              }`}
            >
              {step.status === 'verified' ? <ShieldCheck className="w-3 h-3" /> : <ShieldAlert className="w-3 h-3" />}
              <span>{step.toolName}</span>
              <span className="opacity-70">{step.latencyMs}ms</span>
            </span>
          ))}
        </div>
      </div>
    </section>
  );
};
