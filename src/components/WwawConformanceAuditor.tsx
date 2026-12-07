import type React from 'react';
import { useState } from 'react';
import { CheckCircle2, Download, Globe, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { DEFAULT_MULTI_ORIGIN_PEERS } from '../kernel/crossOriginIframeBridge';
import { auditExternalWwawOrigin, type WwawConformanceScorecard } from '../kernel/wwawConformance';

const QUICK_TARGETS = [
  { label: 'Clinical Peer (:4601)', url: DEFAULT_MULTI_ORIGIN_PEERS['clinical-trials'] },
  { label: 'NANDA Peer (:4602)', url: DEFAULT_MULTI_ORIGIN_PEERS['nanda-registry'] },
  { label: 'Climate Peer (:4603)', url: DEFAULT_MULTI_ORIGIN_PEERS['climate-compute'] },
];

export const WwawConformanceAuditor: React.FC = () => {
  const defaultOrigin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:4601';
  const [targetUrl, setTargetUrl] = useState(DEFAULT_MULTI_ORIGIN_PEERS['clinical-trials']);
  const [probeSandbox, setProbeSandbox] = useState(true);
  const [auditing, setAuditing] = useState(false);
  const [scorecard, setScorecard] = useState<WwawConformanceScorecard | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runAudit = async (urlOverride?: string) => {
    const target = (urlOverride ?? targetUrl).trim();
    if (!target) return;
    setTargetUrl(target);
    setAuditing(true);
    setError(null);
    try {
      const res = await auditExternalWwawOrigin(target, { probeSandbox });
      setScorecard(res);
    } catch (err) {
      setScorecard(null);
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setAuditing(false);
    }
  };

  const handleDownloadScorecard = () => {
    if (!scorecard) return;
    const blob = new Blob([JSON.stringify(scorecard, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const hostSlug = scorecard.targetOrigin.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_');
    a.href = url;
    a.download = `wwaw-mvp03-scorecard-${hostSlug}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#0055FF]" />
          <div>
            <h3 className="text-xs font-semibold text-[#09090B]">
              External WWAW MVP 0.3 Live Conformance Validator (10-Check Scorecard)
            </h3>
            <p className="text-[11px] text-[#52525B]">
              Audit any remote origin (<code className="font-mono text-[#09090B]">/agent-manifest.json</code>, CORS/CORP
              headers, HOCON/JSON network, <code className="font-mono text-[#09090B]">/links.json</code>, and{' '}
              <code className="font-mono text-[#09090B]">sandbox=&quot;allow-scripts&quot;</code> ECDSA P-256 handshake).
            </p>
          </div>
        </div>

        {scorecard && (
          <div className="flex items-center gap-2">
            <span
              className={`px-2 py-0.5 rounded font-mono text-[10.5px] font-semibold border ${
                scorecard.conformant
                  ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                  : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
              }`}
            >
              {scorecard.passedChecks}/{scorecard.totalChecks} PASS ({scorecard.scorePct}%)
            </span>
            <button
              type="button"
              onClick={handleDownloadScorecard}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-xs font-medium text-[#09090B] cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Scorecard JSON
            </button>
          </div>
        )}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runAudit();
        }}
        className="flex flex-wrap items-center gap-2"
      >
        <input
          type="text"
          value={targetUrl}
          onChange={(e) => setTargetUrl(e.target.value)}
          aria-label="Target WWAW origin URL"
          placeholder="https://your-agent.pages.dev or http://127.0.0.1:4601"
          className="flex-1 min-w-[260px] px-3 py-1.5 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
        />
        <label className="inline-flex items-center gap-1.5 text-[11px] text-[#52525B] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={probeSandbox}
            onChange={(e) => setProbeSandbox(e.target.checked)}
            className="rounded border-[#D4D4D8] accent-[#09090B]"
          />
          <span>Probe iframe + ES256</span>
        </label>
        <button
          type="submit"
          disabled={auditing}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer disabled:opacity-45"
        >
          {auditing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
          {auditing ? 'Auditing…' : 'Run Live Audit'}
        </button>
      </form>

      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-[10.5px] font-mono text-[#71717A]">Quick targets:</span>
        <button
          type="button"
          onClick={() => void runAudit(defaultOrigin)}
          className="px-2 py-0.5 rounded bg-[#F4F4F5] hover:bg-[#E4E4E7] border border-[#E4E4E7] text-[10.5px] font-mono text-[#27272A] cursor-pointer"
        >
          Current Origin
        </button>
        {QUICK_TARGETS.map((qt) => (
          <button
            key={qt.url}
            type="button"
            onClick={() => void runAudit(qt.url)}
            className="px-2 py-0.5 rounded bg-[#F4F4F5] hover:bg-[#E4E4E7] border border-[#E4E4E7] text-[10.5px] font-mono text-[#27272A] cursor-pointer"
          >
            {qt.label}
          </button>
        ))}
      </div>

      {error && (
        <div
          aria-live="polite"
          className="p-2.5 rounded-md border border-[#FECACA] bg-[#FEF2F2] text-xs font-mono text-[#B91C1C]"
        >
          {error}
        </div>
      )}

      {scorecard && (
        <div aria-live="polite" className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-2">
          {scorecard.checks.map((chk) => (
            <div
              key={chk.id}
              className={`p-2.5 rounded-md border text-xs ${
                chk.passed ? 'bg-[#FAFAFA] border-[#E4E4E7]' : 'bg-[#FEF2F2] border-[#FECACA]'
              }`}
            >
              <div className="flex items-center gap-1.5 font-semibold text-[#09090B]">
                {chk.passed ? (
                  <CheckCircle2 className="w-3.5 h-3.5 text-[#059669] shrink-0" />
                ) : (
                  <ShieldAlert className="w-3.5 h-3.5 text-[#DC2626] shrink-0" />
                )}
                <span className="truncate text-[11px]">{chk.label}</span>
              </div>
              <p className="font-mono text-[10px] text-[#52525B] mt-1 break-words">{chk.details}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
