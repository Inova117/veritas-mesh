import type React from 'react';
import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Link2,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { AuditEvent, AuditEventCategory } from '../kernel/schema';

interface AuditInspectorProps {
  events: AuditEvent[];
  headHash: string;
  onVerifyChain: () => Promise<{ valid: boolean; checkedCount: number; brokenAtSeq?: number; headHash: string }>;
}

type FilterKey = 'ALL' | 'RPC' | 'SECURITY' | 'CRYPTO' | 'SLY_DATA' | 'BRIDGE';

const CATEGORY_STYLES: Record<AuditEventCategory, string> = {
  DISCOVERY: 'text-[#52525B] bg-[#F4F4F5] border-[#E4E4E7]',
  PLANNER: 'text-[#0055FF] bg-[#EFF6FF] border-[#BFDBFE]',
  RPC_CALL: 'text-[#0055FF] bg-[#EFF6FF] border-[#BFDBFE]',
  RPC_RESULT: 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]',
  CAPABILITY_CHECK: 'text-[#92400E] bg-[#FFFBEB] border-[#FDE68A]',
  CAPABILITY_ESCALATION: 'text-[#92400E] bg-[#FFFBEB] border-[#FDE68A]',
  SLY_DATA_GUARD: 'text-[#92400E] bg-[#FFFBEB] border-[#FDE68A]',
  SECURITY_BLOCK: 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]',
  CRYPTO_VERIFY: 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]',
  LLM_INFERENCE: 'text-[#52525B] bg-[#F4F4F5] border-[#E4E4E7]',
  EXTERNAL_BRIDGE: 'text-[#0055FF] bg-[#EFF6FF] border-[#BFDBFE]',
};

export const AuditInspector: React.FC<AuditInspectorProps> = ({ events, headHash, onVerifyChain }) => {
  const [filter, setFilter] = useState<FilterKey>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    checkedCount: number;
    checkedAt: string;
  } | null>(null);

  const filtered = useMemo(() => {
    const rev = [...events].reverse();
    if (filter === 'ALL') return rev;
    if (filter === 'RPC') return rev.filter((e) => e.category === 'RPC_CALL' || e.category === 'RPC_RESULT' || e.category === 'PLANNER');
    if (filter === 'SECURITY')
      return rev.filter(
        (e) =>
          e.category === 'SECURITY_BLOCK' ||
          e.category === 'CAPABILITY_CHECK' ||
          e.category === 'CAPABILITY_ESCALATION',
      );
    if (filter === 'CRYPTO') return rev.filter((e) => e.category === 'CRYPTO_VERIFY');
    if (filter === 'SLY_DATA') return rev.filter((e) => e.category === 'SLY_DATA_GUARD');
    return rev.filter((e) => e.category === 'EXTERNAL_BRIDGE' || e.category === 'DISCOVERY');
  }, [events, filter]);

  const handleVerify = async () => {
    const res = await onVerifyChain();
    setChainStatus({
      valid: res.valid,
      checkedCount: res.checkedCount,
      checkedAt: new Date().toLocaleTimeString(),
    });
  };

  return (
    <div className="flex flex-col h-full rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-4 py-2.5 border-b border-[#E4E4E7] bg-[#FAFAFA]">
        <div className="flex items-center gap-2">
          <Terminal className="w-3.5 h-3.5 text-[#52525B]" />
          <span className="text-xs font-semibold tracking-tight text-[#09090B]">
            Protocol &amp; Merkle Audit Log
          </span>
          <span className="px-1.5 py-0.5 text-[10px] font-mono rounded bg-[#F4F4F5] border border-[#E4E4E7] text-[#52525B]">
            {events.length}
          </span>
        </div>
        <button
          type="button"
          onClick={handleVerify}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium bg-white hover:bg-[#F4F4F5] text-[#09090B] border border-[#E4E4E7] transition cursor-pointer"
        >
          <ShieldCheck className="w-3.5 h-3.5 text-[#059669]" />
          Verify Chain
        </button>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-[#E4E4E7] bg-white">
        <div className="flex flex-wrap gap-1">
          {(['ALL', 'RPC', 'CRYPTO', 'SECURITY', 'SLY_DATA', 'BRIDGE'] as FilterKey[]).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setFilter(key)}
              className={`px-2 py-0.5 rounded text-[10.5px] font-mono transition cursor-pointer ${
                filter === key
                  ? 'bg-[#09090B] text-white'
                  : 'text-[#71717A] hover:text-[#09090B] hover:bg-[#F4F4F5]'
              }`}
            >
              {key}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-1.5 font-mono text-[10.5px] text-[#71717A]">
          <Link2 className="w-3 h-3" />
          <span>HEAD {headHash.slice(0, 12)}…</span>
        </div>
      </div>

      {chainStatus && (
        <div
          className={`flex items-center justify-between px-4 py-2 text-[11px] font-mono border-b ${
            chainStatus.valid
              ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
              : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
          }`}
        >
          <span className="flex items-center gap-1.5">
            {chainStatus.valid ? <CheckCircle2 className="w-3.5 h-3.5" /> : <ShieldAlert className="w-3.5 h-3.5" />}
            {chainStatus.valid
              ? `SHA-256 Merkle chain intact across all ${chainStatus.checkedCount} events`
              : 'Audit chain tampering detected!'}
          </span>
          <span className="opacity-75">{chainStatus.checkedAt}</span>
        </div>
      )}

      <div className="flex-1 overflow-y-auto divide-y divide-[#E4E4E7] max-h-[540px]">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-[#71717A]">
            No protocol frames match this filter.
          </div>
        ) : (
          filtered.map((ev) => {
            const isOpen = expandedId === ev.id;
            return (
              <div key={ev.id} className="hover:bg-[#FAFAFA] transition">
                <button
                  type="button"
                  onClick={() => setExpandedId(isOpen ? null : ev.id)}
                  className="w-full text-left px-3.5 py-2.5 flex items-start gap-2 cursor-pointer"
                >
                  <span className="mt-0.5 text-[#71717A]">
                    {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5 mb-1">
                      <span className="font-mono text-[10px] text-[#71717A] tabular-nums">
                        #{ev.seq.toString().padStart(3, '0')}
                      </span>
                      <span className={`px-1.5 py-0.2 rounded border text-[10px] font-mono ${CATEGORY_STYLES[ev.category]}`}>
                        {ev.category}
                      </span>
                      <span className="font-mono text-[10.5px] text-[#52525B] truncate">
                        {ev.sourcePeer} → {ev.targetPeer}
                      </span>
                      {typeof ev.latencyMs === 'number' && (
                        <span className="ml-auto font-mono text-[10px] text-[#71717A] tabular-nums">
                          {ev.latencyMs}ms
                        </span>
                      )}
                    </div>
                    <p
                      className={`text-xs leading-snug ${
                        ev.severity === 'critical'
                          ? 'text-[#B91C1C] font-medium'
                          : ev.severity === 'warn'
                            ? 'text-[#92400E]'
                            : 'text-[#27272A]'
                      }`}
                    >
                      {ev.summary}
                    </p>
                  </div>
                </button>

                {isOpen && (
                  <div className="px-4 pb-3 pt-2 space-y-2 bg-[#FAFAFA] border-t border-[#E4E4E7]">
                    <div className="grid grid-cols-2 gap-2 font-mono text-[10.5px] text-[#52525B]">
                      <div>
                        <span className="text-[#71717A]">prevHash:</span> {ev.prevHash.slice(0, 18)}…
                      </div>
                      <div>
                        <span className="text-[#71717A]">eventHash:</span> {ev.eventHash.slice(0, 18)}…
                      </div>
                      {ev.capability && (
                        <div className="col-span-2">
                          <span className="text-[#71717A]">capability:</span>{' '}
                          <span className="text-[#0055FF]">{ev.capability}</span>
                        </div>
                      )}
                    </div>

                    {ev.envelope && (
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] font-mono text-[#047857]">
                          <FileCode2 className="w-3 h-3" />
                          <span>
                            ECDSA P-256 ({ev.envelope.verified ? 'VERIFIED' : 'UNVERIFIED'}) · Nonce{' '}
                            {ev.envelope.nonce.slice(0, 10)}… · {ev.envelope.transport ?? 'web-worker'}
                          </span>
                        </div>
                        <pre className="p-2.5 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[10.5px] text-[#09090B] overflow-x-auto max-h-56">
                          {JSON.stringify(ev.envelope, null, 2)}
                        </pre>
                      </div>
                    )}

                    {ev.metadata && (
                      <pre className="p-2.5 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[10.5px] text-[#27272A] overflow-x-auto max-h-48">
                        {JSON.stringify(ev.metadata, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
