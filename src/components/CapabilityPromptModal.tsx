import type React from 'react';
import { Lock, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import type { CapabilityDecision, PendingCapabilityRequest } from '../kernel/schema';

interface CapabilityPromptModalProps {
  request: PendingCapabilityRequest | null;
  onDecide: (decision: CapabilityDecision) => void;
}

export const CapabilityPromptModal: React.FC<CapabilityPromptModalProps> = ({ request, onDecide }) => {
  if (!request) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Human-in-the-Loop Capability Request"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/35 backdrop-blur-[1px] p-4"
    >
      <div className="w-full max-w-lg rounded-md border border-[#E4E4E7] bg-white shadow-xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#FDE68A] bg-[#FFFBEB]">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-4 h-4 text-[#D97706]" />
            <div>
              <h2 className="text-sm font-semibold text-[#09090B]">Human-in-the-Loop Capability Request</h2>
              <p className="text-[11px] font-mono text-[#92400E]">EXECUTION PAUSED · DEFAULT-DENY GUARD</p>
            </div>
          </div>
          <span className="px-2 py-0.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-[10px] font-mono text-[#B91C1C] uppercase">
            {request.riskLevel} risk
          </span>
        </div>

        <div className="p-5 space-y-4 text-xs">
          <p className="text-[#27272A] leading-relaxed">
            Peer <strong className="text-[#09090B]">{request.peerName}</strong> requests permission to invoke{' '}
            <code className="px-1.5 py-0.5 rounded bg-[#F4F4F5] border border-[#E4E4E7] font-mono text-[#09090B]">
              {request.toolName}
            </code>{' '}
            using capability{' '}
            <code className="px-1.5 py-0.5 rounded bg-[#FFFBEB] border border-[#FDE68A] font-mono text-[#92400E]">
              {request.capability}
            </code>
            .
          </p>

          <div className="grid grid-cols-2 gap-2 p-3 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] font-mono text-[11px]">
            <div>
              <span className="text-[#71717A] block">PEER DID</span>
              <span className="text-[#09090B] break-all">{request.peerDid}</span>
            </div>
            <div>
              <span className="text-[#71717A] block">SANDBOX</span>
              <span className="text-[#0055FF]">{request.workerId}</span>
            </div>
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-1.5 text-[10.5px] font-mono text-[#52525B]">
              <Lock className="w-3 h-3 text-[#059669]" />
              <span>SCRUBBED ARGUMENTS (ZERO RAW SLY_DATA):</span>
            </div>
            <pre className="p-2.5 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[11px] font-mono text-[#09090B] overflow-x-auto max-h-36">
              {JSON.stringify(request.argsPreview, null, 2)}
            </pre>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
            <button
              type="button"
              onClick={() => onDecide('allow_once')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white font-medium cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Allow Once
            </button>
            <button
              type="button"
              onClick={() => onDecide('grant_session')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-[#ECFDF5] hover:bg-[#D1FAE5] border border-[#A7F3D0] text-[#047857] font-medium cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              Grant Session
            </button>
            <button
              type="button"
              onClick={() => onDecide('deny')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] text-[#B91C1C] font-medium cursor-pointer"
            >
              <XCircle className="w-3.5 h-3.5" />
              Deny &amp; Replan
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
