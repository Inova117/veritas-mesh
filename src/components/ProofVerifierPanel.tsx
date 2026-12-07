import type React from 'react';
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileJson,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react';
import { verifyProofBundle } from '../kernel/proofBundle';
import type { ProofVerificationReport, VerifiableProofBundle } from '../kernel/schema';

interface ProofVerifierPanelProps {
  hasMission: boolean;
  onExportLatest: () => Promise<VerifiableProofBundle>;
  getTrustedPublicKeys: () => Record<string, JsonWebKey>;
}

export const ProofVerifierPanel: React.FC<ProofVerifierPanelProps> = ({
  hasMission,
  onExportLatest,
  getTrustedPublicKeys,
}) => {
  const [bundleText, setBundleText] = useState<string>('');
  const [report, setReport] = useState<ProofVerificationReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tamperedHint, setTamperedHint] = useState<string | null>(null);
  const userEditedRef = useRef(false);

  const runVerification = useCallback(
    async (rawJson: string) => {
      setError(null);
      try {
        const parsed = JSON.parse(rawJson) as VerifiableProofBundle;
        const trustedPublicKeys = getTrustedPublicKeys();
        const res = await verifyProofBundle(parsed, {
          ignoreExpiryForArchivalProof: true,
          trustedPublicKeys: Object.keys(trustedPublicKeys).length > 0 ? trustedPublicKeys : undefined,
        });
        setReport(res);
      } catch (err) {
        setReport(null);
        setError(`Invalid proof JSON: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
    [getTrustedPublicKeys],
  );

  const handleLoadLatest = useCallback(async () => {
    setError(null);
    setTamperedHint(null);
    userEditedRef.current = false;
    try {
      const bundle = await onExportLatest();
      const formatted = JSON.stringify(bundle, null, 2);
      setBundleText(formatted);
      await runVerification(formatted);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [onExportLatest, runVerification]);

  useEffect(() => {
    if (hasMission && !userEditedRef.current) {
      void handleLoadLatest();
    }
  }, [hasMission, handleLoadLatest]);

  const handleDownload = async () => {
    try {
      const text = bundleText.trim() ? bundleText : JSON.stringify(await onExportLatest(), null, 2);
      const blob = new Blob([text], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `veritas-mesh-mission-${Date.now()}.oaw-proof.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleTamperOneByte = async () => {
    if (!bundleText.trim()) return;
    userEditedRef.current = true;
    try {
      const parsed = JSON.parse(bundleText) as VerifiableProofBundle;
      if (parsed.envelopes && parsed.envelopes.length > 0) {
        const targetEnv = parsed.envelopes[parsed.envelopes.length - 1];
        (targetEnv.payload as Record<string, unknown>)._tampered_field = 999999;
        if (parsed.audit_chain?.events?.length > 1) {
          parsed.audit_chain.events[1].summary = `${parsed.audit_chain.events[1].summary} [TAMPERED]`;
        }
        const mutated = JSON.stringify(parsed, null, 2);
        setBundleText(mutated);
        setTamperedHint(
          `Mutated 1 field in envelope "${targetEnv.id}" AND altered audit event #2. WebCrypto ECDSA + SHA-256 Merkle pinpoint both.`,
        );
        await runVerification(mutated);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDownloadTrustedKeys = () => {
    const keys = getTrustedPublicKeys?.() ?? {};
    const blob = new Blob([JSON.stringify(keys, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'trusted-keys.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      userEditedRef.current = true;
      const text = String(reader.result ?? '');
      setBundleText(text);
      setTamperedHint(null);
      await runVerification(text);
    };
    reader.readAsText(file);
  };

  return (
    <div className="space-y-4">
      <div className="p-4 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#059669]" />
            <h2 className="text-sm font-semibold tracking-tight text-[#09090B]">
              Independent Cryptographic Execution Proof Verifier
            </h2>
          </div>
          <p className="text-xs text-[#52525B] mt-0.5">
            Verify any exported <code className="font-mono text-[#09090B]">.oaw-proof.json</code> independently via
            WebCrypto ECDSA P-256 + SHA-256 Merkle hashing, or mutate 1 byte to observe instant tamper detection.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={!hasMission}
            onClick={handleLoadLatest}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer disabled:opacity-40"
          >
            <FileJson className="w-3.5 h-3.5" />
            Load Latest Mission Proof
          </button>

          <button
            type="button"
            disabled={!hasMission && !bundleText.trim()}
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B] text-xs font-medium cursor-pointer disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            Export .oaw-proof.json
          </button>

          <button
            type="button"
            onClick={handleDownloadTrustedKeys}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B] text-xs font-medium cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Download trusted-keys.json
          </button>

          <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-[#F4F4F5] border border-[#E4E4E7] text-[#09090B] text-xs font-medium cursor-pointer">
            <Upload className="w-3.5 h-3.5" />
            Upload File
            <input type="file" accept=".json" onChange={handleFileUpload} className="hidden" />
          </label>
        </div>
      </div>

      {!hasMission && !bundleText && (
        <div className="p-3.5 rounded-md border border-[#FDE68A] bg-[#FFFBEB] text-xs text-[#92400E] font-mono">
          Run any federated mission in &quot;Live Mesh &amp; DAG&quot; first, then click &quot;Load Latest Mission Proof&quot; (or upload an existing .oaw-proof.json file).
        </div>
      )}

      {tamperedHint && (
        <div className="p-3 rounded-md border border-[#FECACA] bg-[#FEF2F2] text-xs font-mono text-[#B91C1C] flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{tamperedHint}</span>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-md border border-[#FECACA] bg-[#FEF2F2] text-xs font-mono text-[#B91C1C]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] overflow-hidden flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-[#E4E4E7] bg-[#FAFAFA]">
            <span className="text-xs font-medium text-[#52525B]">
              Proof Bundle JSON (editable for tamper testing)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!bundleText.trim()}
                onClick={handleTamperOneByte}
                className="px-2.5 py-1 rounded-md bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] text-[#B91C1C] text-xs font-medium cursor-pointer disabled:opacity-40"
              >
                Tamper 1 Byte
              </button>
              <button
                type="button"
                disabled={!bundleText.trim()}
                onClick={() => runVerification(bundleText)}
                className="px-2.5 py-1 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium cursor-pointer disabled:opacity-40"
              >
                Verify Independently
              </button>
            </div>
          </div>
          <textarea
            value={bundleText}
            onChange={(e) => {
              userEditedRef.current = true;
              setBundleText(e.target.value);
            }}
            aria-label="Proof bundle JSON"
            rows={19}
            placeholder="Paste or load a .oaw-proof.json bundle here..."
            className="flex-1 p-3.5 bg-[#F4F4F5] text-[11px] font-mono text-[#09090B] focus:outline-none resize-y"
          />
        </div>

        <div className="xl:col-span-5 space-y-4">
          <div className="rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] overflow-hidden">
            <div className="px-4 py-2.5 border-b border-[#E4E4E7] bg-[#FAFAFA] flex items-center justify-between">
              <span className="text-xs font-semibold text-[#09090B]">WebCrypto Audit Verdict</span>
              {report && (
                <span
                  className={`px-2 py-0.5 rounded font-mono text-[10.5px] font-semibold border ${
                    report.valid
                      ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                      : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                  }`}
                >
                  {report.valid ? 'CRYPTOGRAPHICALLY VALID' : 'TAMPERING DETECTED'}
                </span>
              )}
            </div>

            <div className="p-4 space-y-2.5" aria-live="polite">
              {!report ? (
                <div className="text-xs font-mono text-[#71717A]">
                  Awaiting proof bundle to verify ECDSA P-256 signatures, JWK thumbprints, anti-replay nonces, and
                  SHA-256 Merkle chain.
                </div>
              ) : (
                report.checks.map((chk) => (
                  <div
                    key={chk.id}
                    className={`p-3 rounded-md border text-xs ${
                      chk.passed ? 'bg-[#ECFDF5] border-[#A7F3D0]' : 'bg-[#FEF2F2] border-[#FECACA]'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      {chk.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-[#059669] shrink-0" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-[#DC2626] shrink-0" />
                      )}
                      <span className={chk.passed ? 'text-[#065F46]' : 'text-[#991B1B]'}>{chk.label}</span>
                    </div>
                    <p className="font-mono text-[11px] text-[#3F3F46] mt-1">{chk.details}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="rounded-md border border-[#E4E4E7] bg-white shadow-[0_1px_2px_rgba(0,0,0,0.04)] p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#09090B]">
              <Terminal className="w-3.5 h-3.5 text-[#52525B]" />
              <span>Offline Zero-Dependency Node.js CLI</span>
            </div>
            <p className="text-xs text-[#52525B]">
              Verify any exported proof completely outside the browser against externally pinned public keys:
            </p>
            <pre className="p-2.5 rounded-md bg-[#F4F4F5] border border-[#E4E4E7] text-[11px] font-mono text-[#09090B] overflow-x-auto">
              pnpm run verify-proof ./veritas-mesh-mission.oaw-proof.json --trusted-keys ./trusted-keys.json
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ProofVerifierPanel;
