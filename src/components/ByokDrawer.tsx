import type React from 'react';
import { useState } from 'react';
import { CheckCircle2, KeyRound, Loader2, Shield, Sparkles, X, XCircle } from 'lucide-react';
import { PROVIDER_PRESETS, testByokConnection } from '../kernel/providers';
import type { ByokConfig, ByokProviderId } from '../kernel/schema';

interface ByokDrawerProps {
  open: boolean;
  config: ByokConfig;
  onClose: () => void;
  onChange: (next: Partial<ByokConfig>) => void;
}

const PROVIDER_ORDER: ByokProviderId[] = [
  'builtin-local',
  'mozilla-otari',
  'openai',
  'anthropic',
  'gemini',
  'openrouter',
  'ollama',
];

export const ByokDrawer: React.FC<ByokDrawerProps> = ({ open, config, onClose, onChange }) => {
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; latencyMs: number; message: string } | null>(null);

  if (!open) return null;

  const activePreset = PROVIDER_PRESETS[config.provider];

  const handleSelectProvider = (provider: ByokProviderId) => {
    const preset = PROVIDER_PRESETS[provider];
    setTestResult(null);
    onChange({ provider, model: preset.defaultModel, baseUrl: preset.defaultBaseUrl });
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    setTestResult(await testByokConnection(config));
    setTesting(false);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Bring Your Own Key Inference Router"
      className="fixed inset-0 z-50 flex justify-end bg-black/30 backdrop-blur-[1px]"
    >
      <div className="w-full max-w-lg h-full bg-white border-l border-[#E4E4E7] flex flex-col shadow-xl">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#E4E4E7] bg-[#FAFAFA]">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-4 h-4 text-[#09090B]" />
            <div>
              <h2 className="text-sm font-semibold text-[#09090B]">Bring Your Own Key (BYOK) Router</h2>
              <p className="text-[11px] text-[#71717A]">100% Client-Side · Direct CORS · Auto-Detects Mozilla Otari US/EU</p>
            </div>
          </div>
          <button type="button" onClick={onClose} className="p-1.5 rounded-md text-[#71717A] hover:text-[#09090B] hover:bg-[#F4F4F5] cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          <div className="flex items-start gap-2.5 p-3 rounded-md border border-[#A7F3D0] bg-[#ECFDF5] text-xs text-[#065F46]">
            <Shield className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
            <div>
              <strong>Zero-Server Sovereignty:</strong> Keys stay strictly inside your browser and are never sent to
              peer sites. Pasting an <code className="font-mono">otk_</code> or <code className="font-mono">otk_v1_eu_</code> key
              automatically configures Mozilla Otari US or EU.
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-[11px] font-mono uppercase tracking-wider text-[#71717A]">Inference Provider</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {PROVIDER_ORDER.map((pid) => {
                const preset = PROVIDER_PRESETS[pid];
                const selected = config.provider === pid;
                return (
                  <button
                    key={pid}
                    type="button"
                    onClick={() => handleSelectProvider(pid)}
                    className={`text-left p-3 rounded-md border transition cursor-pointer ${
                      selected ? 'border-[#09090B] bg-[#FAFAFA]' : 'border-[#E4E4E7] bg-white hover:bg-[#FAFAFA]'
                    }`}
                  >
                    <div className="text-xs font-semibold text-[#09090B]">{preset.name}</div>
                    <div className="mt-0.5 font-mono text-[10px] text-[#0055FF]">{preset.badge}</div>
                  </button>
                );
              })}
            </div>
            <p className="text-xs text-[#52525B] pt-1">{activePreset.notes}</p>
          </div>

          <div className="space-y-3.5 pt-3 border-t border-[#E4E4E7]">
            <div>
              <label className="block text-[11px] font-mono uppercase tracking-wider text-[#71717A] mb-1.5">
                Model Identifier
              </label>
              <input
                type="text"
                value={config.model}
                onChange={(e) => onChange({ model: e.target.value })}
                className="w-full px-3 py-2 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
              />
              <div className="flex flex-wrap gap-1.5 mt-2">
                {activePreset.models.map((m) => (
                  <button
                    key={m}
                    type="button"
                    onClick={() => onChange({ model: m })}
                    className="px-2 py-0.5 rounded bg-[#F4F4F5] hover:bg-[#E4E4E7] text-[10.5px] font-mono text-[#27272A] cursor-pointer"
                  >
                    {m}
                  </button>
                ))}
              </div>
            </div>

            {config.provider !== 'builtin-local' && (
              <>
                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-[#71717A] mb-1.5">
                    Endpoint Base URL
                  </label>
                  <input
                    type="url"
                    value={config.baseUrl}
                    onChange={(e) => onChange({ baseUrl: e.target.value })}
                    className="w-full px-3 py-2 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-mono uppercase tracking-wider text-[#71717A] mb-1.5">
                    API Key {activePreset.requiresKey ? '(Required)' : '(Optional for Ollama)'}
                  </label>
                  <input
                    type="password"
                    value={config.apiKey}
                    onChange={(e) => onChange({ apiKey: e.target.value })}
                    placeholder={activePreset.requiresKey ? 'otk_... / sk-... / AIza...' : 'Optional'}
                    autoComplete="off"
                    className="w-full px-3 py-2 rounded-md bg-[#FAFAFA] border border-[#E4E4E7] text-xs font-mono text-[#09090B] focus:outline-none focus:bg-white focus:border-[#09090B]"
                  />
                </div>
              </>
            )}

            <div className="space-y-2 pt-1 text-xs text-[#52525B]">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.persistInSession}
                  onChange={(e) => onChange({ persistInSession: e.target.checked })}
                  className="rounded border-[#D4D4D8] accent-[#09090B]"
                />
                <span>Keep key in browser sessionStorage until tab closes</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.fallbackToBuiltin}
                  onChange={(e) => onChange({ fallbackToBuiltin: e.target.checked })}
                  className="rounded border-[#D4D4D8] accent-[#09090B]"
                />
                <span>Fall back gracefully to Built-in Local Worker Engine if unreachable</span>
              </label>
            </div>
          </div>

          <div className="pt-2 space-y-2.5">
            <button
              type="button"
              disabled={testing}
              onClick={handleTest}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-md bg-[#09090B] hover:bg-[#27272A] text-white text-xs font-medium transition cursor-pointer disabled:opacity-45"
            >
              {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
              {testing ? 'Probing Provider…' : 'Test Direct Browser Connection'}
            </button>

            {testResult && (
              <div
                className={`p-3 rounded-md border text-xs font-mono flex items-start gap-2 ${
                  testResult.ok
                    ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                    : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
                }`}
              >
                {testResult.ok ? <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" /> : <XCircle className="w-4 h-4 shrink-0 mt-0.5" />}
                <div>
                  <div>{testResult.message}</div>
                  <div className="text-[10px] opacity-75 mt-0.5">Latency: {testResult.latencyMs}ms</div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default ByokDrawer;
