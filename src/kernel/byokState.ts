import { DEFAULT_BYOK_CONFIG } from './providers';
import type { ByokConfig } from './schema';

const SESSION_KEY = 'veritas_mesh_byok';

export function mergeByokConfig(current: ByokConfig, next: Partial<ByokConfig>): ByokConfig {
  const merged = { ...current, ...next };
  if (typeof next.apiKey === 'string') {
    const k = next.apiKey.trim();
    if (k.startsWith('otk_v1_eu_')) {
      merged.provider = 'mozilla-otari';
      merged.baseUrl = 'https://eu.api.otari.ai/api/v1';
      if (!merged.model || merged.model.includes('veritas')) merged.model = 'alibaba/qwen3.8-flash';
    } else if (k.startsWith('otk_')) {
      merged.provider = 'mozilla-otari';
      merged.baseUrl = 'https://api.otari.ai/api/v1';
      if (!merged.model || merged.model.includes('veritas')) merged.model = 'alibaba/qwen3.8-flash';
    }
  }
  if (typeof window !== 'undefined') {
    if (merged.persistInSession) sessionStorage.setItem(SESSION_KEY, JSON.stringify(merged));
    else sessionStorage.removeItem(SESSION_KEY);
  }
  return merged;
}

export function loadSessionByok(): ByokConfig | null {
  if (typeof window === 'undefined') return null;
  try {
    const saved = sessionStorage.getItem(SESSION_KEY);
    return saved ? { ...DEFAULT_BYOK_CONFIG, ...(JSON.parse(saved) as Partial<ByokConfig>) } : null;
  } catch {
    return null;
  }
}
