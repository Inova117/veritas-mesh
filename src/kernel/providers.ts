import type { ByokConfig, ByokProviderId } from './schema';

export interface ProviderPreset {
  id: ByokProviderId;
  name: string;
  badge: string;
  defaultModel: string;
  models: string[];
  defaultBaseUrl: string;
  requiresKey: boolean;
  notes: string;
}

export const PROVIDER_PRESETS: Record<ByokProviderId, ProviderPreset> = {
  'builtin-local': {
    id: 'builtin-local',
    name: 'Built-in In-Browser Engine',
    badge: 'ZERO-KEY • LOCAL WORKER',
    defaultModel: 'veritas-symbolic-planner-v1',
    models: ['veritas-symbolic-planner-v1'],
    defaultBaseUrl: 'worker://local',
    requiresKey: false,
    notes: '100% deterministic browser Web Worker planner & synthesis engine. Works immediately with zero API keys.',
  },
  'mozilla-otari': {
    id: 'mozilla-otari',
    name: 'Mozilla Otari Router',
    badge: 'MOZILLA OPEN ROUTER',
    defaultModel: 'alibaba/qwen3.8-flash',
    models: ['alibaba/qwen3.8-flash', 'otari/auto', 'openai/gpt-4o-mini'],
    defaultBaseUrl: 'https://api.otari.ai/api/v1',
    requiresKey: true,
    notes: 'Mozilla open-source LLM router (otari.ai). Pasting an otk_v1_eu_ key automatically switches to https://eu.api.otari.ai/api/v1.',
  },
  openai: {
    id: 'openai',
    name: 'OpenAI',
    badge: 'BYOK DIRECT',
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4o', 'o3-mini'],
    defaultBaseUrl: 'https://api.openai.com/v1',
    requiresKey: true,
    notes: 'Direct browser-to-OpenAI fetch. Key remains strictly in client memory/session.',
  },
  anthropic: {
    id: 'anthropic',
    name: 'Anthropic Claude',
    badge: 'BYOK DIRECT',
    defaultModel: 'claude-3-5-haiku-latest',
    models: ['claude-3-5-haiku-latest', 'claude-3-5-sonnet-latest'],
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    requiresKey: true,
    notes: 'Direct browser call using anthropic-dangerous-direct-browser-access header.',
  },
  gemini: {
    id: 'gemini',
    name: 'Google Gemini',
    badge: 'BYOK DIRECT',
    defaultModel: 'gemini-2.5-flash',
    models: ['gemini-2.5-flash', 'gemini-2.5-pro'],
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    requiresKey: true,
    notes: 'Direct browser-to-Gemini REST API call. Zero intermediary proxy.',
  },
  openrouter: {
    id: 'openrouter',
    name: 'OpenRouter',
    badge: 'MULTI-MODEL',
    defaultModel: 'openai/gpt-4o-mini',
    models: ['openai/gpt-4o-mini', 'anthropic/claude-3.5-haiku', 'meta-llama/llama-3.3-70b-instruct'],
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    requiresKey: true,
    notes: 'CORS-enabled unified gateway for open-weight and frontier models.',
  },
  ollama: {
    id: 'ollama',
    name: 'Ollama (Localhost)',
    badge: 'LOCAL WEIGHTS',
    defaultModel: 'llama3.2',
    models: ['llama3.2', 'qwen2.5:7b', 'mistral'],
    defaultBaseUrl: 'http://localhost:11434/v1',
    requiresKey: false,
    notes: 'Local open-weight inference via Ollama (run with OLLAMA_ORIGINS="*" for browser CORS).',
  },
};

export const DEFAULT_BYOK_CONFIG: ByokConfig = {
  provider: 'builtin-local',
  apiKey: '',
  model: PROVIDER_PRESETS['builtin-local'].defaultModel,
  baseUrl: PROVIDER_PRESETS['builtin-local'].defaultBaseUrl,
  persistInSession: false,
  fallbackToBuiltin: true,
};

export interface LlmCompletionResult {
  content: string;
  providerUsed: ByokProviderId;
  modelUsed: string;
  latencyMs: number;
  usedFallback?: boolean;
  warning?: string;
}

export async function callByokLlm(
  config: ByokConfig,
  systemPrompt: string,
  userPrompt: string,
  deterministicFallback: () => string,
): Promise<LlmCompletionResult> {
  const started = performance.now();

  if (config.provider === 'builtin-local') {
    return {
      content: deterministicFallback(),
      providerUsed: 'builtin-local',
      modelUsed: config.model || 'veritas-symbolic-planner-v1',
      latencyMs: Math.round(performance.now() - started),
    };
  }

  const preset = PROVIDER_PRESETS[config.provider];
  if (preset.requiresKey && !config.apiKey.trim()) {
    if (config.fallbackToBuiltin) {
      return {
        content: deterministicFallback(),
        providerUsed: 'builtin-local',
        modelUsed: 'veritas-symbolic-planner-v1',
        latencyMs: Math.round(performance.now() - started),
        usedFallback: true,
        warning: `No API key configured for ${preset.name}; executed safely with Built-in Local Engine.`,
      };
    }
    throw new Error(`API key is required for ${preset.name}.`);
  }

  try {
    let content = '';
    const baseUrl = (config.baseUrl || preset.defaultBaseUrl).replace(/\/+$/, '');

    if (config.provider === 'anthropic') {
      const res = await fetch(`${baseUrl}/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': config.apiKey.trim(),
          'anthropic-version': '2023-06-01',
          'anthropic-dangerous-direct-browser-access': 'true',
        },
        body: JSON.stringify({
          model: config.model || preset.defaultModel,
          max_tokens: 700,
          system: systemPrompt,
          messages: [{ role: 'user', content: userPrompt }],
        }),
      });
      if (!res.ok) {
        throw new Error(`Anthropic HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
      }
      const data = (await res.json()) as { content?: Array<{ type: string; text?: string }> };
      content = data.content?.find((b) => b.type === 'text')?.text ?? '';
    } else if (config.provider === 'gemini') {
      const model = config.model || preset.defaultModel;
      const url = `${baseUrl}/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(config.apiKey.trim())}`;
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
          generationConfig: { temperature: 0.2, maxOutputTokens: 700 },
        }),
      });
      if (!res.ok) {
        throw new Error(`Gemini HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
      }
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      content = data.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
    } else {
      // OpenAI-compatible: openai, mozilla-otari, openrouter, ollama
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (config.apiKey.trim()) {
        headers.Authorization = `Bearer ${config.apiKey.trim()}`;
      }
      if (config.provider === 'openrouter') {
        headers['HTTP-Referer'] = typeof window !== 'undefined' ? window.location.origin : 'https://veritas-mesh.openagenticweb.org';
        headers['X-Title'] = 'Veritas Mesh Open Agentic Web';
      }

      const res = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: config.model || preset.defaultModel,
          temperature: 0.2,
          max_tokens: 700,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      if (!res.ok) {
        throw new Error(`${preset.name} HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
      }
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      content = data.choices?.[0]?.message?.content ?? '';
    }

    if (!content.trim()) {
      throw new Error(`${preset.name} returned an empty response.`);
    }

    return {
      content: content.trim(),
      providerUsed: config.provider,
      modelUsed: config.model || preset.defaultModel,
      latencyMs: Math.round(performance.now() - started),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (config.fallbackToBuiltin) {
      return {
        content: deterministicFallback(),
        providerUsed: 'builtin-local',
        modelUsed: 'veritas-symbolic-planner-v1',
        latencyMs: Math.round(performance.now() - started),
        usedFallback: true,
        warning: `${preset.name} unreachable (${msg}); seamlessly fell back to Built-in Local Engine.`,
      };
    }
    throw err;
  }
}

export async function testByokConnection(
  config: ByokConfig,
): Promise<{ ok: boolean; latencyMs: number; message: string }> {
  const started = performance.now();
  if (config.provider === 'builtin-local') {
    return {
      ok: true,
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      message: 'Built-in Web Worker symbolic engine ready (zero external dependency).',
    };
  }

  try {
    const strictConfig: ByokConfig = { ...config, fallbackToBuiltin: false };
    const result = await callByokLlm(
      strictConfig,
      'Reply with exactly: OAW_OK',
      'Connection probe from Veritas Mesh BYOK panel.',
      () => 'OAW_OK',
    );
    return {
      ok: true,
      latencyMs: result.latencyMs,
      message: `Connected to ${PROVIDER_PRESETS[config.provider].name} (${result.modelUsed}): "${result.content.slice(0, 48)}"`,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Math.round(performance.now() - started),
      message: err instanceof Error ? err.message : String(err),
    };
  }
}
