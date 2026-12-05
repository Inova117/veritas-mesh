import { parseNeuroSanHoconToManifest } from './hocon';
import {
  validateAgentNetworkManifest,
  type AgentNetworkManifest,
  type ManifestValidationResult,
} from './schema';

export interface DiscoveredManifestPayload {
  peerId: string;
  manifestUrl: string;
  rawManifest: unknown;
  siteUrl?: string;
}

export async function fetchExternalManifestOverCors(rawUrl: string): Promise<DiscoveredManifestPayload> {
  const trimmed = rawUrl.trim();
  if (!trimmed) throw new Error('Please provide a valid Open Agentic Website URL.');

  const candidates: string[] = [];
  if (trimmed.endsWith('.json')) {
    candidates.push(trimmed);
  } else {
    const normalizedBase = trimmed.replace(/\/+$/, '');
    candidates.push(`${normalizedBase}/agent-manifest.json`);
    candidates.push(`${normalizedBase}/.well-known/agent-network.json`);
    candidates.push(`${normalizedBase}/agent-network.json`);
    candidates.push(normalizedBase);
  }

  let lastError = 'Unknown CORS/network error';
  for (const candidate of candidates) {
    try {
      const res = await fetch(candidate, {
        method: 'GET',
        mode: 'cors',
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) {
        lastError = `HTTP ${res.status} at ${candidate}`;
        continue;
      }
      let rawJson = (await res.json()) as Record<string, unknown>;

      // Cognizant WWAW MVP Profile 0.3 /agent-manifest.json -> resolve first network definition
      if (Array.isArray(rawJson.networks) && rawJson.networks.length > 0 && !rawJson.agents && !rawJson.tools) {
        const firstNet = rawJson.networks[0] as Record<string, unknown>;
        const defUrl = String(firstNet.resolved_definition_url ?? firstNet.hocon ?? '');
        if (defUrl) {
          const baseHref = typeof window !== 'undefined' ? window.location.origin : 'https://example.org';
          const resolvedDef = new URL(defUrl, new URL(candidate, baseHref)).toString();
          const defRes = await fetch(resolvedDef, {
            method: 'GET',
            mode: 'cors',
            headers: { Accept: 'application/json' },
          });
          if (defRes.ok) {
            rawJson = (await defRes.json()) as Record<string, unknown>;
          }
        }
      }

      const baseHref = typeof window !== 'undefined' ? window.location.origin : 'https://example.org';
      const slug =
        typeof rawJson.network_id === 'string' && rawJson.network_id.trim()
          ? rawJson.network_id.trim()
          : `ext-${new URL(candidate, baseHref).hostname.replace(/[^a-z0-9-]/gi, '-')}`;

      return {
        peerId: slug,
        manifestUrl: candidate,
        rawManifest: rawJson,
        siteUrl: trimmed,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  throw new Error(
    `Could not discover an Open Agentic Web manifest at "${trimmed}". Checked ${candidates.join(', ')}. Last error: ${lastError}`,
  );
}

export function parsePastedManifestJson(jsonText: string): {
  peerId: string;
  parsed: unknown;
  validation: ManifestValidationResult;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch (err) {
    throw new Error(`Invalid JSON syntax: ${err instanceof Error ? err.message : String(err)}`);
  }

  const validation = validateAgentNetworkManifest(parsed);
  if (!validation.valid || !validation.normalized) {
    throw new Error(`Manifest validation failed: ${validation.errors.join(' | ')}`);
  }

  return { peerId: validation.normalized.network_id, parsed, validation };
}

export function parseImportedHocon(hoconText: string): {
  peerId: string;
  manifest: AgentNetworkManifest;
} {
  const parsed = parseNeuroSanHoconToManifest(hoconText);
  if (!parsed.valid || !parsed.normalized) {
    throw new Error(`Neuro-SAN HOCON validation failed: ${parsed.errors.join(' | ')}`);
  }
  return { peerId: parsed.normalized.network_id, manifest: parsed.normalized };
}

export function computeInitialStructuralTrust(
  manifest: AgentNetworkManifest,
  validation: ManifestValidationResult,
): number {
  return Number(
    (
      0.25 +
      (validation.valid ? 0.2 : 0) +
      (manifest.security?.default_deny ? 0.1 : 0) +
      (manifest.security?.taint_track_remote_outputs ? 0.1 : 0) +
      0.15
    ).toFixed(2),
  );
}
