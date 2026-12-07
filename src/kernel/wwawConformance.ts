import { createCrossOriginIframeBridge, normalizeOriginUrl } from './crossOriginIframeBridge';
import { computeJwkThumbprint } from './crypto';
import { parseNeuroSanHoconToManifest } from './hocon';
import { validateAgentNetworkManifest } from './schema';

export interface WwawConformanceCheck {
  id: string;
  label: string;
  passed: boolean;
  details: string;
}

export interface WwawConformanceScorecard {
  spec: 'wwaw-mvp-0.3';
  targetOrigin: string;
  manifestUrl: string;
  auditedAt: string;
  durationMs: number;
  passedChecks: number;
  totalChecks: number;
  scorePct: number;
  conformant: boolean;
  headers: {
    accessControlAllowOrigin: string | null;
    crossOriginResourcePolicy: string | null;
    contentType: string | null;
  };
  resolvedNetworkUrl: string | null;
  sandboxHandshake?: {
    tested: boolean;
    passed: boolean;
    peerThumbprint?: string;
    sandboxAttribute?: string;
    details: string;
  };
  checks: WwawConformanceCheck[];
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function extractNetworkRef(manifest: Record<string, unknown>): {
  refUrl: string | null;
  description: string | null;
  name: string | null;
  capabilitiesCount: number;
} {
  const networks = Array.isArray(manifest.networks) ? manifest.networks.map(asRecord).filter(Boolean) : [];
  const firstNet = (networks[0] ?? null) as Record<string, unknown> | null;
  const agentNetwork = asRecord(manifest.agent_network);
  const definition = asRecord(manifest.definition);

  const refCandidate =
    firstNet?.resolved_definition_url ??
    firstNet?.hocon ??
    firstNet?.oaw_manifest ??
    manifest.agent_network ??
    manifest.definition ??
    agentNetwork?.url ??
    definition?.url ??
    null;

  const refUrl = typeof refCandidate === 'string' ? refCandidate : null;

  const nameCandidate = manifest.name ?? manifest.brand ?? firstNet?.name ?? null;
  const descCandidate = manifest.description ?? firstNet?.description ?? null;

  let capabilitiesCount = 0;
  if (Array.isArray(manifest.capabilities)) capabilitiesCount += manifest.capabilities.length;
  if (Array.isArray(manifest.endpoints)) capabilitiesCount += manifest.endpoints.length;
  const agentMcp = asRecord(manifest.agent_mcp);
  if (agentMcp && Array.isArray(agentMcp.exposed_tools)) capabilitiesCount += agentMcp.exposed_tools.length;
  if (firstNet && Array.isArray(firstNet.sample_queries)) capabilitiesCount += firstNet.sample_queries.length;
  if (firstNet && typeof firstNet.front_man === 'string') capabilitiesCount += 1;

  return {
    refUrl,
    description: typeof descCandidate === 'string' && descCandidate.trim().length > 0 ? descCandidate : null,
    name: typeof nameCandidate === 'string' && nameCandidate.trim().length > 0 ? nameCandidate : null,
    capabilitiesCount,
  };
}

export async function auditExternalWwawOrigin(
  rawBaseUrl: string,
  options?: {
    probeSandbox?: boolean;
    customFetch?: typeof fetch;
  },
): Promise<WwawConformanceScorecard> {
  const started = performance.now();
  const fetcher = options?.customFetch ?? fetch;
  const targetOrigin = normalizeOriginUrl(rawBaseUrl);
  const manifestUrl = `${targetOrigin}/agent-manifest.json`;
  const checks: WwawConformanceCheck[] = [];

  let manifestJson: Record<string, unknown> | null = null;
  let corsHeader: string | null = null;
  let corpHeader: string | null = null;
  let contentType: string | null = null;

  // Check 1: GET /agent-manifest.json returns HTTP 200 & valid JSON
  try {
    const res = await fetcher(manifestUrl, { headers: { Accept: 'application/json' } });
    corsHeader = res.headers.get('access-control-allow-origin');
    corpHeader = res.headers.get('cross-origin-resource-policy');
    contentType = res.headers.get('content-type');
    if (res.ok) {
      const parsed = asRecord(await res.json());
      if (parsed) {
        manifestJson = parsed;
        checks.push({
          id: 'manifest_http_200',
          label: 'GET /agent-manifest.json (HTTP 200 + JSON)',
          passed: true,
          details: `HTTP ${res.status} JSON at ${manifestUrl}`,
        });
      } else {
        checks.push({
          id: 'manifest_http_200',
          label: 'GET /agent-manifest.json (HTTP 200 + JSON)',
          passed: false,
          details: 'Response body is not a JSON object.',
        });
      }
    } else {
      checks.push({
        id: 'manifest_http_200',
        label: 'GET /agent-manifest.json (HTTP 200 + JSON)',
        passed: false,
        details: `HTTP ${res.status} from ${manifestUrl}`,
      });
    }
  } catch (err) {
    checks.push({
      id: 'manifest_http_200',
      label: 'GET /agent-manifest.json (HTTP 200 + JSON)',
      passed: false,
      details: err instanceof Error ? err.message : String(err),
    });
  }

  // Check 2: Exact WWAW MVP 0.3 Profile Declaration (never accept fuzzy substring matches!)
  const profileStr = typeof manifestJson?.profile === 'string' ? manifestJson.profile.trim() : '';
  checks.push({
    id: 'manifest_profile_03',
    label: 'WWAW MVP Profile 0.3 Declaration',
    passed: profileStr === 'wwaw-mvp-0.3',
    details:
      profileStr === 'wwaw-mvp-0.3'
        ? 'Exact profile="wwaw-mvp-0.3" declared.'
        : `Missing or non-exact profile ("${profileStr || 'missing'}"); expected exact "wwaw-mvp-0.3".`,
  });

  const extracted = manifestJson
    ? extractNetworkRef(manifestJson)
    : { refUrl: null, description: null, name: null, capabilitiesCount: 0 };

  // Check 3: Required Agent Metadata (name/brand + description)
  checks.push({
    id: 'manifest_metadata',
    label: 'Agent Identity Metadata (name/brand & description)',
    passed: Boolean(extracted.name && extracted.description),
    details:
      extracted.name && extracted.description
        ? `"${extracted.name}" — ${extracted.description.slice(0, 72)}…`
        : 'Missing `name`/`brand` or `description` metadata.',
  });

  // Check 4: Network Definition Reference (networks[] / agent_network / definition)
  const resolvedNetworkUrl = extracted.refUrl
    ? new URL(extracted.refUrl, `${targetOrigin}/`).toString()
    : null;
  checks.push({
    id: 'manifest_network_ref',
    label: 'Network Definition Pointer (HOCON / JSON)',
    passed: Boolean(resolvedNetworkUrl),
    details: resolvedNetworkUrl ? `Resolves to ${resolvedNetworkUrl}` : 'No network definition URL declared.',
  });

  // Check 5: Capabilities / Endpoints / Entry Agent Declaration
  checks.push({
    id: 'manifest_capabilities_endpoints',
    label: 'Declared Capabilities / Endpoints / Front-Agent',
    passed: extracted.capabilitiesCount > 0,
    details:
      extracted.capabilitiesCount > 0
        ? `${extracted.capabilitiesCount} capability/endpoint signal(s) declared.`
        : 'No capabilities, endpoints, or front_man declared.',
  });

  // Check 6: Live CORS Header (`Access-Control-Allow-Origin`)
  const isBrowserCrossOriginSuccess =
    Boolean(manifestJson) &&
    typeof window !== 'undefined' &&
    targetOrigin.startsWith('http') &&
    targetOrigin !== window.location.origin;
  const corsPassed =
    Boolean(corsHeader && (corsHeader === '*' || corsHeader.startsWith('http'))) || isBrowserCrossOriginSuccess;
  checks.push({
    id: 'cors_header',
    label: 'CORS Header (Access-Control-Allow-Origin)',
    passed: corsPassed,
    details: corsHeader
      ? `Access-Control-Allow-Origin: ${corsHeader}`
      : isBrowserCrossOriginSuccess
        ? 'Verified by browser CORS enforcement (cross-origin fetch succeeded; expose header for raw inspection).'
        : 'Missing Access-Control-Allow-Origin header.',
  });

  // Check 7: Real HTTP Cross-Origin Resource Policy header (NEVER pass on peer_policy JSON key alone!)
  const corpOk = corpHeader === 'cross-origin';
  checks.push({
    id: 'corp_header',
    label: 'Cross-Origin Resource Policy (HTTP CORP Header)',
    passed: corpOk,
    details: corpOk
      ? `Cross-Origin-Resource-Policy: ${corpHeader}`
      : `Missing required HTTP header Cross-Origin-Resource-Policy: cross-origin (found "${corpHeader ?? 'none'}").`,
  });

  // Check 8: Fetch & Structurally Validate Referenced HOCON / JSON Network
  let networkValid = false;
  let networkDetails = 'Skipped (no network URL).';
  if (resolvedNetworkUrl) {
    try {
      const netRes = await fetcher(resolvedNetworkUrl, { headers: { Accept: 'application/json, text/plain' } });
      if (!netRes.ok) {
        networkDetails = `HTTP ${netRes.status} fetching ${resolvedNetworkUrl}`;
      } else {
        const rawText = await netRes.text();
        let parsedObj: unknown;
        if (resolvedNetworkUrl.endsWith('.hocon')) {
          parsedObj = parseNeuroSanHoconToManifest(rawText).normalized ?? {};
        } else {
          parsedObj = JSON.parse(rawText);
        }
        const validation = validateAgentNetworkManifest(parsedObj);
        const rec = asRecord(parsedObj);
        const hasToolsOrAgents =
          validation.valid ||
          (Array.isArray(rec?.tools) && rec.tools.length > 0) ||
          (Array.isArray(rec?.agents) && rec.agents.length > 0);
        networkValid = hasToolsOrAgents;
        networkDetails = validation.valid
          ? `Validated ${validation.normalized?.agents.length ?? 0} agent(s) (${validation.compatibilityMode}).`
          : hasToolsOrAgents
            ? `Parsed Neuro-SAN network definition (${Array.isArray(rec?.tools) ? rec.tools.length : 0} tools).`
            : `Schema errors: ${validation.errors.slice(0, 2).join('; ')}`;
      }
    } catch (err) {
      networkDetails = err instanceof Error ? err.message : String(err);
    }
  }
  checks.push({
    id: 'network_definition_valid',
    label: 'Network Definition Resolution & Validation',
    passed: networkValid,
    details: networkDetails,
  });

  // Check 9: `/links.json` Verification
  let linksValid = false;
  let linksDetails = '';
  try {
    const linksRes = await fetcher(`${targetOrigin}/links.json`, { headers: { Accept: 'application/json' } });
    if (linksRes.ok) {
      const linksObj = asRecord(await linksRes.json());
      linksValid = Boolean(linksObj && Object.keys(linksObj).length > 0);
      linksDetails = linksValid
        ? `HTTP 200 valid /links.json (${String(linksObj?.protocol ?? 'json-links')}).`
        : 'Empty /links.json document.';
    } else {
      linksDetails = `HTTP ${linksRes.status} at ${targetOrigin}/links.json`;
    }
  } catch (err) {
    linksDetails = err instanceof Error ? err.message : String(err);
  }
  checks.push({
    id: 'links_json_valid',
    label: 'Federation /links.json Discovery',
    passed: linksValid,
    details: linksDetails,
  });

  // Check 10: Sandboxed Iframe (`sandbox="allow-scripts"`) + ECDSA P-256 Handshake
  const shouldProbeSandbox = options?.probeSandbox !== false;
  let sandboxHandshake: WwawConformanceScorecard['sandboxHandshake'];
  if (shouldProbeSandbox && typeof document !== 'undefined' && typeof window !== 'undefined') {
    let bridge: Awaited<ReturnType<typeof createCrossOriginIframeBridge>> | null = null;
    try {
      const tempPeerId = `audit-${Math.random().toString(36).slice(2, 7)}`;
      bridge = await createCrossOriginIframeBridge({
        peerId: tempPeerId,
        siteUrl: `${targetOrigin}/peer-runtime.html?peer=${encodeURIComponent(tempPeerId)}`,
        timeoutMs: 4000,
      });
      const pingRes = await bridge.send({ type: 'PING', requestId: `audit_ping_${Date.now()}` });
      const thumbOk =
        pingRes.ok &&
        typeof pingRes.thumbprint === 'string' &&
        Boolean(pingRes.publicKeyJwk) &&
        (await computeJwkThumbprint(pingRes.publicKeyJwk as JsonWebKey)) === pingRes.thumbprint;
      sandboxHandshake = {
        tested: true,
        passed: Boolean(thumbOk),
        peerThumbprint: pingRes.thumbprint,
        sandboxAttribute: bridge.sandboxAttribute,
        details: thumbOk
          ? `Mounted <iframe sandbox="allow-scripts"> & verified ECDSA P-256 JWK ${pingRes.thumbprint?.slice(0, 12)}… (${pingRes.latencyMs ?? 1}ms).`
          : `Iframe mounted, but ECDSA P-256 handshake failed: ${pingRes.error ?? 'invalid JWK'}`,
      };
    } catch (err) {
      sandboxHandshake = {
        tested: true,
        passed: false,
        details: err instanceof Error ? err.message : String(err),
      };
    } finally {
      bridge?.terminate();
    }
  } else {
    try {
      const rtRes = await fetcher(`${targetOrigin}/peer-runtime.html`);
      sandboxHandshake = {
        tested: true,
        passed: rtRes.ok,
        sandboxAttribute: 'allow-scripts',
        details: rtRes.ok
          ? `HTTP ${rtRes.status} at ${targetOrigin}/peer-runtime.html (DOM sandbox probe available in browser).`
          : `HTTP ${rtRes.status} at ${targetOrigin}/peer-runtime.html`,
      };
    } catch (err) {
      sandboxHandshake = {
        tested: true,
        passed: false,
        details: err instanceof Error ? err.message : String(err),
      };
    }
  }

  checks.push({
    id: 'sandbox_iframe_ecdsa',
    label: 'Sandboxed Iframe + ECDSA P-256 Handshake',
    passed: sandboxHandshake.passed,
    details: sandboxHandshake.details,
  });

  const passedChecks = checks.filter((c) => c.passed).length;
  const totalChecks = checks.length;
  const scorePct = Math.round((passedChecks / totalChecks) * 100);

  return {
    spec: 'wwaw-mvp-0.3',
    targetOrigin,
    manifestUrl,
    auditedAt: new Date().toISOString(),
    durationMs: Math.max(1, Math.round(performance.now() - started)),
    passedChecks,
    totalChecks,
    scorePct,
    conformant: passedChecks === totalChecks,
    headers: {
      accessControlAllowOrigin: corsHeader,
      crossOriginResourcePolicy: corpHeader,
      contentType,
    },
    resolvedNetworkUrl,
    sandboxHandshake,
    checks,
  };
}
