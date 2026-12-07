/**
 * Cognizant AI Lab — Worldwide Agentic Web MVP Specification (Profile 0.3, 18 Nov 2026)
 * Formal validator for /agent-manifest.json conformance.
 */

export interface MvpProfile03Check {
  id: string;
  requirement: string;
  passed: boolean;
  details: string;
}

export interface MvpProfile03ValidationResult {
  conformant: boolean;
  profile: string;
  scorePct: number;
  checks: MvpProfile03Check[];
  errors: string[];
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function validateWWAWMvpProfile03Manifest(raw: unknown): MvpProfile03ValidationResult {
  const checks: MvpProfile03Check[] = [];
  const errors: string[] = [];

  if (!isRecord(raw)) {
    return {
      conformant: false,
      profile: 'unknown',
      scorePct: 0,
      checks: [
        {
          id: 'root_object',
          requirement: 'Manifest root MUST be a JSON object',
          passed: false,
          details: 'Root value is not a plain JSON object.',
        },
      ],
      errors: ['Manifest root must be a JSON object.'],
    };
  }

  const rawProfile = typeof raw.profile === 'string' ? raw.profile.trim() : '';
  const profileOk = rawProfile === 'wwaw-mvp-0.3';
  const profile = rawProfile || 'missing';
  if (!profileOk) {
    errors.push(`Manifest must declare exact profile="wwaw-mvp-0.3" (found "${profile}").`);
  }
  checks.push({
    id: 'profile_version',
    requirement: 'Exact Profile Declaration: profile MUST equal "wwaw-mvp-0.3"',
    passed: profileOk,
    details: profileOk
      ? 'Exact profile="wwaw-mvp-0.3" declared.'
      : `Invalid or missing profile field ("${profile}"); expected exact "wwaw-mvp-0.3".`,
  });

  // 1. Networks index with front agent & resolved HOCON/JSON artifact
  const networks = Array.isArray(raw.networks) ? raw.networks : [];
  const firstNet = isRecord(networks[0]) ? networks[0] : null;
  const hasNetworkName = typeof firstNet?.name === 'string' && firstNet.name.trim().length > 0;
  const hasFrontAgent =
    (typeof firstNet?.front_man === 'string' && firstNet.front_man.trim().length > 0) ||
    (typeof firstNet?.front_agent === 'string' && firstNet.front_agent.trim().length > 0);
  const hasResolvedDef =
    (typeof firstNet?.hocon === 'string' && firstNet.hocon.trim().length > 0) ||
    (typeof firstNet?.resolved_definition_url === 'string' && firstNet.resolved_definition_url.trim().length > 0);

  const networksOk = networks.length > 0 && hasNetworkName && hasFrontAgent && hasResolvedDef;
  if (!networksOk) errors.push('networks[0] must define name, front_man/front_agent, and hocon/resolved_definition_url.');
  checks.push({
    id: 'networks_index',
    requirement: 'Tenet 1: Published networks index with front agent & resolved portable definition',
    passed: networksOk,
    details: networksOk
      ? `Indexed ${networks.length} network(s): "${firstNet?.name}" (front=${firstNet?.front_man ?? firstNet?.front_agent}, def=${firstNet?.hocon ?? firstNet?.resolved_definition_url}).`
      : 'Missing required networks[] metadata (name, front_man/front_agent, resolved definition URL).',
  });

  // 2. Pluggable Inference / BYOK Router metadata
  const llmRouter = isRecord(raw.llm_router) ? raw.llm_router : null;
  const routerOk = Boolean(
    llmRouter &&
      typeof llmRouter.base_url === 'string' &&
      llmRouter.base_url.startsWith('http') &&
      typeof llmRouter.byok_router === 'string',
  );
  if (!routerOk) errors.push('llm_router must declare base_url and byok_router.');
  checks.push({
    id: 'pluggable_inference',
    requirement: 'Tenet 3: Pluggable inference router & BYOK configuration (e.g. Mozilla Otari)',
    passed: routerOk,
    details: routerOk
      ? `Router ${llmRouter?.base_url} (BYOK enabled, mock=${Boolean(llmRouter?.mock)}).`
      : 'Missing llm_router.base_url or llm_router.byok_router.',
  });

  // 3. Peer-link & allowed_peers metadata
  const allowedPeers = Array.isArray(raw.allowed_peers) ? raw.allowed_peers : null;
  const peerLinks = isRecord(raw.peer_links) ? raw.peer_links : null;
  const linking = isRecord(raw.linking) ? raw.linking : null;
  const peerLinksOk = Boolean(allowedPeers && (peerLinks || linking));
  if (!peerLinksOk) errors.push('Manifest must declare allowed_peers and peer_links or linking metadata.');
  checks.push({
    id: 'peer_links',
    requirement: 'Peer-link metadata & allowed_peers discovery surface',
    passed: peerLinksOk,
    details: peerLinksOk
      ? `Declared ${allowedPeers?.length ?? 0} allowed peer(s) and ${Object.keys(peerLinks ?? {}).length} named peer link(s).`
      : 'Missing allowed_peers or peer_links / linking section.',
  });

  // 4. Peer-policy trust boundary
  const peerPolicy = isRecord(raw.peer_policy) ? raw.peer_policy : null;
  const policyOk = Boolean(
    peerPolicy &&
      typeof peerPolicy.mode === 'string' &&
      Array.isArray(peerPolicy.deny_origins),
  );
  if (!policyOk) errors.push('peer_policy must declare mode and deny_origins.');
  checks.push({
    id: 'peer_policy',
    requirement: 'Trust Boundary: Explicit peer_policy governing cross-origin peer contact',
    passed: policyOk,
    details: policyOk
      ? `Mode "${peerPolicy?.mode}" (default_deny=${Boolean(peerPolicy?.default_deny)}, signed_envelopes=${Boolean(peerPolicy?.require_signed_envelopes)}).`
      : 'Missing peer_policy.mode or peer_policy.deny_origins.',
  });

  // 5. Static self-contained browser runtime deployment declaration
  const deployment = isRecord(raw.deployment) ? raw.deployment : null;
  const deployOk = Boolean(
    deployment &&
      deployment.mode === 'static' &&
      deployment.self_contained_runtime === true &&
      deployment.direct_byok === true,
  );
  if (!deployOk) errors.push('deployment must declare static, self_contained_runtime=true, and direct_byok=true.');
  checks.push({
    id: 'static_browser_runtime',
    requirement: 'Tenet 2: Static browser-contained execution with direct BYOK',
    passed: deployOk,
    details: deployOk
      ? `Static bundle with self_contained_runtime=true, direct_byok=true, multi_origin_ready=${Boolean(deployment?.multi_origin_ready)}.`
      : 'Missing static self_contained_runtime / direct_byok deployment flags.',
  });

  // 6. MCP / WebMCP grounded capability declaration
  const agentMcp = isRecord(raw.agent_mcp) ? raw.agent_mcp : null;
  const mcpOk = Boolean(agentMcp && typeof agentMcp.protocol === 'string' && typeof agentMcp.front_man === 'string');
  if (!mcpOk) errors.push('agent_mcp must declare protocol and front_man.');
  checks.push({
    id: 'grounded_mcp',
    requirement: 'Grounded capabilities: MCP / WebMCP protocol metadata',
    passed: mcpOk,
    details: mcpOk
      ? `Protocol "${agentMcp?.protocol}" exposing ${Array.isArray(agentMcp?.exposed_tools) ? agentMcp.exposed_tools.length : 0} tool(s).`
      : 'Missing agent_mcp protocol metadata.',
  });

  const passedCount = checks.filter((c) => c.passed).length;
  const scorePct = Math.round((passedCount / checks.length) * 100);

  return {
    conformant: errors.length === 0,
    profile,
    scorePct,
    checks,
    errors,
  };
}
