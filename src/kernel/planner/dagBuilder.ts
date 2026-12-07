import { callByokLlm } from '../providers';
import type { ByokConfig, DiscoveredPeer, ExecutionPlan, PlannedStep, ToolDefinition } from '../schema';
import { extractMissionEntities } from './entities';

export interface PlanOverrides {
  clinicalCondition?: string;
  drugName?: string;
  origin?: string;
  destination?: string;
  gpuHours?: number;
  region?: string;
  carbonCapKg?: number;
}

/**
 * Validates that a step DAG is acyclic (Kahn's topological check) and every `dependsOn` reference exists.
 */
export function validateAcyclicDag(steps: PlannedStep[]): { valid: boolean; reason?: string } {
  const byId = new Map(steps.map((s) => [s.stepId, s]));
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();

  for (const s of steps) {
    inDegree.set(s.stepId, 0);
    dependents.set(s.stepId, []);
  }

  for (const s of steps) {
    for (const dep of s.dependsOn) {
      if (!byId.has(dep)) return { valid: false, reason: `UNKNOWN_DEPENDENCY:${dep}` };
      inDegree.set(s.stepId, (inDegree.get(s.stepId) ?? 0) + 1);
      dependents.get(dep)!.push(s.stepId);
    }
  }

  const queue = Array.from(inDegree.entries())
    .filter(([, deg]) => deg === 0)
    .map(([id]) => id);
  let visited = 0;

  while (queue.length > 0) {
    const id = queue.shift()!;
    visited += 1;
    for (const next of dependents.get(id) ?? []) {
      const deg = (inDegree.get(next) ?? 1) - 1;
      inDegree.set(next, deg);
      if (deg === 0) queue.push(next);
    }
  }

  return visited === steps.length ? { valid: true } : { valid: false, reason: 'DAG_CYCLE_DETECTED' };
}

function findMatchingExternalTools(
  goal: string,
  peers: DiscoveredPeer[],
): Array<{ peer: DiscoveredPeer; tool: ToolDefinition; score: number }> {
  const builtinIds = new Set(['nanda-registry', 'clinical-trials', 'climate-compute']);
  const stopWords = new Set(['with', 'from', 'that', 'this', 'have', 'find', 'check', 'plan', 'book', 'make', 'into', 'over', 'using', 'under', 'while', 'about', 'want', 'need']);
  const goalTokens = Array.from(
    new Set(
      goal
        .toLowerCase()
        .split(/[^a-z0-9_-]+/)
        .filter((t) => t.length >= 3 && !stopWords.has(t)),
    ),
  );

  const matches: Array<{ peer: DiscoveredPeer; tool: ToolDefinition; score: number }> = [];
  for (const peer of peers) {
    if (builtinIds.has(peer.peerId)) continue;
    for (const agent of peer.manifest.agents) {
      for (const tool of agent.tools ?? []) {
        const schemaKeys =
          typeof tool.input_schema?.properties === 'object' && tool.input_schema.properties !== null
            ? Object.keys(tool.input_schema.properties as Record<string, unknown>).join(' ')
            : '';
        const corpus = `${peer.peerId} ${peer.name} ${peer.manifest.description} ${agent.instructions} ${tool.name} ${tool.description} ${schemaKeys}`.toLowerCase();
        const hits = goalTokens.filter((tok) => corpus.includes(tok));
        if (hits.length >= 1) {
          matches.push({ peer, tool, score: hits.length });
        }
      }
    }
  }
  return matches.sort((a, b) => b.score - a.score);
}

export function buildDeterministicDagPlan(
  goal: string,
  peers: DiscoveredPeer[],
  overrides?: PlanOverrides,
): ExecutionPlan {
  const entities = extractMissionEntities(goal, peers);
  const clinicalCondition = overrides?.clinicalCondition ?? entities.clinicalCondition;
  const drugName = overrides?.drugName ?? entities.drugName;
  const origin = overrides?.origin ?? entities.origin;
  const destination = overrides?.destination ?? entities.destination;
  const gpuHours = overrides?.gpuHours ?? entities.gpuHours;
  const region = overrides?.region ?? entities.region ?? 'EU-Nordic-Hydro';
  const carbonCapKg = overrides?.carbonCapKg ?? entities.carbonCapKg ?? 120;

  const hasClinicalIntent = Boolean(clinicalCondition) || Boolean(drugName);
  const hasTravelIntent = Boolean(origin && destination);
  const hasGpuComputeIntent =
    Boolean(gpuHours) ||
    Boolean(entities.gpuSku) ||
    /\b(gpu|h100|a100|l40s|mi300x|compute\s+cluster|cloud\s+compute|cloud\s+gpu)\b/i.test(goal);
  const hasPolicyAuditIntent =
    Boolean(entities.license) ||
    /\b(spdx|open[- ]source\s+license|software\s+license|gdpr|eu\s+ai\s+act|data\s+residency)\b/i.test(goal);
  const hasComputeIntent = hasGpuComputeIntent || hasPolicyAuditIntent;

  const externalToolMatches = findMatchingExternalTools(goal, peers);
  const peerMap = new Map(peers.map((p) => [p.peerId, p]));
  const steps: PlannedStep[] = [];

  // HONEST REFUSAL: if NO registered peer tool matches the user's goal, NEVER silently run oncology trials!
  const hasAnyCapablePeer =
    (hasClinicalIntent && peerMap.has('clinical-trials')) ||
    ((hasTravelIntent || hasComputeIntent) && peerMap.has('climate-compute')) ||
    externalToolMatches.length > 0;

  if (!hasAnyCapablePeer) {
    const availableCapabilities = peers
      .flatMap((p) => p.manifest.agents.flatMap((a) => (a.tools ?? []).map((t) => `${p.peerId}:${t.name}`)))
      .join(', ');
    return {
      planId: `plan_${globalThis.crypto.randomUUID().slice(0, 8)}`,
      plannerMode: 'semantic-deterministic-dag',
      status: 'no_capable_peer',
      refusalReason: `No mounted Open Agentic Web peer declares tools capable of fulfilling "${goal.slice(0, 120)}". Mounted capabilities: ${availableCapabilities || 'none'}. Connect an MCP Streamable HTTP server or OAW peer in Federation to extend capabilities.`,
      goal,
      extractedEntities: { ...entities, externalPeersMatched: [] },
      steps: [],
    };
  }

  const targetPeersToVerify: string[] = [];
  if (hasClinicalIntent && peerMap.has('clinical-trials')) targetPeersToVerify.push('clinical-trials');
  if ((hasTravelIntent || hasComputeIntent) && peerMap.has('climate-compute')) targetPeersToVerify.push('climate-compute');
  for (const m of externalToolMatches) {
    if (!targetPeersToVerify.includes(m.peer.peerId)) targetPeersToVerify.push(m.peer.peerId);
  }

  if (peerMap.has('nanda-registry')) {
    for (const pid of targetPeersToVerify) {
      const p = peerMap.get(pid)!;
      steps.push({
        stepId: `verify_${pid}`,
        peerId: 'nanda-registry',
        toolName: 'nanda.resolve_agent_facts',
        capability: 'nanda:resolve',
        args: {
          network_id: p.manifest.network_id,
          did: p.did,
          did_web_pinned: p.keyTrustStatus === 'did-web-pinned',
          has_jwk: Boolean(p.publicKeyJwk),
          zero_dom_sandbox: p.transport === 'web-worker' || p.transport === 'iframe-sandbox',
        },
        dependsOn: [],
        rationale: `Verify ${p.name} (${p.did}) via live Cloudflare DoH DNSSEC resolution.`,
      });
    }
  }

  if (hasClinicalIntent && peerMap.has('clinical-trials')) {
    const dep = steps.some((s) => s.stepId === 'verify_clinical-trials') ? ['verify_clinical-trials'] : [];
    if (clinicalCondition) {
      steps.push({
        stepId: 'search_clinical_trials',
        peerId: 'clinical-trials',
        toolName: 'clinical.search_trials',
        capability: 'clinical:search_trials',
        args: { condition: clinicalCondition, page_size: 5 },
        dependsOn: dep,
        rationale: `Query live ClinicalTrials.gov API v2 for recruiting "${clinicalCondition}" studies (zero PHI).`,
      });
    }
    if (drugName) {
      steps.push({
        stepId: 'check_fda_safety',
        peerId: 'clinical-trials',
        toolName: 'clinical.check_drug_safety',
        capability: 'clinical:check_drug_safety',
        args: { drug_name: drugName },
        dependsOn: dep,
        rationale: `Fetch live OpenFDA drug labeling safety warnings for "${drugName}".`,
      });
    }
  }

  const climateDep = steps.some((s) => s.stepId === 'verify_climate-compute') ? ['verify_climate-compute'] : [];
  if (hasTravelIntent && origin && destination && peerMap.has('climate-compute')) {
    steps.push({
      stepId: 'estimate_route',
      peerId: 'climate-compute',
      toolName: 'climate.estimate_route',
      capability: 'climate:estimate_route',
      args: { origin, destination, prefer_rail: true },
      dependsOn: climateDep,
      rationale: `Geocode ${origin} → ${destination} via Open-Meteo and compute DEFRA CO2e.`,
    });
  }

  if (hasGpuComputeIntent && peerMap.has('climate-compute')) {
    const effectiveHours = gpuHours ?? 120;
    const effectiveSku = entities.gpuSku ?? 'H100-80GB';
    steps.push({
      stepId: 'quote_gpu',
      peerId: 'climate-compute',
      toolName: 'compute.quote_gpu',
      capability: 'compute:quote_gpu',
      args: { gpu_hours: effectiveHours, region, sku: effectiveSku },
      dependsOn: climateDep,
      rationale: `Optimize ${effectiveHours}h ${effectiveSku} across sovereign regions.`,
    });
  }

  if (hasPolicyAuditIntent && peerMap.has('climate-compute')) {
    const policyArgs: Record<string, unknown> = {
      jurisdiction: /\b(eu|gdpr|eea)\b/i.test(goal) ? 'EU-GDPR' : 'UNSPECIFIED',
      workload: goal.slice(0, 80),
    };
    if (entities.license) policyArgs.license = entities.license;
    steps.push({
      stepId: 'audit_policy',
      peerId: 'climate-compute',
      toolName: 'compute.audit_policy',
      capability: 'compute:audit_policy',
      args: policyArgs,
      dependsOn: climateDep,
      rationale: `Audit SPDX license (${entities.license ?? 'unspecified'}) and residency compliance.`,
    });
  }

  if ((hasTravelIntent || hasComputeIntent) && peerMap.has('climate-compute') && steps.some((s) => s.stepId === 'estimate_route' || s.stepId === 'quote_gpu')) {
    const deps: string[] = [];
    if (steps.some((s) => s.stepId === 'estimate_route')) deps.push('estimate_route');
    if (steps.some((s) => s.stepId === 'quote_gpu')) deps.push('quote_gpu');
    steps.push({
      stepId: 'verify_carbon_budget',
      peerId: 'climate-compute',
      toolName: 'climate.verify_budget',
      capability: 'climate:verify_budget',
      args: { cap_kg: carbonCapKg },
      dependsOn: deps,
      rationale: `Verify aggregate CO2e footprint against ${carbonCapKg} kg cap.`,
    });
  }

  const seenExtPeers = new Set<string>();
  for (const match of externalToolMatches) {
    if (seenExtPeers.has(match.peer.peerId)) continue;
    seenExtPeers.add(match.peer.peerId);
    const props =
      typeof match.tool.input_schema?.properties === 'object' && match.tool.input_schema.properties !== null
        ? Object.keys(match.tool.input_schema.properties as Record<string, unknown>)
        : [];
    const mappedArgs: Record<string, unknown> = { query: goal };
    if (props.includes('license')) mappedArgs.license = entities.license ?? 'Apache-2.0';
    if (props.includes('jurisdiction')) mappedArgs.jurisdiction = '$sly:org_jurisdiction';
    if (props.includes('project_name')) mappedArgs.project_name = 'Veritas Mesh Federated Mission';
    if (props.includes('topic')) mappedArgs.topic = goal.slice(0, 80);

    steps.push({
      stepId: `external_${match.peer.peerId}`,
      peerId: match.peer.peerId,
      toolName: match.tool.name,
      capability: match.tool.required_capability,
      args: mappedArgs,
      dependsOn: steps.some((s) => s.stepId === `verify_${match.peer.peerId}`) ? [`verify_${match.peer.peerId}`] : [],
      rationale: `Invoke matched external peer "${match.peer.name}" (${match.tool.name}).`,
    });
  }

  return {
    planId: `plan_${globalThis.crypto.randomUUID().slice(0, 8)}`,
    plannerMode: 'semantic-deterministic-dag',
    status: 'planned',
    goal,
    extractedEntities: {
      ...entities,
      clinicalCondition: clinicalCondition ?? entities.clinicalCondition,
      drugName: drugName ?? entities.drugName,
      origin: origin ?? entities.origin,
      destination: destination ?? entities.destination,
      gpuHours: gpuHours ?? entities.gpuHours,
      region,
      carbonCapKg,
      externalPeersMatched: Array.from(seenExtPeers),
    },
    steps,
  };
}

export function validateLlmPlanSteps(steps: PlannedStep[], peers: DiscoveredPeer[]): PlannedStep[] | null {
  const peerTools = new Map<string, Map<string, ToolDefinition>>();
  for (const p of peers) {
    const tools = new Map<string, ToolDefinition>();
    for (const a of p.manifest.agents) {
      for (const t of a.tools ?? []) tools.set(t.name, t);
    }
    peerTools.set(p.peerId, tools);
  }

  const normalized: PlannedStep[] = [];
  for (const s of steps) {
    if (typeof s.stepId !== 'string' || !s.stepId.trim()) return null;
    const toolsMap = peerTools.get(s.peerId);
    const toolDef = toolsMap?.get(s.toolName);
    if (!toolDef) return null;
    if (s.capability !== toolDef.required_capability) return null;

    const args = typeof s.args === 'object' && s.args !== null ? s.args : {};
    const requiredFields = Array.isArray(toolDef.input_schema?.required)
      ? (toolDef.input_schema.required as string[])
      : [];
    for (const reqField of requiredFields) {
      if (!(reqField in args) || args[reqField] === undefined || args[reqField] === '') return null;
    }

    normalized.push({
      stepId: s.stepId,
      peerId: s.peerId,
      toolName: s.toolName,
      capability: toolDef.required_capability,
      args,
      dependsOn: Array.isArray(s.dependsOn) ? s.dependsOn.filter((d): d is string => typeof d === 'string') : [],
      rationale: typeof s.rationale === 'string' ? s.rationale : 'Planned dynamically by BYOK LLM.',
    });
  }

  if (normalized.length === 0) return null;
  const dagCheck = validateAcyclicDag(normalized);
  return dagCheck.valid ? normalized : null;
}

export async function generateDynamicDagPlan(params: {
  goal: string;
  peers: DiscoveredPeer[];
  byok: ByokConfig;
  overrides?: PlanOverrides;
}): Promise<ExecutionPlan> {
  const deterministicPlan = buildDeterministicDagPlan(params.goal, params.peers, params.overrides);
  if (params.byok.provider === 'builtin-local') return deterministicPlan;

  const toolCatalog = params.peers.map((p) => ({
    peerId: p.peerId,
    name: p.name,
    did: p.did,
    tools: p.manifest.agents.flatMap((a) =>
      (a.tools ?? []).map((t) => ({
        toolName: t.name,
        capability: t.required_capability,
        description: t.description,
        inputSchema: t.input_schema,
      })),
    ),
  }));

  try {
    const llmRes = await callByokLlm(
      params.byok,
      'You are the Veritas Mesh DAG Planner. Output ONLY JSON: {"status":"planned"|"no_capable_peer","refusalReason":"...","steps":[{"stepId":"s1","peerId":"...","toolName":"...","capability":"...","args":{},"dependsOn":[],"rationale":"..."}]}. Only use peerIds, toolNames, and capabilities from the catalog. If no tool matches the user goal, output {"status":"no_capable_peer","steps":[]}. NEVER place raw PHI or sly_data secrets in tool arguments.',
      `Scrubbed Mission: ${params.goal}\n\nMounted Peers & Tools:\n${JSON.stringify(toolCatalog, null, 2)}`,
      () => JSON.stringify({ status: deterministicPlan.status, steps: deterministicPlan.steps }),
    );
    if (llmRes.usedFallback) return deterministicPlan;

    const jsonMatch = llmRes.content.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return deterministicPlan;
    const parsed = JSON.parse(jsonMatch[0]) as { status?: string; refusalReason?: string; steps?: PlannedStep[] };
    if (parsed.status === 'no_capable_peer') {
      return {
        ...deterministicPlan,
        plannerMode: 'byok-llm-dag',
        status: 'no_capable_peer',
        refusalReason: parsed.refusalReason ?? 'No mounted peer tool matches this goal.',
        steps: [],
      };
    }
    if (!Array.isArray(parsed.steps)) return deterministicPlan;

    const validatedSteps = validateLlmPlanSteps(parsed.steps, params.peers);
    if (!validatedSteps) return deterministicPlan;

    return {
      ...deterministicPlan,
      plannerMode: 'byok-llm-dag',
      status: 'planned',
      steps: validatedSteps,
    };
  } catch {
    return deterministicPlan;
  }
}
