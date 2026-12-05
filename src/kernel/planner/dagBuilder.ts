import { callByokLlm } from '../providers';
import type { ByokConfig, DiscoveredPeer, ExecutionPlan, PlannedStep } from '../schema';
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

  const hasClinicalIntent = Boolean(clinicalCondition);
  const hasTravelIntent = Boolean(origin && destination) || /\b(travel|trip|route|rail|flight|train|carbon|transit)\b/i.test(goal);
  const hasComputeIntent = Boolean(gpuHours) || /\b(gpu|compute|cloud|cluster|gdpr|compliance|spdx|license|h100|a100|mi300x)\b/i.test(goal);

  const steps: PlannedStep[] = [];
  const peerMap = new Map(peers.map((p) => [p.peerId, p]));

  const runClinical = hasClinicalIntent || (!hasTravelIntent && !hasComputeIntent && entities.externalPeersMatched.length === 0);
  const runTravel = hasTravelIntent;
  const runCompute = hasComputeIntent;

  const targetPeersToVerify: string[] = [];
  if (runClinical && peerMap.has('clinical-trials')) targetPeersToVerify.push('clinical-trials');
  if ((runTravel || runCompute) && peerMap.has('climate-compute')) targetPeersToVerify.push('climate-compute');
  for (const extId of entities.externalPeersMatched) {
    if (peerMap.has(extId)) targetPeersToVerify.push(extId);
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
          has_jwk: Boolean(p.publicKeyJwk),
          schema_valid: p.validation.valid,
          default_deny: Boolean(p.manifest.security?.default_deny),
          taint_tracking: Boolean(p.manifest.security?.taint_track_remote_outputs),
          zero_dom_sandbox: true,
        },
        dependsOn: [],
        rationale: `Verify ${p.name} (${p.did}) via live Cloudflare DoH & cryptographic trust scoring.`,
      });
    }
  }

  if (runClinical && peerMap.has('clinical-trials')) {
    const dep = steps.some((s) => s.stepId === 'verify_clinical-trials') ? ['verify_clinical-trials'] : [];
    const cond = clinicalCondition ?? 'non-small cell lung cancer';
    const drug = drugName ?? 'osimertinib';
    steps.push(
      {
        stepId: 'search_clinical_trials',
        peerId: 'clinical-trials',
        toolName: 'clinical.search_trials',
        capability: 'clinical:search_trials',
        args: { condition: cond, page_size: 5 },
        dependsOn: dep,
        rationale: `Query live ClinicalTrials.gov API v2 for recruiting "${cond}" studies (zero PHI).`,
      },
      {
        stepId: 'check_fda_safety',
        peerId: 'clinical-trials',
        toolName: 'clinical.check_drug_safety',
        capability: 'clinical:check_drug_safety',
        args: { drug_name: drug },
        dependsOn: dep,
        rationale: `Fetch live OpenFDA drug labeling safety warnings for "${drug}".`,
      },
    );
  }

  const climateDep = steps.some((s) => s.stepId === 'verify_climate-compute') ? ['verify_climate-compute'] : [];
  if (runTravel && peerMap.has('climate-compute')) {
    steps.push({
      stepId: 'estimate_route',
      peerId: 'climate-compute',
      toolName: 'climate.estimate_route',
      capability: 'climate:estimate_route',
      args: { origin: origin ?? 'Tokyo', destination: destination ?? 'Kyoto', prefer_rail: true },
      dependsOn: climateDep,
      rationale: `Geocode ${origin ?? 'Tokyo'} → ${destination ?? 'Kyoto'} via Open-Meteo and compute DEFRA CO2e.`,
    });
  }

  if (runCompute && peerMap.has('climate-compute')) {
    steps.push(
      {
        stepId: 'quote_gpu',
        peerId: 'climate-compute',
        toolName: 'compute.quote_gpu',
        capability: 'compute:quote_gpu',
        args: { gpu_hours: gpuHours ?? 120, region, sku: entities.gpuSku ?? 'H100-80GB' },
        dependsOn: climateDep,
        rationale: `Optimize ${gpuHours ?? 120}h ${entities.gpuSku ?? 'H100-80GB'} across 5 regions.`,
      },
      {
        stepId: 'audit_policy',
        peerId: 'climate-compute',
        toolName: 'compute.audit_policy',
        capability: 'compute:audit_policy',
        args: { jurisdiction: '$sly:org_jurisdiction', workload: goal.slice(0, 80), license: entities.license ?? 'Apache-2.0' },
        dependsOn: climateDep,
        rationale: `Audit SPDX license (${entities.license ?? 'Apache-2.0'}) and EEA residency compliance.`,
      },
    );
  }

  if ((runTravel || runCompute) && peerMap.has('climate-compute')) {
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

  for (const extId of entities.externalPeersMatched) {
    const extPeer = peerMap.get(extId);
    if (!extPeer) continue;
    const firstAgent = extPeer.manifest.agents[0];
    const firstTool = firstAgent?.tools?.[0];
    const toolName = firstTool?.name ?? `${extPeer.peerId}.invoke`;
    const capability = firstTool?.required_capability ?? firstAgent?.capabilities?.[0] ?? `${extPeer.peerId}:invoke`;

    steps.push({
      stepId: `external_${extPeer.peerId}`,
      peerId: extPeer.peerId,
      toolName,
      capability,
      args: {
        query: goal,
        project_name: 'Veritas Mesh Federated Mission',
        license: entities.license ?? 'Apache-2.0',
        jurisdiction: '$sly:org_jurisdiction',
      },
      dependsOn: steps.some((s) => s.stepId === `verify_${extPeer.peerId}`) ? [`verify_${extPeer.peerId}`] : [],
      rationale: `Invoke dynamically discovered external peer "${extPeer.name}" (${toolName}).`,
    });
  }

  return {
    planId: `plan_${globalThis.crypto.randomUUID().slice(0, 8)}`,
    plannerMode: 'semantic-deterministic-dag',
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
    },
    steps,
  };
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
      'You are the Veritas Mesh DAG Planner. Output ONLY a JSON object: {"steps":[{"stepId":"s1","peerId":"...","toolName":"...","capability":"...","args":{},"dependsOn":[],"rationale":"..."}]}. Only use peerIds and toolNames present in the catalog. NEVER place raw PHI or sly_data secrets in tool arguments.',
      `Mission: ${params.goal}\n\nMounted Peers & Tools:\n${JSON.stringify(toolCatalog, null, 2)}`,
      () => JSON.stringify({ steps: deterministicPlan.steps }),
    );
    if (llmRes.usedFallback) return deterministicPlan;

    const jsonMatch = llmRes.content.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return deterministicPlan;
    const parsed = JSON.parse(jsonMatch[0]) as { steps?: PlannedStep[] };
    if (!Array.isArray(parsed.steps) || parsed.steps.length === 0) return deterministicPlan;

    const validPeerIds = new Set(params.peers.map((p) => p.peerId));
    const validatedSteps = parsed.steps.filter(
      (s) =>
        typeof s.stepId === 'string' &&
        typeof s.peerId === 'string' &&
        validPeerIds.has(s.peerId) &&
        typeof s.toolName === 'string' &&
        typeof s.capability === 'string',
    );
    if (validatedSteps.length === 0) return deterministicPlan;

    return {
      ...deterministicPlan,
      plannerMode: 'byok-llm-dag',
      steps: validatedSteps.map((s) => ({
        ...s,
        args: typeof s.args === 'object' && s.args !== null ? s.args : {},
        dependsOn: Array.isArray(s.dependsOn) ? s.dependsOn : [],
        rationale: typeof s.rationale === 'string' ? s.rationale : 'Planned dynamically by BYOK LLM.',
      })),
    };
  } catch {
    return deterministicPlan;
  }
}
