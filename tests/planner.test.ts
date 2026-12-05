import { describe, expect, it } from 'vitest';
import { buildDeterministicDagPlan, extractMissionEntities, generateDynamicDagPlan } from '../src/kernel/planner';
import { DEFAULT_BYOK_CONFIG } from '../src/kernel/providers';
import type { DiscoveredPeer } from '../src/kernel/schema';

function mockPeer(
  peerId: string,
  name: string,
  toolName: string,
  cap: string,
  originType: DiscoveredPeer['originType'] = 'builtin-federated',
): DiscoveredPeer {
  return {
    peerId,
    name,
    manifestUrl: `/${peerId}/agent-network.json`,
    originType,
    trustTier: 'verified',
    status: 'online',
    transport: 'web-worker',
    workerActive: true,
    workerId: `wrk_${peerId}`,
    did: `did:web:${peerId}.openagenticweb.org`,
    keyThumbprint: '0123456789abcdef01234567',
    publicKeyJwk: { kty: 'EC', crv: 'P-256' },
    nandaTrustScore: 0.95,
    manifest: {
      oaw_version: '1.0.0',
      network_id: `${peerId}.openagenticweb.org`,
      name,
      description: `Mock peer ${name}`,
      entry_agent: 'agent_1',
      security: {
        default_deny: true,
        require_signed_envelopes: true,
        taint_track_remote_outputs: true,
        sly_data_keys: [],
        allowed_capabilities: [cap],
        max_federation_hops: 1,
      },
      agents: [
        {
          id: 'agent_1',
          role: 'specialist',
          instructions: `Run ${toolName}`,
          capabilities: [cap],
          tools: [
            {
              name: toolName,
              description: `Execute ${toolName}`,
              required_capability: cap,
              input_schema: { type: 'object', properties: {} },
            },
          ],
        },
      ],
    },
    validation: { valid: true, errors: [], warnings: [] },
    lastSeenAt: new Date().toISOString(),
    callCount: 0,
  };
}

const basePeers: DiscoveredPeer[] = [
  mockPeer('nanda-registry', 'NANDA Trust Index', 'nanda.resolve_agent_facts', 'nanda:resolve'),
  mockPeer('clinical-trials', 'Clinical Trials & FDA', 'clinical.search_trials', 'clinical:search_trials'),
  mockPeer('climate-compute', 'Eco-Transit & Compute', 'climate.estimate_route', 'climate:estimate_route'),
];

describe('Dynamic DAG Agent Planner (Clinical Trials + Global Eco-Transit/Compute + External Peers)', () => {
  it('extracts medical conditions and FDA drugs for sovereign clinical trial missions', () => {
    const e1 = extractMissionEntities(
      'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety',
      basePeers,
    );
    expect(e1.clinicalCondition).toBe('non-small cell lung cancer');
    expect(e1.drugName).toBe('osimertinib');

    const e2 = extractMissionEntities('Search melanoma trials and check Pembrolizumab safety', basePeers);
    expect(e2.clinicalCondition).toBe('melanoma');
    expect(e2.drugName).toBe('pembrolizumab');
  });

  it('builds a sovereign clinical-trials DAG without unrelated travel/GPU steps', () => {
    const plan = buildDeterministicDagPlan(
      'Find recruiting triple negative breast cancer clinical trials and check Olaparib safety',
      basePeers,
    );
    expect(plan.steps.some((s) => s.toolName === 'clinical.search_trials')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'clinical.check_drug_safety')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'climate.estimate_route')).toBe(false);
    expect(plan.steps.some((s) => s.stepId === 'verify_clinical-trials')).toBe(true);
  });

  it('extracts arbitrary global city pairs ("Tokyo to Kyoto", "Boston -> New York", "from São Paulo to Buenos Aires")', () => {
    const e1 = extractMissionEntities(
      'Plan a carbon-neutral Tokyo to Kyoto sprint with 80h A100 compute under MIT license',
      basePeers,
    );
    expect(e1.origin).toBe('Tokyo');
    expect(e1.destination).toBe('Kyoto');
    expect(e1.gpuHours).toBe(80);
    expect(e1.gpuSku).toBe('A100');
    expect(e1.license).toBe('MIT');

    const e2 = extractMissionEntities('Audit Boston -> New York rail route under 45 kg carbon cap', basePeers);
    expect(e2.origin).toBe('Boston');
    expect(e2.destination).toBe('New York');
    expect(e2.carbonCapKg).toBe(45);

    const e3 = extractMissionEntities('Trip from São Paulo to Buenos Aires', basePeers);
    expect(e3.origin).toBe('São Paulo');
    expect(e3.destination).toBe('Buenos Aires');
  });

  it('builds a compute-only DAG without unnecessary travel or clinical steps', () => {
    const plan = buildDeterministicDagPlan(
      'Quote 200h MI300X UK-London GPU cluster under Apache-2.0 license',
      basePeers,
    );
    expect(plan.steps.some((s) => s.toolName === 'compute.quote_gpu')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'compute.audit_policy')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'climate.estimate_route')).toBe(false);
    expect(plan.steps.some((s) => s.toolName === 'clinical.search_trials')).toBe(false);
    expect(plan.extractedEntities.region).toBe('UK-London');
  });

  it('builds a travel-only DAG without GPU steps when mission only asks for route emissions', () => {
    const plan = buildDeterministicDagPlan('Compare rail vs flight carbon emissions from Zurich to Milan', basePeers);
    expect(plan.steps.some((s) => s.toolName === 'climate.estimate_route')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'compute.quote_gpu')).toBe(false);
    const routeStep = plan.steps.find((s) => s.toolName === 'climate.estimate_route');
    expect(routeStep?.args.origin).toBe('Zurich');
    expect(routeStep?.args.destination).toBe('Milan');
  });

  it('automatically schedules dynamically mounted external URL and HOCON peers in the DAG', () => {
    const extPeer = mockPeer(
      'open-science-peer-reviewer',
      'Open Science Reviewer',
      'reproducibility_frontman.invoke',
      'open-science-peer-reviewer:reproducibility_frontman',
      'hocon-import',
    );
    const plan = buildDeterministicDagPlan(
      'Find lung cancer trials and verify open-science reproducibility',
      [...basePeers, extPeer],
    );
    expect(plan.extractedEntities.externalPeersMatched).toContain('open-science-peer-reviewer');
    expect(plan.steps.some((s) => s.peerId === 'open-science-peer-reviewer')).toBe(true);
    expect(plan.steps.some((s) => s.stepId === 'verify_open-science-peer-reviewer')).toBe(true);
  });

  it('wires DAG dependencies so climate.verify_budget depends on route and compute steps', () => {
    const plan = buildDeterministicDagPlan('Paris to Lisbon trip with 120h H100 compute', basePeers);
    const budgetStep = plan.steps.find((s) => s.toolName === 'climate.verify_budget');
    expect(budgetStep?.dependsOn).toContain('estimate_route');
    expect(budgetStep?.dependsOn).toContain('quote_gpu');
  });

  it('supports combined clinical + travel + compute missions in a single unified DAG', () => {
    const plan = buildDeterministicDagPlan(
      'Find melanoma trials, plan Boston to New York rail transit, and quote 50h H100 compute',
      basePeers,
    );
    expect(plan.steps.some((s) => s.toolName === 'clinical.search_trials')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'climate.estimate_route')).toBe(true);
    expect(plan.steps.some((s) => s.toolName === 'compute.quote_gpu')).toBe(true);
  });

  it('falls back cleanly to semantic-deterministic-dag when BYOK provider is builtin-local', async () => {
    const plan = await generateDynamicDagPlan({
      goal: 'Find recruiting lung cancer clinical trials and check Osimertinib FDA safety',
      peers: basePeers,
      byok: DEFAULT_BYOK_CONFIG,
    });
    expect(plan.plannerMode).toBe('semantic-deterministic-dag');
    expect(plan.steps.length).toBeGreaterThanOrEqual(3);
  });
});
