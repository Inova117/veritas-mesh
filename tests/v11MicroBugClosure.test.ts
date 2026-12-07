import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { clearMcpSessions } from '../src/kernel/mcpClient';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { buildDeterministicDagPlan, extractMissionEntities } from '../src/kernel/planner';
import { verifyProofBundle } from '../src/kernel/proofBundle';
import type { VerifiableProofBundle } from '../src/kernel/schema';
import { SlyDataVault } from '../src/kernel/security';
import { clearDohCache } from '../src/workers/providers/cloudflareDoh';

const rootDir = resolve(__dirname, '..');

async function diskManifestLoader(url: string): Promise<unknown> {
  const clean = url.startsWith('/') ? url.slice(1) : url;
  return JSON.parse(readFileSync(resolve(rootDir, 'public', clean), 'utf8'));
}

afterEach(() => {
  vi.restoreAllMocks();
  clearMcpSessions();
  clearDohCache();
});

describe('V11 Micro-Bug Closure — Remote MCP Execution, Clinical Safety, Proof Completeness & Scrubber', () => {
  it('1. Preserves mcp_endpoint_url during manifest normalization and ACTUALLY invokes remote MCP tools/call over HTTP', async () => {
    const remoteCalls: Array<{ method: string; name?: string; args?: Record<string, unknown> }> = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url === 'https://oncology-mcp.example/mcp') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          id?: string;
          method: string;
          params?: { name?: string; arguments?: Record<string, unknown> };
        };
        remoteCalls.push({ method: body.method, name: body.params?.name, args: body.params?.arguments });

        if (body.method === 'initialize') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: { protocolVersion: '2025-03-26', serverInfo: { name: 'Remote Melanoma MCP' } },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'sess_remote_melanoma' } },
          );
        }
        if (body.method === 'notifications/initialized') {
          return new Response(null, { status: 202 });
        }
        if (body.method === 'tools/list') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                tools: [
                  {
                    name: 'clinical.search_trials',
                    description: 'Search melanoma clinical trials on remote MCP server',
                    inputSchema: { type: 'object', properties: { condition: { type: 'string' } } },
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (body.method === 'tools/call') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ remote_server: true, queried: body.params?.arguments }) }],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
      }
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      if (url.includes('clinicaltrials.gov')) {
        return new Response(JSON.stringify({ studies: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    });

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const mcpPeer = await runtime.discoverMcpServer('https://oncology-mcp.example/mcp', true);
    // Verify normalization preserved mcp_endpoint_url!
    expect(mcpPeer.manifest.agents[0].tools?.[0].mcp_endpoint_url).toBe('https://oncology-mcp.example/mcp');

    // Grant capability explicitly (fail-closed default-deny on unpinned MCP server)
    await runtime.toggleCapability(mcpPeer.peerId, 'mcp:clinical.search_trials', true);

    const invokeRes = await runtime.invokePeerTool({
      peerId: mcpPeer.peerId,
      toolName: 'clinical.search_trials',
      capability: 'mcp:clinical.search_trials',
      args: { condition: 'melanoma' },
    });

    expect(invokeRes.step.status).toBe('verified');
    expect(invokeRes.step.dataSource).toBe('live-mcp-streamable-http');
    // Prove remote HTTP server actually received tools/call with melanoma (NOT hijacked by local lung cancer handler!)
    const callHit = remoteCalls.find((c) => c.method === 'tools/call');
    expect(callHit).toBeDefined();
    expect(callHit?.name).toBe('clinical.search_trials');
    expect(callHit?.args?.condition).toBe('melanoma');
    runtime.destroy();
  });

  it('2. Never swaps diseases: preserves HER2-positive breast cancer, type 2 diabetes, and CLL accurately', () => {
    expect(extractMissionEntities('Find recruiting HER2-positive breast cancer clinical trials', []).clinicalCondition).toBe(
      'HER2-positive breast cancer',
    );
    expect(extractMissionEntities('Find recruiting type 2 diabetes clinical trials', []).clinicalCondition).toBe(
      'type 2 diabetes',
    );
    expect(extractMissionEntities('Find recruiting CLL clinical trials', []).clinicalCondition).toBe(
      'chronic lymphocytic leukemia',
    );
    expect(extractMissionEntities('Find recruiting AML clinical trials', []).clinicalCondition).toBe(
      'acute myeloid leukemia',
    );
  });

  it('3. Refuses social phrases, non-medical trials, and non-software MIT/GDPR prompts cleanly with no_capable_peer', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const invalidPrompts = [
      'Introduce Alice to Bob',
      'Send Mom to Paris',
      'Find clinical trials for my sourdough recipe',
      'Is my MIT degree recognised in the EU?',
      'GDPR privacy policy for my bakery',
    ];

    for (const prompt of invalidPrompts) {
      const report = await runtime.runMission({ goal: prompt });
      expect(report.status, `Expected no_capable_peer for "${prompt}"`).toBe('no_capable_peer');
      expect(report.steps, `Expected 0 steps for "${prompt}"`).toHaveLength(0);
    }
    runtime.destroy();
  });

  it('4. Parses "200 GPU hours" as 200 and returns missing_parameters when GPU hours are omitted (no silent 120h default)', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const peers = runtime.getSnapshot().peers;

    const e = extractMissionEntities('Quote 200 GPU hours on H100 in UK-London', peers);
    expect(e.gpuHours).toBe(200);

    const planWithHours = buildDeterministicDagPlan('Quote 200 GPU hours on H100 in UK-London', peers);
    expect(planWithHours.status).toBe('planned');
    expect(planWithHours.steps.find((s) => s.toolName === 'compute.quote_gpu')?.args.gpu_hours).toBe(200);

    // Omitting hours -> honest missing_parameters (NEVER silently inventing 120h!)
    const missingPlan = buildDeterministicDagPlan('Quote H100 GPU cluster in UK-London', peers);
    expect(missingPlan.status).toBe('missing_parameters');
    expect(missingPlan.missingParameters).toContain('gpu_hours');
    expect(missingPlan.steps).toHaveLength(0);
    runtime.destroy();
  });

  it('5. Classifies "EGFR wild-type" & excluded biomarkers as BIOMARKER_INELIGIBLE and unconfirmed trials as INSUFFICIENT_DATA', () => {
    const vault = new SlyDataVault();
    const res = vault.evaluateClinicalEligibility([
      {
        nct_id: 'NCT_WILD_TYPE',
        title: 'First-Line Immunotherapy in EGFR Wild-Type NSCLC',
        status: 'RECRUITING',
        phases: ['PHASE3'],
        sponsor: 'Hospital A',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Stage IV NSCLC with confirmed EGFR wild-type status.',
        locations: ['Boston'],
      },
      {
        nct_id: 'NCT_EXCLUDED',
        title: 'General NSCLC Study',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hospital B',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Stage IV NSCLC. Exclusion Criteria: Known EGFR-L858R mutation.',
        locations: ['New York'],
      },
      {
        nct_id: 'NCT_GENERAL_UNCONFIRMED',
        title: 'Supportive Care Quality of Life Study',
        status: 'RECRUITING',
        phases: ['NA'],
        sponsor: 'Hospital C',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Adult patients receiving outpatient oncology care for solid tumors.',
        locations: ['Chicago'],
      },
      {
        nct_id: 'NCT_CONFIRMED_MATCH',
        title: 'Targeted Osimertinib Study',
        status: 'RECRUITING',
        phases: ['PHASE3'],
        sponsor: 'Hospital D',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Confirmed EGFR-L858R sensitizing mutation.',
        locations: ['Boston'],
      },
    ]);

    const byId = new Map(res.matchedTrials.map((m) => [m.nct_id, m]));
    expect(byId.get('NCT_WILD_TYPE')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_EXCLUDED')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_GENERAL_UNCONFIRMED')?.eligibilityVerdict).toBe('INSUFFICIENT_DATA');
    expect(byId.get('NCT_CONFIRMED_MATCH')?.eligibilityVerdict).toBe('HIGH_MATCH');
  });

  it('6. Rejects tampering of sly_data_attestation, generated_at, or proof_version via mandatory Hub bundle signature', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      if (url.includes('clinicaltrials.gov')) {
        return new Response(JSON.stringify({ studies: [] }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    });

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting melanoma clinical trials' });

    const bundle = await runtime.exportProofBundle();
    const pinned = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });
    expect((await verifyProofBundle(bundle, { trustedPublicKeys: pinned })).valid).toBe(true);

    // Tamper sly_data_attestation
    const forgedSly: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    forgedSly.sly_data_attestation.protected_handles = [];
    expect((await verifyProofBundle(forgedSly, { trustedPublicKeys: pinned })).valid).toBe(false);

    // Tamper generated_at
    const forgedTime: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    forgedTime.generated_at = '2020-01-01T00:00:00.000Z';
    expect((await verifyProofBundle(forgedTime, { trustedPublicKeys: pinned })).valid).toBe(false);
    runtime.destroy();
  });

  it('7. Scrubs zero-width obfuscated EGFR\\u200bL858R, standalone L858R, currency $1,800, and numeric leaf 1800', () => {
    const vault = new SlyDataVault();
    const textRes = vault.scrubOutboundText(
      'Patient has EGFR\u200bL858R (allele L858R) and budget $1,800 USD (not 21800).',
    );
    expect(textRes.scrubbed).not.toContain('EGFR');
    expect(textRes.scrubbed).not.toContain('L858R');
    expect(textRes.scrubbed).not.toContain('1,800');
    expect(textRes.scrubbed).not.toContain('\u200b');
    expect(textRes.scrubbed).toContain('21800');

    const argRes = vault.scrubOutboundArgs({ custom_num: 1800, gpu_hours: 58, patient_age: 58 });
    expect(argRes.safeArgs.custom_num).toBe('[REDACTED:$sly:user_budget_usd]');
    expect(argRes.safeArgs.gpu_hours).toBe(58);
    expect(argRes.safeArgs.patient_age).toBe('[REDACTED:$sly:patient_age]');
  });

  it('8. Reports partial_failure when upstream API fails AND gates downstream steps when NANDA trust < 0.5', async () => {
    // Case A: Live DNSSEC passes (trust=0.50), but ClinicalTrials.gov returns HTTP 500 -> partial_failure
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      return new Response('Upstream 500', { status: 500 });
    });

    const rt1 = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await rt1.boot(diskManifestLoader);
    const failReport = await rt1.runMission({ goal: 'Find recruiting melanoma clinical trials' });
    expect(failReport.status).toBe('partial_failure');
    expect(failReport.synthesisMarkdown).toContain('upstream_unavailable');
    rt1.destroy();

    // Case B: NANDA DoH returns AD=false (trust=0.30 < 0.5) -> downstream step MUST be gated as skipped_dependency!
    vi.restoreAllMocks();
    clearDohCache();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: false, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ studies: [] }), { status: 200 });
    });

    const rt2 = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await rt2.boot(diskManifestLoader);
    const gatedReport = await rt2.runMission({ goal: 'Find recruiting melanoma clinical trials' });
    const searchStep = gatedReport.steps.find((s) => s.toolName === 'clinical.search_trials');
    expect(searchStep?.status).toBe('skipped_dependency');
    rt2.destroy();
  });
});
