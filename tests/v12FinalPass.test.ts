import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { extractMissionEntities } from '../src/kernel/planner';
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
  clearDohCache();
});

describe('V12 Final Pass — Exact PoC Closure Regression Suite', () => {
  it('1. Preserves small-cell lung cancer, chronic myeloid leukemia, and pediatric brain tumor without swapping diseases', () => {
    expect(extractMissionEntities('Find recruiting small-cell lung cancer clinical trials', []).clinicalCondition).toBe(
      'small cell lung cancer',
    );
    expect(extractMissionEntities('Find recruiting chronic myeloid leukemia clinical trials', []).clinicalCondition).toBe(
      'chronic myeloid leukemia',
    );
    expect(extractMissionEntities('Find recruiting pediatric brain tumor clinical trials', []).clinicalCondition).toBe(
      'pediatric brain tumor',
    );
  });

  it('2. Parses "1,200 GPU hours" as 1200 AND refuses "Train a model from Scratch to Production" cleanly', async () => {
    expect(extractMissionEntities('Quote 1,200 GPU hours H100 compute', []).gpuHours).toBe(1200);

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const report = await runtime.runMission({ goal: 'Train a model from Scratch to Production' });
    expect(report.status).toBe('no_capable_peer');
    expect(report.steps).toHaveLength(0);
    runtime.destroy();
  });

  it('3. Rejects missing required parameters in worker tools (zero silent Paris/Lisbon/120h/NSCLC fallbacks)', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const badRoute = await runtime.invokePeerTool({
      peerId: 'climate-compute',
      toolName: 'climate.estimate_route',
      capability: 'climate:estimate_route',
      args: {},
    });
    expect(badRoute.step.status).toBe('error');
    expect(badRoute.step.summary).toContain('missing_required_parameter');

    const badGpu = await runtime.invokePeerTool({
      peerId: 'climate-compute',
      toolName: 'compute.quote_gpu',
      capability: 'compute:quote_gpu',
      args: {},
    });
    expect(badGpu.step.status).toBe('error');
    expect(badGpu.step.summary).toContain('missing_required_parameter');
    runtime.destroy();
  });

  it('4. Catches ALL 4 clinical eligibility traps (negated EGFR, PD-L1 negative, PD-L1 1-49%, L858R not permitted, Exon 19 only, Age 18-50)', () => {
    const vault = new SlyDataVault();
    const res = vault.evaluateClinicalEligibility([
      {
        nct_id: 'NCT_MUST_NOT_EGFR',
        title: 'NSCLC Immunotherapy',
        status: 'RECRUITING',
        phases: ['PHASE3'],
        sponsor: 'Hosp 1',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Patients must not have an EGFR mutation.',
        locations: ['Boston'],
      },
      {
        nct_id: 'NCT_PDL1_NEG',
        title: 'PD-L1 Negative Cohort',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hosp 2',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Confirmed PD-L1 negative NSCLC tumors.',
        locations: ['NYC'],
      },
      {
        nct_id: 'NCT_PDL1_LOW_RANGE',
        title: 'Intermediate PD-L1 Study',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hosp 3',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: PD-L1 TPS 1-49% required.',
        locations: ['Chicago'],
      },
      {
        nct_id: 'NCT_L858R_BANNED',
        title: 'Exon 19 Cohort',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hosp 4',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: EGFR mutation positive; L858R not permitted; Exon 19 only.',
        locations: ['LA'],
      },
      {
        nct_id: 'NCT_AGE_18_50',
        title: 'Young Adult EGFR Trial',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hosp 5',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Age 18 to 50 years with EGFR-L858R mutation.',
        locations: ['Seattle'],
      },
      {
        nct_id: 'NCT_STRUCT_MAX_AGE',
        title: 'Structured Max Age EGFR Trial',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hosp 6',
        min_age: '18 Years',
        maximum_age: '50 Years',
        eligibility_criteria: 'Inclusion Criteria: Confirmed EGFR-L858R mutation.',
        locations: ['Miami'],
      },
    ]);

    const byId = new Map(res.matchedTrials.map((m) => [m.nct_id, m]));
    expect(byId.get('NCT_MUST_NOT_EGFR')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_PDL1_NEG')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_PDL1_LOW_RANGE')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_L858R_BANNED')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_AGE_18_50')?.eligibilityVerdict).toBe('AGE_INELIGIBLE');
    expect(byId.get('NCT_STRUCT_MAX_AGE')?.eligibilityVerdict).toBe('AGE_INELIGIBLE');
  });

  it('5. Scrubs full-width NFKC "ＥＧＦＲ-Ｌ８５８Ｒ", soft-hyphenated "Carbo\\u00adplatin", "Carbo-platin", and "PD-L1 ≥ 50%"', () => {
    const vault = new SlyDataVault();
    const out = vault.scrubOutboundText(
      'Fullwidth ＥＧＦＲ-Ｌ８５８Ｒ with PD-L1 ≥ 50% and allergy to Carbo-platin and Carbo\u00adplatin.',
    );
    expect(out.scrubbed).not.toContain('EGFR');
    expect(out.scrubbed).not.toContain('L858R');
    expect(out.scrubbed).not.toContain('PD-L1');
    expect(out.scrubbed).not.toContain('Carbo');
    expect(out.scrubbed).not.toContain('platin');
    expect(out.redactedKeys).toContain('patient_biomarkers');
    expect(out.redactedKeys).toContain('patient_allergies');
  });

  it('6. Rejects adding ANY unsigned top-level field to exported .oaw-proof.json (full-bundle canonical signing)', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ studies: [] }), { status: 200 });
    });

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting melanoma clinical trials' });

    const bundle = await runtime.exportProofBundle();
    const pinned = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });
    expect((await verifyProofBundle(bundle, { trustedPublicKeys: pinned })).valid).toBe(true);

    // Inject an arbitrary unsigned top-level field -> MUST IMMEDIATELY FAIL verification!
    const withInjectedField = {
      ...JSON.parse(JSON.stringify(bundle)),
      injected_unsigned_claim: 'FDA_APPROVED_BY_ATTACKER',
    } as VerifiableProofBundle;
    expect((await verifyProofBundle(withInjectedField, { trustedPublicKeys: pinned })).valid).toBe(false);
    runtime.destroy();
  });

  it('7. Reports status="blocked_trust" (NEVER "completed") when all data steps are skipped due to failed NANDA trust gate', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('cloudflare-dns.com')) {
        return new Response(JSON.stringify({ Status: 0, AD: false, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ studies: [] }), { status: 200 });
    });

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const report = await runtime.runMission({ goal: 'Find recruiting melanoma clinical trials' });
    expect(report.status).toBe('blocked_trust');
    expect(report.status).not.toBe('completed');
    expect(report.steps.find((s) => s.toolName === 'clinical.search_trials')?.status).toBe('skipped_dependency');
    runtime.destroy();
  });
});
