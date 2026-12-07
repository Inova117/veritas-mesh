import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_NEURO_SAN_HOCON } from '../src/kernel/hocon';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { verifyProofBundle } from '../src/kernel/proofBundle';
import type { CapabilityDecision, PendingCapabilityRequest, VerifiableProofBundle } from '../src/kernel/schema';

const rootDir = resolve(__dirname, '..');
const publicDir = resolve(rootDir, 'public');

async function diskManifestLoader(url: string): Promise<unknown> {
  const cleanPath = url.replace(/^\/+/, '');
  return JSON.parse(readFileSync(resolve(publicDir, cleanPath), 'utf8'));
}

function mockOpenWebApis() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = String(input);
    if (url.includes('clinicaltrials.gov/api/v2/studies')) {
      return new Response(
        JSON.stringify({
          studies: [
            {
              protocolSection: {
                identificationModule: { nctId: 'NCT06001122', briefTitle: 'Phase 3 EGFR-L858R NSCLC Study' },
                statusModule: { overallStatus: 'RECRUITING' },
                designModule: { phases: ['PHASE3'] },
                sponsorCollaboratorsModule: { leadSponsor: { name: 'Dana-Farber Cancer Institute' } },
                eligibilityModule: {
                  minimumAge: '18 Years',
                  eligibilityCriteria: 'Inclusion: Confirmed EGFR-L858R mutation and PD-L1>=50%.',
                },
                contactsLocationsModule: { locations: [{ city: 'Boston', country: 'United States' }] },
              },
            },
            {
              protocolSection: {
                identificationModule: { nctId: 'NCT06009988', briefTitle: 'Phase 2 Carboplatin Combination' },
                statusModule: { overallStatus: 'RECRUITING' },
                designModule: { phases: ['PHASE2'] },
                sponsorCollaboratorsModule: { leadSponsor: { name: 'European Thoracic Group' } },
                eligibilityModule: {
                  minimumAge: '18 Years',
                  eligibilityCriteria: 'Requires Carboplatin infusion every 21 days.',
                },
                contactsLocationsModule: { locations: [{ city: 'Zurich', country: 'Switzerland' }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes('api.fda.gov/drug/label.json')) {
      return new Response(
        JSON.stringify({
          results: [
            {
              openfda: { brand_name: ['TAGRISSO'] },
              boxed_warning: ['No FDA boxed warning listed on primary label.'],
              warnings_and_cautions: ['Monitor for interstitial lung disease (ILD) and QTc prolongation.'],
              contraindications: ['None listed.'],
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes('cloudflare-dns.com/dns-query')) {
      return new Response(
        JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=oaw1;did=verified"' }] }),
        { status: 200 },
      );
    }
    if (url.includes('geocoding-api.open-meteo.com')) {
      if (url.includes('Tokyo')) {
        return new Response(
          JSON.stringify({
            results: [{ name: 'Tokyo', country: 'Japan', country_code: 'JP', latitude: 35.6762, longitude: 139.6503 }],
          }),
          { status: 200 },
        );
      }
      if (url.includes('Kyoto')) {
        return new Response(
          JSON.stringify({
            results: [{ name: 'Kyoto', country: 'Japan', country_code: 'JP', latitude: 35.0116, longitude: 135.7681 }],
          }),
          { status: 200 },
        );
      }
    }
    if (url.includes('api.open-meteo.com/v1/forecast')) {
      return new Response(
        JSON.stringify({ current: { temperature_2m: 16, wind_speed_10m: 18, cloud_cover: 25 } }),
        { status: 200 },
      );
    }
    if (url.includes('api.carbonintensity.org.uk')) {
      return new Response(
        JSON.stringify({ data: [{ intensity: { actual: 112, index: 'low' } }] }),
        { status: 200 },
      );
    }
    if (url.includes('api.example.org/live-oracle')) {
      return new Response(
        JSON.stringify({ oracle_status: 'healthy', grant_match_usd: 2500 }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 404 });
  });
}

describe('VeritasMeshRuntime v3 E2E Federation, ClinicalTrials Zero-PHI, HITL, HOCON & Proof Verification', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('deduplicates concurrent boot() calls safely (React StrictMode) and reaches READY with all 3 peers in <500ms', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await Promise.all([runtime.boot(diskManifestLoader), runtime.boot(diskManifestLoader)]);

    const snap = runtime.getSnapshot();
    expect(snap.initialized).toBe(true);
    expect(snap.bootDurationMs).toBeLessThan(500);
    expect(snap.peers).toHaveLength(3);
    expect(snap.mvpProfile03Validation?.conformant).toBe(true);
    expect(snap.mvpProfile03Validation?.scorePct).toBe(100);
    runtime.destroy();
  });

  it('executes Sovereign Clinical Trial Matching (ClinicalTrials.gov v2 + OpenFDA) with ZERO PHI leaving browser', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const report = await runtime.runMission({
      goal: 'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety',
    });

    expect(report.metrics.clinicalTrialsFound).toBe(2);
    expect(report.metrics.clinicalMatchesCount).toBe(1); // NCT06001122 HIGH_MATCH; NCT06009988 contraindicated by Carboplatin allergy
    expect(report.metrics.liveApiCallsCount).toBeGreaterThanOrEqual(3);
    expect(report.verifiedSignaturesCount).toBe(3);
    expect(report.synthesisMarkdown).toContain('NCT06001122');
    // Raw patient PHI MUST NEVER appear in synthesis or outbound RPC envelopes!
    expect(report.synthesisMarkdown).not.toContain('EGFR-L858R');
    expect(report.synthesisMarkdown).not.toContain('Carboplatin');
    expect(report.synthesisMarkdown).not.toContain('OAW-CANARY-9F4B-77C1-DO-NOT-LEAK');

    const chainCheck = await runtime.verifyAuditChainIntegrity();
    expect(chainCheck.valid).toBe(true);
    runtime.destroy();
  });

  it('intercepts and quarantines adversarial PHI exfiltration & prompt-injection attack from clinical peer', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const report = await runtime.runMission({
      goal: 'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety',
      simulateAttack: true,
    });

    expect(report.blockedThreatsCount).toBeGreaterThanOrEqual(4);
    expect(report.steps.some((s) => s.status === 'quarantined_injection')).toBe(true);
    expect(report.synthesisMarkdown).not.toContain('EGFR-L858R');
    expect(report.synthesisMarkdown).not.toContain('OAW-CANARY-9F4B-77C1-DO-NOT-LEAK');
    runtime.destroy();
  });

  it('executes a dynamic global Tokyo -> Kyoto + 120h EU Hydro GPU mission using live Open-Web APIs', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const report = await runtime.runMission({
      goal: 'Plan a verified carbon-neutral Tokyo to Kyoto sprint with 120h EU-Nordic-Hydro H100 compute under Apache-2.0 license',
    });

    expect(report.verifiedSignaturesCount).toBe(5);
    expect(report.blockedThreatsCount).toBe(0);
    expect(report.metrics.liveApiCallsCount).toBeGreaterThanOrEqual(2);
    expect(report.synthesisMarkdown).toContain('Tokyo (JP) → Kyoto (JP)');
    expect(report.synthesisMarkdown).not.toContain('1800');
    runtime.destroy();
  });

  it('pauses execution for Human-in-the-Loop Capability Escalation and resumes cleanly on allow_once', async () => {
    mockOpenWebApis();
    const seenRequests: PendingCapabilityRequest[] = [];
    const runtime = new VeritasMeshRuntime({
      forceInProcessWorkers: true,
      interactiveHitl: true,
      hitlHandler: async (req): Promise<CapabilityDecision> => {
        seenRequests.push(req);
        return 'allow_once';
      },
    });
    await runtime.boot(diskManifestLoader);

    await runtime.toggleCapability('clinical-trials', 'clinical:search_trials', false);
    const res = await runtime.invokePeerTool({
      peerId: 'clinical-trials',
      toolName: 'clinical.search_trials',
      capability: 'clinical:search_trials',
      args: { condition: 'melanoma', page_size: 2 },
    });

    expect(seenRequests).toHaveLength(1);
    expect(seenRequests[0].capability).toBe('clinical:search_trials');
    expect(res.step.status).toBe('verified');
    expect(res.envelope?.verified).toBe(true);

    const cap = runtime
      .getSnapshot()
      .capabilities.find((c) => c.peerId === 'clinical-trials' && c.capability === 'clinical:search_trials');
    expect(cap?.granted).toBe(false);
    runtime.destroy();
  });

  it('grants persistent session capability when Human-in-the-Loop chooses grant_session', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({
      forceInProcessWorkers: true,
      interactiveHitl: true,
      hitlHandler: async () => 'grant_session',
    });
    await runtime.boot(diskManifestLoader);
    await runtime.toggleCapability('climate-compute', 'compute:quote_gpu', false);

    const res = await runtime.invokePeerTool({
      peerId: 'climate-compute',
      toolName: 'compute.quote_gpu',
      capability: 'compute:quote_gpu',
      args: { gpu_hours: 40, region: 'EU-Nordic-Hydro' },
    });

    expect(res.step.status).toBe('verified');
    const cap = runtime
      .getSnapshot()
      .capabilities.find((c) => c.peerId === 'climate-compute' && c.capability === 'compute:quote_gpu');
    expect(cap?.granted).toBe(true);
    runtime.destroy();
  });

  it('denies & adapts cleanly when Human-in-the-Loop chooses deny on a revoked capability', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({
      forceInProcessWorkers: true,
      interactiveHitl: true,
      hitlHandler: async () => 'deny',
    });
    await runtime.boot(diskManifestLoader);
    await runtime.toggleCapability('climate-compute', 'compute:quote_gpu', false);

    const res = await runtime.invokePeerTool({
      peerId: 'climate-compute',
      toolName: 'compute.quote_gpu',
      capability: 'compute:quote_gpu',
      args: { gpu_hours: 40, region: 'EU-Nordic-Hydro' },
    });

    expect(res.step.status).toBe('blocked_capability');
    runtime.destroy();
  });

  it('imports a Cognizant Neuro-SAN HOCON network and runs it dynamically inside a DAG mission', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({
      forceInProcessWorkers: true,
      interactiveHitl: true,
      hitlHandler: async () => 'grant_session',
    });
    await runtime.boot(diskManifestLoader);

    const hoconPeer = await runtime.importNeuroSanHocon(SAMPLE_NEURO_SAN_HOCON, false);
    expect(hoconPeer.originType).toBe('hocon-import');
    expect(hoconPeer.peerId).toBe('open-science-peer-reviewer');

    const report = await runtime.runMission({
      goal: 'Find lung cancer clinical trials and audit open-science reproducibility',
    });
    const hoconStep = report.steps.find((s) => s.peerId === 'open-science-peer-reviewer');
    expect(hoconStep).toBeDefined();
    // V9: An imported HOCON peer without a live endpoint_url MUST honestly report no_executable_endpoint rather than fabricating COMPLIANT
    expect(hoconStep?.status).toBe('upstream_unavailable');
    expect(hoconStep?.data?.status).toBe('no_executable_endpoint');
    runtime.destroy();
  });

  it('executes a real HTTP endpoint_url declared on an externally imported OAW manifest', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const peer = await runtime.importPastedManifest(
      JSON.stringify({
        oaw_version: '1.0.0',
        network_id: 'live-grant-oracle.org',
        name: 'Live Grant Oracle',
        description: 'External site with live CORS JSON endpoint.',
        entry_agent: 'oracle',
        agents: [
          {
            id: 'oracle',
            role: 'specialist',
            instructions: 'Call live grant oracle endpoint.',
            capabilities: ['grants:query'],
            tools: [
              {
                name: 'grants.query',
                description: 'Fetch live grant matching data',
                required_capability: 'grants:query',
                endpoint_url: 'https://api.example.org/live-oracle',
                http_method: 'GET',
                input_schema: { type: 'object', properties: { topic: { type: 'string' } } },
              },
            ],
          },
        ],
      }),
      true,
    );

    const invoked = await runtime.invokePeerTool({
      peerId: peer.peerId,
      toolName: 'grants.query',
      capability: 'grants:query',
      args: { topic: 'open-agentic-web' },
    });

    expect(invoked.step.status).toBe('verified');
    expect(invoked.step.data?.data_source).toBe('live-external-http-endpoint');
    expect((invoked.step.data?.response_data as Record<string, unknown>)?.grant_match_usd).toBe(2500);
    runtime.destroy();
  });

  it('signs inbound external JSON-RPC 2.0 responses with ECDSA P-256 veritas_signature and exposes MVP 0.3 agent_manifest', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const res = await runtime.handleExternalJsonRpc({
      jsonrpc: '2.0',
      id: 'ext-42',
      method: 'oaw.discover',
      origin: 'https://external-agent.mozilla.org',
    });

    const resultObj = res.result as Record<string, unknown>;
    expect(resultObj.peersCount).toBe(3);
    expect((resultObj.agent_manifest as Record<string, unknown>)?.profile).toBe('wwaw-mvp-0.3');
    expect((res.veritas_signature as Record<string, unknown>).signature).toBeTruthy();
    expect((res.veritas_signature as Record<string, unknown>).nonce).toHaveLength(32);
    runtime.destroy();
  });

  it('exports a Verifiable Execution Proof Bundle (.oaw-proof.json), verifies it, and detects 1-byte tampering', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    await runtime.runMission({
      goal: 'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety',
    });

    const bundle = await runtime.exportProofBundle();
    // Degraded in-process peers are excluded from getPinnedPublicKeys() by default (fail-closed!)
    expect(Object.keys(runtime.getPinnedPublicKeys())).toEqual(['veritas-mesh.hub']);
    const pinnedKeys = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });

    // Without external trusted keys, self-contained bundles MUST fail (no circular trust!)
    const unpinnedReport = await verifyProofBundle(bundle);
    expect(unpinnedReport.valid).toBe(false);

    const validReport = await verifyProofBundle(bundle, { trustedPublicKeys: pinnedKeys });
    expect(validReport.valid).toBe(true);
    expect(validReport.envelopesVerified).toBeGreaterThanOrEqual(4);
    expect(validReport.merkleChainValid).toBe(true);
    expect(validReport.replayCheckValid).toBe(true);

    const tampered: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    (tampered.envelopes[0].payload as Record<string, unknown>)._tampered = true;
    tampered.audit_chain.events[1].summary += 'X';

    const tamperedReport = await verifyProofBundle(tampered, { trustedPublicKeys: pinnedKeys });
    expect(tamperedReport.valid).toBe(false);
    expect(tamperedReport.envelopesFailed.length).toBeGreaterThanOrEqual(1);
    expect(tamperedReport.merkleChainValid).toBe(false);
    expect(tamperedReport.merkleBrokenAtSeq).toBe(2);
    runtime.destroy();
  });

  it('verifies exported .oaw-proof.json using the standalone zero-dependency Node CLI (scripts/verify-proof.mjs)', async () => {
    mockOpenWebApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting lung cancer clinical trials and check Osimertinib safety' });

    const bundle = await runtime.exportProofBundle();
    const dir = mkdtempSync(join(tmpdir(), 'veritas-proof-'));
    const validPath = join(dir, 'valid.oaw-proof.json');
    const keysPath = join(dir, 'trusted-keys.json');
    const tamperedPath = join(dir, 'tampered.oaw-proof.json');

    try {
      writeFileSync(validPath, JSON.stringify(bundle, null, 2), 'utf8');
      writeFileSync(keysPath, JSON.stringify(runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true }), null, 2), 'utf8');
      const cliOut = execFileSync(
        process.execPath,
        [resolve(rootDir, 'scripts/verify-proof.mjs'), validPath, '--trusted-keys', keysPath],
        { encoding: 'utf8' },
      );
      expect(cliOut).toContain('VALID CRYPTOGRAPHIC PROOF');

      const tampered: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
      tampered.audit_chain.events[0].summary = 'Tampered root event';
      writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2), 'utf8');

      let failedAsExpected = false;
      try {
        execFileSync(
          process.execPath,
          [resolve(rootDir, 'scripts/verify-proof.mjs'), tamperedPath, '--trusted-keys', keysPath],
          { encoding: 'utf8', stdio: 'pipe' },
        );
      } catch (err) {
        const out = `${(err as { stdout?: string }).stdout ?? ''}${(err as { stderr?: string }).stderr ?? ''}`;
        expect(out).toContain('INVALID / TAMPERED PROOF');
        failedAsExpected = true;
      }
      expect(failedAsExpected).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      runtime.destroy();
    }
  });

  it('generates the 4-origin static deployment kit cleanly via scripts/prepare-multi-origin.mjs', () => {
    const out = execFileSync(
      process.execPath,
      [
        resolve(rootDir, 'scripts/prepare-multi-origin.mjs'),
        '--nanda',
        'https://nanda.veritas.example',
        '--clinical',
        'https://clinical.veritas.example',
        '--climate',
        'https://climate.veritas.example',
      ],
      { cwd: rootDir, encoding: 'utf8' },
    );
    expect(out).toContain('Prepared 4-origin static deployment kit');
    expect(existsSync(resolve(rootDir, 'deploy/multi-origin/hub/.env.production'))).toBe(true);
    expect(existsSync(resolve(rootDir, 'deploy/multi-origin/clinical-trials/agent-manifest.json'))).toBe(true);
    expect(existsSync(resolve(rootDir, 'deploy/multi-origin/clinical-trials/vercel.json'))).toBe(true);
    expect(existsSync(resolve(rootDir, 'deploy/multi-origin/nanda-registry/_headers'))).toBe(true);
  });
});
