import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  clearMcpSessions,
  discoverMcpStreamableHttpServer,
  getMcpSessionId,
  invokeMcpStreamableHttpTool,
} from '../src/kernel/mcpClient';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { verifyProofBundle } from '../src/kernel/proofBundle';
import type { VerifiableProofBundle } from '../src/kernel/schema';
import { SlyDataVault } from '../src/kernel/security';
import { auditExternalWwawOrigin } from '../src/kernel/wwawConformance';
import { auditSpdxAndResidency } from '../src/workers/providers/carbonIntensity';

const rootDir = resolve(__dirname, '..');

async function diskManifestLoader(url: string): Promise<unknown> {
  const clean = url.startsWith('/') ? url.slice(1) : url;
  return JSON.parse(readFileSync(resolve(rootDir, 'public', clean), 'utf8'));
}

function mockLiveApis() {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = String(input);
    if (url.includes('clinicaltrials.gov')) {
      return new Response(
        JSON.stringify({
          studies: [
            {
              protocolSection: {
                identificationModule: { nctId: 'NCT09000001', briefTitle: 'EGFR-L858R Trial' },
                statusModule: { overallStatus: 'RECRUITING' },
                designModule: { phases: ['PHASE3'] },
                sponsorCollaboratorsModule: { leadSponsor: { name: 'Veritas Oncology' } },
                eligibilityModule: {
                  minimumAge: '18 Years',
                  eligibilityCriteria: 'Inclusion Criteria: Confirmed EGFR-L858R NSCLC.',
                },
                contactsLocationsModule: { locations: [{ city: 'Boston', country: 'United States' }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes('api.fda.gov')) {
      return new Response(
        JSON.stringify({
          results: [
            {
              openfda: { brand_name: ['TAGRISSO'] },
              boxed_warning: ['None'],
              warnings_and_cautions: ['Monitor QTc interval.'],
              contraindications: ['None'],
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes('cloudflare-dns.com')) {
      return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: '"v=spf1"' }] }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  clearMcpSessions();
});

describe('V10 Jury Closure — Cryptographically Unforgeable Proof Bundles', () => {
  it('1. Rejects tampering of mission.synthesisMarkdown, metrics.budgetCompliant, or emptying mission.steps (in-browser + CLI)', async () => {
    mockLiveApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({
      goal: 'Find recruiting non-small cell lung cancer clinical trials and verify Osimertinib FDA drug safety',
    });

    const bundle = await runtime.exportProofBundle();
    const pinned = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });
    expect((await verifyProofBundle(bundle, { trustedPublicKeys: pinned })).valid).toBe(true);

    // (a) Tamper synthesisMarkdown
    const forgedSummary: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    forgedSummary.mission.synthesisMarkdown = '### Forged verdict: Patient approved for everything!';
    expect((await verifyProofBundle(forgedSummary, { trustedPublicKeys: pinned })).valid).toBe(false);

    // (b) Flip budgetCompliant
    const forgedBudget: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    forgedBudget.mission.metrics.budgetCompliant = !forgedBudget.mission.metrics.budgetCompliant;
    expect((await verifyProofBundle(forgedBudget, { trustedPublicKeys: pinned })).valid).toBe(false);

    // (c) Empty steps array
    const forgedSteps: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    forgedSteps.mission.steps = [];
    expect((await verifyProofBundle(forgedSteps, { trustedPublicKeys: pinned })).valid).toBe(false);

    // Verify CLI rejects forgedSummary too!
    const dir = mkdtempSync(join(tmpdir(), 'veritas-v10-proof-'));
    try {
      const forgedPath = join(dir, 'forged.oaw-proof.json');
      const keysPath = join(dir, 'trusted-keys.json');
      writeFileSync(forgedPath, JSON.stringify(forgedSummary), 'utf8');
      writeFileSync(keysPath, JSON.stringify(pinned), 'utf8');
      let cliRejected = false;
      try {
        execFileSync(process.execPath, [resolve(rootDir, 'scripts/verify-proof.mjs'), forgedPath, '--trusted-keys', keysPath], {
          stdio: 'pipe',
        });
      } catch {
        cliRejected = true;
      }
      expect(cliRejected).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      runtime.destroy();
    }
  });

  it('2. Rejects stripping hub_bundle_signature OR audit_chain.merkle_root (mandatory in browser + CLI)', async () => {
    mockLiveApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting lung cancer clinical trials' });

    const bundle = await runtime.exportProofBundle();
    const pinned = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });

    const noHubSig: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    delete noHubSig.hub_bundle_signature;
    expect((await verifyProofBundle(noHubSig, { trustedPublicKeys: pinned })).valid).toBe(false);

    const noMerkle: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    delete noMerkle.audit_chain.merkle_root;
    expect((await verifyProofBundle(noMerkle, { trustedPublicKeys: pinned })).valid).toBe(false);

    const dir = mkdtempSync(join(tmpdir(), 'veritas-v10-strip-'));
    try {
      const noSigPath = join(dir, 'no-sig.oaw-proof.json');
      const keysPath = join(dir, 'trusted-keys.json');
      writeFileSync(noSigPath, JSON.stringify(noHubSig), 'utf8');
      writeFileSync(keysPath, JSON.stringify(pinned), 'utf8');
      let cliRejected = false;
      try {
        execFileSync(process.execPath, [resolve(rootDir, 'scripts/verify-proof.mjs'), noSigPath, '--trusted-keys', keysPath], {
          stdio: 'pipe',
        });
      } catch {
        cliRejected = true;
      }
      expect(cliRejected).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      runtime.destroy();
    }
  });
});

describe('V10 Jury Closure — Externalized Trust Anchors & Fail-Closed Unpinned Peers', () => {
  it('3. Publishes real P-256 verificationMethod JWKs in Hub & peer did.json files and NEVER impersonates third-party domains', () => {
    const didPaths = [
      'public/.well-known/did.json',
      'public/federation/clinical-trials/did.json',
      'public/federation/nanda-registry/did.json',
      'public/federation/climate-compute/did.json',
    ];
    for (const rel of didPaths) {
      const doc = JSON.parse(readFileSync(resolve(rootDir, rel), 'utf8')) as {
        id: string;
        verificationMethod: Array<{ publicKeyJwk?: { kty?: string; crv?: string; x?: string; y?: string } }>;
      };
      expect(doc.verificationMethod.length).toBeGreaterThanOrEqual(1);
      expect(doc.verificationMethod[0].publicKeyJwk?.kty).toBe('EC');
      expect(doc.verificationMethod[0].publicKeyJwk?.crv).toBe('P-256');
      expect(doc.verificationMethod[0].publicKeyJwk?.x).toBeTruthy();
      expect(doc.verificationMethod[0].publicKeyJwk?.y).toBeTruthy();
    }

    const peerManifests = [
      'public/federation/clinical-trials/agent-network.json',
      'public/federation/nanda-registry/agent-network.json',
      'public/federation/climate-compute/agent-network.json',
    ];
    for (const rel of peerManifests) {
      const m = JSON.parse(readFileSync(resolve(rootDir, rel), 'utf8')) as { identity: { did: string } };
      expect(m.identity.did).not.toContain('clinicaltrials.gov');
      expect(m.identity.did).not.toContain('mozilla.org');
      expect(m.identity.did).not.toContain('carbonintensity.org.uk');
      expect(m.identity.did).toContain('veritas-mesh.openagenticweb.org');
    }
  });
});

describe('V10 Jury Closure — Structural sly_data Scrubbing & Clinical INSUFFICIENT_DATA', () => {
  it('4. Scrubs structurally: keeps {"gpu_hours": 58} valid JSON, does NOT mangle "21800", catches "EGFR L858R" & "PD-L1 50%"', () => {
    const vault = new SlyDataVault();
    const { safeArgs, redactedKeys } = vault.scrubOutboundArgs({
      gpu_hours: 58,
      patient_age: 58,
      invoice_id: '21800',
      budget_note: 'Cap is 1800 USD',
      notes: 'Observed EGFR L858R and PD-L1 50% markers',
    });

    // Non-sensitive numeric field `gpu_hours: 58` MUST stay numeric 58!
    expect(safeArgs.gpu_hours).toBe(58);
    expect(typeof safeArgs.gpu_hours).toBe('number');
    // Sensitive numeric field `patient_age: 58` MUST be redacted!
    expect(safeArgs.patient_age).toBe('[REDACTED:$sly:patient_age]');
    // "21800" MUST NOT be corrupted into "2[REDACTED]"!
    expect(safeArgs.invoice_id).toBe('21800');
    // Exact token "1800" IS scrubbed!
    expect(String(safeArgs.budget_note)).not.toContain('1800');
    // Whitespace/punctuation variants "EGFR L858R" and "PD-L1 50%" ARE scrubbed!
    expect(String(safeArgs.notes)).not.toContain('EGFR');
    expect(String(safeArgs.notes)).not.toContain('L858R');
    expect(String(safeArgs.notes)).not.toContain('PD-L1');
    expect(redactedKeys).toContain('patient_biomarkers');
    expect(redactedKeys).toContain('patient_age');
    expect(redactedKeys).toContain('user_budget_usd');
  });

  it('5. Defaults clinical eligibility to INSUFFICIENT_DATA when criteria are missing/unparseable', () => {
    const vault = new SlyDataVault();
    const res = vault.evaluateClinicalEligibility([
      {
        nct_id: 'NCT_NO_CRITERIA',
        title: 'General Registry Study',
        status: 'RECRUITING',
        phases: ['NA'],
        sponsor: 'Hospital Z',
        min_age: '',
        eligibility_criteria: '',
        locations: ['London'],
      },
    ]);
    expect(res.matchedTrials[0].eligibilityVerdict).toBe('INSUFFICIENT_DATA');
  });
});

describe('V10 Jury Closure — Planner Word Boundaries & Zero Silent Domain Defaults', () => {
  it('6. Refuses ALL 4 Round 2 out-of-scope PoC prompts cleanly with status="no_capable_peer"', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const outOfScopePrompts = [
      'Plan a weekend in Gamla Stan',
      'My patient wants a vegan restaurant in Berlin',
      'Check the license on my car',
      'Find a cloud-free sunny day in Berlin',
    ];

    for (const prompt of outOfScopePrompts) {
      const report = await runtime.runMission({ goal: prompt });
      expect(report.status, `Expected no_capable_peer for "${prompt}"`).toBe('no_capable_peer');
      expect(report.steps, `Expected 0 steps for "${prompt}"`).toHaveLength(0);
    }
    runtime.destroy();
  });
});

describe('V10 Jury Closure — Concurrent Approval Queue, Honest SPDX/GDPR, Strict 10/10 WWAW & MCP SSE', () => {
  it('7. Queues and resolves concurrent HITL approval requests in FIFO order without hanging', async () => {
    mockLiveApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: true });
    await runtime.boot(diskManifestLoader);
    await runtime.toggleCapability('clinical-trials', 'clinical:search_trials', false);
    await runtime.toggleCapability('clinical-trials', 'clinical:check_drug_safety', false);

    // Launch mission whose Wave 1 invokes BOTH search_trials & check_drug_safety concurrently!
    const missionPromise = runtime.runMission({
      goal: 'Find recruiting lung cancer clinical trials and check Osimertinib FDA drug safety',
    });

    // Wait for first queued approval prompt, resolve it, then resolve the second queued prompt!
    const waitForPending = async () => {
      for (let i = 0; i < 40; i++) {
        if (runtime.getSnapshot().pendingCapabilityRequest) return runtime.getSnapshot().pendingCapabilityRequest!;
        await new Promise((r) => setTimeout(r, 15));
      }
      return null;
    };

    const req1 = await waitForPending();
    expect(req1).not.toBeNull();
    runtime.resolvePendingCapabilityRequest('allow_once', req1!.requestId);

    const req2 = await waitForPending();
    expect(req2).not.toBeNull();
    expect(req2!.requestId).not.toBe(req1!.requestId);
    runtime.resolvePendingCapabilityRequest('allow_once', req2!.requestId);

    const report = await missionPromise;
    expect(report.status).toBe('completed');
    expect(report.steps.filter((s) => s.peerId === 'clinical-trials' && s.status === 'verified')).toHaveLength(2);
    runtime.destroy();
  });

  it('8. Refuses to assume Apache-2.0 COMPLIANT on unknown license or GDPR readiness on unresolved $sly: handles', () => {
    const unknownLic = auditSpdxAndResidency({
      jurisdiction: '$sly:org_jurisdiction',
      workload: 'AI eval',
      license: 'Custom-Closed-v1',
    });
    expect(unknownLic.verdict).toBe('UNVERIFIED_LICENSE');
    expect(unknownLic.osi_approved).toBe(false);
    expect(unknownLic.gdpr_art28_ready).toBe(false);

    const missingLic = auditSpdxAndResidency({
      jurisdiction: 'EU-GDPR',
      workload: 'AI eval',
    });
    expect(missingLic.verdict).toBe('UNVERIFIED_LICENSE');
    expect(missingLic.spdx_license).toBe('UNSPECIFIED');
    expect(missingLic.gdpr_art28_ready).toBe(true);
  });

  it('9. Strict 10/10 WWAW Conformance: missing profile MUST make conformant === false even if 9/10 other checks pass', async () => {
    const manifest = JSON.parse(readFileSync(resolve(rootDir, 'public/agent-manifest.json'), 'utf8')) as Record<string, unknown>;
    delete manifest.profile;
    const netJson = readFileSync(resolve(rootDir, 'public/veritas_mesh.network.json'), 'utf8');
    const linksJson = readFileSync(resolve(rootDir, 'public/links.json'), 'utf8');
    const headers = {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cross-Origin-Resource-Policy': 'cross-origin',
    };
    const fakeFetch = vi.fn().mockImplementation(async (url: string) => {
      if (url.endsWith('/agent-manifest.json')) return new Response(JSON.stringify(manifest), { status: 200, headers });
      if (url.endsWith('/veritas_mesh.network.json')) return new Response(netJson, { status: 200, headers });
      if (url.endsWith('/links.json')) return new Response(linksJson, { status: 200, headers });
      if (url.endsWith('/peer-runtime.html')) return new Response('<html></html>', { status: 200, headers: { 'Content-Type': 'text/html' } });
      return new Response('{}', { status: 404 });
    });

    const scorecard = await auditExternalWwawOrigin('https://missing-profile.example', {
      probeSandbox: false,
      customFetch: fakeFetch,
    });
    expect(scorecard.passedChecks).toBe(9);
    expect(scorecard.totalChecks).toBe(10);
    expect(scorecard.conformant).toBe(false);
  });

  it('10. Full MCP Streamable HTTP: sends notifications/initialized, persists Mcp-Session-Id, and parses text/event-stream SSE', async () => {
    const methodsSeen: string[] = [];
    const sessionHeadersSeen: Array<string | null> = [];

    const sseFetch = vi.fn().mockImplementation(async (_url, init) => {
      const reqHeaders = (init?.headers ?? {}) as Record<string, string>;
      sessionHeadersSeen.push(reqHeaders['Mcp-Session-Id'] ?? null);
      const body = JSON.parse(String(init?.body ?? '{}')) as { method: string; id?: string };
      methodsSeen.push(body.method);

      if (body.method === 'initialize') {
        return new Response(
          `event: message\ndata: ${JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { protocolVersion: '2025-03-26', serverInfo: { name: 'SSE MCP Server' } },
          })}\n\n`,
          { status: 200, headers: { 'Content-Type': 'text/event-stream', 'Mcp-Session-Id': 'sess_sse_999' } },
        );
      }
      if (body.method === 'notifications/initialized') {
        return new Response(null, { status: 202 });
      }
      if (body.method === 'tools/list') {
        return new Response(
          `data: ${JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { tools: [{ name: 'sse.echo', description: 'SSE test tool', inputSchema: { type: 'object', properties: {} } }] },
          })}\n\n`,
          { status: 200, headers: { 'Content-Type': 'text/event-stream' } },
        );
      }
      return new Response(
        `data: ${JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { content: [{ type: 'text', text: '{"ok":true,"via":"sse"}' }] },
        })}\n\n`,
        { status: 200, headers: { 'Content-Type': 'text/event-stream' } },
      );
    });

    const discovered = await discoverMcpStreamableHttpServer('https://sse.mcp.example/mcp', sseFetch);
    expect(discovered.sessionId).toBe('sess_sse_999');
    expect(getMcpSessionId('https://sse.mcp.example/mcp')).toBe('sess_sse_999');
    expect(methodsSeen).toEqual(['initialize', 'notifications/initialized', 'tools/list']);
    // notifications/initialized & tools/list MUST carry Mcp-Session-Id!
    expect(sessionHeadersSeen[1]).toBe('sess_sse_999');
    expect(sessionHeadersSeen[2]).toBe('sess_sse_999');

    const called = await invokeMcpStreamableHttpTool('https://sse.mcp.example/mcp', 'sse.echo', {}, sseFetch);
    expect(sessionHeadersSeen[3]).toBe('sess_sse_999');
    expect((called.content as Array<{ text: string }>)[0].text).toContain('"via":"sse"');
  });
});
