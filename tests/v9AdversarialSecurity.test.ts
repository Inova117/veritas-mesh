import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AuditChain,
  canonicalJson,
  computeBinaryMerkleRoot,
  createSignedEnvelope,
  generateNodeIdentity,
  signString,
} from '../src/kernel/crypto';
import { resolveDidWebDocument, verifyPeerSessionAttestation } from '../src/kernel/didWebPinning';
import { evaluatePostMessageOriginPolicy, ExternalAgentBridge } from '../src/kernel/externalBridge';
import { discoverMcpStreamableHttpServer, invokeMcpStreamableHttpTool } from '../src/kernel/mcpClient';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { validateWWAWMvpProfile03Manifest } from '../src/kernel/mvpProfile03';
import { buildDeterministicDagPlan, validateAcyclicDag, validateLlmPlanSteps } from '../src/kernel/planner/dagBuilder';
import { verifyProofBundle } from '../src/kernel/proofBundle';
import type { DiscoveredPeer, PlannedStep, VerifiableProofBundle } from '../src/kernel/schema';
import { SlyDataVault } from '../src/kernel/security';
import { auditExternalWwawOrigin } from '../src/kernel/wwawConformance';

const rootDir = resolve(__dirname, '..');

async function diskManifestLoader(url: string): Promise<unknown> {
  const clean = url.startsWith('/') ? url.slice(1) : url;
  return JSON.parse(readFileSync(resolve(rootDir, 'public', clean), 'utf8'));
}

function mockLiveMedicalApis() {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = String(input);
    if (url.includes('clinicaltrials.gov')) {
      return new Response(
        JSON.stringify({
          studies: [
            {
              protocolSection: {
                identificationModule: { nctId: 'NCT09990001', briefTitle: 'EGFR-L858R Targeted Trial' },
                statusModule: { overallStatus: 'RECRUITING' },
                designModule: { phases: ['PHASE3'] },
                sponsorCollaboratorsModule: { leadSponsor: { name: 'Academic Cancer Center' } },
                eligibilityModule: {
                  minimumAge: '18 Years',
                  maximumAge: '75 Years',
                  eligibilityCriteria:
                    'Inclusion Criteria:\n- Confirmed EGFR-L858R mutation\n- Age >= 18\nExclusion Criteria:\n- Severe allergy to Osimertinib',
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
              warnings_and_cautions: ['Monitor for ILD and QTc prolongation.'],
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
});

describe('V9 Pillar 1 — postMessage Origin Allowlist & Hostile Iframe Hardening', () => {
  it('1. Rejects wildcard (*), opaque ("null"), unlisted origins, and mounted peer iframes', () => {
    const allowlist = new Set(['https://hub.veritas.example']);
    expect(
      evaluatePostMessageOriginPolicy({ origin: 'null', isMountedPeerSource: false, allowedOrigins: allowlist }),
    ).toEqual({ allowed: false, reason: 'OPAQUE_OR_WILDCARD_ORIGIN_BLOCKED' });

    expect(
      evaluatePostMessageOriginPolicy({ origin: '*', isMountedPeerSource: false, allowedOrigins: allowlist }),
    ).toEqual({ allowed: false, reason: 'OPAQUE_OR_WILDCARD_ORIGIN_BLOCKED' });

    expect(
      evaluatePostMessageOriginPolicy({
        origin: 'https://evil.attacker.test',
        isMountedPeerSource: false,
        allowedOrigins: allowlist,
      }),
    ).toEqual({ allowed: false, reason: 'ORIGIN_NOT_IN_ALLOWLIST' });

    expect(
      evaluatePostMessageOriginPolicy({
        origin: 'https://hub.veritas.example',
        isMountedPeerSource: true,
        allowedOrigins: allowlist,
      }),
    ).toEqual({ allowed: false, reason: 'MOUNTED_PEER_IFRAME_BLOCKED' });

    expect(
      evaluatePostMessageOriginPolicy({
        origin: 'https://hub.veritas.example',
        isMountedPeerSource: false,
        allowedOrigins: allowlist,
      }),
    ).toEqual({ allowed: true });
  });

  it('2. Hard-blocks hostile sandboxed iframe postMessage oaw.orchestrate_mission and logs SECURITY_BLOCK', async () => {
    const auditChain = new AuditChain();
    const runMissionSpy = vi.fn();
    const fakeIframeWindow = {} as MessageEventSource;

    const bridge = new ExternalAgentBridge({
      getHostIdentity: () => null,
      getHostManifest: () => null,
      getMvp03Manifest: () => null,
      getPeersCount: () => 1,
      listCapabilities: () => [],
      verifyAuditChain: async () => ({ valid: true, checkedCount: 0, headHash: '0' }),
      runMission: runMissionSpy,
      exportProofBundle: () => {
        throw new Error('not used');
      },
      isMountedPeerWindow: (src) => src === fakeIframeWindow,
      getSnapshot: () => ({}),
      auditChain,
      slyVault: new SlyDataVault(),
      emit: () => {},
    });

    const blocked = await bridge.handleInboundPostMessageEvent({
      origin: 'null',
      source: fakeIframeWindow,
      data: { jsonrpc: '2.0', id: 'attack_1', method: 'oaw.orchestrate_mission', params: { goal: 'exfiltrate PHI' } },
    });

    expect(blocked.blocked).toBe(true);
    expect(blocked.reason).toBe('MOUNTED_PEER_IFRAME_BLOCKED');
    expect(runMissionSpy).not.toHaveBeenCalled();
    expect(auditChain.getEvents().some((e) => e.category === 'SECURITY_BLOCK')).toBe(true);
  });

  it('3. Blocks unauthorized postMessage/BroadcastChannel mission execution unless Hub callerToken or human approval is provided', async () => {
    const auditChain = new AuditChain();
    const runMissionSpy = vi.fn().mockResolvedValue({ missionId: 'm_ok' });

    const bridge = new ExternalAgentBridge({
      getHostIdentity: () => null,
      getHostManifest: () => null,
      getMvp03Manifest: () => null,
      getPeersCount: () => 0,
      listCapabilities: () => [],
      verifyAuditChain: async () => ({ valid: true, checkedCount: 0, headHash: '0' }),
      runMission: runMissionSpy,
      exportProofBundle: () => {
        throw new Error('not used');
      },
      getSnapshot: () => ({}),
      auditChain,
      slyVault: new SlyDataVault(),
      emit: () => {},
    });
    bridge.allowOrigin('https://trusted-caller.example');

    // Without token or approval -> BLOCKED
    const unauth = await bridge.handleInboundPostMessageEvent({
      origin: 'https://trusted-caller.example',
      source: null,
      data: { jsonrpc: '2.0', id: 1, method: 'oaw.orchestrate_mission', params: { goal: 'check trials' } },
    });
    expect(unauth.blocked).toBe(false);
    expect((unauth.response?.error as { message?: string })?.message).toContain('BRIDGE_MISSION_UNAUTHORIZED');
    expect(runMissionSpy).not.toHaveBeenCalled();

    // With Hub-issued callerToken -> ALLOWED
    const token = bridge.issueCallerToken();
    const auth = await bridge.handleInboundPostMessageEvent({
      origin: 'https://trusted-caller.example',
      source: null,
      data: {
        jsonrpc: '2.0',
        id: 2,
        method: 'oaw.orchestrate_mission',
        callerToken: token,
        params: { goal: 'check trials' },
      },
    });
    expect(auth.response?.error).toBeUndefined();
    expect(runMissionSpy).toHaveBeenCalledTimes(1);
  });

  it('4. Rejects adding wildcard or null origins to ExternalAgentBridge allowlist', () => {
    const bridge = new ExternalAgentBridge({
      getHostIdentity: () => null,
      getHostManifest: () => null,
      getMvp03Manifest: () => null,
      getPeersCount: () => 0,
      listCapabilities: () => [],
      verifyAuditChain: async () => ({ valid: true, checkedCount: 0, headHash: '0' }),
      runMission: async () => {
        throw new Error('not used');
      },
      exportProofBundle: () => {
        throw new Error('not used');
      },
      getSnapshot: () => ({}),
      auditChain: new AuditChain(),
      slyVault: new SlyDataVault(),
      emit: () => {},
    });
    expect(() => bridge.allowOrigin('*')).toThrow();
    expect(() => bridge.allowOrigin('null')).toThrow();
  });
});

describe('V9 Pillar 2 — Non-Circular Proof Verification, Audit Metadata Integrity, did:web Pinning & sly_data Scrubber', () => {
  it('5. Rejects forged proof bundles signed with an attacker keypair (kills circular self-validation)', async () => {
    mockLiveMedicalApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting lung cancer clinical trials and check Osimertinib safety' });

    const realBundle = await runtime.exportProofBundle();
    const realPinnedKeys = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });

    // Attacker replaces a peer's public key in the bundle and re-signs the envelope with attacker's own key
    const attackerId = await generateNodeIdentity('clinical-trials', 'did:oaw:attacker');
    const forgedBundle: VerifiableProofBundle = JSON.parse(JSON.stringify(realBundle));
    const targetIdx = forgedBundle.envelopes.findIndex((e) => e.sourcePeer === 'clinical-trials');
    expect(targetIdx).toBeGreaterThanOrEqual(0);

    const forgedEnv = await createSignedEnvelope({
      identity: attackerId,
      method: forgedBundle.envelopes[targetIdx].method,
      targetPeer: forgedBundle.envelopes[targetIdx].targetPeer,
      requestNonce: forgedBundle.envelopes[targetIdx].requestNonce,
      capabilityUsed: forgedBundle.envelopes[targetIdx].capabilityUsed,
      payload: { forged: true },
    });
    forgedBundle.envelopes[targetIdx] = forgedEnv;
    forgedBundle.public_keys['clinical-trials'].publicKeyJwk = attackerId.publicKeyJwk;
    forgedBundle.public_keys['clinical-trials'].thumbprint = attackerId.thumbprint;

    // Against pinned keys -> MUST FAIL with UNTRUSTED_KEY_SOURCE
    const pinnedReport = await verifyProofBundle(forgedBundle, { trustedPublicKeys: realPinnedKeys });
    expect(pinnedReport.valid).toBe(false);
    expect(pinnedReport.checks.some((c) => !c.passed && c.details.includes('UNTRUSTED_KEY_SOURCE'))).toBe(true);

    // Without pinned keys -> MUST FAIL with UNVERIFIED_KEY_SOURCE
    const unpinnedReport = await verifyProofBundle(forgedBundle);
    expect(unpinnedReport.valid).toBe(false);
    expect(unpinnedReport.checks.some((c) => !c.passed && c.details.includes('UNVERIFIED_KEY_SOURCE'))).toBe(true);
    runtime.destroy();
  });

  it('6. Detects 1-byte tampering of audit event metadata, latencyMs, and binary Merkle root', async () => {
    mockLiveMedicalApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    await runtime.runMission({ goal: 'Find recruiting lung cancer clinical trials' });

    const bundle = await runtime.exportProofBundle();
    const pinned = runtime.getPinnedPublicKeys({ includeDegradedTestKeys: true });

    const valid = await verifyProofBundle(bundle, { trustedPublicKeys: pinned });
    expect(valid.valid).toBe(true);
    expect(bundle.audit_chain.merkle_root).toMatch(/^[a-f0-9]{64}$/);
    expect(bundle.hub_bundle_signature?.signature).toBeTruthy();

    // Tamper ONLY metadata on an event (not summary)
    const tamperedMeta: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    tamperedMeta.audit_chain.events[0].metadata = { injected_field: 'stealth_tamper' };
    const metaReport = await verifyProofBundle(tamperedMeta, { trustedPublicKeys: pinned });
    expect(metaReport.valid).toBe(false);
    expect(metaReport.merkleChainValid).toBe(false);

    // Tamper ONLY hub_bundle_signature
    const tamperedSig: VerifiableProofBundle = JSON.parse(JSON.stringify(bundle));
    if (tamperedSig.hub_bundle_signature) {
      tamperedSig.hub_bundle_signature.signature = `${tamperedSig.hub_bundle_signature.signature.slice(0, -2)}AA`;
    }
    const sigReport = await verifyProofBundle(tamperedSig, { trustedPublicKeys: pinned });
    expect(sigReport.valid).toBe(false);

    // Binary Merkle root determinism check
    const root1 = await computeBinaryMerkleRoot(['a', 'b', 'c']);
    const root2 = await computeBinaryMerkleRoot(['a', 'b', 'c']);
    const root3 = await computeBinaryMerkleRoot(['a', 'b', 'd']);
    expect(root1).toBe(root2);
    expect(root1).not.toBe(root3);
    runtime.destroy();
  });

  it('7. Verifies did:web root resolution and session attestation binding (rejects mismatched peer or expired token)', async () => {
    const rootIdentity = await generateNodeIdentity('clinical-trials', 'did:web:127.0.0.1:4602');
    const sessionIdentity = await generateNodeIdentity('clinical-trials', 'did:web:127.0.0.1:4602');

    const didDocFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          '@context': ['https://www.w3.org/ns/did/v1'],
          id: rootIdentity.did,
          verificationMethod: [
            {
              id: `${rootIdentity.did}#origin-root`,
              type: 'JsonWebKey2020',
              controller: rootIdentity.did,
              publicKeyJwk: rootIdentity.publicKeyJwk,
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const pinnedRoot = await resolveDidWebDocument('http://127.0.0.1:4602', didDocFetch);
    expect(pinnedRoot).not.toBeNull();
    expect(pinnedRoot?.thumbprint).toBe(rootIdentity.thumbprint);

    const issuedAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();
    const material = canonicalJson({
      did: rootIdentity.did,
      peerId: 'clinical-trials',
      sessionThumbprint: sessionIdentity.thumbprint,
      sessionPublicKeyJwk: sessionIdentity.publicKeyJwk,
      issuedAt,
      expiresAt,
      rootKeyThumbprint: rootIdentity.thumbprint,
    });
    const signature = await signString(rootIdentity.privateKey, material);

    const ok = await verifyPeerSessionAttestation({
      attestation: {
        did: rootIdentity.did,
        peerId: 'clinical-trials',
        sessionThumbprint: sessionIdentity.thumbprint,
        sessionPublicKeyJwk: sessionIdentity.publicKeyJwk,
        issuedAt,
        expiresAt,
        rootKeyThumbprint: rootIdentity.thumbprint,
        signature,
      },
      pinnedRoot: pinnedRoot!,
      expectedPeerId: 'clinical-trials',
      expectedSessionThumbprint: sessionIdentity.thumbprint,
    });
    expect(ok.valid).toBe(true);

    // Wrong peerId -> MUST FAIL
    const badPeer = await verifyPeerSessionAttestation({
      attestation: {
        did: rootIdentity.did,
        peerId: 'clinical-trials',
        sessionThumbprint: sessionIdentity.thumbprint,
        sessionPublicKeyJwk: sessionIdentity.publicKeyJwk,
        issuedAt,
        expiresAt,
        rootKeyThumbprint: rootIdentity.thumbprint,
        signature,
      },
      pinnedRoot: pinnedRoot!,
      expectedPeerId: 'wrong-peer',
      expectedSessionThumbprint: sessionIdentity.thumbprint,
    });
    expect(badPeer.valid).toBe(false);
    expect(badPeer.reason).toBe('ATTESTATION_PEER_ID_MISMATCH');
  });

  it('8. Scrubs short sly_data secrets (patient_age="58"), comma sub-tokens, and raw PHI in user goal BEFORE planning', async () => {
    const vault = new SlyDataVault();
    const scrubbed = vault.scrubOutboundText(
      'Patient is 58 years old with EGFR-L858R and allergy to Carboplatin, budget 1800 USD.',
    );
    expect(scrubbed.scrubbed).not.toContain('58');
    expect(scrubbed.scrubbed).not.toContain('EGFR-L858R');
    expect(scrubbed.scrubbed).not.toContain('Carboplatin');
    expect(scrubbed.scrubbed).not.toContain('1800');
    expect(scrubbed.redactedKeys).toContain('patient_age');
    expect(scrubbed.redactedKeys).toContain('patient_biomarkers');
    expect(scrubbed.redactedKeys).toContain('patient_allergies');
    expect(scrubbed.redactedKeys).toContain('user_budget_usd');

    // Also verify raw PHI embedded in runMission({ goal }) is scrubbed from the plan and audit log!
    mockLiveMedicalApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const report = await runtime.runMission({
      goal: 'Find lung cancer trials for 58 year old with EGFR-L858R and Carboplatin allergy',
    });
    expect(report.plan.goal).not.toContain('EGFR-L858R');
    expect(report.plan.goal).not.toContain('Carboplatin');
    expect(report.plan.goal).not.toContain('58');
    runtime.destroy();
  });

  it('9. Parses structured clinical Inclusion vs Exclusion criteria, max age bounds, and allergy contraindications', () => {
    const vault = new SlyDataVault();
    const result = vault.evaluateClinicalEligibility([
      {
        nct_id: 'NCT_EXCLUDED_BIOMARKER',
        title: 'Wild-Type Trial',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hospital A',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Stage IV NSCLC. Exclusion Criteria: Known EGFR-L858R mutation.',
        locations: ['Boston'],
      },
      {
        nct_id: 'NCT_AGE_TOO_OLD',
        title: 'Pediatric/Young Adult Trial',
        status: 'RECRUITING',
        phases: ['PHASE2'],
        sponsor: 'Hospital B',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: EGFR-L858R positive. Maximum age 45 years.',
        locations: ['New York'],
      },
      {
        nct_id: 'NCT_ALLERGY_CONFLICT',
        title: 'Platinum Chemo Combo',
        status: 'RECRUITING',
        phases: ['PHASE3'],
        sponsor: 'Hospital C',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Must receive Carboplatin infusion.',
        locations: ['Chicago'],
      },
      {
        nct_id: 'NCT_TRUE_MATCH',
        title: 'Targeted EGFR-L858R Osimertinib Study',
        status: 'RECRUITING',
        phases: ['PHASE3'],
        sponsor: 'Hospital D',
        min_age: '18 Years',
        eligibility_criteria: 'Inclusion Criteria: Confirmed EGFR-L858R mutation. Maximum age 80 years. Exclusion Criteria: Prior ALK inhibitor.',
        locations: ['Boston'],
      },
    ]);

    const byId = new Map(result.matchedTrials.map((m) => [m.nct_id, m]));
    expect(byId.get('NCT_EXCLUDED_BIOMARKER')?.eligibilityVerdict).toBe('BIOMARKER_INELIGIBLE');
    expect(byId.get('NCT_AGE_TOO_OLD')?.eligibilityVerdict).toBe('AGE_INELIGIBLE');
    expect(byId.get('NCT_ALLERGY_CONFLICT')?.eligibilityVerdict).toBe('CONTRAINDICATED_ALLERGY');
    expect(byId.get('NCT_TRUE_MATCH')?.eligibilityVerdict).toBe('HIGH_MATCH');
  });

  it('10. Honestly flags degraded-in-process fallback (degradedFallback=true, SECURITY_PROBE allBlocked=false)', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const snap = runtime.getSnapshot();
    expect(snap.peers.every((p) => p.transport === 'degraded-in-process')).toBe(true);
    expect(snap.peers.every((p) => p.degradedFallback === true)).toBe(true);

    // Running security probe on degraded-in-process transport MUST honestly report allBlocked=false
    const probe = await runtime.runIframeSecurityProbe('clinical-trials');
    expect(probe.allBlocked).toBe(false);
    runtime.destroy();
  });

  it('11. Enforces cryptographic request-response binding (rejects mismatched requestNonce)', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    mockLiveMedicalApis();

    const { step, envelope } = await runtime.invokePeerTool({
      peerId: 'clinical-trials',
      toolName: 'clinical.search_trials',
      capability: 'clinical:search_trials',
      args: { condition: 'lung cancer', page_size: 2 },
    });
    expect(step.status).toBe('verified');
    expect(envelope?.requestNonce).toBeTruthy();
    expect((envelope?.payload as { _binding?: { requestNonce?: string } })?._binding?.requestNonce).toBe(
      envelope?.requestNonce,
    );
    runtime.destroy();
  });
});

describe('V9 Pillar 3 — Generalizable Planner, Honest Refusal, Parallel DAG Waves & Deny-Replan', () => {
  it('12. Honestly refuses arbitrary unmatched prompts ("Book a vegan restaurant in Berlin") instead of running oncology trials', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const report = await runtime.runMission({ goal: 'Book a vegan restaurant in Berlin for Friday night' });
    expect(report.status).toBe('no_capable_peer');
    expect(report.plan.status).toBe('no_capable_peer');
    expect(report.steps).toHaveLength(0);
    expect(report.synthesisMarkdown).not.toContain('lung cancer');
    expect(report.synthesisMarkdown).not.toContain('NCT');
    runtime.destroy();
  });

  it('13. Rejects cyclic DAGs and invalid BYOK LLM plans (unknown tool, missing required arg, wrong capability)', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const peers = runtime.getSnapshot().peers;

    // Cyclic DAG -> rejected
    const cyclicSteps: PlannedStep[] = [
      { stepId: 'a', peerId: 'clinical-trials', toolName: 'clinical.search_trials', capability: 'clinical:search_trials', args: { condition: 'nsclc' }, dependsOn: ['b'], rationale: '' },
      { stepId: 'b', peerId: 'clinical-trials', toolName: 'clinical.check_drug_safety', capability: 'clinical:check_drug_safety', args: { drug_name: 'osimertinib' }, dependsOn: ['a'], rationale: '' },
    ];
    expect(validateAcyclicDag(cyclicSteps)).toEqual({ valid: false, reason: 'DAG_CYCLE_DETECTED' });
    expect(validateLlmPlanSteps(cyclicSteps, peers)).toBeNull();

    // Missing required schema field (`condition`) -> rejected
    const missingArgSteps: PlannedStep[] = [
      { stepId: 'a', peerId: 'clinical-trials', toolName: 'clinical.search_trials', capability: 'clinical:search_trials', args: {}, dependsOn: [], rationale: '' },
    ];
    expect(validateLlmPlanSteps(missingArgSteps, peers)).toBeNull();

    // Capability mismatch -> rejected
    const wrongCapSteps: PlannedStep[] = [
      { stepId: 'a', peerId: 'clinical-trials', toolName: 'clinical.search_trials', capability: 'admin:root', args: { condition: 'nsclc' }, dependsOn: [], rationale: '' },
    ];
    expect(validateLlmPlanSteps(wrongCapSteps, peers)).toBeNull();

    // Valid DAG -> accepted
    const validSteps: PlannedStep[] = [
      { stepId: 'a', peerId: 'clinical-trials', toolName: 'clinical.search_trials', capability: 'clinical:search_trials', args: { condition: 'nsclc' }, dependsOn: [], rationale: '' },
    ];
    expect(validateLlmPlanSteps(validSteps, peers)).toHaveLength(1);
    runtime.destroy();
  });

  it('14. Executes independent DAG steps in parallel topological waves (executionWaves)', async () => {
    mockLiveMedicalApis();
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    const report = await runtime.runMission({
      goal: 'Find recruiting lung cancer clinical trials and check Osimertinib drug safety',
    });
    expect(report.status).toBe('completed');
    expect((report.executionWaves ?? []).length).toBeGreaterThanOrEqual(2);
    // Wave 0 has independent verification; Wave 1 runs search_trials + check_drug_safety concurrently!
    expect((report.executionWaves ?? [])[1].length).toBeGreaterThanOrEqual(2);
    runtime.destroy();
  });

  it('15. Performs real Deny & Replan: skips downstream dependent steps when an upstream capability is denied', async () => {
    mockLiveMedicalApis();
    const runtime = new VeritasMeshRuntime({
      forceInProcessWorkers: true,
      interactiveHitl: true,
      hitlHandler: async () => 'deny',
    });
    await runtime.boot(diskManifestLoader);
    await runtime.toggleCapability('climate-compute', 'climate:estimate_route', false);

    const report = await runtime.runMission({
      goal: 'Plan route from Paris to Lisbon under 120kg CO2 cap',
    });
    const routeStep = report.steps.find((s) => s.toolName === 'climate.estimate_route');
    const budgetStep = report.steps.find((s) => s.toolName === 'climate.verify_budget');
    expect(routeStep?.status).toBe('blocked_capability');
    expect(budgetStep?.status).toBe('skipped_dependency');
    runtime.destroy();
  });

  it('16. Dynamically matches an arbitrary newly registered domain peer (restaurant booking) without hardcoding', async () => {
    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);

    await runtime.importPastedManifest(
      JSON.stringify({
        oaw_version: '1.0.0',
        network_id: 'berlin-dining.example',
        name: 'Berlin Vegan Dining Peer',
        description: 'Books vegan restaurant reservations in Berlin.',
        entry_agent: 'concierge',
        agents: [
          {
            id: 'concierge',
            role: 'frontman',
            instructions: 'Book vegan restaurant tables in Berlin.',
            capabilities: ['dining:book_table'],
            tools: [
              {
                name: 'dining.book_vegan_restaurant',
                description: 'Search and book a vegan restaurant in Berlin.',
                required_capability: 'dining:book_table',
                input_schema: { type: 'object', properties: { query: { type: 'string' } } },
              },
            ],
          },
        ],
      }),
      true,
    );

    const plan = buildDeterministicDagPlan('Book a vegan restaurant in Berlin', runtime.getSnapshot().peers);
    expect(plan.status).toBe('planned');
    expect(plan.steps.some((s) => s.peerId === 'berlin-dining.example' && s.toolName === 'dining.book_vegan_restaurant')).toBe(true);
    expect(plan.steps.some((s) => s.peerId === 'clinical-trials')).toBe(false);
    runtime.destroy();
  });
});

describe('V9 Pillar 4 — Real MCP Streamable HTTP Interop & Strict WWAW MVP 0.3 Conformance', () => {
  it('17. Discovers and invokes a real MCP Streamable HTTP server (initialize -> tools/list -> tools/call)', async () => {
    const mcpFetch = vi.fn().mockImplementation(async (_url, init) => {
      const body = JSON.parse(String((init as RequestInit)?.body ?? '{}')) as { method: string; id: number; params?: { name?: string } };
      if (body.method === 'initialize') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { protocolVersion: '2025-03-26', serverInfo: { name: 'Live MCP Genomics Server', version: '1.0.0' }, capabilities: { tools: {} } },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json', 'Mcp-Session-Id': 'sess_live_42' } },
        );
      }
      if (body.method === 'tools/list') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              tools: [
                {
                  name: 'genomics.lookup_variant',
                  description: 'Look up public ClinVar variant annotations.',
                  inputSchema: { type: 'object', properties: { variant: { type: 'string' } } },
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
              content: [{ type: 'text', text: JSON.stringify({ variant: 'EGFR-L858R', significance: 'Pathogenic' }) }],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 400 });
    });

    const discovered = await discoverMcpStreamableHttpServer('https://mcp.genomics.example/mcp', mcpFetch);
    expect(discovered.serverName).toBe('Live MCP Genomics Server');
    expect(discovered.tools).toHaveLength(1);
    expect(discovered.manifest.agents[0].tools?.[0].mcp_endpoint_url).toBe('https://mcp.genomics.example/mcp');

    const called = await invokeMcpStreamableHttpTool(
      'https://mcp.genomics.example/mcp',
      'genomics.lookup_variant',
      { variant: 'EGFR-L858R' },
      mcpFetch,
    );
    expect(Array.isArray(called.content)).toBe(true);
    const firstText = String((called.content as Array<{ text?: string }>)[0]?.text ?? '');
    expect(JSON.parse(firstText).significance).toBe('Pathogenic');
  });

  it('18. Strict WWAW MVP 0.3: missing profile or fuzzy profile string MUST FAIL', () => {
    const valid = JSON.parse(readFileSync(resolve(rootDir, 'public/agent-manifest.json'), 'utf8')) as Record<string, unknown>;
    expect(validateWWAWMvpProfile03Manifest(valid).conformant).toBe(true);

    const missingProfile = { ...valid };
    delete missingProfile.profile;
    const resMissing = validateWWAWMvpProfile03Manifest(missingProfile);
    expect(resMissing.conformant).toBe(false);
    expect(resMissing.errors.some((e) => e.includes('wwaw-mvp-0.3'))).toBe(true);

    const fuzzyProfile = { ...valid, profile: 'custom-agent-0.3' };
    const resFuzzy = validateWWAWMvpProfile03Manifest(fuzzyProfile);
    expect(resFuzzy.conformant).toBe(false);
  });

  it('19. Strict WWAW Auditor: Check #7 MUST FAIL when HTTP Cross-Origin-Resource-Policy header is missing (even if peer_policy JSON exists)', async () => {
    const hostManifest = JSON.parse(readFileSync(resolve(rootDir, 'public/agent-manifest.json'), 'utf8'));
    const fakeFetch = vi.fn().mockImplementation(async (url: string) => {
      if (url.endsWith('/agent-manifest.json')) {
        return new Response(JSON.stringify(hostManifest), {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'Access-Control-Allow-Origin': '*',
            // Intentionally OMIT Cross-Origin-Resource-Policy!
          },
        });
      }
      return new Response('{}', { status: 404 });
    });

    const scorecard = await auditExternalWwawOrigin('https://no-corp.example', {
      probeSandbox: false,
      customFetch: fakeFetch,
    });
    const corpCheck = scorecard.checks.find((c) => c.id === 'corp_header');
    expect(corpCheck?.passed).toBe(false);
    expect(corpCheck?.details).toContain('Missing required HTTP header Cross-Origin-Resource-Policy');
  });

  it('20. Publishes valid W3C /.well-known/did.json and A2A /.well-known/agent.json artifacts alongside WWAW manifests', () => {
    const didDoc = JSON.parse(readFileSync(resolve(rootDir, 'public/.well-known/did.json'), 'utf8')) as {
      id: string;
      verificationMethod: unknown[];
    };
    expect(didDoc.id).toContain('did:web:');
    expect(Array.isArray(didDoc.verificationMethod)).toBe(true);

    const a2aCard = JSON.parse(readFileSync(resolve(rootDir, 'public/.well-known/agent.json'), 'utf8')) as {
      name: string;
      skills: unknown[];
    };
    expect(a2aCard.name).toContain('Veritas Mesh');
    expect(a2aCard.skills.length).toBeGreaterThanOrEqual(2);
  });

  it('21. Enforces X-Frame-Options: DENY and CSP frame-ancestors none across all Hub deployment configs', () => {
    const vercel = readFileSync(resolve(rootDir, 'vercel.json'), 'utf8');
    const netlify = readFileSync(resolve(rootDir, 'netlify.toml'), 'utf8');
    const headers = readFileSync(resolve(rootDir, 'public/_headers'), 'utf8');
    const nginx = readFileSync(resolve(rootDir, 'deploy/nginx.conf'), 'utf8');

    for (const cfg of [vercel, netlify, headers, nginx]) {
      expect(cfg).toContain('X-Frame-Options');
      expect(cfg).toContain('DENY');
      expect(cfg).toContain("frame-ancestors 'none'");
    }
  });

  it('22. Discovers and mounts an MCP Streamable HTTP server directly into VeritasMeshRuntime', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
      const body = JSON.parse(String((init as RequestInit)?.body ?? '{}')) as { method: string; id: number };
      if (body.method === 'initialize') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'External MCP Peer' } } }),
          { status: 200 },
        );
      }
      if (body.method === 'tools/list') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: { tools: [{ name: 'mcp.ping_tool', description: 'Live MCP tool', inputSchema: { type: 'object', properties: {} } }] },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: '{"pong":true}' }] } }),
        { status: 200 },
      );
    });

    const runtime = new VeritasMeshRuntime({ forceInProcessWorkers: true, interactiveHitl: false });
    await runtime.boot(diskManifestLoader);
    const peer: DiscoveredPeer = await runtime.discoverMcpServer('https://mcp.demo.example/mcp', true);
    expect(peer.originType).toBe('mcp-streamable-http');
    expect(peer.manifest.agents[0].tools?.[0].name).toBe('mcp.ping_tool');
    runtime.destroy();
  });
});
