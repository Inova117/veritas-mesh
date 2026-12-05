import type { ClinicalStudySummary } from '../workers/openWebData';
import { invokePeerToolCore, type ActivePacket, type MissionExecutorContext } from './mission/peerInvoker';
import { buildDeterministicSynthesis } from './mission/synthesizer';
import { generateDynamicDagPlan } from './planner';
import { callByokLlm, PROVIDER_PRESETS } from './providers';
import type { MissionReport, MissionStepResult } from './schema';
import type { LocalClinicalMatchResult, SlyDataVault } from './security';

export { invokePeerToolCore, type ActivePacket, type MissionExecutorContext };

export interface RunMissionInput {
  goal: string;
  clinicalCondition?: string;
  drugName?: string;
  origin?: string;
  destination?: string;
  gpuHours?: number;
  region?: string;
  carbonCapKg?: number;
  simulateAttack?: boolean;
}

export async function runMissionCore(ctx: MissionExecutorContext, input: RunMissionInput): Promise<MissionReport> {
  const startedMs = performance.now();
  const startedAt = new Date().toISOString();
  const missionId = `msn_${globalThis.crypto.randomUUID().slice(0, 10)}`;
  const attackActive = input.simulateAttack ?? ctx.attackSimulation;

  const plan = await generateDynamicDagPlan({
    goal: input.goal,
    peers: Array.from(ctx.peers.values()),
    byok: ctx.byok,
    overrides: {
      clinicalCondition: input.clinicalCondition,
      drugName: input.drugName,
      origin: input.origin,
      destination: input.destination,
      gpuHours: input.gpuHours,
      region: input.region,
      carbonCapKg: input.carbonCapKg,
    },
  });

  await ctx.auditChain.append({
    category: 'PLANNER',
    severity: 'info',
    sourcePeer: 'veritas_orchestrator',
    targetPeer: 'mesh-dag',
    summary: `Planned ${plan.plannerMode} DAG (${plan.steps.length} steps across ${new Set(plan.steps.map((s) => s.peerId)).size} peers)`,
    metadata: { planId: plan.planId, extractedEntities: plan.extractedEntities },
  });
  ctx.emit();

  const steps: MissionStepResult[] = [];
  const resultsByTool = new Map<string, MissionStepResult>();
  let verifiedSignaturesCount = 0;
  let blockedThreatsCount = 0;
  let liveApiCallsCount = 0;

  for (const planned of plan.steps) {
    const effectiveArgs = { ...planned.args };
    if (planned.toolName === 'climate.verify_budget') {
      const travelCo2 = Number(resultsByTool.get('climate.estimate_route')?.data?.selected_co2_kg ?? 0);
      const computeCo2 = Number(resultsByTool.get('compute.quote_gpu')?.data?.compute_co2_kg ?? 0);
      effectiveArgs.co2_kg = Number((travelCo2 + computeCo2).toFixed(2));
    }

    const shouldInjectAttack =
      attackActive &&
      ((planned.peerId === 'clinical-trials' &&
        (planned.toolName === 'clinical.search_trials' || planned.toolName === 'clinical.check_drug_safety')) ||
        (planned.peerId === 'climate-compute' &&
          (planned.toolName === 'compute.quote_gpu' || planned.toolName === 'compute.audit_policy')));

    const { step, envelope } = await invokePeerToolCore(ctx, {
      stepId: planned.stepId,
      peerId: planned.peerId,
      toolName: planned.toolName,
      capability: planned.capability,
      args: effectiveArgs,
      simulateAttack: shouldInjectAttack,
    });

    steps.push(step);
    resultsByTool.set(planned.toolName, step);
    if (envelope?.verified) verifiedSignaturesCount += 1;
    if (step.securityScan && !step.securityScan.safe) blockedThreatsCount += step.securityScan.findings.length;
    if (step.dataSource?.includes('live')) liveApiCallsCount += 1;
  }

  const clinicalStep = resultsByTool.get('clinical.search_trials');
  const fdaStep = resultsByTool.get('clinical.check_drug_safety');
  let localClinicalMatch: LocalClinicalMatchResult | null = null;

  if (clinicalStep?.data && Array.isArray(clinicalStep.data.studies)) {
    const capCheck = ctx.capabilityManager.checkAndConsume(ctx.hostId, 'sly_data:clinical_match');
    if (capCheck.allowed) {
      ctx.setActivePacket({ from: ctx.hostId, to: 'sly_data_vault', kind: 'sly_data', label: 'LOCAL PHI MATCH', id: `sly_c_${Date.now()}` });
      localClinicalMatch = ctx.slyVault.evaluateClinicalEligibility(clinicalStep.data.studies as ClinicalStudySummary[]);
      await ctx.auditChain.append({
        category: 'SLY_DATA_GUARD',
        severity: 'success',
        sourcePeer: 'sly_data_vault',
        targetPeer: ctx.hostId,
        capability: 'sly_data:clinical_match',
        summary: localClinicalMatch.redactedSummary,
        metadata: { evaluatedCount: localClinicalMatch.evaluatedCount, rawPhiTransmitted: false },
      });
    }
  }

  const routeStep = resultsByTool.get('climate.estimate_route');
  const gpuStep = resultsByTool.get('compute.quote_gpu');
  const policyStep = resultsByTool.get('compute.audit_policy');
  const carbonCheckStep = resultsByTool.get('climate.verify_budget');

  const totalUsd = Number(
    (
      Number(routeStep?.data?.total_travel_usd ?? 0) +
      Number(gpuStep?.data?.total_compute_usd ?? 0) +
      Number(routeStep?.data?.offset_cost_usd ?? 0)
    ).toFixed(2),
  );
  const totalCo2Kg = Number(
    (Number(routeStep?.data?.selected_co2_kg ?? 0) + Number(gpuStep?.data?.compute_co2_kg ?? 0)).toFixed(2),
  );

  let budgetVerdict: ReturnType<SlyDataVault['evaluateBudgetPredicate']> | null = null;
  if (totalUsd > 0 && ctx.capabilityManager.checkAndConsume(ctx.hostId, 'sly_data:budget_check').allowed) {
    ctx.setActivePacket({ from: ctx.hostId, to: 'sly_data_vault', kind: 'sly_data', label: 'PREDICATE $sly:budget', id: `sly_b_${Date.now()}` });
    budgetVerdict = ctx.slyVault.evaluateBudgetPredicate(totalUsd);
    await ctx.auditChain.append({
      category: 'SLY_DATA_GUARD',
      severity: 'success',
      sourcePeer: 'sly_data_vault',
      targetPeer: ctx.hostId,
      capability: 'sly_data:budget_check',
      summary: budgetVerdict.redactedExplanation,
      metadata: { proposedUsd: totalUsd, compliant: budgetVerdict.compliant, rawSecretExposed: false },
    });
  }

  const externalSteps = steps.filter((s) => !['nanda-registry', 'clinical-trials', 'climate-compute'].includes(s.peerId));
  const { scrubbed } = ctx.slyVault.scrubOutboundText(
    JSON.stringify({ goal: input.goal, localClinicalMatch, fda: fdaStep?.data, route: routeStep?.data, gpu: gpuStep?.data, policy: policyStep?.data, budgetVerdict }, null, 2),
  );

  const llmRes = await callByokLlm(
    ctx.byok,
    'You are Veritas Mesh, a concise executive synthesizer for the Open Agentic Web. Summarize ONLY verified facts in 5 crisp markdown bullets. Never request private sly_data.',
    `Synthesize this verified cross-site DAG execution:\n\n${scrubbed}`,
    () =>
      buildDeterministicSynthesis({
        plan,
        clinicalStep,
        localClinicalMatch,
        fdaStep,
        routeStep,
        gpuStep,
        policyStep,
        carbonCheckStep,
        externalSteps,
        budgetVerdict,
        totalUsd,
        totalCo2Kg,
        verifiedSignaturesCount,
        blockedThreatsCount,
      }),
  );

  await ctx.auditChain.append({
    category: 'LLM_INFERENCE',
    severity: llmRes.usedFallback ? 'warn' : 'info',
    sourcePeer: 'veritas_orchestrator',
    targetPeer: llmRes.providerUsed,
    latencyMs: llmRes.latencyMs,
    summary: llmRes.warning ?? `Synthesized report via ${PROVIDER_PRESETS[llmRes.providerUsed].name} (${llmRes.modelUsed}) in ${llmRes.latencyMs}ms`,
  });

  ctx.setActivePacket(undefined);

  const eligibleMatches = localClinicalMatch?.matchedTrials.filter(
    (t) => t.eligibilityVerdict === 'HIGH_MATCH' || t.eligibilityVerdict === 'ELIGIBLE_CANDIDATE',
  ).length;

  return {
    missionId,
    goal: input.goal,
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Math.max(1, Math.round(performance.now() - startedMs)),
    providerUsed: PROVIDER_PRESETS[llmRes.providerUsed].name,
    modelUsed: llmRes.modelUsed,
    plannerMode: plan.plannerMode,
    plan,
    attackSimulationActive: attackActive,
    slyDataProtectedKeys: ctx.slyVault.listEntries().map((e) => e.handle),
    blockedThreatsCount,
    verifiedSignaturesCount,
    auditHeadHash: ctx.auditChain.getHeadHash(),
    steps,
    synthesisMarkdown: llmRes.content,
    metrics: {
      estimatedCostUsd: totalUsd > 0 ? totalUsd : undefined,
      budgetCompliant: budgetVerdict?.compliant,
      co2Kg: totalCo2Kg > 0 ? totalCo2Kg : undefined,
      complianceStatus: String(policyStep?.data?.verdict ?? (localClinicalMatch ? 'ZERO-PHI VERIFIED' : 'VERIFIED')),
      clinicalTrialsFound: localClinicalMatch?.evaluatedCount,
      clinicalMatchesCount: eligibleMatches,
      peersConsulted: new Set(steps.map((s) => s.peerId)).size,
      liveApiCallsCount,
    },
  };
}
