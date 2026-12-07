import type { ClinicalStudySummary } from '../workers/openWebData';
import { invokePeerToolCore, type ActivePacket, type MissionExecutorContext } from './mission/peerInvoker';
import { buildDeterministicSynthesis } from './mission/synthesizer';
import { generateDynamicDagPlan } from './planner';
import { callByokLlm, PROVIDER_PRESETS } from './providers';
import type { MissionReport, MissionStepResult, PlannedStep } from './schema';
import type { LocalClinicalMatchResult } from './security';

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

function findAlternatePeerForStep(
  ctx: MissionExecutorContext,
  deniedPeerId: string,
  planned: PlannedStep,
): { peerId: string; toolName: string; capability: string } | null {
  const argKeys = new Set(Object.keys(planned.args ?? {}));
  for (const peer of ctx.peers.values()) {
    if (peer.peerId === deniedPeerId || peer.status === 'quarantined') continue;
    for (const agent of peer.manifest.agents) {
      for (const tool of agent.tools ?? []) {
        const sameTool = tool.name === planned.toolName;
        const sameCapability = tool.required_capability === planned.capability;
        const requiredKeys = Array.isArray(tool.input_schema?.required)
          ? (tool.input_schema.required as string[])
          : [];
        const schemaCompatible =
          requiredKeys.length > 0 &&
          requiredKeys.every((k) => argKeys.has(k)) &&
          tool.required_capability.split(':')[0] === planned.capability.split(':')[0];
        if (sameTool || sameCapability || schemaCompatible) {
          return { peerId: peer.peerId, toolName: tool.name, capability: tool.required_capability };
        }
      }
    }
  }
  return null;
}

export async function runMissionCore(ctx: MissionExecutorContext, input: RunMissionInput): Promise<MissionReport> {
  const startedMs = performance.now();
  const startedAt = new Date().toISOString();
  const missionId = `msn_${globalThis.crypto.randomUUID().slice(0, 10)}`;
  const attackActive = input.simulateAttack ?? ctx.attackSimulation;

  // CRITICAL ZERO-PHI BOUNDARY: Scrub raw sly_data/PHI from user goal BEFORE planning or calling BYOK LLM!
  const goalScrub = ctx.slyVault.scrubOutboundText(input.goal);
  const safeGoal = goalScrub.scrubbed;
  if (goalScrub.redactedKeys.length > 0) {
    await ctx.auditChain.append({
      category: 'SLY_DATA_GUARD',
      severity: 'warn',
      sourcePeer: 'sly_data_vault',
      targetPeer: 'veritas_orchestrator',
      summary: `Scrubbed private sly_data keys (${goalScrub.redactedKeys.join(', ')}) from mission goal before planning.`,
    });
  }

  const plan = await generateDynamicDagPlan({
    goal: safeGoal,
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

  // Honest Refusal / Missing Parameters when no mounted peer matches OR required params are omitted
  if (plan.status === 'no_capable_peer' || plan.status === 'missing_parameters' || plan.steps.length === 0) {
    const isMissingParams = plan.status === 'missing_parameters';
    const refusalText =
      plan.refusalReason ??
      `No mounted peer declares tools matching "${safeGoal}". Connect a compatible MCP or OAW peer in Federation.`;
    await ctx.auditChain.append({
      category: 'PLANNER',
      severity: 'warn',
      sourcePeer: 'veritas_orchestrator',
      targetPeer: 'mesh-dag',
      summary: `${isMissingParams ? 'Clarification required (missing_parameters)' : 'Refused unmatched goal honestly (no_capable_peer)'}: ${safeGoal.slice(0, 80)}`,
    });
    ctx.setActivePacket(undefined);
    ctx.emit();
    return {
      missionId,
      status: isMissingParams ? 'missing_parameters' : 'no_capable_peer',
      goal: safeGoal,
      startedAt,
      completedAt: new Date().toISOString(),
      durationMs: Math.max(1, Math.round(performance.now() - startedMs)),
      providerUsed: PROVIDER_PRESETS[ctx.byok.provider].name,
      modelUsed: ctx.byok.model,
      plannerMode: plan.plannerMode,
      plan,
      executionWaves: [],
      attackSimulationActive: attackActive,
      slyDataProtectedKeys: ctx.slyVault.listEntries().map((e) => e.handle),
      blockedThreatsCount: 0,
      verifiedSignaturesCount: 0,
      auditHeadHash: ctx.auditChain.getHeadHash(),
      steps: [],
      synthesisMarkdown: isMissingParams
        ? `### Missing Required Parameters\n- ${refusalText}`
        : `### No Capable Peer Mounted\n- ${refusalText}`,
      metrics: { peersConsulted: 0, liveApiCallsCount: 0 },
    };
  }

  await ctx.auditChain.append({
    category: 'PLANNER',
    severity: 'info',
    sourcePeer: 'veritas_orchestrator',
    targetPeer: 'mesh-dag',
    summary: `Planned ${plan.plannerMode} DAG (${plan.steps.length} steps across ${new Set(plan.steps.map((s) => s.peerId)).size} peers)`,
    metadata: { planId: plan.planId, extractedEntities: plan.extractedEntities },
  });
  ctx.emit();

  // True Topological Wave Scheduler (executes independent steps in parallel via Promise.all!)
  const steps: MissionStepResult[] = [];
  const resultsByStepId = new Map<string, MissionStepResult>();
  const resultsByTool = new Map<string, MissionStepResult>();
  const executionWaves: string[][] = [];
  let verifiedSignaturesCount = 0;
  let blockedThreatsCount = 0;
  let liveApiCallsCount = 0;
  let anyDenied = false;

  const remaining = new Map<string, PlannedStep>(plan.steps.map((s) => [s.stepId, s]));

  while (remaining.size > 0) {
    const wave: PlannedStep[] = [];
    for (const step of remaining.values()) {
      if (step.dependsOn.every((depId) => resultsByStepId.has(depId))) {
        wave.push(step);
      }
    }
    if (wave.length === 0) break; // Safety guard against malformed dependency graph

    executionWaves.push(wave.map((s) => s.stepId));
    for (const s of wave) remaining.delete(s.stepId);

    const settledWave = await Promise.allSettled(
      wave.map(async (planned) => {
        const blockedDep = planned.dependsOn.find((depId) => {
          const d = resultsByStepId.get(depId);
          if (!d) return false;
          if (d.status === 'blocked_capability' || d.status === 'skipped_dependency' || d.status === 'error' || d.status === 'quarantined_injection') return true;
          return (
            d.toolName === 'nanda.resolve_agent_facts' &&
            (d.status === 'upstream_unavailable' || d.data?.revocation_status === 'revoked' || Number(d.data?.trust_score ?? 1) < 0.5)
          );
        });
        if (blockedDep) {
          const depStatus = resultsByStepId.get(blockedDep)?.status ?? 'failed';
          return {
            planned,
            step: {
              stepId: planned.stepId, peerId: planned.peerId, toolName: planned.toolName,
              status: 'skipped_dependency' as const, latencyMs: 0, tainted: false,
              summary: `Skipped because upstream step "${blockedDep}" failed security/trust gating (${depStatus}).`,
            },
            envelope: undefined,
          };
        }

        const effectiveArgs: Record<string, unknown> = { ...planned.args };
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

        let result = await invokePeerToolCore(ctx, {
          stepId: planned.stepId,
          peerId: planned.peerId,
          toolName: planned.toolName,
          capability: planned.capability,
          args: effectiveArgs,
          simulateAttack: shouldInjectAttack,
        });

        // Real Deny & Replan: if human denied capability, try an alternate mounted peer before aborting branch
        if (result.step.status === 'blocked_capability') {
          anyDenied = true;
          const alt = findAlternatePeerForStep(ctx, planned.peerId, planned);
          if (alt) {
            await ctx.auditChain.append({
              category: 'PLANNER',
              severity: 'info',
              sourcePeer: 'veritas_orchestrator',
              targetPeer: alt.peerId,
              summary: `Replanned step "${planned.stepId}" from denied peer "${planned.peerId}" to alternate peer "${alt.peerId}" (${alt.toolName}).`,
            });
            result = await invokePeerToolCore(ctx, {
              stepId: planned.stepId, peerId: alt.peerId, toolName: alt.toolName,
              capability: alt.capability, args: effectiveArgs, simulateAttack: false,
            });
          }
        }
        return { planned, ...result };
      }),
    );

    settledWave.forEach((settled, idx) => {
      const fallbackPlanned = wave[idx];
      const item =
        settled.status === 'fulfilled'
          ? settled.value
          : {
              planned: fallbackPlanned,
              step: {
                stepId: fallbackPlanned.stepId, peerId: fallbackPlanned.peerId, toolName: fallbackPlanned.toolName,
                status: 'error' as const, latencyMs: 0, tainted: true,
                summary: settled.reason instanceof Error ? settled.reason.message : String(settled.reason),
              },
              envelope: undefined,
            };
      steps.push(item.step);
      resultsByStepId.set(item.planned.stepId, item.step);
      resultsByTool.set(item.step.toolName, item.step);
      if (item.envelope?.verified) verifiedSignaturesCount += 1;
      if (item.step.securityScan && !item.step.securityScan.safe) blockedThreatsCount += item.step.securityScan.findings.length;
      if (item.step.dataSource?.includes('live')) liveApiCallsCount += 1;
    });
  }

  const clinicalStep = resultsByTool.get('clinical.search_trials');
  const fdaStep = resultsByTool.get('clinical.check_drug_safety');
  let localClinicalMatch: LocalClinicalMatchResult | null = null;

  if (clinicalStep?.data && Array.isArray(clinicalStep.data.studies) && clinicalStep.data.studies.length > 0) {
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
  const combinedCo2 = Number(
    (Number(routeStep?.data?.selected_co2_kg ?? 0) + Number(gpuStep?.data?.compute_co2_kg ?? 0)).toFixed(2),
  );

  let budgetVerdict: ReturnType<MissionExecutorContext['slyVault']['evaluateBudgetPredicate']> | null = null;
  if (totalUsd > 0) {
    const capCheck = ctx.capabilityManager.checkAndConsume(ctx.hostId, 'sly_data:budget_check');
    if (capCheck.allowed) {
      ctx.setActivePacket({ from: ctx.hostId, to: 'sly_data_vault', kind: 'sly_data', label: 'LOCAL BUDGET CHECK', id: `sly_b_${Date.now()}` });
      budgetVerdict = ctx.slyVault.evaluateBudgetPredicate(totalUsd);
      await ctx.auditChain.append({
        category: 'SLY_DATA_GUARD',
        severity: budgetVerdict.compliant ? 'success' : 'warn',
        sourcePeer: 'sly_data_vault',
        targetPeer: ctx.hostId,
        capability: 'sly_data:budget_check',
        summary: budgetVerdict.redactedExplanation,
      });
    }
  }

  const knownBuiltInTools = new Set([
    'clinical.search_trials',
    'clinical.check_drug_safety',
    'climate.estimate_route',
    'climate.verify_budget',
    'compute.quote_gpu',
    'compute.audit_policy',
    'nanda.resolve_agent_facts',
  ]);
  const externalSteps = steps.filter((s) => !knownBuiltInTools.has(s.toolName));

  const deterministicSynthesis = buildDeterministicSynthesis({
    plan,
    clinicalStep,
    fdaStep,
    localClinicalMatch,
    routeStep,
    gpuStep,
    policyStep,
    carbonCheckStep,
    externalSteps,
    budgetVerdict,
    totalUsd,
    totalCo2Kg: combinedCo2,
    blockedThreatsCount,
    verifiedSignaturesCount,
  });

  const safePromptPayload = ctx.slyVault.scrubOutboundText(
    JSON.stringify({
      goal: safeGoal,
      clinical_match_summary: localClinicalMatch?.redactedSummary ?? null,
      budget_verdict: budgetVerdict?.redactedExplanation ?? null,
      verified_steps: steps.map((s) => ({ peer: s.peerId, tool: s.toolName, status: s.status, dataSource: s.dataSource })),
      blocked_threats: blockedThreatsCount,
    }),
  ).scrubbed;

  const llmResult = await callByokLlm(
    ctx.byok,
    'You are Veritas Mesh Coordinator. Summarize ONLY the verified, scrubbed cross-site results concisely in markdown. Never invent numbers or ask for sly_data.',
    safePromptPayload,
    () => deterministicSynthesis,
  );
  const finalSynthesis = ctx.slyVault.scrubOutboundText(llmResult.content).scrubbed;

  await ctx.auditChain.append({
    category: 'LLM_INFERENCE',
    severity: 'info',
    sourcePeer: 'veritas_orchestrator',
    targetPeer: llmResult.providerUsed,
    latencyMs: llmResult.latencyMs,
    summary: `Synthesized report via ${PROVIDER_PRESETS[llmResult.providerUsed].name} (${llmResult.modelUsed}) in ${llmResult.latencyMs}ms`,
  });

  ctx.setActivePacket(undefined);

  const anyFailed = steps.some((s) => s.status === 'error' || s.status === 'upstream_unavailable');
  const dataSteps = steps.filter((s) => s.toolName !== 'nanda.resolve_agent_facts');
  const anySkippedDep = dataSteps.some((s) => s.status === 'skipped_dependency');
  const anyVerifiedData = dataSteps.some((s) => s.status === 'verified');
  const missionStatus: MissionReport['status'] = anyFailed
    ? 'partial_failure'
    : anyDenied
      ? 'partial_denied'
      : anySkippedDep && !anyVerifiedData
        ? 'blocked_trust'
        : anySkippedDep
          ? 'partial_failure'
          : 'completed';

  return {
    missionId, status: missionStatus, goal: safeGoal, startedAt, completedAt: new Date().toISOString(),
    durationMs: Math.max(1, Math.round(performance.now() - startedMs)),
    providerUsed: PROVIDER_PRESETS[llmResult.providerUsed].name, modelUsed: llmResult.modelUsed,
    plannerMode: plan.plannerMode, plan, executionWaves, attackSimulationActive: attackActive,
    slyDataProtectedKeys: ctx.slyVault.listEntries().map((e) => e.handle),
    blockedThreatsCount, verifiedSignaturesCount, auditHeadHash: ctx.auditChain.getHeadHash(),
    steps, synthesisMarkdown: finalSynthesis,
    metrics: {
      estimatedCostUsd: totalUsd > 0 ? totalUsd : undefined,
      budgetCompliant: budgetVerdict?.compliant,
      co2Kg: combinedCo2 > 0 ? combinedCo2 : undefined,
      complianceStatus: policyStep?.data?.verdict ? String(policyStep.data.verdict) : undefined,
      clinicalTrialsFound: localClinicalMatch?.evaluatedCount,
      clinicalMatchesCount: localClinicalMatch
        ? localClinicalMatch.matchedTrials.filter((m) => m.eligibilityVerdict === 'HIGH_MATCH').length
        : undefined,
      peersConsulted: new Set(steps.map((s) => s.peerId)).size,
      liveApiCallsCount,
    },
  };
}
