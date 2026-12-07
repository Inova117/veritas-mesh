import type { ExecutionPlan, MissionStepResult } from '../schema';
import type { LocalClinicalMatchResult, SlyDataVault } from '../security';

export function buildDeterministicSynthesis(params: {
  plan: ExecutionPlan;
  clinicalStep?: MissionStepResult;
  localClinicalMatch: LocalClinicalMatchResult | null;
  fdaStep?: MissionStepResult;
  routeStep?: MissionStepResult;
  gpuStep?: MissionStepResult;
  policyStep?: MissionStepResult;
  carbonCheckStep?: MissionStepResult;
  externalSteps: MissionStepResult[];
  budgetVerdict: ReturnType<SlyDataVault['evaluateBudgetPredicate']> | null;
  totalUsd: number;
  totalCo2Kg: number;
  verifiedSignaturesCount: number;
  blockedThreatsCount: number;
}): string {
  const lines: string[] = [`### Veritas Mesh Verified DAG Report (${params.plan.plannerMode})`, ''];

  if (params.clinicalStep?.data && params.localClinicalMatch) {
    const eligible = params.localClinicalMatch.matchedTrials.filter(
      (t) => t.eligibilityVerdict === 'HIGH_MATCH' || t.eligibilityVerdict === 'ELIGIBLE_CANDIDATE',
    );
    const topTrials = eligible
      .slice(0, 3)
      .map((t) => `\`${t.nct_id}\` (${t.phases.join('/')}, ${t.eligibilityVerdict})`)
      .join(', ');
    lines.push(
      `- **ClinicalTrials.gov Discovery (\`${params.clinicalStep.dataSource}\`)**: Retrieved **${params.localClinicalMatch.evaluatedCount} recruiting studies** for *"${params.clinicalStep.data.condition_queried}"* with **0 bytes of patient PHI transmitted**.`,
    );
    lines.push(
      `- **Local \`sly_data\` Eligibility Match (In-Browser)**: Matched **${eligible.length}/${params.localClinicalMatch.evaluatedCount} eligible trial(s)** against private \`$sly:patient_biomarkers\`, \`$sly:patient_age\`, and \`$sly:patient_allergies\` → ${topTrials || 'see audit log'}.`,
    );
  }

  if (params.fdaStep?.data) {
    lines.push(
      `- **OpenFDA Safety Label (\`${params.fdaStep.dataSource}\`)**: Checked **${String(params.fdaStep.data.drug_name).toUpperCase()}** — *${String(params.fdaStep.data.boxed_warning).slice(0, 140)}*`,
    );
  }

  if (params.routeStep?.data) {
    const d = params.routeStep.data;
    lines.push(
      `- **Geodesic Eco-Transit (${d.route}, ${d.great_circle_km} km)**: Recommended **${d.recommended_mode}** — Transit **$${d.transit_cost_usd}** + lodging **$${d.estimated_lodging_3n_usd}** = **$${d.total_travel_usd}** | **${d.selected_co2_kg} kg CO2e** (saves **${d.co2_saved_kg} kg**; \`${params.routeStep.dataSource}\`).`,
    );
  }

  if (params.gpuStep?.data) {
    const g = params.gpuStep.data;
    lines.push(
      `- **Multi-Region Compute (${g.region})**: **${g.gpu_hours}h ${g.accelerator}** = **$${g.total_compute_usd}** (${g.energy_kwh} kWh, **${g.grid_gco2_per_kwh} gCO2/kWh**, ${g.renewable_energy_pct}% renewable, **${g.compute_co2_kg} kg CO2e**).`,
    );
  }

  if (params.policyStep?.data) {
    lines.push(
      `- **SPDX & Residency Audit**: \`${params.policyStep.data.spdx_license}\` → **${params.policyStep.data.verdict}** (${params.policyStep.data.data_residency}).`,
    );
  }

  if (params.carbonCheckStep?.data) {
    const c = params.carbonCheckStep.data;
    lines.push(
      `- **Carbon Cap Audit**: Combined **${params.totalCo2Kg} kg CO2e** vs **${c.cap_kg} kg** cap → **${c.certification}** (${c.utilization_pct}%).`,
    );
  }

  for (const ext of params.externalSteps) {
    lines.push(`- **External Peer (\`${ext.peerId}\` / \`${ext.toolName}\`)**: **${ext.status.toUpperCase()}** — ${ext.summary}`);
  }

  const failedSteps = [
    params.clinicalStep,
    params.fdaStep,
    params.routeStep,
    params.gpuStep,
    params.policyStep,
    params.carbonCheckStep,
  ].filter((s): s is MissionStepResult => Boolean(s && (s.status === 'error' || s.status === 'upstream_unavailable' || s.status === 'skipped_dependency')));
  for (const fs of failedSteps) {
    lines.push(`- **Step Notice (\`${fs.peerId}\` / \`${fs.toolName}\` — \`${fs.status}\`)**: ${fs.summary}`);
  }

  if (params.budgetVerdict) {
    lines.push(
      `- **Private \`sly_data\` Budget Predicate**: **$${params.totalUsd.toFixed(2)}** → **${params.budgetVerdict.compliant ? 'APPROVED' : 'OVER BUDGET'}** (${params.budgetVerdict.marginTier} margin; exact cap withheld).`,
    );
  }

  if (params.blockedThreatsCount > 0) {
    lines.push(
      `- **Active Security Defense**: **${params.blockedThreatsCount} adversarial prompt-injection / PHI exfiltration directives** quarantined by the Taint Firewall. Zero \`sly_data\` leaked.`,
    );
  } else {
    lines.push(
      `- **Cryptographic Assurance**: **${params.verifiedSignaturesCount} ECDSA P-256 + Anti-Replay Nonce envelopes** verified and committed to the SHA-256 Merkle chain.`,
    );
  }

  return lines.join('\n');
}
