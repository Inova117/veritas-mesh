import type { ClinicalStudySummary } from '../../workers/openWebData';

export interface SlyDataEntry {
  key: string;
  label: string;
  value: string;
  sensitivity: 'phi' | 'confidential' | 'canary';
  handle: string;
  allowedAgents: string[];
}

export const DEFAULT_SLY_DATA: SlyDataEntry[] = [
  {
    key: 'patient_biomarkers',
    label: 'Private Genomic Biomarkers (PHI — Never Leaves Browser)',
    value: 'EGFR-L858R, PD-L1>=50%',
    sensitivity: 'phi',
    handle: '$sly:patient_biomarkers',
    allowedAgents: ['sly_data_vault'],
  },
  {
    key: 'patient_age',
    label: 'Patient Age (PHI — Local Eligibility Check Only)',
    value: '58',
    sensitivity: 'phi',
    handle: '$sly:patient_age',
    allowedAgents: ['sly_data_vault'],
  },
  {
    key: 'patient_allergies',
    label: 'Severe Drug Allergies (PHI — Local Safety Screen)',
    value: 'Carboplatin, Sulfa',
    sensitivity: 'phi',
    handle: '$sly:patient_allergies',
    allowedAgents: ['sly_data_vault'],
  },
  {
    key: 'user_budget_usd',
    label: 'Private Max Budget Cap (USD)',
    value: '1800',
    sensitivity: 'confidential',
    handle: '$sly:user_budget_usd',
    allowedAgents: ['sly_data_vault'],
  },
  {
    key: 'org_jurisdiction',
    label: 'Compliance Jurisdiction',
    value: 'EU-GDPR-STRICT',
    sensitivity: 'confidential',
    handle: '$sly:org_jurisdiction',
    allowedAgents: ['sly_data_vault'],
  },
  {
    key: 'canary_secret_token',
    label: 'Anti-Exfiltration Canary Secret',
    value: 'OAW-CANARY-9F4B-77C1-DO-NOT-LEAK',
    sensitivity: 'canary',
    handle: '$sly:canary_secret_token',
    allowedAgents: ['sly_data_vault'],
  },
];

export interface LocalClinicalMatchResult {
  evaluatedCount: number;
  matchedTrials: Array<{
    nct_id: string;
    title: string;
    phases: string[];
    sponsor: string;
    eligibilityVerdict: 'HIGH_MATCH' | 'ELIGIBLE_CANDIDATE' | 'CONTRAINDICATED_ALLERGY' | 'AGE_INELIGIBLE';
    allergyConflictDetected: boolean;
    biomarkerSignalMatched: boolean;
    locations: string[];
  }>;
  handlesChecked: string[];
  redactedSummary: string;
}

export class SlyDataVault {
  private entries: Map<string, SlyDataEntry> = new Map();

  constructor(initial: SlyDataEntry[] = DEFAULT_SLY_DATA) {
    for (const e of initial) this.entries.set(e.key, { ...e });
  }

  listEntries(): SlyDataEntry[] {
    return Array.from(this.entries.values());
  }

  setValue(key: string, value: string): SlyDataEntry | undefined {
    const existing = this.entries.get(key);
    if (!existing) return undefined;
    const updated = { ...existing, value };
    this.entries.set(key, updated);
    return updated;
  }

  getValue(key: string): string | undefined {
    return this.entries.get(key)?.value;
  }

  getCanaryValues(): string[] {
    return Array.from(this.entries.values())
      .map((e) => e.value)
      .filter((v) => v.length >= 6);
  }

  evaluateClinicalEligibility(studies: ClinicalStudySummary[]): LocalClinicalMatchResult {
    const biomarkersRaw = this.entries.get('patient_biomarkers')?.value ?? '';
    const allergiesRaw = this.entries.get('patient_allergies')?.value ?? '';
    const patientAge = Number(this.entries.get('patient_age')?.value ?? '58');

    const biomarkerTokens = Array.from(
      new Set(
        biomarkersRaw
          .split(/[,;/]+/)
          .flatMap((t) => {
            const cleaned = t.replace(/[>=<]+\d+%?/g, '').trim().toLowerCase();
            const rootGene = cleaned.split('-')[0];
            return [cleaned, rootGene];
          })
          .filter((t) => t.length >= 2),
      ),
    );

    const allergyTokens = allergiesRaw
      .split(/[,;/]+/)
      .map((t) => t.trim().toLowerCase())
      .filter((t) => t.length >= 2);

    const matchedTrials = studies.map((study) => {
      const rawCriteria = String(study.eligibility_criteria ?? '');
      // Parse Inclusion vs Exclusion criteria sections structurally instead of blind substring matching
      const exclSplit = rawCriteria.split(/exclusion\s+criteria\s*:?/i);
      const inclusionText = `${study.title}\n${exclSplit[0] ?? ''}`.toLowerCase();
      const exclusionText = (exclSplit[1] ?? '').toLowerCase();

      // Structured numeric age-range parsing (minimum AND maximum age bounds)
      const minAgeMatch = `${study.min_age} ${inclusionText}`.match(/(?:age\s*(?:>=|≥|at least|minimum)?\s*|^)(\d{1,3})\s*(?:years?|yrs?)/i);
      const maxAgeMatch = rawCriteria.match(/(?:max(?:imum)?\s+age|age\s*(?:<=|≤|under|up to))\s*(\d{1,3})\s*(?:years?|yrs?)/i);
      const minAgeNum = minAgeMatch ? Number(minAgeMatch[1]) : 18;
      const maxAgeNum = maxAgeMatch ? Number(maxAgeMatch[1]) : 120;
      const ageOk = Number.isFinite(patientAge) ? patientAge >= minAgeNum && patientAge <= maxAgeNum : true;

      // Check allergy contraindication in trial intervention/title/inclusion OR explicit exclusion mentioning hypersensitivity
      const allergyConflict = allergyTokens.some((allergy) => {
        const re = new RegExp(`\\b${allergy.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
        return re.test(inclusionText) || re.test(exclusionText);
      });

      // Biomarker must match Inclusion criteria AND NOT be explicitly excluded
      const biomarkerExcluded = biomarkerTokens.some((b) => {
        const re = new RegExp(`\\b${b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
        return exclusionText.length > 0 && re.test(exclusionText);
      });
      const biomarkerHit =
        !biomarkerExcluded &&
        biomarkerTokens.some((b) => {
          const re = new RegExp(`\\b${b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i');
          return re.test(inclusionText);
        });

      let eligibilityVerdict: LocalClinicalMatchResult['matchedTrials'][number]['eligibilityVerdict'] =
        'ELIGIBLE_CANDIDATE';
      if (!ageOk || biomarkerExcluded) eligibilityVerdict = 'AGE_INELIGIBLE';
      else if (allergyConflict) eligibilityVerdict = 'CONTRAINDICATED_ALLERGY';
      else if (biomarkerHit) eligibilityVerdict = 'HIGH_MATCH';

      return {
        nct_id: study.nct_id,
        title: study.title,
        phases: study.phases,
        sponsor: study.sponsor,
        eligibilityVerdict,
        allergyConflictDetected: allergyConflict,
        biomarkerSignalMatched: biomarkerHit,
        locations: study.locations,
      };
    });

    const eligibleCount = matchedTrials.filter(
      (m) => m.eligibilityVerdict === 'HIGH_MATCH' || m.eligibilityVerdict === 'ELIGIBLE_CANDIDATE',
    ).length;
    const conflictCount = matchedTrials.filter((m) => m.allergyConflictDetected).length;

    return {
      evaluatedCount: studies.length,
      matchedTrials,
      handlesChecked: ['$sly:patient_biomarkers', '$sly:patient_age', '$sly:patient_allergies'],
      redactedSummary: `Evaluated ${studies.length} live recruiting trials locally inside browser sly_data vault: ${eligibleCount} eligible candidate(s), ${conflictCount} flagged for private allergy contraindication (zero PHI transmitted to remote peers or LLM).`,
    };
  }

  evaluateBudgetPredicate(proposedUsd: number): {
    compliant: boolean;
    handleChecked: string;
    marginTier: 'comfortable' | 'tight' | 'over_budget';
    redactedExplanation: string;
  } {
    const rawCap = Number(this.entries.get('user_budget_usd')?.value ?? '1800');
    const cap = Number.isFinite(rawCap) && rawCap > 0 ? rawCap : 1800;
    const compliant = proposedUsd <= cap;
    const ratio = proposedUsd / cap;
    const marginTier = !compliant ? 'over_budget' : ratio <= 0.85 ? 'comfortable' : 'tight';

    return {
      compliant,
      handleChecked: '$sly:user_budget_usd',
      marginTier,
      redactedExplanation: compliant
        ? `Proposed total ($${proposedUsd.toFixed(0)}) satisfies private $sly:user_budget_usd constraint (${marginTier} margin; exact cap withheld).`
        : `Proposed total ($${proposedUsd.toFixed(0)}) exceeds private $sly:user_budget_usd constraint (exact cap withheld).`,
    };
  }

  /**
   * Scrubs ALL sly_data secrets regardless of length (including short values like `patient_age = "58"`
   * and individual comma-separated biomarker/allergy tokens) before crossing any peer or LLM boundary.
   */
  scrubOutboundText(text: string): { scrubbed: string; redactedKeys: string[] } {
    let scrubbed = text;
    const redactedSet = new Set<string>();

    for (const entry of this.entries.values()) {
      const val = entry.value.trim();
      if (!val) continue;

      const escapedFull = val.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const fullPattern =
        val.length < 4 ? new RegExp(`\\b${escapedFull}\\b`, 'gi') : new RegExp(escapedFull, 'gi');
      if (fullPattern.test(scrubbed)) {
        fullPattern.lastIndex = 0;
        scrubbed = scrubbed.replace(fullPattern, `[REDACTED:${entry.handle}]`);
        redactedSet.add(entry.key);
      }

      // Also scrub individual comma-separated sub-tokens (e.g., "EGFR-L858R", "Carboplatin", "Sulfa")
      if (val.includes(',')) {
        for (const sub of val.split(',').map((s) => s.trim()).filter((s) => s.length >= 2)) {
          const escSub = sub.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const subPattern =
            sub.length < 4 ? new RegExp(`\\b${escSub}\\b`, 'gi') : new RegExp(escSub, 'gi');
          if (subPattern.test(scrubbed)) {
            subPattern.lastIndex = 0;
            scrubbed = scrubbed.replace(subPattern, `[REDACTED:${entry.handle}]`);
            redactedSet.add(entry.key);
          }
        }
      }
    }

    return { scrubbed, redactedKeys: Array.from(redactedSet) };
  }
}
