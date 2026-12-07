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
    eligibilityVerdict:
      | 'HIGH_MATCH'
      | 'ELIGIBLE_CANDIDATE'
      | 'CONTRAINDICATED_ALLERGY'
      | 'AGE_INELIGIBLE'
      | 'INSUFFICIENT_DATA';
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

      const hasStructuredCriteria = rawCriteria.trim().length >= 20;
      let eligibilityVerdict: LocalClinicalMatchResult['matchedTrials'][number]['eligibilityVerdict'] =
        hasStructuredCriteria ? 'ELIGIBLE_CANDIDATE' : 'INSUFFICIENT_DATA';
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

  private buildTokenRegex(token: string): RegExp {
    // Split on punctuation/operators/whitespace so "EGFR-L858R" also matches "EGFR L858R"
    // and "PD-L1>=50%" matches "PD-L1 50%" or "PD-L1 >= 50%", while whole-token boundaries
    // ensure "1800" NEVER corrupts "21800".
    const parts = token
      .trim()
      .split(/[\s\-_>=<:%/]+/)
      .filter(Boolean)
      .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (parts.length === 0) return /(?!)/;
    const body = parts.join('[\\s\\-_>=<:%/]+');
    const startsWord = /^[A-Za-z0-9]/.test(token.trim());
    const endsWord = /[A-Za-z0-9]$/.test(token.trim());
    const prefix = startsWord ? '(?<![A-Za-z0-9])' : '';
    const suffix = endsWord ? '(?![A-Za-z0-9])' : '';
    return new RegExp(`${prefix}${body}${suffix}`, 'gi');
  }

  /**
   * Scrubs ALL sly_data secrets with whole-token boundaries and punctuation normalization
   * (catches "EGFR L858R", "PD-L1 50%", and short values like "58", without mangling "21800").
   */
  scrubOutboundText(text: string): { scrubbed: string; redactedKeys: string[] } {
    let scrubbed = text;
    const redactedSet = new Set<string>();

    for (const entry of this.entries.values()) {
      const val = entry.value.trim();
      if (!val) continue;

      const candidates = val.includes(',')
        ? [val, ...val.split(',').map((s) => s.trim()).filter((s) => s.length >= 2)]
        : [val];

      for (const candidate of candidates) {
        const pattern = this.buildTokenRegex(candidate);
        if (pattern.test(scrubbed)) {
          pattern.lastIndex = 0;
          scrubbed = scrubbed.replace(pattern, `[REDACTED:${entry.handle}]`);
          redactedSet.add(entry.key);
        }
      }
    }

    return { scrubbed, redactedKeys: Array.from(redactedSet) };
  }

  /**
   * Structurally walks outbound RPC argument objects/arrays (never mutating JSON syntax!).
   * Scrubs string values using `scrubOutboundText` and numeric values ONLY when paired with
   * sensitive field names (so `{"gpu_hours": 58}` stays a valid number, never crashing JSON.parse).
   */
  scrubOutboundArgs(args: Record<string, unknown>): {
    safeArgs: Record<string, unknown>;
    redactedKeys: string[];
  } {
    const redactedSet = new Set<string>();
    const sensitiveNumericKeyRe = /(age|budget|salary|ssn|dob|patient|max_usd|cap_usd)/i;

    const walk = (value: unknown, keyHint?: string): unknown => {
      if (typeof value === 'string') {
        const res = this.scrubOutboundText(value);
        for (const k of res.redactedKeys) redactedSet.add(k);
        return res.scrubbed;
      }
      if (typeof value === 'number' && keyHint && sensitiveNumericKeyRe.test(keyHint)) {
        const strVal = String(value);
        for (const entry of this.entries.values()) {
          if (entry.value.trim() === strVal) {
            redactedSet.add(entry.key);
            return `[REDACTED:${entry.handle}]`;
          }
        }
        return value;
      }
      if (Array.isArray(value)) {
        return value.map((item) => walk(item, keyHint));
      }
      if (typeof value === 'object' && value !== null) {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
          out[k] = walk(v, k);
        }
        return out;
      }
      return value;
    };

    const safeArgs = walk(args) as Record<string, unknown>;
    return { safeArgs, redactedKeys: Array.from(redactedSet) };
  }
}
