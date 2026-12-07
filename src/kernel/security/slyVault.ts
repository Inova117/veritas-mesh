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
      | 'BIOMARKER_INELIGIBLE'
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

    const parsedBiomarkers = biomarkersRaw
      .split(/[,;/]+/)
      .map((raw) => raw.trim())
      .filter((t) => t.length >= 2)
      .map((raw) => {
        const threshMatch = raw.match(/(>=|<=|>|<|≥|≤)\s*(\d{1,3})\s*%?/);
        const minPct = threshMatch && (threshMatch[1] === '>=' || threshMatch[1] === '>' || threshMatch[1] === '≥') ? Number(threshMatch[2]) : undefined;
        const cleaned = raw.replace(/(?:>=|<=|>|<|≥|≤)\s*\d+%?/g, '').trim().toLowerCase();
        // Only split allele suffix when it matches an actual mutation allele like L858R, T790M, V600E (NEVER split "pd-l1" into "l1"!)
        const alleleMatch = cleaned.match(/^([a-z0-9]+(?:-[a-z0-9]+)?)[\s-]+([a-z]\d{2,4}[a-z])$/i);
        const gene = alleleMatch ? alleleMatch[1] : cleaned;
        const allele = alleleMatch ? alleleMatch[2] : undefined;
        return { full: cleaned, gene, allele, minPct };
      });

    const allergyTokens = allergiesRaw
      .split(/[,;/]+/)
      .map((t) => t.trim().toLowerCase())
      .filter((t) => t.length >= 2);

    const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    const matchedTrials = studies.map((study) => {
      const rawCriteria = String(study.eligibility_criteria ?? '');
      const exclSplit = rawCriteria.split(/exclusion\s+criteria\s*:?/i);
      const inclusionText = `${study.title}\n${exclSplit[0] ?? ''}`.toLowerCase();
      const exclusionText = (exclSplit[1] ?? '').toLowerCase();

      // Structured numeric age-range parsing (minimumAge, maximumAge, "Age 18 to 50 years", "18-50 years")
      const rangeMatch = rawCriteria.match(/\b(?:age[ds]?|adults?)\s*(?:of\s+)?(\d{1,3})\s*(?:to|-|–|through)\s*(\d{1,3})\s*(?:years?|yrs?)?/i);
      const minAgeMatch = `${study.min_age} ${inclusionText}`.match(/(?:age\s*(?:>=|≥|at least|minimum)?\s*|^)(\d{1,3})\s*(?:years?|yrs?)/i);
      const structMaxMatch = String(study.maximum_age ?? '').match(/(\d{1,3})/);
      const textMaxMatch = rawCriteria.match(/(?:max(?:imum)?\s+age|age\s*(?:<=|≤|under|up to))\s*(\d{1,3})\s*(?:years?|yrs?)/i);
      const minAgeNum = rangeMatch ? Number(rangeMatch[1]) : minAgeMatch ? Number(minAgeMatch[1]) : 18;
      const maxAgeNum = structMaxMatch
        ? Number(structMaxMatch[1])
        : rangeMatch
          ? Number(rangeMatch[2])
          : textMaxMatch
            ? Number(textMaxMatch[1])
            : 120;
      const ageOk = Number.isFinite(patientAge) ? patientAge >= minAgeNum && patientAge <= maxAgeNum : true;

      // Check allergy contraindication in trial intervention/title/inclusion OR explicit exclusion
      const allergyConflict = allergyTokens.some((allergy) => {
        const re = new RegExp(`\\b${escapeRe(allergy)}\\b`, 'i');
        return re.test(inclusionText) || re.test(exclusionText);
      });

      // Detect ALL wild-type, negative, exclusion, exon-mismatch, and quantitative range-mismatch patterns!
      const biomarkerExcluded = parsedBiomarkers.some(({ full, gene, allele, minPct }) => {
        const genePat = gene.split(/[\s-]+/).map(escapeRe).join('[\\s\\-_]?');
        const fullPat = full.split(/[\s-]+/).map(escapeRe).join('[\\s\\-_]?');
        const negRe = new RegExp(
          `\\b(?:${genePat}\\s*[-/]?\\s*(?:wild[- ]?type|wt|negative|neg|not\\s+permitted|excluded)|wild[- ]?type\\s+${genePat}|(?:must\\s+not\\s+have|no(?:\\s+known)?|without|excluding(?:\\s+known)?)\\s+(?:an?\\s+)?${genePat}(?:\\s+mutation)?|${genePat}\\s+(?:mutation\\s+)?(?:is\\s+)?(?:not\\s+permitted|excluded))\\b`,
          'i',
        );
        if (negRe.test(inclusionText)) return true;
        if (allele) {
          const alleleEsc = escapeRe(allele);
          const alleleNegRe = new RegExp(
            `\\b(?:${alleleEsc}\\s*(?:not\\s+permitted|excluded|negative)|(?:without|excluding|no)\\s+${alleleEsc})\\b`,
            'i',
          );
          if (alleleNegRe.test(inclusionText)) return true;
          // L858R is Exon 21 -> incompatible with "Exon 19 only" / "Exon 19 deletion only"!
          if (allele === 'l858r' && /\bexon\s*19(?:\s+deletion|\s+del)?\s+only\b/i.test(inclusionText)) return true;
        }
        // Quantitative threshold range mismatch (e.g. patient PD-L1 >= 50% vs trial "PD-L1 TPS 1-49%" or "PD-L1 < 50%")
        if (minPct !== undefined) {
          const rangeCapRe = new RegExp(`${genePat}[^\\n.;]{0,24}?(?:(?:\\d{1,3})\\s*(?:-|–|to)\\s*(\\d{1,3})|<\\s*(\\d{1,3}))\\s*%`, 'i');
          const m = inclusionText.match(rangeCapRe);
          const upperBound = m ? Number(m[1] ?? m[2]) : undefined;
          if (upperBound !== undefined && upperBound < minPct) return true;
        }
        if (exclusionText.length > 0) {
          if (new RegExp(`\\b${fullPat}\\b`, 'i').test(exclusionText)) return true;
          if (allele && new RegExp(`\\b${escapeRe(allele)}\\b`, 'i').test(exclusionText)) return true;
          if (gene.length >= 3 && new RegExp(`\\b${genePat}\\b`, 'i').test(exclusionText)) return true;
        }
        return false;
      });

      // Positive match requires specific biomarker/allele OR explicit positive/mutation statement (NEVER bare gene/l1!)
      const biomarkerHit =
        !biomarkerExcluded &&
        parsedBiomarkers.some(({ full, gene, allele }) => {
          const fullPattern = full.split(/[\s-]+/).map(escapeRe).join('[\\s\\-_]+');
          if (allele && new RegExp(`\\b${fullPattern}\\b`, 'i').test(inclusionText)) return true;
          if (allele && new RegExp(`\\b${escapeRe(allele)}\\b`, 'i').test(inclusionText)) return true;
          const genePat = gene.split(/[\s-]+/).map(escapeRe).join('[\\s\\-_]?');
          if (
            gene.length >= 3 &&
            new RegExp(`\\b${genePat}\\s*(?:[- ]?(?:positive|mutated|mutation|sensitizing|>=\\s*\\d+%|≥\\s*\\d+%|\\+))`, 'i').test(
              inclusionText,
            )
          ) {
            return true;
          }
          return false;
        });

      // Honest default: INSUFFICIENT_DATA when criteria lack a confirmed positive match for patient's profile
      let eligibilityVerdict: LocalClinicalMatchResult['matchedTrials'][number]['eligibilityVerdict'] =
        'INSUFFICIENT_DATA';
      if (!ageOk) eligibilityVerdict = 'AGE_INELIGIBLE';
      else if (biomarkerExcluded) eligibilityVerdict = 'BIOMARKER_INELIGIBLE';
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

    const eligibleCount = matchedTrials.filter((m) => m.eligibilityVerdict === 'HIGH_MATCH').length;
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
    const clean = token.normalize('NFKC').trim();
    // Currency/comma-formatted integer support (e.g. "1800" matches "$1,800", "1,800", "1800", NOT "21800")
    if (/^\d{4,}$/.test(clean)) {
      const withCommas = clean.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      const escPlain = clean.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const escComma = withCommas.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return new RegExp(`(?<![A-Za-z0-9])(?:\\$?\\s*(?:${escComma}|${escPlain})(?:\\.00)?)(?![A-Za-z0-9])`, 'gi');
    }
    // Single-word alphabetic secrets >= 6 chars (e.g. "Carboplatin"): also catch hyphenated splits like "Carbo-platin"
    if (/^[A-Za-z]{6,}$/.test(clean)) {
      const hyphenFlex = clean
        .split('')
        .map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('[-]?');
      return new RegExp(`(?<![A-Za-z0-9])${hyphenFlex}(?![A-Za-z0-9])`, 'gi');
    }
    const parts = clean
      .split(/[\s\-_>=<≥≤:%/]+/)
      .filter(Boolean)
      .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (parts.length === 0) return /(?!)/;
    const body = parts.join('[\\s\\-_>=<≥≤:%/]*');
    const startsWord = /^[A-Za-z0-9]/.test(clean);
    const endsWord = /[A-Za-z0-9]$/.test(clean);
    return new RegExp(`${startsWord ? '(?<![A-Za-z0-9])' : ''}${body}${endsWord ? '(?![A-Za-z0-9])' : ''}`, 'gi');
  }

  /**
   * Normalizes NFKC (catches full-width "ＥＧＦＲ-Ｌ８５８Ｒ"), strips zero-width/soft-hyphen/bidi chars,
   * catches hyphenated splits ("Carbo-platin"), currency ("$1,800"), and standalone alleles ("L858R").
   */
  scrubOutboundText(text: string): { scrubbed: string; redactedKeys: string[] } {
    let scrubbed = text
      .normalize('NFKC')
      .replace(/[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g, '');
    const redactedSet = new Set<string>();

    for (const entry of this.entries.values()) {
      const val = entry.value.trim();
      if (!val) continue;

      const rawSubs = val.includes(',')
        ? [val, ...val.split(',').map((s) => s.trim()).filter((s) => s.length >= 2)]
        : [val];

      // Also extract standalone mutation alleles (e.g., "L858R" from "EGFR-L858R")
      const alleles = rawSubs
        .flatMap((s) => s.split(/[\s\-_/]+/))
        .filter((tok) => /^[A-Z]\d{2,4}[A-Z]$/i.test(tok));

      for (const candidate of Array.from(new Set([...rawSubs, ...alleles]))) {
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
   * Scrubs strings via `scrubOutboundText`, sensitive numeric keys (e.g. `patient_age: 58`),
   * AND high-specificity numeric vault secrets (>= 4 digits, e.g. `1800`) regardless of key name!
   */
  scrubOutboundArgs(args: Record<string, unknown>): {
    safeArgs: Record<string, unknown>;
    redactedKeys: string[];
  } {
    const redactedSet = new Set<string>();
    const sensitiveNumericKeyRe = /(age|budget|salary|ssn|dob|patient|max_usd|cap_usd|limit|cost|price|amount)/i;

    const walk = (value: unknown, keyHint?: string): unknown => {
      if (typeof value === 'string') {
        const res = this.scrubOutboundText(value);
        for (const k of res.redactedKeys) redactedSet.add(k);
        return res.scrubbed;
      }
      if (typeof value === 'number') {
        const strVal = String(value);
        const keySensitive = Boolean(keyHint && sensitiveNumericKeyRe.test(keyHint));
        for (const entry of this.entries.values()) {
          const entryVal = entry.value.trim();
          if (entryVal === strVal && (keySensitive || entryVal.length >= 4)) {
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
