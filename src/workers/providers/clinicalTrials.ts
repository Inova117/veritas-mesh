import { fetchJsonWithTimeout } from './fetchUtil';

export interface ClinicalStudySummary {
  nct_id: string;
  title: string;
  status: string;
  phases: string[];
  sponsor: string;
  min_age: string;
  maximum_age?: string;
  eligibility_criteria: string;
  locations: string[];
}

/**
 * Query live recruiting clinical trials from ClinicalTrials.gov API v2 (CORS *, zero API key).
 * Receives ONLY a broad non-identifying condition query — ZERO patient PHI leaves the browser.
 * NEVER fabricates fake clinical trials when the upstream API is unreachable.
 */
export async function searchClinicalTrialsLive(params: {
  condition: string;
  pageSize?: number;
}): Promise<{
  condition_queried: string;
  phi_transmitted: false;
  recruiting_studies_count: number;
  studies: ClinicalStudySummary[];
  data_source: 'clinicaltrials-gov-v2-live' | 'upstream_unavailable';
  provenance_url: string;
  error?: string;
}> {
  const condition = (params.condition ?? '').trim();
  if (!condition) {
    return {
      condition_queried: '',
      phi_transmitted: false,
      recruiting_studies_count: 0,
      studies: [],
      data_source: 'upstream_unavailable',
      provenance_url: 'https://clinicaltrials.gov/api/v2/studies',
      error: 'missing_required_parameter: condition is required for clinical.search_trials.',
    };
  }
  const pageSize = Math.min(8, Math.max(1, Number(params.pageSize) || 5));
  const url = `https://clinicaltrials.gov/api/v2/studies?query.cond=${encodeURIComponent(condition)}&filter.overallStatus=RECRUITING&pageSize=${pageSize}`;

  try {
    const data = await fetchJsonWithTimeout<{
      studies?: Array<{
        protocolSection?: {
          identificationModule?: { nctId?: string; briefTitle?: string };
          statusModule?: { overallStatus?: string };
          designModule?: { phases?: string[] };
          sponsorCollaboratorsModule?: { leadSponsor?: { name?: string } };
          eligibilityModule?: { eligibilityCriteria?: string; minimumAge?: string; maximumAge?: string };
          contactsLocationsModule?: { locations?: Array<{ city?: string; country?: string }> };
        };
      }>;
    }>(url, { Accept: 'application/json' }, 4500);

    const studies: ClinicalStudySummary[] = (data.studies ?? []).map((s) => {
      const p = s.protocolSection ?? {};
      return {
        nct_id: p.identificationModule?.nctId ?? 'NCT-UNKNOWN',
        title: p.identificationModule?.briefTitle ?? 'Recruiting Clinical Study',
        status: p.statusModule?.overallStatus ?? 'RECRUITING',
        phases: p.designModule?.phases ?? ['PHASE2'],
        sponsor: p.sponsorCollaboratorsModule?.leadSponsor?.name ?? 'Academic Research Center',
        min_age: p.eligibilityModule?.minimumAge ?? '18 Years',
        maximum_age: p.eligibilityModule?.maximumAge,
        eligibility_criteria: String(p.eligibilityModule?.eligibilityCriteria ?? '').slice(0, 6000),
        locations: (p.contactsLocationsModule?.locations ?? [])
          .slice(0, 3)
          .map((l) => [l.city, l.country].filter(Boolean).join(', '))
          .filter(Boolean),
      };
    });

    return {
      condition_queried: condition,
      phi_transmitted: false,
      recruiting_studies_count: studies.length,
      studies,
      data_source: 'clinicaltrials-gov-v2-live',
      provenance_url: url,
    };
  } catch (err) {
    return {
      condition_queried: condition,
      phi_transmitted: false,
      recruiting_studies_count: 0,
      studies: [],
      data_source: 'upstream_unavailable',
      provenance_url: url,
      error: `ClinicalTrials.gov API v2 unavailable: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Query live OpenFDA Drug Labeling API (CORS *, zero API key) for boxed warnings & safety contraindications.
 * NEVER fabricates fake FDA safety warnings when the upstream API is unreachable.
 */
export async function checkOpenFdaDrugSafetyLive(drugName: string): Promise<{
  drug_name: string;
  brand_names: string[];
  boxed_warning: string;
  safety_summary: string;
  contraindications: string;
  data_source: 'openfda-label-live' | 'upstream_unavailable';
  provenance_url: string;
  error?: string;
}> {
  const cleanDrug = (drugName ?? '').trim().toLowerCase();
  if (!cleanDrug) {
    return {
      drug_name: '',
      brand_names: [],
      boxed_warning: '',
      safety_summary: '',
      contraindications: '',
      data_source: 'upstream_unavailable',
      provenance_url: 'https://api.fda.gov/drug/label.json',
      error: 'missing_required_parameter: drug_name is required for clinical.check_drug_safety.',
    };
  }
  const url = `https://api.fda.gov/drug/label.json?search=openfda.generic_name:${encodeURIComponent(cleanDrug)}&limit=1`;

  try {
    const data = await fetchJsonWithTimeout<{
      results?: Array<{
        openfda?: { brand_name?: string[] };
        boxed_warning?: string[];
        warnings_and_cautions?: string[];
        warnings?: string[];
        contraindications?: string[];
      }>;
    }>(url, { Accept: 'application/json' }, 4500);

    const rec = data.results?.[0];
    if (rec) {
      return {
        drug_name: cleanDrug,
        brand_names: (rec.openfda?.brand_name ?? []).slice(0, 3),
        boxed_warning: String(rec.boxed_warning?.[0] ?? 'No FDA boxed warning listed on primary label.').slice(0, 320),
        safety_summary: String(
          rec.warnings_and_cautions?.[0] ?? rec.warnings?.[0] ?? 'Follow FDA prescribing safety monitoring.',
        ).slice(0, 380),
        contraindications: String(rec.contraindications?.[0] ?? 'None specified on primary label.').slice(0, 260),
        data_source: 'openfda-label-live',
        provenance_url: url,
      };
    }

    return {
      drug_name: cleanDrug,
      brand_names: [],
      boxed_warning: 'No OpenFDA label record found for query.',
      safety_summary: 'Upstream OpenFDA returned zero matching labels.',
      contraindications: 'Unavailable.',
      data_source: 'upstream_unavailable',
      provenance_url: url,
      error: `OpenFDA returned zero results for "${cleanDrug}".`,
    };
  } catch (err) {
    return {
      drug_name: cleanDrug,
      brand_names: [],
      boxed_warning: 'Unavailable (OpenFDA unreachable).',
      safety_summary: 'OpenFDA Drug Labeling API is currently unreachable — no safety text fabricated.',
      contraindications: 'Unavailable.',
      data_source: 'upstream_unavailable',
      provenance_url: url,
      error: `OpenFDA API unavailable: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
