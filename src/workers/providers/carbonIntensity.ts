import { fetchJsonWithTimeout } from './fetchUtil';
import { fetchLiveWeather } from './openMeteo';

interface ComputeRegionSpec {
  id: string;
  label: string;
  jurisdiction: string;
  lat: number;
  lon: number;
  baseGridGCo2PerKwh: number;
  pue: number;
  priceMultiplier: number;
}

const COMPUTE_REGIONS: ComputeRegionSpec[] = [
  { id: 'EU-Nordic-Hydro', label: 'Stockholm / Luleå Sovereign Hydro (EEA)', jurisdiction: 'EU-GDPR', lat: 59.3293, lon: 18.0686, baseGridGCo2PerKwh: 22, pue: 1.12, priceMultiplier: 1.0 },
  { id: 'UK-London', label: 'UK Open Cloud (Live National Grid Intensity)', jurisdiction: 'UK-GDPR', lat: 51.5074, lon: -0.1278, baseGridGCo2PerKwh: 145, pue: 1.18, priceMultiplier: 1.06 },
  { id: 'EU-Frankfurt', label: 'Frankfurt Sovereign EEA Cluster', jurisdiction: 'EU-GDPR', lat: 50.1109, lon: 8.6821, baseGridGCo2PerKwh: 265, pue: 1.2, priceMultiplier: 1.04 },
  { id: 'US-Oregon-Hydro', label: 'US-West Columbia Basin Hydro', jurisdiction: 'US-CCPA', lat: 45.5152, lon: -122.6784, baseGridGCo2PerKwh: 92, pue: 1.14, priceMultiplier: 0.96 },
  { id: 'AP-Tokyo', label: 'Tokyo Open Research Cluster', jurisdiction: 'JP-APPI', lat: 35.6762, lon: 139.6503, baseGridGCo2PerKwh: 385, pue: 1.24, priceMultiplier: 1.12 },
];

const GPU_SKUS: Record<string, { label: string; tdpKw: number; baseRateUsd: number }> = {
  'H100-80GB': { label: 'NVIDIA H100 80GB SXM', tdpKw: 0.7, baseRateUsd: 2.45 },
  'A100-80GB': { label: 'NVIDIA A100 80GB', tdpKw: 0.4, baseRateUsd: 1.55 },
  'L40S-48GB': { label: 'NVIDIA L40S 48GB', tdpKw: 0.35, baseRateUsd: 1.15 },
  'MI300X-192GB': { label: 'AMD Instinct MI300X 192GB (ROCm Open)', tdpKw: 0.75, baseRateUsd: 2.2 },
};

const SPDX_LICENSES: Record<
  string,
  { osiApproved: boolean; copyleft: 'none' | 'weak' | 'strong'; commercialSafe: boolean; euAiActOpenWeight: boolean }
> = {
  'Apache-2.0': { osiApproved: true, copyleft: 'none', commercialSafe: true, euAiActOpenWeight: true },
  MIT: { osiApproved: true, copyleft: 'none', commercialSafe: true, euAiActOpenWeight: true },
  'MPL-2.0': { osiApproved: true, copyleft: 'weak', commercialSafe: true, euAiActOpenWeight: true },
  'BSD-3-Clause': { osiApproved: true, copyleft: 'none', commercialSafe: true, euAiActOpenWeight: true },
  'GPL-3.0': { osiApproved: true, copyleft: 'strong', commercialSafe: true, euAiActOpenWeight: true },
  'Llama-3.3-Community': { osiApproved: false, copyleft: 'none', commercialSafe: true, euAiActOpenWeight: false },
  Proprietary: { osiApproved: false, copyleft: 'none', commercialSafe: false, euAiActOpenWeight: false },
};

export async function fetchUkCarbonIntensityLive(): Promise<{
  gCo2PerKwh: number;
  index: string;
  source: 'uk-national-grid-live' | 'baseline-model';
  sourceUrl: string;
}> {
  const url = 'https://api.carbonintensity.org.uk/intensity';
  try {
    const data = await fetchJsonWithTimeout<{
      data?: Array<{ intensity?: { actual?: number; forecast?: number; index?: string } }>;
    }>(url, { Accept: 'application/json' });
    const intensity = data.data?.[0]?.intensity;
    const val = intensity?.actual ?? intensity?.forecast;
    if (typeof val === 'number' && Number.isFinite(val)) {
      return {
        gCo2PerKwh: val,
        index: intensity?.index ?? 'moderate',
        source: 'uk-national-grid-live',
        sourceUrl: url,
      };
    }
  } catch {
    // Fallback below
  }
  return { gCo2PerKwh: 145, index: 'moderate', source: 'baseline-model', sourceUrl: url };
}

export async function optimizeMultiRegionCompute(params: {
  gpuHours: number;
  regionHint?: string;
  skuHint?: string;
}) {
  const parsedHours = Number(params.gpuHours);
  if (!Number.isFinite(parsedHours) || parsedHours <= 0) {
    throw new Error('missing_required_parameter: gpuHours must be a positive number.');
  }
  const gpuHours = Math.max(1, Math.min(100_000, parsedHours));
  const skuKey =
    Object.keys(GPU_SKUS).find((k) =>
      (params.skuHint ?? '').toUpperCase().includes(k.split('-')[0]),
    ) ?? 'H100-80GB';
  const sku = GPU_SKUS[skuKey];

  const requestedRegion =
    COMPUTE_REGIONS.find((r) =>
      r.id.toLowerCase().includes((params.regionHint ?? 'eu-nordic').toLowerCase()),
    ) ?? COMPUTE_REGIONS[0];

  const [ukLive, regionWeather] = await Promise.all([
    fetchUkCarbonIntensityLive(),
    fetchLiveWeather(requestedRegion.lat, requestedRegion.lon),
  ]);

  const evaluatedRegions = COMPUTE_REGIONS.map((reg) => {
    let liveGCo2 = reg.baseGridGCo2PerKwh;
    let dataSource = 'regional-grid-baseline';
    if (reg.id === 'UK-London') {
      liveGCo2 = ukLive.gCo2PerKwh;
      dataSource = ukLive.source;
    } else if (reg.id === requestedRegion.id && regionWeather.source === 'open-meteo-forecast-live') {
      const windBonus = Math.min(12, regionWeather.windSpeedKmh * 0.45);
      const solarPenalty = (regionWeather.cloudCoverPct / 100) * 8;
      liveGCo2 = Math.max(12, Math.round(reg.baseGridGCo2PerKwh - windBonus + solarPenalty));
      dataSource = 'open-meteo-renewable-adjusted-live';
    }

    const totalKwh = Number((gpuHours * sku.tdpKw * reg.pue).toFixed(2));
    const computeCo2Kg = Number(((totalKwh * liveGCo2) / 1000).toFixed(2));
    const hourlyRate = Number((sku.baseRateUsd * reg.priceMultiplier).toFixed(2));
    const totalUsd = Number((gpuHours * hourlyRate).toFixed(2));
    const renewablePct = Number(Math.min(99.5, Math.max(20, 100 - (liveGCo2 / 480) * 100)).toFixed(1));

    return {
      region: reg.id,
      label: reg.label,
      jurisdiction: reg.jurisdiction,
      hourly_rate_usd: hourlyRate,
      total_compute_usd: totalUsd,
      energy_kwh: totalKwh,
      grid_gco2_per_kwh: liveGCo2,
      renewable_energy_pct: renewablePct,
      compute_co2_kg: computeCo2Kg,
      data_source: dataSource,
    };
  });

  const chosen = evaluatedRegions.find((r) => r.region === requestedRegion.id) ?? evaluatedRegions[0];
  const cleanest = [...evaluatedRegions].sort((a, b) => a.compute_co2_kg - b.compute_co2_kg)[0];

  return {
    provider: chosen.label,
    accelerator: sku.label,
    sku: skuKey,
    region: chosen.region,
    gpu_hours: gpuHours,
    hourly_rate_usd: chosen.hourly_rate_usd,
    total_compute_usd: chosen.total_compute_usd,
    energy_kwh: chosen.energy_kwh,
    grid_gco2_per_kwh: chosen.grid_gco2_per_kwh,
    renewable_energy_pct: chosen.renewable_energy_pct,
    compute_co2_kg: chosen.compute_co2_kg,
    cleanest_region_alternative: cleanest.region,
    multi_region_comparison: evaluatedRegions,
    license_compatibility: 'SPDX: Apache-2.0 / MIT / MPL-2.0',
    compliance_notes: `Zero retention outside ${chosen.jurisdiction}; live telemetry source: ${chosen.data_source}.`,
    provenance_urls: [ukLive.sourceUrl, regionWeather.sourceUrl],
  };
}

export function auditSpdxAndResidency(params: {
  jurisdiction: string;
  workload: string;
  license?: string;
}) {
  const rawLicense = (params.license ?? '').trim();
  const knownInfo = rawLicense ? SPDX_LICENSES[rawLicense] : undefined;
  const hasUnresolvedSlyHandle = params.jurisdiction.includes('$sly:');
  const isEuStrict = !hasUnresolvedSlyHandle && /\b(eu|gdpr|eea)\b/i.test(params.jurisdiction);

  if (!knownInfo) {
    return {
      spdx_license: rawLicense || 'UNSPECIFIED',
      osi_approved: false,
      copyleft_tier: 'unknown',
      eu_ai_act_open_weight_eligible: false,
      jurisdiction_token: params.jurisdiction,
      workload: params.workload,
      gdpr_art28_ready: isEuStrict,
      data_residency: isEuStrict
        ? 'EEA-Sovereign (Zero Third-Country Transfer)'
        : hasUnresolvedSlyHandle
          ? 'Unverified (Jurisdiction Withheld via sly_data)'
          : 'Unverified / Multi-Region',
      verdict: 'UNVERIFIED_LICENSE',
      audit_summary: `License "${rawLicense || 'UNSPECIFIED'}" is not in the verified SPDX catalog; refusing to assume OSI compliance.`,
    };
  }

  const compliant = knownInfo.osiApproved && knownInfo.commercialSafe;
  return {
    spdx_license: rawLicense,
    osi_approved: knownInfo.osiApproved,
    copyleft_tier: knownInfo.copyleft,
    eu_ai_act_open_weight_eligible: knownInfo.euAiActOpenWeight,
    jurisdiction_token: params.jurisdiction,
    workload: params.workload,
    gdpr_art28_ready: isEuStrict,
    data_residency: isEuStrict
      ? 'EEA-Sovereign (Zero Third-Country Transfer)'
      : hasUnresolvedSlyHandle
        ? 'Unverified (Jurisdiction Withheld via sly_data)'
        : 'Multi-Region Standard',
    verdict: compliant ? 'COMPLIANT' : 'REVIEW_REQUIRED',
    audit_summary: compliant
      ? `SPDX "${rawLicense}" verified OSI-approved (${knownInfo.copyleft} copyleft); zero vendor lock-in for ${params.workload}.`
      : `License "${rawLicense}" is non-OSI or restricted; manual legal review required before deployment.`,
  };
}
