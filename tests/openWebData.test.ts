import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  auditSpdxAndResidency,
  checkOpenFdaDrugSafetyLive,
  computeLiveRouteEmissions,
  haversineKm,
  optimizeMultiRegionCompute,
  searchClinicalTrialsLive,
} from '../src/workers/openWebData';

describe('Open-Web Scientific Computation & Live API Telemetry Engine', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('computes accurate WGS-84 Haversine great-circle distances for arbitrary global corridors', () => {
    // Tokyo (35.6762, 139.6503) <-> Kyoto (35.0116, 135.7681) ~ 362 km
    const tokyoKyoto = haversineKm(35.6762, 139.6503, 35.0116, 135.7681);
    expect(tokyoKyoto).toBeGreaterThan(355);
    expect(tokyoKyoto).toBeLessThan(375);

    // Paris (48.8566, 2.3522) <-> Lisbon (38.7223, -9.1393) ~ 1454 km
    const parisLisbon = haversineKm(48.8566, 2.3522, 38.7223, -9.1393);
    expect(parisLisbon).toBeGreaterThan(1440);
    expect(parisLisbon).toBeLessThan(1470);

    // Boston <-> Lisbon transatlantic ~ 5120 km
    const bostonLisbon = haversineKm(42.3601, -71.0589, 38.7223, -9.1393);
    expect(bostonLisbon).toBeGreaterThan(5050);
    expect(bostonLisbon).toBeLessThan(5200);
  });

  it('computes live geocoded route emissions for Tokyo -> Kyoto via mocked Open-Meteo CORS API', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('geocoding-api.open-meteo.com') && url.includes('Osaka')) {
        return new Response(
          JSON.stringify({
            results: [{ name: 'Osaka', country: 'Japan', country_code: 'JP', latitude: 34.6937, longitude: 135.5023 }],
          }),
          { status: 200 },
        );
      }
      if (url.includes('geocoding-api.open-meteo.com') && url.includes('Hiroshima')) {
        return new Response(
          JSON.stringify({
            results: [{ name: 'Hiroshima', country: 'Japan', country_code: 'JP', latitude: 34.3853, longitude: 132.4553 }],
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.open-meteo.com/v1/forecast')) {
        return new Response(
          JSON.stringify({ current: { temperature_2m: 18.5, wind_speed_10m: 14.2, cloud_cover: 20 } }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const res = await computeLiveRouteEmissions('Osaka', 'Hiroshima');
    expect(fetchSpy).toHaveBeenCalled();
    expect(res.route).toBe('Osaka (JP) → Hiroshima (JP)');
    expect(res.rail_viable).toBe(true);
    expect(res.recommended_mode).toBe('high-speed-rail');
    expect(res.great_circle_km).toBeGreaterThan(270);
    expect(res.great_circle_km).toBeLessThan(300);
    expect(res.selected_co2_kg).toBeLessThan(res.flight_baseline_co2_kg);
    expect(res.data_sources).toContain('open-meteo-geocoding-live');
    expect(res.data_sources).toContain('open-meteo-forecast-live');
  });

  it('selects SAF aviation automatically on transatlantic corridors where rail is impossible', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('name=Boston')) {
        return new Response(
          JSON.stringify({ results: [{ name: 'Boston', country: 'United States', latitude: 42.3601, longitude: -71.0589 }] }),
          { status: 200 },
        );
      }
      if (url.includes('name=Lisbon')) {
        return new Response(
          JSON.stringify({ results: [{ name: 'Lisbon', country: 'Portugal', latitude: 38.7223, longitude: -9.1393 }] }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ current: { temperature_2m: 19, wind_speed_10m: 14, cloud_cover: 20 } }), { status: 200 });
    });
    const res = await computeLiveRouteEmissions('Boston', 'Lisbon');
    expect(res.rail_viable).toBe(false);
    expect(res.recommended_mode).toBe('saf-aviation');
    expect(res.co2_saved_kg).toBeGreaterThan(100);
  });

  it('evaluates multi-region compute optimization and incorporates live UK National Grid API', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes('api.carbonintensity.org.uk')) {
        return new Response(
          JSON.stringify({ data: [{ intensity: { actual: 95, index: 'low' } }] }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ current: { temperature_2m: 11, wind_speed_10m: 22, cloud_cover: 15 } }),
        { status: 200 },
      );
    });

    const res = await optimizeMultiRegionCompute({
      gpuHours: 100,
      regionHint: 'UK-London',
      skuHint: 'MI300X',
    });

    expect(res.sku).toBe('MI300X-192GB');
    expect(res.region).toBe('UK-London');
    expect(res.grid_gco2_per_kwh).toBe(95);
    expect(res.multi_region_comparison).toHaveLength(5);
    expect(res.cleanest_region_alternative).toBe('EU-Nordic-Hydro');
    expect(res.energy_kwh).toBeGreaterThan(80);
  });

  it('scales compute energy & cost proportionally across different GPU SKUs and hours', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline-test'));
    const small = await optimizeMultiRegionCompute({ gpuHours: 50, regionHint: 'EU-Nordic-Hydro', skuHint: 'L40S' });
    const large = await optimizeMultiRegionCompute({ gpuHours: 200, regionHint: 'EU-Nordic-Hydro', skuHint: 'H100' });
    expect(large.total_compute_usd).toBeGreaterThan(small.total_compute_usd * 5);
    expect(large.energy_kwh).toBeGreaterThan(small.energy_kwh * 5);
  });

  it('audits SPDX open-source licenses accurately (OSI-approved vs Llama Community vs Proprietary)', () => {
    const apache = auditSpdxAndResidency({ jurisdiction: 'EU-GDPR', workload: 'LLM eval', license: 'Apache-2.0' });
    expect(apache.verdict).toBe('COMPLIANT');
    expect(apache.osi_approved).toBe(true);
    expect(apache.eu_ai_act_open_weight_eligible).toBe(true);

    const prop = auditSpdxAndResidency({ jurisdiction: 'EU-GDPR', workload: 'LLM eval', license: 'Proprietary' });
    expect(prop.verdict).toBe('REVIEW_REQUIRED');
    expect(prop.osi_approved).toBe(false);
  });

  it('parses live ClinicalTrials.gov API v2 recruiting studies with phi_transmitted=false', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          studies: [
            {
              protocolSection: {
                identificationModule: { nctId: 'NCT06123456', briefTitle: 'Phase 3 EGFR NSCLC Trial' },
                statusModule: { overallStatus: 'RECRUITING' },
                designModule: { phases: ['PHASE3'] },
                sponsorCollaboratorsModule: { leadSponsor: { name: 'Dana-Farber Cancer Institute' } },
                eligibilityModule: { minimumAge: '18 Years', eligibilityCriteria: 'EGFR-L858R positive' },
                contactsLocationsModule: { locations: [{ city: 'Boston', country: 'United States' }] },
              },
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const res = await searchClinicalTrialsLive({ condition: 'non-small cell lung cancer', pageSize: 3 });
    expect(res.data_source).toBe('clinicaltrials-gov-v2-live');
    expect(res.phi_transmitted).toBe(false);
    expect(res.studies[0].nct_id).toBe('NCT06123456');
    expect(res.studies[0].locations).toContain('Boston, United States');
  });

  it('parses live OpenFDA drug labeling boxed warnings and safety summaries', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          results: [
            {
              openfda: { brand_name: ['TAGRISSO'] },
              boxed_warning: ['No boxed warning'],
              warnings_and_cautions: ['Interstitial lung disease (ILD) and QTc prolongation monitoring required.'],
              contraindications: ['None.'],
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const res = await checkOpenFdaDrugSafetyLive('osimertinib');
    expect(res.data_source).toBe('openfda-label-live');
    expect(res.brand_names).toContain('TAGRISSO');
    expect(res.safety_summary).toContain('QTc');
  });

  it('honestly returns upstream_unavailable (zero fabricated clinical trials or FDA labels) when APIs are offline', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('offline'));
    const trials = await searchClinicalTrialsLive({ condition: 'melanoma' });
    expect(trials.data_source).toBe('upstream_unavailable');
    expect(trials.studies).toHaveLength(0);
    expect(trials.error).toBeTruthy();

    const fda = await checkOpenFdaDrugSafetyLive('osimertinib');
    expect(fda.data_source).toBe('upstream_unavailable');
    expect(fda.drug_name).toBe('osimertinib');
    expect(fda.error).toBeTruthy();
  });
});
