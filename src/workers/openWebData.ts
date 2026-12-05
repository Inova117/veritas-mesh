export {
  checkOpenFdaDrugSafetyLive,
  searchClinicalTrialsLive,
  type ClinicalStudySummary,
} from './providers/clinicalTrials';
export { resolveDomainOverDoh, type DohResolutionResult } from './providers/cloudflareDoh';
export {
  computeLiveRouteEmissions,
  fetchLiveWeather,
  geocodeCityLive,
  haversineKm,
  type GeoLocation,
  type LiveWeatherSnapshot,
} from './providers/openMeteo';
export {
  auditSpdxAndResidency,
  fetchUkCarbonIntensityLive,
  optimizeMultiRegionCompute,
} from './providers/carbonIntensity';
