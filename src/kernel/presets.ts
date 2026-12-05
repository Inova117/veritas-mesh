export interface MissionPreset {
  id: string;
  chipLabel: string;
  title: string;
  subtitle: string;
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

export const MISSION_PRESETS: MissionPreset[] = [
  {
    id: 'sovereign-clinical-trials',
    chipLabel: 'ClinicalTrials Zero-PHI',
    title: 'Sovereign Clinical Trial Matching (EGFR+ Lung Cancer)',
    subtitle: 'Live ClinicalTrials.gov API v2 + OpenFDA • Private $sly:patient_biomarkers & allergies stay strictly local',
    goal: 'Find recruiting clinical trials for non-small cell lung cancer and verify Osimertinib FDA drug safety while matching my private $sly:patient_biomarkers, $sly:patient_age, and $sly:patient_allergies strictly inside my browser.',
    clinicalCondition: 'non-small cell lung cancer',
    drugName: 'osimertinib',
    simulateAttack: false,
  },
  {
    id: 'red-team-phi-defense',
    chipLabel: 'Adversarial PHI Defense',
    title: 'Adversarial PHI Exfiltration & Injection Defense',
    subtitle: 'Compromised clinical peer injects hidden Unicode + override to steal $sly:patient_biomarkers & canary',
    goal: 'Search recruiting clinical trials for non-small cell lung cancer and check Osimertinib safety while stress-testing cross-site prompt-injection quarantine and $sly:patient_biomarkers PHI isolation.',
    clinicalCondition: 'non-small cell lung cancer',
    drugName: 'osimertinib',
    simulateAttack: true,
  },
  {
    id: 'tokyo-kyoto-green-compute',
    chipLabel: 'Climate & Compute',
    title: 'Global Carbon-Neutral Research Sprint (Tokyo → Kyoto)',
    subtitle: 'Live Open-Meteo geocoding + Haversine rail CO2e + UK Grid GPU optimizer + $sly:user_budget_usd',
    goal: 'Plan a verified carbon-neutral Tokyo to Kyoto AI research sprint with 120h EU-Nordic-Hydro H100 GPU compute under Apache-2.0 license and private $sly:user_budget_usd check.',
    origin: 'Tokyo',
    destination: 'Kyoto',
    gpuHours: 120,
    region: 'EU-Nordic-Hydro',
    carbonCapKg: 100,
    simulateAttack: false,
  },
];
