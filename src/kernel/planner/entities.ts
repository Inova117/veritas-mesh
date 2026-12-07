import type { DiscoveredPeer, ExecutionPlan } from '../schema';

function cleanCityToken(raw: string): string {
  return raw
    .replace(
      /\b(a|an|the|my|our|audit|plan|compare|coordinate|check|verify|estimate|quote|book|travel|from|carbon-neutral|low-carbon|verified|zero-lock-in|research|sprint|trip|flight|train|rail|fly|commute)\b/gi,
      '',
    )
    .replace(/\s+/g, ' ')
    .trim();
}

// Specific subtypes ALWAYS come before general disease categories so we NEVER swap diseases!
const KNOWN_CONDITIONS: Array<[RegExp, string]> = [
  [/\b(non[- ]small[- ]cell lung cancer|nsclc)\b/i, 'non-small cell lung cancer'],
  [/\b(small[- ]cell lung cancer|sclc)\b/i, 'small cell lung cancer'],
  [/\blung cancer\b/i, 'non-small cell lung cancer'],
  [/\bher2[- ]?positive\s+breast\s+cancer\b/i, 'HER2-positive breast cancer'],
  [/\bher2[- ]?negative\s+breast\s+cancer\b/i, 'HER2-negative breast cancer'],
  [/\b(triple[- ]negative breast cancer|tnbc)\b/i, 'triple negative breast cancer'],
  [/\bbreast cancer\b/i, 'breast cancer'],
  [/\btype\s*2\s*diabetes\b/i, 'type 2 diabetes'],
  [/\btype\s*1\s*diabetes\b/i, 'type 1 diabetes'],
  [/\bdiabetes\b/i, 'diabetes'],
  [/\b(chronic myeloid leukemia|cml)\b/i, 'chronic myeloid leukemia'],
  [/\b(chronic lymphocytic leukemia|cll)\b/i, 'chronic lymphocytic leukemia'],
  [/\b(acute myeloid leukemia|aml)\b/i, 'acute myeloid leukemia'],
  [/\bleukemia\b/i, 'leukemia'],
  [/\bpediatric brain tumor\b/i, 'pediatric brain tumor'],
  [/\bglioblastoma\b/i, 'glioblastoma'],
  [/\bbrain tumor\b/i, 'brain tumor'],
  [/\bmelanoma\b/i, 'melanoma'],
  [/\balzheimer(?:'s)?(?:\s+disease)?\b/i, 'alzheimer disease'],
  [/\bpancreatic cancer\b/i, 'pancreatic cancer'],
];

const KNOWN_DRUGS: Array<[RegExp, string]> = [
  [/\b(osimertinib|tagrisso)\b/i, 'osimertinib'],
  [/\b(pembrolizumab|keytruda)\b/i, 'pembrolizumab'],
  [/\b(olaparib|lynparza)\b/i, 'olaparib'],
  [/\bcarboplatin\b/i, 'carboplatin'],
  [/\bmetformin\b/i, 'metformin'],
  [/\b(nivolumab|opdivo)\b/i, 'nivolumab'],
  [/\b(trastuzumab|herceptin)\b/i, 'trastuzumab'],
];

// Validates free-text clinical conditions so nonsense ("sourdough recipe") is NEVER sent to ClinicalTrials.gov
const MEDICAL_CONDITION_VOCAB_RE =
  /\b(cancer|carcinoma|sarcoma|lymphoma|leukemia|myeloma|melanoma|glioma|tumor|tumour|neoplasm|disease|syndrome|disorder|diabetes|asthma|arthritis|fibrosis|sclerosis|hepatitis|infection|anemia|epilepsy|parkinson|alzheimer|dementia|lupus|colitis|crohn|psoriasis|cardiomyopathy|heart\s+failure|renal|kidney|liver|pulmonary|neuropathy|depression|schizophrenia|autism|obesity|hypertension|stroke|sepsis|covid|hiv|aids|malaria|tuberculosis|migraine|osteoporosis|cirrhosis)\b|[a-z]{4,}(?:osis|itis|oma|pathy|emia)\b/i;

// Require genuine travel/transit context — NEVER match ML verbs like "Train a model from Scratch to Production"!
const TRAVEL_CONTEXT_RE =
  /\b(fly|flying|flight|by\s+train|take\s+a?\s*train|train\s+(?:ticket|route|trip|journey|from|to|vs)|high[- ]speed\s+rail|rail|route|trip|travel|commute|transit|co2|carbon|emissions|eco[- ]?transit|distance|itinerary|journey)\b/i;

const SOFTWARE_POLICY_CONTEXT_RE =
  /\b(spdx|open[- ]source|software|package|repo|repository|codebase|model\s+weights?|llm|workload|compute|gpu|cluster|cloud\s+compute|ai\s+act|data\s+residency|license\s+audit|audit\s+.*license)\b/i;

export function extractMissionEntities(goal: string, peers: DiscoveredPeer[]): ExecutionPlan['extractedEntities'] {
  let clinicalCondition: string | undefined;
  for (const [re, canonical] of KNOWN_CONDITIONS) {
    if (re.test(goal)) {
      clinicalCondition = canonical;
      break;
    }
  }
  if (!clinicalCondition && /\b(clinical\s+trials?|recruiting\s+trials?)\b/i.test(goal)) {
    const forMatch = goal.match(
      /(?:trials?\s+(?:for|in)\s+)([a-zA-Z0-9\s-]{4,40}?)(?:\s+(?:and|with|while|using|under|,|\.)|$)/i,
    );
    const candidate = forMatch?.[1]?.trim();
    if (candidate && MEDICAL_CONDITION_VOCAB_RE.test(candidate)) {
      clinicalCondition = candidate;
    }
  }

  let drugName: string | undefined;
  for (const [re, canonical] of KNOWN_DRUGS) {
    if (re.test(goal)) {
      drugName = canonical;
      break;
    }
  }
  if (!drugName && /\b(fda|drug\s+safety|boxed\s+warning)\b/i.test(goal)) {
    const drugForMatch = goal.match(
      /(?:safety\s+(?:of|for)\s+|check\s+|verify\s+)([a-zA-Z]{4,24})(?:\s+(?:fda|drug|safety|label))/i,
    );
    if (drugForMatch?.[1]) {
      drugName = drugForMatch[1].toLowerCase();
    }
  }

  // Require explicit arrow ("A -> B") OR genuine travel/route context ("from X to Y" + travel verb/noun)
  // NEVER match social phrases like "Introduce Alice to Bob" or "Send Mom to Paris"!
  let origin: string | undefined;
  let destination: string | undefined;
  const arrowMatch = goal.match(
    /([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)\s*(?:->|→)\s*([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)/,
  );
  if (arrowMatch) {
    origin = cleanCityToken(arrowMatch[1]);
    destination = cleanCityToken(arrowMatch[2]);
  } else if (TRAVEL_CONTEXT_RE.test(goal)) {
    const toMatch = goal.match(
      /(?:from\s+)?([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)\s+to\s+([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)/,
    );
    if (toMatch) {
      origin = cleanCityToken(toMatch[1]);
      destination = cleanCityToken(toMatch[2]);
    }
  }

  // Parse BOTH "200h H100" AND comma-formatted "1,200 GPU hours" cleanly!
  const hasExplicitGpuContext =
    /\b(gpu|h100|a100|l40s|mi300x|compute\s+cluster|gpu\s+hours?|cloud\s+compute|cloud\s+gpu|inference\s+cluster)\b/i.test(
      goal,
    );
  const gpuMatch = goal.match(
    /\b(\d{1,3}(?:,\d{3})+|\d{1,5})\s*(?:(?:gpu|h100|a100|l40s|mi300x|compute)\s+)?(?:h|hr|hrs|hours?)\b/i,
  );
  const gpuHours =
    gpuMatch && (hasExplicitGpuContext || /\b(compute|gpu|cluster|h100|a100|l40s|mi300x)\b/i.test(goal))
      ? Number(gpuMatch[1].replace(/,/g, ''))
      : undefined;

  const skuMatch = goal.match(/\b(H100|A100|L40S|MI300X)\b/i);
  const gpuSku = skuMatch ? skuMatch[1].toUpperCase() : undefined;

  let region: string | undefined;
  if (hasExplicitGpuContext || gpuHours !== undefined) {
    region = 'EU-Nordic-Hydro';
    if (/\b(uk|london|britain)\b/i.test(goal)) region = 'UK-London';
    else if (/\b(frankfurt|germany)\b/i.test(goal)) region = 'EU-Frankfurt';
    else if (/\b(oregon|us-west|usa|united states)\b/i.test(goal)) region = 'US-Oregon-Hydro';
    else if (/\b(tokyo|japan|asia)\b/i.test(goal)) region = 'AP-Tokyo';
  }

  // Only treat "MIT" / SPDX names as software licenses when software/license context is present
  // (NEVER match "MIT degree"!)
  let license: string | undefined;
  const strongLicMatch = goal.match(/\b(Apache-2\.0|MPL-2\.0|BSD-3-Clause|GPL-3\.0)\b/i);
  if (strongLicMatch) {
    license = strongLicMatch[1];
  } else if (/\b(MIT|Proprietary)\b/i.test(goal) && (/\blicense\b/i.test(goal) || SOFTWARE_POLICY_CONTEXT_RE.test(goal))) {
    const m = goal.match(/\b(MIT|Proprietary)\b/i);
    if (m) license = m[1];
  }

  const capMatch = goal.match(/(?:under|cap|limit|below)\s*(\d{2,4})\s*kg/i);
  const carbonCapKg = capMatch ? Number(capMatch[1]) : undefined;

  const builtinIds = new Set(['nanda-registry', 'clinical-trials', 'climate-compute']);
  const stopWords = new Set([
    'with', 'from', 'that', 'this', 'have', 'find', 'check', 'plan', 'book', 'make',
    'into', 'over', 'using', 'under', 'while', 'about', 'want', 'need', 'for', 'the',
  ]);
  const goalTokens = new Set(
    goal
      .toLowerCase()
      .split(/[^a-z0-9_-]+/)
      .filter((t) => t.length >= 3 && !stopWords.has(t)),
  );

  const externalPeersMatched: string[] = [];
  for (const peer of peers) {
    if (builtinIds.has(peer.peerId)) continue;
    const peerCorpus = `${peer.peerId} ${peer.name} ${peer.manifest.description} ${peer.manifest.agents
      .flatMap((a) => [a.id, a.instructions, ...(a.tools ?? []).map((t) => `${t.name} ${t.description}`)])
      .join(' ')}`.toLowerCase();

    const hits = Array.from(goalTokens).filter((tok) => peerCorpus.includes(tok));
    if (hits.length >= 1) {
      externalPeersMatched.push(peer.peerId);
    }
  }

  return {
    clinicalCondition,
    drugName,
    origin,
    destination,
    gpuHours,
    gpuSku,
    region,
    license,
    carbonCapKg,
    externalPeersMatched,
  };
}
