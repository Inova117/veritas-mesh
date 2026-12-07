import type { DiscoveredPeer, ExecutionPlan } from '../schema';

function cleanCityToken(raw: string): string {
  return raw
    .replace(
      /\b(a|an|the|my|our|audit|plan|compare|coordinate|check|verify|estimate|quote|book|travel|from|carbon-neutral|low-carbon|verified|zero-lock-in|research|sprint|trip|flight|train|rail)\b/gi,
      '',
    )
    .replace(/\s+/g, ' ')
    .trim();
}

const KNOWN_CONDITIONS: Array<[RegExp, string]> = [
  [/\b(non-small cell lung cancer|nsclc|lung cancer)\b/i, 'non-small cell lung cancer'],
  [/\b(triple[- ]negative breast cancer|breast cancer)\b/i, 'triple negative breast cancer'],
  [/\b(type\s*1\s*diabetes|diabetes)\b/i, 'type 1 diabetes'],
  [/\b(glioblastoma|brain tumor)\b/i, 'glioblastoma'],
  [/\bmelanoma\b/i, 'melanoma'],
  [/\balzheimer(?:'s)?(?:\s+disease)?\b/i, 'alzheimer disease'],
  [/\b(leukemia|aml|cll)\b/i, 'acute myeloid leukemia'],
  [/\bpancreatic cancer\b/i, 'pancreatic cancer'],
];

const KNOWN_DRUGS: Array<[RegExp, string]> = [
  [/\b(osimertinib|tagrisso)\b/i, 'osimertinib'],
  [/\b(pembrolizumab|keytruda)\b/i, 'pembrolizumab'],
  [/\b(olaparib|lynparza)\b/i, 'olaparib'],
  [/\bcarboplatin\b/i, 'carboplatin'],
  [/\bmetformin\b/i, 'metformin'],
  [/\b(nivolumab|opdivo)\b/i, 'nivolumab'],
  [/\btrastuzumab\b/i, 'trastuzumab'],
];

export function extractMissionEntities(goal: string, peers: DiscoveredPeer[]): ExecutionPlan['extractedEntities'] {
  let clinicalCondition: string | undefined;
  for (const [re, canonical] of KNOWN_CONDITIONS) {
    if (re.test(goal)) {
      clinicalCondition = canonical;
      break;
    }
  }
  // Only infer custom condition when explicit clinical trial phrasing is present (NEVER default on stray words like "patient")
  if (!clinicalCondition && /\b(clinical\s+trials?|recruiting\s+trials?)\b/i.test(goal)) {
    const forMatch = goal.match(
      /(?:trials?\s+(?:for|in)\s+)([a-zA-Z0-9\s-]{4,40}?)(?:\s+(?:and|with|while|using|under|,|\.)|$)/i,
    );
    if (forMatch?.[1]?.trim()) {
      clinicalCondition = forMatch[1].trim();
    }
  }

  // Only set drugName when an explicit drug is named (NEVER silently default to osimertinib/pembrolizumab!)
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

  let origin: string | undefined;
  let destination: string | undefined;
  const arrowMatch = goal.match(
    /([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)\s*(?:->|→)\s*([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)/,
  );
  if (arrowMatch) {
    origin = cleanCityToken(arrowMatch[1]);
    destination = cleanCityToken(arrowMatch[2]);
  } else {
    const toMatch = goal.match(
      /(?:from\s+)?([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)\s+to\s+([A-ZÀ-Ý][a-zà-ÿ]+(?:\s+[A-ZÀ-Ý][a-zà-ÿ]+)?)/,
    );
    if (toMatch) {
      origin = cleanCityToken(toMatch[1]);
      destination = cleanCityToken(toMatch[2]);
    }
  }

  // Require explicit compute/GPU context (NEVER match weather words like "cloud-free" or stray "license")
  const hasExplicitGpuContext = /\b(gpu|h100|a100|l40s|mi300x|compute\s+cluster|gpu\s+hours?|cloud\s+compute|cloud\s+gpu|inference\s+cluster)\b/i.test(
    goal,
  );
  const gpuMatch = goal.match(/\b(\d{1,4})\s*(?:h|hr|hrs|hours?)\b/i);
  const gpuHours =
    gpuMatch && (hasExplicitGpuContext || /\b(compute|gpu|cluster|h100|a100|l40s|mi300x)\b/i.test(goal))
      ? Number(gpuMatch[1])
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

  // NEVER silently default license to 'Apache-2.0'!
  const licMatch = goal.match(/\b(Apache-2\.0|MIT|MPL-2\.0|BSD-3-Clause|GPL-3\.0|Proprietary)\b/i);
  const license = licMatch ? licMatch[1] : undefined;
  const capMatch = goal.match(/(?:under|cap|limit|below)\s*(\d{2,4})\s*kg/i);
  const carbonCapKg = capMatch ? Number(capMatch[1]) : undefined;

  const builtinIds = new Set(['nanda-registry', 'clinical-trials', 'climate-compute']);
  const stopWords = new Set(['with', 'from', 'that', 'this', 'have', 'find', 'check', 'plan', 'book', 'make', 'into', 'over', 'using', 'under', 'while', 'about', 'want', 'need']);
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
