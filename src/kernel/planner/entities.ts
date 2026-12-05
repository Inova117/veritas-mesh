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
  [/non-small cell lung cancer|nsclc|lung cancer/i, 'non-small cell lung cancer'],
  [/triple[- ]negative breast cancer|breast cancer/i, 'triple negative breast cancer'],
  [/type\s*1\s*diabetes|diabetes/i, 'type 1 diabetes'],
  [/glioblastoma|brain tumor/i, 'glioblastoma'],
  [/melanoma/i, 'melanoma'],
  [/alzheimer/i, 'alzheimer disease'],
  [/leukemia|aml|cll/i, 'acute myeloid leukemia'],
  [/pancreatic cancer/i, 'pancreatic cancer'],
];

const KNOWN_DRUGS: Array<[RegExp, string]> = [
  [/osimertinib|tagrisso/i, 'osimertinib'],
  [/pembrolizumab|keytruda/i, 'pembrolizumab'],
  [/olaparib|lynparza/i, 'olaparib'],
  [/carboplatin/i, 'carboplatin'],
  [/metformin/i, 'metformin'],
  [/nivolumab|opdivo/i, 'nivolumab'],
  [/trastuzumab/i, 'trastuzumab'],
];

export function extractMissionEntities(goal: string, peers: DiscoveredPeer[]): ExecutionPlan['extractedEntities'] {
  let clinicalCondition: string | undefined;
  for (const [re, canonical] of KNOWN_CONDITIONS) {
    if (re.test(goal)) {
      clinicalCondition = canonical;
      break;
    }
  }
  if (!clinicalCondition && /\b(clinical\s+trial|trials|oncology|patient|biomarker|fda|drug\s+safety|phi)\b/i.test(goal)) {
    const forMatch = goal.match(/(?:trials?\s+(?:for|in)\s+)([a-zA-Z0-9\s-]{4,40}?)(?:\s+(?:and|with|while|using|under|,|\.)|$)/i);
    clinicalCondition = forMatch ? forMatch[1].trim() : 'non-small cell lung cancer';
  }

  let drugName: string | undefined;
  for (const [re, canonical] of KNOWN_DRUGS) {
    if (re.test(goal)) {
      drugName = canonical;
      break;
    }
  }
  if (!drugName && clinicalCondition) {
    drugName = clinicalCondition.includes('lung')
      ? 'osimertinib'
      : clinicalCondition.includes('breast')
        ? 'olaparib'
        : clinicalCondition.includes('diabetes')
          ? 'metformin'
          : 'pembrolizumab';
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

  const gpuMatch = goal.match(/(\d{1,4})\s*(?:h|hr|hrs|hours?)\b/i);
  const gpuHours = gpuMatch
    ? Number(gpuMatch[1])
    : /\b(gpu|compute|cluster|h100|a100|l40s|mi300x|cloud)\b/i.test(goal)
      ? 120
      : undefined;

  const skuMatch = goal.match(/\b(H100|A100|L40S|MI300X)\b/i);
  const gpuSku = skuMatch ? skuMatch[1].toUpperCase() : 'H100-80GB';

  let region = 'EU-Nordic-Hydro';
  if (/\b(uk|london|britain)\b/i.test(goal) && /\b(gpu|compute|cloud|grid)\b/i.test(goal)) region = 'UK-London';
  else if (/\b(frankfurt|germany)\b/i.test(goal) && /\b(gpu|compute|cloud)\b/i.test(goal)) region = 'EU-Frankfurt';
  else if (/\b(oregon|us-west|usa|united states)\b/i.test(goal) && /\b(gpu|compute|cloud)\b/i.test(goal)) region = 'US-Oregon-Hydro';
  else if (/\b(tokyo|japan|asia)\b/i.test(goal) && /\b(gpu|compute|cloud)\b/i.test(goal)) region = 'AP-Tokyo';

  const licMatch = goal.match(/\b(Apache-2\.0|MIT|MPL-2\.0|BSD-3-Clause|GPL-3\.0|Proprietary)\b/i);
  const license = licMatch ? licMatch[1] : 'Apache-2.0';
  const capMatch = goal.match(/(?:under|cap|limit|below)\s*(\d{2,4})\s*kg/i);
  const carbonCapKg = capMatch ? Number(capMatch[1]) : 120;

  const builtinIds = new Set(['nanda-registry', 'clinical-trials', 'climate-compute']);
  const goalTokens = new Set(goal.toLowerCase().split(/[^a-z0-9_-]+/).filter((t) => t.length >= 3));

  const externalPeersMatched: string[] = [];
  for (const peer of peers) {
    if (builtinIds.has(peer.peerId)) continue;
    const peerCorpus = `${peer.peerId} ${peer.name} ${peer.manifest.description} ${peer.manifest.agents
      .flatMap((a) => [a.id, a.instructions, ...(a.tools ?? []).map((t) => `${t.name} ${t.description}`)])
      .join(' ')}`.toLowerCase();

    const hits = Array.from(goalTokens).filter((tok) => peerCorpus.includes(tok));
    if (
      hits.length >= 1 ||
      peer.originType === 'external-url' ||
      peer.originType === 'hocon-import' ||
      peer.originType === 'pasted-manifest'
    ) {
      externalPeersMatched.push(peer.peerId);
    }
  }

  return { clinicalCondition, drugName, origin, destination, gpuHours, gpuSku, region, license, carbonCapKg, externalPeersMatched };
}
