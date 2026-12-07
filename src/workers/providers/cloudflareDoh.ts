import { BoundedLruMap } from '../../kernel/boundedCache';
import { fetchJsonWithTimeout } from './fetchUtil';

export interface DohResolutionResult {
  domain: string;
  dnsStatus: number;
  dnssecValidated: boolean;
  hasRecords: boolean;
  records: string[];
  latencyMs: number;
  source: 'cloudflare-doh-live' | 'doh-unreachable';
  sourceUrl: string;
}

const dohCache = new BoundedLruMap<string, DohResolutionResult>(128);

export function clearDohCache(): void {
  dohCache.clear();
}

/**
 * Resolve did:web domain over live Cloudflare DNS-over-HTTPS (CORS JSON, zero key).
 */
export async function resolveDomainOverDoh(domain: string): Promise<DohResolutionResult> {
  const cleanDomain = domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  const cached = dohCache.get(cleanDomain);
  if (cached) return cached;

  const started = performance.now();
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(cleanDomain)}&type=TXT`;
  try {
    const data = await fetchJsonWithTimeout<{
      Status?: number;
      AD?: boolean;
      Answer?: Array<{ data?: string; name?: string }>;
    }>(url, { Accept: 'application/dns-json' });

    const records = (data.Answer ?? []).map((a) => String(a.data ?? '')).filter(Boolean);
    const result: DohResolutionResult = {
      domain: cleanDomain,
      dnsStatus: Number(data.Status ?? 0),
      dnssecValidated: Boolean(data.AD),
      hasRecords: records.length > 0 || data.Status === 0,
      records: records.slice(0, 5),
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      source: 'cloudflare-doh-live',
      sourceUrl: url,
    };
    dohCache.set(cleanDomain, result);
    return result;
  } catch {
    return {
      domain: cleanDomain,
      dnsStatus: -1,
      dnssecValidated: false,
      hasRecords: false,
      records: [],
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      source: 'doh-unreachable',
      sourceUrl: url,
    };
  }
}
