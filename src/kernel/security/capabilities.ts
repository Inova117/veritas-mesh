import type { CapabilityGrant } from '../schema';
import { canonicalJson, signString, type NodeCryptoIdentity } from '../crypto';

export const DEFAULT_CAPABILITIES: Omit<CapabilityGrant, 'issuedAt' | 'signature'>[] = [
  {
    id: 'cap-nanda-resolve',
    peerId: 'nanda-registry',
    capability: 'nanda:resolve',
    description: 'Resolve live Cloudflare DoH did:web attestations & trust scores',
    granted: true,
    riskLevel: 'low',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-clinical-trials',
    peerId: 'clinical-trials',
    capability: 'clinical:search_trials',
    description: 'Search live ClinicalTrials.gov API v2 recruiting studies (broad query only, zero PHI)',
    granted: true,
    riskLevel: 'low',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-clinical-fda',
    peerId: 'clinical-trials',
    capability: 'clinical:check_drug_safety',
    description: 'Query live OpenFDA drug labeling API for boxed warnings & contraindications',
    granted: true,
    riskLevel: 'low',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-climate-route',
    peerId: 'climate-compute',
    capability: 'climate:estimate_route',
    description: 'Resolve global routes via Open-Meteo Geocoding + Haversine DEFRA CO2e',
    granted: true,
    riskLevel: 'low',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-climate-budget',
    peerId: 'climate-compute',
    capability: 'climate:verify_budget',
    description: 'Verify aggregate CO2e emissions against institutional carbon cap',
    granted: true,
    riskLevel: 'low',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-compute-quote',
    peerId: 'climate-compute',
    capability: 'compute:quote_gpu',
    description: 'Optimize multi-region sovereign GPU cluster cost & live grid carbon intensity',
    granted: true,
    riskLevel: 'medium',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-compute-policy',
    peerId: 'climate-compute',
    capability: 'compute:audit_policy',
    description: 'Audit SPDX open-source license and EEA/GDPR data-residency compliance',
    granted: true,
    riskLevel: 'medium',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-sly-clinical',
    peerId: 'veritas-mesh.hub',
    capability: 'sly_data:clinical_match',
    description: 'Evaluate private $sly:patient_biomarkers & allergies against trials strictly in-browser',
    granted: true,
    riskLevel: 'high',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-sly-budget',
    peerId: 'veritas-mesh.hub',
    capability: 'sly_data:budget_check',
    description: 'Evaluate private $sly:user_budget_usd predicate without revealing value',
    granted: true,
    riskLevel: 'high',
    maxCalls: 50,
    usedCalls: 0,
  },
  {
    id: 'cap-federation-external',
    peerId: 'veritas-mesh.hub',
    capability: 'federation:discover_external',
    description: 'Fetch external agent-manifest.json / agent-network.json over CORS',
    granted: true,
    riskLevel: 'medium',
    maxCalls: 50,
    usedCalls: 0,
  },
];

export class CapabilityManager {
  private grants: Map<string, CapabilityGrant> = new Map();

  constructor(initial: Omit<CapabilityGrant, 'issuedAt' | 'signature'>[] = DEFAULT_CAPABILITIES) {
    const now = new Date().toISOString();
    for (const g of initial) {
      this.grants.set(this.keyOf(g.peerId, g.capability), { ...g, issuedAt: now });
    }
  }

  private keyOf(peerId: string, capability: string): string {
    return `${peerId}::${capability}`;
  }

  async signAll(identity: NodeCryptoIdentity): Promise<void> {
    const entries = Array.from(this.grants.entries());
    const signed = await Promise.all(
      entries.map(async ([key, grant]) => {
        const sig = await signString(
          identity.privateKey,
          canonicalJson({
            peerId: grant.peerId,
            capability: grant.capability,
            granted: grant.granted,
            maxCalls: grant.maxCalls,
            issuedAt: grant.issuedAt,
          }),
        );
        return [key, { ...grant, signature: sig }] as const;
      }),
    );
    for (const [key, grant] of signed) this.grants.set(key, grant);
  }

  registerPeerCapabilities(peerId: string, capabilities: string[], defaultGranted = false): CapabilityGrant[] {
    const created: CapabilityGrant[] = [];
    const now = new Date().toISOString();
    for (const cap of capabilities) {
      const k = this.keyOf(peerId, cap);
      if (!this.grants.has(k)) {
        const grant: CapabilityGrant = {
          id: `cap-${peerId}-${cap.replace(/[^a-z0-9]/gi, '-')}`,
          peerId,
          capability: cap,
          description: `External peer capability "${cap}" on ${peerId}`,
          granted: defaultGranted,
          riskLevel: defaultGranted ? 'medium' : 'high',
          maxCalls: 25,
          usedCalls: 0,
          issuedAt: now,
        };
        this.grants.set(k, grant);
        created.push(grant);
      }
    }
    return created;
  }

  listAll(): CapabilityGrant[] {
    return Array.from(this.grants.values());
  }

  checkAndConsume(peerId: string, capability: string): { allowed: boolean; reason?: string; grant?: CapabilityGrant } {
    const k = this.keyOf(peerId, capability);
    const grant = this.grants.get(k);
    if (!grant) {
      return {
        allowed: false,
        reason: `DEFAULT_DENY: Capability "${capability}" is not declared/granted for peer "${peerId}".`,
      };
    }
    if (!grant.granted) {
      return {
        allowed: false,
        reason: `CAPABILITY_REVOKED: User revoked "${capability}" on peer "${peerId}".`,
        grant,
      };
    }
    if (grant.usedCalls >= grant.maxCalls) {
      return {
        allowed: false,
        reason: `CAPABILITY_QUOTA_EXCEEDED: "${capability}" reached maxCalls=${grant.maxCalls}.`,
        grant,
      };
    }
    grant.usedCalls += 1;
    this.grants.set(k, grant);
    return { allowed: true, grant };
  }

  setGranted(peerId: string, capability: string, granted: boolean): CapabilityGrant | undefined {
    const k = this.keyOf(peerId, capability);
    const grant = this.grants.get(k);
    if (!grant) return undefined;
    const updated = { ...grant, granted };
    this.grants.set(k, updated);
    return updated;
  }
}
