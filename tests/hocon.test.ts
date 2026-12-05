import { describe, expect, it } from 'vitest';
import {
  exportManifestToNeuroSanHocon,
  parseNeuroSanHoconToManifest,
  SAMPLE_NEURO_SAN_HOCON,
} from '../src/kernel/hocon';

describe('Cognizant Neuro-SAN HOCON <-> OAW agent-network.json Bidirectional Converter', () => {
  it('parses the sample Neuro-SAN HOCON with comments, triple-quoted strings, and sly_data allowances', () => {
    const res = parseNeuroSanHoconToManifest(SAMPLE_NEURO_SAN_HOCON);
    expect(res.valid).toBe(true);
    expect(res.compatibilityMode).toBe('neuro-san-hocon');
    expect(res.normalized?.network_id).toBe('open-science-peer-reviewer');
    expect(res.normalized?.agents).toHaveLength(2);
    expect(res.normalized?.agents[0].role).toBe('frontman');
    expect(res.normalized?.agents[0].delegates_to).toContain('license_auditor');
    expect(res.normalized?.security?.sly_data_keys).toContain('org_jurisdiction');
  });

  it('supports // inline comments, unquoted keys, and nested function.parameters schemas', () => {
    const hocon = `
      // Neuro-SAN network header
      {
        metadata {
          network_id = "civic-procurement-net"
          name = "Civic Procurement Network"
          description = "Audits public vendor bids under open standards."
        }
        tools = [
          {
            name = "bid_coordinator"
            endpoint_url = "https://api.example.org/bids"
            function {
              description = "Evaluate vendor transparency scores"
              parameters {
                type = "object"
                required = ["vendor"]
              }
            }
            instructions = "Verify public procurement compliance."
          }
        ]
      }
    `;
    const res = parseNeuroSanHoconToManifest(hocon);
    expect(res.valid).toBe(true);
    expect(res.normalized?.agents[0].tools?.[0].endpoint_url).toBe('https://api.example.org/bids');
    expect(res.normalized?.agents[0].tools?.[0].input_schema.type).toBe('object');
  });

  it('round-trips OAW manifest -> Neuro-SAN HOCON -> OAW manifest without losing agents or sly_data', () => {
    const first = parseNeuroSanHoconToManifest(SAMPLE_NEURO_SAN_HOCON);
    expect(first.normalized).toBeDefined();

    const exportedHocon = exportManifestToNeuroSanHocon(first.normalized!);
    expect(exportedHocon).toContain('llm_config');
    expect(exportedHocon).toContain('reproducibility_frontman');
    expect(exportedHocon).toContain('org_jurisdiction = true');

    const reimported = parseNeuroSanHoconToManifest(exportedHocon);
    expect(reimported.valid).toBe(true);
    expect(reimported.normalized?.agents.map((a) => a.id)).toEqual(
      first.normalized!.agents.map((a) => a.id),
    );
    expect(reimported.normalized?.security?.sly_data_keys).toContain('org_jurisdiction');
  });

  it('rejects HOCON with empty or missing tools array', () => {
    const res = parseNeuroSanHoconToManifest('{ metadata { name = "Empty" } }');
    expect(res.valid).toBe(false);
    expect(res.errors[0]).toContain('tools');
  });

  it('rejects malformed HOCON syntax cleanly without throwing', () => {
    const res = parseNeuroSanHoconToManifest('{ tools = [ { name = "broken" ');
    expect(res.valid).toBe(false);
    expect(res.errors[0]).toContain('HOCON parse error');
  });

  it('derives a valid slug network_id automatically when metadata.network_id is omitted', () => {
    const hocon = `
      {
        name = "Mozilla Open Router Network"
        tools = [
          {
            name = "router_frontman"
            instructions = "Route prompts safely across open models."
          }
        ]
      }
    `;
    const res = parseNeuroSanHoconToManifest(hocon);
    expect(res.valid).toBe(true);
    expect(res.normalized?.network_id).toBe('mozilla-open-router-network');
  });
});
