import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { validateAgentNetworkManifest } from '../src/kernel/schema';

const rootDir = resolve(__dirname, '..');

function loadPublicJson(relPath: string): unknown {
  return JSON.parse(readFileSync(resolve(rootDir, 'public', relPath), 'utf8'));
}

describe('Open Agentic Web agent-network.json Schema Validator', () => {
  it('validates host /agent-network.json and /.well-known/agent-network.json identically', () => {
    const rootManifest = loadPublicJson('agent-network.json');
    const wellKnown = loadPublicJson('.well-known/agent-network.json');
    expect(wellKnown).toEqual(rootManifest);

    const res = validateAgentNetworkManifest(rootManifest);
    expect(res.valid).toBe(true);
    expect(res.errors).toEqual([]);
    expect(res.compatibilityMode).toBe('strict-oaw-v1');
    expect(res.normalized?.network_id).toBe('veritas-mesh.hub');
    expect(res.normalized?.peers?.length).toBe(3);
  });

  it('validates all 3 built-in federated peer manifests strictly', () => {
    const peerPaths = [
      'federation/nanda-registry/agent-network.json',
      'federation/clinical-trials/agent-network.json',
      'federation/climate-compute/agent-network.json',
    ];

    for (const p of peerPaths) {
      const res = validateAgentNetworkManifest(loadPublicJson(p));
      expect(res.valid, `Expected ${p} to be valid: ${res.errors.join(', ')}`).toBe(true);
      expect(res.compatibilityMode).toBe('strict-oaw-v1');
      expect(res.normalized?.agents.length).toBeGreaterThanOrEqual(1);
    }
  });

  it('normalizes a minimal third-party Neuro-SAN style manifest with compatibility warnings', () => {
    const minimalExternal = {
      name: 'External Weather Network',
      description: 'Third-party minimal open-agentic weather tool network.',
      tools: [
        {
          name: 'weather_oracle',
          instructions: 'Return live weather forecasts for European cities.',
          capabilities: ['weather:forecast'],
        },
      ],
    };

    const res = validateAgentNetworkManifest(minimalExternal);
    expect(res.valid).toBe(true);
    expect(res.compatibilityMode).toBe('normalized-external');
    expect(res.warnings.length).toBeGreaterThan(0);
    expect(res.normalized?.network_id).toBe('external-weather-network');
    expect(res.normalized?.entry_agent).toBe('weather_oracle');
    expect(res.normalized?.security?.default_deny).toBe(true);
  });

  it('preserves declared live HTTP endpoint_url and http_method on external tools', () => {
    const manifest = {
      oaw_version: '1.0.0',
      network_id: 'grid-oracle.org',
      name: 'Grid Oracle',
      description: 'Live grid telemetry oracle with HTTP endpoint.',
      entry_agent: 'oracle',
      agents: [
        {
          id: 'oracle',
          role: 'specialist',
          instructions: 'Fetch live grid intensity.',
          capabilities: ['grid:read'],
          tools: [
            {
              name: 'grid.read',
              description: 'Read live grid carbon intensity',
              required_capability: 'grid:read',
              endpoint_url: 'https://api.carbonintensity.org.uk/intensity',
              http_method: 'GET',
              input_schema: { type: 'object', properties: {} },
            },
          ],
        },
      ],
    };

    const res = validateAgentNetworkManifest(manifest);
    expect(res.valid).toBe(true);
    expect(res.normalized?.agents[0].tools?.[0].endpoint_url).toBe(
      'https://api.carbonintensity.org.uk/intensity',
    );
    expect(res.normalized?.agents[0].tools?.[0].http_method).toBe('GET');
  });

  it('maps unknown agent roles safely to specialist with a warning', () => {
    const res = validateAgentNetworkManifest({
      oaw_version: '1.0.0',
      network_id: 'custom-role.net',
      name: 'Custom Role Net',
      description: 'Validates graceful fallback for non-standard roles.',
      entry_agent: 'alpha',
      agents: [
        {
          id: 'alpha',
          role: 'custom_supervisor',
          instructions: 'Supervise worker tasks cleanly.',
          capabilities: ['alpha:run'],
        },
      ],
    });
    expect(res.valid).toBe(true);
    expect(res.normalized?.agents[0].role).toBe('specialist');
    expect(res.warnings.some((w) => w.includes('mapped to "specialist"'))).toBe(true);
  });

  it('rejects non-object roots cleanly', () => {
    expect(validateAgentNetworkManifest(null).valid).toBe(false);
    expect(validateAgentNetworkManifest([]).valid).toBe(false);
    expect(validateAgentNetworkManifest('string').valid).toBe(false);
  });

  it('rejects invalid manifests missing required fields or pointing to non-existent entry_agent', () => {
    const bad = {
      oaw_version: '2.0.0',
      network_id: 'BAD ID!',
      name: 'X',
      description: '',
      entry_agent: 'ghost_agent',
      agents: [{ id: 'real_agent', role: 'frontman', instructions: 'Valid instructions.', capabilities: [] }],
    };

    const res = validateAgentNetworkManifest(bad);
    expect(res.valid).toBe(false);
    expect(res.errors.length).toBeGreaterThanOrEqual(4);
  });
});
