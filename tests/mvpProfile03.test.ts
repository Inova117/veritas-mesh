import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseNeuroSanHoconToManifest } from '../src/kernel/hocon';
import { VeritasMeshRuntime } from '../src/kernel/meshRuntime';
import { validateWWAWMvpProfile03Manifest } from '../src/kernel/mvpProfile03';

const rootDir = resolve(__dirname, '..');

function loadPublicJson(relPath: string): unknown {
  return JSON.parse(readFileSync(resolve(rootDir, 'public', relPath), 'utf8'));
}

describe('Cognizant WWAW MVP Profile 0.3 (/agent-manifest.json) Conformance', () => {
  it('validates host /agent-manifest.json at 100% conformance', () => {
    const manifest = loadPublicJson('agent-manifest.json');
    const res = validateWWAWMvpProfile03Manifest(manifest);
    expect(res.conformant).toBe(true);
    expect(res.scorePct).toBe(100);
    expect(res.errors).toEqual([]);
    expect(res.checks).toHaveLength(7);
  });

  it('validates /links.json references all 3 federated peer networks', () => {
    const links = loadPublicJson('links.json') as {
      version: number;
      networks: { veritas_mesh: Record<string, string> };
    };
    expect(links.version).toBe(1);
    expect(Object.keys(links.networks.veritas_mesh)).toEqual([
      'nanda_registry',
      'clinical_trials',
      'climate_compute',
    ]);
  });

  it('validates resolved portable Neuro-SAN artifacts (/veritas_mesh.network.json & /veritas_mesh.hocon)', () => {
    const resolvedJson = loadPublicJson('veritas_mesh.network.json') as { tools: unknown[] };
    expect(Array.isArray(resolvedJson.tools)).toBe(true);
    expect(resolvedJson.tools.length).toBeGreaterThanOrEqual(4);

    const hoconText = readFileSync(resolve(rootDir, 'public/veritas_mesh.hocon'), 'utf8');
    const parsed = parseNeuroSanHoconToManifest(hoconText);
    expect(parsed.valid).toBe(true);
    expect(parsed.normalized?.security?.sly_data_keys).toContain('patient_biomarkers');
  });

  it('validates all 3 federated peer agent-manifest.json files exist and declare networks + peer_policy', () => {
    const peerManifests = [
      'federation/nanda-registry/agent-manifest.json',
      'federation/clinical-trials/agent-manifest.json',
      'federation/climate-compute/agent-manifest.json',
    ];
    for (const p of peerManifests) {
      const m = loadPublicJson(p) as Record<string, unknown>;
      expect(m.profile).toBe('wwaw-mvp-0.3');
      expect(Array.isArray(m.networks)).toBe(true);
      expect(typeof m.peer_policy).toBe('object');
    }
  });

  it('rejects non-conformant manifests missing peer_policy, llm_router, or networks', () => {
    const bad = validateWWAWMvpProfile03Manifest({ brand: 'Incomplete Site' });
    expect(bad.conformant).toBe(false);
    expect(bad.scorePct).toBe(0);
    expect(bad.errors.length).toBeGreaterThanOrEqual(5);
  });

  it('auto-detects Mozilla Otari US (otk_) and EU (otk_v1_eu_) router endpoints in BYOK', () => {
    const rt = new VeritasMeshRuntime({ forceInProcessWorkers: true });
    rt.setByokConfig({ apiKey: 'otk_live_demo_12345' });
    expect(rt.getSnapshot().byok.provider).toBe('mozilla-otari');
    expect(rt.getSnapshot().byok.baseUrl).toBe('https://api.otari.ai/api/v1');
    expect(rt.getSnapshot().byok.model).toBe('alibaba/qwen3.8-flash');

    rt.setByokConfig({ apiKey: 'otk_v1_eu_demo_67890' });
    expect(rt.getSnapshot().byok.provider).toBe('mozilla-otari');
    expect(rt.getSnapshot().byok.baseUrl).toBe('https://eu.api.otari.ai/api/v1');
    rt.destroy();
  });

  it('rejects non-object manifest root cleanly', () => {
    const res = validateWWAWMvpProfile03Manifest(null);
    expect(res.conformant).toBe(false);
    expect(res.scorePct).toBe(0);
  });
});
