import { describe, expect, it } from 'vitest';
import { auditExternalWwawOrigin } from '../src/kernel/wwawConformance';

describe('WWAW MVP Profile 0.3 Live Conformance Auditor', () => {
  it('returns 10/10 PASS scorecard for a fully conformant cross-origin WWAW MVP 0.3 peer', async () => {
    const headers = {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cross-Origin-Resource-Policy': 'cross-origin',
    };

    const mockFetch = (async (url: string | URL) => {
      const s = String(url);
      if (s.endsWith('/agent-manifest.json')) {
        return new Response(
          JSON.stringify({
            profile: 'wwaw-mvp-0.3',
            brand: 'Clinical Trials & FDA',
            networks: [
              {
                name: 'clinical_trials',
                front_man: 'trial_scout',
                resolved_definition_url: './agent-network.json',
                description: 'Live ClinicalTrials.gov v2 & OpenFDA safety peer.',
              },
            ],
            peer_policy: { mode: 'closed', default_deny: true },
          }),
          { status: 200, headers },
        );
      }
      if (s.endsWith('/agent-network.json')) {
        return new Response(
          JSON.stringify({
            oaw_version: '1.0.0',
            network_id: 'clinical-trials.openagenticweb.org',
            name: 'Clinical Trials & FDA',
            description: 'Sovereign biomedical peer',
            entry_agent: 'trial_scout',
            agents: [
              {
                id: 'trial_scout',
                role: 'specialist',
                instructions: 'Search recruiting trials.',
                capabilities: ['clinical:search_trials'],
                tools: [
                  {
                    name: 'clinical.search_trials',
                    description: 'Search ClinicalTrials.gov v2',
                    required_capability: 'clinical:search_trials',
                    input_schema: { type: 'object', properties: {} },
                  },
                ],
              },
            ],
          }),
          { status: 200, headers },
        );
      }
      if (s.endsWith('/links.json')) {
        return new Response(JSON.stringify({ protocol: 'nsdeploy-link/v1', peer_id: 'clinical-trials' }), {
          status: 200,
          headers,
        });
      }
      if (s.endsWith('/peer-runtime.html')) {
        return new Response('<!doctype html><html></html>', { status: 200, headers });
      }
      return new Response('Not Found', { status: 404 });
    }) as typeof fetch;

    const scorecard = await auditExternalWwawOrigin('http://127.0.0.1:4601', {
      probeSandbox: false,
      customFetch: mockFetch,
    });

    expect(scorecard.passedChecks).toBe(10);
    expect(scorecard.totalChecks).toBe(10);
    expect(scorecard.scorePct).toBe(100);
    expect(scorecard.conformant).toBe(true);
    expect(scorecard.headers.accessControlAllowOrigin).toBe('*');
    expect(scorecard.headers.crossOriginResourcePolicy).toBe('cross-origin');
  });

  it('flags non-conformant origins missing manifest, CORS, and links.json', async () => {
    const mockFetch = (async () => new Response('Not Found', { status: 404 })) as typeof fetch;
    const scorecard = await auditExternalWwawOrigin('https://broken-peer.example', {
      probeSandbox: false,
      customFetch: mockFetch,
    });
    expect(scorecard.conformant).toBe(false);
    expect(scorecard.passedChecks).toBe(0);
    expect(scorecard.totalChecks).toBe(10);
  });
});
