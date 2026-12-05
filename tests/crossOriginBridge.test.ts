import { describe, expect, it } from 'vitest';
import {
  DEFAULT_MULTI_ORIGIN_PEERS,
  normalizeOriginUrl,
  probeCrossOriginPeerManifest,
  resolvePeerRuntimeUrl,
  verifyCrossOriginProbeResponse,
} from '../src/kernel/crossOriginIframeBridge';
import { createSignedEnvelope, generateNodeIdentity } from '../src/kernel/crypto';

describe('Cross-Origin Sandboxed Iframe Bridge', () => {
  it('exposes the 3 independent multi-origin peer ports (:4601-:4603)', () => {
    expect(DEFAULT_MULTI_ORIGIN_PEERS['clinical-trials']).toBe('http://127.0.0.1:4601');
    expect(DEFAULT_MULTI_ORIGIN_PEERS['nanda-registry']).toBe('http://127.0.0.1:4602');
    expect(DEFAULT_MULTI_ORIGIN_PEERS['climate-compute']).toBe('http://127.0.0.1:4603');
  });

  it('normalizes origin URLs and resolves /peer-runtime.html cleanly', () => {
    expect(normalizeOriginUrl('http://127.0.0.1:4601/agent-manifest.json')).toBe('http://127.0.0.1:4601');
    expect(resolvePeerRuntimeUrl('http://127.0.0.1:4601', 'clinical-trials')).toBe(
      'http://127.0.0.1:4601/peer-runtime.html?peer=clinical-trials',
    );
    expect(resolvePeerRuntimeUrl('/federation/clinical-trials', 'clinical-trials')).toBe(
      '/federation/clinical-trials/index.html',
    );
  });

  it('probes cross-origin WWAW MVP 0.3 /agent-manifest.json and resolves /agent-network.json', async () => {
    const mockFetch = (async (url: string | URL) => {
      const s = String(url);
      if (s.endsWith('/agent-manifest.json')) {
        return new Response(
          JSON.stringify({
            profile: 'wwaw-mvp-0.3',
            networks: [{ resolved_definition_url: './agent-network.json' }],
          }),
          { status: 200 },
        );
      }
      if (s.endsWith('/agent-network.json')) {
        return new Response(
          JSON.stringify({
            oaw_version: '1.0.0',
            network_id: 'clinical-trials.openagenticweb.org',
            name: 'Clinical Trials & FDA',
          }),
          { status: 200 },
        );
      }
      return new Response('Not Found', { status: 404 });
    }) as typeof fetch;

    const probed = await probeCrossOriginPeerManifest('http://127.0.0.1:4601', 'clinical-trials', mockFetch);
    expect(probed.origin).toBe('http://127.0.0.1:4601');
    expect(probed.manifestUrl).toBe('http://127.0.0.1:4601/agent-network.json');
    expect(probed.runtimeUrl).toBe('http://127.0.0.1:4601/peer-runtime.html?peer=clinical-trials');
    expect(probed.mvpManifest?.profile).toBe('wwaw-mvp-0.3');
  });

  it('cryptographically verifies signed SECURITY_PROBE envelopes and catches tampering', async () => {
    const peerId = await generateNodeIdentity('clinical-trials', 'did:web:clinicaltrials.gov');
    const payload = {
      peerId: 'clinical-trials',
      sandboxId: 'iframe_test01',
      remoteHref: 'http://127.0.0.1:4601/peer-runtime.html?peer=clinical-trials',
      iframeOrigin: 'null',
      isSecureContext: true,
      allBlocked: true,
      attempts: [
        { vector: 'window.parent.document', blocked: true, errorName: 'SecurityError', errorMessage: 'Blocked cross-origin frame' },
        { vector: 'window.top.localStorage', blocked: true, errorName: 'SecurityError', errorMessage: 'Blocked cross-origin frame' },
        { vector: 'document.cookie', blocked: true, errorName: 'SecurityError', errorMessage: 'Sandboxed document lacks allow-same-origin' },
      ],
    };

    const envelope = await createSignedEnvelope({
      identity: peerId,
      method: 'oaw.security_probe',
      targetPeer: 'veritas-mesh.hub',
      capabilityUsed: 'security:probe',
      tainted: true,
      transport: 'iframe-sandbox',
      payload,
    });

    const verified = await verifyCrossOriginProbeResponse({
      peerId: 'clinical-trials',
      response: { requestId: 'req_1', ok: true, type: 'SECURITY_PROBE_OK', workerId: 'iframe_test01', envelope, latencyMs: 4 },
      publicKeyJwk: peerId.publicKeyJwk,
      sandboxAttribute: 'allow-scripts',
    });

    expect(verified.signatureVerified).toBe(true);
    expect(verified.allBlocked).toBe(true);
    expect(verified.iframeOrigin).toBe('null');

    const tamperedEnvelope = {
      ...envelope,
      payload: { ...payload, allBlocked: false },
    };
    const tampered = await verifyCrossOriginProbeResponse({
      peerId: 'clinical-trials',
      response: { requestId: 'req_2', ok: true, type: 'SECURITY_PROBE_OK', workerId: 'iframe_test01', envelope: tamperedEnvelope, latencyMs: 4 },
      publicKeyJwk: peerId.publicKeyJwk,
      sandboxAttribute: 'allow-scripts',
    });
    expect(tampered.signatureVerified).toBe(false);
  });
});
