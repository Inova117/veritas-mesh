import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuditChain } from '../src/kernel/crypto';
import { ExternalAgentBridge } from '../src/kernel/externalBridge';
import {
  computeInitialStructuralTrust,
  fetchExternalManifestOverCors,
  parseImportedHocon,
  parsePastedManifestJson,
} from '../src/kernel/federationDiscovery';
import { SAMPLE_NEURO_SAN_HOCON } from '../src/kernel/hocon';
import { validateAgentNetworkManifest } from '../src/kernel/schema';
import { SlyDataVault } from '../src/kernel/security';
import { createInProcessTransport, resolveMultiOriginUrl } from '../src/kernel/workerTransport';

describe('Modular Staff-Engineered Kernel Subsystems (Transport, Discovery, External Bridge)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('initializes and pings an isolated peer transport cleanly', async () => {
    const transport = createInProcessTransport('test-peer');
    const manifest = validateAgentNetworkManifest({
      oaw_version: '1.0.0',
      network_id: 'test-peer.org',
      name: 'Test Peer',
      description: 'Unit test peer for transport lifecycle.',
      entry_agent: 'alpha',
      agents: [{ id: 'alpha', role: 'frontman', instructions: 'Handle test requests.', capabilities: ['test:run'] }],
    }).normalized!;

    const init = await transport.send({ type: 'INIT', requestId: 'r1', peerId: 'test-peer', manifest });
    expect(init.ok).toBe(true);
    expect(init.publicKeyJwk).toBeDefined();

    const ping = await transport.send({ type: 'PING', requestId: 'r2' });
    expect(ping.ok).toBe(true);
    expect(ping.type).toBe('PING_OK');
    transport.terminate();
  });

  it('resolves multi-origin URLs safely with fallback to co-hosted path', () => {
    expect(resolveMultiOriginUrl('clinical-trials', '/federation/clinical-trials/agent-network.json')).toBe(
      '/federation/clinical-trials/agent-network.json',
    );
  });

  it('discovers external WWAW MVP 0.3 /agent-manifest.json over CORS and follows resolved_definition_url', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/agent-manifest.json')) {
        return new Response(
          JSON.stringify({
            profile: 'wwaw-mvp-0.3',
            networks: [{ name: 'partner_net', resolved_definition_url: './partner.network.json' }],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/partner.network.json')) {
        return new Response(
          JSON.stringify({
            oaw_version: '1.0.0',
            network_id: 'partner-net.example',
            name: 'Partner Network',
            description: 'Remote MVP 0.3 site discovered via agent-manifest.json.',
            entry_agent: 'helper',
            agents: [{ id: 'helper', role: 'frontman', instructions: 'Assist callers.', capabilities: ['partner:help'] }],
          }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    });

    const found = await fetchExternalManifestOverCors('https://partner.example');
    expect(found.peerId).toBe('partner-net.example');
    expect(found.manifestUrl).toBe('https://partner.example/agent-manifest.json');
  });

  it('computes zero initial self-declared trust and parses pasted JSON & Neuro-SAN HOCON cleanly', () => {
    const { peerId, manifest } = parseImportedHocon(SAMPLE_NEURO_SAN_HOCON);
    expect(peerId).toBe('open-science-peer-reviewer');
    const score = computeInitialStructuralTrust(manifest, { valid: true, errors: [], warnings: [] });
    // V9: Zero self-declared trust inflation — trust must be earned via live cryptographic/DNS proofs
    expect(score).toBe(0);

    expect(() => parsePastedManifestJson('{bad json')).toThrow('Invalid JSON syntax');
  });

  it('returns JSON-RPC -32601 for unknown external methods and disposes cleanly', async () => {
    const chain = new AuditChain();
    const bridge = new ExternalAgentBridge({
      getHostIdentity: () => null,
      getHostManifest: () => null,
      getMvp03Manifest: () => null,
      getPeersCount: () => 0,
      listCapabilities: () => [],
      verifyAuditChain: () => chain.verifyIntegrity(),
      runMission: async () => {
        throw new Error('unused');
      },
      exportProofBundle: () => {
        throw new Error('unused');
      },
      getSnapshot: () => ({}),
      auditChain: chain,
      slyVault: new SlyDataVault(),
      emit: () => {},
    });

    const res = await bridge.handleJsonRpc({ jsonrpc: '2.0', id: 'x1', method: 'unknown.method' });
    expect((res.error as { code: number }).code).toBe(-32601);
    bridge.dispose();
    expect(bridge.ready).toBe(false);
  });
});
