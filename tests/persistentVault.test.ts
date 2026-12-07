import { describe, expect, it } from 'vitest';
import { BoundedLruMap } from '../src/kernel/boundedCache';
import { AuditChain } from '../src/kernel/crypto';
import {
  createMemoryVaultBackend,
  PersistentCryptoVault,
  verifyPrivateKeyNonExtractable,
} from '../src/kernel/persistentVault';

describe('PersistentCryptoVault & BoundedLruMap (V7)', () => {
  it('mints a physically non-extractable ECDSA P-256 keypair and restores the exact same identity', async () => {
    const backend = createMemoryVaultBackend();
    const vaultA = new PersistentCryptoVault(backend);

    const first = await vaultA.loadOrCreateHubIdentity('veritas-mesh.hub', 'did:web:veritas-mesh.openagenticweb.org');
    expect(first.restoredFromVault).toBe(false);
    expect(first.identity.privateKey.extractable).toBe(false);
    expect(await verifyPrivateKeyNonExtractable(first.identity.privateKey)).toBe(true);

    // Second runtime instance opening the same backing store must restore identical thumbprint
    const vaultB = new PersistentCryptoVault(backend);
    const second = await vaultB.loadOrCreateHubIdentity('veritas-mesh.hub', 'did:web:veritas-mesh.openagenticweb.org');
    expect(second.restoredFromVault).toBe(true);
    expect(second.identity.thumbprint).toBe(first.identity.thumbprint);
    expect(second.identity.publicKeyJwk).toEqual(first.identity.publicKeyJwk);
    expect(second.identity.privateKey.extractable).toBe(false);

    // Resetting clears the vault and mints a fresh non-extractable keypair
    await vaultB.resetAll();
    const third = await vaultB.loadOrCreateHubIdentity('veritas-mesh.hub', 'did:web:veritas-mesh.openagenticweb.org');
    expect(third.restoredFromVault).toBe(false);
    expect(third.identity.thumbprint).not.toBe(first.identity.thumbprint);
  });

  it('persists and verifies SHA-256 Merkle chain continuity across reloads', async () => {
    const backend = createMemoryVaultBackend();
    const vault = new PersistentCryptoVault(backend);
    const chain1 = new AuditChain({ maxEvents: 100 });

    await chain1.append({
      category: 'DISCOVERY',
      severity: 'success',
      sourcePeer: 'browser-kernel',
      targetPeer: 'veritas-mesh.hub',
      summary: 'Initial boot',
    });
    await chain1.append({
      category: 'RPC_RESULT',
      severity: 'success',
      sourcePeer: 'clinical-trials',
      targetPeer: 'veritas-mesh.hub',
      summary: 'Cross-origin signed RPC',
    });
    await vault.saveAuditSnapshot(chain1.getEvents(), chain1.getGenesisHash());

    const loaded = await vault.loadAuditSnapshot();
    expect(loaded?.events.length).toBe(2);

    const chain2 = new AuditChain({ maxEvents: 100 });
    const hydrated = await chain2.hydrate(loaded!.events, loaded!.genesisHash);
    expect(hydrated).toBe(true);

    await chain2.append({
      category: 'DISCOVERY',
      severity: 'success',
      sourcePeer: 'browser-kernel',
      targetPeer: 'veritas-mesh.hub',
      summary: 'Reloaded and continued Merkle chain',
    });

    const integrity = await chain2.verifyIntegrity();
    expect(integrity.valid).toBe(true);
    expect(integrity.checkedCount).toBe(3);
  });

  it('enforces O(1) LRU eviction with onEvict callback in BoundedLruMap', () => {
    const evicted: string[] = [];
    const lru = new BoundedLruMap<string, number>(2, (k) => evicted.push(k));
    lru.set('a', 1);
    lru.set('b', 2);
    // Access 'a' so 'b' becomes least-recently used
    expect(lru.get('a')).toBe(1);
    lru.set('c', 3);

    expect(lru.size).toBe(2);
    expect(lru.has('a')).toBe(true);
    expect(lru.has('c')).toBe(true);
    expect(lru.has('b')).toBe(false);
    expect(evicted).toEqual(['b']);
  });
});
