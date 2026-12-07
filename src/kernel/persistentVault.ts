import { computeJwkThumbprint, generateNodeIdentity, type NodeCryptoIdentity } from './crypto';
import type { AuditEvent, CapabilityGrant } from './schema';
import type { SlyDataEntry } from './security';

const DB_NAME = 'veritas-mesh-crypto-vault-v1';
const DB_VERSION = 1;
const STORE_NAME = 'vault_state';

const KEY_HUB_IDENTITY = 'hub_identity';
const KEY_MERKLE_EVENTS = 'merkle_events';
const KEY_CAPABILITY_GRANTS = 'capability_grants';
const KEY_SLY_DATA_OVERRIDES = 'sly_data_overrides';

export interface PersistedHubIdentityRecord {
  nodeId: string;
  did: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
  thumbprint: string;
  createdAt: string;
}

export interface PersistedCapabilityOverride {
  peerId: string;
  capability: string;
  granted: boolean;
}

export interface PersistedAuditSnapshot {
  genesisHash: string;
  events: AuditEvent[];
  savedAt: string;
}

export interface VaultStorageBackend {
  readonly mode: 'indexeddb' | 'memory';
  get<T>(key: string): Promise<T | null>;
  set<T>(key: string, value: T): Promise<void>;
  clear(): Promise<void>;
}

export function createMemoryVaultBackend(): VaultStorageBackend {
  const mem = new Map<string, unknown>();
  return {
    mode: 'memory',
    async get<T>(key: string): Promise<T | null> {
      return (mem.has(key) ? (mem.get(key) as T) : null);
    },
    async set<T>(key: string, value: T): Promise<void> {
      mem.set(key, value);
    },
    async clear(): Promise<void> {
      mem.clear();
    },
  };
}

function openVaultDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB vault.'));
  });
}

function createIndexedDbVaultBackend(): VaultStorageBackend {
  let dbPromise: Promise<IDBDatabase> | null = null;
  const getDb = () => {
    if (!dbPromise) {
      dbPromise = openVaultDb().catch((err) => {
        dbPromise = null;
        throw err;
      });
    }
    return dbPromise;
  };

  return {
    mode: 'indexeddb',
    async get<T>(key: string): Promise<T | null> {
      const db = await getDb();
      return new Promise<T | null>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const req = tx.objectStore(STORE_NAME).get(key);
        req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error(`IndexedDB read failed for ${key}`));
      });
    },
    async set<T>(key: string, value: T): Promise<void> {
      const db = await getDb();
      return new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error(`IndexedDB write failed for ${key}`));
      });
    },
    async clear(): Promise<void> {
      const db = await getDb();
      return new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        tx.objectStore(STORE_NAME).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('IndexedDB clear failed'));
      });
    },
  };
}

export async function verifyPrivateKeyNonExtractable(privateKey: CryptoKey): Promise<boolean> {
  if (privateKey.extractable) return false;
  try {
    await globalThis.crypto.subtle.exportKey('jwk', privateKey);
    return false;
  } catch {
    return true;
  }
}

export class PersistentCryptoVault {
  private readonly backend: VaultStorageBackend;

  constructor(customBackend?: VaultStorageBackend) {
    if (customBackend) {
      this.backend = customBackend;
    } else if (typeof globalThis.indexedDB !== 'undefined') {
      this.backend = createIndexedDbVaultBackend();
    } else {
      this.backend = createMemoryVaultBackend();
    }
  }

  get storageMode(): 'indexeddb' | 'memory' {
    return this.backend.mode;
  }

  async loadOrCreateHubIdentity(
    nodeId: string,
    did: string,
  ): Promise<{ identity: NodeCryptoIdentity; restoredFromVault: boolean }> {
    try {
      const existing = await this.backend.get<PersistedHubIdentityRecord>(KEY_HUB_IDENTITY);
      if (
        existing &&
        existing.nodeId === nodeId &&
        existing.did === did &&
        existing.privateKey &&
        existing.publicKey &&
        existing.publicKeyJwk &&
        existing.privateKey.extractable === false
      ) {
        const computedThumb = await computeJwkThumbprint(existing.publicKeyJwk);
        if (computedThumb === existing.thumbprint) {
          return {
            identity: {
              nodeId: existing.nodeId,
              did: existing.did,
              privateKey: existing.privateKey,
              publicKey: existing.publicKey,
              publicKeyJwk: existing.publicKeyJwk,
              thumbprint: existing.thumbprint,
            },
            restoredFromVault: true,
          };
        }
      }
    } catch {
      // Regenerate cleanly if IndexedDB record is unavailable or corrupted
    }

    const identity = await generateNodeIdentity(nodeId, did, { extractablePrivateKey: false });
    const record: PersistedHubIdentityRecord = {
      nodeId: identity.nodeId,
      did: identity.did,
      privateKey: identity.privateKey,
      publicKey: identity.publicKey,
      publicKeyJwk: identity.publicKeyJwk,
      thumbprint: identity.thumbprint,
      createdAt: new Date().toISOString(),
    };

    try {
      await this.backend.set(KEY_HUB_IDENTITY, record);
    } catch {
      // Non-fatal in private browsing / restricted environments
    }

    return { identity, restoredFromVault: false };
  }

  async saveAuditSnapshot(events: AuditEvent[], genesisHash: string): Promise<void> {
    try {
      const bounded = events.slice(-500);
      const snapshot: PersistedAuditSnapshot = {
        genesisHash: bounded.length > 0 ? bounded[0].prevHash : genesisHash,
        events: bounded,
        savedAt: new Date().toISOString(),
      };
      await this.backend.set(KEY_MERKLE_EVENTS, snapshot);
    } catch {
      // Ignore transient storage errors
    }
  }

  async loadAuditSnapshot(): Promise<PersistedAuditSnapshot | null> {
    try {
      const snap = await this.backend.get<PersistedAuditSnapshot>(KEY_MERKLE_EVENTS);
      if (!snap || !Array.isArray(snap.events) || typeof snap.genesisHash !== 'string') return null;
      return snap;
    } catch {
      return null;
    }
  }

  async saveCapabilityOverrides(grants: CapabilityGrant[]): Promise<void> {
    try {
      const overrides: PersistedCapabilityOverride[] = grants.map((g) => ({
        peerId: g.peerId,
        capability: g.capability,
        granted: g.granted,
      }));
      await this.backend.set(KEY_CAPABILITY_GRANTS, overrides);
    } catch {
      // Ignore transient storage errors
    }
  }

  async loadCapabilityOverrides(): Promise<PersistedCapabilityOverride[]> {
    try {
      const stored = await this.backend.get<PersistedCapabilityOverride[]>(KEY_CAPABILITY_GRANTS);
      return Array.isArray(stored) ? stored : [];
    } catch {
      return [];
    }
  }

  async saveSlyDataOverrides(entries: SlyDataEntry[]): Promise<void> {
    try {
      const map: Record<string, string> = {};
      for (const e of entries) map[e.key] = e.value;
      await this.backend.set(KEY_SLY_DATA_OVERRIDES, map);
    } catch {
      // Ignore transient storage errors
    }
  }

  async loadSlyDataOverrides(): Promise<Record<string, string>> {
    try {
      const stored = await this.backend.get<Record<string, string>>(KEY_SLY_DATA_OVERRIDES);
      return stored && typeof stored === 'object' ? stored : {};
    } catch {
      return {};
    }
  }

  async resetAll(): Promise<void> {
    await this.backend.clear();
  }
}
