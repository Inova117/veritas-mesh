import type { AuditEvent, AuditEventCategory, SignedEnvelope } from '../schema';
import { canonicalJson, sha256Hex } from './ecdsa';

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

/**
 * Canonical preimage hashing EVERY field of an audit record — including `metadata` and `latencyMs` —
 * so mutating any audit field breaks SHA-256 chain continuity.
 */
export function buildAuditEventPreimage(ev: {
  seq: number;
  id: string;
  timestamp: string;
  category: AuditEventCategory;
  severity: AuditEvent['severity'];
  sourcePeer: string;
  targetPeer: string;
  summary: string;
  capability?: string;
  latencyMs?: number;
  metadata?: Record<string, unknown>;
  envelopeId?: string | null;
  envelopeSig?: string | null;
  prevHash: string;
}): string {
  return canonicalJson({
    seq: ev.seq,
    id: ev.id,
    timestamp: ev.timestamp,
    category: ev.category,
    severity: ev.severity,
    sourcePeer: ev.sourcePeer,
    targetPeer: ev.targetPeer,
    summary: ev.summary,
    capability: ev.capability ?? null,
    latencyMs: ev.latencyMs ?? null,
    metadata: ev.metadata ?? null,
    envelopeId: ev.envelopeId ?? null,
    envelopeSig: ev.envelopeSig ?? null,
    prevHash: ev.prevHash,
  });
}

/**
 * Computes a genuine binary SHA-256 Merkle root over an ordered list of leaf hashes.
 */
export async function computeBinaryMerkleRoot(leafHashes: string[]): Promise<string> {
  if (leafHashes.length === 0) return GENESIS_HASH;
  let layer = [...leafHashes];
  while (layer.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i];
      const right = layer[i + 1] ?? left;
      next.push(await sha256Hex(`${left}:${right}`));
    }
    layer = next;
  }
  return layer[0];
}

export async function verifyAuditEventsList(
  events: AuditEvent[],
  genesisHash = GENESIS_HASH,
): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  headHash: string;
  merkleRoot: string;
}> {
  let expectedPrev = genesisHash;
  const leafHashes: string[] = [];

  for (const ev of events) {
    if (ev.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: ev.seq,
        brokenAtSeq: ev.seq,
        headHash: events.length > 0 ? events[events.length - 1].eventHash : genesisHash,
        merkleRoot: await computeBinaryMerkleRoot(leafHashes),
      };
    }
    const preimage = buildAuditEventPreimage({
      seq: ev.seq,
      id: ev.id,
      timestamp: ev.timestamp,
      category: ev.category,
      severity: ev.severity,
      sourcePeer: ev.sourcePeer,
      targetPeer: ev.targetPeer,
      summary: ev.summary,
      capability: ev.capability,
      latencyMs: ev.latencyMs,
      metadata: ev.metadata,
      envelopeId: ev.envelope?.id ?? null,
      envelopeSig: ev.envelope?.signature ?? null,
      prevHash: ev.prevHash,
    });
    const recomputed = await sha256Hex(preimage);
    if (recomputed !== ev.eventHash) {
      return {
        valid: false,
        checkedCount: ev.seq,
        brokenAtSeq: ev.seq,
        headHash: events.length > 0 ? events[events.length - 1].eventHash : genesisHash,
        merkleRoot: await computeBinaryMerkleRoot(leafHashes),
      };
    }
    expectedPrev = ev.eventHash;
    leafHashes.push(ev.eventHash);
  }

  return {
    valid: true,
    checkedCount: events.length,
    headHash: events.length > 0 ? events[events.length - 1].eventHash : genesisHash,
    merkleRoot: await computeBinaryMerkleRoot(leafHashes),
  };
}

export class AuditChain {
  private events: AuditEvent[] = [];
  private genesisHash = GENESIS_HASH;
  private readonly maxEvents: number;
  private appendQueue: Promise<unknown> = Promise.resolve();
  private onAppend?: (events: AuditEvent[]) => void;

  constructor(options?: { maxEvents?: number; onAppend?: (events: AuditEvent[]) => void }) {
    this.maxEvents = Math.max(50, options?.maxEvents ?? 500);
    this.onAppend = options?.onAppend;
  }

  setOnAppend(callback?: (events: AuditEvent[]) => void): void {
    this.onAppend = callback;
  }

  getEvents(): AuditEvent[] {
    return [...this.events];
  }

  getGenesisHash(): string {
    return this.genesisHash;
  }

  getHeadHash(): string {
    return this.events.length > 0 ? this.events[this.events.length - 1].eventHash : this.genesisHash;
  }

  clear(): void {
    this.events = [];
    this.genesisHash = GENESIS_HASH;
  }

  async hydrate(persistedEvents: AuditEvent[], genesisHash = GENESIS_HASH): Promise<boolean> {
    if (persistedEvents.length === 0) return false;
    const check = await verifyAuditEventsList(persistedEvents, genesisHash);
    if (!check.valid) return false;
    this.genesisHash = genesisHash;
    this.events = persistedEvents.slice(-this.maxEvents);
    if (this.events.length > 0) {
      this.genesisHash = this.events[0].prevHash;
    }
    return true;
  }

  append(input: {
    category: AuditEventCategory;
    severity: AuditEvent['severity'];
    sourcePeer: string;
    targetPeer: string;
    summary: string;
    capability?: string;
    latencyMs?: number;
    envelope?: SignedEnvelope;
    metadata?: Record<string, unknown>;
  }): Promise<AuditEvent> {
    const task = this.appendQueue.then(async () => {
      const seq = this.events.length > 0 ? this.events[this.events.length - 1].seq + 1 : 1;
      const prevHash = this.getHeadHash();
      const id = `evt_${seq.toString().padStart(4, '0')}_${globalThis.crypto.randomUUID().slice(0, 6)}`;
      const timestamp = new Date().toISOString();

      const preimage = buildAuditEventPreimage({
        seq,
        id,
        timestamp,
        category: input.category,
        severity: input.severity,
        sourcePeer: input.sourcePeer,
        targetPeer: input.targetPeer,
        summary: input.summary,
        capability: input.capability,
        latencyMs: input.latencyMs,
        metadata: input.metadata,
        envelopeId: input.envelope?.id ?? null,
        envelopeSig: input.envelope?.signature ?? null,
        prevHash,
      });

      const eventHash = await sha256Hex(preimage);
      const event: AuditEvent = {
        seq,
        id,
        timestamp,
        category: input.category,
        severity: input.severity,
        sourcePeer: input.sourcePeer,
        targetPeer: input.targetPeer,
        summary: input.summary,
        capability: input.capability,
        latencyMs: input.latencyMs,
        envelope: input.envelope,
        metadata: input.metadata,
        prevHash,
        eventHash,
      };

      this.events.push(event);
      if (this.events.length > this.maxEvents) {
        const overflow = this.events.length - this.maxEvents;
        this.events.splice(0, overflow);
        this.genesisHash = this.events[0].prevHash;
      }
      this.onAppend?.([...this.events]);
      return event;
    });
    this.appendQueue = task.catch(() => {});
    return task;
  }

  async verifyIntegrity() {
    return verifyAuditEventsList(this.events, this.genesisHash);
  }
}
