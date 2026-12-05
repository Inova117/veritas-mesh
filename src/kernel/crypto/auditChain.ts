import type { AuditEvent, AuditEventCategory, SignedEnvelope } from '../schema';
import { canonicalJson, sha256Hex } from './ecdsa';

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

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
    envelopeId: ev.envelopeId ?? null,
    envelopeSig: ev.envelopeSig ?? null,
    prevHash: ev.prevHash,
  });
}

export async function verifyAuditEventsList(
  events: AuditEvent[],
  genesisHash = GENESIS_HASH,
): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  headHash: string;
}> {
  let expectedPrev = genesisHash;
  for (const ev of events) {
    if (ev.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: ev.seq,
        brokenAtSeq: ev.seq,
        headHash: events.length > 0 ? events[events.length - 1].eventHash : genesisHash,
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
      };
    }
    expectedPrev = ev.eventHash;
  }

  return {
    valid: true,
    checkedCount: events.length,
    headHash: events.length > 0 ? events[events.length - 1].eventHash : genesisHash,
  };
}

export class AuditChain {
  private events: AuditEvent[] = [];
  private appendQueue: Promise<unknown> = Promise.resolve();

  getEvents(): AuditEvent[] {
    return [...this.events];
  }

  getHeadHash(): string {
    return this.events.length > 0 ? this.events[this.events.length - 1].eventHash : GENESIS_HASH;
  }

  clear(): void {
    this.events = [];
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
      const seq = this.events.length + 1;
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
      return event;
    });
    this.appendQueue = task.catch(() => {});
    return task;
  }

  async verifyIntegrity() {
    return verifyAuditEventsList(this.events, GENESIS_HASH);
  }
}
