import type { ActivePacket } from './missionExecutor';
import type { MvpProfile03ValidationResult } from './mvpProfile03';
import type {
  AgentNetworkManifest,
  AuditEvent,
  ByokConfig,
  CapabilityDecision,
  CapabilityGrant,
  DiscoveredPeer,
  MissionReport,
  PeerExecutionTransport,
  PendingCapabilityRequest,
} from './schema';
import type { SlyDataEntry } from './security';

export interface MeshSnapshot {
  initialized: boolean;
  bootDurationMs: number;
  hostManifest: AgentNetworkManifest | null;
  mvpProfile03Manifest: Record<string, unknown> | null;
  mvpProfile03Validation: MvpProfile03ValidationResult | null;
  hostDid: string;
  hostThumbprint: string;
  hostKeyExtractable: boolean;
  vaultStorageMode: 'indexeddb' | 'memory';
  restoredFromVault: boolean;
  realWebWorkersCount: number;
  preferredTransport: PeerExecutionTransport;
  peers: DiscoveredPeer[];
  capabilities: CapabilityGrant[];
  slyData: SlyDataEntry[];
  auditEvents: AuditEvent[];
  auditHeadHash: string;
  byok: ByokConfig;
  attackSimulation: boolean;
  interactiveHitl: boolean;
  pendingCapabilityRequest: PendingCapabilityRequest | null;
  lastMissionReport: MissionReport | null;
  externalBridgeReady: boolean;
  webmcpRegistered: boolean;
  activePacket?: ActivePacket;
}

export type SnapshotListener = (snapshot: MeshSnapshot) => void;
export type HitlDecisionHandler = (req: PendingCapabilityRequest) => Promise<CapabilityDecision>;
