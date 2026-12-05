import type {
  AuditEvent,
  PeerExecutionTransport,
  SecurityScanResult,
  SignedEnvelope,
} from './protocol';

export interface PlannedStep {
  stepId: string;
  peerId: string;
  toolName: string;
  capability: string;
  args: Record<string, unknown>;
  dependsOn: string[];
  rationale: string;
}

export interface ExecutionPlan {
  planId: string;
  plannerMode: 'byok-llm-dag' | 'semantic-deterministic-dag';
  goal: string;
  extractedEntities: {
    clinicalCondition?: string;
    drugName?: string;
    origin?: string;
    destination?: string;
    gpuHours?: number;
    gpuSku?: string;
    region?: string;
    license?: string;
    carbonCapKg?: number;
    externalPeersMatched: string[];
  };
  steps: PlannedStep[];
}

export interface MissionStepResult {
  stepId?: string;
  peerId: string;
  toolName: string;
  status: 'verified' | 'blocked_capability' | 'quarantined_injection' | 'error';
  latencyMs: number;
  tainted: boolean;
  transport?: PeerExecutionTransport | 'host-kernel';
  dataSource?: string;
  summary: string;
  data?: Record<string, unknown>;
  securityScan?: SecurityScanResult;
}

export interface MissionReport {
  missionId: string;
  goal: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  providerUsed: string;
  modelUsed: string;
  plannerMode: ExecutionPlan['plannerMode'];
  plan: ExecutionPlan;
  attackSimulationActive: boolean;
  slyDataProtectedKeys: string[];
  blockedThreatsCount: number;
  verifiedSignaturesCount: number;
  auditHeadHash: string;
  steps: MissionStepResult[];
  synthesisMarkdown: string;
  metrics: {
    estimatedCostUsd?: number;
    budgetCompliant?: boolean;
    co2Kg?: number;
    complianceStatus?: string;
    clinicalTrialsFound?: number;
    clinicalMatchesCount?: number;
    peersConsulted: number;
    liveApiCallsCount: number;
  };
}

export interface ProofBundlePublicKey {
  peerId: string;
  did: string;
  thumbprint: string;
  publicKeyJwk: JsonWebKey;
}

export interface VerifiableProofBundle {
  proof_version: '1.0.0';
  protocol: 'oaw-veritas-mesh-v2';
  generated_at: string;
  host_did: string;
  mission: MissionReport;
  public_keys: Record<string, ProofBundlePublicKey>;
  envelopes: SignedEnvelope[];
  audit_chain: {
    genesis_hash: string;
    head_hash: string;
    events: AuditEvent[];
  };
  sly_data_attestation: {
    protected_handles: string[];
    raw_secrets_excluded: boolean;
  };
}

export interface ProofVerificationCheck {
  id: string;
  label: string;
  passed: boolean;
  details: string;
}

export interface ProofVerificationReport {
  valid: boolean;
  checkedAt: string;
  checks: ProofVerificationCheck[];
  envelopesVerified: number;
  envelopesFailed: Array<{ id: string; sourcePeer: string; reason: string }>;
  merkleChainValid: boolean;
  merkleBrokenAtSeq?: number;
  jwkThumbprintsValid: boolean;
  replayCheckValid: boolean;
}
