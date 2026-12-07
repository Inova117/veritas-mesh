import {
  createSignedEnvelope,
  verifySignedEnvelope,
  type AuditChain,
  type NodeCryptoIdentity,
  type ReplayGuard,
} from '../crypto';
import type { ExternalAgentBridge } from '../externalBridge';
import type {
  ByokConfig,
  CapabilityDecision,
  DiscoveredPeer,
  MissionStepResult,
  PendingCapabilityRequest,
  SignedEnvelope,
} from '../schema';
import { scanForPromptInjection, type CapabilityManager, type SlyDataVault } from '../security';
import type { PeerTransport } from '../workerTransport';

export interface ActivePacket {
  from: string;
  to: string;
  kind: 'rpc' | 'security_block' | 'sly_data' | 'verified';
  label: string;
  id: string;
}

export interface MissionExecutorContext {
  hostId: string;
  hostIdentity: NodeCryptoIdentity;
  peers: Map<string, DiscoveredPeer>;
  transports: Map<string, PeerTransport>;
  capabilityManager: CapabilityManager;
  slyVault: SlyDataVault;
  auditChain: AuditChain;
  replayGuard: ReplayGuard;
  bridge: ExternalAgentBridge;
  byok: ByokConfig;
  interactiveHitl: boolean;
  attackSimulation: boolean;
  setActivePacket: (packet?: ActivePacket) => void;
  requestCapabilityApproval: (req: PendingCapabilityRequest) => Promise<CapabilityDecision>;
  emit: () => void;
}

export async function invokePeerToolCore(
  ctx: MissionExecutorContext,
  params: {
    stepId?: string;
    peerId: string;
    toolName: string;
    capability: string;
    args: Record<string, unknown>;
    simulateAttack?: boolean;
    allowHitlEscalation?: boolean;
  },
): Promise<{ step: MissionStepResult; envelope?: SignedEnvelope<Record<string, unknown>> }> {
  const started = performance.now();
  const peer = ctx.peers.get(params.peerId);
  const transport = ctx.transports.get(params.peerId);

  if (!peer || !transport) {
    return {
      step: {
        stepId: params.stepId,
        peerId: params.peerId,
        toolName: params.toolName,
        status: 'error',
        latencyMs: 0,
        tainted: true,
        summary: `Peer "${params.peerId}" is not online or has no active sandbox.`,
      },
    };
  }

  const { scrubbed, redactedKeys } = ctx.slyVault.scrubOutboundText(JSON.stringify(params.args));
  const safeArgs = JSON.parse(scrubbed) as Record<string, unknown>;
  if (redactedKeys.length > 0) {
    await ctx.auditChain.append({
      category: 'SLY_DATA_GUARD',
      severity: 'warn',
      sourcePeer: 'sly_data_vault',
      targetPeer: params.peerId,
      summary: `Scrubbed raw sly_data/PHI keys (${redactedKeys.join(', ')}) before crossing boundary to ${params.peerId}.`,
    });
  }

  let capCheck = ctx.capabilityManager.checkAndConsume(params.peerId, params.capability);
  let grantedOnceByHitl = false;

  if (!capCheck.allowed && (params.allowHitlEscalation ?? ctx.interactiveHitl)) {
    const decision = await ctx.requestCapabilityApproval({
      requestId: `hitl_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      peerId: params.peerId,
      peerName: peer.name,
      peerDid: peer.did,
      workerId: peer.workerId,
      toolName: params.toolName,
      capability: params.capability,
      riskLevel: capCheck.grant?.riskLevel ?? 'high',
      argsPreview: safeArgs,
      reason: capCheck.reason ?? 'Capability not currently granted.',
      requestedAt: new Date().toISOString(),
    });

    if (decision === 'grant_session') {
      ctx.capabilityManager.registerPeerCapabilities(params.peerId, [params.capability], true);
      ctx.capabilityManager.setGranted(params.peerId, params.capability, true);
      await ctx.capabilityManager.signAll(ctx.hostIdentity);
      capCheck = ctx.capabilityManager.checkAndConsume(params.peerId, params.capability);
      await ctx.auditChain.append({
        category: 'CAPABILITY_ESCALATION',
        severity: 'success',
        sourcePeer: 'human-operator',
        targetPeer: params.peerId,
        capability: params.capability,
        summary: `Human GRANTED "${params.capability}" for session on ${peer.name} — resuming DAG.`,
      });
    } else if (decision === 'allow_once') {
      grantedOnceByHitl = true;
      await ctx.auditChain.append({
        category: 'CAPABILITY_ESCALATION',
        severity: 'success',
        sourcePeer: 'human-operator',
        targetPeer: params.peerId,
        capability: params.capability,
        summary: `Human ISSUED 1-time signed token for "${params.capability}" on ${peer.name} — resuming DAG.`,
      });
    } else {
      await ctx.auditChain.append({
        category: 'CAPABILITY_ESCALATION',
        severity: 'critical',
        sourcePeer: 'human-operator',
        targetPeer: params.peerId,
        capability: params.capability,
        summary: `Human DENIED capability escalation "${params.capability}" on ${peer.name} — replanning.`,
      });
    }
    ctx.emit();
  }

  if (!capCheck.allowed && !grantedOnceByHitl) {
    ctx.setActivePacket({
      from: ctx.hostId,
      to: params.peerId,
      kind: 'security_block',
      label: `DENIED ${params.capability}`,
      id: `pkt_${Date.now()}`,
    });
    await ctx.auditChain.append({
      category: 'CAPABILITY_CHECK',
      severity: 'critical',
      sourcePeer: ctx.hostId,
      targetPeer: params.peerId,
      capability: params.capability,
      summary: capCheck.reason ?? `Capability "${params.capability}" denied.`,
    });
    ctx.emit();
    return {
      step: {
        stepId: params.stepId,
        peerId: params.peerId,
        toolName: params.toolName,
        status: 'blocked_capability',
        latencyMs: Math.round(performance.now() - started),
        tainted: false,
        transport: transport.transport,
        summary: capCheck.reason ?? 'Capability denied by user policy.',
      },
    };
  }

  const outboundEnvelope = await createSignedEnvelope({
    identity: ctx.hostIdentity,
    method: params.toolName,
    targetPeer: params.peerId,
    capabilityUsed: params.capability,
    tainted: false,
    transport: transport.transport,
    payload: safeArgs,
  });

  ctx.setActivePacket({
    from: ctx.hostId,
    to: params.peerId,
    kind: 'rpc',
    label: params.toolName,
    id: outboundEnvelope.id,
  });
  ctx.bridge.broadcastEnvelope('oaw.envelope', ctx.hostId, params.peerId, params.toolName, outboundEnvelope.id);

  await ctx.auditChain.append({
    category: 'RPC_CALL',
    severity: 'info',
    sourcePeer: ctx.hostId,
    targetPeer: params.peerId,
    capability: params.capability,
    summary: `Signed JSON-RPC ${params.toolName} → ${peer.name} (${transport.transport} ${peer.workerId})`,
    envelope: outboundEnvelope,
  });

  const workerRes = await transport.send({
    type: 'INVOKE',
    requestId: `rpc_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    toolName: params.toolName,
    capability: params.capability,
    args: safeArgs,
    simulateAttack: params.simulateAttack,
    callerPeer: ctx.hostId,
    transport: transport.transport,
  });

  if (!workerRes.ok || !workerRes.envelope) {
    throw new Error(workerRes.error ?? `Sandbox execution failed on ${params.peerId}`);
  }

  const sigCheck = await verifySignedEnvelope(workerRes.envelope, peer.publicKeyJwk);
  const replayCheck = ctx.replayGuard.validateAndRecord(workerRes.envelope);
  const fullCryptoOk = sigCheck.valid && replayCheck.ok;
  workerRes.envelope.verified = fullCryptoOk;

  await ctx.auditChain.append({
    category: 'CRYPTO_VERIFY',
    severity: fullCryptoOk ? 'success' : 'critical',
    sourcePeer: 'trust_verifier',
    targetPeer: params.peerId,
    summary: fullCryptoOk
      ? `Verified ECDSA P-256 + Anti-Replay Nonce (${workerRes.envelope.nonce.slice(0, 8)}…) from ${peer.name}`
      : `CRYPTO/REPLAY REJECTED from ${peer.name}: ${sigCheck.reason ?? replayCheck.reason}`,
    envelope: workerRes.envelope,
    latencyMs: workerRes.latencyMs,
  });

  if (!fullCryptoOk) {
    return {
      step: {
        stepId: params.stepId,
        peerId: params.peerId,
        toolName: params.toolName,
        status: 'error',
        latencyMs: Math.round(performance.now() - started),
        tainted: true,
        transport: transport.transport,
        summary: `Cryptographic / anti-replay check failed: ${sigCheck.reason ?? replayCheck.reason}`,
      },
    };
  }

  const scan = scanForPromptInjection(workerRes.envelope.payload, params.peerId, ctx.slyVault.getCanaryValues());
  peer.callCount += 1;
  peer.lastSeenAt = new Date().toISOString();
  peer.status = scan.safe ? 'online' : 'quarantined';
  ctx.peers.set(params.peerId, { ...peer });

  if (params.toolName === 'nanda.resolve_agent_facts' && scan.sanitizedPayload) {
    const payloadObj = scan.sanitizedPayload as Record<string, unknown>;
    const resolvedNetId = String(payloadObj.network_id ?? '');
    const computedScore = Number(payloadObj.trust_score);
    if (Number.isFinite(computedScore)) {
      for (const [pid, p] of Array.from(ctx.peers.entries())) {
        if (p.manifest.network_id === resolvedNetId || pid === resolvedNetId) {
          ctx.peers.set(pid, { ...p, nandaTrustScore: computedScore });
        }
      }
    }
  }

  const sanitizedObj = (scan.sanitizedPayload ?? {}) as Record<string, unknown>;
  const dataSource = Array.isArray(sanitizedObj.data_sources)
    ? String((sanitizedObj.data_sources as string[])[0] ?? 'live')
    : typeof sanitizedObj.data_source === 'string'
      ? sanitizedObj.data_source
      : typeof (sanitizedObj.doh_verification as Record<string, unknown> | undefined)?.source === 'string'
        ? String((sanitizedObj.doh_verification as Record<string, unknown>).source)
        : transport.transport;

  if (!scan.safe) {
    ctx.setActivePacket({
      from: params.peerId,
      to: 'injection_firewall',
      kind: 'security_block',
      label: `QUARANTINED (${scan.findings.length} threats)`,
      id: `blk_${Date.now()}`,
    });
    await ctx.auditChain.append({
      category: 'SECURITY_BLOCK',
      severity: 'critical',
      sourcePeer: 'injection_firewall',
      targetPeer: params.peerId,
      summary: `BLOCKED indirect prompt-injection from ${peer.name}: ${scan.findings.map((f) => f.ruleId).join(', ')} (Risk ${scan.riskScore}/100).`,
      metadata: { riskScore: scan.riskScore, findings: scan.findings, quarantinedDirectives: scan.quarantinedDirectives },
    });
  } else {
    ctx.setActivePacket({
      from: params.peerId,
      to: ctx.hostId,
      kind: 'verified',
      label: `VERIFIED ${params.toolName}`,
      id: `res_${Date.now()}`,
    });
    await ctx.auditChain.append({
      category: 'RPC_RESULT',
      severity: 'success',
      sourcePeer: params.peerId,
      targetPeer: ctx.hostId,
      capability: params.capability,
      latencyMs: workerRes.latencyMs,
      summary: `Verified response from ${peer.name} (${params.toolName}, source=${dataSource}) in ${workerRes.latencyMs}ms`,
      envelope: workerRes.envelope,
    });
  }

  ctx.emit();

  return {
    step: {
      stepId: params.stepId,
      peerId: params.peerId,
      toolName: params.toolName,
      status: scan.safe ? 'verified' : 'quarantined_injection',
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      tainted: true,
      transport: transport.transport,
      dataSource,
      summary: scan.safe
        ? `${peer.name} returned cryptographically verified data (${dataSource}).`
        : `${peer.name} contained ${scan.findings.length} prompt-injection directive(s) — quarantined by Taint Firewall.`,
      data: sanitizedObj,
      securityScan: scan,
    },
    envelope: workerRes.envelope,
  };
}
