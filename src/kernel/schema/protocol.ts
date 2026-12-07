export type AgentRole =
  | 'frontman'
  | 'specialist'
  | 'verifier'
  | 'privacy_vault'
  | 'firewall'
  | 'peer_proxy';

export type TrustTier = 'verified' | 'community' | 'untrusted';

export type TransportType =
  | 'web-worker'
  | 'iframe-sandbox'
  | 'postmessage-jsonrpc'
  | 'broadcast-channel'
  | 'fetch-cors'
  | 'webmcp';

export type PeerExecutionTransport = 'web-worker' | 'iframe-sandbox' | 'degraded-in-process';

export type ByokProviderId =
  | 'builtin-local'
  | 'mozilla-otari'
  | 'openai'
  | 'anthropic'
  | 'gemini'
  | 'openrouter'
  | 'ollama';

export interface ToolDefinition {
  name: string;
  description: string;
  required_capability: string;
  read_only?: boolean;
  endpoint_url?: string;
  mcp_endpoint_url?: string;
  a2a_endpoint_url?: string;
  http_method?: 'GET' | 'POST';
  input_schema: Record<string, unknown>;
  output_schema?: Record<string, unknown>;
}

export interface AgentDefinition {
  id: string;
  name?: string;
  role: AgentRole;
  instructions: string;
  capabilities: string[];
  delegates_to?: string[];
  sly_data_access?: string[];
  tools?: ToolDefinition[];
}

export interface PeerReference {
  peer_id: string;
  name: string;
  manifest_url: string;
  site_url?: string;
  trust_tier: TrustTier;
  requested_capabilities?: string[];
}

export interface SignedEnvelope<T = unknown> {
  jsonrpc: '2.0';
  id: string;
  nonce: string;
  requestNonce?: string;
  method: string;
  timestamp: string;
  expiresAt: string;
  sourcePeer: string;
  sourceDid: string;
  targetPeer: string;
  capabilityUsed?: string;
  tainted?: boolean;
  transport?: PeerExecutionTransport | 'host-kernel' | 'broadcast-channel';
  payload: T;
  payloadHash: string;
  signature: string;
  publicKeyThumbprint: string;
  verified?: boolean;
}

export type AuditEventCategory =
  | 'DISCOVERY'
  | 'PLANNER'
  | 'RPC_CALL'
  | 'RPC_RESULT'
  | 'CAPABILITY_CHECK'
  | 'CAPABILITY_ESCALATION'
  | 'SLY_DATA_GUARD'
  | 'SECURITY_BLOCK'
  | 'CRYPTO_VERIFY'
  | 'LLM_INFERENCE'
  | 'EXTERNAL_BRIDGE';

export interface AuditEvent {
  seq: number;
  id: string;
  timestamp: string;
  category: AuditEventCategory;
  severity: 'info' | 'success' | 'warn' | 'critical';
  sourcePeer: string;
  targetPeer: string;
  summary: string;
  capability?: string;
  latencyMs?: number;
  envelope?: SignedEnvelope;
  metadata?: Record<string, unknown>;
  prevHash: string;
  eventHash: string;
}

export interface CapabilityGrant {
  id: string;
  peerId: string;
  capability: string;
  description: string;
  granted: boolean;
  riskLevel: 'low' | 'medium' | 'high';
  maxCalls: number;
  usedCalls: number;
  issuedAt: string;
  signature?: string;
}

export interface PendingCapabilityRequest {
  requestId: string;
  peerId: string;
  peerName: string;
  peerDid: string;
  workerId: string;
  toolName: string;
  capability: string;
  riskLevel: 'low' | 'medium' | 'high';
  argsPreview: Record<string, unknown>;
  reason: string;
  requestedAt: string;
}

export type CapabilityDecision = 'allow_once' | 'grant_session' | 'deny';

export interface SecurityFinding {
  ruleId: string;
  label: string;
  severity: 'medium' | 'high' | 'critical';
  matchedSnippet: string;
  action: 'quarantined' | 'redacted' | 'blocked';
}

export interface SecurityScanResult {
  safe: boolean;
  sourcePeer: string;
  riskScore: number;
  severity: 'none' | 'medium' | 'high' | 'critical';
  findings: SecurityFinding[];
  quarantinedDirectives: string[];
  sanitizedPayload: unknown;
}

export interface ByokConfig {
  provider: ByokProviderId;
  apiKey: string;
  model: string;
  baseUrl: string;
  persistInSession: boolean;
  fallbackToBuiltin: boolean;
}

export interface CrossOriginProbeAttempt {
  vector: 'window.parent.document' | 'window.top.localStorage' | 'document.cookie' | 'window.localStorage';
  blocked: boolean;
  errorName: string;
  errorMessage: string;
}

export interface CrossOriginSecurityProbeReport {
  peerId: string;
  sandboxId: string;
  remoteHref: string;
  iframeOrigin: string;
  isSecureContext: boolean;
  sandboxAttribute: string;
  allBlocked: boolean;
  signatureVerified: boolean;
  peerThumbprint: string;
  envelopeId?: string;
  latencyMs: number;
  probedAt: string;
  attempts: CrossOriginProbeAttempt[];
}
