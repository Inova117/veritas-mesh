import type {
  AgentDefinition,
  AgentRole,
  PeerExecutionTransport,
  PeerReference,
  ToolDefinition,
  TransportType,
  TrustTier,
} from './protocol';

export interface AgentNetworkManifest {
  $schema?: string;
  oaw_version: string;
  network_id: string;
  name: string;
  description: string;
  entry_agent: string;
  identity?: {
    did: string;
    algorithm: 'ECDSA-P256-SHA256' | 'Ed25519';
    key_id?: string;
    public_key_jwk?: JsonWebKey;
    nanda_agent_facts_url?: string;
  };
  runtime?: {
    execution_mode: 'in-browser-worker' | 'in-browser-wasm' | 'hybrid-cors';
    sandbox_isolation: 'web-worker-zero-dom' | 'iframe-sandbox';
    byok_supported: boolean;
    supported_providers?: string[];
    transports?: TransportType[];
  };
  security?: {
    default_deny: boolean;
    require_signed_envelopes: boolean;
    taint_track_remote_outputs: boolean;
    sly_data_keys: string[];
    allowed_capabilities: string[];
    max_federation_hops: number;
  };
  agents: AgentDefinition[];
  peers?: PeerReference[];
  webmcp?: {
    enabled: boolean;
    protocol: string;
    exposed_tools: string[];
  };
}

export interface ManifestValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  normalized?: AgentNetworkManifest;
  compatibilityMode?: 'strict-oaw-v1' | 'normalized-external' | 'neuro-san-hocon';
}

export interface DiscoveredPeer {
  peerId: string;
  name: string;
  manifestUrl: string;
  siteUrl?: string;
  originType: 'builtin-federated' | 'external-url' | 'pasted-manifest' | 'hocon-import' | 'mcp-streamable-http';
  trustTier: TrustTier;
  status: 'online' | 'quarantined' | 'error';
  transport: PeerExecutionTransport;
  degradedFallback?: boolean;
  keyTrustStatus?: 'did-web-pinned' | 'hub-spawned-worker' | 'degraded-in-process' | 'self-asserted-unpinned';
  pinnedDidKeyThumbprint?: string;
  workerActive: boolean;
  workerId: string;
  did: string;
  keyThumbprint: string;
  publicKeyJwk: JsonWebKey;
  nandaTrustScore: number;
  manifest: AgentNetworkManifest;
  validation: ManifestValidationResult;
  lastSeenAt: string;
  callCount: number;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const VALID_ROLES = new Set<AgentRole>([
  'frontman',
  'specialist',
  'verifier',
  'privacy_vault',
  'firewall',
  'peer_proxy',
]);

export function validateAgentNetworkManifest(raw: unknown): ManifestValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!isPlainObject(raw)) {
    return { valid: false, errors: ['Manifest root must be a JSON object.'], warnings };
  }

  let compatibilityMode: ManifestValidationResult['compatibilityMode'] = 'strict-oaw-v1';

  const oawVersion =
    typeof raw.oaw_version === 'string' && raw.oaw_version.trim()
      ? raw.oaw_version.trim()
      : typeof raw.version === 'string' && raw.version.trim()
        ? (() => {
            compatibilityMode = 'normalized-external';
            warnings.push('Normalized legacy "version" field to "oaw_version".');
            return raw.version.trim();
          })()
        : '';

  if (!oawVersion) {
    compatibilityMode = 'normalized-external';
    warnings.push('Missing "oaw_version"; defaulting to "1.0.0" in compatibility mode.');
  } else if (!/^1\.\d+\.\d+$/.test(oawVersion)) {
    errors.push(`Invalid oaw_version "${oawVersion}". Expected SemVer 1.x.y.`);
  }

  const name = typeof raw.name === 'string' ? raw.name.trim() : '';
  if (name.length < 2) errors.push('Missing or too-short "name" (minimum 2 characters).');

  const networkIdRaw =
    typeof raw.network_id === 'string' && raw.network_id.trim()
      ? raw.network_id.trim()
      : name
        ? (() => {
            compatibilityMode = 'normalized-external';
            warnings.push('Missing "network_id"; derived slug from "name".');
            return name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
          })()
        : '';

  if (!networkIdRaw || !/^[a-z0-9][a-z0-9._-]{2,80}$/.test(networkIdRaw)) {
    errors.push('Invalid or missing "network_id" (must match ^[a-z0-9][a-z0-9._-]{2,80}$).');
  }

  const description =
    typeof raw.description === 'string' && raw.description.trim().length >= 10
      ? raw.description.trim()
      : typeof raw.description === 'string' && raw.description.trim().length > 0
        ? (() => {
            warnings.push('Short "description" (< 10 chars); recommended for agent discovery.');
            return raw.description.trim();
          })()
        : (() => {
            errors.push('Missing "description" describing the agent network purpose.');
            return '';
          })();

  const rawAgents = Array.isArray(raw.agents)
    ? raw.agents
    : Array.isArray(raw.tools)
      ? (() => {
          compatibilityMode = 'normalized-external';
          warnings.push('Normalized Neuro-SAN "tools" list into OAW "agents" array.');
          return raw.tools;
        })()
      : null;

  if (!rawAgents || rawAgents.length === 0) {
    errors.push('Manifest must declare at least one agent in "agents" (or "tools").');
  }

  const normalizedAgents: AgentDefinition[] = [];
  rawAgents?.forEach((item, idx) => {
    if (!isPlainObject(item)) {
      errors.push(`agents[${idx}] must be an object.`);
      return;
    }
    const id =
      typeof item.id === 'string' && item.id.trim()
        ? item.id.trim()
        : typeof item.name === 'string' && item.name.trim()
          ? item.name.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '_')
          : '';

    if (!id || !/^[a-z0-9][a-z0-9_-]{1,60}$/.test(id)) {
      errors.push(`agents[${idx}] has invalid or missing "id".`);
      return;
    }

    const roleRaw = typeof item.role === 'string' ? item.role : idx === 0 ? 'frontman' : 'specialist';
    const role: AgentRole = VALID_ROLES.has(roleRaw as AgentRole)
      ? (roleRaw as AgentRole)
      : ((): AgentRole => {
          warnings.push(`agents[${idx}] role "${roleRaw}" mapped to "specialist".`);
          return 'specialist';
        })();

    const instructions =
      typeof item.instructions === 'string' && item.instructions.trim().length >= 5
        ? item.instructions.trim()
        : typeof item.function === 'object' &&
            item.function !== null &&
            typeof (item.function as Record<string, unknown>).description === 'string'
          ? String((item.function as Record<string, unknown>).description)
          : '';

    if (!instructions) errors.push(`agents[${idx}] ("${id}") is missing "instructions".`);

    const capabilities = Array.isArray(item.capabilities)
      ? item.capabilities.filter((c): c is string => typeof c === 'string')
      : [];

    const tools: ToolDefinition[] = Array.isArray(item.tools)
      ? item.tools
          .filter((t): t is Record<string, unknown> => isPlainObject(t))
          .map((t) => ({
            name: String(t.name ?? `${id}.invoke`),
            description: String(t.description ?? 'Agent tool invocation'),
            required_capability: String(t.required_capability ?? capabilities[0] ?? `${networkIdRaw}:invoke`),
            read_only: typeof t.read_only === 'boolean' ? t.read_only : true,
            endpoint_url: typeof t.endpoint_url === 'string' ? t.endpoint_url : undefined,
            mcp_endpoint_url: typeof t.mcp_endpoint_url === 'string' ? t.mcp_endpoint_url : undefined,
            a2a_endpoint_url: typeof t.a2a_endpoint_url === 'string' ? t.a2a_endpoint_url : undefined,
            http_method: t.http_method === 'POST' ? 'POST' : t.http_method === 'GET' ? 'GET' : undefined,
            input_schema: isPlainObject(t.input_schema) ? t.input_schema : { type: 'object', properties: {} },
            output_schema: isPlainObject(t.output_schema) ? t.output_schema : undefined,
          }))
      : [];

    normalizedAgents.push({
      id,
      name: typeof item.name === 'string' ? item.name : id,
      role,
      instructions,
      capabilities,
      delegates_to: Array.isArray(item.delegates_to)
        ? item.delegates_to.filter((d): d is string => typeof d === 'string')
        : [],
      sly_data_access: Array.isArray(item.sly_data_access)
        ? item.sly_data_access.filter((k): k is string => typeof k === 'string')
        : [],
      tools,
    });
  });

  const entryAgent =
    typeof raw.entry_agent === 'string' && raw.entry_agent.trim()
      ? raw.entry_agent.trim()
      : normalizedAgents[0]?.id ?? '';

  if (!entryAgent) errors.push('Missing "entry_agent" pointing to a declared agent id.');
  else if (normalizedAgents.length > 0 && !normalizedAgents.some((a) => a.id === entryAgent)) {
    errors.push(`entry_agent "${entryAgent}" does not match any declared agent id.`);
  }

  if (!isPlainObject(raw.identity)) {
    warnings.push('No cryptographic "identity" block declared; runtime will assign an ephemeral sandbox DID.');
  }
  if (!isPlainObject(raw.security)) {
    warnings.push('No "security" block declared; Veritas Mesh enforces default_deny=true and taint tracking.');
  }

  if (errors.length > 0) return { valid: false, errors, warnings };

  const rawIdentity = isPlainObject(raw.identity) ? raw.identity : undefined;
  const rawRuntime = isPlainObject(raw.runtime) ? raw.runtime : undefined;
  const rawSecurity = isPlainObject(raw.security) ? raw.security : undefined;
  const rawWebmcp = isPlainObject(raw.webmcp) ? raw.webmcp : undefined;

  const normalizedPeers: PeerReference[] = Array.isArray(raw.peers)
    ? raw.peers
        .filter((p): p is Record<string, unknown> => isPlainObject(p) && typeof p.manifest_url === 'string')
        .map((p, idx) => ({
          peer_id: typeof p.peer_id === 'string' ? p.peer_id : `peer-${idx + 1}`,
          name: typeof p.name === 'string' ? p.name : `Federated Peer ${idx + 1}`,
          manifest_url: String(p.manifest_url),
          site_url: typeof p.site_url === 'string' ? p.site_url : undefined,
          trust_tier:
            p.trust_tier === 'verified' || p.trust_tier === 'community' || p.trust_tier === 'untrusted'
              ? p.trust_tier
              : 'untrusted',
          requested_capabilities: Array.isArray(p.requested_capabilities)
            ? p.requested_capabilities.filter((c): c is string => typeof c === 'string')
            : [],
        }))
    : [];

  const normalized: AgentNetworkManifest = {
    $schema: typeof raw.$schema === 'string' ? raw.$schema : '/schema/agent-network.schema.json',
    oaw_version: oawVersion || '1.0.0',
    network_id: networkIdRaw,
    name,
    description,
    entry_agent: entryAgent,
    identity: {
      did:
        typeof rawIdentity?.did === 'string' && rawIdentity.did.startsWith('did:')
          ? rawIdentity.did
          : `did:oaw:${networkIdRaw}`,
      algorithm: rawIdentity?.algorithm === 'Ed25519' ? 'Ed25519' : 'ECDSA-P256-SHA256',
      key_id: typeof rawIdentity?.key_id === 'string' ? rawIdentity.key_id : `${networkIdRaw}-ephemeral`,
      public_key_jwk: isPlainObject(rawIdentity?.public_key_jwk)
        ? (rawIdentity.public_key_jwk as JsonWebKey)
        : undefined,
      nanda_agent_facts_url:
        typeof rawIdentity?.nanda_agent_facts_url === 'string' ? rawIdentity.nanda_agent_facts_url : undefined,
    },
    runtime: {
      execution_mode:
        rawRuntime?.execution_mode === 'in-browser-wasm' || rawRuntime?.execution_mode === 'hybrid-cors'
          ? rawRuntime.execution_mode
          : 'in-browser-worker',
      sandbox_isolation:
        rawRuntime?.sandbox_isolation === 'iframe-sandbox' ? 'iframe-sandbox' : 'web-worker-zero-dom',
      byok_supported: typeof rawRuntime?.byok_supported === 'boolean' ? rawRuntime.byok_supported : true,
      supported_providers: Array.isArray(rawRuntime?.supported_providers)
        ? rawRuntime.supported_providers.filter((s): s is string => typeof s === 'string')
        : ['builtin-local'],
      transports: Array.isArray(rawRuntime?.transports)
        ? (rawRuntime.transports.filter((t): t is TransportType => typeof t === 'string') as TransportType[])
        : ['web-worker', 'iframe-sandbox', 'fetch-cors'],
    },
    security: {
      default_deny: typeof rawSecurity?.default_deny === 'boolean' ? rawSecurity.default_deny : true,
      require_signed_envelopes:
        typeof rawSecurity?.require_signed_envelopes === 'boolean' ? rawSecurity.require_signed_envelopes : true,
      taint_track_remote_outputs:
        typeof rawSecurity?.taint_track_remote_outputs === 'boolean' ? rawSecurity.taint_track_remote_outputs : true,
      sly_data_keys: Array.isArray(rawSecurity?.sly_data_keys)
        ? rawSecurity.sly_data_keys.filter((k): k is string => typeof k === 'string')
        : [],
      allowed_capabilities: Array.isArray(rawSecurity?.allowed_capabilities)
        ? rawSecurity.allowed_capabilities.filter((c): c is string => typeof c === 'string')
        : [],
      max_federation_hops:
        typeof rawSecurity?.max_federation_hops === 'number'
          ? Math.max(1, Math.min(5, rawSecurity.max_federation_hops))
          : 2,
    },
    agents: normalizedAgents,
    peers: normalizedPeers,
    webmcp: rawWebmcp
      ? {
          enabled: Boolean(rawWebmcp.enabled),
          protocol: typeof rawWebmcp.protocol === 'string' ? rawWebmcp.protocol : 'webmcp-jsonrpc-2.0',
          exposed_tools: Array.isArray(rawWebmcp.exposed_tools)
            ? rawWebmcp.exposed_tools.filter((t): t is string => typeof t === 'string')
            : [],
        }
      : { enabled: false, protocol: 'webmcp-jsonrpc-2.0', exposed_tools: [] },
  };

  return { valid: true, errors: [], warnings, normalized, compatibilityMode };
}
