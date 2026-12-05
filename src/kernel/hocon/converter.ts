import {
  validateAgentNetworkManifest,
  type AgentDefinition,
  type AgentNetworkManifest,
  type ManifestValidationResult,
  type ToolDefinition,
} from '../schema';
import { HoconParser } from './parser';

export function parseNeuroSanHoconToManifest(hoconText: string): ManifestValidationResult {
  let root: Record<string, unknown>;
  try {
    root = new HoconParser(hoconText).parseRoot();
  } catch (err) {
    return {
      valid: false,
      errors: [`HOCON parse error: ${err instanceof Error ? err.message : String(err)}`],
      warnings: [],
    };
  }

  const rawTools = Array.isArray(root.tools) ? (root.tools as Array<Record<string, unknown>>) : [];
  if (rawTools.length === 0) {
    return { valid: false, errors: ['Neuro-SAN HOCON must define a non-empty "tools = [ ... ]" array.'], warnings: [] };
  }

  const metadata = (typeof root.metadata === 'object' && root.metadata !== null ? root.metadata : {}) as Record<string, unknown>;
  const name =
    typeof metadata.name === 'string'
      ? metadata.name
      : typeof root.name === 'string'
        ? root.name
        : String(rawTools[0].name ?? 'neuro-san-network');

  const networkId =
    typeof metadata.network_id === 'string'
      ? metadata.network_id
      : name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);

  const description =
    typeof metadata.description === 'string'
      ? metadata.description
      : typeof root.description === 'string'
        ? root.description
        : `Imported Cognizant Neuro-SAN HOCON agent network (${rawTools.length} agents).`;

  const slyKeys = new Set<string>();
  const allCapabilities = new Set<string>();

  const agents: AgentDefinition[] = rawTools.map((tool, idx) => {
    const rawName = String(tool.name ?? `agent_${idx + 1}`);
    const id = rawName.toLowerCase().replace(/[^a-z0-9_-]+/g, '_');
    const fnObj = (typeof tool.function === 'object' && tool.function !== null ? tool.function : {}) as Record<string, unknown>;
    const instructions =
      typeof tool.instructions === 'string' && tool.instructions.trim()
        ? tool.instructions.trim()
        : typeof fnObj.description === 'string'
          ? fnObj.description
          : `Execute ${rawName} specialist role.`;

    const delegates = Array.isArray(tool.tools)
      ? tool.tools.filter((d): d is string => typeof d === 'string').map((d) => d.toLowerCase().replace(/[^a-z0-9_-]+/g, '_'))
      : [];

    const allow = (typeof tool.allow === 'object' && tool.allow !== null ? tool.allow : {}) as Record<string, unknown>;
    const fromUpstream = (typeof allow.from_upstream === 'object' && allow.from_upstream !== null ? allow.from_upstream : {}) as Record<string, unknown>;
    const slyObj = (typeof fromUpstream.sly_data === 'object' && fromUpstream.sly_data !== null ? fromUpstream.sly_data : {}) as Record<string, unknown>;
    const agentSlyKeys = Object.keys(slyObj);
    for (const k of agentSlyKeys) slyKeys.add(k);

    const cap = `${networkId}:${id}`;
    allCapabilities.add(cap);

    const declaredTool: ToolDefinition = {
      name: `${id}.invoke`,
      description: typeof fnObj.description === 'string' ? fnObj.description : instructions.slice(0, 140),
      required_capability: cap,
      read_only: true,
      endpoint_url: typeof tool.endpoint_url === 'string' ? tool.endpoint_url : undefined,
      input_schema:
        typeof fnObj.parameters === 'object' && fnObj.parameters !== null
          ? (fnObj.parameters as Record<string, unknown>)
          : { type: 'object', properties: { query: { type: 'string' } } },
    };

    return {
      id,
      name: rawName,
      role: idx === 0 ? 'frontman' : 'specialist',
      instructions,
      capabilities: [cap],
      delegates_to: delegates,
      sly_data_access: agentSlyKeys,
      tools: [declaredTool],
    };
  });

  const manifestCandidate: AgentNetworkManifest = {
    $schema: '/schema/agent-network.schema.json',
    oaw_version: '1.0.0',
    network_id: networkId,
    name,
    description,
    entry_agent: agents[0].id,
    identity: { did: `did:oaw:${networkId}`, algorithm: 'ECDSA-P256-SHA256', key_id: `${networkId}-hocon-es256` },
    runtime: { execution_mode: 'in-browser-worker', sandbox_isolation: 'web-worker-zero-dom', byok_supported: true, transports: ['web-worker', 'fetch-cors'] },
    security: {
      default_deny: true,
      require_signed_envelopes: true,
      taint_track_remote_outputs: true,
      sly_data_keys: Array.from(slyKeys),
      allowed_capabilities: Array.from(allCapabilities),
      max_federation_hops: 2,
    },
    agents,
    peers: [],
    webmcp: { enabled: true, protocol: 'webmcp-jsonrpc-2.0', exposed_tools: agents.flatMap((a) => (a.tools ?? []).map((t) => t.name)) },
  };

  const validation = validateAgentNetworkManifest(manifestCandidate);
  return {
    ...validation,
    compatibilityMode: 'neuro-san-hocon',
    warnings: [
      ...validation.warnings,
      `Converted Cognizant Neuro-SAN HOCON (${agents.length} tools, ${slyKeys.size} sly_data keys) to OAW v1.0 manifest.`,
    ],
  };
}

export function exportManifestToNeuroSanHocon(manifest: AgentNetworkManifest): string {
  const lines: string[] = [
    `# Exported from Veritas Mesh OAW v1.0 (${manifest.network_id})`,
    '# Compatible with Cognizant Neuro-SAN Agent Network HOCON',
    '{',
    '  metadata {',
    `    network_id = ${JSON.stringify(manifest.network_id)}`,
    `    name = ${JSON.stringify(manifest.name)}`,
    `    description = ${JSON.stringify(manifest.description)}`,
    `    did = ${JSON.stringify(manifest.identity?.did ?? `did:oaw:${manifest.network_id}`)}`,
    '  }',
    '',
    '  llm_config {',
    '    model_name = "byok-client-selected"',
    '    class = "mozilla-otari-or-byok"',
    '  }',
    '',
    '  tools = [',
  ];

  manifest.agents.forEach((agent, idx) => {
    const firstTool = agent.tools?.[0];
    lines.push('    {');
    lines.push(`      name = ${JSON.stringify(agent.id)}`);
    lines.push('      function {');
    lines.push(`        description = ${JSON.stringify(firstTool?.description ?? agent.instructions.slice(0, 120))}`);
    if (firstTool?.input_schema) lines.push(`        parameters = ${JSON.stringify(firstTool.input_schema)}`);
    lines.push('      }');
    lines.push('      instructions = """');
    lines.push(`        ${agent.instructions}`);
    lines.push('      """');
    if (agent.delegates_to && agent.delegates_to.length > 0) {
      lines.push(`      tools = [${agent.delegates_to.map((d) => JSON.stringify(d)).join(', ')}]`);
    }
    if (agent.sly_data_access && agent.sly_data_access.length > 0) {
      lines.push('      allow {', '        from_upstream {', '          sly_data {');
      for (const k of agent.sly_data_access) lines.push(`            ${k} = true`);
      lines.push('          }', '        }', '      }');
    }
    lines.push(idx < manifest.agents.length - 1 ? '    },' : '    }');
  });

  lines.push('  ]', '}');
  return lines.join('\n');
}

export const SAMPLE_NEURO_SAN_HOCON = `# Cognizant Neuro-SAN Style Agent Network HOCON
{
  metadata {
    network_id = "open-science-peer-reviewer"
    name = "Open Science Reproducibility Network (Neuro-SAN HOCON)"
    description = "Multi-agent Neuro-SAN HOCON network auditing open-access citations and dataset licenses."
  }

  tools = [
    {
      name = "reproducibility_frontman"
      function {
        description = "Coordinate reproducibility and open-data license verification for research missions."
      }
      instructions = """
        Audit research workflows for open-weight licensing, dataset provenance, and reproducibility.
      """
      tools = ["license_auditor"]
      allow {
        from_upstream {
          sly_data {
            org_jurisdiction = true
          }
        }
      }
    },
    {
      name = "license_auditor"
      function {
        description = "Check SPDX compliance for open-source datasets and AI models."
      }
      instructions = """
        Validate Apache-2.0, MIT, MPL-2.0, and CC-BY-4.0 compatibility for public research artifacts.
      """
    }
  ]
}
`;
