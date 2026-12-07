import type { AgentNetworkManifest, ToolDefinition } from './schema';

export interface McpToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

/**
 * Speaks real Model Context Protocol (MCP) Streamable HTTP (JSON-RPC 2.0:
 * `initialize`, `tools/list`, `tools/call`) so any third-party MCP server can
 * join Veritas Mesh dynamically by URL without hardcoded tool switches.
 */
async function sendMcpJsonRpc(
  endpointUrl: string,
  method: string,
  params: Record<string, unknown>,
  customFetch: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await customFetch(endpointUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: `mcp_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        method,
        params,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`MCP HTTP ${res.status} from ${endpointUrl}`);
    }
    const body = (await res.json()) as { result?: Record<string, unknown>; error?: { message?: string } };
    if (body.error) {
      throw new Error(`MCP error: ${body.error.message ?? 'unknown error'}`);
    }
    return body.result ?? {};
  } finally {
    clearTimeout(timer);
  }
}

export async function discoverMcpStreamableHttpServer(
  endpointUrl: string,
  customFetch: typeof fetch = fetch,
): Promise<{
  peerId: string;
  serverName: string;
  protocolVersion: string;
  tools: McpToolDescriptor[];
  manifest: AgentNetworkManifest;
}> {
  const initRes = await sendMcpJsonRpc(
    endpointUrl,
    'initialize',
    {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'veritas-mesh', version: '1.0.0' },
    },
    customFetch,
  );
  const serverInfo = (initRes.serverInfo as { name?: string; version?: string } | undefined) ?? {};
  const serverName = serverInfo.name ?? new URL(endpointUrl).hostname;
  const protocolVersion = String(initRes.protocolVersion ?? '2025-03-26');

  const listRes = await sendMcpJsonRpc(endpointUrl, 'tools/list', {}, customFetch);
  const rawTools = Array.isArray(listRes.tools) ? (listRes.tools as McpToolDescriptor[]) : [];
  if (rawTools.length === 0) {
    throw new Error(`MCP server at ${endpointUrl} exposed 0 tools via tools/list.`);
  }

  const parsedUrl = new URL(endpointUrl);
  const peerId = `mcp-${parsedUrl.hostname}-${parsedUrl.port || '443'}`.replace(/[^a-z0-9._-]/gi, '-');

  const tools: ToolDefinition[] = rawTools.map((t) => ({
    name: t.name,
    description: t.description ?? `MCP tool "${t.name}" from ${serverName}`,
    required_capability: `mcp:${t.name}`,
    mcp_endpoint_url: endpointUrl,
    input_schema: t.inputSchema ?? { type: 'object', properties: {} },
  }));

  const manifest: AgentNetworkManifest = {
    oaw_version: '1.0.0',
    network_id: peerId,
    name: `${serverName} (MCP)`,
    description: `Dynamically discovered MCP Streamable HTTP server (${protocolVersion}) exposing ${tools.length} tool(s).`,
    entry_agent: 'mcp_gateway',
    identity: {
      did: `did:web:${parsedUrl.host}`,
      algorithm: 'ECDSA-P256-SHA256',
    },
    security: {
      default_deny: true,
      require_signed_envelopes: true,
      taint_track_remote_outputs: true,
      sly_data_keys: [],
      allowed_capabilities: tools.map((t) => t.required_capability),
      max_federation_hops: 1,
    },
    agents: [
      {
        id: 'mcp_gateway',
        name: serverName,
        role: 'specialist',
        instructions: `Invoke remote MCP Streamable HTTP tools at ${endpointUrl}.`,
        capabilities: tools.map((t) => t.required_capability),
        tools,
      },
    ],
    webmcp: {
      enabled: true,
      protocol: 'mcp-streamable-http',
      exposed_tools: tools.map((t) => t.name),
    },
  };

  return { peerId, serverName, protocolVersion, tools: rawTools, manifest };
}

export async function invokeMcpStreamableHttpTool(
  endpointUrl: string,
  toolName: string,
  args: Record<string, unknown>,
  customFetch: typeof fetch = fetch,
): Promise<Record<string, unknown>> {
  return sendMcpJsonRpc(
    endpointUrl,
    'tools/call',
    { name: toolName, arguments: args },
    customFetch,
  );
}
