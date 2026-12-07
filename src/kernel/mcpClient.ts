import type { AgentNetworkManifest, ToolDefinition } from './schema';

export interface McpToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

const sessionIdsByEndpoint = new Map<string, string>();

/**
 * Parses either standard `application/json` OR MCP Streamable HTTP `text/event-stream` (SSE)
 * responses (`data: {...}\n\n`) cleanly into a JSON-RPC 2.0 payload.
 */
async function parseMcpResponseBody(res: Response): Promise<{
  result?: Record<string, unknown>;
  error?: { message?: string };
}> {
  const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
  if (contentType.includes('text/event-stream')) {
    const rawSse = await res.text();
    const lines = rawSse.split(/\r?\n/);
    let lastJson: { result?: Record<string, unknown>; error?: { message?: string } } | null = null;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('data:')) continue;
      const dataPart = trimmed.slice(5).trim();
      if (!dataPart || dataPart === '[DONE]') continue;
      try {
        const parsed = JSON.parse(dataPart) as { result?: Record<string, unknown>; error?: { message?: string } };
        if (parsed.result !== undefined || parsed.error !== undefined) {
          lastJson = parsed;
        }
      } catch {
        // Ignore non-JSON SSE keepalive frames
      }
    }
    if (!lastJson) {
      throw new Error('MCP SSE stream contained no JSON-RPC payload.');
    }
    return lastJson;
  }
  return (await res.json()) as { result?: Record<string, unknown>; error?: { message?: string } };
}

/**
 * Speaks full Model Context Protocol (MCP) Streamable HTTP (2025-03-26):
 * `initialize` -> `notifications/initialized` -> `tools/list` -> `tools/call`,
 * persisting `Mcp-Session-Id` headers and supporting both JSON and SSE responses.
 */
async function sendMcpJsonRpc(
  endpointUrl: string,
  method: string,
  params: Record<string, unknown>,
  customFetch: typeof fetch = fetch,
  isNotification = false,
): Promise<Record<string, unknown>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };
    const existingSession = sessionIdsByEndpoint.get(endpointUrl);
    if (existingSession) {
      headers['Mcp-Session-Id'] = existingSession;
    }

    const rpcBody = isNotification
      ? { jsonrpc: '2.0', method, params }
      : {
          jsonrpc: '2.0',
          id: `mcp_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          method,
          params,
        };

    const res = await customFetch(endpointUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(rpcBody),
      signal: controller.signal,
    });

    const newSessionId = res.headers.get('mcp-session-id') ?? res.headers.get('Mcp-Session-Id');
    if (newSessionId) {
      sessionIdsByEndpoint.set(endpointUrl, newSessionId);
    }

    if (isNotification && (res.status === 202 || res.status === 204 || res.ok)) {
      return {};
    }
    if (!res.ok) {
      throw new Error(`MCP HTTP ${res.status} from ${endpointUrl}`);
    }

    const body = await parseMcpResponseBody(res);
    if (body.error) {
      throw new Error(`MCP error: ${body.error.message ?? 'unknown error'}`);
    }
    return body.result ?? {};
  } finally {
    clearTimeout(timer);
  }
}

export function getMcpSessionId(endpointUrl: string): string | undefined {
  return sessionIdsByEndpoint.get(endpointUrl);
}

export function clearMcpSessions(): void {
  sessionIdsByEndpoint.clear();
}

export async function discoverMcpStreamableHttpServer(
  endpointUrl: string,
  customFetch: typeof fetch = fetch,
): Promise<{
  peerId: string;
  serverName: string;
  protocolVersion: string;
  sessionId?: string;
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

  // MCP Streamable HTTP spec handshake: send notifications/initialized before listing/calling tools
  try {
    await sendMcpJsonRpc(endpointUrl, 'notifications/initialized', {}, customFetch, true);
  } catch {
    // Tolerate minimal MCP servers that do not implement notifications/initialized
  }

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

  return {
    peerId,
    serverName,
    protocolVersion,
    sessionId: sessionIdsByEndpoint.get(endpointUrl),
    tools: rawTools,
    manifest,
  };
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
