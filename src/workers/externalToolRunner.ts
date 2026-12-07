import { invokeMcpStreamableHttpTool } from '../kernel/mcpClient';
import type { AgentNetworkManifest } from '../kernel/schema';

export async function executeExternalOrManifestTool(params: {
  peerId: string;
  workerId: string;
  manifest: AgentNetworkManifest | null;
  toolName: string;
  args: Record<string, unknown>;
}): Promise<Record<string, unknown>> {
  const { peerId, workerId, manifest, toolName, args } = params;
  const declaredTools = manifest?.agents.flatMap((a) => a.tools ?? []) ?? [];
  const matchedTool = declaredTools.find((t) => t.name === toolName);

  // 1. Real MCP Streamable HTTP (`tools/call`) execution
  if (matchedTool?.mcp_endpoint_url) {
    try {
      const mcpResult = await invokeMcpStreamableHttpTool(matchedTool.mcp_endpoint_url, toolName, args);
      return {
        peer_id: peerId,
        network_id: manifest?.network_id ?? peerId,
        tool: toolName,
        data_source: 'live-mcp-streamable-http',
        endpoint_url: matchedTool.mcp_endpoint_url,
        response_data: mcpResult,
        execution_sandbox: workerId,
        timestamp: new Date().toISOString(),
      };
    } catch (err) {
      return {
        peer_id: peerId,
        network_id: manifest?.network_id ?? peerId,
        tool: toolName,
        data_source: 'upstream_unavailable',
        endpoint_url: matchedTool.mcp_endpoint_url,
        error: err instanceof Error ? err.message : String(err),
        execution_sandbox: workerId,
        timestamp: new Date().toISOString(),
      };
    }
  }

  // 2. Real Live External HTTP Endpoint execution
  if (matchedTool?.endpoint_url) {
    const method = matchedTool.http_method ?? 'GET';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    try {
      const url = new URL(matchedTool.endpoint_url);
      if (method === 'GET') {
        for (const [k, v] of Object.entries(args)) {
          if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
        }
      }
      const res = await fetch(url.toString(), {
        method,
        headers: {
          Accept: 'application/json',
          ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
        },
        body: method === 'POST' ? JSON.stringify(args) : undefined,
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          peer_id: peerId,
          network_id: manifest?.network_id ?? peerId,
          tool: toolName,
          data_source: 'upstream_unavailable',
          endpoint_url: url.toString(),
          http_status: res.status,
          error: `Upstream HTTP ${res.status}`,
          execution_sandbox: workerId,
          timestamp: new Date().toISOString(),
        };
      }
      const text = await res.text();
      let parsed: unknown = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // Keep raw text when endpoint responds with non-JSON content.
      }
      return {
        peer_id: peerId,
        network_id: manifest?.network_id ?? peerId,
        tool: toolName,
        data_source: 'live-external-http-endpoint',
        endpoint_url: url.toString(),
        http_status: res.status,
        response_data: parsed,
        execution_sandbox: workerId,
        timestamp: new Date().toISOString(),
      };
    } catch (err) {
      return {
        peer_id: peerId,
        network_id: manifest?.network_id ?? peerId,
        tool: toolName,
        data_source: 'upstream_unavailable',
        endpoint_url: matchedTool.endpoint_url,
        error: err instanceof Error ? err.message : String(err),
        execution_sandbox: workerId,
        timestamp: new Date().toISOString(),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // 3. Honest refusal when an imported manifest declares metadata only with no executable endpoint
  return {
    peer_id: peerId,
    network_id: manifest?.network_id ?? peerId,
    tool: toolName,
    status: 'no_executable_endpoint',
    data_source: 'upstream_unavailable',
    error: `Tool "${toolName}" on "${manifest?.name ?? peerId}" declares no executable endpoint_url or mcp_endpoint_url. Refusing to fabricate a result.`,
    execution_sandbox: workerId,
    timestamp: new Date().toISOString(),
  };
}
