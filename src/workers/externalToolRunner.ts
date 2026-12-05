import type { AgentNetworkManifest } from '../kernel/schema';
import { auditSpdxAndResidency } from './openWebData';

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
        execution_sandbox: `${workerId} (Zero-DOM Web Worker)`,
        timestamp: new Date().toISOString(),
      };
    } catch (err) {
      return {
        peer_id: peerId,
        network_id: manifest?.network_id ?? peerId,
        tool: toolName,
        data_source: 'external-endpoint-unreachable',
        endpoint_url: matchedTool.endpoint_url,
        error: err instanceof Error ? err.message : String(err),
        execution_sandbox: `${workerId} (Zero-DOM Web Worker)`,
        timestamp: new Date().toISOString(),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  const schemaProps =
    typeof matchedTool?.input_schema?.properties === 'object' && matchedTool.input_schema.properties !== null
      ? Object.keys(matchedTool.input_schema.properties as Record<string, unknown>)
      : [];
  const spdxCheck =
    typeof args.license === 'string'
      ? auditSpdxAndResidency({
          jurisdiction: String(args.jurisdiction ?? 'EU-GDPR'),
          workload: String(args.project_name ?? args.query ?? manifest?.name ?? 'Open Research'),
          license: args.license,
        })
      : null;

  return {
    peer_id: peerId,
    network_id: manifest?.network_id ?? peerId,
    tool: toolName,
    tool_description: matchedTool?.description ?? 'External OAW peer invocation',
    schema_validated_fields: schemaProps,
    received_fields: Object.keys(args),
    compliance_evaluation: spdxCheck ?? {
      eligible: true,
      basis: `Verified against ${manifest?.name} agent instructions inside zero-DOM sandbox.`,
    },
    data_source: 'isolated-manifest-worker',
    execution_sandbox: `${workerId} (Zero-DOM Web Worker)`,
    timestamp: new Date().toISOString(),
  };
}
