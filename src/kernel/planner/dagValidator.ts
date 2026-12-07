import type { DiscoveredPeer, PlannedStep, ToolDefinition } from '../schema';

/**
 * Validates that a step DAG is acyclic (Kahn's topological check) and every `dependsOn` reference exists.
 */
export function validateAcyclicDag(steps: PlannedStep[]): { valid: boolean; reason?: string } {
  const byId = new Map(steps.map((s) => [s.stepId, s]));
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();

  for (const s of steps) {
    inDegree.set(s.stepId, 0);
    dependents.set(s.stepId, []);
  }

  for (const s of steps) {
    for (const dep of s.dependsOn) {
      if (!byId.has(dep)) return { valid: false, reason: `UNKNOWN_DEPENDENCY:${dep}` };
      inDegree.set(s.stepId, (inDegree.get(s.stepId) ?? 0) + 1);
      dependents.get(dep)!.push(s.stepId);
    }
  }

  const queue = Array.from(inDegree.entries())
    .filter(([, deg]) => deg === 0)
    .map(([id]) => id);
  let visited = 0;

  while (queue.length > 0) {
    const id = queue.shift()!;
    visited += 1;
    for (const next of dependents.get(id) ?? []) {
      const deg = (inDegree.get(next) ?? 1) - 1;
      inDegree.set(next, deg);
      if (deg === 0) queue.push(next);
    }
  }

  return visited === steps.length ? { valid: true } : { valid: false, reason: 'DAG_CYCLE_DETECTED' };
}

export function validateLlmPlanSteps(steps: PlannedStep[], peers: DiscoveredPeer[]): PlannedStep[] | null {
  const peerTools = new Map<string, Map<string, ToolDefinition>>();
  for (const p of peers) {
    const tools = new Map<string, ToolDefinition>();
    for (const a of p.manifest.agents) {
      for (const t of a.tools ?? []) tools.set(t.name, t);
    }
    peerTools.set(p.peerId, tools);
  }

  const normalized: PlannedStep[] = [];
  for (const s of steps) {
    if (typeof s.stepId !== 'string' || !s.stepId.trim()) return null;
    const toolsMap = peerTools.get(s.peerId);
    const toolDef = toolsMap?.get(s.toolName);
    if (!toolDef) return null;
    if (s.capability !== toolDef.required_capability) return null;

    const args = typeof s.args === 'object' && s.args !== null ? s.args : {};
    const requiredFields = Array.isArray(toolDef.input_schema?.required)
      ? (toolDef.input_schema.required as string[])
      : [];
    for (const reqField of requiredFields) {
      if (!(reqField in args) || args[reqField] === undefined || args[reqField] === '') return null;
    }

    normalized.push({
      stepId: s.stepId,
      peerId: s.peerId,
      toolName: s.toolName,
      capability: toolDef.required_capability,
      args,
      dependsOn: Array.isArray(s.dependsOn) ? s.dependsOn.filter((d): d is string => typeof d === 'string') : [],
      rationale: typeof s.rationale === 'string' ? s.rationale : 'Planned dynamically by BYOK LLM.',
    });
  }

  if (normalized.length === 0) return null;
  const dagCheck = validateAcyclicDag(normalized);
  return dagCheck.valid ? normalized : null;
}
