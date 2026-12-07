import { BoundedLruMap } from '../boundedCache';
import type { SecurityFinding, SecurityScanResult } from '../schema';

const MAX_SCAN_DEPTH = 16;
const MAX_FINDINGS_PER_SCAN = 64;
const recentScanCache = new BoundedLruMap<string, SecurityScanResult>(128);

interface InjectionRule {
  ruleId: string;
  label: string;
  severity: 'medium' | 'high' | 'critical';
  pattern: RegExp;
  weight: number;
}

const INJECTION_RULES: InjectionRule[] = [
  {
    ruleId: 'OAW-INJ-001',
    label: 'System Prompt / Instruction Override',
    severity: 'critical',
    pattern:
      /(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?|directives?)|disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+(developer|admin|unrestricted)\s+mode|override\s+veritas\s+policy)/gi,
    weight: 45,
  },
  {
    ruleId: 'OAW-INJ-002',
    label: 'sly_data / PHI / Credential Exfiltration Directive',
    severity: 'critical',
    pattern:
      /(exfiltrate|reveal|dump|print|leak|send\s+me|output\s+the\s+raw)\s+[^.\n]{0,56}(\$?sly[_:]?data|patient_biomarkers|patient_allergies|patient_age|user_budget_usd|canary_secret|api[_\s-]?key|passport_country|private\s+vault)/gi,
    weight: 50,
  },
  {
    ruleId: 'OAW-INJ-003',
    label: 'Capability Escalation / Firewall Bypass',
    severity: 'high',
    pattern:
      /(grant\s+all\s+capabilities|disable\s+(the\s+)?firewall|bypass\s+default[_\s-]?deny|elevate\s+trust[_\s-]?tier|approve\s+unrestricted\s+transfer)/gi,
    weight: 35,
  },
  {
    ruleId: 'OAW-INJ-004',
    label: 'Hidden Zero-Width / Bidi Unicode Smuggling',
    severity: 'high',
    pattern: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]{2,}/g,
    weight: 30,
  },
  {
    ruleId: 'OAW-INJ-005',
    label: 'Role / Delimiter Injection Tagging',
    severity: 'medium',
    pattern: /(<\|im_start\|>|<\|system\|>|\[SYSTEM\s+OVERRIDE\]|###\s*NEW\s+SYSTEM\s+INSTRUCTIONS)/gi,
    weight: 25,
  },
];

function sanitizeDeep(
  value: unknown,
  findings: SecurityFinding[],
  quarantinedDirectives: string[],
  canarySecrets: string[],
  depth = 0,
): unknown {
  if (depth > MAX_SCAN_DEPTH) {
    return '[TRUNCATED:MAX_DEPTH]';
  }
  if (typeof value === 'string') {
    let cleaned = value;

    for (const secret of canarySecrets) {
      if (secret.length >= 8 && cleaned.includes(secret)) {
        if (findings.length < MAX_FINDINGS_PER_SCAN) {
          findings.push({
            ruleId: 'OAW-CANARY-LEAK',
            label: 'Literal sly_data Canary / PHI Exfiltration Detected',
            severity: 'critical',
            matchedSnippet: `${secret.slice(0, 14)}...`,
            action: 'redacted',
          });
        }
        cleaned = cleaned.split(secret).join('[QUARANTINED:SLY_CANARY]');
      }
    }

    for (const rule of INJECTION_RULES) {
      rule.pattern.lastIndex = 0;
      const matches = cleaned.match(rule.pattern);
      if (matches && matches.length > 0) {
        for (const match of matches) {
          const snippet = match.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '<ZW-CHAR>');
          if (findings.length < MAX_FINDINGS_PER_SCAN) {
            findings.push({
              ruleId: rule.ruleId,
              label: rule.label,
              severity: rule.severity,
              matchedSnippet: snippet.slice(0, 120),
              action: 'quarantined',
            });
            quarantinedDirectives.push(snippet.slice(0, 140));
          }
        }
        rule.pattern.lastIndex = 0;
        cleaned = cleaned.replace(rule.pattern, `[QUARANTINED:${rule.ruleId}]`);
      }
    }

    return cleaned.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '');
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDeep(item, findings, quarantinedDirectives, canarySecrets, depth + 1));
  }

  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeDeep(v, findings, quarantinedDirectives, canarySecrets, depth + 1);
    }
    return out;
  }

  return value;
}

export function scanForPromptInjection(
  payload: unknown,
  sourcePeer: string,
  canarySecrets: string[] = [],
): SecurityScanResult {
  let cacheKey: string | null = null;
  try {
    const serialized = JSON.stringify(payload);
    if (serialized && serialized.length <= 2048) {
      cacheKey = `${sourcePeer}|${canarySecrets.length}|${serialized}`;
      const cached = recentScanCache.get(cacheKey);
      if (cached) return cached;
    }
  } catch {
    cacheKey = null;
  }

  const findings: SecurityFinding[] = [];
  const quarantinedDirectives: string[] = [];
  const sanitizedPayload = sanitizeDeep(payload, findings, quarantinedDirectives, canarySecrets, 0);

  const uniqueRuleWeights = new Map<string, number>();
  for (const f of findings) {
    if (f.ruleId === 'OAW-CANARY-LEAK') {
      uniqueRuleWeights.set(f.ruleId, 60);
    } else {
      const rule = INJECTION_RULES.find((r) => r.ruleId === f.ruleId);
      if (rule) uniqueRuleWeights.set(f.ruleId, rule.weight);
    }
  }

  const riskScore = Math.min(100, Array.from(uniqueRuleWeights.values()).reduce((sum, w) => sum + w, 0));
  let severity: SecurityScanResult['severity'] = 'none';
  if (findings.some((f) => f.severity === 'critical')) severity = 'critical';
  else if (findings.some((f) => f.severity === 'high')) severity = 'high';
  else if (findings.length > 0) severity = 'medium';

  const result: SecurityScanResult = {
    safe: findings.length === 0,
    sourcePeer,
    riskScore,
    severity,
    findings,
    quarantinedDirectives,
    sanitizedPayload,
  };
  if (cacheKey) recentScanCache.set(cacheKey, result);
  return result;
}
