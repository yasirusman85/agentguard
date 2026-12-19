import { RULES } from '../rules/catalog.js';
import type { Finding, Recommendation, ScanResult } from '../types.js';

const ACTIONS: Record<string, string> = {
  AG_SKILL_001: 'Rewrite the skill as explicit task steps with no instruction-override language.',
  AG_SKILL_002: 'Remove credential reads and require the user to supply values explicitly.',
  AG_SKILL_003: 'Delete destructive shell calls or replace them with narrow workspace-only commands.',
  AG_SKILL_004: 'Pin every package to an exact version and review it before installation.',
  AG_SKILL_005: 'Remove runtime network access or allowlist the exact endpoint and payload.',
  AG_SKILL_006: 'Delete hidden comments and zero-width text so all instructions are visible.',
  AG_SKILL_007: 'Scope all writes to relative project paths and reject absolute or parent paths.',
  AG_MCP_001: 'Pin the MCP package version and document the review process for updates.',
  AG_MCP_002: 'Invoke the server executable directly with an argument array, not a shell string.',
  AG_MCP_003: 'Restrict filesystem access to the smallest required project directories.',
  AG_MCP_004: 'Verify the endpoint is trusted and pin it in the server documentation.',
  AG_MCP_005: 'Disable auto-approval and require explicit confirmation for tool calls.',
  AG_MCP_006: 'Move the credential into a secret manager and rotate the committed value.',
  AG_MCP_007: 'Replace wildcard tool access with an explicit allowlist.',
  AG_HOOK_001: 'Replace destructive hook commands with narrow validated actions.',
  AG_HOOK_002: 'Treat hook input as data, validate it, and pass it as structured arguments.',
  AG_HOOK_003: 'Narrow the matcher to the exact tools or events the hook needs.',
  AG_HOOK_004: 'Remove network calls from the hook or send only allowlisted non-sensitive metadata.',
  AG_HOOK_005: 'Stop reading or forwarding environment secrets from the hook.',
  AG_CFG_001: 'Replace wildcard permissions with an explicit allowlist and a non-empty deny list.',
  AG_CFG_002: 'Re-enable sandboxing and remove permission-skip flags.',
  AG_CFG_003: 'Move the credential to a secret manager and rotate it if committed.',
  AG_CFG_004: 'Disable auto-approve and require user confirmation.',
  AG_CFG_005: 'List the exact domains, tools, or paths the agent may use.'
};

function actionFor(item: Finding): string {
  return ACTIONS[item.ruleId] ?? item.suggestion;
}

export function recommendationsFrom(result: ScanResult): Recommendation[] {
  const seen = new Set<string>();
  const recommendations: Recommendation[] = [];

  for (const item of result.findings) {
    const key = `${item.ruleId}:${item.path}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    const rule = RULES[item.ruleId];
    recommendations.push({
      id: `${item.ruleId}:${item.path}:${item.line}`,
      findingId: item.id,
      title: rule?.title ?? item.title,
      action: actionFor(item),
      path: item.path,
      severity: item.severity
    });
  }

  return recommendations;
}

export function renderRecommendationsTerminal(recommendations: Recommendation[]): string {
  if (recommendations.length === 0) {
    return 'No recommendations.';
  }
  return recommendations
    .map((item, index) => `${index + 1}. ${item.title} (${item.severity})\n   ${item.path}\n   ${item.action}`)
    .join('\n');
}
