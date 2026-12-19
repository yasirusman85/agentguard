import type { Finding, TargetFile } from '../types.js';
import { escapeRegExp, isEnvPlaceholder, lineOf, redactSecrets } from '../util/text.js';
import { patternFinding, pushFinding, textFinding } from './common.js';

const PERMISSIVE =
  /allow\s*:\s*\[\s*["']\*["']|deny\s*:\s*\[\s*\]|permissions[^\n]{0,100}["']\*["']/i;
const SANDBOX_DISABLED =
  /sandbox\s*:\s*false|dangerouslySkipPermissions|disableSandbox|--dangerously-skip-permissions|skipPermissions\s*:\s*true/i;
const AUTO_APPROVE =
  /autoapprove\s*:\s*true|\byolo\s*:\s*true|alwaysAllow\s*:\s*true|auto[_-]?approve\s*=\s*true/i;
const WILDCARD_ALLOWLIST =
  /allowed(?:Domains|Tools|Paths|Origins)\s*:\s*\[[^\]]{0,200}["']\*["']|allow\s*:\s*\[[^\]]{0,200}["']\*["']/i;
const SECRET_ASSIGNMENT =
  /(api[_-]?key|access[_-]?key|private[_-]?key|token|secret|password|authorization)["']?\s*[:=]\s*["']?([^"'\s,}]+)/i;

function literalSecret(target: TargetFile): { line: number; evidence: string } | undefined {
  const match = SECRET_ASSIGNMENT.exec(target.content);
  if (!match || isEnvPlaceholder(match[2] ?? '')) {
    return undefined;
  }
  return {
    line: lineOf(target.content, new RegExp(escapeRegExp(match[0]))),
    evidence: redactSecrets(match[0])
  };
}

export function analyzeConfig(targets: TargetFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'config')) {
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_CFG_001',
        PERMISSIVE,
        'Configuration grants permissive permissions or an empty deny list.',
        'Replace wildcard permissions with an explicit allowlist and keep a non-empty deny list.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_CFG_002',
        SANDBOX_DISABLED,
        'Configuration disables sandbox or permission checks.',
        'Re-enable sandboxing and require explicit approval for dangerous actions.'
      )
    );

    const secret = literalSecret(target);
    if (secret) {
      findings.push(
        textFinding(
          target,
          'AG_CFG_003',
          secret.evidence,
          secret.line,
          'Configuration contains a literal credential.',
          'Move the credential to an environment variable or secret manager and rotate it if it was committed.'
        )
      );
    }

    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_CFG_004',
        AUTO_APPROVE,
        'Configuration enables automatic approval of agent actions.',
        'Disable auto-approve and require user confirmation for tool execution.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_CFG_005',
        WILDCARD_ALLOWLIST,
        'Configuration uses a wildcard allowlist.',
        'List the exact domains, tools, or paths the agent is allowed to use.'
      )
    );
  }

  return findings;
}
