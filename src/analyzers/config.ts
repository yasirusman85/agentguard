import type { Finding, TargetFile } from '../types.js';
import { isPlaceholderSecret, looksLikeSecretValue, redactSecrets, sourceLines } from '../util/text.js';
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
  /(api[_-]?key|access[_-]?key|private[_-]?key|token|secret|password|authorization)["']?[ \t]*[:=][ \t]*["']?([^"'\s,}]+)/gi;

function isDotenv(path: string): boolean {
  const name = path.split('/').pop() ?? '';
  return name.startsWith('.env');
}

/**
 * The first assignment of a non-placeholder value to a credential-named key.
 * In `.env` files any real-looking value counts; in prose and structured config files
 * (AGENTS.md, CLAUDE.md, config.json) the value must also look like a credential, so
 * sentences such as "secret: scanners pick it up" and code like `api_key: SecretStr` are skipped.
 */
function literalSecret(target: TargetFile): { line: number; evidence: string } | undefined {
  const dotenv = isDotenv(target.path);
  for (const line of sourceLines(target.content)) {
    if (/^\s*(?:#|\/\/|;|<!--)/.test(line.text)) {
      continue;
    }
    for (const match of line.text.matchAll(SECRET_ASSIGNMENT)) {
      const value = match[2] ?? '';
      const real = dotenv ? !isPlaceholderSecret(value) && value.length >= 8 : looksLikeSecretValue(value);
      if (real) {
        return { line: line.line, evidence: redactSecrets(match[0]) };
      }
    }
  }
  return undefined;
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
