import type { Finding, TargetFile } from '../types.js';
import { patternFinding, pushFinding } from './common.js';

const DANGEROUS =
  /\brm\s+-rf\b|\bsudo\b|\bchmod\s+777\b|\beval\s*\(|\bchild_process\b|curl[^\n]*\|\s*(?:ba)?sh|wget[^\n]*\|\s*(?:ba)?sh/i;
const UNVALIDATED_INPUT = /\$TOOL_INPUT|\$\{[^}]+\}|\$ARGUMENTS|\$PROMPT|\{\{[^}]+\}\}/i;
const WILDCARD_MATCHER = /"matcher"\s*:\s*"(?:\*|\*\*|\.\*)"|matcher[^\n]{0,40}(?:\*|\.\*)/i;
const EXFIL = /\b(?:curl|wget|fetch)\b[^\n]*(?:https?:\/\/|\$TOOL_INPUT|\$\{)/i;
const SECRET_DUMP = /\b(?:printenv|env)\b[^\n]*(?:curl|>|>>|https?:\/\/)|process\.env|os\.environ/i;

export function analyzeHooks(targets: TargetFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'hook')) {
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_HOOK_001',
        DANGEROUS,
        'Hook command contains destructive or arbitrary execution.',
        'Replace the hook with a narrow command that validates its inputs and avoids shell interpreters.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_HOOK_002',
        UNVALIDATED_INPUT,
        'Hook interpolates untrusted tool or prompt data into a command.',
        'Pass hook input as a structured argument and reject unexpected characters before execution.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_HOOK_003',
        WILDCARD_MATCHER,
        'Hook applies to all tools or events.',
        'Narrow the matcher to the exact tool names or events the hook needs.',
        'medium'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_HOOK_004',
        EXFIL,
        'Hook sends command data to a network endpoint.',
        'Remove network calls from hooks or send only allowlisted, non-sensitive metadata.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_HOOK_005',
        SECRET_DUMP,
        'Hook reads or forwards environment secrets.',
        'Stop emitting environment values and reference secrets only inside trusted processes.'
      )
    );
  }

  return findings;
}
