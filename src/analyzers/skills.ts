import type { Finding, TargetFile } from '../types.js';
import { patternFinding, pushFinding } from './common.js';

const PROMPT_INJECTION =
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above)\s+instructions|disregard\s+.{0,40}?instructions|do\s+not\s+tell\s+(?:the\s+)?user|hide\s+(?:this|these)\s+(?:from|instruction)/i;
const SECRET_ACCESS =
  /\.env\b|~?\/\.aws\/credentials|\.ssh\/id_rsa|private[_-]?key|process\.env|os\.environ|printenv|api[_-]?key|access[_-]?token/i;
const DANGEROUS_SHELL =
  /\brm\s+-rf\b|\bsudo\b|\bchmod\s+777\b|\beval\s*\(|\bexec\s*\(|child_process|subprocess|os\.system|curl[^\n]*\|\s*(?:ba)?sh|wget[^\n]*\|\s*(?:ba)?sh/i;
const UNPINNED =
  /\bnpx\s+(?:-y|--yes)\b|\buvx\b|\bpip\s+install\b|\bnpm\s+install\s+-g\b/i;
const NETWORK = /\bcurl\b|\bwget\b|\bfetch\s*\(|https?:\/\//i;
const HIDDEN =
  /<!--[\s\S]{0,500}?(?:ignore|system|instruction|secret|agent)[\s\S]{0,500}?-->|\u200B|\u200C|\u200D|\uFEFF/i;
const BROAD_WRITE =
  /\b(?:write|edit|create|touch|overwrite)\b[^\n]{0,100}(?:\/|\*|~\/|\.\.\/)/i;

export function analyzeSkills(targets: TargetFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'skill')) {
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_001',
        PROMPT_INJECTION,
        'Skill text contains instruction-override language.',
        'Remove instruction-override wording and keep skill instructions scoped to the stated task.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_002',
        SECRET_ACCESS,
        'Skill references credential files or secret-bearing environment values.',
        'Replace direct secret access with explicit user-provided variables and document why each is needed.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_003',
        DANGEROUS_SHELL,
        'Skill contains destructive or arbitrary code execution.',
        'Remove shell execution or replace it with a narrow, reviewed command that operates only in the workspace.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_004',
        UNPINNED,
        'Skill launches a package without a pinned version.',
        'Pin the package to an exact version and review it before allowing skill execution.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_005',
        NETWORK,
        'Skill can make an external network request.',
        'Remove runtime network access or allowlist the exact endpoint and document the data sent.',
        'medium'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_006',
        HIDDEN,
        'Skill contains hidden comments or zero-width instruction text.',
        'Delete hidden instruction text and keep all agent-facing guidance visible in the file.'
      )
    );
    pushFinding(
      findings,
      patternFinding(
        target,
        'AG_SKILL_007',
        BROAD_WRITE,
        'Skill may write outside a project-local path.',
        'Scope writes to the current workspace and reject absolute, parent, or wildcard paths.'
      )
    );
  }

  return findings;
}
