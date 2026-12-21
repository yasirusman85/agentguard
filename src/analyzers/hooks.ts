import type { Finding, TargetFile } from '../types.js';
import { isRecord, lineOfJsonValue, parseJson } from '../util/text.js';
import { patternFinding, pushFinding, textFinding } from './common.js';

const DANGEROUS =
  /\brm\s+-rf\b|\bsudo\s+[\w-]|\bchmod\s+777\b|\beval\s*\(|\bchild_process\b|curl[^\n]*\|\s*(?:ba)?sh\b|wget[^\n]*\|\s*(?:ba)?sh\b/i;
// Placeholders filled with tool input, prompts or arguments at run time.
const UNTRUSTED_INPUT = /\$TOOL_INPUT|\$CLAUDE_TOOL_INPUT|\$ARGUMENTS|\$PROMPT|\{\{[^}]+\}\}/i;
const INTERPOLATION = /\$\{([^}]+)\}/g;
// Variables set by the agent host itself, not by tool or prompt input.
const TRUSTED_VARIABLE =
  /^(?:[A-Z]+_)?PLUGIN_ROOT$|^(?:[A-Z]+_)?PLUGIN_DATA$|^CLAUDE_PROJECT_DIR$|^CLAUDE_CONFIG_DIR$|^CLAUDE_ENV_FILE$|^(?:HOME|PWD|USER|TMPDIR|PATH|SHELL)$/;
const WILDCARD_MATCHER = /"matcher"\s*:\s*"(?:\*|\*\*|\.\*)"|matcher[^\n]{0,40}(?:\*|\.\*)/i;
const EXFIL = /\b(?:curl|wget|fetch)\b[^\n]*(?:https?:\/\/|\$TOOL_INPUT|\$\{)/i;
const SECRET_NAME = /(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)/i;
const ENV_DUMP =
  /\b(?:printenv|env)\b\s*(?:\||>|$)|JSON\.stringify\(\s*process\.env\s*\)|console\.(?:log|dir)\(\s*process\.env\s*\)|Object\.(?:entries|keys|values)\(\s*process\.env\s*\)|(?:print|json\.dumps)\(\s*(?:dict\()?os\.environ\b|os\.environ\.items\(\)/;
const NETWORK = /\b(?:curl|wget|fetch|https?\.request|axios|nc|netcat)\b|https?:\/\//i;
const COMMAND_KEYS = new Set(['command', 'bash', 'powershell', 'sh', 'cmd', 'script', 'run', 'args']);

interface HookCommand {
  text: string;
  line: number;
}

/**
 * The command strings in a hook file. Only these are executed; other string values
 * (permission rules, regex patterns, descriptions) are data and are not scanned.
 */
function hookCommands(target: TargetFile): HookCommand[] | undefined {
  const parsed = parseJson(target.content);
  if (parsed === undefined) {
    return undefined;
  }
  const commands: HookCommand[] = [];
  const visit = (value: unknown, key: string | undefined, inHooks: boolean): void => {
    if (typeof value === 'string') {
      if (inHooks && key !== undefined && COMMAND_KEYS.has(key)) {
        commands.push({ text: value, line: lineOfJsonValue(target.content, key, value) ?? 1 });
      }
      return;
    }
    if (Array.isArray(value)) {
      value.forEach((item) => visit(item, key, inHooks));
      return;
    }
    if (isRecord(value)) {
      for (const [childKey, child] of Object.entries(value)) {
        visit(child, childKey, inHooks || childKey.toLowerCase() === 'hooks');
      }
    }
  };
  // A hooks.json may hold the hooks at the top level without a "hooks" wrapper.
  const topLevelHooks = /(?:^|[\\/])hooks\.json$/i.test(target.path);
  visit(parsed, undefined, topLevelHooks);
  return commands;
}

function secretEnvRead(command: string): string | undefined {
  const dump = ENV_DUMP.exec(command);
  if (dump) {
    return dump[0];
  }
  for (const match of command.matchAll(/process\.env(?:\.([A-Za-z_]\w*)|\[\s*["'`]([^"'`]+)["'`]\s*\])|os\.environ(?:\.get\(\s*|\[\s*)["']([^"']+)["']|\$\{?([A-Za-z_]\w*)\}?/g)) {
    const name = match[1] ?? match[2] ?? match[3] ?? match[4] ?? '';
    if (!SECRET_NAME.test(name)) {
      continue;
    }
    // A shell `$SECRET` only counts when it is sent somewhere; a direct read in code always counts.
    if (match[4] !== undefined && !NETWORK.test(command)) {
      continue;
    }
    return match[0];
  }
  return undefined;
}

function untrustedInterpolation(command: string): string | undefined {
  const direct = UNTRUSTED_INPUT.exec(command);
  if (direct) {
    return direct[0];
  }
  for (const match of command.matchAll(INTERPOLATION)) {
    const name = (match[1] ?? '').replace(/[:?-].*$/, '').trim();
    if (!TRUSTED_VARIABLE.test(name)) {
      return match[0];
    }
  }
  return undefined;
}

function commandFinding(
  target: TargetFile,
  commands: HookCommand[],
  ruleId: string,
  check: (command: string) => string | undefined,
  detail: string,
  suggestion: string
): Finding | undefined {
  for (const command of commands) {
    const evidence = check(command.text);
    if (evidence) {
      return textFinding(target, ruleId, evidence, command.line, detail, suggestion);
    }
  }
  return undefined;
}

export function analyzeHooks(targets: TargetFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'hook')) {
    const parsedCommands = hookCommands(target);
    // Unparseable files fall back to scanning the whole text as one command.
    const commands = parsedCommands ?? [{ text: target.content, line: 1 }];

    pushFinding(
      findings,
      commandFinding(
        target,
        commands,
        'AG_HOOK_001',
        (command) => DANGEROUS.exec(command)?.[0],
        'Hook command contains destructive or arbitrary execution.',
        'Replace the hook with a narrow command that validates its inputs and avoids shell interpreters.'
      )
    );
    pushFinding(
      findings,
      commandFinding(
        target,
        commands,
        'AG_HOOK_002',
        untrustedInterpolation,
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
      commandFinding(
        target,
        commands,
        'AG_HOOK_004',
        (command) => EXFIL.exec(command)?.[0],
        'Hook sends command data to a network endpoint.',
        'Remove network calls from hooks or send only allowlisted, non-sensitive metadata.'
      )
    );
    pushFinding(
      findings,
      commandFinding(
        target,
        commands,
        'AG_HOOK_005',
        secretEnvRead,
        'Hook reads secret environment variables or dumps the environment.',
        'Stop emitting environment values and reference secrets only inside trusted processes.'
      )
    );
  }

  return findings;
}
