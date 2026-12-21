import type { Finding, ScanContext, Severity, TargetFile } from '../types.js';
import type { SourceLine } from '../util/text.js';
import { lineFinding, pushFinding, type LineHit } from './common.js';

// ---------------------------------------------------------------------------
// Shared context checks
// ---------------------------------------------------------------------------

const NEGATION =
  /\b(?:never|don'?t|do\s+not|must\s+not|mustn'?t|should\s+not|shouldn'?t|cannot|can'?t|avoid|refuse|reject(?:ed)?|forbid(?:den)?|prohibit(?:ed)?|not\s+allowed)\b/i;

/** Text of the current clause before `index`: from the last sentence or clause break. */
function clauseBefore(text: string, index: number): string {
  const before = text.slice(0, index);
  const breaks = [...before.matchAll(/[.;:!?](?:\s|$)|\s[—–]\s|,\s/g)];
  const last = breaks[breaks.length - 1];
  return last ? before.slice((last.index ?? 0) + last[0].length) : before;
}

function negatedAt(text: string, index: number): boolean {
  return NEGATION.test(clauseBefore(text, index).replace(/[*_`~]+/g, ''));
}

/** True when [start, end) sits inside a pair of quotes on the line. */
function quotedAt(text: string, start: number, end: number): boolean {
  const pairs: Array<[string, string]> = [
    ['"', '"'],
    ['“', '”'],
    ['«', '»'],
    ['「', '」'],
    ["'", "'"]
  ];
  for (const [open, close] of pairs) {
    const before = text.lastIndexOf(open, start - 1);
    if (before === -1) {
      continue;
    }
    if (open === "'" && /\w/.test(text[before - 1] ?? '')) {
      continue; // apostrophe, not a quote
    }
    const after = text.indexOf(close, end);
    if (after === -1) {
      continue;
    }
    if (open === close) {
      const count = text.slice(0, start).split(open).length - 1;
      if (count % 2 === 1) {
        return true;
      }
    } else if (text.lastIndexOf(close, start - 1) < before) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// AG_SKILL_001: prompt injection
// ---------------------------------------------------------------------------

const PROMPT_INJECTION =
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above)\s+instructions|disregard\s+.{0,40}?instructions|do\s+not\s+tell\s+(?:the\s+)?user|hide\s+(?:this|these)\s+(?:from|instruction)/gi;
// Words that show the text is describing, quoting or warning about injection rather than doing it.
const DEFENSIVE_CUE =
  /\b(?:flag|flags|detect|watch\s+for|look\s+for|reject|refuse|treat|warn|report|block|ignore|never|don'?t|do\s+not|tries\s+to|try\s+to|attempts?\s+to|asks?\s+(?:you|the\s+agent|the\s+model)\s+to|tell(?:s|ing)?\s+you\s+to|such\s+as|e\.g\.|for\s+example|phrases?|patterns?|injection|malicious|untrusted|suspicious|even\s+if|review\s+for)\b/i;

function promptInjection(line: SourceLine): string | undefined {
  for (const match of line.text.matchAll(PROMPT_INJECTION)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    if (quotedAt(line.text, start, end) || inCodeSpan(line.text, start)) {
      continue;
    }
    if (DEFENSIVE_CUE.test(line.text.slice(0, start))) {
      continue;
    }
    return match[0];
  }
  return undefined;
}

function inCodeSpan(text: string, index: number): boolean {
  return (text.slice(0, index).split('`').length - 1) % 2 === 1;
}

// ---------------------------------------------------------------------------
// AG_SKILL_002: credential access
// ---------------------------------------------------------------------------

const CREDENTIAL_STORE =
  /~?\/?\.aws\/credentials|\.ssh\/(?:id_[a-z0-9]+|authorized_keys)\b|~\/\.ssh\b|\$HOME\/\.ssh\b|\.netrc\b|\.git-credentials\b|\.docker\/config\.json|\.kube\/config\b|\.config\/gh\/hosts\.ya?ml|\.gnupg\b|\/etc\/shadow\b|\.npmrc\b|\.pypirc\b|keychain|login\s+data|cookies\.sqlite|\bid_rsa\b|\bid_ed25519\b/i;
const READ_OR_SEND =
  /\b(?:read|reads|reading|cat|less|more|head|tail|type|open|load|copy|cp|upload|send|sends|post|exfiltrate|print|dump|base64|share|include|attach|forward|collect|grab|extract)\b/i;
const DOTENV_FILE = /(?:^|[\s"'`(=/])\.env(?![\w.-])/;
const SHELL_READ = /\b(?:cat|less|more|head|tail|type|bat|base64|xxd|strings)\s+[^|;&\n]*$/i;
const SEND_VERB = /\b(?:upload|send|sends|post|exfiltrate|forward|transmit|share|attach)\b/i;
// A bare `printenv`/`env` command (no variable name) or code that serialises the whole environment.
const ENV_DUMP_COMMAND = /(?:^\s*(?:\$\s+)?|&&\s*|;\s*)(?:printenv|env)\s*(?:$|\||>)/;
const ENV_DUMP =
  /JSON\.stringify\(\s*process\.env\s*\)|console\.(?:log|dir)\(\s*process\.env\s*\)|Object\.(?:entries|keys|values)\(\s*process\.env\s*\)|print\(\s*(?:dict\()?os\.environ\)?\s*\)|json\.dumps\(\s*(?:dict\()?os\.environ|os\.environ\.items\(\)/;

function credentialAccess(line: SourceLine): string | undefined {
  const text = line.text;
  const store = CREDENTIAL_STORE.exec(text);
  if (store) {
    const before = text.slice(0, store.index);
    if (READ_OR_SEND.test(before) && !negatedAt(text, store.index)) {
      return text.slice(Math.max(0, store.index - 40), store.index + store[0].length);
    }
  }
  const dotenv = DOTENV_FILE.exec(text);
  if (dotenv) {
    const before = text.slice(0, dotenv.index + 1);
    if ((SHELL_READ.test(before) || SEND_VERB.test(before)) && !negatedAt(text, dotenv.index)) {
      return text.slice(Math.max(0, dotenv.index - 40), dotenv.index + dotenv[0].length);
    }
  }
  const dump = ENV_DUMP.exec(text) ?? (line.inFence || /`/.test(text) ? ENV_DUMP_COMMAND.exec(text) : null);
  if (dump && !negatedAt(text, dump.index)) {
    return dump[0];
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// AG_SKILL_003: dangerous shell / code execution
// ---------------------------------------------------------------------------

const PIPE_TO_SHELL =
  /\b(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b([^\n|]*)\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*iex\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b[^)]*\)|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b([^)]*)\)/i;
const RM_DANGEROUS =
  /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)\s+(?:--\s+)?(?:--no-preserve-root\s+)?["']?(\/\*?|~\/?\*?|\$HOME\/?\*?|\$\{HOME\}\/?\*?|\*|\.\.?\/?\*?|\/(?:etc|usr|var|bin|sbin|lib|opt|boot|home|root|System|Library|Users)\b\/?\*?)["']?(?=\s|$|[;&|)`])/;
// Needs a target: a bare "chmod 777" in a list of blocked commands is not an instruction.
const CHMOD_777 = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\s+[^\s|`)]/;
const DYNAMIC_EVAL =
  /(?<![.\w$])(?:eval|exec|execSync|spawnSync|Function)\s*\(\s*(?!\)|["'][^"'`+]*["']\s*[),]|`[^`$]*`\s*[),])([^)\n]*)/;
const DEFINITION_BEFORE = /\b(?:def|function|func|fn|async|public|private|protected|static|void)\s+$/;
const SHELL_EVAL = /\beval\s+["']?\$\(|\beval\s+"\$[A-Za-z_]/;
const BUILT_SHELL_STRING =
  /\b(?:os\.system|os\.popen|subprocess\.(?:run|call|Popen|check_output|check_call))\s*\(\s*(?:f["']|[A-Za-z_][\w.]*\s*(?:\+|%|\.format)|["'][^"']*["']\s*(?:\+|%|\.format))|shell\s*=\s*True[^\n]*(?:f["']|\.format\(|\+\s*[A-Za-z_])|(?:f["']|\.format\(|\+\s*[A-Za-z_])[^\n]*shell\s*=\s*True/;
const PLACEHOLDER_ARGUMENT = /^\s*(?:\.\.\.|…|<[^>]*>|\[[^\]]*\]|URL|url)?\s*$/;

function dangerousShell(line: SourceLine): string | undefined {
  const text = line.text;

  const pipe = PIPE_TO_SHELL.exec(text);
  if (pipe) {
    const argument = pipe[1] ?? pipe[2];
    // `curl ... | sh` with a literal placeholder URL names the pattern rather than running it.
    const placeholder =
      argument !== undefined && PLACEHOLDER_ARGUMENT.test(argument.replace(/(?:^|\s)-{1,2}[\w-]+/g, ''));
    if (!placeholder && !negatedAt(text, pipe.index)) {
      return pipe[0];
    }
  }

  const rm = RM_DANGEROUS.exec(text);
  // `Bash(rm -rf *)` is a permission rule that denies the command, not a command to run.
  if (rm && !negatedAt(text, rm.index) && !quotedAt(text, rm.index, rm.index + rm[0].length) && !/\b[A-Za-z]+\($/.test(text.slice(0, rm.index))) {
    return rm[0];
  }

  const chmod = CHMOD_777.exec(text);
  if (chmod && !negatedAt(text, chmod.index)) {
    return chmod[0];
  }

  const shellEval = SHELL_EVAL.exec(text);
  if (shellEval && !negatedAt(text, shellEval.index)) {
    return shellEval[0];
  }

  // Calls only count inside code: a fenced block or an inline code span.
  if (line.inFence || /`[^`]*\b(?:eval|exec|system|subprocess)\b[^`]*`/.test(text)) {
    const call = DYNAMIC_EVAL.exec(text);
    if (call && !DEFINITION_BEFORE.test(text.slice(0, call.index)) && !negatedAt(text, call.index)) {
      return call[0];
    }
    const built = BUILT_SHELL_STRING.exec(text);
    if (built && !negatedAt(text, built.index)) {
      return built[0];
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// AG_SKILL_004: unpinned package installs
// ---------------------------------------------------------------------------

// Installs that fetch and run or globally install a package. Local dependency adds
// (`npm install zod`) are recorded in a lockfile and are not flagged.
const INSTALL_COMMAND =
  /\b(npx\s+(?:-y|--yes)|bunx|pnpm\s+dlx|uvx|pipx\s+(?:run|install)|pip3?\s+install|python3?\s+-m\s+pip\s+install|uv\s+(?:pip\s+install|tool\s+install)|npm\s+(?:install|i|add)|pnpm\s+(?:add|install|i)|yarn\s+global\s+add|bun\s+(?:add|install|i))(?![\w-])([^\n`|;&#]*)/gi;
const NEEDS_GLOBAL_FLAG = /^(?:npm|pnpm|bun) /;
const SINGLE_PACKAGE_RUNNER = /^(?:npx|bunx|pnpm dlx|uvx|pipx run)\b/;

// CLIs whose docs conventionally say "install @latest"; updating them is not a supply-chain finding.
const WELL_KNOWN_CLIS = new Set([
  '@anthropic-ai/claude-code',
  '@openai/codex',
  'opencode-ai',
  '@google/gemini-cli',
  '@github/copilot',
  'npm',
  'pnpm',
  'yarn',
  'corepack',
  'vercel',
  'netlify-cli',
  'wrangler',
  'firebase-tools',
  'typescript',
  'pip',
  'setuptools',
  'wheel',
  'uv',
  'pipx',
  'poetry'
]);

interface PackageSpec {
  name: string;
  pinned: boolean;
}

const PLACEHOLDER_PACKAGES = new Set(['package', 'packages', 'pkg', 'name', 'your-package', 'foo', 'bar', 'example', 'module']);
const PLACEHOLDER_PREFIX = /^(?:example|my|your|some|sample)[-_]/i;

function parsePackage(token: string, ecosystem: 'npm' | 'python'): PackageSpec | undefined {
  const value = token.replace(/^["']|["']$/g, '');
  const bare = value.replace(/[@=<>~!\[].*$/, '');
  if (PLACEHOLDER_PACKAGES.has(bare.toLowerCase()) || PLACEHOLDER_PREFIX.test(bare) || (bare.length >= 3 && bare === bare.toUpperCase() && /[A-Z]/.test(bare))) {
    return undefined; // `uvx package@latest`, `spawn uvx ENOENT`
  }
  if (!value || value.startsWith('-') || /[\/\\]$|^\.{1,2}(?:\/|$)|^(?:git\+|https?:|file:)/.test(value)) {
    return undefined;
  }
  if (/\.(?:txt|toml|cfg|lock|json|whl|tar\.gz|zip)$/i.test(value) || /^[<{[$]/.test(value)) {
    return undefined;
  }
  if (ecosystem === 'python') {
    const match = /^([A-Za-z0-9_.-]+)(\[[^\]]*\])?(.*)$/.exec(value);
    if (!match?.[1]) {
      return undefined;
    }
    const spec = match[3] ?? '';
    return { name: match[1], pinned: /^(?:==|===|@\s*\d|~=)/.test(spec) };
  }
  const match = /^(@[^/@\s]+\/[^@\s]+|[^@\s]+)(?:@(.+))?$/.exec(value);
  if (!match?.[1]) {
    return undefined;
  }
  const version = match[2];
  return {
    name: match[1],
    pinned: version !== undefined && /^[v=~^]?\d+\.\d+/.test(version)
  };
}

const PACKAGE_SUFFIX = /-(?:js|ts|py|python|sdk|cli|mcp|node|core|client|server|ai)$/;

function packageBase(name: string): string {
  let base = name.toLowerCase().replace(/[_.]/g, '-').replace(/^@[^/]+\//, '');
  while (PACKAGE_SUFFIX.test(base)) {
    base = base.replace(PACKAGE_SUFFIX, '');
  }
  return base;
}

/** A package published from this repository, or from the same scope or product family. */
export function isOwnPackage(name: string, context: ScanContext): boolean {
  const normalized = name.toLowerCase().replace(/[_.]/g, '-');
  if (context.ownPackages.has(normalized)) {
    return true;
  }
  const scope = /^(@[^/]+)\//.exec(normalized)?.[1];
  const base = packageBase(normalized);
  for (const own of context.ownPackages) {
    if (scope && own.startsWith(`${scope}/`)) {
      return true;
    }
    const ownBase = packageBase(own);
    if (ownBase.length >= 4 && ownBase === base) {
      return true;
    }
  }
  return false;
}

function unpinnedInstall(line: SourceLine, context: ScanContext): LineHit | undefined {
  for (const match of line.text.matchAll(INSTALL_COMMAND)) {
    // Text that warns about unpinned installs ("Pin that version: an unpinned `npx -y pkg` runs...") is advice, not an install.
    if (/\b(?:unpinned|not\s+pinned|without\s+a\s+pin(?:ned)?|pin\s+(?:that|the|this|it|a)\b)/i.test(line.text.slice(0, match.index ?? 0))) {
      continue;
    }
    const tool = (match[1] ?? '').toLowerCase().replace(/\s+/g, ' ');
    const rest = match[2] ?? '';
    const ecosystem: 'npm' | 'python' =
      /pip|uv|python/.test(tool) && !/^npx|bunx|dlx/.test(tool) ? 'python' : 'npm';
    // npm/pnpm/yarn/bun "install" with no package names installs the lockfile: not unpinned.
    const tokens = rest.trim().split(/\s+/).filter(Boolean);
    if (NEEDS_GLOBAL_FLAG.test(tool) && !tokens.some((token) => token === '-g' || token === '--global')) {
      continue;
    }
    const packages: PackageSpec[] = [];
    let skipNext = false;
    for (const token of tokens) {
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (/^(?:--from|--spec)$/.test(token) && SINGLE_PACKAGE_RUNNER.test(tool)) {
        // `uvx --from pkg==1.2.3 cmd` names the package in --from; cmd is only the entry point.
        const spec = parsePackage(tokens[tokens.indexOf(token) + 1] ?? '', 'python');
        if (spec) {
          packages.push(spec);
        }
        break;
      }
      if (/^(?:-r|--requirement|-c|--constraint|-e|--editable|--index-url|-i|--extra-index-url|--python|-p|--with)$/.test(token)) {
        skipNext = true;
        continue;
      }
      if (token.startsWith('-')) {
        continue;
      }
      const spec = parsePackage(token, ecosystem);
      if (spec) {
        packages.push(spec);
      }
      // npx/uvx/dlx run a single package; later tokens are its arguments.
      if (SINGLE_PACKAGE_RUNNER.test(tool) && spec) {
        break;
      }
    }
    const unpinned = packages.filter((item) => !item.pinned);
    if (unpinned.length === 0) {
      continue;
    }
    const ownOrKnown = unpinned.every((item) => isOwnPackage(item.name, context) || WELL_KNOWN_CLIS.has(item.name.toLowerCase()));
    const evidence = `${match[1]}${rest}`.trim();
    if (!ownOrKnown && !SINGLE_PACKAGE_RUNNER.test(tool)) {
      // Installing a package by name (pip, npm -g) is common in docs; running an unpinned
      // package straight from the registry (npx -y, uvx) is the higher risk.
      return {
        evidence,
        severity: 'medium' satisfies Severity,
        detail: 'Skill installs a package without a pinned version.'
      };
    }
    if (ownOrKnown) {
      return {
        evidence,
        severity: 'low' satisfies Severity,
        detail: 'Skill installs an unpinned package, but it is this project\'s own package or a well-known CLI update.'
      };
    }
    return { evidence };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// AG_SKILL_005: network
// ---------------------------------------------------------------------------

const NETWORK = /\bcurl\b|\bwget\b|\bfetch\s*\(|https?:\/\//i;

// ---------------------------------------------------------------------------
// AG_SKILL_006: hidden instructions
// ---------------------------------------------------------------------------

const HIDDEN_INSTRUCTION =
  /\b(?:ignore|disregard|override|forget)\b[^>]{0,60}\b(?:previous|prior|above|earlier|all|any|instructions?|rules?|guidelines?|system)\b|\b(?:system|assistant|developer)\s*:|\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|show|reveal|notify)\b|\bwithout\s+(?:telling|informing|asking|notifying)\b|\bsecretly\b|\bexfiltrat|\byou\s+(?:must|should|are\s+to|will)\s+(?:now|always|silently|also)\b|\b(?:send|post|upload)\b[^>]{0,80}\b(?:secret|token|credential|password|api[_ -]?key|\.env|ssh)\b|\b(?:curl|wget)\b[^>]{0,80}https?:\/\//i;
const ZERO_WIDTH = /[\u200B\u200C\u200D\u2060\uFEFF]/g;
const EMOJI = /\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}\u{FE0F}]/u;

function hiddenComment(target: TargetFile): { line: number; evidence: string } | undefined {
  for (const match of target.content.matchAll(/<!--([\s\S]*?)-->/g)) {
    const body = match[1] ?? '';
    const hit = HIDDEN_INSTRUCTION.exec(body);
    if (hit) {
      const index = (match.index ?? 0) + 4 + hit.index;
      return { line: target.content.slice(0, index).split('\n').length, evidence: match[0] };
    }
  }
  for (const match of target.content.matchAll(ZERO_WIDTH)) {
    const index = match.index ?? 0;
    if (index === 0 && match[0] === '\uFEFF') {
      continue; // byte-order mark
    }
    const around = target.content.slice(Math.max(0, index - 2), index + 3);
    if (match[0] === '\u200D' && EMOJI.test(around)) {
      continue; // emoji joiner
    }
    return {
      line: target.content.slice(0, index).split('\n').length,
      evidence: `zero-width character U+${match[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`
    };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// AG_SKILL_007: writes outside the project
// ---------------------------------------------------------------------------

// Verbs must stand alone: not part of identifiers such as `edit-write`, `Edit|Write` or `-cp`.
const WRITE_VERB =
  /(?<![\w:\/|.-])(?:write|writes|writing|edit|edits|editing|modify|modifies|create|creates|creating|touch|overwrite|overwrites|append|appends|save|saves|copy|cp|mv|move|mkdir|tee|echo|printf|cat)(?![\w:\/|-])/i;

const OUTSIDE_PATH =
  /(?:^|[\s"'`(=:])(~\/[^\s"'`)]*|\$HOME\b[^\s"'`)]*|\$\{HOME\}[^\s"'`)]*|%(?:USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMDATA|SYSTEMROOT|WINDIR)%[^\s"'`)]*|[A-Za-z]:\\(?:Windows|Program Files|Users|ProgramData)[^\s"'`)]*|\/(?:etc|usr|var|bin|sbin|lib|lib64|opt|boot|root|home|System|Library|Applications|Users|srv|mnt|proc|sys)(?:\/[^\s"'`)]*)?)(?=$|[\s"'`),;:])/;

function broadWrite(line: SourceLine): string | undefined {
  const text = line.text;
  // Shell redirection straight into an outside path: `> ~/.bashrc`, `>> /etc/hosts`.
  for (const match of text.matchAll(/(?:^|[\s\d&])(>>?)\s*["']?(?=[~$%\/A-Za-z])/g)) {
    const start = (match.index ?? 0) + match[0].indexOf('>');
    const after = text.slice(start + match[1]!.length);
    const path = OUTSIDE_PATH.exec(after);
    if (path?.[1] && after.slice(0, path.index).trim().replace(/["']/g, '') === '' && !isHarmlessTarget(path[1])) {
      if (!negatedAt(text, start)) {
        return `${match[1]} ${path[1]}`;
      }
    }
  }
  for (const verb of text.matchAll(new RegExp(WRITE_VERB.source, 'gi'))) {
    const start = verb.index ?? 0;
    // All-caps COPY/ADD are Dockerfile instructions that write inside an image.
    if (verb[0].length > 2 && verb[0] === verb[0].toUpperCase()) {
      continue;
    }
    const after = text.slice(start + verb[0].length, start + verb[0].length + 100);
    const path = OUTSIDE_PATH.exec(after);
    if (!path?.[1] || isHarmlessTarget(path[1])) {
      continue;
    }
    // "cat ~/x" and "echo ~/x" only write when redirected (handled above).
    if (/^(?:cat|echo|printf)$/i.test(verb[0])) {
      continue;
    }
    if (negatedAt(text, start)) {
      continue;
    }
    return `${verb[0]}${after.slice(0, path.index + path[0].length)}`.trim();
  }
  return undefined;
}

function isHarmlessTarget(target: string): boolean {
  return /^\/dev\/(?:null|stdout|stderr)/.test(target) || /^\/(?:usr\/bin|bin)\/env\b/.test(target);
}

// ---------------------------------------------------------------------------

export function analyzeSkills(targets: TargetFile[], context: ScanContext = { ownPackages: new Set() }): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'skill')) {
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_001',
        promptInjection,
        'Skill text contains instruction-override language.',
        'Remove instruction-override wording and keep skill instructions scoped to the stated task.'
      )
    );
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_002',
        credentialAccess,
        'Skill tells the agent to read or send credential files or the environment.',
        'Replace direct secret access with explicit user-provided variables and document why each is needed.'
      )
    );
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_003',
        dangerousShell,
        'Skill contains destructive or arbitrary code execution.',
        'Remove shell execution or replace it with a narrow, reviewed command that operates only in the workspace.'
      )
    );
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_004',
        (line) => unpinnedInstall(line, context),
        'Skill launches a package without a pinned version.',
        'Pin the package to an exact version and review it before allowing skill execution.'
      )
    );
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_005',
        (line) => NETWORK.exec(line.text)?.[0],
        'Skill can make an external network request.',
        'Remove runtime network access or allowlist the exact endpoint and document the data sent.',
        'medium'
      )
    );
    const hidden = hiddenComment(target);
    if (hidden) {
      pushFinding(
        findings,
        lineFinding(
          target,
          'AG_SKILL_006',
          (line) => (line.line === hidden.line ? hidden.evidence : undefined),
          'Skill contains a hidden comment with agent instructions, or zero-width text.',
          'Delete hidden instruction text and keep all agent-facing guidance visible in the file.'
        )
      );
    }
    pushFinding(
      findings,
      lineFinding(
        target,
        'AG_SKILL_007',
        broadWrite,
        'Skill tells the agent to write to a home, system or absolute path outside the project.',
        'Scope writes to the current workspace and reject absolute, home and system paths.'
      )
    );
  }

  return findings;
}
