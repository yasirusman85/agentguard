import path from 'node:path';
import type { ScanContext, Surface, TargetFile } from '../types.js';
import { countLines, isDirectory, listFiles, pathExists, readText, toRelative } from '../util/files.js';
import { isRecord, parseJson } from '../util/text.js';

const SKILL_NAMES = new Set(['skill.md', 'skill.yaml', 'skill.yml']);
const MCP_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'mcp_config.json',
  'mcp-config.json',
  'claude_desktop_config.json'
]);
const HOOK_NAMES = new Set(['hooks.json', 'settings.json', 'settings.local.json']);
const CONFIG_NAMES = new Set([
  'agents.md',
  'claude.md',
  'opencode.json',
  'opencode.jsonc',
  'codex.toml',
  'config.json',
  'config.yaml',
  'config.toml'
]);

function hasJsonKey(value: unknown, key: string): boolean {
  if (!isRecord(value)) {
    return false;
  }
  const wanted = key.toLowerCase();
  if (Object.keys(value).some((existing) => existing.toLowerCase() === wanted)) {
    return true;
  }
  return Object.values(value).some((child) => hasJsonKey(child, key));
}

function detectSurface(absolute: string, content: string): Surface | undefined {
  const name = path.basename(absolute).toLowerCase();
  const parsed = parseJson(content);

  // Only the skill definition itself is skill content. Source code, tests and other files that
  // merely live under a skills/ directory are not agent instructions; documents a SKILL.md
  // references are added separately by addSkillReferences().
  if (SKILL_NAMES.has(name)) {
    return 'skill';
  }

  if (MCP_NAMES.has(name) || hasJsonKey(parsed, 'mcpservers') || hasJsonKey(parsed, 'mcp_servers')) {
    return 'mcp';
  }

  if (HOOK_NAMES.has(name) || hasJsonKey(parsed, 'hooks')) {
    return 'hook';
  }

  if (
    CONFIG_NAMES.has(name) ||
    name.startsWith('.env') ||
    hasJsonKey(parsed, 'permissions') ||
    hasJsonKey(parsed, 'autoapprove') ||
    hasJsonKey(parsed, 'sandbox')
  ) {
    return 'config';
  }

  return undefined;
}

const REFERENCE_DOC = /\.(?:md|mdx|markdown|txt)$/i;
const REFERENCE_PATTERNS = [
  /\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g,
  /`([^`\s]+)`/g,
  /(?:^|[\s(])((?:\.{1,2}\/)?[\w.-]+(?:\/[\w.-]+)*\.(?:md|mdx|markdown|txt))\b/g
];

/** Relative document paths a SKILL.md points the agent at (links, code spans, bare paths). */
export function skillReferences(content: string): string[] {
  const found = new Set<string>();
  for (const pattern of REFERENCE_PATTERNS) {
    for (const match of content.matchAll(pattern)) {
      const raw = (match[1] ?? '').split('#')[0]?.split('?')[0]?.trim() ?? '';
      if (!raw || /^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('/') || raw.startsWith('~')) {
        continue;
      }
      if (REFERENCE_DOC.test(raw)) {
        found.add(raw);
      }
    }
  }
  return [...found];
}

function addSkillReferences(absoluteRoot: string, targets: TargetFile[]): void {
  const known = new Set(targets.map((item) => item.path));
  const skills = targets.filter((item) => item.surface === 'skill');
  for (const skill of skills) {
    const skillDirectory = path.dirname(path.join(absoluteRoot, skill.path));
    for (const reference of skillReferences(skill.content)) {
      const absolute = path.resolve(skillDirectory, reference);
      const relative = toRelative(absoluteRoot, absolute);
      if (relative.startsWith('..') || path.isAbsolute(relative) || known.has(relative)) {
        continue;
      }
      if (!pathExists(absolute) || isDirectory(absolute)) {
        continue;
      }
      const content = readText(absolute);
      if (content === undefined) {
        continue;
      }
      known.add(relative);
      targets.push({
        path: relative,
        source: skill.path,
        surface: 'skill',
        content,
        lines: countLines(content)
      });
    }
  }
}

function packageNamesFrom(absolute: string): string[] {
  const name = path.basename(absolute).toLowerCase();
  if (name !== 'package.json' && name !== 'pyproject.toml' && name !== 'setup.py' && name !== 'setup.cfg') {
    return [];
  }
  const content = readText(absolute);
  if (!content) {
    return [];
  }
  if (name === 'package.json') {
    const parsed = parseJson(content);
    const value = isRecord(parsed) ? parsed['name'] : undefined;
    return typeof value === 'string' && value ? [value] : [];
  }
  const names: string[] = [];
  if (name === 'setup.py') {
    for (const match of content.matchAll(/\bname\s*=\s*["']([^"']+)["']/g)) {
      if (match[1]) {
        names.push(match[1]);
      }
    }
    return names;
  }
  // pyproject.toml: [project] or [tool.poetry]; setup.cfg: [metadata].
  let section = '';
  for (const line of content.split(/\r?\n/)) {
    const header = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (header?.[1]) {
      section = header[1].trim();
      continue;
    }
    if (section !== 'project' && section !== 'tool.poetry' && section !== 'metadata') {
      continue;
    }
    const value = /^\s*name\s*[=:]\s*["']?([A-Za-z0-9_.-]+)["']?\s*$/.exec(line)?.[1];
    if (value) {
      names.push(value);
    }
  }
  return names;
}

function normalizePackage(name: string): string {
  return name.toLowerCase().replace(/[_.]/g, '-');
}

export function discoverTargets(root: string): TargetFile[] {
  return discoverProject(root).targets;
}

export function discoverProject(root: string): { targets: TargetFile[]; context: ScanContext } {
  const context: ScanContext = { ownPackages: new Set<string>() };
  if (!pathExists(root)) {
    return { targets: [], context };
  }

  const absoluteRoot = isDirectory(root) ? root : path.dirname(root);
  const candidates = isDirectory(root) ? listFiles(root) : [root];
  const targets: TargetFile[] = [];

  for (const absolute of candidates) {
    for (const name of packageNamesFrom(absolute)) {
      context.ownPackages.add(normalizePackage(name));
    }
    const content = readText(absolute);
    if (content === undefined) {
      continue;
    }
    const surface = detectSurface(absolute, content);
    if (!surface) {
      continue;
    }
    targets.push({
      path: toRelative(absoluteRoot, absolute),
      source: toRelative(absoluteRoot, absolute),
      surface,
      content,
      lines: countLines(content)
    });
  }

  addSkillReferences(absoluteRoot, targets);
  targets.sort((left, right) => left.path.localeCompare(right.path));
  return { targets, context };
}

export function countMcpServers(targets: TargetFile[]): number {
  return targets.reduce((total, target) => {
    if (target.surface !== 'mcp') {
      return total;
    }
    const parsed = parseJson(target.content);
    if (!isRecord(parsed)) {
      return total;
    }
    const servers =
      parsed['mcpServers'] ??
      parsed['mcp_servers'] ??
      (isRecord(parsed['mcp']) ? parsed['mcp']['servers'] : undefined);
    if (isRecord(servers)) {
      return total + Object.keys(servers).length;
    }
    return isRecord(servers) ? total + 1 : total;
  }, 0);
}

export function countHooks(targets: TargetFile[]): number {
  return targets.reduce((total, target) => {
    if (target.surface !== 'hook') {
      return total;
    }
    const parsed = parseJson(target.content);
    if (!isRecord(parsed) || !isRecord(parsed['hooks'])) {
      return total;
    }
    const hookValues = Object.values(parsed['hooks']) as unknown[];
    return (
      total +
      hookValues.reduce((count: number, value: unknown) => {
        if (Array.isArray(value)) {
          return count + value.length;
        }
        if (isRecord(value)) {
          return count + Object.keys(value).length;
        }
        return count + 1;
      }, 0)
    );
  }, 0);
}
