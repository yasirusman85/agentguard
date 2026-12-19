import path from 'node:path';
import type { Surface, TargetFile } from '../types.js';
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
  const lower = absolute.toLowerCase();
  const parsed = parseJson(content);

  if (
    SKILL_NAMES.has(name) ||
    lower.includes(`${path.sep}skills${path.sep}`) ||
    lower.includes('/skills/')
  ) {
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

export function discoverTargets(root: string): TargetFile[] {
  if (!pathExists(root)) {
    return [];
  }

  const absoluteRoot = isDirectory(root) ? root : path.dirname(root);
  const candidates = isDirectory(root) ? listFiles(root) : [root];
  const targets: TargetFile[] = [];

  for (const absolute of candidates) {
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

  return targets.sort((left, right) => left.path.localeCompare(right.path));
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
