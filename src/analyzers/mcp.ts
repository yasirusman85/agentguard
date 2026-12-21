import type { Finding, TargetFile } from '../types.js';
import { isRecord, parseJson, walk } from '../util/text.js';
import { escapeRegExp, isPlaceholderSecret, isSecretKey, lineOf, lineOfJsonValue } from '../util/text.js';
import { textFinding } from './common.js';

const RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pipx', 'dlx']);
const RUNNER_FLAGS_WITH_VALUE = new Set(['--from', '-p', '--package', '--python', '--with', '--index-url', '-i']);
const SHELL_WRAPPER = /\b(?:sh|bash|zsh|cmd)\s+-c\b|\/bin\/(?:ba)?sh/i;
const BROAD_FS = /(?:allowed[-_]?director(?:y|ies)|root[-_]?dir|cwd)[^\n]{0,80}(?:"\/"|"~"|"\*"|:\s*\/)/i;
const NETWORK = /https?:\/\//i;
const AUTO_APPROVE = /autoapprove|alwaysallow|always_allow|\byolo\b/i;
const WILDCARD_TOOLS = /(?:tools|allowedTools|permissions)[^\n]{0,100}"?\*"?/i;

function findServers(value: unknown): Record<string, unknown> | undefined {
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findServers(item);
      if (found) {
        return found;
      }
    }
    return undefined;
  }
  if (!isRecord(value)) {
    return undefined;
  }
  for (const key of ['mcpServers', 'mcp_servers']) {
    const candidate = value[key];
    if (isRecord(candidate)) {
      return candidate;
    }
  }
  const mcp = value['mcp'];
  if (isRecord(mcp) && isRecord(mcp['servers'])) {
    return mcp['servers'];
  }
  for (const child of Object.values(value)) {
    const found = findServers(child);
    if (found) {
      return found;
    }
  }
  return undefined;
}

function serverLine(target: TargetFile, name: string): number {
  return lineOf(target.content, new RegExp(escapeRegExp(name)));
}

/** Splits a server's command and args into one argument list. */
function commandArgs(server: Record<string, unknown>): string[] {
  const command = server['command'];
  const args = Array.isArray(server['args']) ? server['args'].filter((item): item is string => typeof item === 'string') : [];
  if (Array.isArray(command)) {
    return [...command.filter((item): item is string => typeof item === 'string'), ...args];
  }
  if (typeof command === 'string') {
    return [...command.trim().split(/\s+/).map((item) => item.replace(/^["']+|["']+$/g, '')), ...args];
  }
  return args;
}

function isPinnedSpec(spec: string): boolean {
  const value = spec.replace(/^["']|["']$/g, '');
  if (/==|===|~=/.test(value)) {
    return true; // python pin: pkg==1.2.3
  }
  const npm = /^(@[^/@\s]+\/[^@\s]+|[^@\s]+)@(.+)$/.exec(value);
  if (npm?.[2]) {
    return /^[v=~^]?\d+\.\d+/.test(npm[2]);
  }
  const python = /^[A-Za-z0-9_.\[\]-]+@\s*\d/.exec(value);
  return Boolean(python);
}

/** The package a runner (npx, uvx, ...) launches, when it is not pinned to a version. */
function unpinnedPackage(server: Record<string, unknown>): string | undefined {
  const args = commandArgs(server);
  for (let index = 0; index < args.length; index += 1) {
    const base = (args[index] ?? '').split(/[\\/]/).pop()?.replace(/\.(?:cmd|exe)$/i, '').toLowerCase() ?? '';
    const isRunner =
      RUNNERS.has(base) || ((base === 'pnpm' || base === 'pipx') && /^(?:dlx|run)$/.test(args[index + 1] ?? ''));
    if (base === 'docker') {
      const image = args.slice(index + 1).find((item) => /^[\w.\/-]+:[\w.-]+$|^[\w.-]+\/[\w.\/-]+$/.test(item));
      if (image && (image.endsWith(':latest') || !image.includes(':'))) {
        return image;
      }
      return undefined;
    }
    if (!isRunner) {
      continue;
    }
    let cursor = index + 1;
    if (base === 'pnpm' || (base === 'pipx' && args[cursor] === 'run')) {
      cursor += 1;
    }
    for (; cursor < args.length; cursor += 1) {
      const token = args[cursor] ?? '';
      if (RUNNER_FLAGS_WITH_VALUE.has(token)) {
        const value = args[cursor + 1] ?? '';
        if (token === '--from' || token === '-p' || token === '--package') {
          return isPinnedSpec(value) ? undefined : value;
        }
        cursor += 1;
        continue;
      }
      if (token.startsWith('-')) {
        continue;
      }
      return isPinnedSpec(token) ? undefined : token;
    }
  }
  return undefined;
}

interface LiteralSecret {
  key: string;
  value: string;
}

function literalSecret(server: Record<string, unknown>): LiteralSecret | undefined {
  let found: LiteralSecret | undefined;
  walk(server, (record, key) => {
    if (found || !isSecretKey(key)) {
      return;
    }
    const value = record[key];
    if (typeof value === 'string' && !isPlaceholderSecret(value)) {
      found = { key, value };
    }
  });
  return found;
}

export function analyzeMcp(targets: TargetFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const target of targets.filter((item) => item.surface === 'mcp')) {
    const parsed = parseJson(target.content);
    const servers = findServers(parsed);
    if (!servers) {
      continue;
    }

    for (const [name, rawServer] of Object.entries(servers)) {
      const server = isRecord(rawServer) ? rawServer : {};
      const serverText = JSON.stringify(server);
      const line = serverLine(target, name);

      const unpinned = unpinnedPackage(server);
      if (unpinned) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_001',
            unpinned,
            lineOfJsonValue(target.content, undefined, unpinned) ?? line,
            `MCP server ${name} launches a package without a pinned version.`,
            'Pin the package to an exact version and review changes before updating it.'
          )
        );
      }
      if (SHELL_WRAPPER.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_002',
            serverText,
            line,
            `MCP server ${name} delegates its command to a shell interpreter.`,
            'Invoke the server binary directly with an argument array instead of a shell string.'
          )
        );
      }
      if (BROAD_FS.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_003',
            serverText,
            line,
            `MCP server ${name} is granted broad filesystem access.`,
            'Restrict filesystem access to the smallest project directories required.'
          )
        );
      }
      if (NETWORK.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_004',
            serverText,
            line,
            `MCP server ${name} connects to an external endpoint.`,
            'Confirm the endpoint is trusted and pin it explicitly in documentation.',
            'medium'
          )
        );
      }
      if (AUTO_APPROVE.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_005',
            serverText,
            line,
            `MCP server ${name} auto-approves tool actions.`,
            'Require explicit user approval for tool calls from this server.'
          )
        );
      }
      if (WILDCARD_TOOLS.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_007',
            serverText,
            line,
            `MCP server ${name} grants wildcard tool access.`,
            'Replace wildcards with an explicit allowlist of tools and resources.'
          )
        );
      }
      const secret = literalSecret(server);
      if (secret) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_006',
            `${secret.key}: [redacted]`,
            lineOfJsonValue(target.content, secret.key, secret.value) ?? line,
            `MCP server ${name} contains a literal credential.`,
            'Move the credential to an environment variable or secret manager and remove it from this file.'
          )
        );
      }
    }
  }

  return findings;
}
