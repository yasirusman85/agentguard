import type { Finding, TargetFile } from '../types.js';
import { isRecord, parseJson, walk } from '../util/text.js';
import { escapeRegExp, isEnvPlaceholder, isSecretKey, lineOf } from '../util/text.js';
import { textFinding } from './common.js';

const UNPINNED = /\bnpx\s+(?:-y|--yes)\b|\buvx\b|@latest\b|:latest\b/i;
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

function hasLiteralSecret(servers: Record<string, unknown>): boolean {
  let found = false;
  walk(servers, (record, key) => {
    if (found || !isSecretKey(key)) {
      return;
    }
    const value = record[key];
    if (typeof value === 'string' && !isEnvPlaceholder(value)) {
      found = true;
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

      if (UNPINNED.test(serverText)) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_001',
            serverText,
            line,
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
      if (hasLiteralSecret({ [name]: server })) {
        findings.push(
          textFinding(
            target,
            'AG_MCP_006',
            serverText,
            line,
            `MCP server ${name} contains a literal credential.`,
            'Move the credential to an environment variable or secret manager and remove it from this file.'
          )
        );
      }
    }
  }

  return findings;
}
