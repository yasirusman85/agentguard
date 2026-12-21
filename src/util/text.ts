export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function normalizeText(value: string): string {
  return value.replace(/\s+/g, ' ').trim();
}

export function firstString(record: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'string' && value.length > 0) {
      return value;
    }
  }
  return undefined;
}

export function firstBoolean(record: Record<string, unknown>, keys: string[]): boolean | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === 'boolean') {
      return value;
    }
  }
  return undefined;
}

export function safeEvidence(value: string, length = 140): string {
  const normalized = normalizeText(value).replace(/["'`]/g, '');
  if (normalized.length <= length) {
    return normalized || '[empty]';
  }
  return `${normalized.slice(0, length - 1)}…`;
}

export function lineOf(text: string, pattern: RegExp): number {
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line && pattern.test(line)) {
      return index + 1;
    }
  }
  return 1;
}

export function stripJsonComments(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|\s)\/\/.*$/gm, '$1')
    .replace(/,(\s*[}\]])/g, '$1');
}

export function parseJson(text: string): unknown | undefined {
  try {
    return JSON.parse(stripJsonComments(text)) as unknown;
  } catch {
    return undefined;
  }
}

export function walk(value: unknown, visit: (record: Record<string, unknown>, key: string) => void): void {
  if (Array.isArray(value)) {
    value.forEach((item) => walk(item, visit));
    return;
  }
  if (!isRecord(value)) {
    return;
  }
  for (const [key, child] of Object.entries(value)) {
    visit(value, key);
    walk(child, visit);
  }
}

export function flattenStrings(value: unknown, output: string[] = []): string[] {
  if (typeof value === 'string') {
    output.push(value);
    return output;
  }
  if (Array.isArray(value)) {
    value.forEach((item) => flattenStrings(item, output));
    return output;
  }
  if (isRecord(value)) {
    Object.values(value).forEach((item) => flattenStrings(item, output));
  }
  return output;
}

const SECRET_KEY_PATTERN = /(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential)/i;
const ENV_PLACEHOLDER_PATTERN = /^\s*(\$\{|%\w+%|<|\{\{|env\.|process\.env|os\.environ)/i;
const ENV_REFERENCE_PATTERN = /\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{\{[^}]*\}\}|\benv\(|getenv\(|process\.env|os\.environ/i;
const PLACEHOLDER_WORDS =
  /your[_\s-]?|_here\b|\bhere\b|replace[_\s-]?(?:me|this|with)|change[_\s-]?me|placeholder|dummy|\binsert[_\s-]|redacted|\btodo\b|\btbd\b|<[^>]*>|\[[^\]]*\]/i;

export function isSecretKey(key: string): boolean {
  return SECRET_KEY_PATTERN.test(key);
}

export function isEnvPlaceholder(value: string): boolean {
  return ENV_PLACEHOLDER_PATTERN.test(value) || value.length <= 3;
}

/**
 * True when a credential value is obviously not a real secret: empty, an
 * environment or template reference, or a documentation placeholder such as
 * `YOUR_API_KEY_HERE`, `sk-...`, `<token>`, `REPLACE_ME`, `changeme` or `xxxx`.
 */
export function isPlaceholderSecret(raw: string): boolean {
  const value = raw.trim().replace(/^["'`]|["'`]$/g, '').trim();
  if (isEnvPlaceholder(value)) {
    return true;
  }
  const bare = value.replace(/^(?:bearer|basic|token)\s+/i, '');
  if (bare.length <= 3 || ENV_REFERENCE_PATTERN.test(bare) || PLACEHOLDER_WORDS.test(bare)) {
    return true;
  }
  if (/\.\.\.|…/.test(bare)) {
    return true; // sk-..., sk-ant-...
  }
  if (/x{3,}|\*{3,}|#{3,}|0{6,}/i.test(bare)) {
    return true; // xxxx, ****, 000000
  }
  if (/^(.)\1+$/.test(bare)) {
    return true;
  }
  if (/^(?:true|false|null|none|nil|undefined|string|number|required|optional|empty)$/i.test(bare)) {
    return true;
  }
  return false;
}

/** True for a value that looks like a real credential rather than prose or code. */
export function looksLikeSecretValue(raw: string): boolean {
  const value = raw.trim().replace(/^["'`]|["'`]$/g, '');
  if (isPlaceholderSecret(value)) {
    return false;
  }
  if (/^(?:sk-(?:ant-|proj-|live-)?|ghp_|gho_|ghs_|github_pat_|xox[abpr]-|AKIA|ASIA|AIza|glpat-|npm_|hf_|pk_live_|sk_live_|rk_live_)[A-Za-z0-9_-]{8,}/.test(value)) {
    return true;
  }
  if (value.length < 12 || /[()\s]/.test(value) || /^[a-z]+(?:[._-][a-z]+)*$/.test(value)) {
    return false;
  }
  return /[A-Za-z]/.test(value) && /\d/.test(value);
}

/** 1-based line number of a character offset. */
export function lineAtIndex(text: string, index: number): number {
  let line = 1;
  for (let position = 0; position < index && position < text.length; position += 1) {
    if (text.charCodeAt(position) === 10) {
      line += 1;
    }
  }
  return line;
}

export interface SourceLine {
  text: string;
  line: number;
  inFence: boolean;
}

/** Splits a document into lines and records whether each one sits inside a fenced code block. */
export function sourceLines(text: string): SourceLine[] {
  const output: SourceLine[] = [];
  let fence: string | undefined;
  text.split(/\r?\n/).forEach((raw, index) => {
    const marker = /^\s*(```+|~~~+)/.exec(raw)?.[1];
    if (marker) {
      if (!fence) {
        fence = marker[0];
        output.push({ text: raw, line: index + 1, inFence: false });
        return;
      }
      if (marker[0] === fence) {
        fence = undefined;
        output.push({ text: raw, line: index + 1, inFence: false });
        return;
      }
    }
    output.push({ text: raw, line: index + 1, inFence: fence !== undefined });
  });
  return output;
}

/** Locates a JSON string value (as written in the file) and returns its line, or undefined. */
export function lineOfJsonValue(text: string, key: string | undefined, value: string): number | undefined {
  const encoded = JSON.stringify(value).slice(1, -1);
  const candidates = key
    ? [`"${key}"`, key].map((name) => new RegExp(`${escapeRegExp(name)}["']?\\s*[:=]\\s*["']?${escapeRegExp(encoded.slice(0, 60))}`))
    : [];
  // Prefer an occurrence used as a value, not as an object key ("name": {).
  const quoted = new RegExp(`"${escapeRegExp(encoded.slice(0, 80))}"(?!\\s*:)`);
  candidates.push(quoted, new RegExp(escapeRegExp(encoded.slice(0, 80))));
  for (const pattern of candidates) {
    const match = pattern.exec(text);
    if (match) {
      return lineAtIndex(text, match.index);
    }
  }
  return undefined;
}

export function isWildcard(value: string): boolean {
  return value.trim() === '*' || value.trim() === '**' || value.trim() === '.*';
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function redactSecrets(value: string): string {
  return value.replace(
    /(token|secret|password|passwd|authorization|api[_-]?key|access[_-]?key|private[_-]?key)(["']?)\s*[:=]\s*["']?[^"',\s}]+/gi,
    '$1$2: [redacted]'
  );
}
