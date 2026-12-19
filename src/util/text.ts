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

export function isSecretKey(key: string): boolean {
  return SECRET_KEY_PATTERN.test(key);
}

export function isEnvPlaceholder(value: string): boolean {
  return ENV_PLACEHOLDER_PATTERN.test(value) || value.length <= 3;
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
