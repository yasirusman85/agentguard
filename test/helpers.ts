import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scan } from '../src/index.js';
import type { Finding } from '../src/index.js';

/** Writes the given files (relative path -> content) to a temp project and scans it. */
export function scanFiles(files: Record<string, string>): Finding[] {
  const root = mkdtempSync(path.join(tmpdir(), 'agentguard-test-'));
  try {
    for (const [relative, content] of Object.entries(files)) {
      const absolute = path.join(root, relative);
      mkdirSync(path.dirname(absolute), { recursive: true });
      writeFileSync(absolute, content, 'utf8');
    }
    return scan(root).findings;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

export function skill(body: string, extra: Record<string, string> = {}): Record<string, string> {
  return { 'skills/demo/SKILL.md': `---\nname: demo\ndescription: demo\n---\n\n${body}\n`, ...extra };
}

export function ids(findings: Finding[], ruleId?: string): string[] {
  return findings.filter((item) => !ruleId || item.ruleId === ruleId).map((item) => item.ruleId);
}
