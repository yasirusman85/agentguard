import { makeFinding } from '../rules/finding.js';
import type { Confidence, Finding, Severity, TargetFile } from '../types.js';
import { lineAtIndex, redactSecrets, safeEvidence, sourceLines, type SourceLine } from '../util/text.js';

export function patternFinding(
  target: TargetFile,
  ruleId: string,
  pattern: RegExp,
  detail: string,
  suggestion: string,
  confidence: Confidence = 'high'
): Finding | undefined {
  const match = pattern.exec(target.content);
  if (!match) {
    return undefined;
  }
  return makeFinding(ruleId, {
    detail,
    evidence: safeEvidence(redactSecrets(match[0])),
    path: target.path,
    // The line is taken from the match offset, so the evidence is always on the reported line.
    line: lineAtIndex(target.content, match.index),
    suggestion,
    confidence
  });
}

/** What a line check returns when it matches: the evidence text, and optionally a lower severity. */
export interface LineHit {
  evidence: string;
  severity?: Severity;
  detail?: string;
}

export type LineCheck = (line: SourceLine, lines: SourceLine[]) => LineHit | string | undefined;

/**
 * Runs a line check over a file and reports the first matching line.
 * One finding per rule and file keeps the output proportional to the number of files.
 */
export function lineFinding(
  target: TargetFile,
  ruleId: string,
  check: LineCheck,
  detail: string,
  suggestion: string,
  confidence: Confidence = 'high'
): Finding | undefined {
  const lines = sourceLines(target.content);
  for (const line of lines) {
    const result = check(line, lines);
    if (!result) {
      continue;
    }
    const hit: LineHit = typeof result === 'string' ? { evidence: result } : result;
    return makeFinding(ruleId, {
      detail: hit.detail ?? detail,
      evidence: safeEvidence(redactSecrets(hit.evidence)),
      path: target.path,
      line: line.line,
      suggestion,
      confidence,
      ...(hit.severity ? { severity: hit.severity } : {})
    });
  }
  return undefined;
}

export function textFinding(
  target: TargetFile,
  ruleId: string,
  text: string,
  line: number,
  detail: string,
  suggestion: string,
  confidence: Confidence = 'high'
): Finding {
  return makeFinding(ruleId, {
    detail,
    evidence: safeEvidence(redactSecrets(text)),
    path: target.path,
    line,
    suggestion,
    confidence
  });
}

export function pushFinding(findings: Finding[], finding: Finding | undefined): void {
  if (finding) {
    findings.push(finding);
  }
}
