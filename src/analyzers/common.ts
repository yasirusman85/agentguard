import { makeFinding } from '../rules/finding.js';
import type { Confidence, Finding, TargetFile } from '../types.js';
import { lineOf, redactSecrets, safeEvidence } from '../util/text.js';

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
    evidence: safeEvidence(match[0]),
    path: target.path,
    line: lineOf(target.content, pattern),
    suggestion,
    confidence
  });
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
