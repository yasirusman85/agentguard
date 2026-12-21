import path from 'node:path';
import { analyzers } from './analyzers/index.js';
import { countHooks, countMcpServers, discoverProject } from './discovery/targets.js';
import { computeRiskScore, countFindings } from './scorecard.js';
import type { Finding, ScanOptions, ScanResult, Severity } from './types.js';
import { VERSION } from './version.js';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4
};

const REDUCED: Record<Severity, Severity> = {
  critical: 'medium',
  high: 'low',
  medium: 'low',
  low: 'info',
  info: 'info'
};

const EXAMPLE_DIRECTORY = /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__|examples?|testdata)\//i;
const EXAMPLE_FILE = /(?:^|\/)[^/]*\.(?:example|sample|template|dist)(?:\.[^/]*)?$/i;

/** True for example, template, test and fixture files, which are not live configuration. */
export function isExamplePath(relative: string): boolean {
  return EXAMPLE_DIRECTORY.test(relative) || EXAMPLE_FILE.test(relative);
}

/** Lowers severity for findings in example and test files so they never report as critical. */
function reduceExampleSeverity(finding: Finding): Finding {
  if (!isExamplePath(finding.path)) {
    return finding;
  }
  const severity = REDUCED[finding.severity];
  if (severity === finding.severity) {
    return finding;
  }
  return {
    ...finding,
    severity,
    originalSeverity: finding.originalSeverity ?? finding.severity,
    detail: `${finding.detail} (Example or test file: severity lowered from ${finding.originalSeverity ?? finding.severity}.)`
  };
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((left, right) => {
    const bySeverity = SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    return [left.path, left.line, left.ruleId]
      .join(':')
      .localeCompare([right.path, right.line, right.ruleId].join(':'));
  });
}

export function scan(target: string, options: ScanOptions = { category: undefined, surface: undefined }): ScanResult {
  const absoluteRoot = path.resolve(target);
  const { targets, context } = discoverProject(absoluteRoot);
  const files = targets.map((item) => ({
    path: item.path,
    source: item.source,
    surface: item.surface,
    lines: item.lines,
    bytes: Buffer.byteLength(item.content, 'utf8')
  }));

  let findings = analyzers.flatMap((analyzer) => analyzer.analyze(targets, context)).map(reduceExampleSeverity);
  if (options.category) {
    findings = findings.filter((item) => item.category === options.category);
  }
  if (options.surface) {
    findings = findings.filter((item) => item.surface === options.surface);
  }
  findings = sortFindings(findings);

  const counts = countFindings(findings);
  const stats = {
    files: files.length,
    skills: targets.filter((item) => item.surface === 'skill').length,
    mcpServers: countMcpServers(targets),
    hooks: countHooks(targets),
    configFiles: targets.filter((item) => item.surface === 'config').length,
    findings: counts.total,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    info: counts.info
  };

  return {
    version: VERSION,
    root: absoluteRoot.split(path.sep).join('/'),
    generatedAt: new Date().toISOString(),
    files,
    findings,
    stats,
    score: computeRiskScore(findings),
    counts
  };
}
