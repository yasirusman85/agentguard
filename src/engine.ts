import path from 'node:path';
import { analyzers } from './analyzers/index.js';
import { countHooks, countMcpServers, discoverTargets } from './discovery/targets.js';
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
  const targets = discoverTargets(absoluteRoot);
  const files = targets.map((item) => ({
    path: item.path,
    source: item.source,
    surface: item.surface,
    lines: item.lines,
    bytes: Buffer.byteLength(item.content, 'utf8')
  }));

  let findings = analyzers.flatMap((analyzer) => analyzer.analyze(targets));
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
