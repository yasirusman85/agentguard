import type { Finding, ScanResult, Severity } from '../types.js';
import { VERSION } from '../version.js';

const COLORS: Record<Severity, string> = {
  critical: '\u001b[35m',
  high: '\u001b[31m',
  medium: '\u001b[33m',
  low: '\u001b[36m',
  info: '\u001b[90m'
};

const RESET = '\u001b[0m';
const DIM = '\u001b[2m';

function colorize(text: string, level: Severity | 'dim', noColor: boolean): string {
  if (noColor) {
    return text;
  }
  const color = level === 'dim' ? DIM : COLORS[level];
  return `${color}${text}${RESET}`;
}

function renderFinding(item: Finding, noColor: boolean): string[] {
  const lines = [
    `${colorize(`[${item.severity}]`, item.severity, noColor)} ${item.title}`,
    `        ${item.path}${item.line ? `:${item.line}` : ''} ${colorize(item.ruleId, 'dim', noColor)}`,
    `        ${item.detail}`
  ];
  if (item.evidence) {
    lines.push(`        evidence: ${item.evidence}`);
  }
  lines.push(`        fix: ${item.suggestion}`);
  return lines;
}

export function renderTerminal(result: ScanResult, noColor = false): string {
  const lines = [
    `${colorize(`AgentGuard v${VERSION}`, 'info', noColor)}  ${result.root}`,
    '',
    `Files         ${result.stats.files} · ${result.stats.skills} skills · ${result.stats.mcpServers} MCP servers · ${result.stats.hooks} hooks · ${result.stats.configFiles} config`,
    `Findings      ${result.counts.critical} critical · ${result.counts.high} high · ${result.counts.medium} medium · ${result.counts.low} low · ${result.counts.info} info`,
    `Risk          ${result.score.grade} ${result.score.overall}/100  ${result.score.categories
      .map((category) => `${category.category} ${category.score}`)
      .join(' · ')}`,
    ''
  ];

  if (result.findings.length === 0) {
    lines.push('No findings.');
    return lines.join('\n');
  }

  lines.push('Findings');
  for (const item of result.findings) {
    lines.push(...renderFinding(item, noColor));
  }
  return lines.join('\n');
}

export function renderFindingsTerminal(
  result: ScanResult,
  findings: Finding[],
  title: string,
  noColor = false
): string {
  const lines = [
    `${colorize(`AgentGuard v${VERSION} ${title}`, 'info', noColor)}  ${result.root}`,
    ''
  ];
  if (findings.length === 0) {
    lines.push('No findings.');
    return lines.join('\n');
  }
  for (const item of findings) {
    lines.push(...renderFinding(item, noColor));
  }
  return lines.join('\n');
}

export function renderFilesTerminal(result: ScanResult, noColor = false): string {
  const lines = [
    `${colorize(`AgentGuard v${VERSION} files`, 'info', noColor)}  ${result.root}`,
    ''
  ];
  for (const file of result.files) {
    lines.push(`${file.surface.padEnd(6)} ${file.path} ${file.lines} lines`);
  }
  if (result.files.length === 0) {
    lines.push('No supported agent files found.');
  }
  return lines.join('\n');
}

export function renderScoreTerminal(result: ScanResult, noColor = false): string {
  const lines = [
    `${colorize(`AgentGuard v${VERSION} risk score`, 'info', noColor)}  ${result.root}`,
    '',
    `Overall ${result.score.grade} ${result.score.overall}/100`
  ];
  for (const category of result.score.categories) {
    lines.push(
      `${category.category.padEnd(7)} ${String(category.score).padStart(3)}/100  ${category.deductions} deduction${category.deductions === 1 ? '' : 's'}`
    );
  }
  return lines.join('\n');
}
