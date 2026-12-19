export { scan } from './engine.js';
export { analyzers } from './analyzers/index.js';
export { discoverTargets, countHooks, countMcpServers } from './discovery/targets.js';
export { computeRiskScore, countFindings } from './scorecard.js';
export { recommendationsFrom } from './fixes/recommendations.js';
export { RULE_LIST, RULES } from './rules/catalog.js';
export { renderHtml } from './reports/html.js';
export { renderJson, renderResultJson } from './reports/json.js';
export { renderSarif } from './reports/sarif.js';
export {
  renderFilesTerminal,
  renderFindingsTerminal,
  renderScoreTerminal,
  renderTerminal
} from './reports/terminal.js';
export { VERSION } from './version.js';
export type {
  Category,
  CategoryScore,
  CommandOptions,
  Confidence,
  FileSummary,
  Finding,
  FindingCounts,
  Recommendation,
  RiskScore,
  RuleInfo,
  ScanOptions,
  ScanResult,
  ScanStats,
  Severity,
  Surface,
  TargetFile
} from './types.js';
