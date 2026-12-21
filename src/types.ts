export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type Category = 'skills' | 'mcp' | 'hooks' | 'config';

export type Surface = 'skill' | 'mcp' | 'hook' | 'config';

export type Confidence = 'high' | 'medium' | 'low';

export interface RuleInfo {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  description: string;
}

export interface TargetFile {
  path: string;
  /** The file itself, or for a skill reference document, the SKILL.md that references it. */
  source: string;
  surface: Surface;
  content: string;
  lines: number;
}

/** Facts about the scanned project that rules use to judge context. */
export interface ScanContext {
  /** Package names published from this repository (package.json, pyproject.toml, setup.py). */
  ownPackages: Set<string>;
}

export interface FileSummary {
  path: string;
  source: string;
  surface: Surface;
  lines: number;
  bytes: number;
}

export interface Finding {
  id: string;
  ruleId: string;
  category: Category;
  surface: Surface;
  severity: Severity;
  confidence: Confidence;
  title: string;
  detail: string;
  evidence: string;
  path: string;
  line: number;
  suggestion: string;
  /** Set when the severity was lowered, e.g. for a finding in an example or test file. */
  originalSeverity?: Severity;
}

export interface FindingCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface CategoryScore {
  category: Category;
  score: number;
  deductions: number;
}

export interface RiskScore {
  overall: number;
  grade: string;
  categories: CategoryScore[];
}

export interface ScanStats {
  files: number;
  skills: number;
  mcpServers: number;
  hooks: number;
  configFiles: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScanResult {
  version: string;
  root: string;
  generatedAt: string;
  files: FileSummary[];
  findings: Finding[];
  stats: ScanStats;
  score: RiskScore;
  counts: FindingCounts;
}

export interface ScanOptions {
  category: Category | undefined;
  surface: Surface | undefined;
}

export interface CommandOptions {
  json: boolean;
  html: boolean;
  sarif: boolean;
  out: string | undefined;
  category: string | undefined;
  noColor: boolean;
}

export interface Recommendation {
  id: string;
  findingId: string;
  title: string;
  action: string;
  path: string;
  severity: Severity;
}
