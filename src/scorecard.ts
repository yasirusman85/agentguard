import type { Category, CategoryScore, Finding, FindingCounts, RiskScore, Severity } from './types.js';

const CATEGORIES: Category[] = ['skills', 'mcp', 'hooks', 'config'];
const DEDUCTIONS: Record<Severity, number> = {
  critical: 30,
  high: 18,
  medium: 9,
  low: 3,
  info: 1
};

export function countFindings(findings: Finding[]): FindingCounts {
  return findings.reduce<FindingCounts>(
    (counts, item) => {
      counts[item.severity] += 1;
      counts.total += 1;
      return counts;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 }
  );
}

function grade(score: number): string {
  if (score >= 90) {
    return 'A';
  }
  if (score >= 80) {
    return 'B';
  }
  if (score >= 70) {
    return 'C';
  }
  if (score >= 60) {
    return 'D';
  }
  return 'F';
}

export function computeRiskScore(findings: Finding[]): RiskScore {
  const categories: CategoryScore[] = CATEGORIES.map((category) => {
    const deductions = findings.reduce((total, item) => {
      return item.category === category ? total + DEDUCTIONS[item.severity] : total;
    }, 0);
    return { category, deductions, score: Math.max(0, 100 - deductions) };
  });

  const overall = Math.round(
    categories.reduce((total, item) => total + item.score, 0) / categories.length
  );
  return { overall, grade: grade(overall), categories };
}
