import { RULES } from './catalog.js';
import type { Category, Confidence, Finding, Surface } from '../types.js';
import { safeEvidence } from '../util/text.js';
import { sha256 } from '../util/files.js';

const SURFACE_BY_CATEGORY: Record<Category, Surface> = {
  skills: 'skill',
  mcp: 'mcp',
  hooks: 'hook',
  config: 'config'
};

type FindingInput = Omit<
  Finding,
  'id' | 'ruleId' | 'severity' | 'category' | 'surface' | 'title' | 'confidence' | 'suggestion' | 'originalSeverity'
> &
  Partial<Pick<Finding, 'confidence' | 'suggestion' | 'severity'>>;

export function makeFinding(ruleId: string, input: FindingInput): Finding {
  const rule = RULES[ruleId];
  if (!rule) {
    throw new Error(`Unknown rule: ${ruleId}`);
  }

  const confidence: Confidence = input.confidence ?? 'high';
  const suggestion =
    input.suggestion ??
    `Review ${input.path}${input.line ? `:${input.line}` : ''} and remove or constrain this pattern.`;
  const id = `${ruleId}:${input.path}:${input.line}:${sha256(safeEvidence(input.evidence, 200))}`;

  return {
    ...input,
    id,
    ruleId,
    severity: input.severity ?? rule.severity,
    category: rule.category,
    surface: SURFACE_BY_CATEGORY[rule.category],
    title: rule.title,
    confidence,
    suggestion
  };
}
