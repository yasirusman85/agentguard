import { RULE_LIST } from '../rules/catalog.js';
import type { ScanResult, Severity } from '../types.js';
import { VERSION } from '../version.js';

type SarifLevel = 'error' | 'warning' | 'note';

function sarifLevel(severity: Severity): SarifLevel {
  if (severity === 'critical' || severity === 'high') {
    return 'error';
  }
  if (severity === 'medium' || severity === 'low') {
    return 'warning';
  }
  return 'note';
}

export function renderSarif(result: ScanResult): string {
  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'AgentGuard',
            version: VERSION,
            informationUri: 'https://github.com/yasirusman85/agentguard',
            rules: RULE_LIST.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.description },
              defaultConfiguration: { level: sarifLevel(rule.severity) },
              properties: { category: rule.category }
            }))
          }
        },
        artifacts: result.files.map((file) => ({ location: { uri: file.path } })),
        results: result.findings.map((item) => ({
          ruleId: item.ruleId,
          level: sarifLevel(item.severity),
          message: { text: `${item.title}: ${item.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: item.path },
                region: { startLine: item.line, startColumn: 1 }
              }
            }
          ],
          properties: {
            category: item.category,
            surface: item.surface,
            confidence: item.confidence,
            evidence: item.evidence,
            suggestion: item.suggestion
          }
        }))
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}
