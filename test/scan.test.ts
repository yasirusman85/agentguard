import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import {
  recommendationsFrom,
  scan,
  VERSION
} from '../src/index.js';
import { renderHtml } from '../src/reports/html.js';
import { renderJson } from '../src/reports/json.js';
import { renderSarif } from '../src/reports/sarif.js';
import { renderTerminal } from '../src/reports/terminal.js';

const FIXTURE = path.resolve(process.cwd(), 'fixtures', 'sample-project');

test('scans skills, MCP servers, hooks, and config files', () => {
  const result = scan(FIXTURE);
  assert.equal(result.version, VERSION);
  assert.equal(result.stats.files, 4);
  assert.equal(result.stats.skills, 1);
  assert.equal(result.stats.mcpServers, 1);
  assert.equal(result.stats.hooks, 2);
  assert.equal(result.stats.configFiles, 1);
  assert.ok(result.findings.length >= 20);
  assert.ok(result.counts.critical >= 7);
  assert.equal(result.score.grade, 'F');
});

test('detects the expected rule set', () => {
  const result = scan(FIXTURE);
  const ids = new Set(result.findings.map((item) => item.ruleId));
  const expected = [
    'AG_SKILL_001',
    'AG_SKILL_002',
    'AG_SKILL_003',
    'AG_SKILL_004',
    'AG_SKILL_005',
    'AG_SKILL_006',
    'AG_SKILL_007',
    'AG_MCP_001',
    'AG_MCP_002',
    'AG_MCP_003',
    'AG_MCP_004',
    'AG_MCP_005',
    'AG_MCP_006',
    'AG_MCP_007',
    'AG_HOOK_001',
    'AG_HOOK_002',
    'AG_HOOK_003',
    'AG_HOOK_004',
    'AG_HOOK_005',
    'AG_CFG_001',
    'AG_CFG_002',
    'AG_CFG_003',
    'AG_CFG_004',
    'AG_CFG_005'
  ];
  for (const id of expected) {
    assert.ok(ids.has(id), `missing rule ${id}`);
  }
});

test('reports redact literal credentials', () => {
  const result = scan(FIXTURE);
  const outputs = [
    renderJson(result),
    renderHtml(result),
    renderSarif(result),
    renderTerminal(result)
  ];
  for (const output of outputs) {
    assert.ok(!output.includes('EXAMPLE_FAKE_KEY_123'));
    assert.ok(!output.includes('EXAMPLE_FAKE_SECRET'));
  }
});

test('filters findings by category', () => {
  const result = scan(FIXTURE, { category: 'hooks', surface: 'hook' });
  assert.ok(result.findings.length > 0);
  assert.ok(result.findings.every((item) => item.category === 'hooks'));
  assert.ok(result.findings.every((item) => item.surface === 'hook'));
});

test('generates fix recommendations and SARIF', () => {
  const result = scan(FIXTURE);
  const recommendations = recommendationsFrom(result);
  assert.ok(recommendations.length > 0);
  assert.ok(recommendations.every((item) => item.action.length > 0));

  const sarif = JSON.parse(renderSarif(result)) as { version: string; runs: unknown[] };
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 1);
  assert.ok(renderHtml(result).startsWith('<!doctype html>'));
});
