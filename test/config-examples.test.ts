import assert from 'node:assert/strict';
import test from 'node:test';
import { scanFiles } from './helpers.js';

const has = (findings: { ruleId: string }[], rule: string): boolean => findings.some((item) => item.ruleId === rule);

test('AG_CFG_003 ignores placeholders in .env.example files (firecrawl, n8n, AutoGPT)', () => {
  const env = [
    'FIRECRAWL_API_KEY=your_firecrawl_api_key_here',
    'GOOGLE_API_KEY=your_google_api_key_here',
    'TEST_API_KEY=fc-YOUR_API_KEY',
    'OPENAI_API_KEY=',
    'DAYTONA_API_KEY=dtn_REPLACE_ME',
    'OPENAI_API_KEY=sk-...',
    'OPENAI_API_KEY=sk-dummy',
    'TOKEN=${TOKEN}'
  ].join('\n');
  assert.ok(!has(scanFiles({ '.env.example': env }), 'AG_CFG_003'));
  assert.ok(!has(scanFiles({ 'examples/demo/.env': env }), 'AG_CFG_003'));
});

test('AG_CFG_003 ignores prose and code in CLAUDE.md and AGENTS.md (AutoGPT lines)', () => {
  const md = [
    'secret committed to one is a **published** secret: scanners pick it up, it gets',
    'api_key: SecretStr = UserConfigurable(from_env="API_KEY", exclude=True)',
    'OPENAI_API_KEY=sk-... # your key',
    'OPENAI_API_KEY=sk-dummy poetry run pytest original_autogpt/  # With dummy key'
  ].join('\n');
  assert.ok(!has(scanFiles({ 'CLAUDE.md': md }), 'AG_CFG_003'));
});

test('AG_CFG_003 still flags a real key, with the secret redacted and the right line', () => {
  const findings = scanFiles({ '.env': 'DEBUG=1\nAPI_KEY=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\n' });
  const hit = findings.find((item) => item.ruleId === 'AG_CFG_003');
  assert.ok(hit);
  assert.equal(hit.line, 2);
  assert.equal(hit.severity, 'critical');
  assert.ok(!hit.evidence.includes('9f8a7b6c'));
  assert.ok(has(scanFiles({ 'AGENTS.md': 'Use this key: OPENAI_API_KEY=sk-proj-abcdef1234567890abcdef' }), 'AG_CFG_003'));
});

test('examples, fixtures and tests never produce critical findings', () => {
  const secret = 'API_KEY=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\n';
  for (const file of ['.env.example', 'tests/.env', 'test/.env', 'fixtures/.env', 'examples/app/.env']) {
    const findings = scanFiles({ [file]: secret });
    const hit = findings.find((item) => item.ruleId === 'AG_CFG_003');
    assert.ok(hit, file);
    assert.notEqual(hit.severity, 'critical', file);
    assert.equal(hit.originalSeverity, 'critical', file);
  }
  const real = scanFiles({ '.env': secret }).find((item) => item.ruleId === 'AG_CFG_003');
  assert.equal(real?.severity, 'critical');
});
