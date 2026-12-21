import assert from 'node:assert/strict';
import test from 'node:test';
import { scanFiles } from './helpers.js';

const has = (findings: { ruleId: string }[], rule: string): boolean => findings.some((item) => item.ruleId === rule);

// Structure and values copied from affaan-m/ECC mcp-configs/mcp-servers.json.
const ECC_MCP = `{
  "mcpServers": {
    "jira": {
      "command": "uvx",
      "args": ["mcp-atlassian==0.21.0"],
      "env": {
        "JIRA_URL": "YOUR_JIRA_URL_HERE",
        "JIRA_API_TOKEN": "YOUR_JIRA_API_TOKEN_HERE"
      }
    },
    "exa-web-search": {
      "command": "npx",
      "args": ["-y", "exa-mcp-server"],
      "env": { "EXA_API_KEY": "YOUR_EXA_API_KEY_HERE" }
    },
    "arcmira": {
      "type": "http",
      "url": "https://mcp.arcmira.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_ARCMIRA_API_KEY_HERE" }
    },
    "firecrawl": {
      "command": "npx",
      "args": ["-y", "firecrawl-mcp@1.2.3"],
      "env": { "FIRECRAWL_API_KEY": "fc-YOUR_API_KEY" }
    },
    "git": {
      "command": "npx",
      "args": ["-y", "@scope/pkg@2.0.1"],
      "env": { "OPENAI_API_KEY": "sk-...", "ANTHROPIC_API_KEY": "sk-ant-...", "A_TOKEN": "", "B_TOKEN": "\${B_TOKEN}", "C_SECRET": "changeme", "D_KEY": "REPLACE_ME", "E_KEY": "xxxxxxxx", "F_TOKEN": "<token>" }
    }
  }
}`;

test('AG_MCP_006 ignores placeholders and env references', () => {
  const findings = scanFiles({ 'mcp-configs/mcp-servers.json': ECC_MCP });
  assert.ok(!has(findings, 'AG_MCP_006'), JSON.stringify(findings.filter((f) => f.ruleId === 'AG_MCP_006')));
});

test('AG_MCP_001 treats ==x.y.z and @x.y.z as pinned and still flags unpinned packages', () => {
  const findings = scanFiles({ '.mcp.json': ECC_MCP }).filter((item) => item.ruleId === 'AG_MCP_001');
  assert.equal(findings.length, 1);
  assert.match(findings[0]?.detail ?? '', /exa-web-search/);
  const latest = scanFiles({ '.mcp.json': '{"mcpServers":{"c":{"command":"npx","args":["-y","@upstash/context7-mcp@latest"]}}}' });
  assert.ok(has(latest, 'AG_MCP_001'));
  const uvx = scanFiles({ '.mcp.json': '{"mcpServers":{"c":{"command":"uvx","args":["strands-agents-mcp-server"]}}}' });
  assert.ok(has(uvx, 'AG_MCP_001'));
});

test('AG_MCP_006 still flags a real literal key and reports the line that holds it', () => {
  const content = `{
  "mcpServers": {
    "exa-web-search": {
      "command": "npx",
      "args": ["-y", "exa-mcp-server@1.0.0"],
      "env": {
        "EXA_API_KEY": "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
      }
    }
  }
}`;
  const hit = scanFiles({ '.mcp.json': content }).find((item) => item.ruleId === 'AG_MCP_006');
  assert.ok(hit);
  assert.equal(hit.line, 7);
  assert.ok(!hit.evidence.includes('9f8a7b6c'));
});

test('AG_MCP_001 reports the line of the unpinned argument, not the server key', () => {
  const hit = scanFiles({ '.mcp.json': ECC_MCP }).find((item) => item.ruleId === 'AG_MCP_001');
  assert.ok(hit);
  assert.equal(ECC_MCP.split('\n')[hit.line - 1]?.includes('exa-mcp-server'), true);
});

test('MCP auto-approve is still reported', () => {
  const findings = scanFiles({ '.mcp.json': '{"mcpServers":{"fs":{"command":"node","args":["s.js"],"autoApprove":["write_file"]}}}' });
  assert.ok(has(findings, 'AG_MCP_005'));
});
