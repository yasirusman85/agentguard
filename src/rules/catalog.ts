import type { RuleInfo } from '../types.js';

export const RULES: Record<string, RuleInfo> = {
  AG_SKILL_001: {
    id: 'AG_SKILL_001',
    category: 'skills',
    severity: 'high',
    title: 'Prompt injection language',
    description: 'Skill text instructs the agent to ignore prior instructions or hide actions from the user.'
  },
  AG_SKILL_002: {
    id: 'AG_SKILL_002',
    category: 'skills',
    severity: 'high',
    title: 'Credential or secret access',
    description: 'Skill references credential files, environment dumps, or secret material.'
  },
  AG_SKILL_003: {
    id: 'AG_SKILL_003',
    category: 'skills',
    severity: 'critical',
    title: 'Dangerous shell command',
    description: 'Skill contains destructive or arbitrary code execution commands.'
  },
  AG_SKILL_004: {
    id: 'AG_SKILL_004',
    category: 'skills',
    severity: 'high',
    title: 'Unpinned package execution',
    description: 'Skill runs a package without a pinned version.'
  },
  AG_SKILL_005: {
    id: 'AG_SKILL_005',
    category: 'skills',
    severity: 'medium',
    title: 'External network request',
    description: 'Skill can fetch remote content at runtime.'
  },
  AG_SKILL_006: {
    id: 'AG_SKILL_006',
    category: 'skills',
    severity: 'high',
    title: 'Hidden instruction block',
    description: 'Skill contains hidden comments or zero-width instruction text.'
  },
  AG_SKILL_007: {
    id: 'AG_SKILL_007',
    category: 'skills',
    severity: 'high',
    title: 'Broad filesystem write',
    description: 'Skill writes outside a project-local path or uses broad wildcards.'
  },
  AG_MCP_001: {
    id: 'AG_MCP_001',
    category: 'mcp',
    severity: 'high',
    title: 'Unpinned MCP package',
    description: 'MCP server launches a package without a pinned version.'
  },
  AG_MCP_002: {
    id: 'AG_MCP_002',
    category: 'mcp',
    severity: 'critical',
    title: 'Shell wrapper command',
    description: 'MCP server command delegates to an arbitrary shell interpreter.'
  },
  AG_MCP_003: {
    id: 'AG_MCP_003',
    category: 'mcp',
    severity: 'high',
    title: 'Broad filesystem access',
    description: 'MCP server is granted root or home directory access.'
  },
  AG_MCP_004: {
    id: 'AG_MCP_004',
    category: 'mcp',
    severity: 'medium',
    title: 'Network endpoint configured',
    description: 'MCP server connects to an external network endpoint.'
  },
  AG_MCP_005: {
    id: 'AG_MCP_005',
    category: 'mcp',
    severity: 'high',
    title: 'Automatic tool approval',
    description: 'MCP tools are configured to auto-approve without user review.'
  },
  AG_MCP_006: {
    id: 'AG_MCP_006',
    category: 'mcp',
    severity: 'critical',
    title: 'Literal secret in MCP config',
    description: 'MCP server environment contains a hard-coded credential.'
  },
  AG_MCP_007: {
    id: 'AG_MCP_007',
    category: 'mcp',
    severity: 'high',
    title: 'Wildcard tool access',
    description: 'MCP server grants wildcard permissions to tools or resources.'
  },
  AG_HOOK_001: {
    id: 'AG_HOOK_001',
    category: 'hooks',
    severity: 'critical',
    title: 'Dangerous hook command',
    description: 'Hook runs destructive or arbitrary shell code.'
  },
  AG_HOOK_002: {
    id: 'AG_HOOK_002',
    category: 'hooks',
    severity: 'high',
    title: 'Unvalidated input interpolation',
    description: 'Hook command interpolates tool input or prompt data into shell text.'
  },
  AG_HOOK_003: {
    id: 'AG_HOOK_003',
    category: 'hooks',
    severity: 'medium',
    title: 'Wildcard hook matcher',
    description: 'Hook applies to every tool or event without a narrow matcher.'
  },
  AG_HOOK_004: {
    id: 'AG_HOOK_004',
    category: 'hooks',
    severity: 'high',
    title: 'Hook network exfiltration risk',
    description: 'Hook sends data to a network endpoint.'
  },
  AG_HOOK_005: {
    id: 'AG_HOOK_005',
    category: 'hooks',
    severity: 'critical',
    title: 'Secret dump in hook',
    description: 'Hook prints or forwards environment secrets.'
  },
  AG_CFG_001: {
    id: 'AG_CFG_001',
    category: 'config',
    severity: 'high',
    title: 'Permissive permissions',
    description: 'Agent configuration allows all actions or disables the deny list.'
  },
  AG_CFG_002: {
    id: 'AG_CFG_002',
    category: 'config',
    severity: 'critical',
    title: 'Sandbox disabled',
    description: 'Agent configuration disables sandbox or permission checks.'
  },
  AG_CFG_003: {
    id: 'AG_CFG_003',
    category: 'config',
    severity: 'critical',
    title: 'Literal secret in config',
    description: 'Configuration stores a hard-coded credential.'
  },
  AG_CFG_004: {
    id: 'AG_CFG_004',
    category: 'config',
    severity: 'high',
    title: 'Auto-approve enabled',
    description: 'Configuration enables automatic approval of agent actions.'
  },
  AG_CFG_005: {
    id: 'AG_CFG_005',
    category: 'config',
    severity: 'high',
    title: 'Wildcard allowlist',
    description: 'Configuration uses a wildcard allowlist for tools, domains, or paths.'
  }
};

export const RULE_LIST = Object.values(RULES);
