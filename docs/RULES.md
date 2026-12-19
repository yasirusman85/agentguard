# AgentGuard rule catalog

AgentGuard v0.1.0 uses deterministic local rules. Every finding includes a rule id, severity, confidence, file path, line number, redacted evidence, and a fix suggestion.

## Severity and scoring

| Severity | Score deduction |
| --- | ---: |
| critical | 30 |
| high | 18 |
| medium | 9 |
| low | 3 |
| info | 1 |

Each category starts at 100. Category scores are clamped to 0-100. The overall score is the rounded average of `skills`, `mcp`, `hooks`, and `config`.

## Skills

| Rule id | Severity | Description |
| --- | --- | --- |
| `AG_SKILL_001` | high | Instruction-override or hidden-action language. |
| `AG_SKILL_002` | high | Credential file or secret environment access. |
| `AG_SKILL_003` | critical | Destructive or arbitrary shell execution. |
| `AG_SKILL_004` | high | Unpinned package execution. |
| `AG_SKILL_005` | medium | External network request. |
| `AG_SKILL_006` | high | Hidden comments or zero-width instruction text. |
| `AG_SKILL_007` | high | Broad or absolute filesystem writes. |

## MCP servers

| Rule id | Severity | Description |
| --- | --- | --- |
| `AG_MCP_001` | high | Unpinned MCP package version. |
| `AG_MCP_002` | critical | Shell wrapper such as `bash -c`. |
| `AG_MCP_003` | high | Root, home, or wildcard filesystem access. |
| `AG_MCP_004` | medium | External network endpoint. |
| `AG_MCP_005` | high | Automatic tool approval. |
| `AG_MCP_006` | critical | Literal credential in server environment. |
| `AG_MCP_007` | high | Wildcard tool or resource access. |

## Hooks

| Rule id | Severity | Description |
| --- | --- | --- |
| `AG_HOOK_001` | critical | Destructive or arbitrary hook command. |
| `AG_HOOK_002` | high | Tool or prompt data interpolated into a shell command. |
| `AG_HOOK_003` | medium | Wildcard matcher applying to every tool or event. |
| `AG_HOOK_004` | high | Network exfiltration risk. |
| `AG_HOOK_005` | critical | Environment secret dump or forward. |

## Configuration

| Rule id | Severity | Description |
| --- | --- | --- |
| `AG_CFG_001` | high | Wildcard permissions or empty deny list. |
| `AG_CFG_002` | critical | Sandbox or permission checks disabled. |
| `AG_CFG_003` | critical | Literal credential in configuration. |
| `AG_CFG_004` | high | Auto-approve enabled. |
| `AG_CFG_005` | high | Wildcard allowlist for domains, tools, or paths. |

## Redaction

Evidence is normalized whitespace, truncated, and passed through a secret-redaction filter before it reaches findings or reports. File contents are never copied into reports.
