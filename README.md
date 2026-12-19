<div align="center">

# AgentGuard

### Your agent’s setup has a back door.
### Find it before it finds you.

Security scanner for AI agent skills, MCP servers, hooks, and configuration files.

[![CI](https://github.com/yasirusman85/agentguard/actions/workflows/ci.yml/badge.svg)](https://github.com/yasirusman85/agentguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-111827.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](package.json)
[![Runtime deps](https://img.shields.io/badge/runtime_deps-0-2ea44f.svg)](package.json)
[![Reports](https://img.shields.io/badge/reports-JSON%20%7C%20HTML%20%7C%20SARIF-2563eb.svg)](#reports)

<br/>

`skills` · `MCP servers` · `hooks` · `config` = **one scan, real risk**

<sub>Local-first. No API key. No network. No raw secrets in reports.</sub>

</div>

---

## Why

AI agent configs are executable trust.

A “helpful” skill can read your secrets.  
An MCP server can run `bash -c`.  
A hook can exfiltrate `$TOOL_INPUT`.  
A config can quietly turn the sandbox off.

AgentGuard scans the files that give agents power — and flags the dangerous parts.

```text
What it looks like                     What AgentGuard sees
------------------------------------   ------------------------------------------
npx -y some-tool                       unpinned package execution
bash -c "..."                          shell wrapper / arbitrary execution
API_KEY=sk-...                         literal secret in config
"matcher": "*"                         hook runs on every tool
sandbox: false                         safety rails removed
```

## Quick start

```bash
npm install
npm run build
node dist/src/cli.js scan .
```

Published-package shape:

```bash
npx agentguard scan ~/.claude
```

## A real catch

```text
AgentGuard v0.1.0  /repo

Files         4 · 1 skills · 1 MCP servers · 2 hooks · 1 config
Findings      7 critical · 14 high · 3 medium · 0 low · 0 info
Risk          F 0/100  skills 0 · mcp 0 · hooks 0 · config 0

[critical] Literal secret in MCP config              AG_MCP_006
        .mcp.json:8
        MCP server filesystem contains a literal credential.
        evidence: env: { API_KEY: [redacted] }
        fix: Move the credential to an environment variable or secret manager.

[critical] Dangerous hook command                    AG_HOOK_001
        .claude/hooks/hooks.json:20
        Hook command contains destructive or arbitrary execution.
        evidence: rm -rf
        fix: Replace the hook with a narrow command that validates its inputs.
```

The secret is detected. The secret is **not** printed.

## What it catches

<table>
<tr>
<td width="50%">

### Skills
- prompt injection / instruction override
- credential and secret access
- destructive shell commands
- unpinned package installs
- hidden instructions / zero-width text
- broad filesystem writes

</td>
<td width="50%">

### MCP servers
- unpinned packages (`npx -y`, `@latest`)
- shell wrappers (`bash -c`)
- root/home filesystem access
- external endpoints
- auto-approve tool calls
- literal secrets in env

</td>
</tr>
<tr>
<td width="50%">

### Hooks
- dangerous commands
- unvalidated `$TOOL_INPUT` interpolation
- wildcard matchers (`*`)
- network exfiltration
- secret dumps (`printenv`, env forwarding)

</td>
<td width="50%">

### Config
- wildcard permissions / empty deny lists
- sandbox disabled
- auto-approve enabled
- literal credentials
- wildcard allowlists

</td>
</tr>
</table>

## Commands

```bash
# hero command
node dist/src/cli.js scan [path]

# focus by surface
node dist/src/cli.js skills [path]
node dist/src/cli.js mcp [path]
node dist/src/cli.js hooks [path]
node dist/src/cli.js config [path]

# inventory / score / fixes
node dist/src/cli.js files [path]
node dist/src/cli.js explain [path]
node dist/src/cli.js fix [path]

# reports
node dist/src/cli.js report [path] --out agentguard.html
node dist/src/cli.js scan [path] --json
node dist/src/cli.js scan [path] --sarif --out agentguard.sarif
```

## Options

```text
--json              JSON output
--html              HTML report
--sarif             SARIF 2.1.0 output
--out <file>        Write output to file
--category <name>   Filter to skills, mcp, hooks, or config
--no-color          Disable terminal colors
--help              Show help
--version           Show version
```

## Supported inputs

- `SKILL.md`, `skill.yaml`, and files under `skills/`
- `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, JSON with `mcpServers`
- `hooks.json`, `settings.json`, JSON with `hooks`
- `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `codex.toml`, `.env`, config JSON/YAML/TOML

AgentGuard ignores dependency, build, cache, and git directories.

## Risk score

Every finding is traceable. No mystery math.

| Severity | Deduction |
|---|---:|
| critical | 30 |
| high | 18 |
| medium | 9 |
| low | 3 |
| info | 1 |

Each category starts at 100. Overall is the rounded average of `skills`, `mcp`, `hooks`, and `config`.

```text
A  90-100   looks sane
B  80-89    worth a look
C  70-79    risky
D  60-69    bad
F  <60      stop and fix this
```

## Privacy

- No network calls.
- No API key.
- File contents are analyzed in memory and never copied into reports.
- Evidence is normalized and secret values are redacted.
- Reports contain paths, line numbers, rule ids, and short redacted snippets only.

## Reports

- **Terminal** for the fast “oh no” moment.
- **JSON** for automation.
- **HTML** for a shareable audit receipt.
- **SARIF** for code scanning / CI.

## Development

```bash
npm install
npm run typecheck
npm test
```

## Exit codes

```text
0  no critical or high findings
1  critical or high findings
2  CLI/runtime error
```

## FAQ

**Is this a guarantee my agent setup is safe?**  
No. It catches dangerous patterns fast. It does not prove absence of all risk.

**Does it phone home?**  
No. Everything runs locally.

**Why fail on critical/high?**  
Because “critical secret leak” should not be a polite warning.

## License

MIT. The agent gets power. You get the scanner.
